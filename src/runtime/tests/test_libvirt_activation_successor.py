"""New boot activation lineage, using only synthetic services and journal."""
from copy import deepcopy

import pytest

from dnlab_runtime.libvirt_activation import SessionActivation
from dnlab_runtime.manifest import Conflict, fingerprint
from test_libvirt_activation import activation
from test_libvirt_install import request_profile


def test_successor_accepts_only_the_qualified_device_projection(tmp_path,request_profile):
    from dnlab_runtime.journal import Journal
    from dnlab_runtime.libvirt_install import SessionInstaller
    from dnlab_runtime.libvirt_postboot import current_filesystem_proof
    from test_libvirt_install import Adapter
    from test_libvirt_activation import Services
    request=deepcopy(request_profile);request['activation_policy']='requisite-after-v1'
    old_context=dict(host_id='master',boot_id='old-boot',namespaces={k:dict(device=4,inode=i+1)
        for i,k in enumerate(('pid','mnt','net','user'))})
    journal=Journal(tmp_path/'journal')
    try:
        installer=SessionInstaller(journal,Adapter())
        original=installer.apply(installer.prepare('install',request,context=old_context,
            prerequisites={'qualified':'synthetic'})['id'])
        for index,item in enumerate(original['items']):
            spec=item['spec']
            if spec['kind'] in ('file','directory'):
                item['proof']['identity']=dict(device=7,inode=index+100,uid=spec['uid'],gid=spec['gid'],
                    mode=spec['mode'],kind=spec['kind'])
        installer._save(original)
        services=Services();driver=SessionActivation(journal,services)
        previous=driver.apply(driver.prepare('activation',original)['id'])
        current=successor(driver,original)
        current['context']=dict(deepcopy(old_context),boot_id='new-boot')
        binding=dict(source_sha256=fingerprint(original),context=deepcopy(current['context']),mounts=[dict(
            path='/',uuid='11111111-2222-4333-8444-555555555555',type='ext4',previous_device=7,device=8)])
        current['postboot']['filesystems']=binding
        for item in current['items']:item['proof']=current_filesystem_proof(item['proof'],binding)
        before=deepcopy(previous)
        SessionActivation._successor_source(previous,current)
        item=next(i for i in current['items'] if i['spec']['kind']=='file')
        item['proof']['identity']['inode']+=1
        with pytest.raises(Conflict,match='persistent installation proof'):
            SessionActivation._successor_source(previous,current)
        assert previous==before and installer.read(original['id'])==original
    finally:journal.close()


def successor(driver, installed, boot='next-boot'):
    current = deepcopy(installed)
    current['context'] = dict(boot_id=boot)
    old = installed.get('postboot', {})
    current['postboot'] = dict(kind='postboot-session-view-v1',
        source_sha256=old.get('source_sha256', fingerprint(installed)),
        qualification_id='qualification-'+boot, recovery_id='recovery-'+boot)
    return current


def complete_old(activation):
    driver, adapter, value, installed = activation
    previous = driver.apply(value['id'])
    adapter.rows.clear()
    return driver, adapter, previous, successor(driver, installed)


def test_successor_records_fresh_commands_preserving_completed_predecessor(activation):
    driver, adapter, previous, current = complete_old(activation)
    value = driver.prepare_successor('next', current, predecessor_id=previous['id'])
    assert value['predecessor'] == dict(id=previous['id'], sha256=fingerprint(previous))
    assert {i['nonce'] for i in previous['items']}.isdisjoint(i['nonce'] for i in value['items'])
    result = driver.apply('next')
    assert result['phase'] == 'ready_empty'
    assert driver.read(previous['id']) == previous
    assert len(adapter.calls) == 8
    reopened = SessionActivation(driver.journal, adapter)
    assert reopened.prepare_successor('next', current, predecessor_id=previous['id']) == result
    assert reopened.apply('next') == result and len(adapter.calls) == 8


@pytest.mark.parametrize('change', ['same-boot', 'pending', 'root', 'persistent', 'profile', 'missing-lineage'])
def test_unqualified_successor_refused_without_actions_or_new_record(activation, change):
    driver, adapter, previous, current = complete_old(activation)
    if change == 'same-boot':current['context'] = deepcopy(previous['installation']['context'])
    elif change == 'pending':
        # A different, still prepared predecessor cannot be skipped.
        current0 = deepcopy(current)
        driver.prepare_successor('pending', current0, predecessor_id=previous['id'])
        previous = driver.read('pending')
        current = successor(driver, current0, 'third-boot')
    elif change == 'root':current['postboot']['source_sha256'] = '0'*64
    elif change == 'persistent':current['items'][0]['proof'] = {'foreign':True}
    elif change == 'profile':current['profile']['service_order'].reverse()
    else:current.pop('postboot')
    before = driver.journal.db.total_changes
    with pytest.raises(Conflict):driver.prepare_successor('refused', current, predecessor_id=previous['id'])
    assert driver.journal.db.total_changes == before and len(adapter.calls) == 4
    with pytest.raises(Conflict, match='missing'):driver.read('refused')


def test_fork_and_same_boot_second_activation_are_refused(activation):
    driver, adapter, previous, current = complete_old(activation)
    driver.prepare_successor('next', current, predecessor_id=previous['id'])
    before = driver.journal.db.total_changes
    for source in (current, successor(driver, current, 'different-boot')):
        with pytest.raises(Conflict, match='reserved'):
            driver.prepare_successor('fork', source, predecessor_id=previous['id'])
    assert driver.journal.db.total_changes == before and len(adapter.calls) == 4


def test_conflict_on_last_target_prevents_successor_metadata(activation):
    driver, adapter, previous, current = complete_old(activation)
    adapter.rows[current['profile']['service_order'][-1]] = {'foreign':'preserve'}
    before = driver.journal.db.total_changes
    with pytest.raises(Conflict):driver.prepare_successor('next', current, predecessor_id=previous['id'])
    assert driver.journal.db.total_changes == before and len(adapter.calls) == 4


def test_lost_response_recovers_only_original_successor_action(activation):
    driver, adapter, previous, current = complete_old(activation)
    value = driver.prepare_successor('next', current, predecessor_id=previous['id'])
    adapter.lost = value['items'][1]['spec']['key']
    with pytest.raises(OSError):driver.apply('next')
    assert driver.read('next')['items'][1]['phase'] == 'requested'
    assert driver.read(previous['id']) == previous
    assert driver.apply('next')['phase'] == 'ready_empty' and len(adapter.calls) == 8


def test_third_boot_extends_exact_completed_lineage(activation):
    driver, adapter, previous, current = complete_old(activation)
    driver.prepare_successor('next', current, predecessor_id=previous['id'])
    second = driver.apply('next')
    adapter.rows.clear()
    third = successor(driver, current, 'third-boot')
    driver.prepare_successor('third', third, predecessor_id='next')
    assert driver.apply('third')['phase'] == 'ready_empty'
    assert driver.read('next') == second and driver.read(previous['id']) == previous
    assert len(adapter.calls) == 12


def test_empty_state_admission_is_durable_and_cannot_change_on_retry(activation):
    driver, _, previous, current = complete_old(activation)
    admission = dict(binding=dict(kind='postboot-empty-state-v1', installation_sha256=fingerprint(current),
                                 predecessor_sha256=fingerprint(previous)), trees={'synthetic-root':{}})
    value = driver.prepare_successor('next', current, predecessor_id=previous['id'], state_admission=admission)
    assert driver.read('next')['state_admission'] == admission
    assert driver.prepare_successor('next', current, predecessor_id=previous['id'], state_admission=admission) == value
    altered = deepcopy(admission);altered['trees']['other-root'] = {}
    before = driver.journal.db.total_changes
    for receipt in (None, altered):
        with pytest.raises(Conflict, match='request differs'):
            driver.prepare_successor('next', current, predecessor_id=previous['id'], state_admission=receipt)
    assert driver.journal.db.total_changes == before and driver.read('next') == value


def test_unchanged_lineage_reuses_pure_validation_but_reads_every_row(activation, monkeypatch):
    import dnlab_runtime.libvirt_activation as module
    driver, adapter, previous, current = complete_old(activation)
    driver.prepare_successor('next', current, predecessor_id=previous['id'])
    expected=driver.read('next')
    calls=[];rows=[]
    original=module.fingerprint;original_row=driver._row
    def digest(value):
        calls.append(value)
        return original(value)
    def row(operation):
        rows.append(operation)
        return original_row(operation)
    monkeypatch.setattr(module,'fingerprint',digest)
    monkeypatch.setattr(driver,'_row',row)
    assert driver.read('next')==expected
    assert calls==[] and rows==['next',previous['id']]
    changed=driver.read('next');changed['items'][0]['nonce']='foreign'
    assert driver.read('next')==expected


@pytest.mark.parametrize('change',['bad-hash','changed-ancestor','changed-row-column'])
def test_cached_lineage_rejects_current_ancestor_and_column_changes(activation, change):
    from dnlab_runtime.manifest import canonical
    driver, adapter, previous, current=complete_old(activation)
    driver.prepare_successor('next',current,predecessor_id=previous['id'])
    driver.read('next')
    with driver.journal.transaction():
        if change=='changed-row-column':
            driver.journal.db.execute("UPDATE libvirt_activation_successors SET boot_id=? WHERE id='next'",('foreign',))
        else:
            altered=deepcopy(previous);altered['additional_observation']='changed'
            sha=fingerprint(altered) if change=='changed-ancestor' else '0'*64
            driver.journal.db.execute('UPDATE libvirt_activation_intents SET payload=?,fingerprint=? WHERE id=?',
                (canonical(altered),sha,previous['id']))
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict):driver.read('next')
    assert driver.journal.db.total_changes==before and len(adapter.calls)==4
