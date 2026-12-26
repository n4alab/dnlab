"""Interrupted first-start retirement after a boot change; all host effects fake."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_boot import VMBootDriver
from dnlab_runtime.vm_definition_retirement import HostEndedDefinitionRetirement
from test_vm_definition import definition as original_definition, template, instance
from test_vm_definition_retirement import retirement
from test_vm_persistent_taps import persistent_case

OLD='12345678-1234-4234-8234-123456789abc'
NEW='00000000-0000-4000-8000-000000000002'


@pytest.fixture
def definition(template,instance,tmp_path):
    yield from original_definition.__wrapped__(template,instance,tmp_path,SimpleNamespace(param=OLD))


@pytest.fixture
def ended(definition):
    taps=persistent_case(definition)
    taps.taps.prepare(taps.operation,taps.scope,taps.requests);ready=taps.taps.apply(taps.operation)
    _,definitions,birth,state,domain,original=retirement.__wrapped__(definition)
    previous=definitions.session.proof();value=deepcopy(original);value['boot']=VMBootDriver._new_boot(value)
    value['boot'].update(phase='start_requested',recovery_required=True,error_type='TemplateError',
        source_ack=dict(source_id=value['boot']['source_id'],collector_id='e'*32,
                        request_fingerprint=value['request_fingerprint'],birth_sha256=fingerprint(birth),ready=True))
    with definitions.journal.transaction():definitions._save(taps.operation,value)
    current=deepcopy(previous);current['daemon'].update(boot_id=NEW,pid=777,start_ticks=888)
    current['socket']['inode']+=100;current['directories']['runtime']['inode']+=100
    definitions.session.observe=lambda:deepcopy(current)
    context=dict(host_id=birth['host_id'],boot_id=NEW,namespaces={
        name:dict(device=4,inode=(22345 if name=='net' else i+100))
        for i,name in enumerate(('pid','mnt','net','user'))})
    taps.state['scope']=dict(boot_id=NEW,**context['namespaces']['net'])
    driver=HostEndedDefinitionRetirement(definitions,previous_session=previous,context=context,
        read_context=lambda:deepcopy(context))
    return SimpleNamespace(driver=driver,definitions=definitions,operation=taps.operation,original=value,
        previous=previous,current=current,context=context,state=state,domain=domain,taps=taps,ready=ready)


def test_original_host_ended_start_retires_without_fabricated_guest_shutdown(ended):
    e=ended;db=e.definitions.journal.db;claims=[tuple(r) for r in db.execute('SELECT * FROM resources ORDER BY key')]
    prepared=e.driver.prepare('postboot-retire',e.operation)
    assert prepared['definition']==e.original and prepared['host_ended']['guest_shutdown_verified'] is False
    result=e.driver.apply('postboot-retire')
    assert result['phase']=='retired' and result['proof']['host_boot_ended'] is True
    assert result['proof']['never_started'] is False and result['proof']['guest_shutdown_verified'] is False
    assert 'shutdown' not in result and e.driver.apply('postboot-retire')==result
    assert e.state['calls'].count(('undefine',))==1
    assert [tuple(r) for r in db.execute('SELECT * FROM resources ORDER BY key')]==claims


@pytest.mark.parametrize('fault',['active','save','source','incomplete-source','same-boot','context','session','xml'])
def test_ended_boot_conflicts_preserve_original_resources(ended,fault):
    e=ended
    if fault=='active':e.domain.active=1
    elif fault=='save':e.state['save']=1
    elif fault in ('source','incomplete-source'):
        v=e.definitions.read(e.operation)
        if fault=='source':v['boot']['source_ack']['birth_sha256']='0'*64
        else:v['boot']['source_ack'].pop('collector_id')
        with e.definitions.journal.transaction():e.definitions._save(e.operation,v)
    elif fault=='same-boot':e.context['boot_id']=OLD
    elif fault=='context':e.context['namespaces']['net']['inode']+=1
    elif fault=='session':e.current['daemon']['start_ticks']+=1
    else:e.domain.xml=e.domain.xml.replace('</domain>','<description>foreign</description></domain>')
    before=e.definitions.journal.db.total_changes
    with pytest.raises(RuntimeErrorBase):e.driver.prepare('postboot-retire',e.operation)
    assert e.definitions.journal.db.total_changes==before and ('undefine',) not in e.state['calls']
    assert e.operation==e.taps.taps.read(e.operation)['id']


def test_old_tap_claim_retirement_preserves_new_boot_links_even_with_same_names(ended,monkeypatch):
    e=ended;e.driver.prepare('postboot-retire',e.operation);receipt=e.driver.apply('postboot-retire')
    current={name:dict(new_boot=True,ifindex=row['link']['ifindex']) for name,row in e.taps.state['links'].items()}
    e.taps.state['links']=deepcopy(current)
    def forbidden(*args,**kwargs):pytest.fail('old-boot claim retirement touched a current kernel interface')
    for name in ('observe','delete','absent'):monkeypatch.setattr(e.taps.kernel,name,forbidden)
    result=e.taps.taps.retire(e.operation,e.driver,'postboot-retire')
    assert result['phase']=='removed' and result['context']==e.ready['context']
    assert result['host_ended']['retirement_sha256']==fingerprint(receipt)
    assert all(item['phase']=='removed' for item in result['items'])
    assert e.taps.state['links']==current and e.taps.state['deletes']==0
    assert e.definitions.journal.db.execute('SELECT count(*) FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,)).fetchone()[0]==0
    assert e.taps.taps.retire(e.operation,e.driver,'postboot-retire')==result


def test_lost_undefine_reply_recovers_absence_without_second_mutation(ended):
    e=ended;e.driver.prepare('postboot-retire',e.operation);e.state['lost_undefine']=True
    with pytest.raises(OSError):e.driver.apply('postboot-retire')
    assert e.driver.read('postboot-retire')['phase']=='undefine_requested'
    result=e.driver.apply('postboot-retire')
    assert result['phase']=='retired' and result['call_ack'] is None
    assert e.state['calls'].count(('undefine',))==1


def test_invalid_saved_current_session_binding_is_rejected_on_read(ended):
    e=ended;value=e.driver.prepare('postboot-retire',e.operation)
    value['host_ended']['session_sha256']='invalid'
    with e.definitions.journal.transaction():e.driver._save(value)
    with pytest.raises(RuntimeErrorBase):e.driver.read('postboot-retire')
    assert ('undefine',) not in e.state['calls']


def test_missing_original_tap_claim_blocks_metadata_retirement(ended):
    e=ended;e.driver.prepare('postboot-retire',e.operation);e.driver.apply('postboot-retire')
    db=e.definitions.journal.db
    with e.definitions.journal.transaction():db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
    before=db.total_changes;links=deepcopy(e.taps.state['links'])
    with pytest.raises(RuntimeErrorBase):e.taps.taps.retire(e.operation,e.driver,'postboot-retire')
    assert db.total_changes==before and e.taps.state['links']==links
    assert e.taps.taps.read(e.operation)==e.ready and e.taps.state['deletes']==0
