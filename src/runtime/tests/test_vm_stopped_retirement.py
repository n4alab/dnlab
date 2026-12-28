"""Boot, exit and retirement composition; all host/SDK effects are inert."""
from copy import deepcopy

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_definition_retirement import StoppedDefinitionRetirement
from dnlab_runtime.vm_shutdown import stopped_proof
from test_vm_shutdown import shutdown, boot, pipeline, event_boot, creation, process, observer, definition, template, instance


@pytest.fixture
def stopped(shutdown):
    e = shutdown
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness'] = witness
        e.driver.prepare(e.operation,e.p.events.operation,witness)
        e.driver.apply(e.operation,witness)
    definitions = e.driver.definitions
    domain = e.p.events.state['domains'][e.running['birth']['uuid']]
    domain.autostart = lambda:0
    domain.hasManagedSaveImage = lambda flags:0
    domain.snapshotNum = lambda flags:0
    domain.checkpointCount = lambda:0
    e.control['undefines'] = 0
    def undefine(flags):
        assert flags == 0
        e.control['undefines'] += 1
        e.p.events.state['domains'].pop(e.running['birth']['uuid'])
        if e.control.get('lost_undefine'):raise OSError('lost undefine reply')
        return 0
    domain.undefineFlags = undefine
    e.retire = StoppedDefinitionRetirement(definitions)
    return e


def test_stopped_retirement_preserves_boot_exit_and_resources(stopped):
    e = stopped;definitions = e.driver.definitions
    reservations = [tuple(row) for row in definitions.journal.db.execute('SELECT * FROM resources ORDER BY key')]
    receipt = deepcopy(e.driver.read(e.operation))
    e.retire.prepare('retire-stopped',e.p.events.operation)
    result = e.retire.apply('retire-stopped')
    assert result['phase'] == 'retired' and result['proof']['never_started'] is False
    assert result['definition'] == e.running and result['shutdown'] == receipt
    current = definitions.read(e.p.events.operation)
    assert current['boot'] == e.running['boot']
    assert stopped_proof(definitions,current) == receipt['proof']
    assert e.storage.observe(e.p.events.operation)['phase'] == 'ready'
    assert e.taps.observe(e.p.events.operation)['phase'] == 'retained'
    assert e.retire.apply('retire-stopped') == result
    assert e.retire.prepare('retire-stopped',e.p.events.operation) == result
    assert e.control['undefines'] == 1 and e.control['calls'] == 1
    assert [tuple(row) for row in definitions.journal.db.execute('SELECT * FROM resources ORDER BY key')] == reservations


@pytest.mark.parametrize('session_change',[False,True])
def test_stopped_definition_has_local_admission_without_writer_census(stopped,monkeypatch,session_change):
    e=stopped;operation=e.p.events.operation;definitions=e.driver.definitions
    prepared=e.retire.prepare('retire-stopped',operation)
    census=e.storage.writers;observe=definitions.session.observe;changed=[]
    def forbidden(*args,**kwargs):pytest.fail('metadata undefine rebuilt global writer census')
    monkeypatch.setattr(census,'inventory',forbidden)
    monkeypatch.setattr(definitions,'_resources',forbidden)
    # An unrelated process does not own this inactive domain's metadata.
    # Disk/TAP removal retains its own separate writer exclusion.
    e.control['extra'].append(dict(pid=99999,uids=[1001]*4,gids=[1001]*4,groups=[]))
    def current():
        proof=deepcopy(observe())
        if changed and session_change:proof['daemon']['start_ticks']+=1
        return proof
    monkeypatch.setattr(definitions.session,'observe',current)
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    xml=domain.XMLDesc
    def during_read(flags):
        result=xml(flags);changed.append(True);return result
    monkeypatch.setattr(domain,'XMLDesc',during_read)
    before=definitions.journal.db.total_changes
    if session_change:
        with pytest.raises(RuntimeErrorBase):e.retire._domain(prepared)
        assert definitions.journal.db.total_changes==before and e.retire.read('retire-stopped')==prepared
        assert e.control['undefines']==0
        definitions.session.require_mutation()
        return
    undefine=domain.undefineFlags
    def checked(flags):
        definitions.session.require_mutation()
        assert census._layout is None
        return undefine(flags)
    monkeypatch.setattr(domain,'undefineFlags',checked)
    assert e.retire.apply('retire-stopped')['phase']=='retired'
    assert e.control['undefines']==1


def test_lost_undefine_reply_uses_original_exit_without_resend(stopped):
    e = stopped;e.control['lost_undefine'] = True
    e.retire.prepare('retire-stopped',e.p.events.operation)
    with pytest.raises(OSError,match='lost undefine'):e.retire.apply('retire-stopped')
    assert e.retire.read('retire-stopped')['phase'] == 'undefine_requested'
    result = e.retire.apply('retire-stopped')
    assert result['phase'] == 'retired' and result['call_ack'] is None
    assert e.control['undefines'] == 1


def test_absence_before_undefine_intent_is_not_adopted(stopped):
    e = stopped
    e.retire.prepare('retire-stopped',e.p.events.operation)
    e.p.events.state['domains'].clear()
    with pytest.raises(RuntimeErrorBase):e.retire.apply('retire-stopped')
    assert e.retire.read('retire-stopped')['phase'] == 'prepared'
    assert e.control['undefines'] == 0


def test_reappearing_retired_domain_blocks_writer_absence(stopped):
    e = stopped;domains = e.p.events.state['domains'];uuid = e.running['birth']['uuid']
    domain = domains[uuid]
    e.retire.prepare('retire-stopped',e.p.events.operation)
    e.retire.apply('retire-stopped');domains[uuid] = domain
    with pytest.raises(RuntimeErrorBase,match='reappeared'):
        stopped_proof(e.driver.definitions,e.driver.definitions.read(e.p.events.operation))
    assert e.control['undefines'] == 1


@pytest.mark.parametrize('fault',[None,'inactive-domain','foreign-process','retired-process','receipt','receipt-at-end'])
def test_unrelated_terminal_history_does_not_repeat_domain_absence(stopped,template,instance,monkeypatch,fault):
    from dnlab_runtime.libvirt_xml import render_domain
    from dnlab_runtime.vm_template import template_digest
    e=stopped;definitions=e.driver.definitions;journal=definitions.journal
    old=deepcopy(e.running['birth']);domain=e.p.events.state['domains'][old['uuid']]
    e.retire.prepare('retire-stopped',e.p.events.operation);e.retire.apply('retire-stopped')
    instance=deepcopy(instance)
    instance['domain'].update(name='dnlab-new-vd',uuid='22345678-1234-4234-8234-123456789abc',
        lab_id='new-lab',creator_operation_id='a'*32,nonce='b'*32)
    instance['overlays']={key:'/persist/new/'+key+'.qcow2' for key in instance['overlays']}
    instance['console_path']='/run/dnlab/new/console.sock'
    for index,item in enumerate(instance['interfaces'].values()):item['tap']='new-tap'+str(index)
    birth={key:instance['domain'][key] for key in old if key!='template_sha256'}
    birth['template_sha256']=template_digest(template)
    current=definitions.prepare('new-define',birth,render_domain(template,**instance))
    census=e.storage.writers;calls=[];reads=[];lookup=definitions.connection.lookupByUUIDString;read=definitions.read
    def definition_read(operation):reads.append(operation);return read(operation)
    monkeypatch.setattr(definitions,'read',definition_read)
    def observe(uuid):calls.append(uuid);return lookup(uuid)
    monkeypatch.setattr(definitions.connection,'lookupByUUIDString',observe)
    def changed_receipt():
        value=e.retire.read('retire-stopped');value['proof']['domain_absent_verified']=False
        with journal.transaction():e.retire._save(value)
    if fault=='inactive-domain':e.p.events.state['domains'][old['uuid']]=domain
    if fault=='foreign-process':e.control['extra']=[dict(pid=60000,uids=[1001]*4,gids=[1001]*4,groups=[])]
    if fault=='retired-process':e.control['extra']=[dict(pid=e.running['boot']['process_record']['process']['pid'],uids=[1001]*4,gids=[1001]*4,groups=[])]
    if fault=='receipt':changed_receipt()
    if fault=='receipt-at-end':
        inventory=census.inventory;observations=[]
        def altered():
            observations.append(True)
            if len(observations)==2:changed_receipt()
            return inventory()
        census.inventory=altered
    source=dict(id=birth['creator_operation_id'],birth=birth,definition_sha256=current['request_fingerprint'])
    reads.clear()
    if fault is None:
        queries=[];journal.db.set_trace_callback(queries.append)
        try:
            assert set(census._definitions(birth['creator_operation_id']))=={birth['creator_operation_id']}
        finally:journal.db.set_trace_callback(None)
        query=next(sql for sql in queries if sql.startswith('SELECT id FROM vm_definition_intents WHERE id='))
        plan=[row[3] for row in journal.db.execute('EXPLAIN QUERY PLAN '+query)]
        assert any('vm_definition_live_ids' in step for step in plan)
        assert not any(step.startswith('SCAN vm_definition_intents') and 'vm_definition_live_ids' not in step for step in plan)
        reads.clear()
    if fault in ('foreign-process','retired-process','receipt-at-end'):
        with pytest.raises(RuntimeErrorBase):census(source)
    else:assert census(source)==[]
    assert old['creator_operation_id'] not in reads
    if fault=='receipt':
        # The ignored history is not trusted as evidence. When its own owner
        # requests admission, complete terminal authentication still fails.
        with pytest.raises(RuntimeErrorBase):
            census(dict(id=old['creator_operation_id'],birth=old,
                definition_sha256=read(old['creator_operation_id'])['request_fingerprint']))
    assert old['uuid'] not in calls
    assert e.control['calls']==e.control['undefines']==1


@pytest.mark.parametrize('fault',[None,'uuid','name','shutdown','retirement','foreign-process','reappears-at-end','unqualified-current-session'])
def test_current_census_reuses_completed_previous_boot_retirement(stopped,monkeypatch,fault):
    e=stopped;definitions=e.driver.definitions;journal=definitions.journal
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    e.retire.prepare('retire-stopped',e.p.events.operation)
    e.retire.apply('retire-stopped')
    current=definitions.read(e.p.events.operation);census=e.storage.writers
    # The caller's current session is independently qualified. Keep the genuine
    # boot/exit/retirement records unchanged as previous-boot historical data.
    session=deepcopy(definitions.session.proof());session['daemon']['boot_id']='next-host-boot'
    monkeypatch.setattr(definitions,'_session',lambda value:deepcopy(session))
    monkeypatch.setattr(definitions.session,'proof',lambda:deepcopy(session))
    services=deepcopy(census.services)
    for service in services.values():service['boot_id']=session['daemon']['boot_id']
    from dnlab_runtime.vm_writer_census import SessionWriterCensus
    census=SessionWriterCensus(definitions,inventory=census.inventory,services=services,
        observe_services=lambda:deepcopy(services),observer=census.observer)
    if fault=='unqualified-current-session':
        unqualified=deepcopy(session);unqualified['daemon']['boot_id']='unqualified-boot'
        monkeypatch.setattr(definitions,'_session',lambda value:deepcopy(unqualified))
    if fault=='uuid':e.p.events.state['domains'][current['birth']['uuid']]=domain
    if fault=='name':monkeypatch.setattr(definitions.connection,'lookupByName',lambda name:domain)
    if fault=='shutdown':
        value=e.driver.read(e.operation);value['phase']='requested'
        with journal.transaction():e.driver._write(value)
    if fault=='retirement':
        value=e.retire.read('retire-stopped');value['phase']='undefine_requested'
        with journal.transaction():e.retire._save(value)
    if fault=='foreign-process':
        e.control['extra']=[dict(pid=60000,uids=[1001]*4,gids=[1001]*4,groups=[])]
    if fault=='reappears-at-end':
        original=census.inventory;calls=[]
        def inventory():
            calls.append(True)
            if len(calls)==2:e.p.events.state['domains'][current['birth']['uuid']]=domain
            return original()
        census.inventory=inventory
    source=dict(id=e.p.events.operation,birth=current['birth'],definition_sha256=current['request_fingerprint'])
    before=journal.db.total_changes
    if fault:
        reason={'uuid':'UUID or name is occupied','name':'UUID or name is occupied',
            'shutdown':'unexpected early VM shutdown completion',
            'retirement':'unexpected early definition absence receipt',
            'foreign-process':'unqualified process','reappears-at-end':'UUID or name is occupied',
                'unqualified-current-session':'original libvirt session generation changed'}
        with pytest.raises(RuntimeErrorBase,match=reason[fault]):census(source)
    else:assert census(source)==[]
    assert journal.db.total_changes==before and definitions.read(e.p.events.operation)==current
    assert e.control['calls']==e.control['undefines']==1


@pytest.mark.parametrize('fault',['shutdown','boot'])
def test_changed_original_history_prevents_undefine(stopped,fault):
    e = stopped;definitions = e.driver.definitions
    e.retire.prepare('retire-stopped',e.p.events.operation)
    if fault == 'shutdown':
        value = e.driver.read(e.operation);value['error_type'] = 'changed'
        with definitions.journal.transaction():e.driver._write(value)
    else:
        value = definitions.read(e.p.events.operation);value['boot']['source_id'] = 'other'
        with definitions.journal.transaction():definitions._save(e.p.events.operation,value)
    with pytest.raises(RuntimeErrorBase):e.retire.apply('retire-stopped')
    assert e.control['undefines'] == 0


@pytest.mark.parametrize('fault',['writer','overlay'])
def test_external_resource_change_does_not_block_metadata_or_authorize_disk_cleanup(stopped,fault):
    e=stopped
    e.retire.prepare('retire-stopped',e.p.events.operation)
    if fault=='writer':e.control['extra']=[dict(pid=60000,uids=[1001]*4,gids=[1001]*4,groups=[])]
    else:next(iter(e.files['files'].values()))['identity']['inode']+=1
    files=deepcopy(e.files['files'])
    result=e.retire.apply('retire-stopped')
    assert result['phase']=='retired' and result['proof']['domain_absent_verified']
    assert e.files['files']==files and e.control['undefines']==1
    if fault=='overlay':
        with pytest.raises(RuntimeErrorBase):e.storage.observe(e.p.events.operation)
    else:
        # An unrelated process is not this reserved disk's writer. Readonly
        # observation grants no disk deletion capability; the distinct storage
        # retirement still owns inode checks and native image exclusion.
        before=e.storage.journal.db.total_changes
        assert e.storage.observe(e.p.events.operation)['phase']=='ready'
        assert e.storage.journal.db.total_changes==before and e.files['files']==files


def test_resource_change_after_undefine_does_not_authorize_storage_cleanup(stopped,monkeypatch):
    e=stopped;domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    e.retire.prepare('retire-stopped',e.p.events.operation);undefine=domain.undefineFlags
    def remove(flags):
        result=undefine(flags)
        next(iter(e.files['files'].values()))['identity']['inode']+=1
        return result
    monkeypatch.setattr(domain,'undefineFlags',remove)
    result=e.retire.apply('retire-stopped')
    assert result['phase']=='retired' and result['proof']['domain_absent_verified']
    with pytest.raises(RuntimeErrorBase):e.storage.observe(e.p.events.operation)
    assert e.control['undefines']==1 and e.files['files']


def test_changed_lineage_after_undefine_preserves_pending_without_resend(stopped,monkeypatch):
    e=stopped;definitions=e.driver.definitions
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    e.retire.prepare('retire-stopped',e.p.events.operation);undefine=domain.undefineFlags
    def remove(flags):
        result=undefine(flags);value=definitions.read(e.p.events.operation);value['diagnostic']='changed'
        with definitions.journal.transaction():definitions._save(e.p.events.operation,value)
        return result
    monkeypatch.setattr(domain,'undefineFlags',remove)
    with pytest.raises(RuntimeErrorBase):
        e.retire.apply('retire-stopped')
    assert e.retire.read('retire-stopped')['phase']=='undefine_requested' and e.control['undefines']==1
