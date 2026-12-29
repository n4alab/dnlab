"""Cross-backend admission must reserve the logical node before allocation."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import threading

import pytest

from dnlab_runtime.journal import Journal
from dnlab_runtime.manifest import Conflict
from dnlab_runtime.vm_definition import VMDefinitionDriver
from test_runtime import runtime, request, stop, run
from test_vm_definition import definition, template, instance
from test_vm_persistent_taps import persistent, persistent_case


def retained_tap_owners(current, template, instance):
    current.taps.prepare(current.operation,current.scope,current.requests);current.taps.apply(current.operation)
    other,_=unrelated_vm(current.definitions,template,instance)
    definition=(current.definitions,other,current.definitions.read(other['creator_operation_id'])['xml'],
                *current.original_definition[3:])
    foreign=persistent_case(definition)
    # Distinct namespaces may legitimately retain the same numerical ifindex.
    foreign.scope['inode']+=1;foreign.state['scope']=deepcopy(foreign.scope)
    foreign.taps.prepare(foreign.operation,foreign.scope,foreign.requests);foreign.taps.apply(foreign.operation)
    return foreign


def test_owner_read_authenticates_only_its_original_tap_claims(persistent,template,instance,monkeypatch):
    from dnlab_runtime import backend_reservations as ownership
    e=persistent;foreign=retained_tap_owners(e,template,instance)
    decoded=ownership.json.loads;reads=[]
    other_birth=foreign.taps.read(foreign.operation)['birth']
    def own(payload):
        value=decoded(payload);reads.append(value['birth']);assert value['birth']!=other_birth;return value
    monkeypatch.setattr(ownership.json,'loads',own)
    result=ownership.vm_reservations(e.definitions.journal,e.original_definition[1]['lab_id'],
        e.original_definition[1]['node_id'],domain_uuid=e.original_definition[1]['uuid'])
    assert reads and {row['table'] for row in result}=={'vm_definition_intents','vm_tap_intents'}


@pytest.mark.parametrize('fault',['missing','extra','orphan','namespace'])
def test_own_or_unattributable_tap_claim_conflicts_still_block_reads(persistent,fault):
    from dnlab_runtime.backend_reservations import vm_reservations
    from dnlab_runtime.manifest import canonical,fingerprint,RuntimeErrorBase
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    db=e.definitions.journal.db
    if fault=='missing':db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
    elif fault in ('extra','orphan'):
        db.execute('INSERT INTO vm_tap_ifindices VALUES(?,?,?)',(77777,e.operation if fault=='extra' else 'unattributable','extra-tap'))
    else:
        ready['context']={'boot_id':ready['context']['boot_id']}
        db.execute('UPDATE vm_tap_intents SET payload=?,fingerprint=? WHERE id=?',(canonical(ready),fingerprint(ready),e.operation))
    before=db.total_changes;birth=e.original_definition[1]
    with pytest.raises(RuntimeErrorBase):vm_reservations(e.definitions.journal,birth['lab_id'],birth['node_id'])
    assert db.total_changes==before


def test_new_index_allocation_still_authenticates_foreign_namespace_claims(persistent,template,instance):
    from dnlab_runtime.backend_reservations import verify_vm_tap_claims
    from dnlab_runtime.vm_taps import _claim_index
    from dnlab_runtime.manifest import canonical,fingerprint
    e=persistent;foreign=retained_tap_owners(e,template,instance)
    value=foreign.taps.read(foreign.operation);value['context']=deepcopy(e.scope)
    db=e.definitions.journal.db
    db.execute('UPDATE vm_tap_intents SET payload=?,fingerprint=? WHERE id=?',(canonical(value),fingerprint(value),foreign.operation))
    before=db.total_changes
    with pytest.raises(Conflict):verify_vm_tap_claims(e.definitions.journal)
    # Collision admission authenticates every owner of this actual index;
    # unrelated numerical indices are not prerequisites for a new claim.
    index=value['items'][0]['proof']['link']['ifindex']
    with pytest.raises(Conflict):_claim_index(e.definitions.journal,index,'new-owner','unused-tap',e.scope)
    assert db.total_changes==before


def test_new_index_claim_does_not_decode_unrelated_tap_history(persistent,template,instance,monkeypatch):
    from dnlab_runtime import backend_reservations as ownership
    from dnlab_runtime.vm_taps import _claim_index
    e=persistent;foreign=retained_tap_owners(e,template,instance)
    decoded=ownership.json.loads;reads=[]
    def own(payload):
        value=decoded(payload);reads.append(value['id'])
        assert value['id']!=foreign.operation,'new kernel index readmitted unrelated history'
        return value
    monkeypatch.setattr(ownership.json,'loads',own)
    class Rollback(Exception):pass
    before=[tuple(row) for row in e.definitions.journal.db.execute('SELECT * FROM vm_tap_ifindices')]
    with pytest.raises(Rollback):
        with e.definitions.journal.transaction():
            _claim_index(e.definitions.journal,99999,e.operation,'unused-tap',e.scope)
            assert reads==[e.operation]
            raise Rollback
    assert [tuple(row) for row in e.definitions.journal.db.execute('SELECT * FROM vm_tap_ifindices')]==before


def unrelated_vm(driver, template, instance):
    from dnlab_runtime.libvirt_xml import render_domain
    from dnlab_runtime.vm_template import template_digest
    value=deepcopy(instance)
    value['domain'].update(uuid='22345678-1234-4234-8234-123456789abc',lab_id='unrelated',
        node_id='unrelated-vd',name='dnlab-unrelated-vd',creator_operation_id='e'*32,nonce='f'*32)
    value['console_path']='/persist/unrelated/console.sock'
    value['overlays']={key:'/persist/unrelated/'+key+'.qcow2' for key in value['overlays']}
    for index,link in enumerate(value['interfaces'].values()):link['tap']='unrelated'+str(index)
    birth={key:value['domain'][key] for key in ('uuid','lab_id','node_id','host_id','generation','creator_operation_id','nonce')}
    birth['template_sha256']=template_digest(template)
    driver.prepare('unrelated-request',birth,render_domain(template,**value))
    return birth,value


def test_ordinary_owner_read_does_not_decode_unrelated_history(definition,template,instance,monkeypatch):
    from dnlab_runtime import backend_reservations as ownership
    driver,birth,_,_,_,_=definition;other,_=unrelated_vm(driver,template,instance)
    original=ownership.json.loads;reads=[]
    def decode(payload):
        value=original(payload);reads.append(value['birth'])
        assert value['birth']!=other, 'ordinary observation decoded unrelated VM history'
        return value
    monkeypatch.setattr(ownership.json,'loads',decode)
    rows=ownership.vm_reservations(driver.journal,birth['lab_id'],birth['node_id'],domain_uuid=birth['uuid'])
    assert reads==[birth] and [row['birth'] for row in rows]==[birth]


def test_unrelated_corrupt_owner_stays_reserved_without_blocking_own_observation(definition,template,instance):
    from dnlab_runtime.backend_reservations import vm_reservations
    driver,birth,_,_,_,_=definition;other,plan=unrelated_vm(driver,template,instance)
    driver.journal.db.execute('UPDATE vm_definition_intents SET fingerprint=? WHERE id=?',('bad',other['creator_operation_id']))
    assert [row['birth'] for row in vm_reservations(driver.journal,birth['lab_id'],birth['node_id'])]==[birth]
    with pytest.raises(Conflict,match='reservation requires qualified recovery'):
        vm_reservations(driver.journal,other['lab_id'],other['node_id'])
    native=request(lab_id='native-lab',node_id='native-node')
    native['spec']['endpoints'][0]['host_interface']=next(iter(plan['interfaces'].values()))['tap']
    with pytest.raises(Conflict,match='resource reserved'):driver.journal.submit(native)


def test_orphan_storage_still_holds_node_without_definition_index(definition,template):
    from test_vm_storage import make_storage
    from dnlab_runtime.backend_reservations import vm_reservations
    driver,birth,_,_,_,_=definition;make_storage(driver,birth,template)
    driver.journal.db.execute('DELETE FROM vm_definition_intents WHERE id=?',(birth['creator_operation_id'],))
    rows=vm_reservations(driver.journal,birth['lab_id'],birth['node_id'])
    assert [row['table'] for row in rows]==['vm_storage_intents']
    with pytest.raises(Conflict,match='reserved by VM'):driver.journal.submit(native_start())


def test_unattributable_child_payload_still_blocks_scope_without_mutation(definition,template,instance):
    from test_vm_storage import make_storage
    from dnlab_runtime.backend_reservations import vm_reservations
    driver,birth,_,_,_,_=definition;other,_=unrelated_vm(driver,template,instance)
    make_storage(driver,other,template)
    driver.journal.db.execute('UPDATE vm_storage_intents SET payload=? WHERE id=?',('{',other['creator_operation_id']))
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict,match='reservation requires qualified recovery'):
        vm_reservations(driver.journal,birth['lab_id'],birth['node_id'])
    assert driver.journal.db.total_changes==before


@pytest.mark.parametrize('fault',['payload_owner','indexed_owner','malformed'])
def test_scoped_read_cannot_hide_ownership_disagreement_or_unknown_payload(definition,template,instance,fault):
    import json
    from dnlab_runtime.backend_reservations import vm_reservations
    from dnlab_runtime.manifest import canonical,fingerprint
    driver,birth,_,_,_,_=definition;other,_=unrelated_vm(driver,template,instance)
    if fault=='indexed_owner':
        driver.journal.db.execute('UPDATE vm_definition_intents SET lab=?,node=? WHERE id=?',
            (birth['lab_id'],'changed-node',other['creator_operation_id']))
        lab,node=birth['lab_id'],'changed-node'
    else:
        row=driver.journal.db.execute('SELECT payload FROM vm_definition_intents WHERE id=?',(other['creator_operation_id'],)).fetchone()
        value=json.loads(row['payload'])
        if fault=='payload_owner':value['birth']=deepcopy(birth)
        else:value={}
        driver.journal.db.execute('UPDATE vm_definition_intents SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value),fingerprint(value),other['creator_operation_id']))
        lab,node=birth['lab_id'],birth['node_id']
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict,match='reservation requires qualified recovery'):vm_reservations(driver.journal,lab,node)
    assert driver.journal.db.total_changes==before


def native_start():
    value=request(lab_id='lab',node_id='vd')
    value['spec']['endpoints']=[]
    return value


def test_prepared_vm_intent_blocks_native_container_admission(definition):
    driver,_,_,state,_,_=definition
    with pytest.raises(Conflict):driver.journal.submit(native_start())
    assert ('define',) not in state['calls'] and state['domains']=={}


def test_pending_native_start_blocks_vm_intent_preparation(definition,tmp_path):
    original,birth,xml,state,_,_=definition
    journal=Journal(tmp_path/'other-journal')
    try:
        driver=VMDefinitionDriver(journal,original.connection,original.session,original.preflight,no_domain_code=42)
        journal.submit(native_start())
        with pytest.raises(Conflict):driver.prepare('vm-after-native',birth,xml)
        assert ('define',) not in state['calls'] and state['domains']=={}
    finally:journal.close()


def vm_driver(journal, original):
    return VMDefinitionDriver(journal,original.connection,original.session,original.preflight,no_domain_code=42)


def test_vm_reservation_blocks_native_plan_before_backend_reads(runtime,definition,monkeypatch):
    engine,journal,docker,linux=runtime
    original,birth,xml,_,_,_=definition
    driver=vm_driver(journal,original);driver.prepare('reserve-vm',birth,xml)
    before=journal.db.total_changes
    monkeypatch.setattr(engine.backend,'inspect',lambda *args:pytest.fail('plan reached container backend'))
    with pytest.raises(Conflict,match='reserved by VM'):engine.plan(native_start())
    assert journal.db.total_changes==before and docker.calls==linux.commands==[]


def test_plan_detects_vm_reservation_appearing_during_observation(runtime,definition,monkeypatch):
    engine,journal,docker,linux=runtime
    original,birth,xml,_,_,_=definition
    driver=vm_driver(journal,original);inspect=engine.backend.inspect;inserted=[]
    def observe(*args):
        result=inspect(*args)
        if not inserted:
            inserted.append(True);driver.prepare('reserve-during-plan',birth,xml)
        return result
    monkeypatch.setattr(engine.backend,'inspect',observe)
    with pytest.raises(Conflict,match='changed during read-only planning'):engine.plan(native_start())
    assert inserted==[True] and journal.pending()==[] and docker.calls==linux.commands==[]


def test_uncertain_vm_definition_holds_node_after_reopen(definition,monkeypatch):
    driver,birth,_,state,_,_=definition
    define=driver.connection.defineXMLFlags
    def crash(*args):
        define(*args)
        raise SystemExit('synthetic crash before acknowledgement')
    monkeypatch.setattr(driver.connection,'defineXMLFlags',crash)
    with pytest.raises(SystemExit):driver.apply(birth['creator_operation_id'])
    reopened=vm_driver(driver.journal,driver)
    assert reopened.read(birth['creator_operation_id'])['phase']=='define_requested'
    with pytest.raises(Conflict,match='reserved by VM'):driver.journal.submit(native_start())
    with pytest.raises(Conflict,match='not repeated'):reopened.apply(birth['creator_operation_id'])
    assert state['calls'].count(('define',))==1 and len(state['domains'])==1


@pytest.mark.parametrize('phase',['recovery_required','cancelled'])
def test_native_pending_cleanup_holds_node_even_with_terminal_status(definition,tmp_path,phase):
    original,birth,xml,state,_,_=definition
    journal=Journal(tmp_path/'pending-cleanup')
    try:
        driver=vm_driver(journal,original)
        operation=journal.submit(native_start())
        journal.phase(operation['id'],phase)
        before=journal.db.total_changes
        with pytest.raises(Conflict,match='cleanup is still pending'):driver.prepare('vm-after-failure',birth,xml)
        assert journal.db.total_changes==before and ('define',) not in state['calls']
    finally:journal.close()


def test_verified_native_stop_allows_explicit_vm_preparation(runtime,definition):
    engine,journal,docker,_=runtime
    original,birth,xml,state,_,_=definition
    driver=vm_driver(journal,original)
    assert run(engine,journal,native_start())['phase']=='completed'
    assert run(engine,journal,stop(lab_id='lab',node_id='vd'))['phase']=='completed'
    assert docker.containers=={}
    first=driver.prepare('explicit-vm-after-stop',birth,xml)
    before=journal.db.total_changes
    assert driver.prepare('explicit-vm-after-stop',birth,xml)==first
    assert journal.db.total_changes==before and ('define',) not in state['calls']


@pytest.mark.parametrize('other', [{'lab_id':'other-lab'},{'node_id':'other-node'}])
def test_other_logical_nodes_are_not_blocked(definition,other):
    driver,_,_,state,_,_=definition
    value=native_start();value.update(other)
    assert driver.journal.submit(value)['phase']=='queued'
    assert ('define',) not in state['calls']


def test_atomic_admission_on_two_journal_connections_has_one_winner(definition,tmp_path):
    original,birth,xml,state,_,_=definition
    left=Journal(tmp_path/'race');right=Journal(tmp_path/'race')
    try:
        driver=vm_driver(right,original);ready=threading.Barrier(2)
        def native():
            ready.wait(timeout=3)
            try:left.submit(native_start());return 'accepted'
            except Conflict:return 'refused'
        def vm():
            ready.wait(timeout=3)
            try:driver.prepare('race-vm',birth,xml);return 'accepted'
            except Conflict:return 'refused'
        with ThreadPoolExecutor(max_workers=2) as workers:
            first=workers.submit(native);second=workers.submit(vm)
            assert sorted([first.result(timeout=5),second.result(timeout=5)])==['accepted','refused']
        native_count=left.db.execute('SELECT count(*) FROM operations').fetchone()[0]
        vm_count=left.db.execute('SELECT count(*) FROM vm_definition_intents').fetchone()[0]
        assert native_count+vm_count==1 and state['domains']=={} and ('define',) not in state['calls']
    finally:left.close();right.close()


def test_preexisting_mixed_reservations_require_recovery_without_compensation(runtime,definition):
    engine,journal,docker,linux=runtime
    original,birth,_,state,_,_=definition
    operation=journal.submit(native_start())
    vm_driver(journal,original)
    # Reproduce state written by the previous admission bug, without using
    # the now-protected VM prepare path or allocating either workload.
    saved=original.journal.db.execute('SELECT * FROM vm_definition_intents').fetchone()
    journal.db.execute('INSERT INTO vm_definition_intents VALUES(?,?,?,?,?,?,?,?)',tuple(saved))
    vm_before=journal.db.execute('SELECT payload,fingerprint FROM vm_definition_intents').fetchone()
    assert engine.execute(operation['id'])['phase']=='recovery_required'
    assert engine.reconcile(operation['id'],force=True)['phase']=='recovery_required'
    assert journal.db.execute('SELECT payload,fingerprint FROM vm_definition_intents').fetchone()==vm_before
    assert docker.calls==linux.commands==[] and ('define',) not in state['calls']


def test_corrupt_vm_reservation_cannot_be_ignored_by_native_admission(definition):
    driver,_,_,state,_,_=definition
    driver.journal.db.execute("UPDATE vm_definition_intents SET payload='{}'")
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict,match='reservation requires qualified recovery'):
        driver.journal.submit(native_start())
    assert driver.journal.db.total_changes==before
    assert driver.journal.db.execute('SELECT count(*) FROM operations').fetchone()[0]==0
    assert state['domains']=={}
