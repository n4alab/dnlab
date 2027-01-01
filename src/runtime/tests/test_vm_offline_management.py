"""VM offline fences retain stopped resources and require full retirement to close."""
from copy import deepcopy

import pytest

from dnlab_runtime.backend import Backend
from dnlab_runtime.engine import Engine
from dnlab_runtime.manifest import Conflict,RuntimeErrorBase,canonical,fingerprint
from dnlab_runtime import management_barrier,lab_closure
from fakes import FakeDocker,FakeLinux
from test_vm_application_lifecycle import (application,shutdown,pipeline,event_boot,creation,process,observer,boot,definition,template,instance)


def engine(e):return Engine(e.journal,Backend(FakeDocker(),FakeLinux()),vm_application=e.app)
def stop(e):
    op=e.journal.submit(e.request)
    assert e.app.execute(op['id'])['phase']=='completed'


def test_native_empty_closure_after_prebirth_cancellation_still_rejects_orphan_claims(tmp_path,template):
    from dnlab_runtime.journal import Journal
    from dnlab_runtime.vm_application import VMApplication
    from test_vm_application import request
    journal=Journal(tmp_path/'empty-cancel-journal')
    try:
        app=VMApplication(journal,resolve_template=lambda sha:deepcopy(template),
            prepare_start=lambda *a:pytest.fail('cancelled birth must not allocate'),observe=lambda *a:None)
        local=Engine(journal,Backend(FakeDocker(),FakeLinux()),vm_application=app)
        operation=journal.submit(request(template));journal.cancel(operation['id'])
        assert app.execute(operation['id'])['phase']=='cancelled'
        journal.db.execute('INSERT INTO resources VALUES(?,?,?,?)',('orphan','lab','foreign','f'*32))
        raw=dict(closure_id='a'*32,generation=1,stops=[])
        with pytest.raises(Conflict,match='orphan'):lab_closure.control(local,'lab','close',raw)
        assert lab_closure.get(journal,'lab') is None
        journal.db.execute("DELETE FROM resources WHERE key='orphan'")
        assert lab_closure.control(local,'lab','close',raw)['phase']=='closing'
        assert lab_closure.control(local,'lab','finish',{k:v for k,v in raw.items() if k!='stops'})['phase']=='closed'
    finally:journal.close()


def test_offline_barrier_preserves_stopped_vm_resources_and_rejects_complete_cleanup(application):
    e=application;local=engine(e);lab=e.birth['lab_id']
    with pytest.raises(Conflict,match='verified stopped'):e.app.offline(lab)
    stop(e)
    resources=[tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]
    definition=e.native.driver.definitions.read(e.birth['creator_operation_id'])
    disks=deepcopy(e.native.files);taps=e.native.taps.read(e.birth['creator_operation_id'])
    intent=dict(barrier_id='a'*32,generation=1,plan_fingerprint='b'*64)
    planned=management_barrier.control(local,lab,'plan',intent)
    bound={**intent,'workload_fingerprint':planned['workload_fingerprint']}
    assert management_barrier.control(local,lab,'acquire',bound)['phase']=='held'
    assert management_barrier.control(local,lab,'activate',bound)['phase']=='applying'
    assert management_barrier.control(local,lab,'release',{**bound,'readiness_fingerprint':'c'*64})['phase']=='released'
    assert [tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]==resources
    assert e.native.driver.definitions.read(e.birth['creator_operation_id'])==definition
    assert e.native.files==disks and e.native.taps.read(e.birth['creator_operation_id'])==taps
    with pytest.raises(Conflict,match='verified stopped'):lab_closure.clean(local,lab)


@pytest.mark.parametrize('fault',['pending','orphan','spec','writer'])
def test_offline_vm_refuses_uncertain_or_unowned_state_before_fence(application,monkeypatch,fault):
    e=application;local=engine(e);lab=e.birth['lab_id'];stop(e)
    if fault=='pending':e.journal.submit({**e.request,'action':'remove','request_id':'remove','expected_revision':2})
    elif fault=='orphan':e.journal.db.execute('INSERT INTO resources VALUES(?,?,?,?)',('orphan',lab,'foreign','f'*32))
    elif fault=='spec':
        value=e.journal.node(lab,e.birth['node_id'])['spec'];value['interfaces'][value['management_port']]['mac']='02:ff:ff:ff:ff:ff'
        e.journal.db.execute('UPDATE nodes SET spec=? WHERE lab=?',(canonical(value),lab))
    else:
        def uncertain(*args):raise Conflict('uncertain original writer')
        monkeypatch.setattr(e.app,'observe',uncertain)
    before=e.journal.db.total_changes
    with pytest.raises(RuntimeErrorBase):management_barrier.control(local,lab,'plan',dict(barrier_id='a'*32,generation=1,plan_fingerprint='b'*64))
    assert e.journal.db.total_changes==before and management_barrier.get(e.journal,lab) is None


def test_offline_scope_does_not_read_another_labs_guest_or_history(application,monkeypatch):
    e=application
    def forbidden(*args):pytest.fail('unrelated VM requalification')
    monkeypatch.setattr(e.app,'observe',forbidden)
    assert e.app.offline('another-lab')=={}


def test_closing_fence_permits_only_original_vm_shutdown_child(application):
    e=application;local=engine(e);lab=e.birth['lab_id'];definitions=e.native.driver.definitions
    remove={**deepcopy(e.request),'action':'remove','request_id':'remove','expected_revision':2}
    request=dict(closure_id='a'*32,generation=1,stops=[e.request,remove])
    assert lab_closure.control(local,lab,'close',request)['phase']=='closing'
    assert lab_closure.control(local,lab,'close',request)['phase']=='closing'
    before=e.journal.db.total_changes
    with pytest.raises(Conflict):definitions._fence(definitions.read(e.birth['creator_operation_id']))
    assert e.journal.db.total_changes==before
    original=e.app.stop
    def child(operation,request):
        with definitions.teardown(operation):return original(operation,request)
    e.app.stop=child
    stop(e)
    assert e.state['calls']==1
    with pytest.raises(Conflict):lab_closure.control(local,lab,'finish',dict(closure_id='a'*32,generation=1))
    assert lab_closure.get(e.journal,lab)['phase']=='closing'
    with pytest.raises(Conflict):definitions._fence(definitions.read(e.birth['creator_operation_id']))


def test_vm_closure_requires_removal_after_ordinary_stop(application):
    e=application;local=engine(e)
    with pytest.raises(Conflict,match='teardown sequence'):
        lab_closure.control(local,e.birth['lab_id'],'close',dict(closure_id='a'*32,generation=1,stops=[e.request]))
    assert lab_closure.get(e.journal,e.birth['lab_id']) is None


def test_empty_vm_lab_closes_without_fabricated_workload_or_exit(application):
    e=application;local=engine(e)
    request=dict(closure_id='a'*32,generation=1,stops=[])
    assert lab_closure.control(local,'empty','close',request)['phase']=='closing'
    assert lab_closure.control(local,'empty','finish',dict(closure_id='a'*32,generation=1))['phase']=='closed'


def test_teardown_delegation_is_request_local_and_does_not_authorize_another_vm(application):
    from concurrent.futures import ThreadPoolExecutor
    e=application;local=engine(e);lab=e.birth['lab_id'];definitions=e.native.driver.definitions
    remove={**deepcopy(e.request),'action':'remove','request_id':'remove','expected_revision':2}
    lab_closure.control(local,lab,'close',dict(closure_id='a'*32,generation=1,stops=[e.request,remove]))
    op=e.journal.submit(e.request);e.journal.phase(op['id'],'applying');value=definitions.read(e.birth['creator_operation_id'])
    with definitions.teardown(op['id']):
        definitions._fence(value)
        changed=deepcopy(value);changed['birth']['node_id']='other'
        with pytest.raises(Conflict):definitions._fence(changed)
        def outside():
            with pytest.raises(Conflict):definitions._fence(value)
        with ThreadPoolExecutor(max_workers=1) as worker:worker.submit(outside).result(timeout=5)
    with pytest.raises(Conflict):definitions._fence(value)
