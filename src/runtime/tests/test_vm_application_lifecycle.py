"""Application stop publication over real shutdown controllers and inert host IO.

Seed a prior committed initial receipt, rather than replay P4 boot/console
qualification. Only the newly connected application/lifecycle boundary is tested.
"""
from contextlib import ExitStack
from copy import deepcopy
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.backend_reservations import available
from dnlab_runtime.libvirt_xml import OWNER_NS
from dnlab_runtime.manifest import RuntimeErrorBase, canonical, fingerprint
from dnlab_runtime.vm_application import VMApplication
from dnlab_runtime.vm_initial_start import VMInitialStart
from test_vm_application import request as vm_request
from test_vm_shutdown import shutdown, pipeline, event_boot, creation, process, observer, boot, definition, template, instance


@pytest.fixture
def application(shutdown,template,monkeypatch):
    e=shutdown;original=e.running;birth=original['birth'];creator=birth['creator_operation_id']
    journal=e.driver.journal;root=ET.fromstring(original['xml'])
    raw=vm_request(template,lab=birth['lab_id'],node=birth['node_id'],key=original['request_id'])
    raw['spec']['management_port']=root.find('metadata/{'+OWNER_NS+'}owner').get('management_port')
    for nic,actual in zip(template['hardware']['nics'],root.findall('devices/interface')):
        raw['spec']['interfaces'][nic['id']]=dict(mac=actual.find('mac').get('address'),
            mtu=int(actual.find('mtu').get('size')),link_state=actual.find('link').get('state'))
    receipt=dict(birth=deepcopy(birth),definition_sha256=original['request_fingerprint'],
        reference=deepcopy(original['boot']['reference']),
        process_record_sha256=fingerprint(original['boot']['process_record']),
        resource_sha256=fingerprint(e.storage.read(creator)),console_endpoint_sha256='f'*64)
    taps=e.taps.read(creator)
    prior=dict(id=creator,birth=deepcopy(birth),definition_sha256=original['request_fingerprint'],
        template=deepcopy(template),bundle_root='/templates/synthetic',tap_context=taps['context'],
        tap_requests=[deepcopy(item['spec']['tap']) for item in taps['items']],
        phase='running',last_step='running',error_type='',receipt=receipt)
    journal.db.execute('CREATE TABLE vm_initial_starts(id TEXT PRIMARY KEY,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
    journal.db.execute('INSERT INTO vm_initial_starts VALUES(?,?,?)',(creator,canonical(prior),fingerprint(prior)))
    reader=VMInitialStart.__new__(VMInitialStart);reader.journal=journal
    assert reader.read(creator)==prior
    journal.db.execute('INSERT INTO operations(id,lab,node,request_id,payload,hash,phase) VALUES(?,?,?,?,?,?,?)',
        (creator,birth['lab_id'],birth['node_id'],raw['request_id'],canonical(raw),fingerprint(raw),'applying'))
    journal.finish(creator,raw['spec'],'running',vm_completion=prior)
    state=dict(calls=0,fault=None)
    with ExitStack() as stack:
        def stop(operation,request):
            witness=stack.enter_context(e.process.exit_witness(birth));e.control['witness']=witness
            domain=e.p.events.state['domains'][birth['uuid']]
            def request_shutdown(self,flags):
                assert flags==1 and e.driver.read(operation)['phase']=='requested'
                state['calls']+=1;e.finish()
                if state['fault']=='lost':raise OSError('synthetic shutdown response lost')
                if state['fault']=='cancel':journal.cancel(operation)
                return 0
            monkeypatch.setattr(type(domain),'shutdownFlags',request_shutdown)
            e.driver.prepare(operation,creator,witness)
            result=e.driver.apply(operation,witness)
            if state['fault']=='binding':
                result=deepcopy(result);result['birth']['uuid']='87654321-1234-4234-8234-123456789abc'
            return result
        app=VMApplication(journal,resolve_template=lambda sha:deepcopy(template),
            prepare_start=lambda *args:pytest.fail('must not replay initial start'),
            observe=lambda op,r:dict(domain_uuid=birth['uuid'],state='stopped',process_record_sha256=receipt['process_record_sha256']),
            stop=stop,remove=lambda *args:pytest.fail('remove requires its own qualified completion'))
        binding=journal.get(creator)['vm_binding']
        request={**deepcopy(raw),'action':'stop','request_id':'application-stop','expected_revision':1,'binding':binding}
        yield SimpleNamespace(app=app,request=request,journal=journal,native=e,birth=birth,state=state)


def test_ordinary_application_stop_keeps_original_disks_taps_and_binding(application):
    e=application;before=[tuple(row) for row in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]
    accepted=e.journal.submit(e.request)
    assert available(e.journal,e.birth['lab_id'],e.birth['node_id'],'libvirt',vm_birth=e.birth)
    result=e.app.execute(accepted['id'])
    assert result['phase']=='completed',result
    assert result['vm_binding']==e.request['binding'] and result['id']!=result['vm_binding']['creator_operation_id']
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['state']=='stopped'
    assert [tuple(row) for row in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]==before
    assert e.app.execute(accepted['id'])['phase']=='completed' and e.state['calls']==1
    assert e.app.plan(e.request)['operation']['id']==accepted['id']
    remove={**deepcopy(e.request),'request_id':'application-remove','action':'remove','expected_revision':2}
    assert e.app.plan(remove)['mutations_performed'] is False
    assert e.journal.submit(remove)['phase']=='queued'


@pytest.mark.parametrize('fault',['binding','lost'])
def test_uncertain_or_foreign_completion_keeps_original_node_and_never_resends(application,fault):
    e=application;e.state['fault']=fault
    accepted=e.journal.submit(e.request);result=e.app.execute(accepted['id'])
    assert result['phase']=='recovery_required'
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['state']=='running'
    assert e.app.execute(accepted['id'])['phase']=='recovery_required' and e.state['calls']==1


def test_cancellation_after_verified_shutdown_publishes_actual_stopped_state(application):
    e=application;e.state['fault']='cancel'
    accepted=e.journal.submit(e.request);result=e.app.execute(accepted['id'])
    assert result['phase']=='completed' and result['cancel_requested'] is True
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['state']=='stopped'


@pytest.mark.parametrize('lost',[False,True])
def test_native_factory_routes_original_witness_and_shutdown_controller(application,monkeypatch,lost):
    from dnlab_runtime.vm_application_host import NativeVMStartFactory
    e=application;factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    factory.journal=e.journal;factory.definitions=e.native.driver.definitions
    creator=e.birth['creator_operation_id']
    factory.controllers={creator:SimpleNamespace(boot=lambda op:e.native.p.driver,
                                               storage=lambda op:e.native.storage)}
    policy=dict(method='acpi',template_sha256=e.birth['template_sha256'],qualified=True,qualification_sha256='a'*64)
    factory.shutdown_policies={e.birth['template_sha256']:policy}
    factory.shutdown_sha256=fingerprint(factory.shutdown_policies)
    factory.stops={};factory.witnesses=ExitStack();factory.processes={};factory.observers={}
    accepted=e.journal.submit(e.request)
    domain=e.native.p.events.state['domains'][e.birth['uuid']]
    def request_shutdown(self,flags):
        attempt=factory.stops[accepted['id']]
        assert flags==1 and attempt.driver.read(accepted['id'])['phase']=='requested'
        e.native.control['witness']=attempt.witness;e.state['calls']+=1;e.native.finish()
        if lost:raise OSError('synthetic native reply lost')
        return 0
    monkeypatch.setattr(type(domain),'shutdownFlags',request_shutdown)
    e.app.stop=factory.stop
    try:
        result=e.app.execute(accepted['id'])
        if lost:
            assert result['phase']=='recovery_required'
            before=e.journal.db.total_changes
            with pytest.raises(RuntimeErrorBase,match='forced termination'):
                e.journal.queue_recovery(accepted['id'],force=True)
            assert e.journal.db.total_changes==before
            e.journal.queue_recovery(accepted['id'])
            result=e.app.execute(accepted['id'])
        assert result['phase']=='completed',result
        assert result['vm_binding']==e.request['binding'] and e.state['calls']==1
    finally:factory.close()


@pytest.mark.parametrize('field,value',[('domain_uuid','87654321-1234-4234-8234-123456789abc'),('generation',2),('journal_id','e'*32)])
def test_foreign_vm_binding_is_rejected_before_native_action(application,field,value):
    e=application;raw=deepcopy(e.request);raw['binding'][field]=value
    before=e.journal.db.total_changes
    with pytest.raises(RuntimeErrorBase):e.journal.submit(raw)
    assert e.journal.db.total_changes==before and e.state['calls']==0


def test_http_stop_uses_native_controller_without_container_link_or_docker_calls(application,tmp_path):
    import threading,time
    from dnlab_runtime.backend import Backend
    from dnlab_runtime.engine import Engine
    from dnlab_runtime.transport import Client,Server
    from fakes import FakeDocker,FakeLinux
    e=application;docker=FakeDocker()
    server=Server(str(tmp_path/'api'),Engine(e.journal,Backend(docker,FakeLinux()),vm_application=e.app))
    thread=threading.Thread(target=server.serve_forever,kwargs=dict(poll_interval=.01));thread.start()
    try:
        client=Client(str(tmp_path/'api'),expected_journal_id=e.journal.identity)
        assert client.request('GET','/v1/capabilities')['vm_actions']==['start','stop','remove']
        accepted=client.request('POST','/v1/operations',e.request)
        deadline=time.monotonic()+10
        while True:
            result=client.request('GET','/v1/operations/'+accepted['id'])
            if result['phase']=='completed':break
            assert result['phase']!='recovery_required',result
            assert time.monotonic()<deadline;time.sleep(.01)
        assert result['vm_binding']==e.request['binding'] and e.state['calls']==1
        assert not docker.calls and not docker.containers
    finally:
        server.shutdown();thread.join(timeout=5);server.server_close()


def test_service_admission_uses_only_original_acknowledged_application_domains(application):
    from dnlab_runtime.vm_application import owned_domain_uuids
    e=application
    assert owned_domain_uuids(e.journal,'worker')==[e.birth['uuid']]
    e.journal.db.execute('UPDATE operations SET hash=? WHERE id=?',('e'*64,e.birth['creator_operation_id']))
    with pytest.raises(RuntimeErrorBase,match='ownership differs'):owned_domain_uuids(e.journal,'worker')


def test_stopped_reopening_refuses_missing_exit_before_any_resource_constructor(application,monkeypatch):
    from dnlab_runtime.vm_application_host import NativeVMStartFactory
    e=application;factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    factory.journal=e.journal;factory.definitions=e.native.driver.definitions
    monkeypatch.setattr(factory,'_compose',lambda *args:pytest.fail('must not reconstruct a running VM'))
    with pytest.raises(RuntimeErrorBase,match='verified shutdown'):
        factory._reopen_stopped(e.birth['creator_operation_id'],e.request)


def test_factory_close_releases_witnesses_without_inventing_a_process_close_api(application):
    from dnlab_runtime.vm_application_host import NativeVMStartFactory
    factory=NativeVMStartFactory.__new__(NativeVMStartFactory);closed=[]
    factory.witnesses=ExitStack();factory.witnesses.callback(lambda:closed.append(True))
    factory.processes={'original':application.native.process};factory.observers={'original':object()}
    factory.close()
    assert closed==[True] and not factory.processes and not factory.observers


def test_vm_stop_keeps_management_attachment_authority_unchanged(application):
    from dnlab_runtime.management_authority import put,assignment
    e=application;lab=e.birth['lab_id'];node=e.birth['node_id']
    owner=dict(workload_type='vm',phase='stable',tap=dict(original='retained'),connection=dict(original='infrastructure'))
    with e.journal.transaction():put(e.journal,lab,node,owner)
    operation=e.journal.submit(e.request)
    assert e.app.execute(operation['id'])['phase']=='completed'
    assert assignment(e.journal,lab,node)==owner


def test_vm_management_endpoint_requires_original_binding_and_rejects_pending_lifecycle(application,tmp_path):
    import threading
    from dnlab_runtime.backend import Backend
    from dnlab_runtime.engine import Engine
    from dnlab_runtime.transport import Client,Server
    from fakes import FakeDocker,FakeLinux
    e=application;calls=[];binding=e.request['binding'];connection=dict(original='infrastructure')
    def attach(operation,receipt,selected):
        assert operation==e.birth['creator_operation_id'] and receipt['birth']==e.birth and selected==connection
        calls.append(operation)
        return dict(workload_type='vm',phase='stable',connection=selected)
    e.app.prepare_start.management=attach
    server=Server(str(tmp_path/'management-api'),Engine(e.journal,Backend(FakeDocker(),FakeLinux()),vm_application=e.app))
    thread=threading.Thread(target=server.serve_forever,kwargs=dict(poll_interval=.01));thread.start()
    endpoint='/v1/nodes/'+e.birth['lab_id']+'/'+e.birth['node_id']+'/management'
    payload=dict(vm_binding=binding,connection=connection)
    try:
        client=Client(str(tmp_path/'management-api'),expected_journal_id=e.journal.identity)
        assert client.request('GET','/v1/capabilities')['vm_management'] is True
        with pytest.raises(RuntimeErrorBase,match='original journal'):
            Client(str(tmp_path/'management-api')).request('POST',endpoint,payload)
        assert not calls
        assert client.request('POST',endpoint,payload)['attachment']['phase']=='stable'
        assert len(calls)==1
        with pytest.raises(RuntimeErrorBase,match='original retained'):
            client.request('POST',endpoint,{**payload,'vm_binding':{**binding,'generation':2}})
        e.journal.submit(e.request)
        with pytest.raises(RuntimeErrorBase,match='lifecycle operation is pending'):
            client.request('POST',endpoint,payload)
        assert len(calls)==1
    finally:server.shutdown();thread.join(5);server.server_close()
