"""Public VM state is tied to original coordinator receipts, never Docker IDs."""
from copy import deepcopy

import pytest

from dnlab_multinode.models.state import DeploymentState,NodeRuntimeState
from dnlab_multinode.services import native_public as public
from dnlab_multinode.services.runtime_operations import RuntimeOperationError
from .test_vm_initial_deployment import batch


@pytest.fixture
def published(batch):
    driver,client,store,members=batch
    driver.prepare('lab','deploy',members);driver.advance('lab','deploy');client.complete();driver.advance('lab','deploy')
    bindings=driver.bindings('lab','deploy')
    state=DeploymentState(lab_name='lab',topology_file='fixture.yml',runtime_mode='custom')
    state.node_runtime={m['request']['node_id']:NodeRuntimeState(node=m['request']['node_id'],host='master',kind='vm',
        image='sha256:'+'b'*64,runtime_binding=bindings[m['request']['node_id']]) for m in members}
    return state,store,client,members


def test_original_vm_public_state_needs_no_container_generation_or_readmission(published):
    state,store,client,members=published
    original=public.source(store,state,'R1')
    view,candidate=public.inspect_owned(store,state,'R1',client)
    result=public.projected(state.node_runtime['R1'],view)
    assert candidate==original and result.state=='running' and result.container==''
    assert result.runtime_status['workload_type']=='vm'
    assert not {'container_id','container_state','workload'} & result.runtime_status.keys()
    assert public.backend(state)=='custom'


@pytest.mark.parametrize('fault',['host','image','container','binding','revision'])
def test_public_vm_rejects_replacement_or_untracked_revision(published,fault,monkeypatch):
    state,store,client,members=published
    if fault=='host':state.node_runtime['R1'].host='foreign'
    elif fault=='image':state.node_runtime['R1'].image='sha256:'+'f'*64
    elif fault=='container':state.node_runtime['R1'].container='legacy'
    elif fault=='binding':state.node_runtime['R1'].runtime_binding['vm_binding']['generation']+=1
    else:monkeypatch.setattr(client,'inspect_vm',lambda *a,**k:dict(revision=3))
    with pytest.raises(RuntimeError):public.inspect_owned(store,state,'R1',client)


def test_stopped_vm_publication_requires_its_completed_original_stop_receipt(published,monkeypatch):
    state,store,client,members=published;birth=public.source(store,state,'R1')
    stop={**deepcopy(birth['request']), 'request_id':'ordinary-stop','action':'stop','expected_revision':1,
          'binding':state.node_runtime['R1'].runtime_binding['vm_binding']}
    with store.transaction():store._prepare_locked(stop,birth['target'],birth['journal_id'])
    receipt=dict(id='e'*32,lab='lab',node='R1',request_id='ordinary-stop',phase='completed',error='',
                 vm_binding=stop['binding'])
    store.observe('lab','ordinary-stop',receipt)
    monkeypatch.setattr(client,'inspect_vm',lambda *a,**k:dict(revision=2,committed_state='stopped',observed_state='stopped'))
    view,_=public.inspect_owned(store,state,'R1',client)
    value=public.projected(state.node_runtime['R1'],view)
    assert value.state=='stopped' and value.runtime_binding['revision']==2
    monkeypatch.setattr(client,'inspect_vm',lambda *a,**k:dict(revision=3,committed_state='removed',observed_state='absent'))
    with pytest.raises(RuntimeError,match='original lifecycle receipt'):public.inspect_owned(store,state,'R1',client)


def controller_for(published,tmp_path,monkeypatch):
    from types import SimpleNamespace
    from dnlab_multinode.services import state as state_svc
    state,store,client,members=published
    state_svc.save_state(state,tmp_path)
    class SSH:
        def connect(self):pass
        def close(self):pass
    monkeypatch.setattr(public,'store_for',lambda path:store)
    monkeypatch.setattr(public,'client_for',lambda *args:client)
    controller=SimpleNamespace(state=state,state_dir=tmp_path,topo=SimpleNamespace(all_hosts={'master':object()},real_net_links=[]),
        _native_clients_factory=lambda hosts:{'master':SSH()},_set_active_clients=lambda clients:None,
        _clear_active_clients=lambda clients:None,phase_callback=None)
    return controller,client


def test_normal_public_vm_stop_and_remove_use_native_receipts_and_preserve_other_vd(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch)
    submit=client.submit_node
    def completed(request):
        submit(request);client.complete();return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',completed)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    other=deepcopy(controller.state.node_runtime['R2'])
    assert handler.execute('R1','stop',request_id='app-stop').node_runtime['R1'].state=='stopped'
    result=handler.execute('R1','remove',request_id='app-remove')
    assert 'R1' not in result.node_runtime and result.retired_native_nodes['R1'].state=='removed'
    assert result.node_runtime['R2']==other
    assert [r['action'] for r in client.requests.values()]==['start','start','stop','remove']
    assert handler.execute('R1','remove',request_id='app-remove')==result
    assert [r['action'] for r in client.requests.values()]==['start','start','stop','remove']


def test_public_vm_lost_acceptance_recovers_same_stop_without_resubmission(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch)
    submit=client.submit_node;lost=[]
    def uncertain(request):
        submit(request);client.complete()
        if not lost:lost.append(True);raise OSError('original acceptance lost')
        return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',uncertain)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    with pytest.raises(OSError):handler.execute('R1','stop',request_id='app-stop')
    assert handler.execute('R1','stop',request_id='app-stop').node_runtime['R1'].state=='stopped'
    assert len([r for r in client.requests.values() if r['action']=='stop'])==1


def test_native_stop_completed_after_applying_ack_is_published_without_resubmission(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch)
    submit=client.submit_node
    def completion_after_snapshot(request):
        receipt=deepcopy(submit(request))
        client.complete()
        return receipt
    monkeypatch.setattr(client,'submit_node',completion_after_snapshot)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    other=deepcopy(controller.state.node_runtime['R2'])
    result=handler.execute('R1','stop',request_id='app-stop-racing-ack')
    assert result.node_runtime['R1'].state=='stopped'
    assert result.node_runtime['R2']==other
    assert len([r for r in client.requests.values() if r['action']=='stop'])==1
    assert not published[1].pending()


def restart_client(client,monkeypatch):
    submit=client.submit_node
    def completed(request):
        submit(request);client.complete()
        if request['action']=='start' and request['expected_revision']:
            binding=client.remote[request['request_id']]['vm_binding']
            binding['process_record_sha256']=str(request['expected_revision']%10)*64
            binding['console_endpoint_sha256']=str((request['expected_revision']+1)%10)*64
        return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',completed)


def test_public_wipe_stops_then_resets_retained_disks_without_removing_bindings(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch)
    client.actions.append('wipe');restart_client(client,monkeypatch)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    original=deepcopy(controller.state.node_runtime['R1'].runtime_binding)
    other=deepcopy(controller.state.node_runtime['R2'])
    result=handler.execute('R1','wipe',request_id='explicit-wipe').node_runtime['R1']
    assert result.state=='stopped' and result.runtime_status['storage_generation']==2
    assert result.runtime_binding['vm_binding']==original['vm_binding']
    assert controller.state.node_runtime['R2']==other
    actions=[r['action'] for r in client.requests.values()]
    assert actions==['start','start','stop','wipe']
    handler.execute('R1','wipe',request_id='explicit-wipe')
    assert [r['action'] for r in client.requests.values()]==actions
    started=handler.execute('R1','start',request_id='start-after-wipe').node_runtime['R1']
    assert started.state=='running'
    assert started.runtime_binding['vm_binding']['domain_uuid']==original['vm_binding']['domain_uuid']


def test_public_stopped_start_and_restart_publish_new_incarnation_without_reallocation(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch);restart_client(client,monkeypatch)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    original=deepcopy(controller.state.node_runtime['R1'].runtime_binding)
    other=deepcopy(controller.state.node_runtime['R2'])
    handler.execute('R1','stop',request_id='stop-original')
    first=handler.execute('R1','start',request_id='start-retained').node_runtime['R1']
    assert first.state=='running' and first.runtime_binding['revision']==3
    assert first.runtime_binding['vm_binding']['creator_operation_id']==original['vm_binding']['creator_operation_id']
    assert first.runtime_binding['vm_binding']['process_record_sha256']!=original['vm_binding']['process_record_sha256']
    second=handler.execute('R1','restart',request_id='ordinary-restart').node_runtime['R1']
    assert second.state=='running' and second.runtime_binding['revision']==5
    assert second.runtime_binding['vm_binding']['process_record_sha256']!=first.runtime_binding['vm_binding']['process_record_sha256']
    assert controller.state.node_runtime['R2']==other
    actions=[r['action'] for r in client.requests.values()]
    assert actions==['start','start','stop','start','stop','start']
    handler.execute('R1','restart',request_id='ordinary-restart')
    assert [r['action'] for r in client.requests.values()]==actions
    result=handler.execute('R1','remove',request_id='remove-restarted')
    assert result.retired_native_nodes['R1'].state=='removed'


def test_public_restart_lost_acceptance_reconciles_original_new_binding(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch);restart_client(client,monkeypatch)
    submit=client.submit_node;lost=[]
    def uncertain(request):
        receipt=submit(request)
        if request['action']=='start' and request['expected_revision'] and not lost:
            lost.append(True);raise OSError('synthetic restart acknowledgement lost')
        return receipt
    monkeypatch.setattr(client,'submit_node',uncertain)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1])
    with pytest.raises(OSError):handler.execute('R1','restart',request_id='original-restart')
    result=handler.execute('R1','restart',request_id='original-restart')
    assert result.node_runtime['R1'].state=='running' and result.node_runtime['R1'].runtime_binding['revision']==3
    assert [r['action'] for r in client.requests.values()]==['start','start','stop','start']


def test_independent_public_vm_operations_do_not_hold_global_lifecycle_gate(published,tmp_path,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace
    import threading
    from dnlab_multinode.services import state as state_svc
    controller,client=controller_for(published,tmp_path,monkeypatch)
    # Each public request opens its own existing coordinator connection.
    from dnlab_multinode.services.runtime_operations import OperationStore
    store=published[1];gate=threading.Barrier(2);submitted=[];submit=client.submit_node
    monkeypatch.setattr(public,'store_for',lambda path:OperationStore(store.directory))
    def concurrent(request):
        submit(request);submitted.append(request['node_id']);gate.wait(timeout=5)
        client.complete();return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',concurrent)
    controllers=[SimpleNamespace(**vars(controller)) for _ in range(2)]
    with ThreadPoolExecutor(max_workers=2) as workers:
        results=list(workers.map(lambda item:public.run(item[0],'stop',item[1],request_id='stop-'+item[1]),
                                 zip(controllers,('R1','R2'))))
    assert sorted(submitted)==['R1','R2']
    final=state_svc.load_state('lab',tmp_path)
    assert all(value.state=='stopped' for value in final.node_runtime.values())
    assert all(r.node_runtime for r in results)


def test_explicit_public_reconcile_uses_only_original_vm_child_without_force(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch)
    store=published[1];submit=client.submit_node;actions=[]
    def uncertain(request):
        submit(request);client.remote[request['request_id']]['phase']='recovery_required'
        return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',uncertain)
    handler=public.PublicLifecycle(controller,{'master':object()},store)
    with pytest.raises(public.NativeOwnershipError,match='requires recovery'):
        handler.execute('R1','stop',request_id='original-stop')
    lookup=client.node_operation
    def reconcile(operation,*,action='status',force=False):
        if action=='reconcile':
            assert not force;actions.append(operation)
            value=next(v for v in client.remote.values() if v['id']==operation)
            value['phase']='queued';client.complete()
        return lookup(operation)
    monkeypatch.setattr(client,'node_operation',reconcile)
    result=public.run(controller,'reconcile','R1')
    assert result.node_runtime['R1'].state=='stopped'
    assert len(actions)==1 and len([r for r in client.requests.values() if r['action']=='stop'])==1


def test_public_vm_removal_retires_original_bridge_before_native_taps(published,tmp_path,monkeypatch):
    from dnlab_multinode.models.state import RuntimeLinkState
    from dnlab_multinode.services import state as state_svc
    from dnlab_multinode.services.runtime_operations import encoded
    controller,client=controller_for(published,tmp_path,monkeypatch);store=published[1]
    original=public.source(store,controller.state,'R1');events=[];receipts={}
    create=dict(schema_version=1,kind='bridge',lab_id='lab',link_id='data',request_id='original-data',action='create',
        endpoints=[dict(node_id=node,host_interface='tap-'+node,expected_node_revision=1) for node in ('R1','R2')],spec=dict(mtu=1500))
    with store.transaction():store.db.execute('INSERT INTO public_link_requests VALUES(?,?,?,?,?,?,?)',
        ('lab',create['request_id'],encoded(create),encoded(original['target']),original['journal_id'],'completed','a'*32))
    controller.state.runtime_links=[RuntimeLinkState(id='data',link_type='local',lab_name='lab',host_a='master',host_b='master',
        endpoint_a=dict(node='R1',iface='p1'),endpoint_b=dict(node='R2',iface='p1'),state='up',
        resource_identities=dict(native_runtime=dict(journal_id=original['journal_id'],request_id=create['request_id'],operation_id='a'*32)))]
    state_svc.save_state(controller.state,tmp_path)
    submit=client.submit_node
    def completed(request):
        events.append(request['action'])
        if request['action']=='remove':assert events[-2]=='delete-bridge'
        submit(request);client.complete();return deepcopy(client.remote[request['request_id']])
    def link(request):
        assert request['action']=='delete' and 'spec' not in request
        assert [e['host_interface'] for e in request['endpoints']]==['tap-R1','tap-R2']
        assert [e['expected_node_revision'] for e in request['endpoints']]==[2,1]
        events.append('delete-bridge')
        value=dict(id='b'*32,lab='lab',request_id=request['request_id'],phase='completed')
        receipts[value['id']]=value;return value
    def observe(action,*args):
        if action=='link-status':return receipts[args[0]]
        assert action=='link-inspect'
        return dict(node_id=args[2].removeprefix('tap-'),committed_state='deleted',runtime_phase='cleaned',kernel_state='absent')
    monkeypatch.setattr(client,'submit_node',completed)
    monkeypatch.setattr(client,'submit',link,raising=False);monkeypatch.setattr(client,'invoke',observe,raising=False)
    handler=public.PublicLifecycle(controller,{'master':object()},store)
    result=handler.execute('R1','remove',request_id='remove-with-data')
    assert events==['stop','delete-bridge','remove']
    assert result.retired_native_nodes['R1'].state=='removed' and not result.runtime_links
    assert result.node_runtime['R2'].state=='running'


def test_vm_data_link_uses_original_published_endpoints_and_reuses_completed_receipt(published,tmp_path,monkeypatch):
    from dnlab_multinode.models.topology import Link
    controller,client=controller_for(published,tmp_path,monkeypatch);created=[];receipts={}
    controller.topo.links=[Link('R1','p1','R2','p1')]
    def interfaces(lab,node,*,original_binding):
        owner=controller.state.node_runtime[node].runtime_binding
        assert original_binding==owner['vm_binding']
        spec=public.source(published[1],controller.state,node)['request']['spec']
        return dict(interfaces=[dict(id=port,host_interface={'R1':'kernel-a','R2':'kernel-b'}[node]+'-'+str(i),
                                    **nic) for i,(port,nic) in enumerate(spec['interfaces'].items())])
    def create(request):
        assert request['action']=='create'
        created.append(request)
        result=dict(id='c'*32,lab='lab',request_id=request['request_id'],phase='completed')
        receipts[result['id']]=result;return result
    def observe(action,*args):
        if action=='link-status':return receipts[args[0]]
        assert action=='link-inspect'
        return dict(lab_id='lab',node_id='R1' if args[2].startswith('kernel-a') else 'R2',
                    committed_state='active',runtime_phase='active',kernel_state='present')
    monkeypatch.setattr(client,'vm_interfaces',interfaces,raising=False)
    monkeypatch.setattr(client,'submit',create,raising=False);monkeypatch.setattr(client,'invoke',observe,raising=False)
    handler=public.PublicLifecycle(controller,{'master':object()},published[1]);handler.refresh('R1')
    handler.restore_links('R1','original-application-deploy')
    assert [e['host_interface'] for e in created[0]['endpoints']]==['kernel-a-1','kernel-b-1']
    assert len(controller.state.runtime_links)==1
    handler.restore_links('R1','original-application-deploy')
    assert len(created)==1  # readonly original operation on replay
    controller.topo.links=[Link('R1','p0','R2','p1')]
    with pytest.raises(public.NativeOwnershipError,match='management port'):
        handler.restore_links('R1','management-is-not-data')
    assert len(created)==1
