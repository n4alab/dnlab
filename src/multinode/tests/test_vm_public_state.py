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
