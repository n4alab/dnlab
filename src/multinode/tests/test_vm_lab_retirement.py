"""Whole-lab VM retirement reuses public children and the existing closure."""
from copy import deepcopy

import pytest

from dnlab_multinode.models.state import RuntimeLinkState
from dnlab_multinode.services import runtime_cleanup as cleanup,runtime_lab_closure as closure,state as state_svc
from dnlab_multinode.services import native_public as public
from dnlab_multinode.services.runtime_operations import encoded
from .test_vm_initial_deployment import batch
from .test_vm_public_state import published,controller_for


@pytest.fixture
def retirement(published,tmp_path,monkeypatch):
    controller,client=controller_for(published,tmp_path,monkeypatch);store=published[1]
    controller.state.teardown_requested=True;state_svc.save_state(controller.state,tmp_path)
    monkeypatch.setattr(cleanup,'operation_directory',lambda directory:store.directory)
    events=[];submit=client.submit_node
    def completed(request):
        events.append((request['action'],request['node_id']))
        if request['action']=='remove':assert all(client.states[n]['committed_state'] in ('stopped','removed') for n in ('R1','R2'))
        submit(request);client.complete();return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',completed)
    def control(lab,action,payload):
        events.append((action,'lab'))
        if action=='finish':assert all(v['committed_state']=='removed' for v in client.states.values())
        return dict(lab_id=lab,journal_id=client.journal,closure_id=payload['closure_id'],
                    generation=payload['generation'],phase='closed' if action=='finish' else 'closing')
    monkeypatch.setattr(client,'lab_closure',control,raising=False)
    delegate=cleanup.Delegate(controller.state,{'master':object()},tmp_path)
    yield controller,client,store,delegate,events
    delegate.close()


def test_original_lab_teardown_stops_all_vms_before_retirement_and_seals(retirement):
    controller,client,store,delegate,events=retirement
    delegate.preflight([]);assert events==[]
    delegate.fence();assert events==[('close','lab')]
    assert delegate.verified() is False
    assert delegate.advance() is True
    assert events==[('close','lab'),('stop','R1'),('stop','R2'),('remove','R1'),('remove','R2')]
    delegate.seal()
    assert events[-1]==('finish','lab') and closure.get(store,'lab')['phase']=='closed'
    state=state_svc.load_state('lab',controller.state_dir)
    assert not state.node_runtime and set(state.retired_native_nodes)=={'R1','R2'}
    assert store.pending()==[]


def test_vm_cleanup_does_not_hold_the_shared_publication_gate(retirement):
    controller,client,store,delegate,events=retirement
    from dnlab_multinode.services.runtime_operations import OperationStore
    other=OperationStore(store.directory)
    try:
        with public.state_guard(controller.state,controller.state_dir):
            with other.executing('lab','public-lifecycle'):pass
            delegate.preflight([]);delegate.fence();assert delegate.advance();delegate.seal()
    finally:other.close()
    assert closure.get(store,'lab')['phase']=='closed'


def test_lab_closure_after_individual_removals_needs_no_new_native_operation(retirement):
    controller,client,store,delegate,events=retirement
    controller.state.teardown_requested=False
    state_svc.save_state(controller.state,controller.state_dir)
    handler=public.PublicLifecycle(controller,{'master':object()},store)
    handler.execute('R2','stop',request_id='individual-stop-r2')
    handler.execute('R1','remove',request_id='individual-r1')
    handler.execute('R2','remove',request_id='individual-r2')
    before=list(events)
    latest=state_svc.load_state('lab',controller.state_dir)
    latest.teardown_requested=True;state_svc.save_state(latest,controller.state_dir)
    empty=cleanup.Delegate(latest,{'master':object()},controller.state_dir)
    try:
        empty.preflight([]);empty.fence();assert empty.advance();empty.seal()
    finally:empty.close()
    assert events==[*before,('close','lab'),('finish','lab')]
    assert closure.get(store,'lab')['phase']=='closed'


def test_original_data_link_is_retired_only_after_both_endpoint_stops(retirement,monkeypatch):
    controller,client,store,delegate,events=retirement
    original=public.source(store,controller.state,'R1')
    create=dict(schema_version=1,kind='bridge',lab_id='lab',link_id='data',request_id='original-data',action='create',
        endpoints=[dict(node_id=node,host_interface='tap-'+node,expected_node_revision=1) for node in ('R1','R2')],spec=dict(mtu=1500))
    with store.transaction():store.db.execute('INSERT INTO public_link_requests VALUES(?,?,?,?,?,?,?)',
        ('lab',create['request_id'],encoded(create),encoded(original['target']),original['journal_id'],'completed','a'*32))
    controller.state.runtime_links=[RuntimeLinkState(id='data',link_type='local',lab_name='lab',host_a='master',host_b='master',
        endpoint_a=dict(node='R1',iface='p1'),endpoint_b=dict(node='R2',iface='p1'),state='up',
        resource_identities=dict(native_runtime=dict(journal_id=client.journal,request_id=create['request_id'],operation_id='a'*32)))]
    state_svc.save_state(controller.state,controller.state_dir);receipts={}
    def remove_link(request):
        assert request['action']=='delete' and [e['expected_node_revision'] for e in request['endpoints']]==[2,2]
        assert all(client.states[n]['committed_state']=='stopped' for n in ('R1','R2'))
        events.append(('delete-link','data'))
        receipt=dict(id='b'*32,lab='lab',request_id=request['request_id'],phase='completed')
        receipts[receipt['id']]=receipt;return receipt
    def observe(action,*args):
        if action=='link-status':return receipts[args[0]]
        assert action=='link-inspect'
        return dict(node_id=args[2].removeprefix('tap-'),committed_state='deleted',runtime_phase='cleaned',kernel_state='absent')
    monkeypatch.setattr(client,'submit',remove_link,raising=False);monkeypatch.setattr(client,'invoke',observe,raising=False)
    delegate.preflight([]);delegate.fence();assert delegate.advance();delegate.seal()
    assert events==[('close','lab'),('stop','R1'),('stop','R2'),('delete-link','data'),('remove','R1'),('remove','R2'),('finish','lab')]
    assert state_svc.load_state('lab',controller.state_dir).runtime_links==[]


def test_unrelated_native_operation_blocks_lab_retirement_before_any_command(retirement,monkeypatch):
    controller,client,store,delegate,events=retirement
    inspect=client.inspect_vm
    def pending(*args,**kwargs):
        return {**inspect(*args,**kwargs),'operation':dict(id='f'*32,action='start',phase='recovery_required')}
    monkeypatch.setattr(client,'inspect_vm',pending)
    with pytest.raises(RuntimeError):delegate.preflight([])
    assert events==[] and closure.get(store,'lab') is None


def test_retirement_reuses_original_children_after_lost_remove_ack(retirement,monkeypatch):
    controller,client,store,delegate,events=retirement
    submit=client.submit_node;lost=[]
    def uncertain(request):
        receipt=submit(request)
        if request['action']=='remove' and not lost:lost.append(True);raise OSError('synthetic removal reply lost')
        return receipt
    monkeypatch.setattr(client,'submit_node',uncertain)
    delegate.preflight([]);delegate.fence()
    with pytest.raises(OSError):delegate.advance()
    latest=state_svc.load_state('lab',controller.state_dir)
    recovered=cleanup.Delegate(latest,{'master':object()},controller.state_dir)
    try:
        recovered.preflight([]);recovered.fence();assert recovered.advance();recovered.seal()
    finally:recovered.close()
    assert events.count(('stop','R1'))==events.count(('stop','R2'))==1
    assert events.count(('remove','R1'))==events.count(('remove','R2'))==1
    assert closure.get(store,'lab')['phase']=='closed'


def test_normal_destroy_uses_native_retirement_and_only_placement_hosts(retirement,topo_factory,monkeypatch):
    from dnlab_multinode.controllers.destroy import DestroyController
    from dnlab_multinode.services import config,ssh,lab_cleanup
    from dnlab_multinode.controllers import destroy
    controller,client,store,delegate,events=retirement
    topo=topo_factory(name='lab',num_workers=1)
    monkeypatch.setattr(config,'parse_topology',lambda *a,**k:topo)
    class SSH:
        def connect(self):pass
        def close(self):pass
    def clients(hosts):
        assert set(hosts)=={'master'}
        return {'master':SSH()}
    monkeypatch.setattr(ssh,'create_clients',clients)
    monkeypatch.setattr(destroy.realnet_svc,'preflight_realnets',lambda *a,**k:None)
    import dnlab_multinode.services.realnet_cleanup as realnet_cleanup
    monkeypatch.setattr(realnet_cleanup,'detach_realnet_attachments',lambda *a,**k:None)
    ctrl=DestroyController(str(controller.state_dir/'lab.yml'))
    def infrastructure(*args,**kwargs):
        assert all(v['committed_state']=='removed' for v in client.states.values())
        events.append(('infrastructure','lab'))
    for method in ('_destroy_jumphost','_destroy_dns','_destroy_runtime_relays','_destroy_mgmt_anchors',
                   '_destroy_realnets','_destroy_vxlan_dataplane','_destroy_mgmt_network','_destroy_mgmt','_destroy_master_hosts_entry'):
        monkeypatch.setattr(ctrl,method,infrastructure)
    for method in ('_destroy_clab','_destroy_legacy_logging','_destroy_runtime_links'):
        monkeypatch.setattr(ctrl,method,lambda *a,**k:pytest.fail('legacy VD teardown reached'))
    def finalizer(states,directory,hosts,*,clients):
        assert not states['lab'].node_runtime and set(states['lab'].retired_native_nodes)=={'R1','R2'}
        assert closure.get(store,'lab')['phase']=='closed'
        assert set(clients)=={'master'}
        state_svc.delete_state('lab',directory)
        return {'lab':'pending teardown state finalized'}
    monkeypatch.setattr(lab_cleanup,'_finalize_requested_teardowns',finalizer)
    ctrl.run()
    assert state_svc.load_state('lab',controller.state_dir) is None
    assert events.index(('finish','lab'))<events.index(('infrastructure','lab'))
