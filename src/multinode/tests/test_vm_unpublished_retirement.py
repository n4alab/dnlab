"""Normal destroy reconciles original unpublished VM batches, without adoption."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_multinode.controllers.destroy import DestroyController
from dnlab_multinode.models.state import DeploymentState
from dnlab_multinode.services import native_public as public,runtime_cleanup as cleanup,state as state_svc
from dnlab_multinode.services import runtime_lab_closure as closure,custom_runtime
from .test_vm_initial_deployment import batch


@pytest.fixture
def unpublished(batch,tmp_path,monkeypatch):
    driver,client,store,members=batch
    driver.prepare('lab','deploy',members)
    state=DeploymentState(lab_name='lab',topology_file=str(tmp_path/'lab.yml'),runtime_mode='custom',
                          dnlab_deployed=False,teardown_requested=True)
    state_svc.save_state(state,tmp_path)
    monkeypatch.setattr(public,'store_for',lambda directory:store)
    # The controller closes its own handle; this fixture retains the shared one.
    close=store.close;monkeypatch.setattr(store,'close',lambda:None)
    monkeypatch.setattr(custom_runtime,'RuntimeClient',lambda *a,**k:client)
    monkeypatch.setattr(cleanup,'RuntimeClient',lambda *a,**k:client)
    monkeypatch.setattr(public,'client_for',lambda *a:client)
    monkeypatch.setattr(cleanup,'operation_directory',lambda directory:store.directory)
    events=[]
    def control(lab,action,payload):
        events.append(action)
        return dict(lab_id=lab,journal_id=client.journal,closure_id=payload['closure_id'],
                    generation=payload['generation'],phase='closed' if action=='finish' else 'closing')
    client.lab_closure=control
    ctrl=DestroyController(state.topology_file);ctrl._state=state;ctrl._clients={'master':object()}
    yield ctrl,driver,client,store,members,tmp_path,events
    monkeypatch.setattr(store,'close',close)


def test_destroy_cancels_before_birth_and_still_closes_original_native_target(unpublished):
    ctrl,driver,client,store,members,directory,events=unpublished
    ctrl._destroy_native_vms(directory)
    assert driver.get('lab','deploy')['phase']=='cancelled'
    assert all(r['action']=='start' for r in client.requests.values())
    assert not ctrl._state.node_runtime and not ctrl._state.retired_native_nodes
    assert events==['close','finish'] and closure.get(store,'lab')['phase']=='closed'


def test_destroy_publishes_only_original_removed_birth_after_partial_deployment(unpublished,monkeypatch):
    ctrl,driver,client,store,members,directory,events=unpublished
    driver.advance('lab','deploy');client.complete()
    client.remote['start-R2'].update(phase='cancelled',cancel_requested=True);client.states.pop('R2')
    for member in members:store.observe('lab',member['request']['request_id'],client.remote[member['request']['request_id']])
    original=deepcopy(client.remote['start-R1']['vm_binding']);submit=client.submit_node
    def completed(request):submit(request);client.complete();return deepcopy(client.remote[request['request_id']])
    monkeypatch.setattr(client,'submit_node',completed)
    ctrl._destroy_native_vms(directory)
    assert not ctrl._state.node_runtime and set(ctrl._state.retired_native_nodes)=={'R1'}
    assert ctrl._state.retired_native_nodes['R1'].runtime_binding['vm_binding']==original
    assert client.states['R1']['committed_state']=='removed'
    assert [r['action'] for r in client.requests.values()]==['start','start','stop','remove']
    assert events==['close','finish'] and store.pending()==[]


def test_missing_original_exit_or_removal_keeps_unpublished_batch_pending(unpublished,monkeypatch):
    ctrl,driver,client,store,members,directory,events=unpublished
    driver.advance('lab','deploy');client.complete();driver.observe('lab','deploy')
    submit=client.submit_node
    def uncertain(request):
        receipt=submit(request);client.remote[request['request_id']]['phase']='recovery_required'
        return {**receipt,'phase':'recovery_required'}
    monkeypatch.setattr(client,'submit_node',uncertain)
    with pytest.raises(RuntimeError,match='original-controller recovery'):
        ctrl._destroy_native_vms(directory)
    assert events==[] and state_svc.load_state('lab',directory).teardown_requested
    assert all(v['committed_state']=='running' for v in client.states.values())


def test_untracked_uncancelled_operation_is_not_an_empty_lab(unpublished):
    ctrl,driver,client,store,members,directory,events=unpublished
    delegate=cleanup.Delegate(ctrl._state,{'master':object()},directory)
    try:
        with pytest.raises(cleanup.CleanupBlocked,match='original cancellation recovery'):delegate.preflight([])
    finally:delegate.close()
    assert not events
