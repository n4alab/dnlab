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
