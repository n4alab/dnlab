"""Console routing from original VM receipts, without a Docker relay or ID."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_multinode.models.state import DeploymentState,NodeRuntimeState
from dnlab_multinode.services import relay_resolution as module
from dnlab_multinode.services.runtime_operations import OperationStore
from .test_vm_runtime_client import REQUEST,BINDING,JOURNAL


@pytest.fixture
def console(tmp_path,monkeypatch):
    directory=tmp_path/'operations';store=OperationStore(directory)
    target=dict(host='master',socket_path='/run/native.sock',container_name=None)
    store.prepare(REQUEST,target,JOURNAL)
    receipt=dict(id=BINDING['creator_operation_id'],lab='lab',node='vm',request_id=REQUEST['request_id'],
                 phase='completed',error='',cancel_requested=False,vm_binding=deepcopy(BINDING))
    store.observe('lab',REQUEST['request_id'],receipt)
    binding=dict(workload_type='vm',journal_id=JOURNAL,birth_request_id=REQUEST['request_id'],revision=1,vm_binding=deepcopy(BINDING))
    state=DeploymentState(lab_name='lab',topology_file='/synthetic/lab.yml',runtime_mode='custom')
    state.node_runtime={'vm':NodeRuntimeState(node='vm',host='master',kind='vm',image='sha256:'+'b'*64,runtime_binding=binding)}
    calls=[]
    class SSH:
        def connect(self):calls.append('connect')
        def close(self):calls.append('close')
    ssh=SSH();host=SimpleNamespace(host='192.0.2.10',ssh_user='root')
    monkeypatch.setattr(module.native,'store_for',lambda path:OperationStore(directory))
    monkeypatch.setattr(module,'load_hosts_config',lambda path:SimpleNamespace(all_hosts={'master':host}))
    def clients(hosts):assert set(hosts)=={'master'};return {'master':ssh}
    monkeypatch.setattr(module,'create_clients',clients)
    def client(connection,original):
        assert connection is ssh and original['request']==REQUEST
        def inspect(lab,node,*,original_binding):
            assert original_binding==BINDING
            return dict(observed_state='running',committed_state='running',revision=1)
        return SimpleNamespace(inspect_vm=inspect)
    monkeypatch.setattr(module.native,'client_for',client)
    def forbidden(*a,**k):raise AssertionError('Docker relay fallback attempted')
    monkeypatch.setattr(module.relays,'_guard',forbidden)
    yield state,calls,tmp_path
    store.close()


def test_vm_console_resolves_original_ssh_runtime_target_without_container_relay(console):
    state,calls,path=console;result=module.resolve(state,'vm',path)
    assert result['workload_type']=='vm' and result['vm_binding']==BINDING
    assert result['ssh_host']=='192.0.2.10' and result['target']['container_name'] is None
    assert not {'container_id','api_key','password'} & set(result)
    assert calls==['connect','close']


@pytest.mark.parametrize('fault',['generation','image','container'])
def test_vm_console_cannot_adopt_foreign_public_identity(console,fault):
    state,calls,path=console;runtime=state.node_runtime['vm']
    if fault=='generation':runtime.runtime_binding['vm_binding']['generation']=2
    elif fault=='image':runtime.image='sha256:'+'e'*64
    else:runtime.container='legacy-container'
    with pytest.raises(RuntimeError):module.resolve(state,'vm',path)
    assert not calls
