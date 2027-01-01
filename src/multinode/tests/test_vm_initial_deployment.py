"""Existing batch journal dispatches VM starts without serializing native boot."""
from copy import deepcopy
import hashlib

import pytest

from dnlab_multinode.controllers.runtime_deploy import RuntimeInitialDeployment
from dnlab_multinode.services.runtime_operations import OperationStore, RuntimeOperationError, digest
from .test_vm_runtime_client import REQUEST, JOURNAL


class VMClient:
    def __init__(self):self.remote={};self.calls=[];self.actions=['start','stop','remove'];self.journal=JOURNAL;self.lose_ack=False;self.requests={};self.states={}
    def bound_to(self,journal_id):assert journal_id==self.journal;return self
    def qualify_node(self,**options):
        assert options['kind']=='vm'
        return dict(journal_id=self.journal,vm_actions=list(self.actions))
    def plan_node(self,request):
        return dict(schema_version=2,workload_type='vm',mutations_performed=False,
                    affected_nodes=[request['node_id']],expected_revision=request['expected_revision'],operation=None,
                    template_sha256=request['spec']['template_sha256'],request_fingerprint=digest(request))
    def find_node_request(self,request,**kwargs):return deepcopy(self.remote.get(request['request_id']))
    def submit_node(self,request):
        self.calls.append(request['request_id']);self.requests[request['request_id']]=deepcopy(request)
        receipt=dict(id=hashlib.sha256(request['request_id'].encode()).hexdigest()[:32],lab=request['lab_id'],
                     node=request['node_id'],request_id=request['request_id'],phase='queued',error='',cancel_requested=False)
        self.remote[request['request_id']]=receipt
        if self.lose_ack:self.lose_ack=False;raise OSError('synthetic lost acceptance')
        return deepcopy(receipt)
    def node_operation(self,operation):return deepcopy(next(v for v in self.remote.values() if v['id']==operation))
    def inspect_vm(self,lab,node,*,original_binding):
        return dict(lab_id=lab,node_id=node,vm_binding=deepcopy(original_binding),**self.states.get(node,dict(revision=1,committed_state='running',observed_state='running')))
    def cancel_node_request(self,request):
        if request['request_id'] not in self.remote:self.submit_node(request)
        self.remote[request['request_id']].update(phase='cancelled',cancel_requested=True)
        return deepcopy(self.remote[request['request_id']])
    def complete(self):
        for i,value in enumerate(self.remote.values()):
            if value['phase']!='queued':continue
            request=self.requests[value['request_id']]
            binding=request.get('binding') or dict(workload_type='vm',journal_id=self.journal,
                creator_operation_id=value['id'],domain_uuid=f'12345678-1234-4234-8234-{i+1:012x}',generation=1,
                template_sha256='b'*64,process_record_sha256='c'*64,console_endpoint_sha256='d'*64)
            value.update(phase='completed',vm_binding=deepcopy(binding))
            state={'start':'running','stop':'stopped','wipe':'stopped','remove':'removed'}[request['action']]
            if request['action']=='wipe':value['storage_generation']=self.states[value['node']].get('storage_generation',1)+1
            self.states[value['node']]=dict(revision=request['expected_revision']+1,committed_state=state,
                                           observed_state='absent' if state=='removed' else state)
            if request['action']=='wipe':self.states[value['node']]['storage_generation']=value['storage_generation']



@pytest.fixture
def batch(tmp_path):
    store=OperationStore(tmp_path/'coordinator');client=VMClient()
    driver=RuntimeInitialDeployment(store,lambda target:client)
    members=[]
    for i,name in enumerate(('R1','R2')):
        request=deepcopy(REQUEST);request.update(node_id=name,request_id='start-'+name)
        request['spec']['interfaces']['p0']['mac']='02:00:00:00:00:'+format(i+1,'02x')
        request['spec']['interfaces']['p1']=dict(mac='02:00:00:01:00:'+format(i+1,'02x'),mtu=1500,link_state='up')
        members.append(dict(request=request,target=dict(host='master',socket_path='/run/native.sock',container_name=None)))
    yield driver,client,store,members
    store.close()


def test_vm_batch_admits_all_before_dispatch_and_submits_independent_vds_before_boot_completion(batch):
    driver,client,store,members=batch
    assert driver.prepare('lab','deploy',members)['phase']=='prepared'
    assert not client.remote and store.db.execute('SELECT count(*) FROM operations').fetchone()[0]==2
    assert driver.advance('lab','deploy')['phase']=='applying'
    assert client.calls==['start-R1','start-R2']
    assert all(value['phase']=='queued' for value in client.remote.values())
    client.complete()
    assert driver.advance('lab','deploy')['phase']=='completed'
    bindings=driver.bindings('lab','deploy')
    assert set(bindings)=={'R1','R2'}
    assert all(binding['workload_type']=='vm' and 'container_id' not in binding for binding in bindings.values())
    assert client.calls==['start-R1','start-R2']


def test_completed_vm_binding_observation_does_not_repeat_capability_admission(batch,monkeypatch):
    driver,client,store,members=batch
    driver.prepare('lab','deploy',members);driver.advance('lab','deploy');client.complete();driver.advance('lab','deploy')
    monkeypatch.setattr(client,'qualify_node',lambda **options:pytest.fail('completed binding polling must not readmit the backend'))
    assert set(driver.bindings('lab','deploy'))=={'R1','R2'}


def test_vm_publication_uses_template_and_ledger_without_container_fields(batch):
    from dnlab_multinode.controllers.runtime_publication import candidate
    from dnlab_multinode.models.state import DeploymentState, HostScheduleState
    driver,client,store,members=batch
    compilation=dict(members=deepcopy(members),links=[],runtime_journals={'master':JOURNAL},
                     webui_wishlist={},management_attachments=[dict(node=m['request']['node_id'],
                     host='master',port=m['request']['spec']['management_port'],network='original',
                     ipv4='192.0.2.'+str(i+2)) for i,m in enumerate(members)])
    compilation['fingerprint']=digest(compilation)
    driver.prepare('lab','deploy',members,compilation=compilation)
    driver.advance('lab','deploy');client.complete();driver.advance('lab','deploy')
    state=DeploymentState(lab_name='lab',topology_file='fixture.yml',runtime_mode='custom')
    state.scheduling={'master':HostScheduleState(host='master',topology_file='',vd=['R1','R2'])}
    published=candidate(driver,'lab','deploy',state)
    assert not state.node_runtime
    for i,node in enumerate(('R1','R2')):
        value=published.node_runtime[node]
        assert value.kind=='vm' and value.container=='' and value.image=='sha256:'+'b'*64
        assert value.mgmt_ipv4=='192.0.2.'+str(i+2)
        assert value.runtime_binding==driver.bindings('lab','deploy')[node]


def test_vm_batch_requires_shutdown_and_removal_before_any_start(batch):
    driver,client,store,members=batch;client.actions.remove('remove')
    with pytest.raises(RuntimeOperationError,match='shutdown/removal paths'):driver.prepare('lab','deploy',members)
    assert not client.calls and store.db.execute('SELECT count(*) FROM operations').fetchone()[0]==0


def test_vm_batch_refuses_shared_mac_and_mixed_workload_schemas(batch):
    driver,client,store,members=batch
    members[1]['request']['spec']['interfaces']=deepcopy(members[0]['request']['spec']['interfaces'])
    with pytest.raises(RuntimeOperationError,match='conflicting resources'):driver.prepare('lab','deploy',members)
    assert store.db.execute('SELECT count(*) FROM operations').fetchone()[0]==0 and not client.calls
    members[1]['request']['schema_version']=1
    with pytest.raises(RuntimeOperationError,match='consistent workload schema'):driver.prepare('lab','deploy',members)


def test_vm_batch_preserves_original_lost_acceptance_without_resubmitting(batch):
    driver,client,store,members=batch;driver.prepare('lab','deploy',members);client.lose_ack=True
    with pytest.raises(OSError):driver.advance('lab','deploy')
    assert driver.get('lab','deploy')['phase']=='recovery_required'
    driver.recover('lab','deploy');driver.advance('lab','deploy')
    assert client.calls==['start-R1','start-R2']
    assert all(v['operation_id'] for v in driver.members('lab','deploy'))


def test_vm_batch_cancels_unstarted_requests_without_shutdown_or_removal(batch):
    driver,client,store,members=batch;driver.prepare('lab','deploy',members)
    assert driver.cancel('lab','deploy')['cancel_requested']
    assert driver.advance('lab','deploy')['phase']=='cancelled'
    assert all(value['phase']=='cancelled' for value in client.remote.values())
    assert all(r['action']=='start' for r in client.requests.values())


def test_vm_batch_retires_completed_children_using_original_stop_and_remove(batch):
    driver,client,store,members=batch;driver.prepare('lab','deploy',members)
    driver.advance('lab','deploy');client.complete();driver.advance('lab','deploy')
    original=deepcopy(driver.bindings('lab','deploy'))
    driver.cancel('lab','deploy')
    for _ in range(4):
        result=driver.advance('lab','deploy')
        if result['phase']=='cancelled':break
        client.complete()
    assert result['phase']=='cancelled'
    for request in client.requests.values():
        if request['action']=='start':continue
        assert request['binding']==original[request['node_id']]['vm_binding']
        assert request['schema_version']==2 and 'force' not in request and 'stop_mode' not in request
    assert all(v['committed_state']=='removed' for v in client.states.values())


def test_public_deploy_dispatches_vm_without_containerlab_pipeline(monkeypatch,topo_factory):
    from types import SimpleNamespace
    from dnlab_multinode.controllers import deploy as module
    from dnlab_multinode.models.topology import VDNode
    topo=topo_factory(nodes={'R1':VDNode('R1','vm','sha256:'+'b'*64)},links=[],num_workers=0)
    planner=SimpleNamespace(topo=topo,run=lambda:object())
    monkeypatch.setattr(module,'PlanController',lambda *a,**k:planner)
    monkeypatch.setattr(module,'create_clients',lambda *a:(_ for _ in ()).throw(AssertionError('legacy SSH mutation')))
    calls=[];expected=object()
    controller=module.DeployController('/synthetic/lab.yml')
    monkeypatch.setattr(controller,'_deploy_vms',lambda p,s:(calls.append(p),expected)[1])
    assert controller.run() is expected and calls==[planner]
