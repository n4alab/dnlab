"""Normal deploy connects original management and VM controllers; host IO is synthetic."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_multinode.controllers.deploy import DeployController,DeployError
from dnlab_multinode.models.state import DeploymentState,HostScheduleState,MgmtState
from dnlab_multinode.services import management_barrier as barrier,state as state_svc,native_public,custom_runtime
from tests.test_runtime_initial_deploy import world
from tests.test_native_lifecycle_parser import segmented
from tests.test_runtime_management_parent import managed
from tests.test_vm_catalog_compilation import catalog
from tests.test_vm_initial_deployment import VMClient


@pytest.fixture
def deployment(managed,catalog,tmp_path,monkeypatch):
    world,topo,plan,options=managed;old,store,hosts,engines,_=world
    assert set(plan.assignments)=={'master'}
    node=topo.nodes['R1'];node.kind='vm';node.image='sha256:'+'b'*64;node.env={};node.extra={}
    catalog=deepcopy(catalog);catalog['journal_id']=engines['master'].journal.identity
    catalog['templates'][0]['hardware']['nics'][0]['id']='eth0'
    catalog['templates'][0]['management']['eligible_ports']=['eth0']
    parent=barrier.get(store,topo.name);model=parent['plan']['services']['management_plan']
    parent['services']['receipt']=dict(jumphost=dict(container_id='d'*64,nonce='e'*32),dns=dict(container_id='c'*64,nonce='f'*32))
    with store.transaction():barrier.put(store,topo.name,parent)
    directory=tmp_path/'app';directory.mkdir();path=directory/'lab.yml'
    state=DeploymentState(lab_name=topo.name,topology_file=str(path),runtime_mode='custom',dnlab_deployed=False,
        management_plan=model,scheduling={'master':HostScheduleState(host=topo.master.host,topology_file=str(path),vd=['R1'],resources_used=dict(cpu=0,ram_mb=0))})
    state_svc.save_state(state,directory)
    transport=hosts['master'].ssh;transport.connect=lambda:None;transport.close=lambda:None
    client=VMClient();client.journal=catalog['journal_id'];attachments=[]
    client.vm_management=lambda lab,node,**kw:attachments.append((lab,node,kw)) or dict(attachment=dict(phase='stable'))
    submit=client.submit_node
    def completed(request):submit(request);client.complete();return deepcopy(client.remote[request['request_id']])
    client.submit_node=completed
    from dnlab_multinode.controllers import deploy as module,management_prepare
    from dnlab_multinode.services import runtime_cleanup
    monkeypatch.setattr(module,'create_clients',lambda selected:{'master':transport})
    monkeypatch.setattr(runtime_cleanup,'operation_directory',lambda directory:store.directory)
    monkeypatch.setattr(custom_runtime,'RuntimeClient',lambda *a,**k:client)
    monkeypatch.setattr(native_public,'client_for',lambda *a:client)
    class Management:
        def __init__(self,*a):self.driver=SimpleNamespace(original=lambda *args:barrier.get(store,topo.name))
        def apply(self,key,selected,schedule,ips,targets,state,clients,checkpoint,**kwargs):
            assert set(selected.all_hosts)==set(ips)==set(targets)==set(clients)=={'master'}
            state.mgmt=MgmtState(subnet=topo.mgmt.ipv4_subnet,gateway=topo.mgmt.ipv4_gw,
                bridge=topo.mgmt.bridge,vrf=parent['infrastructure']['snapshot']['infrastructure']['plans']['master']['vrf'],vxlan_id=1,vxlan_iface='vm1',
                infrastructure=deepcopy(parent['infrastructure']['snapshot']['infrastructure']))
            checkpoint();return parent
    monkeypatch.setattr(management_prepare,'ManagementPreparation',Management)
    monkeypatch.setattr(module.jumphost,'_verify_jumphost_ssh_publish',lambda *a,**k:None)
    monkeypatch.setattr(module.persistence_svc,'save_placement_history',lambda *a:None)
    ctrl=DeployController(str(path))
    ctrl._resolve_underlay_ips=lambda selected:ctrl._underlay_ips.update(master='192.0.2.1')
    ctrl._rollback=lambda *a:pytest.fail('native deployment must never call legacy rollback')
    planner=SimpleNamespace(topo=topo,vm_catalogs={'master':catalog},runtime_targets=options['targets'])
    return ctrl,planner,plan,client,store,directory,attachments


@pytest.mark.parametrize('managed',[dict(single_host=True,container_name=None)],indirect=True)
def test_normal_vm_deployment_publishes_actual_binding_after_management_attachment(deployment):
    ctrl,planner,plan,client,store,directory,attachments=deployment
    result=ctrl._deploy_vms(planner,plan)
    assert result.dnlab_deployed and result.runtime_mode=='custom'
    assert result.node_runtime['R1'].kind=='vm' and result.node_runtime['R1'].container==''
    assert result.node_runtime['R1'].runtime_binding['vm_binding']==client.remote[next(iter(client.remote))]['vm_binding']
    assert len(attachments)==1 and attachments[0][1]=='R1'
    assert state_svc.load_state(result.lab_name,directory)==result
    assert len(client.calls)==1


@pytest.mark.parametrize('managed',[dict(single_host=True,container_name=None)],indirect=True)
def test_lost_start_ack_preserves_original_application_state_for_normal_resume_or_destroy(deployment):
    ctrl,planner,plan,client,store,directory,attachments=deployment
    client.lose_ack=True
    with pytest.raises(DeployError):ctrl._deploy_vms(planner,plan)
    state=state_svc.load_state(planner.topo.name,directory)
    assert state is not None and not state.dnlab_deployed and not state.node_runtime
    assert len(client.calls)==1 and not attachments
    assert store.db.execute('SELECT phase FROM initial_batches').fetchone()[0]=='recovery_required'


def test_fresh_vm_helpers_choose_distinct_addresses_and_bind_immutable_images(topo_factory,monkeypatch):
    from tests.test_management_service_intent import inputs
    from dnlab_multinode.services.management_service_intent import compile_service_intent
    from dnlab_multinode.services import jumphost
    topo,model,_=inputs(topo_factory(num_workers=0))
    for node in topo.nodes.values():node.kind='vm'
    class Master:
        def run(self,command,**options):
            if command.startswith('docker image inspect'):return 'sha256:'+'a'*64
            return 'nameserver 192.0.2.53\n'
        def run_no_check(self,command):return 0,'10.100.0.2/24 ',''
    monkeypatch.setattr(jumphost,'ensure_jumphost_network',lambda *a,**k:dict(status='verified',network_id='b'*64))
    monkeypatch.setattr(jumphost,'collect_authorized_pubkeys',lambda *a:'ssh-ed25519 synthetic-public-key')
    monkeypatch.setattr(jumphost,'allocate_jumphost_ssh_port',lambda *a:2200)
    result=DeployController('fixture.yml')._vm_service_configs(topo,model,Master(),None)
    assert result['dns']['ip']!=result['jumphost']['ip']
    assert result['dns']['ip']!='10.100.0.2' and result['jumphost']['ip']!='10.100.0.2'
    assert compile_service_intent(topo,model,result)['management_plan']==model
