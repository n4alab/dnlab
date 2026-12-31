"""Template projection → existing FFD placement → VM-only logical manifest."""
from copy import deepcopy
import json

import pytest

from dnlab_multinode.models.topology import VDNode, Link, RealNet, RealNetLink
from dnlab_multinode.services.custom_runtime import RuntimeClient, CustomRuntimeError
from dnlab_multinode.services.resources import vm_resources, ResourceError
from dnlab_multinode.services.runtime_manifest import compile_vm_initial, bind_vm_interfaces, NativeManifestError
from dnlab_multinode.services.scheduler import compute_schedule, ScheduleError
from dnlab_multinode.services.vm_catalog import validate_catalog
from .test_vm_runtime_client import SSH, CAPS, JOURNAL


@pytest.fixture
def catalog():
    nics=[dict(id='p0'+str(i),guest_name='eth'+str(i),model='virtio',role='oob' if i==0 else 'data',
               address=dict(bus=0,slot=5+i,function=0)) for i in range(3)]
    return dict(schema_version=2,journal_id=JOURNAL,templates=[dict(template_sha256='b'*64,id='openwrt',
        hardware=dict(arch='x86_64',machine='pc-i440fx-10.0',cpu='host',vcpus=2,memory_mib=256,nics=nics),
        management=dict(mode='oob',eligible_ports=['p00']),shutdown_method='openwrt-serial-poweroff')])


def test_catalog_client_binds_once_and_exposes_only_public_descriptors(catalog):
    ssh=SSH([{**CAPS,'template_catalog':True},catalog])
    assert RuntimeClient(ssh).templates()==catalog
    assert len(ssh.calls)==2 and '--expected-journal-id '+JOURNAL in ssh.calls[1][0]
    assert ssh.calls[1][0].endswith('templates')
    ssh=SSH([catalog]);assert RuntimeClient(ssh).bound_to(JOURNAL).templates()==catalog
    assert len(ssh.calls)==1  # already admitted journal: no repeated capability request


@pytest.mark.parametrize('fault',['journal','duplicate','private','cpu','nic','management','shutdown'])
def test_catalog_rejects_ambiguous_or_private_descriptors(catalog,fault):
    item=catalog['templates'][0]
    if fault=='journal':catalog['journal_id']='0'*32
    elif fault=='duplicate':catalog['templates'].append(deepcopy(item))
    elif fault=='private':item['bootstrap']={'password':'synthetic'}
    elif fault=='cpu':item['hardware']['vcpus']=True
    elif fault=='nic':item['hardware']['nics'][1]['address']=item['hardware']['nics'][0]['address']
    elif fault=='management':item['management']['eligible_ports']=['p01']
    else:item['shutdown_method']='force'
    with pytest.raises(CustomRuntimeError):validate_catalog(catalog,journal_id=JOURNAL)


@pytest.fixture
def vm_topology(topo_factory):
    nodes={name:VDNode(name,'vm','sha256:'+'b'*64,mgmt_ipv4='192.0.2.'+str(i+2),
                      mgmt_mac='02:00:00:00:00:'+format(i+1,'02x')) for i,name in enumerate(('R1','R2'))}
    return topo_factory(nodes=nodes,links=[Link('R1','p01','R2','p01')],num_workers=1)


def identities(topo):
    return {name:{'p0'+str(i):dict(mac=node.mgmt_mac if i==0 else '02:00:00:'+format(n+1,'02x')+':00:'+format(i,'02x'),
                                mtu=1500,link_state='up') for i in range(3)}
            for n,(name,node) in enumerate(sorted(topo.nodes.items()))}


def compiled(topo,catalog,host_factory):
    catalogs={'master':catalog,'worker1':{**catalog,'journal_id':'e'*32,'templates':[]}}
    requirements,eligible=vm_resources(topo.nodes,catalogs)
    plan=compute_schedule(topo,requirements,host_factory({'master':(8,4096),'worker1':(8,4096)}),
                          placement_preferences={'R1':'worker1'},eligible_hosts=eligible)
    targets={'master':dict(host='master',socket_path='/run/dnlab-runtime/runtime.sock',container_name=None)}
    return compile_vm_initial(topo,plan,batch_id='deploy',targets=targets,catalogs=catalogs,nic_identities=identities(topo)),plan


def test_vm_resources_use_exact_template_and_existing_scheduler_eligibility(vm_topology,catalog,host_factory):
    before=deepcopy((vm_topology,catalog));value,plan=compiled(vm_topology,catalog,host_factory)
    assert (vm_topology,catalog)==before
    assert plan.assignments['master'].cpu_used==4 and plan.assignments['master'].ram_mb_used==512
    assert not plan.assignments['worker1'].vd_names
    assert value['runtime_journals']=={'master':JOURNAL}
    for member in value['members']:
        assert member['request']['schema_version']==2 and member['request']['spec']['kind']=='vm'
        assert member['request']['spec']['management_port']=='p00'
        assert 'container_name' not in member['request']['spec']
    assert value['links'][0]['endpoint_a']==dict(node='R1',port='p01')
    assert 'host_endpoint' not in json.dumps(value) and 'tap' not in json.dumps(value)
    assert value['management_attachments'][0]['mac']==vm_topology.nodes['R1'].mgmt_mac


def test_normal_vm_inputs_scope_management_to_placement_and_keep_original_nic_identities(vm_topology,catalog,host_factory):
    from dnlab_multinode.services.runtime_manifest import vm_deployment_inputs
    vm_topology.raw['management_networks']={'default':{'ipv4-subnet':'192.0.2.0/24','ipv4-gw':'192.0.2.254'}}
    before=deepcopy(vm_topology)
    _,plan=compiled(vm_topology,catalog,host_factory)
    targets={h:dict(host=h,socket_path='/run/native.sock',container_name=None) for h in vm_topology.all_hosts}
    inputs=vm_deployment_inputs(vm_topology,plan,catalogs={'master':catalog},targets=targets)
    assert set(inputs['topology'].all_hosts)==set(inputs['management_targets'])=={'master'}
    assert inputs['topology'].nodes['R1'].management_port=='p00'
    assert inputs['nic_identities']['R1']['p00']['mac']==vm_topology.nodes['R1'].mgmt_mac
    assert set(inputs['nic_identities']['R1'])=={'p00','p01','p02'}
    assert 'host_interface' not in json.dumps(inputs['nic_identities'])
    retry=vm_deployment_inputs(inputs['topology'],inputs['plan'],catalogs=inputs['catalogs'],
        targets=inputs['management_targets'],management_plan=inputs['management_plan'])
    assert retry['nic_identities']==inputs['nic_identities'] and retry['management_plan']==inputs['management_plan']
    assert vm_topology==before


def test_management_only_master_is_retained_when_all_vms_are_placed_on_worker(vm_topology,catalog,host_factory):
    from dnlab_multinode.services.runtime_manifest import vm_deployment_inputs
    vm_topology.raw['management_networks']={'default':{'ipv4-subnet':'192.0.2.0/24','ipv4-gw':'192.0.2.254'}}
    requirements,eligible=vm_resources(vm_topology.nodes,{'worker1':catalog})
    plan=compute_schedule(vm_topology,requirements,host_factory({'master':(0,0),'worker1':(8,4096)}),eligible_hosts=eligible)
    targets={h:dict(host=h,socket_path='/run/native.sock',container_name=None) for h in vm_topology.all_hosts}
    inputs=vm_deployment_inputs(vm_topology,plan,catalogs={'worker1':catalog},targets=targets)
    assert set(inputs['targets'])=={'worker1'} and set(inputs['management_targets'])=={'master','worker1'}


@pytest.mark.parametrize('fault',['tag','container','unavailable','conflicting-hardware'])
def test_template_resource_requirements_never_use_docker_defaults(vm_topology,catalog,fault):
    catalogs={'master':catalog}
    if fault=='tag':vm_topology.nodes['R1'].image='openwrt:latest'
    elif fault=='container':vm_topology.nodes['R1'].kind='linux'
    elif fault=='unavailable':catalog['templates']=[]
    else:
        catalogs['worker1']=deepcopy(catalog);catalogs['worker1']['templates'][0]['hardware']['memory_mib']=999
    with pytest.raises((CustomRuntimeError,ResourceError)):vm_resources(vm_topology.nodes,catalogs)


@pytest.mark.parametrize('fault',['management-data','unknown-port','duplicate-port','mac','extra','generation','placement'])
def test_vm_compiler_refuses_changed_identity_or_unqualified_topology(vm_topology,catalog,host_factory,fault):
    if fault=='management-data':vm_topology.links[0].source_iface='p00'
    elif fault=='unknown-port':vm_topology.links[0].source_iface='eth1'
    elif fault=='duplicate-port':vm_topology.links.append(deepcopy(vm_topology.links[0]))
    elif fault=='mac':vm_topology.nodes['R2'].mgmt_mac=vm_topology.nodes['R1'].mgmt_mac
    elif fault=='extra':vm_topology.nodes['R1'].extra={'binds':['/host:/guest']}
    if fault in ('generation','placement'):
        value,plan=compiled(vm_topology,catalog,host_factory)
        if fault=='placement':plan.assignments['master'].vd_names.remove('R2')
        with pytest.raises(NativeManifestError):compile_vm_initial(vm_topology,plan,batch_id='deploy',
            targets={'master':value['members'][0]['target']},catalogs={'master':catalog},
            nic_identities=identities(vm_topology),lab_generation=True if fault=='generation' else 1)
    else:
        with pytest.raises(NativeManifestError):compiled(vm_topology,catalog,host_factory)


def test_host_eligibility_is_complete_and_cannot_be_bypassed_by_sticky_placement(vm_topology,catalog,host_factory):
    resources,eligible=vm_resources(vm_topology.nodes,{'master':catalog})
    with pytest.raises(ScheduleError,match='eligibility'):compute_schedule(vm_topology,resources,
        host_factory({'master':(8,4096)}),eligible_hosts={'R1':{'master'}})


@pytest.mark.parametrize('offline',[None,'worker1','all'])
@pytest.mark.parametrize('native',[False,True])
def test_normal_plan_uses_vm_catalog_instead_of_image_extraction(vm_topology,catalog,host_factory,monkeypatch,offline,native):
    from dnlab_multinode.controllers import plan as module
    from dnlab_multinode.services import custom_runtime
    vm_topology.mgmt.ipv4_subnet='192.0.2.0/24';vm_topology.mgmt.ipv4_gw='192.0.2.1'
    vm_topology.mgmt.ipv6_subnet='2001:db8:20::/64';vm_topology.mgmt.ipv6_gw='2001:db8:20::1'
    vm_topology.native_management=native
    class SSHHost:
        def __init__(self,host):self.host=host;self.connected=False;self.closed=False
        def connect(self):
            if offline in (self.host,'all'):raise OSError('synthetic host powered off')
            self.connected=True
        def close(self):self.closed=True
    clients={host:SSHHost(host) for host in vm_topology.all_hosts};original_clients=dict(clients)
    monkeypatch.setattr(module,'parse_topology',lambda *a,**k:vm_topology)
    monkeypatch.setattr(module.state_svc,'load_state',lambda *a:None)
    monkeypatch.setattr(module,'create_clients',lambda hosts:clients)
    monkeypatch.setattr(module,'gather_host_resources',lambda c:host_factory({host:(8,4096) for host in c}))
    monkeypatch.setattr(module,'load_placement_preferences',lambda *a:{})
    def forbidden(*a,**k):raise AssertionError('Docker image fallback attempted')
    monkeypatch.setattr(module,'extract_resources',forbidden)
    monkeypatch.setattr(module,'check_images_on_hosts',forbidden)
    class Runtime:
        def __init__(self,ssh):self.ssh=ssh
        def templates(self):
            assert self.ssh.connected
            return catalog if self.ssh is clients['master'] else {**catalog,'journal_id':'e'*32,'templates':[]}
    monkeypatch.setattr(custom_runtime,'RuntimeClient',Runtime)
    planner=module.PlanController('/synthetic/lab.yml')
    if offline=='all':
        with pytest.raises(module.PlanError,match='No reachable host'):planner.run()
        assert all(c.closed for c in original_clients.values())
        return
    plan=planner.run()
    assert plan.assignments['master'].vd_names==['R1','R2']
    assert planner.vd_resources['R1'].cpu==2 and planner.vd_resources['R1'].ram_mb==256
    assert planner.runtime_targets['master']['container_name'] is None
    if native:assert planner.topo.nodes['R1'].management_port=='p00'
    assert all(c.closed for c in original_clients.values())
    if offline=='worker1':assert set(planner.vm_catalogs)==set(plan.assignments)=={'master'}


def test_catalog_browsing_connects_only_requested_inventory_host(catalog,monkeypatch):
    from types import SimpleNamespace
    from dnlab_multinode.services import vm_catalog, ssh as ssh_module, custom_runtime
    calls=[]
    class SSHHost:
        def connect(self):calls.append('connect')
        def close(self):calls.append('close')
    client=SSHHost()
    def clients(hosts):
        assert set(hosts)=={'master'};return {'master':client}
    monkeypatch.setattr(ssh_module,'create_clients',clients)
    monkeypatch.setattr(custom_runtime,'RuntimeClient',lambda ssh:SimpleNamespace(templates=lambda:catalog))
    config=SimpleNamespace(master=SimpleNamespace(name='master'),workers={'worker1':object()})
    assert vm_catalog.catalog_for_host(config)==dict(host='master',catalog=catalog)
    assert calls==['connect','close']
    with pytest.raises(CustomRuntimeError,match='inventory'):vm_catalog.catalog_for_host(config,'unknown')
    assert calls==['connect','close']


def test_vm_topology_automatically_uses_native_management_model(tmp_path):
    from dnlab_multinode.services.config import parse_topology
    from dnlab_multinode.services.hosts_config import _parse_hosts_dict
    from .test_hosts_config import _base_raw
    path=tmp_path/'lab.yml'
    path.write_text('name: demo\ntopology:\n  nodes:\n    R1:\n      kind: vm\n      image: sha256:'+ 'b'*64 +'\n      management_port: p00\n')
    topo=parse_topology(path,hosts_config=_parse_hosts_dict(_base_raw()))
    assert topo.native_management and topo.nodes['R1'].management_port=='p00'


def test_vm_compilation_binds_management_to_original_ledger(tmp_path,catalog,host_factory):
    from dnlab_multinode.services.config import parse_topology
    from dnlab_multinode.services.hosts_config import _parse_hosts_dict
    from dnlab_multinode.services.management_segments import resolve,validate_compilation,SegmentError
    from .test_hosts_config import _base_raw
    path=tmp_path/'lab.yml'
    path.write_text('name: demo\ntopology:\n  nodes:\n    R1:\n      kind: vm\n      image: sha256:'+ 'b'*64 +'\n      management_port: p00\n')
    topo,model=resolve(parse_topology(path,hosts_config=_parse_hosts_dict(_base_raw())))
    resources,eligible=vm_resources(topo.nodes,{'master':catalog})
    plan=compute_schedule(topo,resources,host_factory({'master':(8,4096)}),eligible_hosts=eligible)
    value=compile_vm_initial(topo,plan,batch_id='deploy',catalogs={'master':catalog},
        targets={'master':dict(host='master',socket_path='/run/native.sock',container_name=None)},
        nic_identities=identities(topo),management_plan=model)
    validate_compilation(value,'demo')
    value['management_attachments'][0]['mac']='02:ff:ff:ff:ff:ff'
    with pytest.raises(SegmentError,match='original ledger'):validate_compilation(value,'demo')


def port_bindings(compilation):
    owners={};observed={}
    for i,member in enumerate(compilation['members']):
        request=member['request'];node=request['node_id']
        binding=dict(workload_type='vm',journal_id=JOURNAL,creator_operation_id=format(i+1,'032x'),
            domain_uuid=f'12345678-1234-4234-8234-{i+1:012x}',generation=1,template_sha256='b'*64,
            process_record_sha256='c'*64,console_endpoint_sha256='d'*64)
        owners[node]=dict(workload_type='vm',journal_id=JOURNAL,birth_request_id=request['request_id'],revision=1,vm_binding=binding)
        observed[node]=dict(schema_version=2,journal_id=JOURNAL,lab_id=request['lab_id'],node_id=node,
            revision=1,vm_binding=deepcopy(binding),context=dict(boot_id='12345678-1234-4234-8234-123456789abc',device=4,inode=100),
            interfaces=[dict(id=port,host_interface=f'rt-actual-{i}-{n}',ifindex=100+i*10+n,
                            proof_sha256='e'*64,**nic) for n,(port,nic) in enumerate(request['spec']['interfaces'].items())])
    return owners,observed


def test_logical_links_use_original_runtime_names_not_coordinator_naming(vm_topology,catalog,host_factory):
    value,_=compiled(vm_topology,catalog,host_factory);owners,observed=port_bindings(value)
    bound=bind_vm_interfaces(value,owners,observed)
    assert bound['links'][0]['endpoint_a']['host_interface']=='rt-actual-0-1'
    assert bound['links'][0]['endpoint_b']['host_interface']=='rt-actual-1-1'
    assert bound['management_attachments'][0]['host_interface']=='rt-actual-0-0'
    assert bound['contexts']=={'master':observed['R1']['context']}


@pytest.mark.parametrize('fault',['generation','mac','namespace','index','missing-port'])
def test_runtime_interface_binding_refuses_foreign_or_incomplete_endpoint(vm_topology,catalog,host_factory,fault):
    value,_=compiled(vm_topology,catalog,host_factory);owners,observed=port_bindings(value)
    if fault=='generation':observed['R1']['vm_binding']['generation']=2
    elif fault=='mac':observed['R1']['interfaces'][0]['mac']='02:ff:ff:ff:ff:ff'
    elif fault=='namespace':observed['R2']['context']['inode']+=1
    elif fault=='index':observed['R2']['interfaces'][0]['ifindex']=observed['R1']['interfaces'][0]['ifindex']
    else:observed['R1']['interfaces'].pop()
    with pytest.raises(NativeManifestError):bind_vm_interfaces(value,owners,observed)
