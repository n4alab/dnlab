"""Application link dispatch to the qualified native VM bridge primitive.

Kernel and app observation providers are synthetic; the retained TAP journal,
bridge controller, common operation ledger and ownership checks are real.
"""
from copy import deepcopy
from xml.etree import ElementTree as ET
from types import SimpleNamespace

import pytest

from dnlab_runtime.backend import Backend
from dnlab_runtime.engine import Engine
from dnlab_runtime.manifest import RuntimeErrorBase, canonical
from dnlab_runtime.vm_application import VMApplication
from fakes import FakeDocker, FakeLinux
from test_vm_template import template as base_template, instance as base_instance
from test_vm_definition import definition
from test_vm_persistent_taps import persistent
from test_vm_bridge import native_bridge


@pytest.fixture
def template(base_template):
    value=deepcopy(base_template)
    value['hardware']['nics'].append(dict(id='p2',model='e1000',guest_name='mgmt0',role='oob',
                                         address=dict(bus=0,slot=7,function=0)))
    value['management']=dict(mode='oob',eligible_ports=['p2'])
    return value


@pytest.fixture
def instance(base_instance):
    value=deepcopy(base_instance);value['domain']['management_port']='p2'
    value['interfaces']['p2']=dict(tap='dt-oob0',mac='02:00:00:00:00:03',mtu=1500,link_state='up')
    return value


@pytest.fixture
def application_link(native_bridge,template,instance):
    e=native_bridge;vm=e.vm;birth=e.retained['birth'];journal=vm.definitions.journal
    spec=dict(kind='vm',template_sha256=birth['template_sha256'],management_port='p2',
              interfaces={port:{k:nic[k] for k in ('mac','mtu','link_state')} for port,nic in instance['interfaces'].items()})
    journal.db.execute('INSERT INTO nodes VALUES(?,?,?,?,?)',(birth['lab_id'],birth['node_id'],1,canonical(spec),'running'))
    ports=[]
    for nic,item in zip(template['hardware']['nics'],e.retained['items']):
        xml=ET.fromstring(item['spec']['interface_xml'])
        ports.append(dict(id=nic['id'],host_interface=item['spec']['tap']['name'],
                          ifindex=item['proof']['link']['ifindex'],mac=xml.find('mac').get('address'),mtu=1500))
    class Application(VMApplication):
        local_bridges=True
        def __init__(self):
            super().__init__(journal,resolve_template=lambda sha:deepcopy(template),
                             prepare_start=lambda *a:None,observe=lambda *a:None)
        def ports(self,lab,node):
            assert (lab,node)==(birth['lab_id'],birth['node_id']);vm.taps.observe(vm.operation)
            return dict(interfaces=deepcopy(ports),vm_binding=dict(creator_operation_id=vm.operation))
        def tap_authority(self,operation):assert operation==vm.operation;return vm.taps
    docker=FakeDocker();engine=Engine(journal,Backend(docker,FakeLinux()),vm_application=Application())
    engine.links.bridge_manager=e.manager;e.manager.vm_taps=None
    request=dict(schema_version=1,kind='bridge',request_id='data',lab_id=birth['lab_id'],link_id='native-data',action='create',
        endpoints=[dict(node_id=birth['node_id'],host_interface=port['host_interface'],expected_node_revision=1) for port in ports[:2]],
        spec=dict(mtu=1500))
    return SimpleNamespace(native=e,engine=engine,docker=docker,request=request,ports=ports,birth=birth)


def test_vm_application_bridge_uses_native_port_authority_and_preserves_guest_host_mac_distinction(application_link):
    e=application_link
    assert e.ports[0]['mac']!=e.native.sources[0]['address']
    planned=e.engine.links.plan(e.request)
    assert planned['mutations_performed'] is False
    operation=e.engine.links.submit(e.request)
    assert e.engine.links.execute(operation['id'])['phase']=='completed'
    assert e.native.manager.vm_taps is e.native.vm.taps and not e.docker.calls
    assert e.native.vm.taps.observe(e.native.vm.operation)['phase']=='retained'
    remove={**e.request,'request_id':'remove-data','action':'delete'};remove.pop('spec')
    operation=e.engine.links.submit(remove)
    assert e.engine.links.execute(operation['id'])['phase']=='completed'
    assert e.native.vm.taps.observe(e.native.vm.operation)['phase']=='retained'
    assert not e.docker.calls


@pytest.mark.parametrize('fault',['management','foreign-port','revision','vxlan'])
def test_vm_application_link_refuses_unqualified_endpoint_without_native_mutation(application_link,fault):
    e=application_link;request=deepcopy(e.request);before=deepcopy(e.native.linux.calls)
    if fault=='management':request['endpoints'][0]['host_interface']=e.ports[2]['host_interface']
    elif fault=='foreign-port':request['endpoints'][0]['host_interface']='foreign-tap'
    elif fault=='revision':request['endpoints'][0]['expected_node_revision']=2
    else:
        edge=request['endpoints'][0]
        request=dict(schema_version=1,request_id='vxlan',lab_id=e.birth['lab_id'],link_id='native-vxlan',action='create',
                     **edge,spec=dict(vni=100,underlay='eth0',local='192.0.2.1',remote='192.0.2.2',mtu=1500))
    with pytest.raises(RuntimeErrorBase):e.engine.links.plan(request)
    assert e.native.linux.calls==before and not e.docker.calls
