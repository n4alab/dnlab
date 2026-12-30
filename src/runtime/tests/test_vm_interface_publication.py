"""Original retained TAP identities crossing the application boundary."""
from copy import deepcopy
from types import SimpleNamespace
from xml.etree import ElementTree as ET
import threading

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, canonical, fingerprint
from dnlab_runtime.libvirt_xml import OWNER_NS
from dnlab_runtime.vm_application import VMApplication
from dnlab_runtime.vm_application_host import NativeVMStartFactory
from test_vm_application import request
from test_vm_initial_start import initial, directories, definition, template
from test_vm_template import instance
from test_vm_persistent_taps import persistent
from test_vm_bridge import native_bridge


@pytest.fixture
def published(initial):
    e=initial;journal=e.definitions.journal;original=e.definitions.read(e.operation)
    raw=request(e.args[1],lab=original['birth']['lab_id'],node=original['birth']['node_id'],key=original['request_id'])
    xml=ET.fromstring(original['xml'])
    raw['spec']['management_port']=xml.find('metadata/{'+OWNER_NS+'}owner').get('management_port')
    ports=[]
    for i,(nic,interface) in enumerate(zip(e.args[1]['hardware']['nics'],xml.findall('devices/interface'))):
        value=dict(mac=interface.find('mac').get('address'),mtu=int(interface.find('mtu').get('size')),
                   link_state=interface.find('link').get('state'))
        raw['spec']['interfaces'][nic['id']]=value
        ports.append(dict(id=nic['id'],host_interface=interface.find('target').get('dev'),
                          ifindex=100+i,proof_sha256='e'*64,**value))
    journal.db.execute('INSERT INTO operations(id,lab,node,request_id,payload,hash,phase) VALUES(?,?,?,?,?,?,?)',
        (e.operation,raw['lab_id'],raw['node_id'],raw['request_id'],canonical(raw),fingerprint(raw),'queued'))
    def prepare(operation,wanted):
        assert operation==e.operation and wanted==raw;e.driver.prepare(*e.args);return e.driver
    result=dict(context=deepcopy(e.args[3]),interfaces=ports)
    def observe(operation,receipt):return dict(domain_uuid=receipt['birth']['uuid'],state='running',
                                              process_record_sha256=receipt['process_record_sha256'])
    def interfaces(operation,receipt):
        assert operation==e.operation and e.driver.read(operation)['receipt']==receipt
        return deepcopy(result)
    app=VMApplication(journal,resolve_template=lambda sha:deepcopy(e.args[1]),prepare_start=prepare,
                      observe=observe,interfaces=interfaces)
    assert app.execute(e.operation)['phase']=='completed'
    return app,raw,result,e


def test_published_ports_preserve_original_mapping_and_have_no_host_paths(published):
    app,request,expected,e=published;before=e.definitions.journal.db.total_changes
    result=app.ports(request['lab_id'],request['node_id'])
    assert result['interfaces']==expected['interfaces'] and result['context']==expected['context']
    assert result['vm_binding']==e.definitions.journal.get(e.operation)['vm_binding']
    assert result['revision']==1 and 'container_id' not in result
    assert e.definitions.journal.db.total_changes==before


def test_interface_route_requires_original_journal_and_returns_committed_binding(published,tmp_path):
    from dnlab_runtime.backend import Backend
    from dnlab_runtime.engine import Engine
    from dnlab_runtime.transport import Client,Server
    from fakes import FakeDocker,FakeLinux
    app,request,expected,e=published;path=str(tmp_path/'s')
    journal=e.definitions.journal
    with Server(path,Engine(journal,Backend(FakeDocker(),FakeLinux()),vm_application=app)) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        route='/v1/nodes/'+request['lab_id']+'/'+request['node_id']+'/interfaces'
        try:
            with pytest.raises(RuntimeErrorBase,match='original journal binding'):Client(path).request('GET',route)
            value=Client(path,expected_journal_id=journal.identity).request('GET',route)
            assert value['interfaces']==expected['interfaces']
            assert value['vm_binding']==journal.get(e.operation)['vm_binding']
        finally:server.shutdown();thread.join(2)


@pytest.mark.parametrize('fault',['order','mac','index','namespace','name'])
def test_port_publication_rejects_replaced_original_identity(published,fault):
    app,request,result,e=published
    if fault=='order':result['interfaces'].reverse()
    elif fault=='mac':result['interfaces'][0]['mac']='02:ff:ff:ff:ff:ff'
    elif fault=='index':result['interfaces'][1]['ifindex']=result['interfaces'][0]['ifindex']
    elif fault=='namespace':result['context']['inode']+=1
    else:result['interfaces'][0]['host_interface']='/host/path'
    with pytest.raises(RuntimeErrorBase):app.ports(request['lab_id'],request['node_id'])


def test_factory_reads_original_persistent_taps_and_rejects_kernel_replacement(native_bridge,template):
    e=native_bridge.vm;factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    saved=dict(phase='running',receipt={'original':'synthetic QEMU observation'},birth=e.taps.read(e.operation)['birth'],
               template=template,tap_context=e.scope)
    factory.controllers={e.operation:SimpleNamespace(initial=SimpleNamespace(read=lambda op:deepcopy(saved)),taps=e.taps)}
    factory.observe=lambda op,receipt:dict(state='running')
    result=factory.interface_bindings(e.operation,saved['receipt'])
    assert [port['host_interface'] for port in result['interfaces']]==[item['spec']['tap']['name'] for item in e.taps.read(e.operation)['items']]
    assert [port['ifindex'] for port in result['interfaces']]==[item['proof']['link']['ifindex'] for item in e.taps.read(e.operation)['items']]
    native_bridge.linux.records[0]['ifindex']+=1000
    with pytest.raises(RuntimeErrorBase,match='kernel TAP changed'):
        factory.interface_bindings(e.operation,saved['receipt'])
