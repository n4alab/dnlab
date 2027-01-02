"""GUI catalog façade uses normal multinode transport, without backend fallback."""
import asyncio
import json
from pathlib import Path
import subprocess

import pytest

from app.services.multinode_service import MultinodeService, MultinodeServiceError


def test_gui_catalog_uses_configured_api_and_one_explicit_host(monkeypatch):
    service=MultinodeService();service._api_url='http://synthetic.invalid';service._hosts_file='/etc/dnlab/hosts.yml'
    calls=[];expected={'host':'master','catalog':{'schema_version':2,'templates':[]}}
    async def post(path,payload):calls.append((path,payload));return expected
    monkeypatch.setattr(service,'_api_post',post)
    assert asyncio.run(service.vm_templates())==expected
    assert calls==[('/runtime/templates',{'hosts_file':'/etc/dnlab/hosts.yml','host':'master'})]


def test_api_catalog_failure_is_not_replaced_by_legacy_device_catalog(monkeypatch):
    service=MultinodeService();service._api_url='http://synthetic.invalid'
    async def post(*a):raise MultinodeServiceError('original VM catalog unavailable')
    monkeypatch.setattr(service,'_api_post',post)
    with pytest.raises(MultinodeServiceError,match='original VM catalog unavailable'):
        asyncio.run(service.vm_templates())


def test_gui_catalog_route_requires_authenticated_user():
    from app.views.api.multinode_routes import router
    from app.auth.deps import get_current_user
    route=next(route for route in router.routes if route.path=='/api/runtime/templates')
    assert route.methods=={'GET'}
    assert any(dep.call is get_current_user for dep in route.dependant.dependencies)


def test_vm_topology_roundtrip_never_materializes_container_environment(tmp_path):
    import yaml
    from app.models.node import Node
    from app.models.topology import Topology
    from app.services.containerlab_service import ContainerLabService
    node=Node(name='openwrt',kind='vm',image='sha256:'+'b'*64,
              extra={'management_port':'p00'},mgmt_ipv4='192.0.2.2')
    assert node.to_clab_dict()==dict(kind='vm',image='sha256:'+'b'*64,
                                   management_port='p00',**{'mgmt-ipv4':'192.0.2.2'})
    path=tmp_path/'lab.yml';service=ContainerLabService()
    service.save_topology_to(path,Topology(name='lab',nodes=[node]))
    value=yaml.safe_load(path.read_text())['topology']['nodes']['openwrt']
    assert value['kind']=='vm' and value['image']==node.image and 'env' not in value
    restored=service.load_topology_from_file(path).get_node('openwrt')
    assert restored.kind=='vm' and restored.to_clab_dict()==node.to_clab_dict()


@pytest.mark.parametrize('extra',[{'env':{'CLAB_MGMT_PASSTHROUGH':'false'}},
                                 {'binds':['/host:/guest']},{'cmd':'arbitrary'}])
def test_vm_node_refuses_container_execution_attributes(extra):
    from app.models.node import Node
    node=Node(name='openwrt',kind='vm',image='sha256:'+'b'*64,extra=extra)
    with pytest.raises(ValueError,match='container execution attributes'):node.to_clab_dict()


def test_browser_catalog_uses_ordered_template_ports_and_explicit_management():
    path=Path(__file__).parents[1]/'app/views/static/js/device_catalog.js'
    source=path.read_text()
    script=source+'''
const assert = require('node:assert/strict');
const t = { template_sha256: 'b'.repeat(64), id: 'openwrt',
  hardware: { nics: [{id: 'p00', guest_name: 'eth0'}, {id: 'p01', guest_name: 'eth1'}] },
  management: { mode: 'oob', eligible_ports: ['p00'] } };
DeviceCatalog.setVMTemplates([t]);
const image = 'sha256:' + t.template_sha256;
assert.equal(DeviceCatalog.vmImages()[0].kind, 'vm');
assert.equal(DeviceCatalog.vmImages()[0].full_name, image);
assert.equal(DeviceCatalog.nodeMgmtIface({kind: 'vm', image}), 'p00');
assert.equal(DeviceCatalog.nodeMgmtIface({kind: 'vm', image: 'unavailable'}), null);
assert.equal(DeviceCatalog.kindMgmtIface('vm'), null);
t.management = {mode: 'selected-data', eligible_ports: ['p00', 'p01']};
DeviceCatalog.setVMTemplates([t]);
assert.equal(DeviceCatalog.nodeMgmtIface({kind: 'vm', image}), null);
assert.equal(DeviceCatalog.nodeMgmtIface({kind: 'vm', image, extra: {management_port: 'p01'}}), 'p01');
assert.equal(DeviceCatalog.nodeMgmtIface({kind: 'vm', image, extra: {management_port: 'eth1'}}), null);
'''
    result=subprocess.run(['node','-'],input=script,text=True,capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr


def test_partial_deployment_reaches_the_normal_plan_and_confirmed_continuation():
    source=(Path(__file__).parents[1]/'app/views/static/js/app.js').read_text()
    start=source.index("  Toolbar.on('deploy', async () => {")
    end=source.index('\n  // ── Aggregated VD consoles',start)
    handler=source[start:end]
    script='''
const assert = require('node:assert/strict');
let callback, currentLabId='original-lab', currentLabName='original-name';
let labStatus='partial', plans=[], warnings=[], continuations=0;
const Toolbar={on:(event,fn)=>{assert.equal(event,'deploy');callback=fn;}};
const PlanModal={show:(id,name,options)=>plans.push({id,name,options})};
const showToast=(message)=>warnings.push(message);
const _executeDeploy=()=>{continuations++;};
'''+handler+'''
(async()=>{
  await callback();
  assert.equal(plans.length,1);
  assert.equal(plans[0].id,'original-lab');
  assert.equal(continuations,0);
  plans[0].options.onConfirm();
  assert.equal(continuations,1);
  labStatus='running';await callback();
  assert.equal(plans.length,1);
  assert.equal(warnings.length,1);
  labStatus='stopped';await callback();
  assert.equal(plans.length,2);
  currentLabId=null;await callback();
  assert.equal(plans.length,2);
  assert.equal(warnings.length,2);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
    result=subprocess.run(['node','-'],input=script,text=True,capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr
