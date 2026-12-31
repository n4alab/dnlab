"""VM batches hand off the existing released infrastructure ownership proof."""
from copy import deepcopy
import pytest

from tests.test_runtime_initial_deploy import world
from tests.test_native_lifecycle_parser import segmented
from tests.test_runtime_management_parent import managed
from tests.test_vm_catalog_compilation import catalog
from tests.test_vm_initial_deployment import VMClient
from dnlab_multinode.controllers.runtime_deploy import RuntimeInitialDeployment


@pytest.mark.parametrize('explicit_identities',[True,False])
def test_vm_batch_uses_original_management_parent_without_container_network_fields(managed,catalog,explicit_identities):
    world,topo,schedule,options=managed
    old,store,clients,engines,_=world
    hosts={host:VMClient() for host in clients}
    for host,client in hosts.items():client.journal=clients[host].engine.journal.identity
    calls=[]
    for host,client in hosts.items():
        def attach(lab,node,*,original_binding,connection,host=host):
            calls.append((host,node,deepcopy(original_binding),deepcopy(connection)))
            return dict(attachment=dict(phase='stable'))
        client.vm_management=attach
    batch=RuntimeInitialDeployment(store,lambda target:hosts[target['host']],
                                   management_clients={h:c.ssh for h,c in clients.items()})
    descriptor=deepcopy(catalog)
    template=descriptor['templates'][0]
    template['hardware']['nics']=[{**template['hardware']['nics'][0],'id':'eth0'}]
    template['management']['eligible_ports']=['eth0']
    identities={}
    for node in topo.nodes.values():
        node.kind='vm';node.image='sha256:'+'b'*64;node.env={};node.extra={}
        identities[node.name]={'eth0':dict(mac=node.mgmt_mac,mtu=1500,link_state='up')}
    options={**options,'catalogs':{h:{**descriptor,'journal_id':c.journal} for h,c in hosts.items()},
             'nic_identities':identities}
    if not explicit_identities:options.pop('nic_identities')
    batch.prepare_managed_topology(topo,schedule,'vm-deploy','management',**options)
    assert batch.advance('demo','vm-deploy')['phase']=='applying' and not calls
    for client in hosts.values():client.complete()
    assert batch.advance('demo','vm-deploy')['phase']=='completed'
    assert len(calls)==len(topo.nodes)
    for host,node,binding,connection in calls:
        intent=batch.management_usage.get('demo','vm-deploy')['intent']
        assert connection['plan']==intent['plans'][host]
        assert connection['context']==intent['proofs'][host]['kernel']['proof']['context']
        bridge=connection['plan']['segments'][connection['segment']]['bridge']
        assert set(connection['resources'])=={bridge,connection['plan']['vrf']}
        assert binding==batch.bindings('demo','vm-deploy')[node]['vm_binding']
