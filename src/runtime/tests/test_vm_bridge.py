"""Native VM port generations with the existing bridge; all kernel I/O is inert."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.bridge import BridgeManager
from dnlab_runtime.bridge_identity import BridgeIdentity
from dnlab_runtime.manifest import Conflict, RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_tap_retention import PersistentTapKernel
from test_bridge import Linux
from test_vm_persistent_taps import persistent
from test_vm_definition import definition, template, instance


@pytest.fixture
def native_bridge(persistent):
    e=persistent;create=e.kernel.create
    def create_port(*args,**kwargs):
        proof=create(*args,**kwargs)
        proof['link'].update(address='02:00:00:00:01:'+format(proof['link']['ifindex']%256,'02x'),
                             mtu=1500,master=None)
        e.state['links'][proof['link']['ifname']]=deepcopy(proof)
        return proof
    e.kernel.create=create_port
    e.taps.prepare(e.operation,e.scope,e.requests);retained=e.taps.apply(e.operation)
    linux=Linux();linux.identity=deepcopy(e.scope)
    linux.records=[dict(ifname=p['proof']['link']['ifname'],ifindex=p['proof']['link']['ifindex'],
        ifalias=p['proof']['alias'],address=p['proof']['link']['address'],mtu=1500,flags=[],
        linkinfo=dict(info_kind='tun',info_data=dict(type='tap',pi=False,vnet_hdr=True,
            multi_queue=False,persist=True,user=p['proof']['uid'],group=p['proof']['gid'])))
        for p in retained['items']]
    linux.rules={row['ifname']:{} for row in linux.records}
    linux.egress={row['ifname']:[] for row in linux.records}
    def observe(spec,context,proof,*,masters=None):
        row=next((row for row in linux.records if row['ifname']==spec['name']),None)
        if row is None or spec['name'] not in e.state['links']:raise Conflict('original kernel TAP missing')
        actual=deepcopy(e.state['links'][spec['name']])
        actual['link'].update(ifindex=row['ifindex'],address=row['address'],mtu=row['mtu'],
                              alias=row.get('ifalias'),master=row.get('master'))
        actual['alias']=row.get('ifalias')
        if masters is not None:
            if actual['link']['master'] not in masters:raise Conflict('foreign TAP master')
            actual['link']['master']=proof['link']['master']
        if actual!=proof:raise Conflict('original kernel TAP changed')
        return deepcopy(proof)
    e.kernel.observe=observe;e.kernel.inventory=linux.links
    identity=BridgeIdentity(retained['birth']['lab_id'],'native-data')
    manager=BridgeManager(e.definitions.journal,linux,vm_taps=e.taps)
    return SimpleNamespace(vm=e,manager=manager,linux=linux,identity=identity,
                           sources=linux.links(),retained=retained)


def test_native_ports_stay_owned_across_bridge_attach_replay_and_cleanup(native_bridge):
    e=native_bridge
    payload=e.manager.create(e.identity,sources=e.sources)
    assert set(payload['config']['vm_ports'])=={row['ifname'] for row in e.sources}
    assert e.vm.taps.observe(e.vm.operation)==e.retained
    assert all(row.get('master')==e.identity.kernel_name and 'UP' in row['flags'] for row in e.linux.records[:2])
    count=len(e.linux.calls)
    assert e.manager.create(e.identity,sources=e.sources)==payload and len(e.linux.calls)==count
    e.manager.delete(e.identity)
    assert e.linux.records==e.sources and not e.linux.qd and not e.linux.forward
    assert e.vm.taps.observe(e.vm.operation)==e.retained
    count=len(e.linux.calls);e.manager.delete(e.identity);assert len(e.linux.calls)==count


def test_unqualified_tap_or_another_lab_cannot_allocate_a_bridge(native_bridge):
    e=native_bridge
    manager=BridgeManager(e.vm.definitions.journal,e.linux)
    with pytest.raises(RuntimeErrorBase,match='port authority'):manager.create(e.identity,sources=e.sources)
    with pytest.raises(RuntimeErrorBase,match='original lab'):
        e.manager.create(BridgeIdentity('another-lab','data'),sources=e.sources)
    assert e.linux.calls==[] and e.vm.state['deletes']==0


@pytest.mark.parametrize('fault',['kernel','binding','foreign-member'])
def test_native_generation_conflicts_preserve_the_link_and_ports(native_bridge,fault):
    e=native_bridge;e.manager.create(e.identity,sources=e.sources);count=len(e.linux.calls)
    if fault=='kernel':e.vm.state['links'][e.sources[0]['ifname']]['kernel_identity']['inode']+=1
    elif fault=='binding':
        row=e.manager.row(e.identity.digest);row['payload']['config']['vm_ports'][e.sources[0]['ifname']]['birth_sha256']='f'*64
        e.manager.save(e.identity,row['payload'],row['phase'])
    else:e.linux.records.append(dict(ifname='foreign',ifindex=99,master=e.identity.kernel_name))
    with pytest.raises(RuntimeErrorBase):e.vm.taps.observe(e.vm.operation)
    with pytest.raises(RuntimeErrorBase):e.manager.delete(e.identity)
    assert len(e.linux.calls)==count and e.vm.state['deletes']==0


def test_vm_port_is_rechecked_after_the_attach_checkpoint(native_bridge,monkeypatch):
    e=native_bridge;save=e.manager.save
    def changed(identity,payload,phase):
        save(identity,payload,phase)
        if payload['step']=='attach':e.vm.state['links'][e.sources[0]['ifname']]['kernel_identity']['inode']+=1
    monkeypatch.setattr(e.manager,'save',changed)
    with pytest.raises(RuntimeErrorBase):e.manager.create(e.identity,sources=e.sources)
    assert not any('master' in call for call in e.linux.calls)
    assert e.vm.state['deletes']==0


def test_closing_lab_can_observe_original_ports_without_authorizing_tap_mutations(native_bridge):
    from dnlab_runtime.lab_closure import put
    e=native_bridge;lab=e.retained['birth']['lab_id'];journal=e.vm.definitions.journal
    put(journal,lab,dict(closure_id='a'*32,generation=1,phase='closing',stops={}))
    calls=deepcopy(e.linux.calls)
    assert e.vm.taps.observe(e.vm.operation)==e.retained
    assert e.vm.taps.bridge_ports(lab,e.sources)
    with pytest.raises(RuntimeErrorBase,match='closing'):
        e.vm.taps._local(e.retained)
    assert e.linux.calls==calls and e.vm.state['deletes']==0
    put(journal,lab,dict(closure_id='a'*32,generation=2,phase='open',stops={}))
    with pytest.raises(RuntimeErrorBase,match='generation'):
        e.vm.taps.observe(e.vm.operation)


def test_bridge_replacement_during_port_observation_is_rejected(native_bridge):
    e=native_bridge;e.manager.create(e.identity,sources=e.sources);observe=e.vm.kernel.observe
    def changed(*args,**kwargs):
        result=observe(*args,**kwargs)
        if kwargs.get('masters') is not None:
            next(row for row in e.linux.records if row['ifname']==e.identity.kernel_name)['ifindex']+=1
        return result
    e.vm.kernel.observe=changed
    with pytest.raises(RuntimeErrorBase,match='bridge identity changed'):e.vm.taps.observe(e.vm.operation)
    assert e.vm.state['deletes']==0


def test_kernel_observation_keeps_all_identity_checks_with_an_authorized_master(native_bridge,monkeypatch):
    e=native_bridge;row=e.linux.records[0];spec=e.vm.requests[0]
    kernel=PersistentTapKernel(inventory=e.linux.links,read_context=lambda:e.vm.scope)
    monkeypatch.setattr(kernel,'_scope',lambda scope:None)
    @contextmanager
    def pin(spec,scope,identity):yield identity
    monkeypatch.setattr(kernel,'pin',pin)
    proof=dict(context=e.vm.scope,spec_sha256=fingerprint(spec),kernel_identity=dict(device=1,inode=2),
               link=kernel.projection(row))
    row['master']='owned-bridge'
    with pytest.raises(RuntimeErrorBase):kernel.observe(spec,e.vm.scope,proof)
    assert kernel.observe(spec,e.vm.scope,proof,masters=('owned-bridge',20))==proof
    row['address']='02:ff:ff:ff:ff:ff'
    with pytest.raises(RuntimeErrorBase):kernel.observe(spec,e.vm.scope,proof,masters=('owned-bridge',20))
    row['address']=proof['link']['address'];row['master']='foreign-bridge'
    with pytest.raises(RuntimeErrorBase):kernel.observe(spec,e.vm.scope,proof,masters=('owned-bridge',20))


@pytest.mark.parametrize('fault',[None,'user','group','persist','pi','multi_queue','missing_header'])
def test_backend_header_negotiation_keeps_original_birth_and_other_tun_guards(native_bridge,monkeypatch,fault):
    e=native_bridge;row=e.linux.records[0];spec=e.vm.requests[0]
    kernel=PersistentTapKernel(inventory=e.linux.links,read_context=lambda:e.vm.scope)
    monkeypatch.setattr(kernel,'_scope',lambda scope:None)
    @contextmanager
    def pin(spec,scope,identity):yield identity
    monkeypatch.setattr(kernel,'pin',pin)
    proof=dict(context=e.vm.scope,spec_sha256=fingerprint(spec),kernel_identity=dict(device=1,inode=2),
               link=kernel.projection(row));original=deepcopy(proof)
    tun=row['linkinfo']['info_data'];tun['vnet_hdr']=False
    if fault in ('user','group'):tun[fault]+=1
    elif fault=='missing_header':tun.pop('vnet_hdr')
    elif fault:tun[fault]=not tun[fault]
    if fault:
        with pytest.raises(RuntimeErrorBase):kernel.observe(spec,e.vm.scope,proof)
    else:
        assert kernel.observe(spec,e.vm.scope,proof)==proof
        tun['vnet_hdr']=True
        assert kernel.observe(spec,e.vm.scope,proof)==proof
    assert proof==original
