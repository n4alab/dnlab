"""Original management worker journal + native retained TAP, synthetic kernel."""
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import fingerprint, RuntimeErrorBase, Conflict
from dnlab_runtime.management_authority import assignment
from test_vm_persistent_taps import persistent, definition, template, instance, directories


@pytest.fixture
def managed(persistent,tmp_path,monkeypatch):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);e.taps.apply(e.operation)
    plan=dict(lab=e.taps.read(e.operation)['birth']['lab_id'],generation='a'*32,vrf='vrf-original',table=1234,
        segments={'default':dict(bridge='br-original',vxlan='vx-original',vni=1234,underlay='eth0',
                                 local='192.0.2.1',remotes=[],address='198.18.0.1/24')})
    rows=[dict(ifname='vrf-original',ifindex=100,address='02:00:00:00:00:01',ifalias='original-vrf',
               flags=['UP'],linkinfo=dict(info_kind='vrf',info_data=dict(table=1234))),
          dict(ifname='br-original',ifindex=101,address='02:00:00:00:00:02',ifalias='original-bridge',
               flags=['UP'],master=100,linkinfo=dict(info_kind='bridge'))]
    identities={r['ifname']:{**{k:r[k] for k in ('ifname','ifindex','address','ifalias')},
                           'kind':r['linkinfo']['info_kind']} for r in rows}
    binding=dict(plan=plan,context=e.scope,segment='default',resources=identities)
    record=dict(plan=plan,context=e.scope,phase='active',resources={name:dict(phase='active',identity=value)
                for name,value in identities.items()},cleaned_segments=[])
    root=tmp_path/'management';root.mkdir(mode=0o700)
    lock=root/'.lock';lock.touch(mode=0o600)
    path=root/(fingerprint(['management-host-v1',plan['lab']])+'.json')
    path.write_text(json.dumps(record));path.chmod(0o600)
    e.taps.management_directory=str(root)
    observe=e.kernel.observe;writes=[]
    def current(spec,scope,proof,*,masters=None):
        actual=e.state['links'][spec['name']];master=actual['link'].pop('master',None)
        # Match the real kernel projection: administrative flags are mutable
        # attachment state, not part of the immutable TAP birth receipt.
        flags=actual['link'].pop('flags',None)
        try:
            if masters is None and master is not None or masters is not None and master not in masters:
                raise Conflict('foreign TAP master')
            return observe(spec,scope,proof)
        finally:
            if master is not None:actual['link']['master']=master
            if flags is not None:actual['link']['flags']=flags
    def set_master(spec,scope,proof,index):
        writes.append(index);link=e.state['links'][spec['name']]['link'];link['master']=index or None
        if index:link['flags']=list(set(link.get('flags',[]))|{'UP'})
    monkeypatch.setattr(e.kernel,'observe',current)
    monkeypatch.setattr(e.kernel,'inventory',lambda:deepcopy(rows),raising=False)
    monkeypatch.setattr(e.kernel,'_link',lambda spec,scope:deepcopy(e.state['links'][spec['name']]['link']),raising=False)
    monkeypatch.setattr(e.kernel,'set_master',set_master,raising=False)
    return SimpleNamespace(e=e,binding=binding,record=record,path=path,rows=rows,writes=writes,
                           name=e.requests[0]['name'])


def test_original_management_attachment_survives_observation_and_detaches_without_recreation(managed):
    m=managed;e=m.e
    assert e.taps.management(e.operation,m.name,m.binding)['phase']=='stable'
    assert m.writes==[101]
    assert e.taps.observe(e.operation)['phase']=='retained'
    assert e.taps.management(e.operation,m.name,m.binding)['phase']=='stable'
    assert m.writes==[101]
    assert e.taps.detach_management(e.operation)['phase']=='detached'
    assert e.taps.observe(e.operation)['phase']=='retained' and m.writes==[101,0]
    assert e.state['creates']==len(e.requests)


def test_original_attached_but_down_port_is_enabled_without_recreating_it(managed):
    m=managed;e=m.e
    original=e.taps.management(e.operation,m.name,m.binding)
    e.state['links'][m.name]['link']['flags']=[]
    assert e.taps.management(e.operation,m.name,m.binding)==original
    assert m.writes==[101,101] and e.state['creates']==len(e.requests)
    assert 'UP' in e.state['links'][m.name]['link']['flags']


def test_attachment_ack_without_enabled_port_does_not_publish_stable(managed,monkeypatch):
    m=managed;e=m.e
    def incomplete(spec,scope,proof,index):
        m.writes.append(index);e.state['links'][spec['name']]['link']['master']=index
    monkeypatch.setattr(e.kernel,'set_master',incomplete)
    with pytest.raises(RuntimeErrorBase,match='not administratively up'):
        e.taps.management(e.operation,m.name,m.binding)
    assert assignment(e.taps.journal,m.record['plan']['lab'],e.taps.read(e.operation)['birth']['node_id'])['phase']=='pending'


@pytest.mark.parametrize('index,flags,change',[(101,1,1),(0,0,0)])
def test_native_management_packet_changes_only_up_flag_when_attaching(monkeypatch,index,flags,change):
    from contextlib import nullcontext
    import struct
    from dnlab_runtime.vm_tap_retention import PersistentTapKernel
    kernel=PersistentTapKernel(inventory=lambda:[],read_context=lambda:{})
    packets=[]
    monkeypatch.setattr(kernel,'pin',lambda *args,**kwargs:nullcontext())
    monkeypatch.setattr(kernel,'_link',lambda *args:{'ifindex':50})
    monkeypatch.setattr(kernel,'_netlink',lambda scope,packet:packets.append(packet(7,8)))
    kernel.set_master({}, {}, {'kernel_identity':{},'link':{'ifindex':50}},index)
    assert struct.unpack_from('=BBHiII',packets[0],16)[3:]==(50,flags,change)
    assert struct.unpack_from('=HHI',packets[0],32)==(8,10,index)


@pytest.mark.parametrize('fault',['generation','context','alias','index','inactive','foreign-master','other-lab'])
def test_management_attachment_refuses_changed_originals_before_mutation(managed,fault):
    m=managed;e=m.e
    if fault=='generation':m.record['plan']={**m.record['plan'],'generation':'b'*32}
    elif fault=='context':m.record['context']={**m.record['context'],'inode':9999}
    elif fault=='alias':m.rows[1]['ifalias']='foreign'
    elif fault=='index':m.rows[1]['ifindex']=9999
    elif fault=='inactive':m.record['phase']='cleaned'
    elif fault=='other-lab':m.binding['plan']={**m.binding['plan'],'lab':'another'}
    else:e.state['links'][m.name]['link']['master']=9999
    m.path.write_text(json.dumps(m.record))
    with pytest.raises(RuntimeErrorBase):e.taps.management(e.operation,m.name,m.binding)
    assert not m.writes
    assert assignment(e.taps.journal,m.record['plan']['lab'],e.taps.read(e.operation)['birth']['node_id']) is None


def test_lost_attachment_ack_reuses_original_pending_assignment_without_another_mutation(managed,monkeypatch):
    m=managed;e=m.e;write=e.kernel.set_master
    def lost(*args):write(*args);raise OSError('lost original netlink ACK')
    monkeypatch.setattr(e.kernel,'set_master',lost)
    with pytest.raises(OSError):e.taps.management(e.operation,m.name,m.binding)
    assert m.writes==[101]
    monkeypatch.setattr(e.kernel,'set_master',write)
    assert e.taps.management(e.operation,m.name,m.binding)['phase']=='stable'
    assert m.writes==[101]


def test_invalid_saved_attachment_phase_is_not_rewritten_or_mutated(managed):
    from dnlab_runtime.management_authority import put
    m=managed;e=m.e;owner=e.taps.management(e.operation,m.name,m.binding)
    birth=e.taps.read(e.operation)['birth']
    with e.taps.journal.transaction():put(e.taps.journal,birth['lab_id'],birth['node_id'],{**owner,'phase':'foreign'})
    before=e.taps.journal.db.total_changes
    with pytest.raises(RuntimeErrorBase,match='assignment phase differs'):e.taps.management(e.operation,m.name,m.binding)
    assert e.taps.journal.db.total_changes==before and m.writes==[101]


def test_unrelated_management_growth_preserves_original_selected_bridge(managed):
    m=managed;e=m.e
    m.record['plan']=deepcopy(m.record['plan'])
    m.record['plan']['segments']['another']={**m.record['plan']['segments']['default'],'bridge':'br-another','vxlan':'vx-another','vni':5678}
    m.path.write_text(json.dumps(m.record))
    assert e.taps.management(e.operation,m.name,m.binding)['phase']=='stable'
    assert e.taps.observe(e.operation)['phase']=='retained'


def test_changed_selected_segment_is_not_accepted_as_unrelated_growth(managed):
    m=managed;m.record['plan']=deepcopy(m.record['plan']);m.record['plan']['segments']['default']['vni']+=1
    m.path.write_text(json.dumps(m.record))
    with pytest.raises(RuntimeErrorBase):m.e.taps.management(m.e.operation,m.name,m.binding)
    assert not m.writes
