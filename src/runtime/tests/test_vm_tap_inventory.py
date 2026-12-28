"""Readonly numeric inventory: synthetic responses, pinned-FD transport checked."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
import stat
import subprocess
from types import SimpleNamespace

import pytest

from dnlab_runtime import vm_tap_inventory as inventory
from dnlab_runtime.manifest import RuntimeErrorBase


@pytest.fixture
def dump():
    link=dict(ifname='dtp-test',ifindex=40,address='02:00:00:00:00:fe',mtu=1500,
        flags=['BROADCAST','MULTICAST'],linkinfo=dict(info_kind='tun',info_data=dict(
            type='tap',pi=False,vnet_hdr=True,multi_queue=False,persist=True,user='dnlab-libvirt',group='dnlab-libvirt')))
    row=dict(ifname='dtp-test',flags=['tap','persist','vnet_hdr'],user=1001,group=1002)
    return [link],[row]


def test_names_are_diagnostic_and_numeric_credentials_authoritative(dump):
    links,rows=dump;original=deepcopy(links)
    result=inventory.correlate(links,rows,list(reversed(rows)))
    assert result[0]['linkinfo']['info_data']['user']==1001
    assert result[0]['linkinfo']['info_data']['group']==1002
    assert links==original


def test_empty_tun_inventory_still_requires_real_link_inventory():
    lo=dict(ifname='lo',ifindex=1)
    assert inventory.correlate([lo],[],[])==[lo]
    with pytest.raises(RuntimeErrorBase):inventory.correlate([],[],[])


@pytest.mark.parametrize('fault',['name','index','uid','gid','mode','persist','pi','vnet','missing','duplicate','duplicate-link','duplicate-index'])
def test_incomplete_ambiguous_or_changed_inventory_is_refused(dump,fault):
    links,before=dump;after=deepcopy(before)
    if fault=='name':after[0]['ifname']='foreign'
    elif fault=='index':links[0]['ifindex']=True
    elif fault=='uid':after[0]['user']=1003
    elif fault=='gid':before[0]['group']=after[0]['group']='dnlab-libvirt'
    elif fault=='mode':links[0]['linkinfo']['info_data']['type']='tun'
    elif fault in ('persist','pi','vnet'):
        key={'vnet':'vnet_hdr'}.get(fault,fault);links[0]['linkinfo']['info_data'][key]=not links[0]['linkinfo']['info_data'][key]
    elif fault=='missing':before.clear();after.clear()
    elif fault=='duplicate':before.append(deepcopy(before[0]));after=deepcopy(before)
    elif fault=='duplicate-link':links.append(deepcopy(links[0]))
    else:links.append(dict(ifname='other',ifindex=links[0]['ifindex']))
    with pytest.raises(RuntimeErrorBase):inventory.correlate(links,before,after)


@pytest.fixture
def transport(dump,monkeypatch):
    links,rows=dump;info=os.stat('/proc/thread-self/ns/net')
    scope=dict(boot_id='12345678-1234-4234-8234-123456789abc',device=info.st_dev,inode=info.st_ino)
    profile=dict(path='/usr/bin/ip',sha256='a'*64,identity=[1792,42,stat.S_IFREG|0o755,0,0,1234,15,16])
    state=dict(calls=[],scope=deepcopy(scope),binary=profile['identity'][:],responses=[rows,links,rows],exit=0,stderr=b'')
    @contextmanager
    def opener(path):
        assert path=='/usr/bin/ip';yield 77
    def proof(fd,sha):
        assert (fd,sha)==(77,profile['sha256']);return tuple(state['binary'])
    monkeypatch.setattr(inventory,'binary_proof',proof)
    monkeypatch.setattr(inventory.TapInventory,'_binary_identity',lambda self,fd:
        inventory.require(state['binary']==profile['identity'],'original iproute2 inode/metadata changed'))
    def run(argv,**options):
        index=len(state['calls']);state['calls'].append((argv,options))
        if state.get('timeout'):raise subprocess.TimeoutExpired(argv,5)
        body=json.dumps(state['responses'][index]).encode()
        if state.get('json'):body=state['json']
        if state.get('drift'):state['scope']['inode']+=1
        return SimpleNamespace(returncode=state['exit'],stdout=body,stderr=state['stderr'])
    source=inventory.TapInventory(profile,scope,read_context=lambda:deepcopy(state['scope']),run=run,opener=opener)
    return source,state,scope,profile


def test_transport_uses_only_original_fd_and_fixed_queries(transport):
    source,state,_,_=transport;result=source()
    assert result[0]['linkinfo']['info_data']['user']==1001
    assert [argv[1:] for argv,_ in state['calls']]==[list(inventory.NUMERIC),list(inventory.LINKS),list(inventory.NUMERIC)]
    for argv,options in state['calls']:
        assert argv[0]=='/usr/bin/ip' and options['executable']=='/proc/self/fd/77'
        assert options['pass_fds']==(77,) and options['stdin']==subprocess.DEVNULL
        assert options['timeout']==5 and options['close_fds'] is True and options['cwd']=='/'
        assert options['env']==inventory.ENVIRONMENT


@pytest.mark.parametrize('fault',['inode','context','thread','exit','stderr','json','duplicate-key','timeout','during'])
def test_failed_queries_do_not_retry_or_return_partial_inventory(transport,monkeypatch,fault):
    source,state,scope,_=transport
    if fault=='inode':state['binary'][1]+=1
    elif fault=='context':state['scope']['inode']+=1
    elif fault=='thread':
        original=os.stat
        def wrong(path,*args,**kwargs):
            if path=='/proc/thread-self/ns/net':return SimpleNamespace(st_dev=scope['device'],st_ino=scope['inode']+1)
            return original(path,*args,**kwargs)
        monkeypatch.setattr(inventory.os,'stat',wrong)
    elif fault=='exit':state['exit']=1
    elif fault=='stderr':state['stderr']=b'unexpected'
    elif fault=='json':state['json']=b'not-json'
    elif fault=='duplicate-key':state['json']=b'[{"ifname":"a","ifname":"b","flags":["tap"]}]'
    elif fault=='timeout':state['timeout']=True
    else:state['drift']=True
    with pytest.raises((RuntimeErrorBase,subprocess.TimeoutExpired)):source()
    assert len(state['calls'])<=1


def layout_request():
    return dict(nonce='1'*32,name='dtp-test',ifindex=40,vnet_header=True)


def inventories(state, *pairs):
    state['responses']=[deepcopy(value) for links,rows in pairs for value in (rows,links,rows)]


def test_layout_shares_only_bracketed_readonly_inventory(transport,dump):
    source,state,_,_=transport
    inventories(state,dump,dump,dump)
    with source.observe_layout([layout_request()]):
        original=source()
        for _ in range(9):
            changed=source();changed[0]['mtu']=999
            assert source()==original
        assert len(state['calls'])==3
    assert len(state['calls'])==6
    assert source()==original
    assert len(state['calls'])==9


@pytest.mark.parametrize('fault',['mac','owner','replaced-index'])
def test_layout_late_change_is_rejected_before_acceptance(transport,dump,fault):
    source,state,_,_=transport;after=deepcopy(dump)
    if fault=='mac':after[0][0]['address']='02:00:00:00:00:01'
    elif fault=='owner':after[1][0]['user']=1003
    else:
        after[0][0]['ifname']='foreign';after[1][0]['ifname']='foreign'
    inventories(state,dump,after,after)
    accepted=[]
    with pytest.raises(RuntimeErrorBase,match='layout changed'):
        with source.observe_layout([layout_request()]):assert source()
        accepted.append(True)
    assert not accepted
    assert source()[0]['ifname']==after[0][0]['ifname']
    assert len(state['calls'])==9


def test_layout_allows_unrelated_links_without_adopting_them(transport,dump):
    source,state,_,_=transport;after=deepcopy(dump)
    after[0].append(dict(ifname='unrelated',ifindex=99))
    inventories(state,dump,after)
    with source.observe_layout([layout_request()]):
        assert len(source())==1
    assert source._layout_snapshot is None
    assert len(state['calls'])==6


def test_layout_body_failure_discards_snapshot(transport,dump):
    source,state,_,_=transport;after=deepcopy(dump);after[0][0]['mtu']=1400
    inventories(state,dump,after)
    with pytest.raises(ValueError,match='consumer failed'):
        with source.observe_layout([layout_request()]):
            assert source()[0]['mtu']==1500
            raise ValueError('consumer failed')
    assert source()[0]['mtu']==1400
    assert len(state['calls'])==6


def test_layout_cached_read_still_checks_namespace(transport,dump):
    source,state,_,_=transport;inventories(state,dump)
    with pytest.raises(RuntimeErrorBase,match='namespace changed'):
        with source.observe_layout([layout_request()]):
            state['scope']['inode']+=1
            source()
    assert source._layout_snapshot is None


def test_inventory_authenticates_the_pinned_executable_at_both_ends(transport,monkeypatch):
    source,state,_,_=transport;original=inventory.binary_proof;calls=[]
    def authenticate(fd,sha):
        calls.append((fd,sha));return original(fd,sha)
    monkeypatch.setattr(inventory,'binary_proof',authenticate)
    assert source() and len(state['calls'])==3 and len(calls)==2


def test_layout_observations_are_local_to_each_thread(transport,dump,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier,local
    source,_,_,_=transport;thread=local();barrier=Barrier(2)
    def fresh():return deepcopy(thread.rows)
    monkeypatch.setattr(source,'_fresh',fresh)
    def observe(mtu):
        thread.rows=deepcopy(dump[0]);thread.rows[0]['mtu']=mtu
        with source.observe_layout([layout_request()]):
            barrier.wait(timeout=3)
            assert source()[0]['mtu']==mtu
        assert source._layout_snapshot is None
        return mtu
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(observe,mtu) for mtu in (1400,1500)]
        assert [future.result(timeout=5) for future in futures]==[1400,1500]
    assert source._layout_snapshot is None



@pytest.fixture
def sysfs(transport,tmp_path,monkeypatch):
    source,state,_,_=transport;root=tmp_path/'net';root.mkdir();link=root/'dtp-test';link.mkdir()
    attrs=dict(ifindex='40',address='02:00:00:00:00:fe',mtu='1500',ifalias='dnlab-vm:original',
               flags='0x1002',tun_flags='0x5802',owner='1001',group='1002')
    for key,value in attrs.items():(link/key).write_text(value+'\n')
    monkeypatch.setattr(inventory,'NET',str(root))
    return source,state,root,link,attrs


def test_owned_kernel_link_does_not_enumerate_or_execute_iproute(sysfs):
    source,state,root,_,_=sysfs
    (root/'unrelated-disappearing-link').mkdir()
    row=source.link('dtp-test')[0]
    assert row['ifindex']==40 and row['ifalias']=='dnlab-vm:original'
    assert row['linkinfo']['info_data']==dict(type='tap',pi=False,vnet_hdr=True,multi_queue=False,persist=True,user=1001,group=1002)
    assert source.link('absent')==[] and state['calls']==[]


@pytest.mark.parametrize('fault',['owner','flags','inode','number','namespace'])
def test_owned_kernel_link_rejects_changed_or_invalid_original(sysfs,monkeypatch,fault):
    source,state,root,link,attrs=sysfs;observe=source._sysfs_link;calls=[]
    def read(fd,name):
        result=observe(fd,name)
        if not calls:
            calls.append(True)
            if fault=='inode':
                link.rename(root/'original');link.mkdir()
                for key,value in attrs.items():(link/key).write_text(value+'\n')
            elif fault=='namespace':state['scope']['inode']+=1
            else:(link/({'flags':'tun_flags','number':'ifindex'}.get(fault,fault))).write_text(
                {'owner':'1003','flags':'0x1802','number':'invalid'}[fault]+'\n')
        return result
    monkeypatch.setattr(source,'_sysfs_link',read)
    with pytest.raises(RuntimeErrorBase):source.link('dtp-test')
    assert state['calls']==[]


def test_foreign_non_tun_link_is_visible_and_never_adopted(sysfs):
    source,_,_,link,_=sysfs;(link/'tun_flags').unlink()
    value=source.link('dtp-test')
    assert len(value)==1 and value[0].get('linkinfo',{}).get('info_kind') is None


def test_failed_transport_preserves_actual_exit_and_error_diagnostics(transport):
    source,state,_,_=transport;state['exit']=1;state['stderr']=b'Failed to get interface information'
    with pytest.raises(RuntimeErrorBase,match='Failed to get interface information') as error:source()
    assert '"exit_code": 1' in str(error.value) and '"stdout_bytes":' in str(error.value)
