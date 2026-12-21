"""Local TAP deletion exclusion; all kernel effects are synthetic."""
from contextlib import contextmanager
from copy import deepcopy
import errno
import os
import stat
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_tap_device import IFREQ,TUNSETIFF,TUNGETIFF,IFF_TAP,IFF_NO_PI,IFF_VNET_HDR
from dnlab_runtime.vm_tap_retention import PersistentTapKernel,PERSIST


@pytest.mark.parametrize('fault',[None,'busy','replaced','configuration','namespace','flags','multiqueue'])
def test_delete_holds_original_single_queue_until_original_link_removed(monkeypatch,fault):
    import dnlab_runtime.vm_tap_retention as module
    spec=dict(name='dtp-delete',nonce='a'*32,ifindex=None,vnet_header=True)
    scope=dict(boot_id='12345678-1234-4234-8234-123456789abc',device=4,inode=12345)
    identity=dict(device=53,inode=800)
    row=dict(ifname=spec['name'],ifindex=17,address='02:00:00:00:00:01',mtu=1500,
             ifalias='dnlab-vm:original',linkinfo=dict(info_kind='tun',info_data=dict(
                 type='tap',pi=False,vnet_hdr=True,multi_queue=False,persist=True,user=1001,group=1002)))
    rows=[row];state=dict(attached=False,closed=False,deletes=0,fds=[])
    kernel=PersistentTapKernel(inventory=lambda:deepcopy(rows),read_context=lambda:scope)
    proof=dict(context=scope,spec_sha256=fingerprint(spec),kernel_identity=identity,
               link=kernel.projection(row))
    def checked_scope(expected):
        assert expected==scope
        if state['attached'] and fault=='namespace':raise RuntimeErrorBase('namespace changed')
    monkeypatch.setattr(kernel,'_scope',checked_scope)
    @contextmanager
    def pin(spec,scope,expected=None,*,removing=False):
        assert expected==identity
        checked_scope(scope)
        if state['attached'] and fault=='replaced':raise RuntimeErrorBase('original inode changed')
        yield identity
    monkeypatch.setattr(kernel,'pin',pin)
    opened=os.open;fstat=os.fstat;closed=os.close
    def open_tun(path,flags,*args,**kwargs):
        if path!='/dev/net/tun':return opened(path,flags,*args,**kwargs)
        fd=opened('/dev/null',os.O_RDWR|os.O_CLOEXEC);state['fds'].append(fd);return fd
    def device(fd):
        if fd in state['fds']:return SimpleNamespace(st_mode=stat.S_IFCHR|0o600,st_rdev=os.makedev(10,200))
        return fstat(fd)
    def close(fd):
        if fd in state['fds']:state['closed']=True
        return closed(fd)
    def ioctl(fd,command,arg):
        assert fd in state['fds'] and not state['closed']
        if command==TUNSETIFF:
            assert IFREQ.unpack(arg)==(spec['name'].encode().ljust(16,b'\0'),IFF_TAP|IFF_NO_PI|IFF_VNET_HDR)
            if fault=='busy':raise OSError(errno.EBUSY,'QEMU already attached')
            state['attached']=True
            if fault=='configuration':row['mtu']+=1
            return arg
        assert command==TUNGETIFF
        flags=IFF_TAP|IFF_NO_PI|IFF_VNET_HDR|PERSIST
        return IFREQ.pack(spec['name'].encode(),flags ^ (IFF_VNET_HDR if fault=='flags' else 0))
    monkeypatch.setattr(module.os,'open',open_tun)
    monkeypatch.setattr(module.os,'fstat',device)
    monkeypatch.setattr(module.os,'close',close)
    monkeypatch.setattr(module.fcntl,'ioctl',ioctl)
    def remove(scope,packet):
        assert state['attached'] and not state['closed'] and scope==proof['context']
        state['deletes']+=1;rows.clear()
    monkeypatch.setattr(kernel,'_netlink',remove)
    if fault=='multiqueue':row['linkinfo']['info_data']['multi_queue']=True;proof['link']=kernel.projection(row)
    if fault:
        with pytest.raises((RuntimeErrorBase,OSError)):kernel.delete(spec,scope,proof)
        assert state['deletes']==0 and rows
    else:
        kernel.delete(spec,scope,proof)
        assert state['deletes']==1 and kernel.absent(spec,scope,proof)
    for fd in state['fds']:
        with pytest.raises(OSError) as error:fstat(fd)
        assert error.value.errno==errno.EBADF
