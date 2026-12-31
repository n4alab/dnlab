"""Original inode snapshot protocol; formatting and QEMU remain synthetic."""
from copy import deepcopy
import json
import os
import struct
import uuid

import pytest

from dnlab_runtime.manifest import canonical,fingerprint,RuntimeErrorBase
from dnlab_runtime.vm_storage import VMStorage
from dnlab_runtime.qcow2_header import inspect_header,disk_snapshot,pristine_map
from test_vm_overlay_files import files
from test_qcow2_header import header


def disk_bytes(base,name=None,*,written=False):
    data=bytearray(header(backing=str(base)))+bytearray(3*4096)
    struct.pack_into('>IQ',data,36,1,4096)
    if written:struct.pack_into('>Q',data,4096,0x8000000000004000)
    if name:
        raw=name.encode();struct.pack_into('>IQ',data,60,1,8192)
        struct.pack_into('>QIHHIIQII',data,8192,12288,1,1,len(raw),0,0,0,0,24)
        struct.pack_into('>QQQ',data,8232,0,4096,2**64-1)
        data[8256:8257]=b'1';data[8257:8257+len(raw)]=raw
    return data


@pytest.fixture
def snapshots(files):
    driver,item,operation,state,make,root,base=files
    driver.create(item,operation);item=deepcopy(item);item.update(phase='ready',proof=driver.observe(item,operation))
    path=item['spec']['path'];os.chmod(path,0o600)
    fd=os.open(path,os.O_WRONLY)
    try:os.pwrite(fd,disk_bytes(base),0)
    finally:os.close(fd)
    parent=dict(id=operation,items=[item]);journal=driver.journal
    journal.db.execute('CREATE TABLE vm_storage_intents(id TEXT PRIMARY KEY,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
    def save():
        journal.db.execute('INSERT INTO vm_storage_intents VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,fingerprint=excluded.fingerprint',
                           (operation,canonical(parent),fingerprint(parent)))
    def record():return VMStorage._new_snapshot(uuid.uuid4().hex)
    original_factory=driver.runner_factory
    def runner():
        worker=original_factory();release=worker.release
        def snapshot_release(reference):
            value=worker._read(reference);command=value['command'];target=command['target'].get('snapshot')
            if target is None:return release(reference)
            assert value['phase']=='armed';state['releases']+=1
            fd=value['fd']
            if target['action']=='create':os.pwrite(fd,disk_bytes(base,target['name']),0)
            else:os.pwrite(fd,b'\0'*8,4096)
            os.close(fd);value['fd']=None
            value.update(phase='completed',outcome=dict(reference=deepcopy(reference),exit_code=0,stdout='',stderr=''))
            if state['lost_release']:state['lost_release']=False;raise OSError('synthetic snapshot reply lost')
        worker.release=snapshot_release
        return worker
    driver.runner_factory=runner
    item['baseline']=record();save()
    return driver,item,operation,state,parent,save,record


def test_baseline_and_disk_reset_preserve_original_inode_marker_and_creation(snapshots):
    driver,item,op,state,parent,save,record=snapshots
    original=driver._load(item,op);before=os.stat(item['spec']['path']);marker=os.getxattr(item['spec']['path'],'user.dnlab.vm.overlay')
    driver.snapshot(item,op,item['baseline'],save=save,preflight=lambda:None)
    assert driver.observe(item,op)==item['proof']
    fd=os.open(item['spec']['path'],os.O_RDWR)
    try:os.pwrite(fd,b'\x80'+b'\0'*7,4096)
    finally:os.close(fd)
    reset=record();parent['wipe']=reset;save()
    result=driver.snapshot(item,op,reset,save=save,preflight=lambda:None,baseline=item['baseline']['proof']['snapshot'])
    assert result['phase']=='completed' and driver._load(item,op)==original
    after=os.stat(item['spec']['path']);assert (before.st_dev,before.st_ino)==(after.st_dev,after.st_ino)
    assert os.getxattr(item['spec']['path'],'user.dnlab.vm.overlay')==marker
    assert driver.observe(item,op)==item['proof']
    counts=(state['arms'],state['releases'])
    assert driver.snapshot(item,op,reset,save=save,preflight=lambda:None,baseline=item['baseline']['proof']['snapshot'])==result
    assert (state['arms'],state['releases'])==counts


@pytest.mark.parametrize('fault',['lost_arm','lost_release'])
def test_snapshot_reply_loss_uses_original_worker_without_second_command(snapshots,fault):
    driver,item,op,state,parent,save,record=snapshots
    state[fault]=True
    with pytest.raises(OSError):driver.snapshot(item,op,item['baseline'],save=save,preflight=lambda:None)
    before=state['arms'];driver.snapshot(item,op,item['baseline'],save=save,preflight=lambda:None)
    assert state['arms']==before and item['baseline']['phase']=='completed'


def test_changed_ownership_blocks_snapshot_release(snapshots):
    driver,item,op,state,parent,save,record=snapshots;calls=[]
    def preflight():
        calls.append(True)
        if item['baseline']['phase']=='armed':raise RuntimeError('synthetic owner changed')
    with pytest.raises(RuntimeError,match='owner changed'):
        driver.snapshot(item,op,item['baseline'],save=save,preflight=preflight)
    assert state['releases']==1  # only the original formatter
    assert item['baseline']['phase']=='armed'


@pytest.mark.parametrize('fault',['name','extra-snapshot','inode','marker','l1'])
def test_disk_baseline_guards_reject_foreign_snapshot_or_inode(snapshots,fault):
    driver,item,op,state,parent,save,record=snapshots
    driver.snapshot(item,op,item['baseline'],save=save,preflight=lambda:None)
    path=item['spec']['path']
    if fault=='inode':
        os.rename(path,path+'.original');open(path,'wb').close();os.chown(path,1001,1002)
    elif fault=='marker':os.setxattr(path,'user.dnlab.vm.overlay',b'foreign')
    else:
        fd=os.open(path,os.O_RDWR)
        try:
            if fault=='name':os.pwrite(fd,b'foreign',8257)
            elif fault=='extra-snapshot':os.pwrite(fd,struct.pack('>I',2),60)
            else:os.pwrite(fd,b'\x80'+b'\0'*7,12288)
        finally:os.close(fd)
    with pytest.raises(RuntimeErrorBase):
        if fault=='l1':
            fd=os.open(path,os.O_RDONLY)
            try:disk_snapshot(fd,pristine=True)
            finally:os.close(fd)
        else:driver.observe(item,op)
