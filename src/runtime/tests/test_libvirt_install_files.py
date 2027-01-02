"""Only temporary files: no host accounts, units, daemons or network operations."""
from copy import deepcopy
import hashlib
import os
from pathlib import Path

import pytest

from dnlab_runtime.libvirt_install_files import InstallationFiles, MARKER
from dnlab_runtime.journal import Journal
from dnlab_runtime.manifest import Conflict,canonical,fingerprint


@pytest.mark.parametrize('fault',[None,'same-boot','host','uuid','device','inode','marker','contents','mode','durability'])
def test_postboot_device_requalification_preserves_original_birth(files,fault):
    """Synthetic previous boot: same filesystem/inodes, different loop number."""
    adapter,item,root=files
    current=adapter.create(item,'install')
    birth=adapter._birth(item,'install')
    historical=deepcopy(birth)
    old_device=current['identity']['device']+100
    historical['parent']['device']=old_device
    historical['file']['device']=old_device
    historical['proof']['identity']['device']=old_device
    if fault=='durability':historical['phase']='durability_pending'
    adapter.journal.db.execute('UPDATE libvirt_install_file_births SET payload=?,fingerprint=? WHERE operation_id=? AND nonce=?',
        (canonical(historical),fingerprint(historical),'install',item['nonce']))
    item=deepcopy(item);item.update(phase='created',proof=deepcopy(historical['proof']))
    previous=dict(host_id='master',boot_id='old',namespaces={k:dict(device=4,inode=i+1)
        for i,k in enumerate(('pid','mnt','net','user'))})
    context=deepcopy(previous);context['boot_id']='current'
    filesystem=dict(uuid='11111111-2222-4333-8444-555555555555',previous_device=old_device,
                    device=current['identity']['device'],type='ext4')
    observed={k:filesystem[k] for k in ('uuid','device','type')}
    if fault=='same-boot':context=deepcopy(previous)
    elif fault=='host':context['host_id']='foreign'
    elif fault=='uuid':observed['uuid']='66666666-7777-4888-8999-aaaaaaaaaaaa'
    elif fault=='device':observed['device']+=1
    elif fault=='inode':
        path=root/'config/session.conf';marker=os.getxattr(path,MARKER)
        path.rename(path.with_suffix('.original'));path.write_text(item['spec']['content'])
        os.chmod(path,0o644);os.setxattr(path,MARKER,marker)
    elif fault=='marker':os.setxattr(root/'config/session.conf',MARKER,b'foreign')
    elif fault=='contents':(root/'config/session.conf').write_text('foreign\n')
    elif fault=='mode':os.chmod(root/'config/session.conf',0o600)
    reader=InstallationFiles(root,journal=adapter.journal,readonly=True)
    before=adapter._birth(item,'install')
    arguments=dict(previous_context=previous,current_context=context,filesystem=filesystem,
                   observe_filesystem=lambda fd:deepcopy(observed))
    if fault:
        with pytest.raises((Conflict,OSError)):reader.requalify_postboot(item,'install',**arguments)
    else:
        assert reader.requalify_postboot(item,'install',**arguments)==current
        with pytest.raises(Conflict):reader.observe(item,'install')
        with pytest.raises(Conflict):adapter.requalify_postboot(item,'install',**arguments)
    assert adapter._birth(item,'install')==before


@pytest.fixture
def files(tmp_path):
    (tmp_path/'config').mkdir()
    spec=dict(key='file:/config/session.conf',kind='file',path='/config/session.conf',
        uid=os.getuid(),gid=os.getgid(),mode=0o644,content='listen_tcp = 0\n')
    spec['sha256']=hashlib.sha256(spec['content'].encode()).hexdigest()
    item=dict(spec=spec,nonce='a'*32,phase='create_requested',proof=None)
    journal=Journal(tmp_path/'journal')
    yield InstallationFiles(tmp_path,journal=journal),item,tmp_path
    journal.close()


def test_exclusive_birth_is_recoverable_and_never_overwrites(files):
    adapter,item,root=files
    assert adapter.observe(item,'install') is None
    receipt=adapter.create(item,'install')
    assert receipt==adapter.observe(item,'install')
    assert (root/'config/session.conf').read_text()==item['spec']['content']
    with pytest.raises((FileExistsError,Conflict)):adapter.create(item,'install')
    assert receipt==InstallationFiles(root,journal=adapter.journal).observe(item,'install')


def test_directory_request_is_durable_before_mkdir_and_is_not_a_birth(files):
    from dnlab_runtime.libvirt_provisioning import ProvisioningWindow
    adapter,file_item,root = files
    with pytest.raises(Conflict,match='directory request ordering'):
        adapter.directory_requested(file_item,'directory-case')
    item = dict(spec=dict(key='directory:/config/child',kind='directory',path='/config/child',
                          uid=os.getuid(),gid=os.getgid(),mode=0o700),nonce='d'*32)
    assert adapter.directory_requested(item,'directory-case') is False
    agreement = dict(operation_id='directory-case',context={'synthetic':True},
                     targets=[item['spec']['key']],nonce='e'*32)
    calls = []
    def before_mkdir():
        calls.append(True)
        if len(calls)==2:raise OSError('stopped after pre-mkdir intent')
        return agreement
    with pytest.raises(OSError,match='pre-mkdir intent'):
        adapter.create(item,'directory-case',window=ProvisioningWindow(agreement,before_mkdir))
    assert adapter.directory_requested(item,'directory-case') is True
    assert not (root/'config/child').exists()
    with pytest.raises(Conflict,match='birth missing'):
        adapter.recover(item,'directory-case',window=ProvisioningWindow(agreement,lambda:agreement))
    assert not (root/'config/child').exists()


def test_post_mkdir_window_failure_preserves_identified_recoverable_birth(files):
    from dnlab_runtime.libvirt_provisioning import ProvisioningWindow
    adapter, _, root = files
    item = dict(spec=dict(key='directory:/config/child', kind='directory', path='/config/child',
        uid=os.getuid(), gid=os.getgid(), mode=0o700), nonce='c'*32)
    agreement = dict(operation_id='directory-case', context={'synthetic': True},
        targets=[item['spec']['key']], nonce='e'*32)

    def check():
        if (root/'config/child').exists():
            raise OSError('synthetic census changed after mkdir')
        return agreement

    with pytest.raises(OSError, match='census changed'):
        adapter.create(item, 'directory-case', window=ProvisioningWindow(agreement, check))
    birth = adapter._birth(item, 'directory-case')
    info = (root/'config/child').stat()
    assert birth['file'] == dict(device=info.st_dev, inode=info.st_ino)
    assert birth['phase'] == 'durability_pending'
    assert os.getxattr(root/'config/child', MARKER) == adapter._marker(item, 'directory-case')
    result = adapter.recover(item, 'directory-case',
        window=ProvisioningWindow(agreement, lambda: agreement))
    assert result['identity']['inode'] == info.st_ino


def test_readonly_observer_uses_existing_births_without_initializing_or_writing(files,monkeypatch):
    import sqlite3
    import threading
    from types import SimpleNamespace
    adapter,item,root=files
    receipt=adapter.create(item,'install')
    db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row
    adapter.journal.db.backup(db)
    db.execute('PRAGMA query_only=ON')
    journal=SimpleNamespace(db=db,lock=threading.RLock(),execution_lock=threading.RLock())
    monkeypatch.setattr(os,'fsync',lambda *args:pytest.fail('readonly observer cannot fsync'))
    before=db.total_changes
    try:
        readonly=InstallationFiles(root,journal=journal,readonly=True)
        assert readonly.observe(item,'install')==receipt
        with pytest.raises(Conflict,match='readonly'):readonly.create(item,'install')
        with pytest.raises(Conflict,match='readonly'):readonly.recover(item,'install')
        assert db.total_changes==before
    finally:db.close()


@pytest.mark.parametrize('fault',['nonce','intent','content','mode','hardlink','missing-marker'])
def test_observation_rejects_replacements_and_unqualified_files(files,fault):
    adapter,item,root=files;adapter.create(item,'install');path=root/'config/session.conf'
    operation='install';request=deepcopy(item)
    if fault=='nonce':request['nonce']='b'*32
    elif fault=='intent':operation='other'
    elif fault=='content':path.write_text('foreign')
    elif fault=='mode':path.chmod(0o600)
    elif fault=='hardlink':os.link(path,root/'foreign-link')
    else:os.removexattr(path,MARKER)
    before=path.read_bytes()
    with pytest.raises(Conflict):adapter.observe(request,operation)
    assert path.read_bytes()==before


def test_symlink_leaf_and_parent_never_write_foreign_file(files):
    adapter,item,root=files;foreign=root/'foreign';foreign.mkdir();target=foreign/'target';target.write_text('preserve')
    (root/'config/session.conf').symlink_to(target)
    with pytest.raises((FileExistsError,Conflict)):adapter.create(item,'install')
    with pytest.raises(Conflict):adapter.observe(item,'install')
    (root/'config/session.conf').unlink();(root/'config').rmdir();(root/'config').symlink_to(foreign)
    with pytest.raises(OSError):adapter.create(item,'install')
    assert target.read_text()=='preserve' and not (foreign/'session.conf').exists()


def test_fsync_failure_retains_uncertain_file_without_retry(files,monkeypatch):
    adapter,item,root=files
    def fail(fd):raise OSError('synthetic fsync failure')
    monkeypatch.setattr(os,'fsync',fail)
    with pytest.raises(OSError):adapter.create(item,'install')
    assert (root/'config/session.conf').exists()
    with pytest.raises((FileExistsError,Conflict)):adapter.create(item,'install')


def test_directory_creation_requires_separate_birth_primitive(files):
    adapter,item,root=files
    item['spec']=dict(key='directory:/new',kind='directory',path='/new',uid=os.getuid(),gid=os.getgid(),mode=0o700)
    with pytest.raises(Conflict,match='separately qualified'):adapter.create(item,'install')
    assert not (root/'new').exists()


def test_short_writes_are_completed_on_original_fd(files,monkeypatch):
    adapter,item,_=files;write=os.write
    monkeypatch.setattr(os,'write',lambda fd,data:write(fd,data[:2]))
    assert adapter.create(item,'install')==adapter.observe(item,'install')


def test_failed_durability_is_not_reported_as_a_qualified_recovery_birth(files,monkeypatch):
    adapter,item,_=files
    def fail(fd):raise OSError('synthetic directory/file fsync failure')
    monkeypatch.setattr(os,'fsync',fail)
    with pytest.raises(OSError):adapter.create(item,'install')
    # A marker may exist even though durability was never confirmed. Read-only
    # observation alone must not turn that into an accepted installation birth.
    with pytest.raises(Conflict,match='durab'):
        adapter.observe(item,'install')


@pytest.mark.parametrize('failed_sync',[1,2])
def test_explicit_recovery_syncs_original_file_and_parent_then_commits(files,monkeypatch,failed_sync):
    adapter,item,root=files;sync=os.fsync;calls=[]
    def fail(fd):
        calls.append(fd)
        if len(calls)==failed_sync:raise OSError('synthetic sync failure')
        return sync(fd)
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',fail)
        with pytest.raises(OSError):adapter.create(item,'install')
    birth=adapter._birth(item,'install');identity=deepcopy(birth['file'])
    assert birth['phase']=='durability_pending'
    reopened=InstallationFiles(root,journal=adapter.journal)
    with pytest.raises(Conflict,match='durability pending'):reopened.observe(item,'install')
    calls=[]
    def record(fd):calls.append(os.fstat(fd).st_ino);return sync(fd)
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',record)
        receipt=reopened.recover(item,'install')
    assert calls==[identity['inode'],birth['parent']['inode']]
    assert reopened._birth(item,'install')['phase']=='durability_confirmed'
    assert receipt==reopened.observe(item,'install')
    assert {key:receipt['identity'][key] for key in identity}==identity


def test_recovery_sync_failure_keeps_pending_and_never_recreates(files,monkeypatch):
    adapter,item,root=files
    def fail(fd):raise OSError('synthetic sync failure')
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',fail)
        with pytest.raises(OSError):adapter.create(item,'install')
        original=adapter._birth(item,'install')
        with pytest.raises(OSError):adapter.recover(item,'install')
    assert adapter._birth(item,'install')==original
    assert (root/'config/session.conf').read_text()==item['spec']['content']
    with pytest.raises(Conflict,match='held'):adapter.create(item,'install')


@pytest.mark.parametrize('replace',['file','parent'])
def test_recovery_preserves_replacement_without_syncing_it(files,monkeypatch,replace):
    adapter,item,root=files
    def fail(fd):raise OSError('synthetic sync failure')
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',fail)
        with pytest.raises(OSError):adapter.create(item,'install')
    path=root/'config/session.conf';marker=os.getxattr(path,MARKER)
    if replace=='parent':
        (root/'config').rename(root/'original-config');(root/'config').mkdir()
    else:path.rename(root/'original-file')
    path.write_text(item['spec']['content']);path.chmod(item['spec']['mode']);os.setxattr(path,MARKER,marker)
    before=path.stat();pending=adapter._birth(item,'install')
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',lambda fd:pytest.fail('replacement must not be synced'))
        with pytest.raises(Conflict,match='differs|replaced'):adapter.recover(item,'install')
    assert adapter._birth(item,'install')==pending
    assert path.stat().st_ino==before.st_ino and path.read_text()==item['spec']['content']


def test_lost_confirmation_commit_response_reuses_original_birth(files,monkeypatch):
    from contextlib import contextmanager
    adapter,item,_=files;transaction=adapter.journal.transaction;lost=[]
    @contextmanager
    def commit():
        with transaction():yield
        birth=adapter._birth(item,'install')
        if birth and birth['phase']=='durability_confirmed' and not lost:
            lost.append(True);raise OSError('synthetic lost commit response')
    monkeypatch.setattr(adapter.journal,'transaction',commit)
    with pytest.raises(OSError):adapter.create(item,'install')
    assert adapter.observe(item,'install')==adapter.recover(item,'install')
    with pytest.raises(Conflict,match='held'):adapter.create(item,'install')


def test_coordinator_waits_for_explicit_file_durability_recovery(tmp_path,monkeypatch):
    from dnlab_runtime.libvirt_install import SessionInstaller
    from dnlab_runtime.libvirt_service_profile import render_profile, ROLES
    from test_libvirt_install import Adapter
    request=dict(session=dict(host_id='synthetic-host',uid=1001,gid=1002,uri='qemu:///session',
        socket='/run/dnlab-libvirt/libvirt/libvirt-sock',runtime_root='/run/dnlab-libvirt',
        state_root='/var/lib/dnlab-libvirt'),libvirt_version='11.3.0-3+deb13u3',
        account_name='dnlab-libvirt',group_name='dnlab-libvirt',kvm_gid=108,layout_version=2,
        driver_config_root='/var/lib/dnlab-libvirt-control',
        binaries={role:dict(path='/usr/sbin/'+role,sha256='a'*64) for role in ROLES})
    root=tmp_path/'root';root.mkdir()
    # Pre-existing synthetic parents only; this is not directory/account provisioning.
    for path in render_profile(**request)['files']:
        (root/path.lstrip('/')).parent.mkdir(parents=True,exist_ok=True)
    journal=Journal(tmp_path/'integration-journal')
    try:
        files=InstallationFiles(root,journal=journal)
        class Bridge(Adapter):
            def observe(self,value):
                result=super().observe(value)
                for item in value['items']:
                    if item['spec']['kind']=='file':
                        result['targets'][item['spec']['key']]=files.observe(item,value['id'])
                return result
            def create(self,item,operation):
                if item['spec']['kind']=='file':
                    self.calls.append(item['spec']['key'])
                    return files.create(item,operation)
                return super().create(item,operation)
        adapter=Bridge();driver=SessionInstaller(journal,adapter)
        value=driver.prepare('files-integration',request,context={'boot':'synthetic'},
            prerequisites={'packages':'synthetic'})
        def fail(fd):raise OSError('synthetic first-file fsync failure')
        with monkeypatch.context() as patch:
            patch.setattr(os,'fsync',fail)
            with pytest.raises(OSError):driver.apply(value['id'])
        saved=driver.read(value['id']);pending=next(i for i in saved['items'] if i['phase']=='create_requested')
        calls=list(adapter.calls)
        with pytest.raises(Conflict,match='durability pending'):driver.apply(value['id'])
        assert driver.read(value['id'])==saved and adapter.calls==calls
        files.recover(pending,value['id'])
        assert driver.apply(value['id'])['phase']=='installed_not_started'
        assert adapter.calls.count(pending['spec']['key'])==1
    finally:journal.close()
