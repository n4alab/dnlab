"""Original service pin tests using an isolated procfs fixture."""

from copy import deepcopy
import hashlib
import os
import select

import pytest

from dnlab_runtime.manifest import Conflict, fingerprint
from tools.libvirt_service_process import NAMESPACES, open_service_process_pins


INVOCATION = 'a1' * 16


@pytest.fixture
def process(tmp_path):
    proc = tmp_path / 'proc'
    local = proc / str(os.getpid())
    pid = os.getpid() + 1
    target = proc / str(pid)
    for directory in (local / 'ns', target / 'ns', proc / 'sys/kernel/random'):
        directory.mkdir(parents=True)
    (proc / 'self').symlink_to(local.name)
    (proc / 'sys/kernel/random/boot_id').write_text('boot-fixture\n')
    spaces = {}
    for name in NAMESPACES:
        path = local / 'ns' / name
        path.touch()
        os.link(path, target / 'ns' / name)
        info = path.stat()
        spaces[name] = dict(device=info.st_dev, inode=info.st_ino)
    context = dict(host_id='fixture', boot_id='boot-fixture', namespaces=spaces)
    request = dict(context=context, spec=dict(unit='dnlab-virtlogd.service', uid=1001, gid=1002))
    subscription = dict(request_sha256=fingerprint(request), context_sha256=fingerprint(context))
    (target / 'stat').write_text(f'{pid} (daemon ) fixture) S ' + '0 ' * 18 + '1234\n')
    (target / 'status').write_text('Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\n')
    (target / 'environ').write_bytes(f'INVOCATION_ID={INVOCATION}\0'.encode())
    state = dict(exited=False, opened=[])
    reader, writer = os.pipe()

    def pidfd_open(process_pid, flags):
        assert process_pid == pid and flags == 0
        fd = os.dup(reader)
        state['opened'].append(fd)
        return fd

    class Poll:
        def register(self, fd, mask):
            assert mask == select.POLLIN
            self.fd = fd

        def poll(self, timeout):
            assert timeout == 0
            return [(self.fd, select.POLLIN)] if state['exited'] else []

    def keeper():
        return open_service_process_pins(context, read_context=lambda: deepcopy(context),
                                         proc_root=proc, pidfd_open=pidfd_open, poll_factory=Poll)

    try:
        yield keeper, request, subscription, pid, target, state
    finally:
        os.close(reader)
        os.close(writer)


@pytest.mark.parametrize('change', ['exit', 'reused-pid', 'changed-invocation'])
def test_pin_remains_bound_to_first_generation(process, change):
    keeper, request, subscription, pid, target, state = process
    with keeper() as pins:
        reference = pins.pin(request, subscription, pid, INVOCATION)
        assert reference['start_ticks'] == 1234
        assert pins.verify(reference, request, subscription)
        fd, = state['opened']
        os.fstat(fd)
        if change == 'exit':
            state['exited'] = True
        elif change == 'reused-pid':
            target.rename(target.with_name('original'))
            target.mkdir()
        else:
            (target / 'environ').write_bytes(b'INVOCATION_ID=foreign\0')
        assert not pins.verify(reference, request, subscription)
        with pytest.raises(Conflict, match='dedicated service invocation'):
            pins.pin(request, subscription, pid, INVOCATION)
        assert state['opened'] == [fd]
    with pytest.raises(OSError):
        os.fstat(fd)
    assert not pins.verify(reference, request, subscription)
    with keeper() as replacement:
        assert not replacement.verify(reference, request, subscription)
    assert state['opened'] == [fd]


def test_wrong_invocation_releases_uncommitted_descriptor(process):
    keeper, request, subscription, pid, _, state = process
    with keeper() as pins:
        with pytest.raises(Conflict, match='invocation ID differs'):
            pins.pin(request, subscription, pid, 'b2' * 16)
        fd, = state['opened']
        with pytest.raises(OSError):
            os.fstat(fd)
        assert not pins.live


def test_independent_observers_poll_the_same_original_pidfd_without_sharing_poller(process):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    import time
    keeper,request,subscription,pid,_,state=process
    with keeper() as pins:
        class Poll:
            def __init__(self):self.lock=threading.Lock()
            def register(self,fd,mask):
                assert mask==select.POLLIN and fd in state['opened']
                self.fd=fd
            def poll(self,timeout):
                assert timeout==0
                if not self.lock.acquire(False):raise RuntimeError('concurrent poll() invocation')
                try:time.sleep(.001);return []
                finally:self.lock.release()
        pins.poll_factory=Poll
        reference=pins.pin(request,subscription,pid,INVOCATION);barrier=threading.Barrier(5)
        def verify():
            barrier.wait(timeout=5)
            for _ in range(10):assert pins.verify(reference,request,subscription)
            return True
        with ThreadPoolExecutor(max_workers=5) as pool:
            futures=[pool.submit(verify) for _ in range(5)]
            assert all(f.result(timeout=10) for f in futures)
        assert len(state['opened'])==1
    with pytest.raises(OSError):os.fstat(state['opened'][0])


def test_process_observation_reads_original_executable_credentials_and_arguments(process):
    keeper, request, _, pid, target, _ = process
    binary = target / 'daemon'
    binary.write_bytes(b'synthetic service binary')
    (target / 'exe').symlink_to('daemon')
    request['spec']['binary'] = dict(sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    subscription = dict(request_sha256=fingerprint(request), context_sha256=fingerprint(request['context']))
    with (target / 'status').open('a') as status:
        status.write('Groups:\t1002 108\n')
    (target / 'cmdline').write_bytes(b'/usr/sbin/virtlogd\0--config\0/etc/dnlab/libvirt/virtlogd.conf\0')
    with keeper() as pins:
        reference = pins.pin(request, subscription, pid, INVOCATION)
        with pins.observe(reference, request) as result:
            assert result['executable_sha256'] == request['spec']['binary']['sha256']
            assert result['groups'] == [1002, 108]
            assert result['argv'] == ['/usr/sbin/virtlogd', '--config', '/etc/dnlab/libvirt/virtlogd.conf']
            assert result['environment'] == {'INVOCATION_ID': INVOCATION}
        binary.write_bytes(b'replaced service binary')
        with pytest.raises(Conflict, match='executable identity or metadata differs'):
            with pins.observe(reference, request):
                pytest.fail('replacement binary observed as original')


@pytest.mark.parametrize('change',['content','path','mode'])
def test_original_executable_fd_is_hashed_once_and_invalidated_by_changes(process,monkeypatch,change):
    import tools.libvirt_service_process as module
    keeper,request,_,pid,target,_=process
    binary=target/'daemon';binary.write_bytes(b'original binary');(target/'exe').symlink_to('daemon')
    request['spec']['binary']=dict(sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    subscription=dict(request_sha256=fingerprint(request),context_sha256=fingerprint(request['context']))
    with (target/'status').open('a') as f:f.write('Groups:\t1002 108\n')
    (target/'cmdline').write_bytes(b'/usr/sbin/virtlogd\0')
    digest=module._hash_executable;calls=[]
    def hashed(root,fd):calls.append(True);return digest(root,fd)
    monkeypatch.setattr(module,'_hash_executable',hashed)
    with keeper() as pins:
        reference=pins.pin(request,subscription,pid,INVOCATION)
        for _ in range(3):
            with pins.observe(reference,request) as result:assert result['executable_sha256']==request['spec']['binary']['sha256']
        assert calls==[True]
        fd=pins.live[reference['token']][3][0];os.fstat(fd)
        if change=='content':binary.write_bytes(b'modified binary')
        elif change=='path':
            replacement=target/'other';replacement.write_bytes(binary.read_bytes());(target/'exe').unlink();(target/'exe').symlink_to('other')
        else:binary.chmod(0o600)
        with pytest.raises(Conflict,match='executable identity or metadata differs'):
            with pins.observe(reference,request):pytest.fail('changed executable accepted')
        assert calls==[True] and not pins.verify(reference,request,subscription)
    with pytest.raises(OSError):os.fstat(fd)


@pytest.mark.parametrize('change',[None,'starttime','invocation','process-details'])
def test_repin_confirmed_uses_fresh_descriptor_and_exact_original_identity(process,change):
    keeper,request,_,pid,target,state=process
    binary=target/'daemon';binary.write_bytes(b'original binary');(target/'exe').symlink_to('daemon')
    request['spec']['binary']=dict(sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    subscription=dict(request_sha256=fingerprint(request),context_sha256=fingerprint(request['context']))
    with (target/'status').open('a') as f:f.write('Groups:\t1002 108\n')
    (target/'cmdline').write_bytes(b'/usr/sbin/virtlogd\0')
    with keeper() as pins:
        original=pins.pin(request,subscription,pid,INVOCATION)
        with pins.observe(original,request) as observed:expected=deepcopy(observed)
    if change=='starttime':(target/'stat').write_bytes((target/'stat').read_bytes().replace(b'1234',b'1235'))
    elif change=='invocation':(target/'environ').write_bytes(b'INVOCATION_ID=foreign\0')
    elif change=='process-details':(target/'cmdline').write_bytes(b'/usr/sbin/virtlogd\0--foreign\0')
    with keeper() as pins:
        if change is not None:
            with pytest.raises(Conflict):pins.repin_confirmed(original,request,subscription,expected)
        else:
            assert pins.repin_confirmed(original,request,subscription,expected)==original
            with pins.observe(original,request) as result:assert result==expected
            assert len(state['opened'])==2
