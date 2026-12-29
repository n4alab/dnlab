"""Native flock exclusion while unrelated fork/exec closes inherited FDs."""
import os
import subprocess
import sys
import threading

import pytest

from dnlab_runtime.execution import execution_gate,ExecutionBusy
from dnlab_runtime.manifest import Conflict


def test_shared_owned_effects_overlap_but_exclude_fence_writers(tmp_path):
    gate=execution_gate(tmp_path);entered=threading.Barrier(3);leave=threading.Event();failures=[]
    def effect():
        try:
            with gate.shared():
                entered.wait(timeout=3)
                assert leave.wait(timeout=3)
        except BaseException as error:failures.append(error)
    threads=[threading.Thread(target=effect) for _ in range(2)]
    for thread in threads:thread.start()
    writer_entered=threading.Event()
    def writer():
        with gate:writer_entered.set()
    writer_thread=threading.Thread(target=writer)
    try:
        entered.wait(timeout=3)
        writer_thread.start()
        assert not writer_entered.wait(timeout=0.05),'fence writer crossed an original native effect'
    finally:
        leave.set()
        for thread in threads:thread.join(timeout=3)
        writer_thread.join(timeout=3)
    assert not failures and all(not thread.is_alive() for thread in threads)
    assert writer_entered.is_set() and not writer_thread.is_alive()
    assert not gate.shared_fds
    with gate:pass


def test_shared_gate_refuses_implicit_upgrade_and_releases_after_failure(tmp_path):
    gate=execution_gate(tmp_path)
    with pytest.raises(ValueError):
        with gate.shared(),gate.shared():
            with pytest.raises(Conflict,match='cannot upgrade'):
                with gate:pytest.fail('shared gate silently upgraded')
            raise ValueError('synthetic native failure')
    assert not gate.shared_fds
    with gate,gate.shared(),gate:pass


def test_shared_gate_uses_the_same_cross_process_flock(tmp_path):
    gate=execution_gate(tmp_path)
    code="import fcntl,sys; f=open(sys.argv[1],'r+'); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)"
    with gate.shared():
        result=subprocess.run([sys.executable,'-B','-I','-S','-c',code,str(gate.path)],
            capture_output=True,timeout=3,check=False)
        assert result.returncode!=0 and b'BlockingIOError' in result.stderr
    result=subprocess.run([sys.executable,'-B','-I','-S','-c',code,str(gate.path)],
        capture_output=True,timeout=3,check=False)
    assert result.returncode==0


def test_concurrent_native_forks_do_not_invalidate_same_process_gate(tmp_path):
    gate=execution_gate(tmp_path);barrier=threading.Barrier(2);failures=[]
    fd=os.open('/usr/bin/true',os.O_RDONLY|os.O_CLOEXEC)
    def spawn():
        try:
            barrier.wait(timeout=3)
            for _ in range(80):
                subprocess.run(['/usr/bin/true'],pass_fds=(fd,),stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                               close_fds=True,timeout=2,check=True)
        except BaseException as error:failures.append(error)
    thread=threading.Thread(target=spawn);thread.start();barrier.wait(timeout=3)
    try:
        for _ in range(3000):
            with gate:pass
    finally:
        thread.join(timeout=10);os.close(fd)
    assert not thread.is_alive() and not failures


def test_actual_foreign_open_description_remains_exclusive(tmp_path):
    gate=execution_gate(tmp_path);process=None
    try:
        with gate:
            process=subprocess.Popen([sys.executable,'-B','-I','-S','-c',
                "import os;os.write(1,b'R');os.read(0,1)"],pass_fds=(gate.local.fd,),
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
            assert process.stdout.read(1)==b'R'
            identity=os.fstat(gate.local.fd)
        with pytest.raises(ExecutionBusy):
            with gate:pytest.fail('foreign native lock was bypassed')
    finally:
        if process is not None:
            process.stdin.close();assert process.wait(timeout=3)==0
            process.stdout.close();process.stderr.close()
    with gate:
        current=os.fstat(gate.local.fd)
        assert (current.st_dev,current.st_ino)==(identity.st_dev,identity.st_ino)
