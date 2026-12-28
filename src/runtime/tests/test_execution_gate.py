"""Native flock exclusion while unrelated fork/exec closes inherited FDs."""
import os
import subprocess
import sys
import threading

import pytest

from dnlab_runtime.execution import execution_gate,ExecutionBusy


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
