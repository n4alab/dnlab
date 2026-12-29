"""One reentrant kernel-operation gate per local runtime journal."""
import fcntl
import os
from pathlib import Path
import stat
import threading
import time
from contextlib import contextmanager

from .manifest import Conflict

class ExecutionBusy(Conflict):
    status=503


_REGISTRY={}
_REGISTRY_LOCK=threading.Lock()


class Gate:
    def __init__(self,path):
        self.path=path;self.mutex=threading.RLock();self.local=threading.local();self.fd=None
        self.shared_fds=set()
        self.condition=threading.Condition(self.mutex)

    def _open(self,mode):
        fd=os.open(self.path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
                raise Conflict('runtime execution lock ownership differs')
            deadline=time.monotonic()+0.1
            while True:
                try:fcntl.flock(fd,mode|fcntl.LOCK_NB);return fd
                except BlockingIOError:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:raise ExecutionBusy('another runtime process is executing an operation') from None
                    time.sleep(min(0.001,remaining))
        except BaseException:os.close(fd);raise

    @contextmanager
    def shared(self):
        """Independent owned effects may overlap; global fence writers may not.

        Use the same inode and native flock as the exclusive gate. The caller
        must also hold its original per-VD gate when performing an owned
        effect. Pure cursor observations perform no SQL mutation. This is not
        permission to mutate shared allocations or reduce the common stream.
        """
        nested=getattr(self.local,'depth',0) or getattr(self.local,'shared_depth',0)
        fd=None
        if not nested:
            with self.mutex:
                fd=self._open(fcntl.LOCK_SH)
                self.shared_fds.add(fd)
        self.local.shared_depth=getattr(self.local,'shared_depth',0)+1
        try:yield self
        finally:
            self.local.shared_depth-=1
            if fd is not None:
                with self.mutex:
                    self.shared_fds.remove(fd);os.close(fd);self.condition.notify_all()

    def __enter__(self):
        if getattr(self.local,'shared_depth',0) and not getattr(self.local,'depth',0):
            raise Conflict('shared execution observation cannot upgrade to exclusive mutation')
        self.mutex.acquire()
        try:
            depth=getattr(self.local,'depth',0)
            if not depth:
                # Local owners wait as they already do on the RLock. The
                # bounded native flock retry is for other processes, not a
                # spurious busy error while our own native RPC is in flight.
                while self.shared_fds:self.condition.wait()
                fd=self._open(fcntl.LOCK_EX)
                self.local.fd=fd;self.fd=fd
            self.local.depth=depth+1
            return self
        except BaseException:self.mutex.release();raise
    def __exit__(self,*args):
        self.local.depth-=1
        if not self.local.depth:os.close(self.local.fd);self.fd=None
        self.mutex.release()


def execution_gate(directory, *, workload=None):
    if workload is not None and (not isinstance(workload,str) or len(workload)!=64
            or any(c not in '0123456789abcdef' for c in workload)):
        raise Conflict('original workload execution key required')
    path=Path(directory).resolve()/('workload.lock' if workload is None else f'vm-{workload}.lock')
    with _REGISTRY_LOCK:return _REGISTRY.setdefault(str(path),Gate(path))


def _after_fork():
    global _REGISTRY_LOCK
    _REGISTRY_LOCK=threading.Lock()
    for gate in _REGISTRY.values():
        for fd in gate.shared_fds:os.close(fd)
        gate.shared_fds=set()
        if gate.fd is not None:
            os.close(gate.fd);gate.fd=None
        gate.mutex=threading.RLock();gate.local=threading.local()
        gate.condition=threading.Condition(gate.mutex)


os.register_at_fork(after_in_child=_after_fork)
