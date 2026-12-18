"""Read-only ordinary-shutdown proof for an already held original pidfd.

No shutdown request, timeout, signal, restart or cleanup is performed. The
lifecycle operation must persist its original intent/witness before the guest
action and retain this receipt before changing disk or endpoint ownership.
"""
from copy import deepcopy

from .manifest import fingerprint
from .vm_template import require


class VMShutdownObservation:
    KIND, REASON, EXTRA = 'ordinary-qemu-shutdown-v1', 'guest-shutdown', {}
    BOOT_PHASES = ('running',)
    STATE_ERROR = 'original domain did not complete ordinary guest shutdown'
    def __init__(self, boot):
        self.boot, self.definitions = boot, boot.definitions

    @staticmethod
    def _ordinary_state(domain):
        state = domain.state(0)
        return (type(state) in (tuple,list) and len(state) == 2
                and all(type(item) is int for item in state) and tuple(state) == (5,1))

    def __call__(self, original, witness):
        operation = original['birth']['creator_operation_id']
        with self.definitions.journal.execution_lock:
            require(self.definitions.read(operation) == original
                    and self.boot._boot(original)['phase'] in self.BOOT_PHASES,
                    'original persisted running generation required for shutdown observation')
            self.definitions._session(original)
            reference = witness.reference()
            require(reference['birth'] == original['birth']
                    and reference['process_record_sha256'] == fingerprint(original['boot']['process_record']),
                    'shutdown witness differs from original QEMU')
            exited = witness.exited()
            if exited is None:
                self.boot._observer(original)(original['birth'])
                return None
            require(exited == dict(reference=reference, process=original['boot']['process_record']['process'], exited=True),
                    'original QEMU exit proof differs')
            domain = self.definitions.connection.lookupByUUIDString(original['birth']['uuid'])
            # Each observer requires its own exact exit reason. Hypervisor
            # stop and crash receipts never report ordinary guest shutdown.
            require(self._ordinary_state(domain) and self.definitions._ack(original,domain) == original['ack'],
                    self.STATE_ERROR)
            self.definitions._session(original)
            require(witness.exited() == exited and self.definitions.read(operation) == original
                    and self._ordinary_state(domain) and self.definitions._ack(original,domain) == original['ack'],
                    'original shutdown changed during observation')
            return dict(kind=self.KIND, birth=deepcopy(original['birth']),
                        definition_sha256=original['request_fingerprint'], exit=exited,
                        inactive_ack=deepcopy(original['ack']), reason=self.REASON, **self.EXTRA)


class VMStopObservation(VMShutdownObservation):
    """Explicit hypervisor stop; it never certifies guest shutdown or flush."""
    KIND, REASON = 'explicit-qemu-stop-v1', 'hypervisor-stop'
    EXTRA = dict(guest_shutdown_verified=False)
    BOOT_PHASES = ('monitored_paused','resume_requested','running')
    STATE_ERROR = 'original domain did not complete explicit hypervisor stop'

    @staticmethod
    def _ordinary_state(domain):
        state = domain.state(0)
        # VIR_DOMAIN_SHUTOFF / VIR_DOMAIN_SHUTOFF_DESTROYED. A bare destroyed
        # state is insufficient: the caller also needs its original explicit
        # SIGTERM-only intent and held pidfd exit witness.
        return (type(state) in (tuple,list) and len(state) == 2
                and all(type(item) is int for item in state) and tuple(state) == (5,2))


class VMUnexpectedExitObservation(VMShutdownObservation):
    """An original QEMU crash is neither guest shutdown nor a stop request.

    libvirt's VIR_DOMAIN_SHUTOFF_CRASHED is distinct from SHUTDOWN/DESTROYED:
    https://libvirt.org/html/libvirt-libvirt-domain.html#virDomainShutoffReason
    The inherited observation still requires the originally held exit witness,
    unchanged definition, configuration and current dedicated session.
    """
    KIND, REASON = 'unexpected-qemu-exit-v1', 'qemu-crash'
    EXTRA = dict(guest_shutdown_verified=False,guest_flush_verified=False)
    STATE_ERROR = 'original domain did not report QEMU crash'

    @staticmethod
    def _ordinary_state(domain):
        state = domain.state(0)
        return (type(state) in (tuple,list) and len(state) == 2
                and all(type(item) is int for item in state) and tuple(state) == (5,3))
