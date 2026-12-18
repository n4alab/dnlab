"""Observe an owned running or proven-stopped VM after collector loss.

This capability exposes only the observation interface used by console and
ordinary shutdown. It cannot define, start, resume or recreate a collector.
The stopped capability grants only inactive-definition and durable-exit checks.
The original definition/process receipts stay immutable. The running caller retains
the new TAP subscription and qualifies all resources through the existing
definition preflight, including the single-writer census.
"""
from copy import deepcopy

from .backend_reservations import available
from .manifest import fingerprint
from .vm_boot import VMBootDriver
from .vm_template import fields, require


class VMStoppedObservation:
    """Current inactive definition backed by an already durable original exit.

    This grants no running-process, console or acquired-TAP capability. The
    restart driver still performs its complete resource/writer admission.
    """
    _domain = VMBootDriver._domain
    _inactive = VMBootDriver._inactive

    def __init__(self, definitions, original):
        from .vm_shutdown import stopped_proof
        self.definitions = definitions
        self.original = deepcopy(original)
        self.original_sha256 = fingerprint(original)
        self.exit_proof = deepcopy(stopped_proof(definitions, original))
        self.interval = dict(kind='reobserved-stopped-vm-v1',
            original_sha256=self.original_sha256, exit_sha256=fingerprint(self.exit_proof),
            historical_continuity_verified=False)
        self.interval_sha256 = fingerprint(self.interval)
        self._current(original)

    def _current(self, value):
        from .vm_shutdown import stopped_proof
        require(value == self.original and fingerprint(self.original) == self.original_sha256
                and self.definitions.read(value['birth']['creator_operation_id']) == self.original
                and fingerprint(self.interval) == self.interval_sha256
                and stopped_proof(self.definitions, value) == self.exit_proof,
                'original durable stopped VM observation changed')
        self.definitions._fence(value)
        self.definitions._session(value)
        self._inactive(value)


class VMRunningObservation:
    _boot = VMBootDriver._boot
    _process_record = VMBootDriver._process_record
    _domain = VMBootDriver._domain

    def __init__(self, definitions, original, *, interval, verify_interval, observer):
        require(callable(verify_interval) and callable(observer),
                'qualified current TAP interval and original process observer required')
        fields(interval,('kind','original_sha256','taps','historical_continuity_verified'),
               'reobserved original running VM interval')
        require(interval['kind']=='reobserved-running-vm-v1'
                and interval['original_sha256']==fingerprint(original)
                and interval['historical_continuity_verified'] is False
                and type(interval['taps']) is list and interval['taps'],
                'explicit original running VM observation gap required')
        self.definitions,self.journal=definitions,definitions.journal
        self.original,self.interval=deepcopy(original),deepcopy(interval)
        self.original_sha256,self.interval_sha256=fingerprint(original),fingerprint(interval)
        self.verify_interval,self.observer=verify_interval,observer
        require(original['phase']=='defined' and self._boot(original)['phase']=='running'
                and original.get('retirement') is None, 'original durable running VM required')
        from xml.etree import ElementTree as ET
        nics=ET.fromstring(original['xml']).findall('devices/interface')
        names=[nic.find('target').get('dev') for nic in nics]
        require(len(names)==len(set(names))==len(interval['taps'])
                and sorted(item['name'] for item in interval['taps'])==sorted(names)
                and all(item.get('kind')=='reobserved-acquired-tap-v1'
                        and item.get('historical_continuity_verified') is False
                        for item in interval['taps']), 'complete reobserved original NIC set required')
        self._current(original)

    def _current(self, value):
        require(value==self.original and fingerprint(self.original)==self.original_sha256
                and self.definitions.read(value['birth']['creator_operation_id'])==self.original
                and fingerprint(self.interval)==self.interval_sha256
                and self.verify_interval(deepcopy(self.interval))==self.interval_sha256,
                'original VM or current observation interval changed')

    def _check(self, value, *, resources=True):
        self._current(value)
        VMBootDriver._check(self,value,resources=resources)
        self._current(value)

    def _observer(self, value):
        require(value==self.original, 'original reconciled VM generation required')
        return self.observer(deepcopy(value['boot']['reference']),deepcopy(value['boot']['process_record']))

    def _console_check(self, value):
        # Full interval/TAP admission brackets the serial transaction. Its
        # held peer cannot be redirected by a network change; keep original
        # journal lineage fresh without recapturing every NIC per byte.
        require(value == self.original and fingerprint(self.original) == self.original_sha256
                and self.definitions.read(value['birth']['creator_operation_id']) == self.original
                and fingerprint(self.interval) == self.interval_sha256,
                'original console observation lineage changed')
        self.definitions._fence(value)
        available(self.journal, value['birth']['lab_id'], value['birth']['node_id'], 'libvirt', vm_birth=value['birth'])

    def _activation(self, value):
        # Explicit Stop VD uses this current interval, not a claim that the
        # historical event collector survived. Its original pidfd and domain
        # checks remain in VMStopDriver immediately before the single TERM.
        self._current(value)

    def _instance(self, value, state, *, resources=True):
        require(state==1, 'reobserved VM capability is running-only')
        self._check(value,resources=resources)
        self._observer(value)(value['birth'])
        domain=self._domain(value)
        require(domain.state(0)[0]==1, 'original reobserved VM is no longer running')
        self._current(value)
        return domain

    def _before_exit_publication(self, value):
        # Drain the retained new interval before the shutdown SQL transaction.
        # Its reader must use quiescent checks inside that transaction.
        self._current(value)
