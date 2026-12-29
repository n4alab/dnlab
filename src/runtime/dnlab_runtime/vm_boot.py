"""Native VM boot with durable process proof and original event activation.

Mandatory providers must qualify the original event source and newly created
QEMU incarnation. No defaults open libvirt or discover/adopt a running domain.
Start, source registration and CPU resume are never blindly repeated after an
uncertain response. Retirement and ordinary shutdown are separate operations.
"""
from contextlib import nullcontext
from copy import deepcopy
import re
import uuid

from .backend_reservations import verify_tap_reservations
from .manifest import Conflict, fingerprint
from .qemu_process import validate_process_record
from .vm_template import fields, require

PHASES = {'prepared', 'arming_requested', 'armed', 'start_requested', 'paused', 'started',
          'activation_requested', 'monitored_paused', 'resume_requested', 'running'}


def creation_state(value):
    """The durable original intent selects cold running or paused restore.

    Historical intents without this field retain their original paused
    protocol. They must never be reinterpreted after a lost start response.
    """
    boot=value['boot'];mode=boot.get('start_mode','paused')
    require(mode in ('ordinary','paused') and not (mode=='ordinary' and 'managed_save' in boot),
            'original VM creation mode differs')
    return 1 if mode=='ordinary' else 3


class VMBootDriver:
    def __init__(self, definitions, *, source, capture_started, observer, managed_save_observer=None):
        require(all(callable(getattr(source, name, None)) for name in ('arm', 'activate', 'verify'))
                and callable(capture_started) and callable(observer), 'qualified VM boot providers required')
        self.definitions, self.journal = definitions, definitions.journal
        self.source, self.capture_started, self.observer = source, capture_started, observer
        require(managed_save_observer is None or callable(managed_save_observer),
                'qualified managed-save observer required')
        self.managed_save_observer = managed_save_observer

    def _before_start(self, value):
        """Optional backend capability hook; default preserves existing callers."""

    def _before_resume(self, value):
        """Optional backend capability hook; CPU resume follows full checks."""

    def _before_running(self, value):
        """Verify native attachments after ordinary start, without CPU control."""

    def _before_exit_publication(self, value):
        """Drain backend events before shutdown enters its SQL transaction."""

    def _restart_resources(self, value):
        return None

    def _commit_restart_resources(self, value, resources):
        require(resources is None, 'unexpected restart resource capability')

    @staticmethod
    def _new_boot(value):
        return {'phase': 'prepared', 'source_id': uuid.uuid4().hex,
            'definition_sha256': fingerprint([value['request_fingerprint'], value['ack']]),
            'source_ack': None, 'reference': None, 'process_record': None, 'activation_ack': None,
            'error_type': '', 'recovery_required': False, 'start_mode': 'ordinary'}

    def _boot(self, value):
        boot = value['boot']
        keys = ('phase', 'source_id', 'definition_sha256', 'source_ack', 'reference', 'process_record',
                'activation_ack', 'error_type', 'recovery_required')
        fields(boot, (*keys,*[k for k in ('managed_save','start_mode') if k in boot]), 'VM boot journal')
        state=creation_state(value)
        require(boot.get('start_mode')!='paused' or 'managed_save' in boot,
                'new paused start requires explicit managed-save restore')
        require(state!=1 or boot['phase'] not in ('paused','monitored_paused','resume_requested'),
                'ordinary VM start cannot enter paused resume protocol')
        if 'managed_save' in boot:
            from .vm_managed_save import validate_restore_proof
            validate_restore_proof(boot['managed_save'], value)
            require(boot['managed_save']['metadata'][3:5] ==
                    [self.definitions.session.profile['uid'], self.definitions.session.profile['gid']],
                    'managed-save credentials differ from dedicated session')
        require(boot['phase'] in PHASES and isinstance(boot['source_id'], str)
                and re.fullmatch(r'[0-9a-f]{32}', boot['source_id'])
                and boot['definition_sha256'] == fingerprint([value['request_fingerprint'], value['ack']])
                and type(boot['recovery_required']) is bool, 'original VM boot intent differs')
        if boot['phase'] in ('paused', 'started', 'activation_requested', 'monitored_paused', 'resume_requested', 'running'):
            self._process_record(value, boot['reference'], boot['process_record'])
        else:
            require(boot['reference'] is None and boot['process_record'] is None, 'unexpected early VM process receipt')
        return boot

    def _process_record(self, value, reference, record):
        record = validate_process_record(record)
        require(record['birth'] == value['birth'] and reference['birth'] == value['birth']
                and fingerprint(record['process']) == reference['process_sha256']
                and record['uid'] == self.definitions.session.profile['uid']
                and record['gid'] == self.definitions.session.profile['gid'], 'original VM process record differs')
        return record

    def _observer(self, value):
        boot = self._boot(value)
        return self.observer(deepcopy(boot['reference']), deepcopy(boot['process_record']))

    def _console_check(self, value):
        """Fresh lineage/events for the serial peer already pinned by VMConsole."""
        self.definitions._fence(value)
        boot = self._boot(value)
        verify_tap_reservations(self.journal,value['birth'],value['xml'])
        verify = getattr(self.source, 'verify_console', self.source.verify)
        expected = dict(source_id=boot['source_id'], collector_id=boot['source_ack']['collector_id'],
                        reference_sha256=fingerprint(boot['reference']),
                        process_record_sha256=fingerprint(boot['process_record']), active=True)
        require(boot['phase'] == 'running' and boot['activation_ack'] == expected
                and verify(deepcopy(boot['activation_ack'])) is True,
                'original console event source changed')

    def _check(self, value, *, resources=True):
        self.definitions._fence(value)
        verify_tap_reservations(self.journal,value['birth'],value['xml'])
        self.definitions._session(value)
        if resources:self.definitions._resources(value)

    def _domain(self, value):
        domain = self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
        if domain.UUIDString() != value['birth']['uuid']:raise Conflict('original boot domain UUID differs')
        return domain

    def _inactive(self, value):
        from .vm_managed_save import host_restore_binding
        # This is one readonly admission, not a series of independent service
        # censuses for UUID, XML and saved-RAM reads. The returned handle is
        # outside the scope: createWithFlags retains its fresh mutation guard.
        with self.definitions.session.readonly_observation(host_restore_binding(value)):
            return self._inactive_domain(value)

    def _inactive_domain(self, value):
        """Fresh native fields for an admitted owner, not session readmission.

        The start path has just admitted resources/session outside the common
        gate. Its SDK mutation still authenticates the native session itself.
        Keep the actual inactive XML, saved-RAM and fence checks at the effect.
        """
        self.definitions._fence(value)
        verify_tap_reservations(self.journal,value['birth'],value['xml'])
        domain = self._domain(value)
        if self.definitions._ack(value, domain) != value['ack']:raise Conflict('original boot definition differs')
        boot = value.get('boot', {})
        saved = boot.get('managed_save') if boot.get('phase') in (
            'prepared', 'arming_requested', 'armed', 'start_requested') else None
        if saved is None:
            if domain.hasManagedSaveImage(0) != 0:raise Conflict('managed save requires explicit handling before boot')
        else:
            require(domain.hasManagedSaveImage(0) == 1 and callable(self.managed_save_observer)
                    and self.managed_save_observer(deepcopy(value)) == saved,
                    'original qualified managed-save missing or changed before restore')
        self.definitions._fence(value)
        verify_tap_reservations(self.journal,value['birth'],value['xml'])
        return domain

    def _restored(self, value, domain):
        if 'managed_save' in self._boot(value):
            require(domain.hasManagedSaveImage(0) == 0,
                    'managed-save not consumed by original paused restore')

    def prepare_managed_restore(self, operation_id, saved):
        """Explicit paused restore; never discard RAM or reinterpret a cold boot.

        Host/session/TAP reconciliation must precede this entry. An existing
        boot can only replay this same prepared save, never replace its proof.
        """
        from .vm_managed_save import validate_restore_proof
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value = self.definitions.read(operation_id)
            validate_restore_proof(saved, value)
            self._check(value)
            if 'boot' in value:
                require(self._boot(value).get('managed_save') == saved,
                        'existing boot is not this original managed restore')
                return value
            require(value['phase'] == 'defined' and value['ack'] is not None,
                    'qualified definition required before managed restore')
            require(saved['definition_sha256'] == fingerprint(value),
                    'managed-save proof belongs to another definition checkpoint')
            candidate = deepcopy(value)
            candidate['boot'] = dict(self._new_boot(value), start_mode='paused', managed_save=deepcopy(saved))
            self._inactive(candidate)
            with self.journal.transaction():
                require(self.definitions.read(operation_id) == value,
                        'definition changed before managed restore intent')
                self._check(value); self._inactive(candidate)
                self.definitions._save(operation_id, candidate)
            return self.definitions.read(operation_id)

    def prepare(self, operation_id):
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value = self.definitions.read(operation_id)
            # Saving an intent allocates no resource. Fresh physical admission
            # belongs to the actual start after that intent is durable. A
            # running/recovery replay has no later start boundary, so retain
            # its complete original-resource observation here.
            self._check(value,resources=value.get('boot',{}).get('phase') in ('running','resume_requested'))
            if 'boot' in value:
                self._boot(value)
                return value
            require(value['phase'] == 'defined' and value['ack'] is not None, 'qualified definition required before boot')
            self._inactive(value)
            with self.journal.transaction():
                current = self.definitions.read(operation_id)
                self.definitions._fence(current)
                if fingerprint(current) != fingerprint(value):raise Conflict('definition changed before boot intent')
                value['boot'] = self._new_boot(value)
                self.definitions._save(operation_id, value)
            return self.definitions.read(operation_id)

    def prepare_restart(self, operation_id, request_id, *, observation=None):
        """Prepare one next incarnation after a qualified exit, retaining disks."""
        from .vm_shutdown import stopped_proof, _read as read_shutdown
        require(isinstance(request_id,str) and re.fullmatch('[0-9a-f]{32}',request_id),
                'explicit original restart request token required')
        require(all(callable(getattr(self.source,name,None)) for name in ('restart_boundary','commit_restart')),
                'original restart-aware event source required')
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value=self.definitions.read(operation_id);self._boot(value);self._check(value)
            history=value.get('boot_history',[])
            require(type(history) is list,'original boot history differs')
            prior=[item for item in history if item['request_id']==request_id]
            if prior:
                require(len(prior)==1 and history[-1]==prior[0]
                        and prior[0]['next_source_id']==value['boot']['source_id'],
                        'restart request belongs to an earlier incarnation')
                return value
            require(value['phase']=='defined' and value['boot']['phase']=='running'
                    and value.get('retirement') is None,'completed original boot required before restart')
            shutdown=stopped_proof(self.definitions,value)
            row=self.journal.db.execute('SELECT id FROM vm_shutdown_intents WHERE definition_id=? AND boot_source_id=?',
                (operation_id,value['boot']['source_id'])).fetchone()
            require(row is not None and read_shutdown(self.journal,row['id'])['proof']==shutdown,
                    'original durable shutdown required before restart')
            self._inactive(value)
            resources=self._restart_resources(value)
            if observation is None:
                events=self.source.restart_boundary(deepcopy(value),deepcopy(shutdown))
            else:
                events=self.source.reconciled_restart_boundary(deepcopy(value),deepcopy(shutdown),observation)
            self._check(value);self._inactive(value)
            fresh=self._new_boot(value)
            entry=dict(request_id=request_id,boot=deepcopy(value['boot']),shutdown_id=row['id'],
                shutdown=deepcopy(shutdown),events=deepcopy(events),resources=deepcopy(resources),
                next_source_id=fresh['source_id'])
            with self.journal.transaction():
                require(self.definitions.read(operation_id)==value,'VM changed before restart intent')
                self.definitions._fence(value);self.definitions._session(value);self._inactive(value)
                require(stopped_proof(self.definitions,value)==shutdown,'original shutdown changed before restart')
                if observation is None:
                    self.source.commit_restart(deepcopy(value),deepcopy(shutdown),deepcopy(events),fresh['source_id'])
                else:
                    observation._current(value)
                    self.source.commit_reconciled_restart(deepcopy(value),deepcopy(shutdown),deepcopy(events),fresh['source_id'])
                self._commit_restart_resources(value,resources)
                value['boot_history']=[*history,entry];value['boot']=fresh
                self.definitions._save(operation_id,value)
            return self.definitions.read(operation_id)

    def _advance(self, operation_id, before, after, *, validate=None, **updates):
        # Ordinary metadata is already atomic under the SQL transaction and
        # per-VD gate. Only recovery's external validation callback retains
        # the execution gate (and its existing lock order).
        with (self.journal.execution_lock if validate is not None else nullcontext()), self.journal.transaction():
            value = self.definitions.read(operation_id); boot = self._boot(value)
            self.definitions._fence(value)
            if boot['phase'] != before:raise Conflict('VM boot checkpoint changed')
            for key, new in updates.items():
                require(key in ('source_ack', 'reference', 'process_record', 'activation_ack'), 'invalid VM boot receipt')
                if boot[key] is not None and boot[key] != new:raise Conflict('original VM boot receipt cannot change')
                boot[key] = deepcopy(new)
            boot.update(phase=after, error_type='', recovery_required=False)
            self._boot(value)
            self.definitions._save(operation_id, value)
            # A readonly resource observer may need this consistent candidate
            # view (including the already durable QEMU birth). Failure rolls
            # back publication; no guest action is issued from this callback.
            if validate is not None:validate(deepcopy(value))
        return value

    def _source_ack(self, value):
        boot = self._boot(value); ack = boot['source_ack']
        fields(ack, ('source_id', 'collector_id', 'request_fingerprint', 'birth_sha256', 'ready'), 'boot source acknowledgement')
        require(ack['source_id'] == boot['source_id'] and isinstance(ack['collector_id'], str)
                and re.fullmatch(r'[0-9a-f]{32}', ack['collector_id'])
                and ack['request_fingerprint'] == value['request_fingerprint']
                and ack['birth_sha256'] == fingerprint(value['birth']) and ack['ready'] is True,
                'original event source acknowledgement differs')
        require(self.source.verify(deepcopy(ack)) is True, 'original event source is not qualified')

    def _activation(self, value):
        self._source_ack(value); boot = self._boot(value); ack = boot['activation_ack']
        expected = {'source_id': boot['source_id'], 'collector_id': boot['source_ack']['collector_id'],
                    'reference_sha256': fingerprint(boot['reference']),
                    'process_record_sha256': fingerprint(boot['process_record']), 'active': True}
        require(ack == expected and self.source.verify(deepcopy(ack)) is True, 'original event activation differs')

    def _instance(self, value, state, *, resources=True):
        from .vm_managed_save import host_restore_binding
        # Keep resource, event, process and state checks. Reuse this pass's
        # session admission in nested SDK reads; refresh it at both boundaries.
        # Never borrow it across the subsequent resume or another mutation.
        with self.definitions.session.readonly_observation(host_restore_binding(value)):
            self._check(value,resources=resources); self._activation(value)
            self._observer(value)(value['birth'])
            domain = self._domain(value)
            require(domain.state(0)[0] == state, 'VM CPU state differs from original boot stage')
            self._restored(value, domain)
            self.definitions._fence(value)
            return domain

    def _error(self, operation_id, error):
        # Persist uncertainty even when the lab fence now blocks mutations.
        with self.journal.execution_lock, self.journal.transaction():
            value = self.definitions.read(operation_id); boot = self._boot(value)
            if boot['phase'] != 'running':
                boot.update(error_type=type(error).__name__, recovery_required=True)
                self.definitions._save(operation_id, value)

    def recover_events(self, operation_id):
        """Resolve only original saved monitor receipts, without VM actions.

        This explicit path never arms/activates a source, starts a VM or resumes
        CPUs. An absent original receipt or lost collector stays uncertain.
        """
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value=self.definitions.read(operation_id);stage=self._boot(value)['phase']
            require(stage in ('arming_requested','activation_requested'), 'uncertain original event checkpoint required')
            try:
                self._check(value)
                name='recover_arm' if stage=='arming_requested' else 'recover_activation'
                recover=getattr(self.source,name,None)
                require(callable(recover), 'qualified original event receipt recovery provider required')
                if stage=='arming_requested':
                    self._inactive(value)
                    ack=recover(deepcopy(value))
                    candidate=deepcopy(value);candidate['boot']['source_ack']=ack
                    self._source_ack(candidate)
                    value=self._advance(operation_id,stage,'armed',source_ack=ack)
                    self._check(value);self._inactive(value);self._source_ack(value)
                else:
                    self._source_ack(value);self._observer(value)(value['birth'])
                    state=creation_state(value)
                    require(self._domain(value).state(0)[0]==state, 'original VM state differs during monitor recovery')
                    ack=recover(deepcopy(value))
                    candidate=deepcopy(value);candidate['boot']['activation_ack']=ack
                    self._activation(candidate)
                    if state==1:self._before_running(value)
                    value=self._advance(operation_id,stage,'running' if state==1 else 'monitored_paused',activation_ack=ack)
                    self._instance(value,state)
                return value
            except Exception as error:
                self._error(operation_id,error)
                raise

    def recover_creation(self, operation_id):
        """Recover a saved original process receipt, without start/resume."""
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value=self.definitions.read(operation_id)
            require(self._boot(value)['phase']=='start_requested', 'original uncertain creation checkpoint required')
            try:
                self._check(value,resources=False);self._source_ack(value)
                domain=self._domain(value)
                state=creation_state(value)
                require(domain.state(0)[0]==state, 'original creation state differs during receipt recovery')
                self._restored(value, domain)
                recover=getattr(self.capture_started,'read_original',None)
                require(callable(recover), 'qualified original creation receipt reader required')
                receipt=recover(deepcopy(value))
                fields(receipt,('reference','process_record'),'original paused creation receipt')
                reference,record=receipt['reference'],receipt['process_record']
                self._process_record(value,reference,record)
                require(reference['uri']==self.definitions.session.profile['uri']
                        and reference['persistent_sha256']==value['ack']['persistent_sha256'], 'original creation recovery differs')
                self.observer(deepcopy(reference),deepcopy(record))(value['birth'])
                self._check(value,resources=False);self._source_ack(value)
                require(domain.state(0)[0]==state, 'original guest state changed during recovered proof')
                def validate(candidate):
                    self._check(candidate)
                    self._observer(candidate)(candidate['birth'])
                    require(self._domain(candidate).state(0)[0]==state,
                            'original guest state changed before creation publication')
                    self.definitions._fence(candidate)
                value=self._advance(operation_id,'start_requested','started' if state==1 else 'paused',validate=validate,
                                    reference=reference,process_record=record)
                self._check(value);self._source_ack(value);self._observer(value)(value['birth'])
                require(self._domain(value).state(0)[0]==state, 'original recovered creation state differs')
                return value
            except Exception as error:
                self._error(operation_id,error)
                raise

    def reobserve_paused(self, operation_id, *, verify_previous_exit):
        """Attach a fresh event interval to the same never-resumed incarnation.

        The original arm/creation remain history. This does not start or
        resume CPUs; apply subsequently uses its existing one-shot resume.
        """
        require(callable(verify_previous_exit), 'original collector exit verifier required')
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']), self.journal.execution_lock:
            value = self.definitions.read(operation_id)
            require(self._boot(value)['phase'] == 'paused' and value.get('retirement') is None,
                    'original never-resumed paused checkpoint required')
            self._check(value)
            self._observer(value)(value['birth'])
            require(self._domain(value).state(0)[0] == 3, 'original VM is no longer paused')
            return self.source.reobserve_paused(value, verify_previous_exit=verify_previous_exit)

    def apply(self, operation_id):
        with self.journal.vm_execution_lock(self.definitions.read(operation_id)['birth']):
            self.prepare(operation_id)
            try:
                while True:
                    value = self.definitions.read(operation_id); boot = self._boot(value); stage = boot['phase']
                    # Ordinary metadata transitions change neither backend
                    # nor resources. Native arm/start and publication retain
                    # their fresh continuity/resource checks below.
                    ordinary=creation_state(value)==1
                    if ordinary:
                        self.definitions._fence(value)
                        verify_tap_reservations(self.journal,value['birth'],value['xml'])
                    else:self._check(value,resources=False)
                    if stage == 'prepared':
                        if not ordinary:self._inactive(value)
                        value = self._advance(operation_id, stage, 'arming_requested')
                        # The inactive pass owns fresh session, fence and
                        # reservation admission. Do not acquire another host
                        # proof immediately before that same pass.
                        self._inactive(value)
                        ack = self.source.arm(deepcopy(value))
                        candidate = deepcopy(value); candidate['boot']['source_ack'] = ack
                        self._source_ack(candidate)
                        self._advance(operation_id, 'arming_requested', 'armed', source_ack=ack)
                    elif stage == 'armed':
                        self._source_ack(value)
                        if not ordinary:self._inactive(value)
                        self._before_start(value)
                        value = self._advance(operation_id, stage, 'start_requested')
                        self._check(value)
                        if not ordinary:self._source_ack(value)
                        if not ordinary:self._inactive(value)
                        # Libvirt's bypass-cache wrapper supplies a pipe for saved RAM.
                        # QEMU 11 no longer accepts a regular file via migrate-incoming fd:.
                        # Keep CPUs paused; never discard the save or reset NVRAM.
                        state=creation_state(value)
                        flags = (1 if state==3 else 0) | (4 if 'managed_save' in boot else 0)
                        # Reduce the shared event stream before taking its
                        # fence read lock. The original per-VD gate excludes
                        # competing actions on this domain; native starts for
                        # disjoint owners may overlap. Fence writers and event
                        # reduction remain exclusive on the same lock inode.
                        self._source_ack(value)
                        with self.journal.execution_lock.shared():
                            domain=self._inactive_domain(value)
                            require(domain.createWithFlags(flags) == 0, 'VM start did not complete')
                        require(domain.state(0)[0] == state, 'new VM creation state differs')
                        self._restored(value, domain)
                        receipt = self.capture_started(deepcopy(value), domain)
                        fields(receipt, ('reference', 'process_record'), 'original paused creation receipt')
                        reference, record = receipt['reference'], receipt['process_record']
                        self._process_record(value, reference, record)
                        require(reference['birth'] == value['birth'] and reference['uri'] == self.definitions.session.profile['uri']
                                and reference['persistent_sha256'] == value['ack']['persistent_sha256'], 'original paused creation proof differs')
                        self.observer(deepcopy(reference), deepcopy(record))(value['birth'])
                        self._source_ack(value)
                        require(domain.state(0)[0] == state, 'guest creation state changed before durable proof')
                        self._advance(operation_id, 'start_requested', 'started' if state==1 else 'paused', reference=reference, process_record=record)
                    elif stage in ('paused','started'):
                        self._source_ack(value)
                        self._observer(value)(value['birth'])
                        require(self._domain(value).state(0)[0] == creation_state(value), 'VM creation state changed before event activation')
                        self._restored(value, self._domain(value))
                        value = self._advance(operation_id, stage, 'activation_requested')
                        self._check(value,resources=False); self._source_ack(value)
                        ack = self.source.activate(deepcopy(value))
                        candidate = deepcopy(value); candidate['boot']['activation_ack'] = ack
                        self._activation(candidate)
                        if creation_state(value)==1:
                            self._before_running(value)
                            self._advance(operation_id,'activation_requested','running',activation_ack=ack)
                        else:self._advance(operation_id, 'activation_requested', 'monitored_paused', activation_ack=ack)
                    elif stage == 'monitored_paused':
                        self._before_resume(value)
                        self._instance(value, 3)
                        value = self._advance(operation_id, stage, 'resume_requested')
                        domain = self._instance(value, 3)
                        require(domain.resume() == 0, 'guest CPU resume did not complete')
                        # Resume changes CPU state, not the allocated disk/TAP
                        # set. Verify its actual process/events/XML/state here;
                        # the initial-start publisher checks the complete
                        # resource set before publishing VD infrastructure health.
                        self._instance(value, 1, resources=False)
                        self._advance(operation_id, 'resume_requested', 'running')
                    elif stage in ('running', 'resume_requested'):
                        # A lost resume response is recoverable in read-only
                        # mode once the same proven incarnation is running.
                        # apply() has already performed fresh resource admission
                        # in prepare(), including when recovering a lost resume.
                        self._instance(value, 1, resources=False)
                        if stage == 'resume_requested':value = self._advance(operation_id, stage, 'running')
                        return value
                    else:
                        raise Conflict('uncertain VM boot stage requires qualified recovery; action is not repeated')
            except Exception as error:
                self._error(operation_id, error)
                raise
