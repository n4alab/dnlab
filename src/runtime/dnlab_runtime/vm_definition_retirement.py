"""Definition-only retirement with separate never-booted and verified-stop paths.

No shutdown, disk/TAP deletion or reservation release is performed. Original
resources and journal history stay held for their separately qualified cleanup.
Undefine is sent at most once; uncertain presence stays pending without resend.
"""
from copy import deepcopy
import json
from xml.etree import ElementTree as ET

from .libvirt_observer import xml_fingerprint
from .manifest import Conflict, canonical, fingerprint, identifier
from .vm_definition import creation_acknowledgement
from .vm_template import digest, fields, require


class UnstartedDefinitionRetirement:
    def __init__(self, definitions):
        self.definitions, self.journal = definitions, definitions.journal
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_definition_retirements '
                '(id TEXT PRIMARY KEY,definition_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')

    def read(self, operation):
        with self.journal.lock:
            row = self.journal.db.execute('SELECT * FROM vm_definition_retirements WHERE id=?', (operation,)).fetchone()
        if row is None:raise Conflict('original VM definition retirement missing')
        value = json.loads(row['payload'])
        if (fingerprint(value) != row['fingerprint'] or value['id'] != operation
                or value['definition']['birth']['creator_operation_id'] != row['definition_id']
                or value['birth'] != value['definition']['birth']
                or value['definition_sha256'] != fingerprint(value['definition'])
                or value['phase'] not in ('prepared','undefine_requested','retired')
                or value['definition'].get('retirement') is not None):
            raise Conflict('original never-started retirement differs')
        self._validate_history(value)
        if not self._never_defined(value['definition']):creation_acknowledgement(value['definition'])
        if value['call_ack'] not in (None, {'return_code':0}):raise Conflict('original undefine response differs')
        if self._never_defined(value['definition']) and value['call_ack'] is not None:
            raise Conflict('never-defined reservation cannot have an undefine response')
        if value['phase'] == 'prepared' and value['call_ack'] is not None:
            raise Conflict('unexpected early undefine response')
        if value['phase'] == 'retired':
            expected = dict(definition_sha256=value['definition_sha256'],
                creation_sha256=fingerprint(value['definition']['creation_ack']), domain_absent_verified=True,
                **self._proof_history(value), undefine_response=value['call_ack'])
            if value['proof'] != expected:raise Conflict('original definition absence receipt differs')
        elif value['proof'] is not None:raise Conflict('unexpected early definition absence receipt')
        return value

    def _validate_history(self, value):
        if 'boot' in value['definition'] or 'shutdown' in value:
            raise Conflict('never-started retirement cannot accept boot history')

    def _history(self, original):
        if 'boot' in original:raise Conflict('boot history requires qualified VM shutdown before retirement')
        return {}

    @staticmethod
    def _never_defined(original):
        return (original['phase']=='prepared' and original.get('creation_ack') is None
                and original.get('ack') is None and 'boot' not in original and 'boot_history' not in original)

    def _proof_history(self, value):
        proof=dict(never_started=True)
        if self._never_defined(value['definition']):proof['never_defined']=True
        return proof

    def _save(self, value):
        self.journal.db.execute('UPDATE vm_definition_retirements SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value), fingerprint(value), value['id']))

    def _source(self, value, *, held=True):
        """Authenticate this operation's journal lineage, without resource admission.

        Undefine with flags zero cannot remove disks, TAPs or retained state.
        Their reservations and birth records remain held. Global writer and
        resource admission belongs to the operation that uses/removes them,
        not to this domain-metadata operation.
        """
        original = value['definition']
        current = self.definitions.read(original['birth']['creator_operation_id'])
        expected = deepcopy(original)
        if held:
            expected['phase'] = 'retired' if value['phase'] == 'retired' else 'retirement_requested'
            expected['retirement'] = dict(id=value['id'],definition_sha256=value['definition_sha256'])
        if current != expected:raise Conflict('original never-started definition changed')
        self._validate_history(value)
        self.definitions._fence(current)
        # This initial path deliberately retains the original open lab epoch.
        # Closing-lab teardown needs its own qualified operation; this path
        # never bypasses the lab fence, even with a completed shutdown.
        return current

    def _missing(self, error):
        code = getattr(error, 'get_error_code', None)
        return callable(code) and code() == self.definitions.missing

    def _absent(self, connection, ack):
        for lookup, key in ((connection.lookupByUUIDString, ack['uuid']), (connection.lookupByName, ack['name'])):
            try:lookup(key)
            except Exception as error:
                if not self._missing(error):raise Conflict('original definition absence is not qualified') from error
            else:raise Conflict('original definition UUID or name is occupied')

    def _domain(self, value, *, held=True, absence=False):
        current=self.definitions.read(value['birth']['creator_operation_id'])
        # Admission is scoped to the original session and affected domain.
        # End the readonly scope before the SDK mutation, whose own guard
        # must independently confirm the session at the actual undefine.
        with self.journal.execution_lock, self.definitions.session.readonly_observation(self._binding(current)):
            return self._observed_domain(value,held=held,absence=absence)

    def _binding(self, current):
        from .vm_managed_save import host_restore_binding
        return host_restore_binding(current)

    def _session(self, current):
        return self.definitions._session(current)

    def _observed_domain(self, value, *, held=True, absence=False):
        current = self._source(value, held=held)
        self._session(current)
        original = value['definition']
        if self._never_defined(original):
            # Prepared precedes the durable define_requested boundary. Retire
            # that reservation only after original UUID/name absence, without
            # manufacturing a define acknowledgement or issuing undefine.
            identity=dict(uuid=original['birth']['uuid'],name=ET.fromstring(original['xml']).findtext('name'))
            self._absent(self.definitions.connection,identity)
            self._source(value,held=held)
            self._absent(self.definitions.connection,identity)
            return None
        ack = creation_acknowledgement(original)
        connection = self.definitions.connection
        try:domain = connection.lookupByUUIDString(ack['uuid'])
        except Exception as error:
            if not absence or not self._missing(error):raise Conflict('original definition absence is not qualified') from error
            try:connection.lookupByName(ack['name'])
            except Exception as name_error:
                if not self._missing(name_error):raise Conflict('original definition name absence is not qualified') from name_error
            else:raise Conflict('original definition name now belongs to another domain')
            self._source(value, held=held)
            self._absent(connection, ack)
            return None
        if (domain.UUIDString() != ack['uuid'] or domain.name() != ack['name']
                or domain.isPersistent() != 1 or domain.isActive() != 0
                or xml_fingerprint(domain.XMLDesc(2), original['birth']) != ack['persistent_sha256']):
            raise Conflict('original inactive definition generation differs')
        if (domain.autostart() != 0 or domain.hasManagedSaveImage(0) != 0
                or domain.snapshotNum(0) != 0 or domain.checkpointCount() != 0
                or ET.fromstring(ack['xml']).find('os/nvram') is not None):
            raise Conflict('unstarted definition has autostart or retained VM state')
        self._source(value, held=held)
        if (domain.UUIDString() != ack['uuid'] or domain.name() != ack['name']
                or domain.isActive() != 0 or domain.isPersistent() != 1
                or xml_fingerprint(domain.XMLDesc(2), original['birth']) != ack['persistent_sha256']
                or domain.autostart() != 0 or domain.hasManagedSaveImage(0) != 0
                or domain.snapshotNum(0) != 0 or domain.checkpointCount() != 0):
            raise Conflict('definition changed during retirement observation')
        return domain

    def prepare(self, operation, definition_id):
        identifier(operation, 'definition retirement operation_id')
        with self.journal.vm_execution_lock(self.definitions.read(definition_id)['birth']), self.journal.execution_lock:
            row = self.journal.db.execute('SELECT id FROM vm_definition_retirements WHERE id=? OR definition_id=?',
                (operation, definition_id)).fetchone()
            if row is not None:
                value = self.read(row['id'])
                if value['id'] != operation or value['definition']['birth']['creator_operation_id'] != definition_id:
                    raise Conflict('original definition retirement request differs')
                self._domain(value, absence=value['phase'] != 'prepared')
                return value
            original = self.definitions.read(definition_id)
            if (original.get('retirement') is not None
                    or original['phase'] not in ('prepared','defined','define_requested','recovery_required')):
                raise Conflict('only an original acknowledged never-started definition can retire')
            if not self._never_defined(original):creation_acknowledgement(original)
            value = dict(id=operation,birth=deepcopy(original['birth']),definition=original,definition_sha256=fingerprint(original),
                         phase='prepared',call_ack=None,proof=None,**self._history(original))
            self._domain(value, held=False)
            with self.journal.transaction():
                self._source(value, held=False)
                self.journal.db.execute('INSERT INTO vm_definition_retirements VALUES(?,?,?,?)',
                    (operation, definition_id, canonical(value), fingerprint(value)))
                current = deepcopy(original)
                current.update(phase='retirement_requested',retirement=dict(id=operation,definition_sha256=value['definition_sha256']))
                self.definitions._save(definition_id, current)
            return self.read(operation)

    def _finish(self, value):
        # Undefine was already requested. Authenticate lineage, fence/session,
        # actual UUID/name absence; rebuilding the disk
        # and TAP running-state preflight cannot establish this postcondition.
        # Their own retirement operations retain fresh resource checks.
        if self._domain(value, absence=True) is not None:
            raise Conflict('uncertain undefine left original domain present; no resend')
        proof = dict(definition_sha256=value['definition_sha256'],
            creation_sha256=fingerprint(value['definition']['creation_ack']), domain_absent_verified=True,
            **self._proof_history(value), undefine_response=value['call_ack'])
        with self.journal.transaction():
            current = self._source(value)
            if self._domain(value, absence=True) is not None:raise Conflict('original definition reappeared before retirement commit')
            current['phase'] = 'retired'
            self.definitions._save(current['birth']['creator_operation_id'], current)
            value.update(phase='retired',proof=proof)
            self._save(value)
            if self._domain(value, absence=True) is not None:raise Conflict('original definition reappeared during retirement commit')
        return self.read(value['id'])

    def apply(self, operation):
        with self.journal.vm_execution_lock(self.read(operation)['birth']), self.journal.execution_lock:
            value = self.read(operation)
            if value['phase'] == 'retired':
                if self._domain(value, absence=True) is not None:raise Conflict('retired definition reappeared')
                return value
            if self._never_defined(value['definition']):return self._finish(value)
            if value['phase'] == 'undefine_requested':return self._finish(value)
            self._domain(value)
            with self.journal.transaction():
                self._source(value)
                value['phase'] = 'undefine_requested';self._save(value)
            try:domain = self._domain(value)
            except Exception as error:
                # This recheck is strictly before the SDK call. A rejected
                # preflight has not sent undefine and can remain prepared.
                # A crash or any exception from undefine itself stays pending.
                try:
                    with self.journal.transaction():
                        current = self.read(operation)
                        require(current == value, 'retirement changed during rejected preflight')
                        current['phase'] = 'prepared';self._save(current)
                except Exception as recording_error:
                    error.add_note('pre-call retirement rejection could not be saved: '+str(recording_error))
                raise
            result = domain.undefineFlags(0)
            require(type(result) is int and result == 0, 'original undefine response uncertain; recover without resend')
            value['call_ack'] = {'return_code':0}
            with self.journal.transaction():self._save(value)
            return self._finish(value)


class HostEndedDefinitionRetirement(UnstartedDefinitionRetirement):
    """Retire an original first cold start from a completed host boot.

    The old boot's end does not establish when or why QEMU exited. It is
    neither a guest shutdown receipt nor permission to restart. The current native
    session must independently prove the same persistent domain inactive.
    """
    def __init__(self, definitions, *, previous_session, context, read_context):
        from .libvirt_postboot import context as validate_context
        from .libvirt_session import DedicatedSession
        validate_context(context)
        require(callable(read_context), 'current host context reader required')
        previous=DedicatedSession(definitions.session.profile,lambda:deepcopy(previous_session)).proof()
        self.definitions=definitions
        self.previous_session=previous
        self.context,self.read_context=deepcopy(context),read_context
        self.current_session=definitions.session.proof()
        self.session_sha256=fingerprint(self.current_session)
        self._live()
        super().__init__(definitions)

    def _live(self):
        require(self.read_context()==self.context
                and self.context['host_id']==self.definitions.session.profile['host_id']
                and self.context['boot_id']==self.current_session['daemon']['boot_id']
                and self.context['boot_id']!=self.previous_session['daemon']['boot_id'],
                'different original host boot required for interrupted-start retirement')

    def _history(self, original):
        self._live()
        boot=original.get('boot',{})
        self._original_boot(original,self.previous_session)
        return dict(host_ended=dict(previous_session=deepcopy(self.previous_session),
            context=deepcopy(self.context),session_sha256=self.session_sha256,
            boot_sha256=fingerprint(boot),guest_shutdown_verified=False))

    def _validate_history(self, value):
        from .libvirt_postboot import context as validate_context
        history=value.get('host_ended');original=value['definition'];boot=original.get('boot',{})
        fields(history,('previous_session','context','session_sha256','boot_sha256',
                        'guest_shutdown_verified'),'host-ended original start')
        validate_context(history['context'])
        require(history['guest_shutdown_verified'] is False
                and digest(history['session_sha256'])
                and fingerprint(history['previous_session'])==original['session_sha256']
                and history['previous_session']['daemon']['boot_id']!=history['context']['boot_id']
                and history['context']['host_id']==original['birth']['host_id']
                and history['boot_sha256']==fingerprint(boot)
                and 'shutdown' not in value,
                'original host-ended start history differs')
        self._original_boot(original,history['previous_session'])

    @classmethod
    def _original_boot(cls, original, previous):
        from .qemu_process import validate_process_record
        boot=original.get('boot',{})
        require(original['session_sha256']==fingerprint(previous)
                and boot.get('source_ack',{}).get('ready') is True
                and 'managed_save' not in boot and not original.get('boot_history')
                and original.get('host_restore') is None,
                'original first cold start required; no shutdown invented')
        cls._source_acknowledgement(original)
        if boot.get('phase')=='start_requested':
            require(boot.get('reference') is None and boot.get('process_record') is None,
                    'unexpected unpublished original process receipt')
            return
        require(boot.get('phase')=='running' and isinstance(boot.get('activation_ack'),dict)
                and boot['activation_ack'].get('active') is True,
                'original published cold start required')
        record=validate_process_record(boot.get('process_record'));reference=boot.get('reference')
        require(isinstance(reference,dict) and record['birth']==original['birth']
                and reference.get('birth')==original['birth']
                and reference.get('process_sha256')==fingerprint(record['process'])
                and record['process']['boot_id']==previous['daemon']['boot_id']
                and (record['uid'],record['gid'])==(previous['daemon']['uid'],previous['daemon']['gid'])
                and boot['activation_ack'].get('source_id')==boot['source_id']
                and boot['activation_ack'].get('reference_sha256')==fingerprint(reference)
                and boot['activation_ack'].get('process_record_sha256')==fingerprint(record),
                'published original process or activation differs from previous boot')

    @staticmethod
    def _source_acknowledgement(original):
        boot=original['boot'];ack=boot['source_ack']
        fields(ack,('source_id','collector_id','request_fingerprint','birth_sha256','ready'),
               'original interrupted-start source acknowledgement')
        require(boot.get('definition_sha256')==fingerprint([original['request_fingerprint'],original['ack']])
                and ack.get('source_id')==boot.get('source_id')
                and ack.get('request_fingerprint')==original['request_fingerprint']
                and ack.get('birth_sha256')==fingerprint(original['birth'])
                and all(isinstance(ack[k],str) and len(ack[k])==32
                        and all(c in '0123456789abcdef' for c in ack[k]) for k in ('source_id','collector_id')),
                'original interrupted-start source acknowledgement differs')

    def _proof_history(self, value):
        return dict(never_started=False,host_boot_ended=True,guest_shutdown_verified=False,
                    host_ended_sha256=fingerprint(value['host_ended']))

    def _source(self, value, *, held=True):
        current=super()._source(value,held=held)
        self._live()
        require(value['host_ended']==self._history(value['definition'])['host_ended'],
                'original interrupted-start retirement context changed')
        return current

    def _binding(self, current):
        self._live()
        return self.session_sha256

    def _session(self, current):
        self._live()
        require(self.definitions.connection.getURI()==self.definitions.session.profile['uri'],
                'current dedicated retirement session URI differs')
        return self.definitions.session.verify(self.session_sha256)


class StoppedDefinitionRetirement(UnstartedDefinitionRetirement):
    """Retain original boot and completed shutdown throughout undefine/recovery."""
    def _history(self, original):
        from .vm_shutdown import _read, stopped_proof
        proof = stopped_proof(self.definitions, original)
        row = self.journal.db.execute(
            'SELECT id FROM vm_shutdown_intents WHERE definition_id=? AND boot_source_id=?',
            (original['birth']['creator_operation_id'], original['boot']['source_id'])).fetchone()
        shutdown = _read(self.journal, row['id'])
        require(shutdown['proof'] == proof, 'original retirement shutdown differs')
        return dict(shutdown=shutdown)

    def _validate_history(self, value):
        from .vm_shutdown import _read
        shutdown = value.get('shutdown')
        require(isinstance(shutdown, dict) and shutdown.get('phase') == 'completed'
                and shutdown.get('original') == value['definition'],
                'retirement requires original completed shutdown')
        require(fingerprint(_read(self.journal, shutdown['id'])) == fingerprint(shutdown),
                'original retirement shutdown receipt changed')

    def _proof_history(self, value):
        return dict(never_started=False, shutdown_sha256=fingerprint(value['shutdown']))


def stopped_retirement_lineage(definitions, current, original, shutdown):
    """Accept only the explicit successor of this exact immutable shutdown."""
    marker = current.get('retirement')
    require(isinstance(marker, dict), 'original stopped definition retirement missing')
    reader = StoppedDefinitionRetirement.__new__(StoppedDefinitionRetirement)
    reader.journal = definitions.journal
    value = reader.read(marker['id'])
    expected = deepcopy(value['definition'])
    expected.update(phase='retired' if value['phase'] == 'retired' else 'retirement_requested',
                    retirement=dict(id=value['id'], definition_sha256=value['definition_sha256']))
    require(current == expected and original in (current, value['definition'])
            and fingerprint(value['shutdown']) == fingerprint(shutdown),
            'completed shutdown retirement lineage differs')
    return value
