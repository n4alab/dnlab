"""One-shot persistent definition intent; no VM start or automatic redefinition.

Only an exclusive dedicated session writer may use this driver. Definition
normalization beyond unique root-element order must already be qualified. An
unexpected libvirt rewrite keeps the original domain and journal in recovery,
without boot or cleanup.
"""
import json
from copy import deepcopy
from contextlib import contextmanager
from contextvars import ContextVar
from xml.etree import ElementTree as ET

from .libvirt_observer import xml_fingerprint, definition_fingerprint
from .manifest import Conflict, canonical, fingerprint, identifier
from .vm_events import validate_birth
from .vm_template import fields, require


def request_part(value):
    return {key: value[key] for key in ('request_id', 'birth', 'xml', 'session_sha256', 'lab_generation')}


def creation_acknowledgement(value):
    ack = value.get('creation_ack')
    fields(ack, ('uuid','name','xml','persistent_sha256','request_fingerprint','session_sha256'),
        'original VM definition response')
    observed = xml_fingerprint(ack['xml'], value['birth'])
    if (ack['uuid'] != value['birth']['uuid'] or ack['name'] != ET.fromstring(value['xml']).findtext('name')
            or ET.fromstring(ack['xml']).findtext('name') != ack['name']
            or ack['request_fingerprint'] != value['request_fingerprint']
            or ack['session_sha256'] != value['session_sha256']
            or observed != ack['persistent_sha256']):
        raise Conflict('original VM definition response differs')
    return json.loads(canonical(ack))


class VMDefinitionDriver:
    def __init__(self, journal, connection, session, preflight, *, no_domain_code):
        require(callable(preflight) and type(no_domain_code) is int and no_domain_code > 0,
                'qualified VM preflight and structured missing-domain code required')
        self.journal, self.connection, self.session = journal, connection, session
        self.preflight, self.missing = preflight, no_domain_code
        self._teardown_parent=ContextVar('vm_definition_teardown_parent',default=None)
        with journal.transaction():
            journal.db.execute('CREATE TABLE IF NOT EXISTS vm_definition_intents (id TEXT PRIMARY KEY,lab TEXT NOT NULL,node TEXT NOT NULL,request_id TEXT NOT NULL,domain_uuid TEXT NOT NULL UNIQUE,domain_name TEXT NOT NULL UNIQUE,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,UNIQUE(lab,request_id),UNIQUE(lab,node))')
            journal.db.execute('CREATE INDEX IF NOT EXISTS vm_definition_live_ids '
                "ON vm_definition_intents(id) WHERE json_extract(payload,'$.phase') IS NOT 'retired'")

    def read(self, operation_id):
        with self.journal.lock:
            row = self.journal.db.execute('SELECT * FROM vm_definition_intents WHERE id=?', (operation_id,)).fetchone()
        if row is None:raise Conflict('original VM definition intent missing')
        value = json.loads(row['payload'])
        if type(value.get('lab_generation')) is not int or value['lab_generation'] < 1:
            raise Conflict('original VM lab generation missing or invalid; recovery required')
        if fingerprint(value) != row['fingerprint'] or fingerprint(request_part(value)) != value['request_fingerprint']:
            raise Conflict('VM definition intent integrity differs')
        birth = value['birth']; validate_birth(birth)
        if (birth['creator_operation_id'] != row['id'] or birth['lab_id'] != row['lab']
                or birth['node_id'] != row['node'] or birth['uuid'] != row['domain_uuid']
                or value['request_id'] != row['request_id'] or ET.fromstring(value['xml']).findtext('name') != row['domain_name']):
            raise Conflict('VM definition owner differs')
        if value.get('creation_ack') is not None:
            creation_acknowledgement(value)
            if value['phase'] == 'prepared':raise Conflict('unexpected early VM definition response')
        return value

    def _save(self, operation_id, value):
        self.journal.db.execute('UPDATE vm_definition_intents SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value), fingerprint(value), operation_id))

    def unchanged(self, original):
        """Compare a locally authenticated value with the current complete row.

        This is a closing equality check, not a reader or admission capability.
        Callers retain the value returned by read(); changed lifecycle state
        must go through read() again. No decoded evidence survives the pass.
        Check every SQL identity column as well as payload and fingerprint;
        an unchanged payload alone must not hide a changed owner index.
        """
        birth = original['birth']
        with self.journal.lock:
            row = self.journal.db.execute('SELECT * FROM vm_definition_intents WHERE id=?',
                                         (birth['creator_operation_id'],)).fetchone()
        return row is not None and dict(row) == dict(
            id=birth['creator_operation_id'], lab=birth['lab_id'], node=birth['node_id'],
            request_id=original['request_id'], domain_uuid=birth['uuid'],
            domain_name=ET.fromstring(original['xml']).findtext('name'),
            payload=canonical(original), fingerprint=fingerprint(original))

    def prepare(self, request_id, birth, xml, *, lab_generation=1):
        identifier(request_id, 'request_id'); validate_birth(birth)
        require(type(lab_generation) is int and lab_generation > 0, 'positive original lab generation required')
        xml_fingerprint(xml, birth)
        name = ET.fromstring(xml).findtext('name'); identifier(name, 'domain name')
        require(birth['host_id'] == self.session.profile['host_id'], 'VM definition session host differs')
        self._fence({'birth': birth, 'request_id': request_id, 'lab_generation': lab_generation})
        part = {'request_id': request_id, 'birth': birth, 'xml': xml,
                'session_sha256': fingerprint(self.session.proof()), 'lab_generation': lab_generation}
        value = json.loads(canonical({**part, 'request_fingerprint': fingerprint(part), 'phase': 'prepared',
            'creation_ack': None, 'ack': None, 'error_type': ''}))
        with self.journal.transaction():
            self._fence(value)
            prior = self.journal.db.execute('SELECT id FROM vm_definition_intents WHERE lab=? AND request_id=?',
                (birth['lab_id'], request_id)).fetchone()
            if prior:
                saved = self.read(prior['id'])
                if saved['request_fingerprint'] != value['request_fingerprint']:raise Conflict('VM request_id content differs')
                from .backend_reservations import verify_tap_reservations
                verify_tap_reservations(self.journal,birth,saved['xml'])
                return saved
            from .backend_reservations import available
            available(self.journal,birth['lab_id'],birth['node_id'],'libvirt',vm_birth=birth)
            current = self.journal.node(birth['lab_id'], birth['node_id'])
            if current and current['state'] != 'stopped':raise Conflict('node already owns a workload')
            held = self.journal.db.execute('SELECT 1 FROM vm_definition_intents WHERE (lab=? AND node=?) OR domain_uuid=? OR domain_name=?',
                (birth['lab_id'], birth['node_id'], birth['uuid'], name)).fetchone()
            if held:raise Conflict('VM definition identity already reserved')
            from .backend_reservations import tap_keys, storage_keys
            keys = tap_keys(xml) | storage_keys(xml)
            for key in sorted(keys):
                if self.journal.db.execute('SELECT 1 FROM resources WHERE key=?', (key,)).fetchone():
                    raise Conflict(f'resource reserved: {key}')
            # Native availability belongs to first allocation, before any
            # owned filesystem work. Define still enforces native exclusion
            # at its own mutation; child mkdir/fsync checkpoints need not
            # repeat these unrelated hypervisor queries.
            self._session(value)
            self._absent(self.connection.lookupByUUIDString,birth['uuid'])
            self._absent(self.connection.lookupByName,name)
            self._fence(value)
            for key in sorted(keys):
                self.journal.db.execute('INSERT INTO resources VALUES(?,?,?,?)',
                    (key, birth['lab_id'], birth['node_id'], birth['creator_operation_id']))
            self.journal.db.execute('INSERT INTO vm_definition_intents VALUES(?,?,?,?,?,?,?,?)',
                (birth['creator_operation_id'], birth['lab_id'], birth['node_id'], request_id, birth['uuid'], name,
                 canonical(value), fingerprint(value)))
        return self.read(birth['creator_operation_id'])

    def _fence(self, value):
        from .lab_closure import check
        scope=getattr(self,'_teardown_parent',None)
        parent=scope.get() if scope is not None else None
        if parent is not None and parent['birth']==value['birth']:
            # The original request is admitted once under the same per-VD
            # gate. Refresh the actual lab fence, not its complete lineage,
            # at each child boundary.
            check(self.journal,parent['request'])
            return
        # This is a definition/start mutation, never a qualified teardown
        # child. The original lab epoch is distinct from VM birth generation.
        check(self.journal, {'lab_id': value['birth']['lab_id'], 'node_id': value['birth']['node_id'],
            'request_id': value['request_id'], 'action': 'vm-define', 'lab_generation': value['lab_generation']})

    @contextmanager
    def teardown(self, operation):
        """Delegate the existing closing fence to one explicit VM child.

        This is request-local authority, not a bypass or a new operation.
        Other VDs/threads and ordinary start/definition paths keep their fence.
        """
        from .vm_request import validate_request,lifecycle_matches
        parent=self.journal.get(operation,private=True);request=validate_request(parent['payload'])
        require(request['action'] in ('stop','remove') and parent['phase']=='applying',
                'original applying VM teardown request required')
        value=self.read(request['binding']['creator_operation_id'])
        require(lifecycle_matches(self.journal,value['birth'],operation),'original VM teardown binding differs')
        with self.journal.vm_execution_lock(value['birth']):
            current=self.journal.get(operation,private=True)
            require(current['phase']=='applying' and current['hash']==parent['hash'],
                    'original applying VM teardown parent changed before admission')
            token=self._teardown_parent.set(dict(birth=deepcopy(value['birth']),request=deepcopy(request)))
            try:
                self._fence(value)
                yield
                current=self.journal.get(operation,private=True)
                require(current['phase']=='applying' and current['hash']==parent['hash'],
                        'original applying VM teardown parent changed')
            finally:self._teardown_parent.reset(token)

    def _session(self, value):
        from .vm_managed_save import host_restore_binding
        proof = self.session.verify(host_restore_binding(value))
        if self.connection.getURI() != self.session.profile['uri']:raise Conflict('dedicated session URI differs')
        return proof

    def _absent(self, lookup, key):
        try:
            lookup(key)
        except Exception as error:
            code = getattr(error, 'get_error_code', None)
            if callable(code) and code() == self.missing:return
            raise Conflict('domain absence is not qualified') from error
        raise Conflict('domain UUID or name already present; no replacement allowed')

    def _preflight(self, value):
        # defineXMLFlags records an inactive domain; it opens neither guest
        # disks nor TAP queues. Keep native identity/session and reservations
        # here. The boot controller admits physical resources immediately
        # before the actual start, and publication observes them again.
        from .backend_reservations import verify_tap_reservations
        self._fence(value)
        self._session(value)
        self._absent(self.connection.lookupByUUIDString, value['birth']['uuid'])
        self._absent(self.connection.lookupByName, ET.fromstring(value['xml']).findtext('name'))
        verify_tap_reservations(self.journal,value['birth'],value['xml'])
        self._fence(value)

    def _resources(self, value):
        from .backend_reservations import verify_tap_reservations
        with self.journal.lock:
            verify_tap_reservations(self.journal, value['birth'], value['xml'])
        receipt = self.preflight(json.loads(canonical(value)))
        require(receipt == {'request_fingerprint': value['request_fingerprint'],
            'session_sha256': value['session_sha256'], 'assets_verified': True,
            'overlays_verified': True, 'endpoints_verified': True}, 'complete qualified VM preflight required')
        self._fence(value)

    def _ack(self, value, domain):
        name = ET.fromstring(value['xml']).findtext('name')
        snapshot=getattr(domain,'inactive_definition',None)
        if callable(snapshot):
            observed=snapshot()
            fields(observed,('uuid','name','persistent','active','xml'),'inactive VM definition snapshot')
        else:
            observed=dict(uuid=domain.UUIDString(),name=domain.name(),persistent=domain.isPersistent(),
                          active=domain.isActive(),xml=domain.XMLDesc(2))
        if (observed['uuid'] != value['birth']['uuid'] or observed['name'] != name
                or observed['persistent'] != 1 or observed['active'] != 0):
            raise Conflict('original inactive VM definition differs')
        xml = observed['xml']
        actual = xml_fingerprint(xml, value['birth'])
        if definition_fingerprint(xml, value['birth']) != definition_fingerprint(value['xml'], value['birth']):
            raise Conflict('libvirt definition normalization is not qualified')
        return {'uuid': value['birth']['uuid'], 'name': name, 'persistent_sha256': actual,
                'session_sha256': value['session_sha256']}

    def _creation(self, value, domain):
        """Capture the original define response before normalization admission.

        This is ownership/observation evidence, never boot approval. It must
        not be synthesized later from discovery of a matching UUID or name.
        """
        name = ET.fromstring(value['xml']).findtext('name')
        if (domain.UUIDString() != value['birth']['uuid'] or domain.name() != name
                or domain.isPersistent() != 1 or domain.isActive() != 0):
            raise Conflict('original inactive definition response differs')
        xml = domain.XMLDesc(2)
        observed = xml_fingerprint(xml, value['birth'])
        self._session(value)
        return dict(uuid=value['birth']['uuid'],name=name,xml=xml,persistent_sha256=observed,
            request_fingerprint=value['request_fingerprint'],session_sha256=value['session_sha256'])

    def apply(self, operation_id):
        # UUID/name/storage/TAP identities are already atomically reserved.
        # Libvirt serializes operations on the same domain; the original VD
        # gate also excludes a second dNLab caller. Share only the global
        # fence lock so unrelated domain definitions can enter libvirt.
        with self.journal.vm_execution_lock(self.read(operation_id)['birth']), self.journal.execution_lock.shared():
            value = self.read(operation_id)
            self._fence(value)
            from .backend_reservations import available,verify_tap_reservations
            verify_tap_reservations(self.journal,value['birth'],value['xml'])
            self._session(value)
            if value['phase'] == 'defined':
                actual = self._ack(value, self.connection.lookupByUUIDString(value['birth']['uuid']))
                if actual != value['ack']:raise Conflict('original VM definition acknowledgement differs')
                self._fence(value)
                return value
            if value['phase'] != 'prepared':raise Conflict('uncertain VM definition requires recovery; define is not repeated')
            # Availability is admitted at reservation and actual allocation,
            # not every observation of the original established generation.
            available(self.journal,value['birth']['lab_id'],value['birth']['node_id'],'libvirt',vm_birth=value['birth'])
            self._preflight(value)
            value['phase'] = 'define_requested'
            with self.journal.transaction():
                self._fence(value)
                self._save(operation_id, value)
            try:
                # Recheck after the durable write and before the only define.
                self._preflight(value)
                domain = self.connection.defineXMLFlags(value['xml'], 1)
                value['creation_ack'] = self._creation(value, domain)
                # Preserve the original response even if later normalization
                # admission fails. Recording an observation does not authorize
                # a boot or another definition after an uncertain response.
                with self.journal.transaction():self._save(operation_id, value)
                ack = self._ack(value, domain)
                self._session(value)
                self._fence(value)
            except Exception as error:
                value.update(phase='recovery_required', error_type=type(error).__name__)
                with self.journal.transaction():self._save(operation_id, value)
                raise
            # A failure to confirm this commit must not overwrite an already
            # committed acknowledgement or cause another hypervisor define.
            value.update(phase='defined', ack=ack)
            with self.journal.transaction():
                self._fence(value)
                self._save(operation_id, value)
            return self.read(operation_id)
