"""Readonly dedicated-session process census and original guest writer proofs.

Credentials select candidates, never establish ownership. Daemon observations
must come from original qualified service receipts; QEMU references come only
from this journal's boot receipts. This is not a scan for arbitrary host file
descriptors: exclusive runtime/storage ownership remains a separate preflight.
"""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import os

from .libvirt_account_process import AccountWorkerObserver
from .libvirt_observer import LibvirtDomainObserver
from .manifest import Conflict, fingerprint
from .qemu_process import PinnedQEMUProcess, validate_process_record
from .procfs_context import check as check_procfs
from .vm_template import digest, fields, require

UNITS = ('dnlab-virtlogd.service','dnlab-virtlockd.service','dnlab-libvirtd.service')
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def credentials(raw):
    values = {}
    for line in raw.splitlines():
        key,sep,value = line.partition(b':')
        if sep and key in (b'Uid',b'Gid',b'Groups'):
            if key in values:raise Conflict('duplicate session census credentials')
            try:values[key] = [int(v) for v in value.split()]
            except ValueError as error:raise Conflict('malformed session census credentials') from error
    require(set(values)=={b'Uid',b'Gid',b'Groups'} and len(values[b'Uid'])==len(values[b'Gid'])==4
            and all(v>=0 for row in values.values() for v in row), 'complete session census credentials required')
    return dict(uids=values[b'Uid'],gids=values[b'Gid'],groups=values[b'Groups'])


class DedicatedProcessInventory:
    def __init__(self, *, uid, gid, context, read_context, proc_identity, proc_root='/proc'):
        require(all(type(v) is int and v>0 for v in (uid,gid)) and callable(read_context),
                'dedicated credentials and context reader required')
        fields(context,('host_id','boot_id','namespaces'),'session census context')
        fields(context['namespaces'],('pid','mnt','net','user'),'session census namespaces')
        for value in context['namespaces'].values():
            fields(value,('device','inode'),'session census namespace')
            require(all(type(v) is int and v>0 for v in value.values()), 'original session namespace required')
        fields(proc_identity,('device','inode'),'qualified procfs identity')
        require(all(type(v) is int and v>0 for v in proc_identity.values()), 'qualified procfs identity required')
        self.uid,self.gid,self.context,self.read_context = uid,gid,deepcopy(context),read_context
        self.proc_identity,self.proc_root = deepcopy(proc_identity),proc_root

    def _check(self, proc):
        check_procfs(proc,context=self.context,read_context=self.read_context,
                     proc_identity=self.proc_identity,proc_root=self.proc_root)

    def __call__(self):
        with ExitStack() as stack:
            proc = os.open(self.proc_root,DIRECTORY);stack.callback(os.close,proc)
            self._check(proc);names = os.listdir(proc)
            require(len(names)<=65536, 'bounded session process inventory required')
            result = []
            for name in sorted(names):
                if not name.isascii() or not name.isdecimal() or not 0<int(name)<2**31:continue
                try:
                    root = os.open(name,DIRECTORY,dir_fd=proc)
                except (FileNotFoundError,ProcessLookupError):continue
                try:
                    try:value = credentials(AccountWorkerObserver._read_file(root,'status',65536))
                    except (FileNotFoundError,ProcessLookupError):continue
                    if self.uid not in value['uids'] and self.gid not in value['gids']+value['groups']:continue
                    original = os.fstat(root);visible = os.stat(name,dir_fd=proc,follow_symlinks=False)
                    require((original.st_dev,original.st_ino)==(visible.st_dev,visible.st_ino),
                            'session candidate proc directory replaced')
                    result.append(dict(pid=int(name),**value))
                finally:os.close(root)
            self._check(proc)
            return result


class SessionWriterCensus:
    def __init__(self, definitions, *, inventory, services, observe_services, observer=None):
        require(all(callable(fn) for fn in (inventory,observe_services)), 'qualified session census providers required')
        fields(services,UNITS,'original dedicated service processes')
        self.definitions,self.journal = definitions,definitions.journal
        self.inventory,self.services,self.observe_services = inventory,deepcopy(services),observe_services
        self.services_sha256 = fingerprint(services)
        self.observer = observer or self._observer
        self._layout = None
        require(callable(self.observer), 'original QEMU observer factory required')
        self._services()

    def _observer(self, reference, record):
        return LibvirtDomainObserver(self.definitions.connection,reference,xml_inactive_flag=2,
                                     process=PinnedQEMUProcess(record))

    def _services(self, *, session_proof=None):
        require(fingerprint(self.services)==self.services_sha256 and self.observe_services()==self.services,
                'original dedicated service generations changed')
        session = self.definitions.session.profile;result = {}
        proof = self.definitions.session.proof() if session_proof is None else session_proof
        boot = proof['daemon']['boot_id']
        for value in self.services.values():
            fields(value,('pid','start_ticks','boot_id','namespaces','pidfd_alive','uids','gids','groups',
                          'executable_sha256','argv','environment'),'original dedicated service observation')
            fields(value['namespaces'],('pid','mnt','net','user'),'original service namespaces')
            for namespace in value['namespaces'].values():
                fields(namespace,('device','inode'),'original service namespace')
                require(all(type(v) is int and v>0 for v in namespace.values()), 'original service namespace required')
            require(type(value['pid']) is int and value['pid']>0 and type(value['start_ticks']) is int
                    and value['start_ticks']>0 and value['boot_id']==boot and value['pidfd_alive'] is True
                    and value['uids']==[session['uid']]*4 and value['gids']==[session['gid']]*4
                    and type(value['groups']) is list and all(type(v) is int and v>=0 for v in value['groups'])
                    and digest(value['executable_sha256']) and value['pid'] not in result,
                    'original unique dedicated service process required')
            result[value['pid']] = {key:deepcopy(value[key]) for key in ('pid','uids','gids','groups')}
        return result

    def _inventory(self, *, session_proof=None):
        if isinstance(self.inventory,DedicatedProcessInventory):
            session = self.definitions.session.profile
            proof = self.definitions.session.proof() if session_proof is None else session_proof
            require((self.inventory.uid,self.inventory.gid)==(session['uid'],session['gid'])
                    and self.inventory.context['host_id']==session['host_id']
                    and self.inventory.context['boot_id']==proof['daemon']['boot_id']
                    and all(value['namespaces']==self.inventory.context['namespaces'] for value in self.services.values()),
                    'native session inventory profile differs')
        return self.inventory()

    def _definitions(self, operation):
        values = {}
        # This is a writer census, not an audit of every past retirement.
        # The phase is only a selection hint, never an absence/ownership proof:
        # any process hidden by an incorrect terminal hint remains unaccounted
        # for and is rejected by both fresh complete inventories. Always read
        # the requested owner, including its full terminal lineage when used.
        for row in self.journal.db.execute('SELECT id FROM vm_definition_intents WHERE id=? UNION '
                'SELECT id FROM vm_definition_intents INDEXED BY vm_definition_live_ids '
                "WHERE json_extract(payload,'$.phase') IS NOT 'retired' ORDER BY id",(operation,)):
            value = self.definitions.read(row['id'])
            if value['birth']['host_id']==self.definitions.session.profile['host_id']:values[row['id']] = value
        return values

    def _journal_version(self):
        # total_changes covers writes on this connection, data_version covers
        # other connections, schema_version covers local DDL. These are only
        # invalidation guards for the existing short readonly layout scope.
        db=self.journal.db
        return (db.total_changes,db.execute('PRAGMA data_version').fetchone()[0],
                db.execute('PRAGMA schema_version').fetchone()[0])

    def _layout_definitions(self, operation):
        if self._layout is None:return self._definitions(operation)
        require(operation==self._layout['operation'], 'original readonly writer pass owner or generation changed')
        require(self._journal_version()==self._layout['journal_version'],
                'original readonly writer pass generation changed')
        return self._layout['definitions']

    def _inactive_start(self, value):
        require(value['phase'] == 'defined' and isinstance(value.get('ack'), dict),
                'uncertain QEMU creation requires original boot recovery')
        domain = self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
        require(domain.state(0)[0] == 5 and domain.isActive() == 0
                and self.definitions._ack(value, domain) == value['ack'],
                'uncertain QEMU creation requires original boot recovery')

    def _retired_absence(self, value):
        """Authenticate the requested owner's retirement and current absence."""
        from .vm_definition import creation_acknowledgement
        from .vm_definition_retirement import StoppedDefinitionRetirement, stopped_retirement_lineage
        from .vm_shutdown import _read
        row = self.journal.db.execute(
            'SELECT id FROM vm_shutdown_intents WHERE definition_id=? AND boot_source_id=?',
            (value['birth']['creator_operation_id'],value['boot']['source_id'])).fetchone()
        require(row is not None, 'retired VM requires original shutdown receipt')
        shutdown = _read(self.journal,row['id'])
        receipt = stopped_retirement_lineage(self.definitions,value,shutdown['original'],shutdown)
        require(value['phase']=='retired' and receipt['phase']=='retired',
                'completed original VM retirement required')
        reader = StoppedDefinitionRetirement.__new__(StoppedDefinitionRetirement)
        reader.definitions = self.definitions
        reader._absent(self.definitions.connection,creation_acknowledgement(value))

    @contextmanager
    def observe_layout(self, definition):
        """Bracket one readonly resource pass with two complete censuses.

        Nested disk/TAP observers see the same writer set under the execution
        lock. Every definition remains bound; final process/service/inventory
        checks must succeed before the caller can use the admission result.
        No receipt survives this call, including an exceptional exit.
        """
        with self.journal.execution_lock:
            operation=definition['birth']['creator_operation_id']
            version=self._journal_version()
            before=self._layout_definitions(operation)
            if self._layout is not None:
                original=self._layout
                require(original['operation']==operation and original['definitions']==before
                        and before.get(operation)==definition,
                        'nested readonly writer observation changed owner or generation')
                yield
                require(self._layout is original and self._layout_definitions(operation)==before,
                        'VM changed during nested readonly writer observation')
                return
            require(self._layout is None and before.get(operation)==definition,
                    'one original readonly writer observation pass required')
            source=dict(id=operation,birth=deepcopy(definition['birth']),
                        definition_sha256=definition['request_fingerprint'])
            writers=self(source)
            require(self._definitions(operation)==before and self._journal_version()==version,
                    'VM changed before readonly writer pass')
            self._layout=dict(operation=operation,definitions=before,writers=deepcopy(writers),
                              journal_version=version)
            try:yield
            finally:self._layout=None
            require(self(source)==writers and self._definitions(operation)==before
                    and self._journal_version()==version,
                    'original writers changed during readonly resource pass')

    def borrowed_services(self, definition, observer):
        """Share only this bounded layout's already bracketed service set.

        A different provider or a call outside the pass retains fresh host
        observation. No service receipt survives the layout's final census.
        """
        with self.journal.execution_lock:
            if self._layout is None or observer != self.observe_services:return None
            operation=definition['birth']['creator_operation_id']
            require(self._layout['operation']==operation
                    and self._layout['definitions']==self._layout_definitions(operation)
                    and self._layout['definitions'].get(operation)==definition
                    and fingerprint(self.services)==self.services_sha256,
                    'original readonly service observation changed owner or generation')
            return deepcopy(self.services)

    def __call__(self, storage):
        with self.journal.execution_lock:
            operation = storage['id'];values = self._layout_definitions(operation)
            require(operation in values and storage['birth']==values[operation]['birth']
                    and storage['definition_sha256']==values[operation]['request_fingerprint'],
                    'original VM owner required for writer census')
            if self._layout is not None:
                require(operation==self._layout['operation'] and values==self._layout['definitions'],
                        'original readonly writer pass generation changed')
                return deepcopy(self._layout['writers'])
            # A census only reads processes and domains. Bracket the complete
            # pass, including historical absence lookups, with the original
            # session observations instead of repeating them per SDK field.
            # Connection/socket/event guards and both process inventories stay
            # live; the existing scope forbids SDK mutation and expires here.
            from .vm_managed_save import host_restore_binding
            binding=host_restore_binding(values[operation])
            if values[operation]['phase']=='retired':
                # A completed historical retirement can be observed through
                # an explicitly qualified current session. Authenticate that
                # authority, never rewrite its old boot/process receipts.
                binding=fingerprint(self.definitions._session(values[operation]))
            with self.definitions.session.readonly_observation(binding) as session_proof:
                self.definitions._session(values[operation])
                return self._observe(values,operation,session_proof)

    def owner(self, storage):
        """Observe this reserved VM, without re-admitting unrelated writers.

        Full inventory remains explicit admission/recovery. Resource allocation
        uses atomic claims, O_EXCL and native disk/TAP exclusion; a read of an
        established resource needs its own original process, not all domains.
        An uncertain start without its original process receipt proves nothing.
        """
        from .vm_shutdown import stopped_proof
        operation=storage['id'];value=self.definitions.read(operation)
        require(storage['birth']==value['birth']
                and storage['definition_sha256']==value['request_fingerprint'],
                'original VM owner required for writer observation')
        self.definitions._fence(value)
        if value.get('boot') is None:
            # The reserved owner has no start intent or original process
            # to observe. This is not a census of foreign writers: actual
            # file/guest allocation still requires native exclusion and
            # its own fresh admission, even if a daemon is unavailable.
            require(self.definitions.unchanged(value),'original VM changed during writer observation')
            self.definitions._fence(value)
            return []
        from .vm_managed_save import host_restore_binding
        binding=host_restore_binding(value)
        if value['phase']=='retired':binding=fingerprint(self.definitions._session(value))
        with self.definitions.session.readonly_observation(binding) as proof:
            self.definitions._session(value)
            boot=value['boot']
            if boot.get('process_record') is None:
                if boot.get('phase')=='start_requested':self._inactive_start(value)
                else:require(boot.get('phase') in ('prepared','arming_requested','armed'),
                             'uncertain QEMU creation requires original boot recovery')
                result=[]
            else:
                record=validate_process_record(boot['process_record']);reference=boot.get('reference')
                session=self.definitions.session.profile
                require(record['birth']==value['birth'] and record['uid']==session['uid']
                        and record['gid']==session['gid'] and isinstance(reference,dict)
                        and reference.get('birth')==record['birth']
                        and reference.get('uri')==session['uri']
                        and boot.get('phase') in ('paused','started','activation_requested','monitored_paused','resume_requested','running')
                        and reference.get('process_sha256')==fingerprint(record['process']),
                        'original QEMU writer receipt required')
                if value['phase']=='retired':self._retired_absence(value);result=[]
                elif record['process']['boot_id']!=proof['daemon']['boot_id']:
                    self._inactive_start(value);result=[]
                elif stopped_proof(self.definitions,value,required=False) is not None:result=[]
                else:
                    observed=self.observer(deepcopy(reference),deepcopy(record))(deepcopy(value['birth']))
                    require(observed['birth']==value['birth'] and observed['process']==record['process'],
                            'original QEMU writer observation differs')
                    result=[deepcopy(record)]
            require(self.definitions.unchanged(value),
                    'original VM changed during writer observation')
            self.definitions._fence(value)
            return result

    def _observe(self, values, operation, session_proof):
        # Reuse only this call's verified boot binding. Both process
        # inventories/services remain fresh, followed by a final session check.
        version = self._journal_version()
        services = self._services(session_proof=session_proof)
        first = self._inventory(session_proof=session_proof)
        require(type(first) is list and len(first)<=65536, 'bounded dedicated session process list required')
        candidates = {}
        for item in first:
            fields(item,('pid','uids','gids','groups'),'session census process')
            require(type(item['pid']) is int and item['pid']>0 and item['pid'] not in candidates,
                    'unique session census PID required')
            candidates[item['pid']] = item
        require(all(candidates.get(pid)==value for pid,value in services.items()),
                'original dedicated daemon missing or credentials changed')
        qemu = {};writers = [];observers = [];inactive_starts = [];stopped = [];host_ended = [];retired = []
        for value in values.values():
            boot = value.get('boot')
            if not boot:continue
            if boot.get('process_record') is None:
                if boot.get('phase') == 'start_requested':
                    # The first caller rechecks resources after saving the
                    # intent, before issuing createWithFlags. This proves
                    # absence only; it does not permit replaying start.
                    # Any not-yet-attributed process is still rejected by
                    # the complete inventory comparison below.
                    self._inactive_start(value)
                    inactive_starts.append(value)
                else:
                    require(boot.get('phase') in ('prepared','arming_requested','armed'),
                            'uncertain QEMU creation requires original boot recovery')
                continue
            record = validate_process_record(boot['process_record']);reference = boot.get('reference')
            session = self.definitions.session.profile
            require(record['birth']==value['birth'] and record['uid']==session['uid']
                    and record['gid']==session['gid'] and isinstance(reference,dict)
                    and reference.get('birth')==record['birth']
                    and reference.get('uri')==session['uri']
                    and boot.get('phase') in ('paused','started','activation_requested','monitored_paused','resume_requested','running')
                    and reference.get('process_sha256')==fingerprint(record['process']),
                    'original unique QEMU writer receipt required')
            if value['phase']=='retired':
                self._retired_absence(value)
                retired.append(value)
                continue
            if record['process']['boot_id'] != session_proof['daemon']['boot_id']:
                # A previous-boot PID/pidfd is historical data. An owned,
                # currently inactive domain is not a current disk writer.
                # This grants no start/cleanup permission and leaves any
                # interrupted operation pending for its separate recovery.
                self._inactive_start(value);host_ended.append(value)
                continue
            require(record['process']['pid'] not in services and record['process']['pid'] not in qemu,
                    'original unique current QEMU writer receipt required')
            from .vm_shutdown import stopped_proof
            if stopped_proof(self.definitions,value,required=False) is not None:
                stopped.append(value)
                continue
            pid = record['process']['pid'];candidate = candidates.get(pid)
            require(candidate is not None and candidate['uids']==[record['uid']]*4
                    and candidate['gids']==[record['gid']]*4, 'original QEMU writer missing or credentials changed')
            observe = self.observer(deepcopy(reference),deepcopy(record))
            observed = observe(deepcopy(value['birth']))
            require(observed['birth']==value['birth'] and observed['process']==record['process'],
                    'original QEMU writer observation differs')
            qemu[pid] = record
            observers.append((observe,deepcopy(value['birth']),deepcopy(observed)))
            if value['birth']['creator_operation_id']==operation:writers.append(deepcopy(record))
        require(set(candidates)==set(services)|set(qemu), 'unqualified process in dedicated libvirt session')
        require(self._inventory(session_proof=session_proof)==first,
                'dedicated session processes changed during writer census')
        for observe,birth,proof in observers:
            require(observe(birth)==proof, 'QEMU writer changed during session census')
        for value in inactive_starts+host_ended:self._inactive_start(value)
        for value in stopped:stopped_proof(self.definitions,value)
        for value in retired:
            if value['birth']['creator_operation_id']==operation:self._retired_absence(value)
        self._services(session_proof=session_proof)
        self.definitions._session(values[operation])
        require(self._definitions(operation)==values, 'VM generation changed during writer census')
        require(self._journal_version()==version, 'retirement evidence changed during writer census')
        return writers
