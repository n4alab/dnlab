"""Persistent VM overlay intents; native filesystem/formatter providers are explicit.

The definition reserves paths first. Each create is requested durably once;
uncertainty requires the original adapter recovery, never another create.
Ready overlays retain their original inode/nonce across guest writes and boots.
Missing files are conflicts: wipe and retirement require separate operations.
"""
from copy import deepcopy
import json
from pathlib import PurePosixPath
import uuid
from xml.etree import ElementTree as ET

from .backend_reservations import verify_tap_reservations
from .libvirt_xml import absolute
from .manifest import Conflict, canonical, fingerprint
from .qemu_process import validate_process_record
from .libvirt_account_commands import reference_proof
from .vm_overlay_worker import snapshot_command,validate_command
from .vm_template import digest, fields, require, template_digest, validate_template


def storage_generation(journal,birth):
    """Current original disk metadata, without reopening physical admission."""
    row=journal.db.execute('SELECT * FROM vm_storage_intents WHERE id=?',(birth['creator_operation_id'],)).fetchone()
    require(row is not None,'original VM storage publication missing')
    value=json.loads(row['payload'])
    require(fingerprint(value)==row['fingerprint'] and value['id']==birth['creator_operation_id']
            and value['birth']==birth and row['domain_uuid']==birth['uuid'] and value['phase']=='ready',
            'original VM storage publication differs')
    generation=value.get('generation',1)
    require(type(generation) is int and generation>=1,'original storage generation required')
    if 'wipe_id' in value:
        reader=VMStorage.__new__(VMStorage);reader.journal=journal
        wipe=reader.read_wipe(value['wipe_id'],value)
        require(generation==wipe['previous_generation']+(wipe['phase']=='completed'),'original storage generation receipt differs')
    else:require(generation==1,'original storage reset publication missing')
    return generation


def disk_plan(definition, template, bundle_root, session_profile):
    template = validate_template(template)
    require(template_digest(template) == definition['birth']['template_sha256'], 'original VM disk template differs')
    absolute(bundle_root)
    xml = ET.fromstring(definition['xml'])
    require(not xml.findall('os/nvram'), 'writable NVRAM needs a separate qualified storage adapter')
    disks = xml.findall('devices/disk')
    require(len(disks) == len(template['hardware']['disks']), 'complete original VM disk inventory required')
    session = session_profile
    result = []
    for declared, disk in zip(template['hardware']['disks'], disks):
        target = disk.find('target'); source = disk.find('source'); driver = disk.find('driver')
        require(target is not None and target.attrib == dict(dev=declared['target'], bus=declared['bus'])
                and source is not None and driver is not None and driver.get('type') == 'qcow2',
                'original VM disk target/format differs')
        base = template['assets'][declared['asset']]
        path = absolute(source.get('file'))
        require(not PurePosixPath(path).is_relative_to(bundle_root), 'overlay must be outside immutable VM bundle')
        result.append(dict(id=declared['id'], path=path, base_path=str(PurePosixPath(bundle_root) / base['path']),
                           base_sha256=base['sha256'], base_format=base['format'],
                           uid=session['uid'], gid=session['gid'], mode=0o600))
    return result


class VMStorage:
    def __init__(self, definitions, *, assets, files, writers):
        require(callable(assets) and callable(writers)
                and all(callable(getattr(files, name, None)) for name in ('observe', 'create', 'recover')),
                'qualified VM asset, overlay and writer providers required')
        self.definitions, self.journal = definitions, definitions.journal
        self.assets, self.files, self.writers = assets, files, writers
        self.baseline_enabled=False
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_storage_intents '
                '(id TEXT PRIMARY KEY,domain_uuid TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_storage_wipes '
                '(id TEXT PRIMARY KEY,definition_id TEXT NOT NULL,previous_generation INTEGER NOT NULL,'
                'payload TEXT NOT NULL,fingerprint TEXT NOT NULL,UNIQUE(definition_id,previous_generation))')

    def _plan(self, definition, template, bundle_root):
        return disk_plan(definition,template,bundle_root,self.definitions.session.profile)

    def read(self, operation):
        with self.journal.lock:
            row = self.journal.db.execute('SELECT * FROM vm_storage_intents WHERE id=?', (operation,)).fetchone()
        if row is None:raise Conflict('original VM storage intent missing')
        value = json.loads(row['payload'])
        definition = self.definitions.read(operation)
        if (fingerprint(value) != row['fingerprint'] or value['id'] != row['id']
                or value['birth'] != definition['birth'] or row['domain_uuid'] != value['birth']['uuid']
                or value['definition_sha256'] != definition['request_fingerprint']
                or value['phase'] not in ('prepared', 'creating', 'ready')
                or value['storage_type'] != 'local'):
            raise Conflict('original VM storage lineage differs')
        specs = self._plan(definition, value['template'], value['bundle_root'])
        if len(value['items']) != len(specs):raise Conflict('original VM overlay inventory differs')
        for spec, item in zip(specs, value['items']):
            if (item['spec'] != spec or item['phase'] not in ('prepared', 'create_requested', 'ready')
                    or not isinstance(item['nonce'], str) or len(item['nonce']) != 32
                    or any(c not in '0123456789abcdef' for c in item['nonce'])):
                raise Conflict('original VM overlay intent differs')
            if item['phase'] == 'ready':self._proof(value, item, item['proof'])
            elif item['proof'] is not None:raise Conflict('unexpected VM overlay proof')
            if 'baseline' in item:self._snapshot_record(value,item,item['baseline'])
        phases = [item['phase'] for item in value['items']]
        pending = [phase for phase in phases if phase != 'ready']
        if (phases != ['ready'] * (len(phases) - len(pending)) + pending
                or pending not in (['prepared'] * len(pending), ['create_requested'] + ['prepared'] * (len(pending) - 1))):
            raise Conflict('VM storage creation order differs')
        if value['phase'] == 'ready' and any(item['phase'] != 'ready' for item in value['items']):
            raise Conflict('incomplete VM storage set marked ready')
        generation=value.get('generation',1)
        require(type(generation) is int and generation>=1,'original VM storage generation differs')
        if 'wipe_id' in value:
            wipe=self.read_wipe(value['wipe_id'],value)
            require(generation==wipe['previous_generation']+(wipe['phase']=='completed'),
                    'original current storage reset generation differs')
        else:require(generation==1,'original storage reset receipt missing')
        return value

    def read_wipe(self,operation,value):
        """One original operation; ordinary admission never scans wipe history."""
        row=self.journal.db.execute('SELECT * FROM vm_storage_wipes WHERE id=?',(operation,)).fetchone()
        require(row is not None,'original disk reset intent missing')
        wipe=json.loads(row['payload'])
        fields(wipe,('id','previous_generation','shutdown_id','shutdown_sha256','phase','items','proof'),'original VM disk reset')
        require(fingerprint(wipe)==row['fingerprint'] and wipe['id']==row['id']==operation
                and row['definition_id']==value['id'] and type(wipe['previous_generation']) is int
                and wipe['previous_generation']==row['previous_generation'] and wipe['previous_generation']>=1
                and isinstance(operation,str) and len(operation)==32 and all(c in '0123456789abcdef' for c in operation)
                and isinstance(wipe['shutdown_id'],str) and wipe['shutdown_id']
                and digest(wipe['shutdown_sha256']) and wipe['phase'] in ('pending','completed')
                and len(wipe['items'])==len(value['items']),'original VM disk reset lineage differs')
        for item,record in zip(value['items'],wipe['items']):
            require(record['id']==uuid.uuid5(uuid.UUID(hex=operation),item['nonce']).hex,'original disk reset token differs')
            require(item.get('baseline',{}).get('phase')=='completed','original pristine disk baseline missing')
            self._snapshot_record(value,item,record,baseline=item['baseline']['proof']['snapshot'])
        expected=self._wipe_proof(value,wipe) if wipe['phase']=='completed' else None
        require(wipe['proof']==expected and (expected is None or all(r['phase']=='completed' for r in wipe['items'])),
                'original disk reset completion differs')
        return wipe

    def _save_wipe(self,value,wipe):
        self.journal.db.execute('UPDATE vm_storage_wipes SET payload=?,fingerprint=? WHERE id=? AND definition_id=?',
                                (canonical(wipe),fingerprint(wipe),wipe['id'],value['id']))

    @staticmethod
    def _snapshot_record(value,item,record,*,baseline=None):
        fields(record,('id','phase','command','reference','outcome','proof'),'original disk snapshot operation')
        expected_id=uuid.uuid5(uuid.UUID(hex=value['id']),item['nonce']).hex if baseline is None else record['id']
        require(isinstance(record['id'],str) and len(record['id'])==32
                and all(c in '0123456789abcdef' for c in record['id']) and record['id']==expected_id
                and record['phase'] in ('prepared','arming_requested','armed','release_requested','formatted','completed'),
                'original disk snapshot phase or identity differs')
        state=record['phase'];command=record['command'];reference=record['reference'];outcome=record['outcome'];proof=record['proof']
        require(tuple(v is not None for v in (command,reference,outcome,proof))=={
            'prepared':(False,False,False,False),'arming_requested':(True,False,False,False),
            'armed':(True,True,False,False),'release_requested':(True,True,False,False),
            'formatted':(True,True,True,False),'completed':(True,True,True,True)}[state],
            'original disk snapshot receipts inconsistent')
        if command is not None:
            validate_command(command)
            request=dict(operation_id=value['id'],nonce=item['nonce'],spec=item['spec'])
            require(command==snapshot_command(request,command['binary'],command['target']['fd'],item['proof']['identity'],
                operation=record['id'],baseline=baseline),'original disk snapshot command differs')
        if reference is not None:reference_proof(reference,command)
        if outcome is not None:
            require(type(outcome.get('exit_code')) is int and outcome==dict(reference=reference,exit_code=0,stdout='',stderr=''),
                    'original disk snapshot outcome differs')
        if proof is not None:
            fields(proof,('snapshot','inode','worker_reference_sha256','exit_code','pristine_disk'),'original disk snapshot proof')
            require(proof['inode']==item['proof']['identity'] and proof['worker_reference_sha256']==fingerprint(reference)
                    and type(proof['exit_code']) is int and proof['exit_code']==0 and proof['pristine_disk'] is True
                    and proof['snapshot']['name']=='dnlab-pristine-'+item['nonce']
                    and (baseline is None or proof['snapshot']==baseline),'original disk snapshot completion differs')

    @staticmethod
    def _new_snapshot(operation):
        return dict(id=operation,phase='prepared',command=None,reference=None,outcome=None,proof=None)

    @staticmethod
    def _wipe_proof(value,wipe):
        return dict(operation_id=wipe['id'],creator_operation_id=value['id'],birth_sha256=fingerprint(value['birth']),
                    previous_generation=wipe['previous_generation'],generation=wipe['previous_generation']+1,
                    shutdown_id=wipe['shutdown_id'],shutdown_sha256=wipe['shutdown_sha256'],
                    disks=[fingerprint(r['proof']) for r in wipe['items']])

    def _baseline_source(self,value):
        definition=self.definitions.read(value['id'])
        self.definitions._fence(definition);self.definitions._session(definition)
        require(definition['phase']=='prepared' and definition.get('boot') is None
                and definition.get('creation_ack') is None and not self._writer_state(value),
                'disk baseline must precede original definition and every guest writer')
        require(self.read(value['id'])==value,'original disk baseline intent changed')

    def _baselines(self,operation):
        value=self.read(operation)
        def save():
            with self.journal.transaction():self._save(value)
        for item in value['items']:
            if item.get('baseline',{}).get('phase')=='completed':continue
            self._baseline_source(value)
            if 'baseline' not in item:
                item['baseline']=self._new_snapshot(uuid.uuid5(uuid.UUID(hex=operation),item['nonce']).hex)
                with self.journal.transaction():self._save(value)
            self.files.snapshot(deepcopy(item),operation,item['baseline'],save=save,
                                preflight=lambda:self._baseline_source(value))
        return self.read(operation)

    def wipe(self,operation,creator):
        """Reset retained disks to their original pre-boot native baselines."""
        from .vm_application import lifecycle_owner
        from .vm_shutdown import stopped_proof
        with self.journal.vm_execution_lock(self.definitions.read(creator)['birth']):
            request=self.journal.get(operation,private=True)['payload']
            binding=lifecycle_owner(self.journal,request)
            require(request['action']=='wipe' and binding['creator_operation_id']==creator,'original disk wipe parent required')
            value=self.read(creator);definition=self.definitions.read(creator)
            shutdown=stopped_proof(self.definitions,definition)
            prior=self.journal.db.execute('SELECT id FROM vm_storage_wipes WHERE id=?',(operation,)).fetchone()
            if prior:
                wipe=self.read_wipe(operation,value)
                if wipe['phase']=='completed':return deepcopy(wipe['proof'])
                require(value.get('wipe_id')==operation,'original pending disk reset owner differs')
            else:
                self.observe(creator)
                require(all(item.get('baseline',{}).get('phase')=='completed' for item in value['items']),
                        'original pre-boot disk baseline unavailable; no reset adoption')
                stop=self.journal.db.execute('SELECT id FROM vm_shutdown_intents WHERE definition_id=? AND boot_source_id=?',
                    (creator,definition['boot']['source_id'])).fetchone()
                require(stop is not None,'original disk reset shutdown reference missing')
                wipe=dict(id=operation,previous_generation=value.get('generation',1),shutdown_id=stop['id'],shutdown_sha256=fingerprint(shutdown),
                          phase='pending',items=[self._new_snapshot(uuid.uuid5(uuid.UUID(hex=operation),item['nonce']).hex)
                                                for item in value['items']],proof=None)
                value['wipe_id']=operation
                with self.journal.transaction():
                    self.journal.db.execute('INSERT INTO vm_storage_wipes VALUES(?,?,?,?,?)',
                        (operation,creator,wipe['previous_generation'],canonical(wipe),fingerprint(wipe)))
                    self._save(value)
            def preflight():
                current=self.journal.get(operation,private=True)
                require(current['phase']=='applying' and current['payload']==request
                        and lifecycle_owner(self.journal,request)==binding and self.read(creator)==value
                        and self.read_wipe(operation,value)==wipe,
                        'original applying disk reset parent changed')
                original=self.definitions.read(creator)
                self.definitions._fence(original);self.definitions._session(original)
                require(original==definition and stopped_proof(self.definitions,original)==shutdown
                        and not self._writer_state(value),'original stopped disk writer or shutdown changed')
                domain=self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
                require(domain.hasManagedSaveImage(0)==0,'saved RAM must not survive a disk reset')
            preflight()
            def save():
                with self.journal.transaction():self._save_wipe(value,wipe)
            for item,record in zip(value['items'],wipe['items']):
                self.files.snapshot(deepcopy(item),creator,record,save=save,preflight=preflight,
                                    baseline=item['baseline']['proof']['snapshot'])
            preflight();wipe.update(phase='completed',proof=self._wipe_proof(value,wipe))
            value['generation']=wipe['previous_generation']+1
            with self.journal.transaction():
                self._save_wipe(value,wipe);self._save(value)
            self.observe(creator)
            return deepcopy(wipe['proof'])

    def _save(self, value):
        self.journal.db.execute('UPDATE vm_storage_intents SET payload=?,fingerprint=? WHERE id=?',
                                (canonical(value), fingerprint(value), value['id']))

    @staticmethod
    def _proof(value, item, proof):
        fields(proof, ('operation_id', 'nonce', 'spec_sha256', 'identity', 'creation'), 'VM overlay proof')
        spec = item['spec']
        require(proof['operation_id'] == value['id'] and proof['nonce'] == item['nonce']
                and proof['spec_sha256'] == fingerprint(spec), 'original VM overlay owner differs')
        identity = proof['identity']
        fields(identity, ('device', 'inode', 'uid', 'gid', 'mode'), 'VM overlay identity')
        require(all(type(v) is int for v in identity.values()) and identity['device'] >= 0 and identity['inode'] > 0
                and all(identity[k] == spec[k] for k in ('uid', 'gid', 'mode')), 'original VM overlay inode/credentials differ')
        require(all(other['spec']['id'] == spec['id'] or other['phase'] != 'ready'
                    or (other['proof']['identity']['device'], other['proof']['identity']['inode'])
                    != (identity['device'], identity['inode']) for other in value['items']),
                'distinct original VM overlay inodes required')
        creation = proof['creation']
        fields(creation, ('request_sha256', 'worker_reference_sha256', 'exit_code'), 'VM overlay creation')
        require(creation['request_sha256'] == fingerprint(dict(operation_id=value['id'], nonce=item['nonce'], spec=spec))
                and digest(creation['worker_reference_sha256']) and type(creation['exit_code']) is int
                and creation['exit_code'] == 0, 'original successful overlay creation required')
        return deepcopy(proof)

    def _writer_state(self, value):
        from .vm_writer_census import SessionWriterCensus
        definition = self.definitions.read(value['id'])
        observe=self.writers.owner if isinstance(self.writers,SessionWriterCensus) else self.writers
        writers = observe(deepcopy(value))
        require(type(writers) is list and len(writers) <= 1, 'single qualified VM disk writer required')
        original = definition.get('boot', {}).get('process_record')
        if writers:
            writer = validate_process_record(writers[0])
            require(writer == original and writer['birth'] == value['birth']
                    and writer['uid'] == self.definitions.session.profile['uid']
                    and writer['gid'] == self.definitions.session.profile['gid'], 'VM disk writer differs from original QEMU')
        elif original is not None:
            from .vm_shutdown import stopped_proof
            stopped_proof(self.definitions,definition)
        return writers

    def _check(self, value, *, mutate):
        definition = self.definitions.read(value['id'])
        require(definition['request_fingerprint'] == value['definition_sha256'], 'VM storage definition changed')
        if mutate:self.definitions._fence(definition)
        self.definitions._session(definition)
        verify_tap_reservations(self.journal, value['birth'], definition['xml'])
        observed = self.assets(deepcopy(value))
        require(observed == dict(template_sha256=template_digest(value['template']), assets_verified=True),
                'original immutable VM bundle verification required')
        writers = self._writer_state(value)
        if mutate and writers:raise Conflict('VM overlays cannot be created while a writer exists')
        # Check the whole set before allocating the next disk. The sole
        # create_requested item is handled by the original adapter's create or
        # recovery, which must qualify its own partial birth/formatter first.
        for item in value['items']:
            if item['phase'] == 'create_requested':continue
            current = self.files.observe(deepcopy(item), value['id'])
            if item['phase'] == 'ready' and current != item['proof']:
                raise Conflict('original VM overlay missing or replaced; explicit wipe required')
            if item['phase'] == 'prepared' and current is not None:
                raise Conflict('VM overlay path already occupied; no adoption')
        if mutate:self.definitions._fence(definition)
        return writers

    def prepare(self, operation, template, bundle_root, *, storage_type='local'):
        require(storage_type == 'local', 'CephFS VM storage needs separate qualification')
        definition = self.definitions.read(operation)
        specs = self._plan(definition, template, bundle_root)
        with self.journal.execution_lock:
            saved = self.journal.db.execute('SELECT id FROM vm_storage_intents WHERE id=?', (operation,)).fetchone()
            if saved:
                value = self.read(operation)
                if value['template'] != template or value['bundle_root'] != bundle_root:
                    raise Conflict('original VM storage request differs')
                if any(i.get('baseline',{}).get('phase','completed')!='completed' for i in value['items']):return value
                return self.observe(operation)
            value = dict(id=operation, birth=deepcopy(definition['birth']), definition_sha256=definition['request_fingerprint'],
                         template=deepcopy(template), bundle_root=bundle_root, storage_type=storage_type, phase='prepared',
                         items=[dict(spec=spec, nonce=uuid.uuid4().hex, phase='prepared', proof=None) for spec in specs])
            with self.journal.transaction():
                # This checks every reserved path once, in the same transaction
                # as the intent. No disk is created here. Actual allocation and
                # formatter recovery retain their fresh whole-set admission.
                self._check(value, mutate=True)
                self.journal.db.execute('INSERT INTO vm_storage_intents VALUES(?,?,?,?)',
                    (operation, value['birth']['uuid'], canonical(value), fingerprint(value)))
            return self.read(operation)

    def observe(self, operation):
        value = self.read(operation)
        require('wipe_id' not in value or self.read_wipe(value['wipe_id'],value)['phase']=='completed',
                'original disk wipe remains pending; no guest start authorized')
        definition = self.definitions.read(operation)
        writers = self._check(value, mutate=False)
        # Uncertain creates are excluded from ordinary physical admission
        # and require this separate, non-adopting observation.
        for item in value['items']:
            if item['phase'] != 'create_requested':continue
            if self.files.observe(deepcopy(item), operation) is not None:
                raise Conflict('VM overlay creation requires original recovery')
        # Retain the closing physical identity check without recursively
        # repeating complete directory/bundle admission for this readonly
        # pass. Each file adapter owns its inode/base checks; allocation
        # and formatter calls retain their fresh mutation preflights.
        for item in value['items']:
            if item['phase'] == 'create_requested':continue
            current = self.files.observe(deepcopy(item), operation)
            if item['phase'] == 'ready' and current != item['proof']:
                raise Conflict('original VM overlay missing or replaced; explicit wipe required')
            if item['phase'] == 'prepared' and current is not None:
                raise Conflict('VM overlay path already occupied; no adoption')
        if self._writer_state(value) != writers:
            raise Conflict('VM overlay writer changed during observation')
        self.definitions._session(definition)
        require(self.read(operation) == value and self.definitions.read(operation) == definition,
                'original VM storage or definition changed during observation')
        return value

    def apply(self, operation):
        with self.journal.vm_execution_lock(self.definitions.read(operation)['birth']):
            value = self.read(operation)
            if value['phase'] == 'ready':
                if self.baseline_enabled:self._baselines(operation)
                return self.observe(operation)
            for item in value['items']:
                self._check(value, mutate=True)
                if item['phase'] == 'ready':
                    if self.files.observe(deepcopy(item), operation) != item['proof']:
                        raise Conflict('original VM overlay missing or replaced; explicit wipe required')
                    continue
                if item['phase'] == 'prepared':
                    if self.files.observe(deepcopy(item), operation) is not None:
                        raise Conflict('VM overlay path occupied before create')
                    item['phase'] = 'create_requested'; value['phase'] = 'creating'
                    with self.journal.transaction():self._save(value)
                    self._check(value, mutate=True)
                    proof = self.files.create(deepcopy(item), operation)
                else:
                    proof = self.files.recover(deepcopy(item), operation)
                proof = self._proof(value, item, proof)
                self._check(value, mutate=True)
                if self.files.observe(deepcopy(item), operation) != proof:
                    raise Conflict('original VM overlay completion not independently verified')
                item.update(phase='ready', proof=proof)
                with self.journal.transaction():self._save(value)
            value['phase'] = 'ready'
            with self.journal.transaction():self._save(value)
            if self.baseline_enabled:self._baselines(operation)
            return self.observe(operation)
