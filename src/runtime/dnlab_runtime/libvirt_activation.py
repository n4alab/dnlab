"""Journaled empty-session activation; all host actions remain injected.

An adapter must verify installed resources, the agreed window and all service
generations on every observation. None means verified inactive/absent, never an
unqualified process ignored by name. Receipts require durable original command
completion plus process/socket qualification in the concrete adapter. This module
does not supply systemctl, libvirt access, enablement, stop or rollback.
"""
from copy import deepcopy
import json
import uuid

from .libvirt_service_profile import render_profile, require_activatable
from .manifest import Conflict, canonical, fingerprint, identifier


def steps(profile):
    config=fingerprint(profile['files'])
    result=[dict(key='manager-reload',kind='reload',config_sha256=config)]
    for unit in profile['service_order']:
        role=unit.removeprefix('dnlab-').removesuffix('.service')
        result.append(dict(key=unit,kind='start',unit=unit,role=role,
            uid=profile['session']['uid'],gid=profile['session']['gid'],
            binary=deepcopy(profile['binaries'][role]),config_sha256=config))
    return result


def owned_domains(admission):
    """The exact inactive inventory authorized by an owned-state admission."""
    if admission is None or admission.get('binding',{}).get('kind')=='postboot-empty-state-v1':return []
    from .vm_definition import creation_acknowledgement, request_part
    definitions=admission.get('definitions')
    if type(definitions) is not list or not 0<len(definitions)<=100:
        raise Conflict('bounded original owned definitions required')
    domains=[];operations=set();saves=admission.get('managed_saves',{})
    if type(saves) is not dict:raise Conflict('explicit preserved managed-save map required')
    matched=set()
    for value in definitions:
        ack=creation_acknowledgement(value);operation=value['birth']['creator_operation_id']
        if (value.get('phase')!='defined' or value.get('retirement') is not None
                or fingerprint(request_part(value))!=value['request_fingerprint'] or operation in operations):
            raise Conflict('original owned domain admission differs')
        operations.add(operation)
        domains.append(dict(uuid=ack['uuid'],name=ack['name'],persistent_sha256=ack['persistent_sha256'],
                            inactive=True,autostart=0))
        key='save/'+ack['name']+'.save'
        if key in saves:
            saved=saves[key];matched.add(key)
            if (saved.get('definition_sha256')!=fingerprint(value) or saved.get('version')!=2
                    or saved.get('restoration_verified') is not False or saved.get('payload_executed') is not False
                    or not isinstance(saved.get('sha256'),str) or len(saved['sha256'])!=64):
                raise Conflict('original preserved managed-save admission differs')
            domains[-1]['managed_save_sha256']=saved['sha256']
    if matched!=set(saves):raise Conflict('foreign preserved managed-save refused')
    if len({d['uuid'] for d in domains})!=len(domains) or len({d['name'] for d in domains})!=len(domains):
        raise Conflict('distinct original owned domain identities required')
    return sorted(domains,key=lambda d:d['uuid'])


def inventory_proof(value):
    return dict(installation_sha256=value['installation_sha256'],
        domains=owned_domains(value.get('state_admission')),
        service_proofs_sha256=fingerprint([item['proof'] for item in value['items']]))


def validate_ready(value):
    expected=inventory_proof(value);owned=bool(expected['domains'])
    field='inventory_proof' if owned else 'empty_proof'
    if owned:
        admission=value['state_admission'];prior=value.get('predecessor',{})
        binding=dict(kind='postboot-owned-state-v1',installation_sha256=value['installation_sha256'],
            predecessor_sha256=prior.get('sha256'),definitions_sha256=fingerprint(admission['definitions']))
        keys={'binding','trees','definitions'}
        if admission.get('managed_saves'):
            keys.add('managed_saves');binding['managed_saves_sha256']=fingerprint(admission['managed_saves'])
        if (set(admission)!=keys or admission['binding']!=binding
                or not prior.get('id') or not isinstance(admission['trees'],dict) or not admission['trees']):
            raise Conflict('original owned activation admission differs')
    if (value['phase']!=('ready_owned' if owned else 'ready_empty') or value.get(field)!=expected
            or (owned and value.get('empty_proof') is not None)
            or any(item['phase']!='confirmed' for item in value['items'])):
        raise Conflict('completed original session inventory proof differs')
    return expected


class SessionActivation:
    def __init__(self,journal,adapter):
        self.journal,self.adapter=journal,adapter
        with journal.transaction():
            journal.db.execute('CREATE TABLE IF NOT EXISTS libvirt_activation_intents '
                '(id TEXT PRIMARY KEY,installation_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            journal.db.execute('CREATE TABLE IF NOT EXISTS libvirt_activation_successors '
                '(id TEXT PRIMARY KEY,installation_id TEXT NOT NULL,boot_id TEXT NOT NULL, '
                'predecessor_id TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL, '
                'UNIQUE(installation_id,boot_id))')

    def _row(self,operation_id):
        rows=[]
        for table in ('libvirt_activation_intents','libvirt_activation_successors'):
            row=self.journal.db.execute('SELECT * FROM '+table+' WHERE id=?',(operation_id,)).fetchone()
            if row is not None:rows.append((table,row))
        if len(rows)>1:raise Conflict('ambiguous session activation identity')
        return rows[0] if rows else (None,None)

    def read(self,operation_id):
        return self._read(operation_id,frozenset())[0]

    @classmethod
    def read_only_completed(cls,journal,operation_id):
        """Reuse the authenticated reader without initializing a readonly DB."""
        if journal.db.execute('PRAGMA query_only').fetchone()[0] != 1:
            raise Conflict('readonly completed activation journal required')
        reader=cls.__new__(cls)
        reader.journal,reader.adapter=journal,None
        value=reader.read(operation_id)
        validate_ready(value)
        return value

    def _read(self,operation_id,ancestors):
        if operation_id in ancestors:raise Conflict('cyclic activation predecessor lineage')
        ancestors=ancestors|{operation_id}
        with self.journal.lock:
            table,row=self._row(operation_id)
        if row is None:raise Conflict('original session activation intent missing')
        value=json.loads(row['payload'])
        # Cache only pure validation of identical journal bytes/columns. Each
        # read still queries both tables, decodes a fresh value and traverses
        # the current predecessor rows. No host/process observation is cached.
        key=(table,tuple(row[name] for name in row.keys()))
        cache=getattr(self,'_validated_rows',{})
        self._validated_rows=cache
        cached=cache.get(operation_id,{})
        unchanged=cached.get('key')==key
        if not unchanged:
            if (fingerprint(value)!=row['fingerprint'] or value['id']!=row['id']
                    or value['installation']['id']!=row['installation_id']
                    or value['installation_sha256']!=fingerprint(value['installation'])
                    or value['installation']['profile']!=render_profile(**value['installation']['request'])):
                raise Conflict('original session activation journal differs')
            expected=steps(value['installation']['profile'])
            if len(value['items'])!=len(expected):raise Conflict('session activation inventory differs')
            for spec,item in zip(expected,value['items']):
                if (item['spec']!=spec or item['phase'] not in ('prepared','requested','confirmed')
                        or not isinstance(item['nonce'],str) or len(item['nonce'])!=32):
                    raise Conflict('original session activation step differs')
                if item['phase']=='confirmed':self._receipt(value,item,item['proof'])
                elif item['proof'] is not None:raise Conflict('unexpected session activation proof')
        if table=='libvirt_activation_successors':
            prior=value.get('predecessor',{})
            if (prior.get('id')!=row['predecessor_id'] or prior.get('id')==operation_id
                    or value['installation']['context']['boot_id']!=row['boot_id']):
                raise Conflict('original activation successor lineage differs')
            previous,previous_sha256=self._read(prior['id'],ancestors)
            if previous_sha256!=prior.get('sha256'):raise Conflict('original activation predecessor changed')
            if not unchanged or cached.get('predecessor_sha256')!=previous_sha256:
                self._successor_source(previous,value['installation'])
                if 'state_admission' in value:self._state_admission(value['state_admission'],value['installation'],previous)
        else:previous_sha256=None
        if not unchanged and value['phase'] in ('ready_empty','ready_owned'):validate_ready(value)
        if len(cache)>=64 and operation_id not in cache:cache={}
        cache[operation_id]=dict(key=key,predecessor_sha256=previous_sha256)
        self._validated_rows=cache
        return value,row['fingerprint']

    def _save(self,value):
        table,row=self._row(value['id'])
        if row is None:raise Conflict('original session activation intent missing')
        self.journal.db.execute('UPDATE '+table+' SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value),fingerprint(value),value['id']))

    @staticmethod
    def _successor_source(previous,current):
        old=previous['installation']
        validate_ready(previous)
        if (current.get('phase')!='installed_not_started' or current['id']!=old['id']
                or current['request']!=old['request'] or current['profile']!=old['profile']
                or not current['context'].get('boot_id')
                or current['context']['boot_id']==old['context']['boot_id']):
            raise Conflict('separate post-boot activation source required')
        metadata=current.get('postboot',{});historical=old.get('postboot',{})
        root=historical.get('source_sha256',fingerprint(old))
        if (metadata.get('kind')!='postboot-session-view-v1' or metadata.get('source_sha256')!=root
                or not metadata.get('qualification_id') or not metadata.get('recovery_id')
                or metadata.get('qualification_id')==historical.get('qualification_id')
                or metadata.get('recovery_id')==historical.get('recovery_id')):
            raise Conflict('completed separate post-boot source lineage required')
        # Persistent resources retain their original proof. Only the two
        # volatile directory births may differ; the injected observer must
        # qualify their current recovery and every installed resource.
        volatile={'directory:'+current['profile']['session']['runtime_root'],
            'directory:'+current['profile']['session']['runtime_root']+'/libvirt'}
        if len(current['items'])!=len(old['items']):raise Conflict('post-boot installation inventory differs')
        filesystems=metadata.get('filesystems')
        historical_filesystems=historical.get('filesystems')
        if filesystems is not None:
            from .libvirt_postboot import filesystem_requalification,current_filesystem_proof
            filesystem_requalification(filesystems,old,current['context'],source_sha256=root)
        for before,after in zip(old['items'],current['items']):
            expected=before
            if filesystems is not None and before['spec']['key'] not in volatile:
                expected=deepcopy(before)
                original=expected['proof']
                if historical_filesystems is not None:
                    inverse=dict(mounts=[dict(previous_device=m['device'],device=m['previous_device'])
                                        for m in historical_filesystems['mounts']])
                    original=current_filesystem_proof(original,inverse)
                expected['proof']=current_filesystem_proof(original,filesystems)
            if (before['spec']!=after['spec'] or after['phase'] not in ('created','dependency')
                    or (before['spec']['key'] not in volatile and expected!=after)):
                raise Conflict('post-boot persistent installation proof differs')

    @staticmethod
    def _state_admission(proof,installation,previous):
        binding=dict(kind='postboot-empty-state-v1',installation_sha256=fingerprint(installation),
            predecessor_sha256=fingerprint(previous))
        if not isinstance(proof,dict):raise Conflict('original postboot state admission differs')
        owned=proof.get('binding',{}).get('kind')=='postboot-owned-state-v1'
        keys={'binding','trees'}
        if owned:
            keys.add('definitions');domains=owned_domains(proof)
            if any(value['birth']['host_id']!=installation['profile']['session']['host_id']
                   for value in proof['definitions']):raise Conflict('owned domain host differs')
            binding.update(kind='postboot-owned-state-v1',definitions_sha256=fingerprint(proof['definitions']))
            if proof.get('managed_saves'):
                keys.add('managed_saves');binding['managed_saves_sha256']=fingerprint(proof['managed_saves'])
        if (set(proof)!=keys or proof['binding']!=binding
                or not isinstance(proof['trees'],dict) or not proof['trees']):
            raise Conflict('original postboot empty-state admission differs')

    def prepare_successor(self,operation_id,installation,*,predecessor_id,state_admission=None):
        """Explicit empty-session successor; no old command or birth is reused."""
        identifier(operation_id,'session activation operation_id')
        identifier(predecessor_id,'session activation predecessor_id')
        with self.journal.execution_lock:
            previous=self.read(predecessor_id)
            self._successor_source(previous,installation)
            if state_admission is not None:self._state_admission(state_admission,installation,previous)
            require_activatable(installation['profile'])
            lineage=dict(id=predecessor_id,sha256=fingerprint(previous))
            table,row=self._row(operation_id)
            if row is not None:
                saved=self.read(operation_id)
                if (table!='libvirt_activation_successors' or saved['installation']!=installation
                        or saved.get('predecessor')!=lineage or saved.get('state_admission')!=state_admission):
                    raise Conflict('original post-boot activation request differs')
                self._observe(saved);return saved
            occupied=self.journal.db.execute('SELECT id FROM libvirt_activation_successors '
                'WHERE predecessor_id=? OR (installation_id=? AND boot_id=?)',
                (predecessor_id,installation['id'],installation['context']['boot_id'])).fetchone()
            if occupied:raise Conflict('original post-boot activation already reserved')
            value=dict(id=operation_id,installation=deepcopy(installation),installation_sha256=fingerprint(installation),
                predecessor=lineage,phase='prepared',empty_proof=None,
                items=[dict(spec=spec,nonce=uuid.uuid4().hex,phase='prepared',proof=None)
                    for spec in steps(installation['profile'])])
            if state_admission is not None:value['state_admission']=deepcopy(state_admission)
            self._observe(value)
            with self.journal.transaction():
                self.journal.db.execute('INSERT INTO libvirt_activation_successors VALUES(?,?,?,?,?,?)',
                    (operation_id,installation['id'],installation['context']['boot_id'],predecessor_id,
                        canonical(value),fingerprint(value)))
            return self.read(operation_id)

    @staticmethod
    def _receipt(value,item,receipt):
        if (not isinstance(receipt,dict) or set(receipt)!={'activation_id','nonce','spec_sha256','identity'}
                or receipt['activation_id']!=value['id'] or receipt['nonce']!=item['nonce']
                or receipt['spec_sha256']!=fingerprint(item['spec'])
                or not isinstance(receipt['identity'],dict) or not receipt['identity']):
            raise Conflict('original session activation command/generation proof differs')
        return deepcopy(receipt)

    def _observe(self,value):
        observed=self.adapter.observe(deepcopy(value))
        if (not isinstance(observed,dict) or set(observed)!={'context','installation_sha256','steps'}
                or observed['context']!=value['installation']['context']
                or observed['installation_sha256']!=value['installation_sha256']
                or set(observed['steps'])!={item['spec']['key'] for item in value['items']}):
            raise Conflict('complete session activation preflight differs')
        for item in value['items']:
            current=observed['steps'][item['spec']['key']]
            if item['phase']=='confirmed':
                if current!=item['proof']:raise Conflict('original session service generation replaced or missing')
            elif item['phase']=='prepared':
                if current is not None:raise Conflict('session activation target already occupied')
            elif current is not None:self._receipt(value,item,current)
        return observed

    def prepare(self,operation_id,installation):
        identifier(operation_id,'session activation operation_id')
        if (installation.get('phase')!='installed_not_started'
                or any(item['phase'] not in ('created','dependency') for item in installation['items'])):
            raise Conflict('original completed installation required for activation')
        profile=render_profile(**installation['request']);require_activatable(profile)
        if installation['profile']!=profile:raise Conflict('original installed profile differs')
        value=dict(id=operation_id,installation=deepcopy(installation),installation_sha256=fingerprint(installation),
            phase='prepared',empty_proof=None,items=[dict(spec=spec,nonce=uuid.uuid4().hex,
                phase='prepared',proof=None) for spec in steps(profile)])
        with self.journal.execution_lock:
            table,_=self._row(operation_id)
            if table=='libvirt_activation_successors':
                raise Conflict('post-boot activation requires explicit successor preparation')
            prior=self.journal.db.execute('SELECT id FROM libvirt_activation_intents WHERE id=? OR installation_id=?',
                (operation_id,installation['id'])).fetchone()
            if prior:
                saved=self.read(prior['id'])
                if saved['id']!=operation_id or saved['installation']!=installation:
                    raise Conflict('original session activation request differs')
                self._observe(saved);return saved
            self._observe(value)
            with self.journal.transaction():
                self.journal.db.execute('INSERT INTO libvirt_activation_intents VALUES(?,?,?,?)',
                    (operation_id,installation['id'],canonical(value),fingerprint(value)))
            return self.read(operation_id)

    def apply(self,operation_id):
        with self.journal.execution_lock:
            value=self.read(operation_id)
            require_activatable(value['installation']['profile'])
            observed=self._observe(value)
            for item in value['items']:
                if item['phase']!='requested':continue
                current=observed['steps'][item['spec']['key']]
                if current is None:raise Conflict('uncertain service action; original completion required, no resend')
                item.update(phase='confirmed',proof=self._receipt(value,item,current))
                with self.journal.transaction():self._save(value)
            for item in value['items']:
                if item['phase']!='prepared':continue
                # This UPDATE only records the next original intent. Full
                # admission follows that durable checkpoint, immediately
                # before the one external reload/start; prior steps keep
                # their original receipts and cannot be reissued.
                item['phase']='requested';value['phase']='activating'
                with self.journal.transaction():self._save(value)
                observed=self._observe(value)
                if observed['steps'][item['spec']['key']] is not None:
                    raise Conflict('service action boundary changed; recover original completion first')
                receipt=self._receipt(value,item,self.adapter.apply(deepcopy(item),value['id']))
                if self._observe(value)['steps'][item['spec']['key']]!=receipt:
                    raise Conflict('service action completion not independently observed')
                item.update(phase='confirmed',proof=receipt)
                with self.journal.transaction():self._save(value)
            empty=self.adapter.qualify_empty(deepcopy(value))
            expected=inventory_proof(value)
            if empty!=expected:raise Conflict('qualified session inventory differs')
            self._observe(value)
            if value['empty_proof'] is not None and value['empty_proof']!=empty:
                raise Conflict('original empty session proof differs')
            if expected['domains']:value.update(phase='ready_owned',inventory_proof=deepcopy(empty))
            else:value.update(phase='ready_empty',empty_proof=deepcopy(empty))
            validate_ready(value)
            with self.journal.transaction():self._save(value)
            return self.read(operation_id)
