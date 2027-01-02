"""VM-wide TAP admission/retention, before bridge configuration or QEMU handoff.

Providers must retain the creator lease and recover its original worker receipt.
Discovery by interface name is never a creation acknowledgement. Reservations
and original receipts stay held until separately qualified full VM cleanup.
"""
from contextlib import contextmanager, nullcontext
from copy import deepcopy
import json
import os
import re
import stat
from xml.etree import ElementTree as ET

from .backend_reservations import verify_tap_reservations, verify_vm_tap_claims
from .manifest import Conflict, canonical, fingerprint
from .qemu_process import validate_process_record
from .vm_tap_device import context as namespace, request as tap_request, IFF_TAP, IFF_NO_PI, IFF_VNET_HDR
from .vm_tap_retention import PERSIST, ownership, request_part, signature
from .vm_template import digest, fields, require


def prestart_intent(definition):
    """The exclusive allocation lock must still precede any guest start."""
    restore = definition.get('host_restore')
    if restore is None:
        require(definition['phase']=='prepared' and definition.get('creation_ack') is None
                and definition.get('boot') is None, 'VM TAP allocation requires original uncreated definition')
    else:
        boot = definition.get('boot') or {}
        require(definition['phase']=='defined' and boot.get('phase')=='prepared'
                and boot.get('source_id')==restore['next_source_id']
                and boot.get('managed_save')==restore['observation']['managed_save']
                and boot.get('source_ack') is None and boot.get('process_record') is None,
                'TAP reallocation requires original pending host restore')


def _initialize_indices(journal):
    """Keep historical claims; kernel indices are local to a boot/namespace."""
    schema=journal.db.execute('PRAGMA table_info(vm_tap_ifindices)').fetchall()
    if schema and [(row['name'],row['pk']) for row in schema if row['pk']]==[('ifindex',1)]:
        verify_vm_tap_claims(journal)
        journal.db.execute('ALTER TABLE vm_tap_ifindices RENAME TO vm_tap_ifindices_previous')
    else:
        schema=None
    journal.db.execute('CREATE TABLE IF NOT EXISTS vm_tap_ifindices '
        '(ifindex INTEGER NOT NULL,operation_id TEXT NOT NULL,interface_name TEXT NOT NULL, '
        'PRIMARY KEY(ifindex,operation_id),UNIQUE(operation_id,interface_name))')
    if schema:
        journal.db.execute('INSERT INTO vm_tap_ifindices SELECT * FROM vm_tap_ifindices_previous')
        journal.db.execute('DROP TABLE vm_tap_ifindices_previous')


def _claim_index(journal, index, operation, name, scope):
    # Linux assigned this index to the original exclusive creator. Admit its
    # owner and any numerical collision, not every unrelated historical TAP.
    # The scoped reader still rejects unattributable orphan reservations.
    collisions=journal.db.execute('SELECT operation_id FROM vm_tap_ifindices WHERE ifindex=?',(index,)).fetchall()
    verify_vm_tap_claims(journal,operations=tuple(sorted({operation,*[row['operation_id'] for row in collisions]})))
    for row in collisions:
        owner=journal.db.execute('SELECT payload FROM vm_tap_intents WHERE id=?',(row['operation_id'],)).fetchone()
        if namespace(json.loads(owner['payload'])['context'])==namespace(scope):
            raise Conflict('VM TAP ifindex already reserved in original boot and namespace')
    journal.db.execute('INSERT INTO vm_tap_ifindices VALUES(?,?,?)',(index,operation,name))


class VMTaps:
    def __init__(self, definitions, *, endpoints, read_context, preflight, writers=None,
                 local_preflight=None):
        require(all(callable(getattr(endpoints,name,None)) for name in ('observe','create','recover'))
            and callable(read_context) and callable(preflight), 'qualified original VM TAP providers required')
        self.definitions, self.journal = definitions, definitions.journal
        self.endpoints,self.read_context,self.preflight = endpoints,read_context,preflight
        require(local_preflight is None or callable(local_preflight), 'qualified local TAP preflight required')
        self.local_preflight = local_preflight
        require(writers is None or callable(writers), 'qualified VM TAP writer census required')
        self.writers = writers
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_tap_intents '
                '(id TEXT PRIMARY KEY,domain_uuid TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            _initialize_indices(self.journal)

    def _plan(self, definition, context, requests):
        context=namespace(context)
        require(type(requests) is list and requests, 'complete original VM TAP requests required')
        requests=[tap_request(request) for request in requests]
        interfaces=ET.fromstring(definition['xml']).findall('devices/interface')
        require(len(interfaces)==len(requests), 'complete original VM NIC inventory required')
        for field in ('name','ifindex','nonce'):
            require(len({request[field] for request in requests})==len(requests), 'distinct VM TAP '+field+' required')
        profile=self.definitions.session.profile
        result=[]
        for interface,request in zip(interfaces,requests):
            target=interface.find('target')
            require(target is not None and target.attrib==dict(dev=request['name'],managed='no'),
                'original ordered unmanaged VM TAP target differs')
            result.append(dict(tap=request,context=deepcopy(context),uid=profile['uid'],gid=profile['gid'],
                interface_xml=ET.tostring(interface,encoding='unicode')))
        return result

    def read(self, operation):
        row=self.journal.db.execute('SELECT * FROM vm_tap_intents WHERE id=?',(operation,)).fetchone()
        if row is None:raise Conflict('original VM TAP set missing')
        value=json.loads(row['payload']);definition=self.definitions.read(operation)
        fields(value,('id','birth','definition_sha256','context','phase','items'),'VM TAP set')
        if (fingerprint(value)!=row['fingerprint'] or value['id']!=operation
                or value['birth']!=definition['birth'] or row['domain_uuid']!=value['birth']['uuid']
                or value['definition_sha256']!=definition['request_fingerprint']
                or value['phase'] not in ('prepared','creating','retained')):
            raise Conflict('original VM TAP set lineage differs')
        specs=self._plan(definition,value['context'],[item['spec']['tap'] for item in value['items']])
        for spec,item in zip(specs,value['items']):
            fields(item,('spec','phase','proof'),'VM TAP item')
            if item['spec']!=spec or item['phase'] not in ('prepared','create_requested','retained'):
                raise Conflict('original VM TAP item differs')
            if item['phase']=='retained':self._proof(value,item,item['proof'])
            elif item['proof'] is not None:raise Conflict('unexpected early VM TAP receipt')
        phases=[item['phase'] for item in value['items']]
        pending=[phase for phase in phases if phase!='retained']
        if (phases!=['retained']*(len(phases)-len(pending))+pending
                or pending not in (['prepared']*len(pending),['create_requested']+['prepared']*(len(pending)-1))
                or value['phase']=='retained' and pending
                or value['phase']=='prepared' and phases!=['prepared']*len(phases)):
            raise Conflict('VM TAP retention order differs')
        return value

    def _save(self, value):
        self.journal.db.execute('UPDATE vm_tap_intents SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value),fingerprint(value),value['id']))

    @staticmethod
    def _proof(value, item, proof):
        fields(proof,('operation_id','spec_sha256','worker_reference_sha256','retention'), 'VM TAP worker receipt')
        require(proof['operation_id']==value['id'] and proof['spec_sha256']==fingerprint(item['spec'])
            and digest(proof['worker_reference_sha256']), 'original VM TAP worker receipt differs')
        retained=proof['retention'];spec=item['spec'];tap=spec['tap']
        fields(retained,('id','spec','context','lease_token','birth','uid','gid','phase','step','proof',
            'retained_proof','request_sha256'),'VM TAP retention receipt')
        require(retained['id']==tap['nonce'] and retained['spec']==tap and retained['context']==spec['context']
            and all(retained[key]==spec[key] for key in ('uid','gid'))
            and retained['phase']=='retained' and type(retained['step']) is int and retained['step']==3
            and retained['proof'] is None and retained['request_sha256']==fingerprint(request_part(retained))
            and isinstance(retained['lease_token'],str) and len(retained['lease_token'])==32
            and all(c in '0123456789abcdef' for c in retained['lease_token']), 'original VM TAP retention differs')
        birth=retained['birth'];current=retained['retained_proof']
        fields(birth,('context','request_sha256','device','flags','link'),'original TAP birth')
        device=birth['device'];link=birth['link']
        fields(device,('device','inode','mode','uid','gid','rdev'),'original TUN device')
        require(all(type(v) is int and v>=0 for v in device.values()) and device['inode']>0
            and stat.S_ISCHR(device['mode']) and (os.major(device['rdev']),os.minor(device['rdev']))==(10,200)
            and link.get('ifalias','') in ('',None) and link.get('master') in (None,0)
            and type(link.get('flags')) is list and 'UP' not in link['flags']
            and type(link.get('mtu')) is int and 68<=link['mtu']<=65535
            and isinstance(link.get('address'),str) and re.fullmatch('(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',link['address']),
            'original unconfigured TAP device receipt required')
        flags=IFF_TAP|IFF_NO_PI|(IFF_VNET_HDR if tap['vnet_header'] else 0)
        require(birth['context']==spec['context'] and birth['request_sha256']==fingerprint(tap)
            and birth['flags']==flags and birth['link']['ifindex']==tap['ifindex']
            and birth['link']['ifname']==tap['name'] and birth['link']['linkinfo']['info_kind']=='tun'
            and ownership(birth)==[-1,-1,0] and current['flags']==flags|PERSIST
            and signature(current)==signature(birth) and ownership(current)==[spec['uid'],spec['gid'],1],
            'original retained TAP kernel birth differs')
        return deepcopy(proof)

    def _bound(self, value):
        if self.read(value['id'])!=value:raise Conflict('original VM TAP intent changed')

    def _writers(self, value, definition):
        from .vm_writer_census import SessionWriterCensus
        original = definition.get('boot', {}).get('process_record')
        if self.writers is None:
            require(original is None, 'original running TAP owner requires qualified writer census')
            return []
        observe=self.writers.owner if isinstance(self.writers,SessionWriterCensus) else self.writers
        writers = observe(deepcopy(value))
        require(type(writers) is list and len(writers) <= 1, 'single qualified VM TAP writer required')
        if writers:
            writer = validate_process_record(writers[0])
            session = self.definitions.session.profile
            require(writer == original and writer['birth'] == value['birth']
                    and writer['uid'] == session['uid'] and writer['gid'] == session['gid'],
                    'VM TAP writer differs from original QEMU')
        elif original is not None:
            from .vm_shutdown import stopped_proof
            stopped_proof(self.definitions,definition)
        return writers

    def _check(self, value, *, mutate, held=True, admission=True):
        if held:self._bound(value)
        definition=self.definitions.read(value['id'])
        require(definition['request_fingerprint']==value['definition_sha256'], 'original VM TAP definition changed')
        self.definitions._fence(definition)
        if not admission and self.local_preflight is not None:
            # Nested TUN steps run under the allocation's execution lock. The
            # endpoint provider separately checks its original worker, FD and
            # kernel birth around each ioctl. Full host/session/writer admission
            # remains at create, completion and boot boundaries.
            require(mutate and held, 'local TAP check requires held allocation')
            prestart_intent(definition)
            verify_tap_reservations(self.journal,value['birth'],definition['xml'])
            claims={(row['ifindex'],row['interface_name']) for row in self.journal.db.execute(
                'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(value['id'],))}
            require(claims=={(item['spec']['tap']['ifindex'],item['spec']['tap']['name'])
                            for item in value['items']}, 'original VM TAP ifindex reservations changed')
            require(self.read_context()==value['context'], 'original VM TAP namespace changed')
            expected=dict(definition_sha256=value['definition_sha256'],
                session_sha256=definition['session_sha256'],context_sha256=fingerprint(value['context']),
                prestart_intent_unchanged=True)
            require(self.local_preflight(deepcopy(value))==expected,
                    'VM TAP host preflight changed during observation')
            self._bound(value)
            require(self.definitions.unchanged(definition), 'VM changed during local TAP check')
            self.definitions._fence(definition)
            require(self.read_context()==value['context'], 'original VM TAP namespace changed')
            return
        self.definitions._session(definition)
        verify_tap_reservations(self.journal,value['birth'],definition['xml'])
        if mutate:
            if definition.get('host_restore') is not None:
                recovery=definition['host_restore']
                require(definition['phase']=='defined' and definition['boot']['phase']=='prepared'
                        and definition['boot']['source_id']==recovery['next_source_id']
                        and definition['boot'].get('managed_save')==recovery['observation']['managed_save'],
                        'TAP reallocation requires original pending host restore')
                domain=self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
                require(self.definitions._ack(definition,domain)==definition['ack'] and domain.state(0)[0]==5
                        and domain.hasManagedSaveImage(0)==1, 'original saved VM required before TAP reallocation')
            else:
                require(definition['phase']=='prepared' and definition.get('creation_ack') is None
                    and definition.get('boot') is None, 'VM TAP allocation requires original uncreated definition')
                self.definitions._absent(self.definitions.connection.lookupByUUIDString,value['birth']['uuid'])
                self.definitions._absent(self.definitions.connection.lookupByName,ET.fromstring(definition['xml']).findtext('name'))
        require(self.read_context()==value['context'], 'original VM TAP namespace changed')
        writers = self._writers(value, definition)
        if mutate:require(not writers, 'VM TAP allocation cannot run with a guest writer')
        expected=dict(definition_sha256=value['definition_sha256'],session_sha256=definition['session_sha256'],
            context_sha256=fingerprint(value['context']),session_namespace_verified=True,guest_writers_absent=not bool(writers))
        claims={(row['ifindex'],row['interface_name']) for row in self.journal.db.execute(
            'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(value['id'],))}
        wanted={(item['spec']['tap']['ifindex'],item['spec']['tap']['name']) for item in value['items']}
        if held and claims!=wanted:raise Conflict('original VM TAP ifindex reservations changed')
        # An uncertain creator remains with its original worker. Observe the
        # other endpoints together, rather than running three ip commands for
        # every endpoint and every repeated descriptor check.
        items=[item for item in value['items'] if item['phase']!='create_requested']
        inventory=getattr(self.endpoints,'inventory',None)
        observe_layout=getattr(inventory,'observe_layout',None)
        observation=(observe_layout([item['spec']['tap'] for item in items])
                     if items and callable(observe_layout) else nullcontext())
        with observation:
            observe_many=getattr(self.endpoints,'observe_many',None)
            observed_items=observe_many(deepcopy(items),value['id']) if callable(observe_many) else NotImplemented
            if observed_items is NotImplemented:
                # Preserve the first-conflict boundary of individual observers.
                pairs=((item,self.endpoints.observe(deepcopy(item),value['id'])) for item in items)
            else:
                require(type(observed_items) is list and len(observed_items)==len(items),
                        'complete original VM TAP endpoint observations required')
                pairs=zip(items,observed_items)
            for item, observed in pairs:
                if item['phase']=='prepared' and observed is not None:raise Conflict('VM TAP identity occupied; no adoption')
                if item['phase']=='retained' and observed!=item['proof']:
                    raise Conflict('original retained VM TAP missing or replaced')
        if held:self._bound(value)
        self.definitions._fence(definition);self.definitions._session(definition)
        require(self.read_context()==value['context'], 'original VM TAP namespace changed')
        # Everything above only observes the original intent and endpoints.
        # Run the complete host admission at this final boundary, before the
        # caller can publish a checkpoint or mutate a TAP. Repeating it before
        # the same readonly inventory adds a full census to every nested
        # retention check without protecting an intervening mutation.
        preflight = self.preflight if admission or self.local_preflight is None else self.local_preflight
        require(preflight(deepcopy(value))==expected, 'VM TAP host preflight changed during observation')
        require(self._writers(value,definition)==writers, 'original VM TAP writer changed during observation')
        if held:self._bound(value)
        self.definitions._fence(definition)

    def prepare(self, operation, context, requests):
        definition=self.definitions.read(operation);specs=self._plan(definition,context,requests)
        with self.journal.execution_lock:
            if self.journal.db.execute('SELECT 1 FROM vm_tap_intents WHERE id=?',(operation,)).fetchone():
                value=self.read(operation)
                if value['context']!=context or [item['spec'] for item in value['items']]!=specs:
                    raise Conflict('original VM TAP request differs')
                return self.observe(operation)
            value=dict(id=operation,birth=deepcopy(definition['birth']),definition_sha256=definition['request_fingerprint'],
                context=namespace(context),phase='prepared',items=[dict(spec=spec,phase='prepared',proof=None) for spec in specs])
            self._check(value,mutate=True,held=False)
            with self.journal.transaction():
                self._check(value,mutate=True,held=False)
                for spec in specs:
                    if self.journal.db.execute('SELECT 1 FROM vm_tap_ifindices WHERE ifindex=?',
                            (spec['tap']['ifindex'],)).fetchone():raise Conflict('VM TAP ifindex already reserved')
                for spec in specs:
                    self.journal.db.execute('INSERT INTO vm_tap_ifindices VALUES(?,?,?)',
                        (spec['tap']['ifindex'],operation,spec['tap']['name']))
                self.journal.db.execute('INSERT INTO vm_tap_intents VALUES(?,?,?,?)',
                    (operation,value['birth']['uuid'],canonical(value),fingerprint(value)))
            return self.read(operation)

    def observe(self, operation):
        with self.journal.execution_lock:
            value=self.read(operation);self._check(value,mutate=False)
            if any(item['phase']=='create_requested' for item in value['items']):
                raise Conflict('original VM TAP worker recovery required')
            return value

    def apply(self, operation):
        with self.journal.execution_lock:
            value=self.read(operation)
            if value['phase']=='retained':return self.observe(operation)
            for index in range(len(value['items'])):
                self._check(value,mutate=True);item=value['items'][index]
                if item['phase']=='retained':continue
                create=item['phase']=='prepared'
                if create:
                    with self.journal.transaction():
                        self._check(value,mutate=True)
                        item['phase']='create_requested';value['phase']='creating';self._save(value)
                    self._check(value,mutate=True)
                proof=(self.endpoints.create if create else self.endpoints.recover)(deepcopy(item),operation)
                proof=self._proof(value,item,proof)
                self._check(value,mutate=True)
                if self.endpoints.observe(deepcopy(item),operation)!=proof:
                    raise Conflict('original VM TAP completion not independently verified')
                with self.journal.transaction():
                    self._check(value,mutate=True)
                    item.update(phase='retained',proof=proof);self._save(value)
                    self._check(value,mutate=True)
            with self.journal.transaction():
                self._check(value,mutate=True);value['phase']='retained';self._save(value)
                self._check(value,mutate=True)
            return self.observe(operation)


class PersistentVMTaps(VMTaps):
    """Ordinary VM TAP provisioning using kernel indices and persistent owners.

    Reuses the existing VM journal, reservations and resource interface. Ready
    endpoints have no creator FD or event feed to recover. Uncertain creation
    remains pending; matching a name never authorizes another create/adoption.
    """
    PROTOCOL='linux-persistent-tap-v1'

    def __init__(self, definitions, *, kernel, read_context, preflight, writers=None):
        require(all(callable(getattr(kernel,key,None)) for key in ('create','observe','pin','delete','absent'))
                and callable(read_context) and callable(preflight), 'persistent TAP kernel providers required')
        self.definitions,self.journal=definitions,definitions.journal
        self.kernel=self._kernel=self.endpoints=kernel
        self.read_context,self.preflight=read_context,preflight
        require(writers is None or callable(writers), 'qualified persistent TAP writer observer required')
        self.writers=writers
        self.last_attachment=None
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_tap_intents '
                '(id TEXT PRIMARY KEY,domain_uuid TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            _initialize_indices(self.journal)

    def _plan(self, definition, context, requests):
        context=namespace(context)
        require(type(requests) is list and requests, 'complete persistent TAP requests required')
        requests=[tap_request(value) for value in requests]
        require(all(item['ifindex'] is None for item in requests),
                'ordinary persistent TAPs require kernel-assigned indices')
        require(all(len({item[key] for item in requests})==len(requests) for key in ('name','nonce')),
                'distinct persistent TAP names and nonces required')
        interfaces=ET.fromstring(definition['xml']).findall('devices/interface')
        require(len(interfaces)==len(requests), 'complete original VM NIC inventory required')
        session=self.definitions.session.profile;result=[]
        for interface,request in zip(interfaces,requests):
            target=interface.find('target')
            require(target is not None and target.attrib==dict(dev=request['name'],managed='no'),
                    'original ordered unmanaged VM TAP differs')
            result.append(dict(tap=request,context=deepcopy(context),uid=session['uid'],gid=session['gid'],
                               interface_xml=ET.tostring(interface,encoding='unicode')))
        return result

    def _alias(self, value, item):
        return 'dnlab-vm:'+value['birth']['uuid']+':'+item['spec']['tap']['nonce']

    def read(self, operation):
        row=self.journal.db.execute('SELECT * FROM vm_tap_intents WHERE id=?',(operation,)).fetchone()
        require(row is not None, 'original persistent TAP intent missing')
        value=json.loads(row['payload']);definition=self.definitions.read(operation)
        keys=('id','birth','definition_sha256','context','protocol','phase','items')
        extra=tuple(key for key in ('host_ended','allocation_retirement') if key in value)
        require(len(extra)<=1,'distinct original TAP retirement paths required')
        fields(value,(*keys,*extra),'persistent VM TAP set')
        require(value['protocol']==self.PROTOCOL and value['id']==operation
                and value['birth']==definition['birth'] and row['domain_uuid']==value['birth']['uuid']
                and value['definition_sha256']==definition['request_fingerprint']
                and fingerprint(value)==row['fingerprint']
                and value['phase'] in ('prepared','creating','retained','removing','removed'),
                'original persistent VM TAP lineage differs')
        specs=self._plan(definition,value['context'],[item['spec']['tap'] for item in value['items']])
        for item,spec in zip(value['items'],specs):
            fields(item,('spec','phase','progress','birth','proof'),'persistent VM TAP item')
            require(item['spec']==spec and item['phase'] in
                    ('prepared','requested','retained','remove_requested','removed'), 'persistent TAP item differs')
            if item['birth'] is not None:
                birth=item['birth'];fields(birth,('kernel','kernel_identity'),'persistent TAP birth')
                require(birth['kernel']['context']==value['context']
                        and birth['kernel']['request_sha256']==fingerprint(spec['tap'])
                        and birth['kernel']['link']['ifname']==spec['tap']['name']
                        and type(birth['kernel']['link']['ifindex']) is int
                        and birth['kernel']['link']['ifindex']>0, 'original persistent TAP birth differs')
            if item['proof'] is not None:self._ready(value,item,item['proof'])
            require(('allocation_retirement' in value and item['phase'] in ('remove_requested','removed'))
                    or (item['phase'] in ('retained','remove_requested','removed'))==(item['proof'] is not None),
                    'persistent TAP completion evidence missing')
        require((value['phase']=='retained')==all(item['phase']=='retained' for item in value['items'])
                or value['phase'] in ('removing','removed'), 'persistent TAP set phase differs')
        require(value['phase']!='removed' or all(item['phase']=='removed' for item in value['items']),
                'persistent TAP removal incomplete')
        if 'allocation_retirement' in value:self._allocation_retirement(value)
        if 'host_ended' in value:
            ended=value['host_ended']
            fields(ended,('retirement_id','retirement_sha256'),'host-ended TAP retirement')
            row=self.journal.db.execute('SELECT payload,fingerprint FROM vm_definition_retirements WHERE id=?',
                                        (ended['retirement_id'],)).fetchone()
            require(row is not None, 'original host-ended domain retirement missing')
            receipt=json.loads(row['payload'])
            require(fingerprint(receipt)==row['fingerprint']==ended['retirement_sha256']
                    and receipt['phase']=='retired' and receipt['birth']==value['birth']
                    and receipt['host_ended']['previous_session']['daemon']['boot_id']==value['context']['boot_id']
                    and receipt['host_ended']['context']['boot_id']!=value['context']['boot_id']
                    and value['phase']=='removed', 'original host-ended TAP retirement differs')
        return value

    def _ready(self, value, item, proof):
        require(item['birth'] is not None, 'persistent TAP ready proof requires original birth')
        fields(proof,('context','spec_sha256','kernel_identity','birth_sha256','link','uid','gid','alias'),
               'persistent TAP ready proof')
        require(proof['context']==value['context'] and proof['spec_sha256']==fingerprint(item['spec']['tap'])
                and proof['kernel_identity']==item['birth']['kernel_identity']
                and proof['birth_sha256']==fingerprint(item['birth']['kernel'])
                and proof['link']['ifindex']==item['birth']['kernel']['link']['ifindex']
                and proof['link']['ifname']==item['spec']['tap']['name']
                and proof['alias']==proof['link']['alias']==self._alias(value,item)
                and (proof['uid'],proof['gid'])==(item['spec']['uid'],item['spec']['gid'])
                and proof['link']['tun']['user']==proof['uid'] and proof['link']['tun']['group']==proof['gid']
                and proof['link']['tun']['persist'] is True, 'original persistent TAP ownership differs')

    @staticmethod
    def _bridge_port(value, item):
        return dict(operation=value['id'],birth_sha256=fingerprint(value['birth']),
                    proof_sha256=fingerprint(item['proof']))

    def _bridge_masters(self, value, item):
        from .management_authority import assignment,infrastructure_bridge
        local=self._local_bridge_masters(value,item)
        owner=assignment(self.journal,value['birth']['lab_id'],value['birth']['node_id'])
        if not owner or owner.get('workload_type')!='vm' or owner['tap']['proof_sha256']!=fingerprint(item['proof']):
            return local
        require(local is None and owner['tap']==self._bridge_port(value,item)
                and owner['connection']['context']==value['context'],
                'original VM management TAP ownership differs')
        if owner['phase']=='detached':return (None,)
        require(owner['phase'] in ('pending','stable','detaching'),'invalid VM management attachment phase')
        with infrastructure_bridge(owner['connection'],inventory=self.kernel.inventory,read_context=self.read_context,
                                   directory=getattr(self,'management_directory','/var/lib/dnlab/management')) as bridge:
            masters=(bridge['ifname'],bridge['ifindex'])
            return (None,*masters) if owner['phase']!='stable' else masters

    def management(self, operation, interface_name, binding, *, detach=False):
        """Attach/detach one original management port using existing authorities.

        The existing assignment row is the durable intent. Lost kernel ACKs
        are reconciled by observing this same TAP and bridge, never by creating
        or adopting another endpoint. Infrastructure uses its original lock.
        """
        from .management_authority import assignment,put,infrastructure_bridge
        value=self.read(operation);self._local(value)
        require(value['phase']=='retained' and binding['plan']['lab']==value['birth']['lab_id']
                and binding['context']==value['context'],'original lab management generation required')
        matches=[item for item in value['items'] if item['spec']['tap']['name']==interface_name]
        require(len(matches)==1,'original retained VM management port required')
        item=matches[0];lab=value['birth']['lab_id'];node=value['birth']['node_id']
        owner=dict(workload_type='vm',tap=self._bridge_port(value,item),connection=deepcopy(binding))
        saved=assignment(self.journal,lab,node)
        require(saved is None or {k:v for k,v in saved.items() if k!='phase'}==owner,
                'VM management assignment already belongs to another original port or bridge')
        require(saved is None or saved['phase'] in ('pending','stable','detaching','detached'),
                'original VM management assignment phase differs')
        require(not detach or saved is not None,'original management attachment required before detach')
        require(self._local_bridge_masters(value,item) is None,'VM management port is reserved by a data bridge')
        with infrastructure_bridge(binding,inventory=self.kernel.inventory,read_context=self.read_context,
                                   directory=getattr(self,'management_directory','/var/lib/dnlab/management')) as bridge:
            phase='detaching' if detach else 'pending'
            allowed=(None,bridge['ifname'],bridge['ifindex']) if saved and saved['phase']!='detached' else (None,)
            self.kernel.observe(item['spec']['tap'],value['context'],item['proof'],masters=allowed)
            with self.journal.transaction():put(self.journal,lab,node,{**owner,'phase':phase})
            target=(None,) if detach else (bridge['ifname'],bridge['ifindex'])
            actual=self.kernel._link(item['spec']['tap'],value['context'])
            if actual.get('master') not in target or not detach and 'UP' not in actual.get('flags',[]):
                self.kernel.set_master(item['spec']['tap'],value['context'],item['proof'],0 if detach else bridge['ifindex'])
            self.kernel.observe(item['spec']['tap'],value['context'],item['proof'],masters=target)
            require(detach or 'UP' in self.kernel._link(item['spec']['tap'],value['context']).get('flags',[]),
                    'original management TAP is not administratively up')
            self._local(value)
            with self.journal.transaction():put(self.journal,lab,node,{**owner,'phase':'detached' if detach else 'stable'})
        return assignment(self.journal,lab,node)

    def detach_management(self, operation):
        from .management_authority import assignment
        value=self.read(operation);saved=assignment(self.journal,value['birth']['lab_id'],value['birth']['node_id'])
        if not saved:return None
        require(saved.get('workload_type')=='vm','original VM management assignment required')
        matches=[item for item in value['items'] if self._bridge_port(value,item)==saved['tap']]
        require(len(matches)==1,'original VM management TAP missing')
        return self.management(operation,matches[0]['spec']['tap']['name'],saved['connection'],detach=True)

    def _local_bridge_masters(self, value, item):
        """Resolve only the journalled bridge of this exact retained port."""
        if self.journal.db.execute("SELECT 1 FROM sqlite_master WHERE name='local_bridges'").fetchone() is None:
            return None
        name=item['spec']['tap']['name'];matches=[]
        for row in self.journal.db.execute("SELECT id,payload,phase FROM local_bridges WHERE phase!='cleaned'"):
            payload=json.loads(row['payload'])
            if name in {source['ifname'] for source in payload['config']['sources']}:
                matches.append((row['id'],payload,row['phase']))
        require(len(matches)<=1,'VM TAP reserved by multiple bridges')
        if not matches:return None
        key,payload,phase=matches[0]
        require(payload['lab_id']==value['birth']['lab_id']
                and payload['network_identity']==value['context']
                and payload['config'].get('vm_ports',{}).get(name)==self._bridge_port(value,item),
                'bridge does not own this original VM port generation')
        require(phase in ('creating','active','deleting','recovery_required'), 'invalid VM bridge phase')
        bridge_name='br-rt-'+key[:9];rows=self.kernel.inventory()
        candidates=[row for row in rows if row['ifname']==bridge_name or row.get('ifalias')==payload['creator']]
        if not candidates:
            require(phase!='active','original VM bridge disappeared')
            return (None,)
        require(len(candidates)==1,'ambiguous original VM bridge')
        bridge=candidates[0]
        require(payload['creator'].startswith('dnlab-runtime:bridge:'+key+':')
                and bridge['ifname']==bridge_name and bridge.get('address')==payload['creator_mac']
                and bridge.get('linkinfo',{}).get('info_kind')=='bridge'
                and (payload['bridge_index'] is None or bridge['ifindex']==payload['bridge_index'])
                and (bridge.get('ifalias')==payload['creator'] or not payload['alias_committed']
                     and bridge.get('ifalias') in (None,'')), 'original VM bridge identity changed')
        ports={source['ifname'] for source in payload['config']['sources']}
        require(all(row['ifname'] in ports for row in rows
                    if row.get('master') in (bridge_name,bridge['ifindex'])), 'VM bridge contains a foreign member')
        return (bridge_name,bridge['ifindex']) if phase=='active' else (None,bridge_name,bridge['ifindex'])

    def _observe_item(self, value, item):
        masters=self._bridge_masters(value,item)
        if masters is None:return self.kernel.observe(item['spec']['tap'],value['context'],item['proof'])
        result=self.kernel.observe(item['spec']['tap'],value['context'],item['proof'],masters=masters)
        require(self._bridge_masters(value,item)==masters,'original VM bridge changed during port observation')
        return result

    def bridge_ports(self, lab_id, sources):
        """Qualify retained VM ports for the existing local bridge primitive."""
        with self.journal.execution_lock:
            require(type(sources) is list and len(sources)==2
                    and len({source['ifname'] for source in sources})==2,'two distinct VM bridge ports required')
            result={}
            for source in sources:
                matches=[]
                for row in self.journal.db.execute('SELECT id,payload FROM vm_tap_intents'):
                    saved=json.loads(row['payload'])
                    if any(item['spec']['tap']['name']==source['ifname'] for item in saved['items']):
                        value=self.read(row['id'])
                        matches.extend((value,item) for item in value['items'] if item['spec']['tap']['name']==source['ifname'])
                require(len(matches)==1,'original VM bridge port intent missing or ambiguous')
                value,item=matches[0];self._local(value,observe=True)
                require(value['phase']=='retained' and value['birth']['lab_id']==lab_id
                        and item['proof'] is not None,'retained VM port in the original lab required')
                proof=item['proof'];link=proof['link']
                require(source.get('linkinfo',{}).get('info_kind')=='tun'
                        and source['ifindex']==link['ifindex'] and source.get('ifalias')==proof['alias']
                        and source.get('address')==link['address'] and source.get('mtu')==link['mtu']
                        and source.get('link_index') is None,'original VM TAP source identity differs')
                self._observe_item(value,item)
                result[source['ifname']]=self._bridge_port(value,item)
            return result

    def _local(self, value, *, held=True, observe=False):
        require(self.kernel is self._kernel and self.endpoints is self.kernel,
                'original persistent TAP kernel capability changed')
        if held:
            if 'host_ended' in value:
                # This recovery record also authenticates a separate domain
                # retirement. Its mutable external dependency stays fresh.
                require(self.read(value['id'])==value, 'original persistent TAP intent changed')
            else:
                # The caller already authenticated this complete set with
                # read(). A local checkpoint needs current equality, not
                # another parse/plan/authentication of all nine immutable
                # births and their parent definition. Kernel identities and
                # the mutable definition/index claims are checked below.
                row=self.journal.db.execute('SELECT * FROM vm_tap_intents WHERE id=?',(value['id'],)).fetchone()
                require(row is not None and dict(row)==dict(id=value['id'],
                    domain_uuid=value['birth']['uuid'],payload=canonical(value),fingerprint=fingerprint(value)),
                    'original persistent TAP intent changed')
        definition=self.definitions.read(value['id'])
        require(definition['birth']==value['birth']
                and definition['request_fingerprint']==value['definition_sha256'], 'original TAP definition changed')
        if observe:
            from .lab_closure import generation
            require(generation(self.journal,value['birth']['lab_id'])==definition['lab_generation'],
                    'original VM TAP lab generation changed')
        else:self.definitions._fence(definition)
        verify_tap_reservations(self.journal,value['birth'],definition['xml'])
        expected=set() if value['phase']=='removed' else {
            (item['birth']['kernel']['link']['ifindex'],item['spec']['tap']['name'])
            for item in value['items'] if item['birth'] is not None}
        actual={tuple(row) for row in self.journal.db.execute(
            'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(value['id'],))}
        require(actual==expected, 'original persistent TAP index claims changed')
        require(self.read_context()==value['context'], 'original persistent TAP namespace changed')
        return definition

    def _checkpoint(self, value, definition, *, expected=None):
        """Current original rows and fence, not sibling/native readmission.

        The per-VD gate owns this admitted set. Durable progress changes its
        SQL row; each kernel effect separately checks the affected claim and
        namespace, and interface/completion boundaries admit the complete set.
        """
        require(self.kernel is self._kernel and self.endpoints is self.kernel,
                'original persistent TAP kernel capability changed')
        if expected is None:
            expected=dict(id=value['id'],domain_uuid=value['birth']['uuid'],
                          payload=canonical(value),fingerprint=fingerprint(value))
        row=self.journal.db.execute('SELECT * FROM vm_tap_intents WHERE id=?',(value['id'],)).fetchone()
        require(row is not None and dict(row)==expected, 'original persistent TAP intent changed at checkpoint')
        require(self.definitions.unchanged(definition), 'original TAP definition changed at checkpoint')
        self.definitions._fence(definition)

    def _host(self, value, *, mutating, held=True):
        definition=self._local(value,held=held)
        result=self.preflight(deepcopy(value))
        require(type(result) is dict, 'complete persistent TAP admission response required')
        require(result==dict(definition_sha256=value['definition_sha256'],
                session_sha256=definition['session_sha256'],context_sha256=fingerprint(value['context']),
                session_namespace_verified=True,guest_writers_absent=result.get('guest_writers_absent'))
                and type(result.get('guest_writers_absent')) is bool
                and (not mutating or result['guest_writers_absent']), 'complete persistent TAP admission required')
        require(self.definitions.unchanged(definition), 'VM changed during persistent TAP admission')
        self._local(value,held=held)
        return definition

    def _allocation_allowed(self, definition):
        if definition['phase']=='prepared' and definition.get('boot') is None:return True
        if definition.get('host_restore') is None:return False
        from .vm_managed_save import host_restore_binding
        host_restore_binding(definition)
        boot=definition['boot']
        allowed=(definition['phase']=='defined' and boot['phase']=='prepared'
                 and boot['source_ack'] is None
                 and definition['host_restore']['next_source_id']==boot['source_id'])
        if allowed:prestart_intent(definition)
        return allowed

    def prepare(self, operation, context, requests):
        with self.journal.execution_lock:
            definition=self.definitions.read(operation);specs=self._plan(definition,context,requests)
            if self.journal.db.execute('SELECT 1 FROM vm_tap_intents WHERE id=?',(operation,)).fetchone():
                value=self.read(operation)
                require(value['context']==context and [item['spec'] for item in value['items']]==specs,
                        'original persistent TAP inputs changed')
                return value
            value=dict(id=operation,birth=deepcopy(definition['birth']),definition_sha256=definition['request_fingerprint'],
                context=namespace(context),protocol=self.PROTOCOL,phase='prepared',
                items=[dict(spec=spec,phase='prepared',progress='',birth=None,proof=None) for spec in specs])
            self._host(value,mutating=True,held=False)
            require(self._allocation_allowed(definition),
                    'persistent TAP preparation requires initial boot or explicit unarmed host restore')
            with self.journal.transaction():
                self._local(value,held=False)
                self.journal.db.execute('INSERT INTO vm_tap_intents VALUES(?,?,?,?)',
                    (operation,value['birth']['uuid'],canonical(value),fingerprint(value)))
            return self.read(operation)

    def apply(self, operation):
        with self.journal.vm_execution_lock(self.definitions.read(operation)['birth']):
            value=self.read(operation)
            if value['phase']=='retained':return self.observe(operation)
            definition=self._host(value,mutating=True)
            require(self._allocation_allowed(definition),
                    'persistent TAP allocation requires initial boot or explicit unarmed host restore')
            for index in range(len(value['items'])):
                # Original reservations and the per-VD gate own this set.
                # Metadata stays transactional; only actual kernel effects
                # below share the global fence with lab control.
                definition=self._local(value)
                require(self._allocation_allowed(definition),
                        'persistent TAP allocation no longer allowed')
                item=value['items'][index]
                if item['phase']=='retained':continue
                require(item['phase']=='prepared', 'uncertain persistent TAP creation; preserve original intent')
                with self.journal.transaction():
                    self._checkpoint(value,definition);value['phase']='creating';item['phase']='requested';self._save(value)
                def record(progress):
                    with self.journal.transaction():
                        self._checkpoint(value,definition)
                        phases=('opened','create_requested','created','persistent_requested','persistent','alias_requested')
                        next_phase=phases[0] if not item['progress'] else phases[phases.index(item['progress'])+1]
                        require(progress['phase']==next_phase, 'original persistent TAP progress differs')
                        if progress['phase']=='created':
                            require(progress['request']==item['spec']['tap'] and progress['context']==value['context'],
                                    'original persistent TAP creator differs')
                            _claim_index(self.journal,progress['proof']['link']['ifindex'],operation,
                                         item['spec']['tap']['name'],value['context'])
                            item['birth']=dict(kernel=deepcopy(progress['proof']),
                                               kernel_identity=deepcopy(progress['kernel_identity']))
                        item['progress']=progress['phase'];self._save(value)
                @contextmanager
                def mutation():
                    # The per-VD gate owns the admitted set, and every durable
                    # progress checkpoint checks that complete set. An ioctl
                    # needs its original owner and affected claim, not another
                    # admission of all disks, siblings and historical births.
                    expected=dict(id=value['id'],domain_uuid=value['birth']['uuid'],
                                  payload=canonical(value),fingerprint=fingerprint(value))
                    birth=value['birth'];name=item['spec']['tap']['name']
                    # The original FD/name belongs to this per-VD operation.
                    # Kernel EXCL and the SQL reservations exclude another
                    # allocator; a fence reader protects the effect without
                    # serializing unrelated TAP owner/persistence changes.
                    with self.journal.execution_lock.shared():
                        self._checkpoint(value,definition,expected=expected)
                        claim=self.journal.db.execute('SELECT * FROM resources WHERE key=?',
                                                      ('interface:'+name,)).fetchone()
                        require(claim is not None and dict(claim)==dict(key='interface:'+name,
                                lab=birth['lab_id'],node=birth['node_id'],operation_id=value['id']),
                                'original persistent TAP name claim changed at kernel effect')
                        if item['birth'] is not None:
                            index=item['birth']['kernel']['link']['ifindex']
                            claim=self.journal.db.execute('SELECT interface_name FROM vm_tap_ifindices '
                                'WHERE ifindex=? AND operation_id=?',(index,value['id'])).fetchone()
                            require(claim is not None and claim['interface_name']==name,
                                    'original persistent TAP index claim changed at kernel effect')
                        require(self.read_context()==value['context'],
                                'original persistent TAP namespace changed at kernel effect')
                        yield
                proof=self.kernel.create(item['spec']['tap'],value['context'],uid=item['spec']['uid'],
                    gid=item['spec']['gid'],alias=self._alias(value,item),record=record,mutation=mutation)
                self._ready(value,item,proof);self.kernel.observe(item['spec']['tap'],value['context'],proof)
                with self.journal.transaction():
                    self._checkpoint(value,definition);item.update(phase='retained',proof=deepcopy(proof))
                    if index==len(value['items'])-1:value['phase']='retained'
                    self._save(value)
            return self.observe(operation)

    def observe(self, operation):
        """Read retained kernel resources, not backend or guest readiness.

        Allocation still uses _host before its effects. This read authenticates
        the original set, reservations, namespace and actual kernel identities.
        VM boot/publication separately admit their session and writer; observing
        a persistent link does not require re-admitting daemon helpers, template
        assets or the host provisioning window.
        """
        value=self.read(operation)
        definition=self._local(value,observe=True)
        require(value['phase']=='retained', 'complete persistent TAP set required')
        for item in value['items']:self._observe_item(value,item)
        require(self._local(value,observe=True)==definition, 'VM changed during persistent TAP observation')
        return value

    def verify_attachment(self, definition):
        """Check current owned links and the original paused QEMU descriptors.

        Sysfs pins cover this bounded observation, not an earlier session or
        historical event stream. No creator descriptor remains to hand off.
        """
        from contextlib import ExitStack
        from .qemu_process import PinnedQEMUProcess
        from .qemu_tap_descriptors import QEMUTapDescriptors
        operation=definition['birth']['creator_operation_id']
        with self.journal.execution_lock:
            value=self.read(operation)
            require(self._local(value)==definition and value['phase']=='retained'
                    and (definition['boot']['phase']=='monitored_paused'
                         or definition['boot'].get('start_mode')=='ordinary'
                            and definition['boot']['phase']=='activation_requested')
                    and definition['boot']['process_record'] is not None,
                    'original monitored paused QEMU required for persistent TAP acquisition')
            names=sorted(item['spec']['tap']['name'] for item in value['items'])
            with ExitStack() as stack:
                for item in value['items']:
                    stack.enter_context(self.kernel.pin(item['spec']['tap'],value['context'],
                                                         item['proof']['kernel_identity']))
                def verify_links(wanted,scope):
                    require(wanted==names and scope==value['context'] and self._local(value)==definition,
                            'original persistent TAP acquisition changed')
                    for item in value['items']:self._observe_item(value,item)
                    return dict(names=names,context_sha256=fingerprint(scope),continuity_verified=True)
                proof=QEMUTapDescriptors(PinnedQEMUProcess(definition['boot']['process_record']),
                    verify_links=verify_links).observe(names,value['context'])
            self.last_attachment=dict(boot_source_id=definition['boot']['source_id'],proof=deepcopy(proof))
            return deepcopy(self.last_attachment)

    def _retire_ended_boot(self, value, retirement, receipt):
        """Retire only old namespace claims; never delete a current link."""
        from .vm_definition_retirement import HostEndedDefinitionRetirement
        require(isinstance(retirement,HostEndedDefinitionRetirement),
                'qualified host-ended definition retirement required')
        history=receipt['host_ended'];operation=value['id']
        binding=dict(retirement_id=receipt['id'],retirement_sha256=fingerprint(receipt))
        current=history['context']
        expected_context=dict(boot_id=current['boot_id'],**current['namespaces']['net'])
        definition=deepcopy(receipt['definition'])
        definition.update(phase='retired',retirement=dict(id=receipt['id'],definition_sha256=receipt['definition_sha256']))
        def source():
            retirement._source(receipt)
            require(self.read(operation)==value and self.definitions.unchanged(definition)
                    and self.read_context()==expected_context
                    and value['context']['boot_id']==history['previous_session']['daemon']['boot_id']
                    and value['context']['boot_id']!=current['boot_id'],
                    'original ended-boot TAP owner or current context changed')
            expected=set() if value['phase']=='removed' else {
                (item['proof']['link']['ifindex'],item['spec']['tap']['name']) for item in value['items']}
            actual={tuple(row) for row in self.journal.db.execute(
                'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(operation,))}
            require(actual==expected, 'original ended-boot TAP claims changed')
            for item in value['items']:
                claim=self.journal.db.execute('SELECT lab,node,operation_id FROM resources WHERE key=?',
                    ('interface:'+item['spec']['tap']['name'],)).fetchone()
                require(claim is not None and tuple(claim)==(value['birth']['lab_id'],value['birth']['node_id'],operation),
                        'original ended-boot TAP reservation changed')
        source()
        if value['phase']=='removed':
            require(value.get('host_ended')==binding, 'original ended-boot TAP retirement changed')
            return value
        require(value['phase']=='retained' and all(item['proof'] is not None for item in value['items'])
                and all(self._bridge_masters(value,item) is None for item in value['items']),
                'complete unlinked original TAP set required for ended-boot retirement')
        with self.journal.transaction():
            source()
            value.update(phase='removed',host_ended=binding)
            for item in value['items']:item['phase']='removed'
            self.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(operation,))
            self._save(value)
            source()
        return self.read(operation)

    def _allocation_retirement(self,value):
        """Authenticate the original allocation separately from its removal."""
        from .vm_definition_retirement import UnstartedDefinitionRetirement
        saved=value['allocation_retirement']
        fields(saved,('retirement_id','retirement_sha256','original_phase','original_items','source_sha256','items'),
               'partial TAP retirement')
        reader=UnstartedDefinitionRetirement.__new__(UnstartedDefinitionRetirement);reader.journal=self.journal
        receipt=reader.read(saved['retirement_id'])
        require(fingerprint(receipt)==saved['retirement_sha256'] and receipt['phase']=='retired'
                and receipt['birth']==value['birth'] and receipt['proof'].get('never_defined') is True,
                'partial TAP retirement requires original never-defined reservation retirement')
        original=deepcopy(value);original.pop('allocation_retirement')
        original.update(phase=saved['original_phase'],items=deepcopy(saved['original_items']))
        require(original['phase'] in ('prepared','creating') and fingerprint(original)==saved['source_sha256']
                and len(saved['items'])==len(original['items'])==len(value['items']),
                'partial TAP allocation history differs')
        for item,prior,step in zip(value['items'],original['items'],saved['items']):
            fields(prior,('spec','phase','progress','birth','proof'),'original partial allocation item')
            fields(step,('nonce','state','observation'),'partial TAP retirement child')
            require(prior['phase'] in ('prepared','requested','retained')
                    and (prior['phase']=='retained')==(prior['proof'] is not None)
                    and all(item[key]==prior[key] for key in ('spec','progress','birth','proof'))
                    and step['nonce']==item['spec']['tap']['nonce']
                    and step['state'] in ('prepared','requested','absent')
                    and item['phase']==(prior['phase'] if step['state']=='prepared' else
                                        'remove_requested' if step['state']=='requested' else 'removed'),
                    'partial TAP retirement changed original allocation evidence')
            if step['observation'] is not None:
                observation=step['observation']
                fields(observation,('context','spec_sha256','kernel_identity','link'),'TAP removal observation')
                require(prior['birth'] is not None and observation['context']==value['context']
                        and observation['spec_sha256']==fingerprint(prior['spec']['tap'])
                        and observation['kernel_identity']==prior['birth']['kernel_identity']
                        and observation['link']['ifname']==prior['spec']['tap']['name']
                        and observation['link']['ifindex']==prior['birth']['kernel']['link']['ifindex'],
                        'TAP removal observation differs from original birth')
            require(step['state']!='prepared' or step['observation'] is None,
                    'unrequested TAP removal observation differs')
            require(step['state']!='requested' or step['observation'] is not None,
                    'requested TAP removal lacks original native observation')
        require(value['phase'] in ('removing','removed')
                and (value['phase']!='removed' or all(step['state']=='absent' for step in saved['items'])),
                'partial TAP retirement completion differs')
        return receipt

    def _retire_allocation(self,value,retirement,receipt):
        operation=value['id']
        definition=deepcopy(receipt['definition'])
        definition.update(phase='retired',retirement=dict(id=receipt['id'],definition_sha256=receipt['definition_sha256']))
        def source():
            require(self.kernel is self._kernel and self.endpoints is self.kernel
                    and self.read(operation)==value and self.definitions.unchanged(definition)
                    and retirement.read(receipt['id'])==receipt,'original partial TAP retirement source changed')
            self.definitions._fence(definition)
            require(self.read_context()==value['context'],'original partial TAP namespace changed')
            expected=set() if value['phase']=='removed' else {
                (item['birth']['kernel']['link']['ifindex'],item['spec']['tap']['name'])
                for item in value['items'] if item['birth'] is not None}
            claims={tuple(row) for row in self.journal.db.execute(
                'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(operation,))}
            require(claims==expected,'partial TAP original index claims changed')
            verify_tap_reservations(self.journal,value['birth'],definition['xml'])
        def observe(item):
            spec=item['spec'];proof=item['proof']
            if proof is not None:
                if self.kernel.absent(spec['tap'],value['context'],proof):return None
                current=self.kernel.observe(spec['tap'],value['context'],proof)
                return {key:deepcopy(current[key]) for key in ('context','spec_sha256','kernel_identity','link')}
            capability=getattr(self.kernel,'observe_birth',None)
            require(callable(capability),'original partial TAP birth observer required')
            return capability(spec['tap'],value['context'],item['birth'],uid=spec['uid'],gid=spec['gid'],
                              alias=self._alias(value,item),progress=item['progress'])
        source()
        require(receipt['proof'].get('never_defined') is True,'partial allocation retirement requires never-defined owner')
        require(retirement._domain(receipt,absence=True) is None,'retired partial allocation domain reappeared')
        if 'allocation_retirement' not in value:
            require(value['phase'] in ('prepared','creating'),'original incomplete TAP allocation required')
            # Reject an unowned final child before deleting an earlier one.
            for item in value['items']:observe(item)
            original=deepcopy(value)
            with self.journal.transaction():
                source();value['allocation_retirement']=dict(retirement_id=receipt['id'],
                    retirement_sha256=fingerprint(receipt),original_phase=original['phase'],
                    original_items=original['items'],source_sha256=fingerprint(original),
                    items=[dict(nonce=item['spec']['tap']['nonce'],state='prepared',observation=None)
                           for item in original['items']])
                value['phase']='removing';self._save(value)
        for item,step in zip(value['items'],value['allocation_retirement']['items']):
            source()
            if step['state']=='requested':
                require(observe(item) is None,'uncertain partial TAP deletion; no automatic resend')
            elif step['state']=='absent':
                require(observe(item) is None,'retired partial TAP reappeared');continue
            else:
                current=observe(item)
                if current is not None:
                    with self.journal.transaction():
                        source();step.update(state='requested',observation=current)
                        item['phase']='remove_requested';self._save(value)
                    source();self.kernel.delete(item['spec']['tap'],value['context'],current)
            require(observe(item) is None,'original partial TAP absence required')
            with self.journal.transaction():
                source();step['state']='absent';item['phase']='removed';self._save(value)
        require(retirement._domain(receipt,absence=True) is None,'partial allocation domain appeared during retirement')
        if value['phase']=='removed':return self.read(operation)
        with self.journal.transaction():
            source();expected=sum(item['birth'] is not None for item in value['items'])
            deleted=self.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(operation,))
            require(deleted.rowcount==expected,'partial TAP original index claims changed')
            value['phase']='removed';self._save(value)
        return self.read(operation)

    def retire(self, operation, retirement, retirement_id):
        """Remove owned TAPs only after the existing domain retirement finished."""
        from .vm_definition_retirement import UnstartedDefinitionRetirement
        require(isinstance(retirement,UnstartedDefinitionRetirement)
                and retirement.definitions is self.definitions, 'original domain retirement required')
        with self.journal.vm_execution_lock(self.definitions.read(operation)['birth']), self.journal.execution_lock:
            value=self.read(operation);receipt=retirement.read(retirement_id)
            require(receipt['phase']=='retired' and receipt['birth']==value['birth'],
                    'completed original domain retirement required before TAP removal')
            if 'host_ended' in receipt:
                return self._retire_ended_boot(value,retirement,receipt)
            if value['phase'] in ('prepared','creating') or 'allocation_retirement' in value:
                return self._retire_allocation(value,retirement,receipt)
            definition=deepcopy(receipt['definition'])
            definition.update(phase='retired',retirement=dict(id=receipt['id'],
                definition_sha256=receipt['definition_sha256']))
            def source():
                # The completed undefine receipt owns the metadata boundary.
                # TAP removal owns only this original namespace/link/claim.
                # Kernel.delete acquires the single queue, refusing a live
                # QEMU attachment atomically; a global writer inventory or a
                # repeated daemon/domain admission adds no exclusion here.
                require(self.kernel is self._kernel and self.endpoints is self.kernel
                        and self.read(operation)==value
                        and self.definitions.unchanged(definition)
                        and retirement.read(retirement_id)==receipt,
                        'original TAP retirement lineage changed')
                self.definitions._fence(definition)
                require(self.read_context()==value['context'], 'original persistent TAP namespace changed')
                claims={tuple(row) for row in self.journal.db.execute(
                    'SELECT ifindex,interface_name FROM vm_tap_ifindices WHERE operation_id=?',(operation,))}
                expected=set() if value['phase']=='removed' else {
                    (item['proof']['link']['ifindex'],item['spec']['tap']['name']) for item in value['items']}
                require(claims==expected, 'original persistent TAP claims changed')
                for item in value['items']:
                    claim=self.journal.db.execute('SELECT lab,node,operation_id FROM resources WHERE key=?',
                        ('interface:'+item['spec']['tap']['name'],)).fetchone()
                    require(claim is not None and tuple(claim)==(value['birth']['lab_id'],
                            value['birth']['node_id'],operation), 'original persistent TAP name reservation changed')
            source()
            require(all(self._bridge_masters(value,item) is None for item in value['items']),
                    'remove original VM links before retiring their TAPs')
            if value['phase']=='removed':
                require(all(self.kernel.absent(item['spec']['tap'],value['context'],item['proof'])
                            for item in value['items']), 'removed persistent TAP identity reappeared')
                return value
            require(value['phase'] in ('retained','removing'), 'complete persistent TAP set required for retirement')
            for item in value['items']:
                source()
                if item['phase']=='removed':
                    require(self.kernel.absent(item['spec']['tap'],value['context'],item['proof']),
                            'removed persistent TAP identity reappeared')
                    continue
                if item['phase']=='retained':
                    self.kernel.observe(item['spec']['tap'],value['context'],item['proof'])
                    with self.journal.transaction():
                        source();value['phase']='removing';item['phase']='remove_requested';self._save(value)
                    source();self.kernel.delete(item['spec']['tap'],value['context'],item['proof'])
                else:
                    require(item['phase']=='remove_requested'
                            and self.kernel.absent(item['spec']['tap'],value['context'],item['proof']),
                            'uncertain TAP deletion; no automatic resend')
                require(self.kernel.absent(item['spec']['tap'],value['context'],item['proof']),
                        'original persistent TAP absence required')
                with self.journal.transaction():
                    source();item['phase']='removed';self._save(value)
            with self.journal.transaction():
                source()
                deleted=self.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(operation,))
                require(deleted.rowcount==len(value['items']), 'original persistent TAP claims changed')
                value['phase']='removed';self._save(value)
            return self.read(operation)
