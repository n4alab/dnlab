"""Explicit original-actor TAP handoff; historical retention receipts stay intact.

Only this adapter accepts the creator FD's recorded closure. The old endpoint
provider and retirement protocol remain unchanged. A lost live actor, monitor or
close acknowledgement cannot be reconstructed from a matching interface name.
"""
from copy import deepcopy
import json
import os

from .manifest import Conflict, canonical, fingerprint
from .qemu_process import PinnedQEMUProcess
from .qemu_tap_descriptors import QEMUTapDescriptors
from .vm_tap_link_events import TapLinkEvents
from .vm_tap_local import LocalTapEndpoints
from .vm_template import digest, fields, require


class HandoffTapEndpoints(LocalTapEndpoints):
    def __init__(self, journal, *, monitor, **providers):
        require(isinstance(monitor, TapLinkEvents) and monitor.runtime.journal is journal
                and monitor.socket is not None, 'original pre-creation TAP subscription required')
        self.monitor, self.handoff = monitor, None
        monitor._check()
        super().__init__(journal, **providers)
        require(self.read_context() == monitor.context, 'original TAP monitor namespace differs')

    def create(self, item, operation):
        self.monitor.drain()
        return super().create(item, operation)

    def observe(self, item, operation):
        self.monitor._check()
        if self.handoff is not None and self.handoff.exists(operation):
            return self.handoff.observe_item(item, operation)
        if self.sets is not None:
            stage = self.sets.definitions.read(operation).get('boot',{}).get('phase')
            require(stage in (None,'prepared','arming_requested','armed'),
                    'explicit TAP handoff required before original VM start')
        return super().observe(item, operation)

    def observe_many(self, items, operation):
        self.monitor._check()
        if self.handoff is not None and self.handoff.exists(operation):
            return self.handoff.observe_many(items, operation)
        return NotImplemented

    def retirement_lease(self, item, operation, *, preflight):
        require(self.handoff is None or not self.handoff.exists(operation),
                'handed-off TAP requires its separate qualified retirement')
        return super().retirement_lease(item, operation, preflight=preflight)


class VMTapHandoff:
    def __init__(self, taps, *, process_factory=PinnedQEMUProcess, descriptors_factory=QEMUTapDescriptors):
        require(isinstance(taps.endpoints, HandoffTapEndpoints) and taps.endpoints.sets is taps
                and taps.endpoints.handoff is None and callable(process_factory) and callable(descriptors_factory),
                'original explicit handoff endpoint/controller capability required')
        self.taps, self.endpoints = taps, taps.endpoints
        self.definitions, self.journal, self.monitor = taps.definitions, taps.journal, taps.endpoints.monitor
        self.process_factory, self.descriptors_factory = process_factory, descriptors_factory
        self.closed, self.processes = {}, {}
        self.monitor._check()
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_tap_handoffs '
                '(id TEXT PRIMARY KEY,domain_uuid TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
        self.endpoints.handoff = self

    def exists(self, operation):
        return self.journal.db.execute('SELECT 1 FROM vm_tap_handoffs WHERE id=?', (operation,)).fetchone() is not None

    def read(self, operation):
        row = self.journal.db.execute('SELECT * FROM vm_tap_handoffs WHERE id=?', (operation,)).fetchone()
        if row is None:raise Conflict('original TAP handoff intent missing')
        value = json.loads(row['payload'])
        keys=('id','birth','definition_sha256','tap_set','actor_sha256','monitor','phase','items','acquisition')
        fields(value, keys+(('observation_interval',) if 'observation_interval' in value else ()),
               'original TAP handoff')
        require(value['id'] == operation == value['birth']['creator_operation_id']
                and row['domain_uuid'] == value['birth']['uuid'] and fingerprint(value) == row['fingerprint']
                and value['phase'] in ('prepared','releasing','released','acquired')
                and value['tap_set'] == self.taps.read(operation), 'original TAP handoff lineage changed')
        require(len(value['items']) == len(value['tap_set']['items']), 'complete TAP handoff set required')
        phases = []
        for item, source in zip(value['items'], value['tap_set']['items']):
            fields(item, ('nonce','link_birth','lease_token','fd','phase','close_proof'), 'original TAP close intent')
            link = item['link_birth'];tap = source['spec']['tap']
            fields(link, ('monitor_id','epoch','context','name','ifindex','sequence'), 'original monitored TAP birth')
            require(item['nonce'] == source['spec']['tap']['nonce'] and type(item['fd']) is int and item['fd'] >= 0
                    and item['lease_token'] == source['proof']['retention']['lease_token']
                    and link['name'] == tap['name'] and link['ifindex'] == tap['ifindex']
                    and link['context'] == value['tap_set']['context']
                    and link['monitor_id'] == value['monitor']['id'] and link['epoch'] == value['monitor']['epoch']
                    and type(link['sequence']) is int and link['sequence'] > 0
                    and item['phase'] in ('held','close_requested','released'), 'original TAP close owner changed')
            if item['phase'] == 'released':
                require(item['close_proof'] == self._closed_proof(value, item), 'original TAP close receipt changed')
            else:require(item['close_proof'] is None, 'unexpected early TAP close receipt')
            phases.append(item['phase'])
        rest = [phase for phase in phases if phase != 'released']
        require(phases == ['released'] * (len(phases) - len(rest)) + rest
                and rest in (['held'] * len(rest), ['close_requested'] + ['held'] * (len(rest) - 1))
                and (value['phase'] not in ('released','acquired') or not rest)
                and (value['phase'] != 'prepared' or phases == ['held'] * len(phases))
                and (value['phase'] == 'acquired') == (value['acquisition'] is not None),
                'original TAP handoff order or acquisition changed')
        if 'observation_interval' in value:
            interval=value['observation_interval']
            fields(interval,('kind','original_sha256','taps','historical_continuity_verified'),'reobserved TAP interval')
            require(interval['kind']=='reobserved-running-vm-v1' and digest(interval['original_sha256'])
                    and interval['historical_continuity_verified'] is False
                    and type(interval['taps']) is list and len(interval['taps'])==len(value['items']),
                    'complete explicit TAP observation interval required')
            for receipt,item in zip(interval['taps'],value['items']):
                fields(receipt,('kind','monitor_id','epoch','context','name','ifindex','original_birth_sha256',
                               'acquisition_sha256','historical_continuity_verified'),'reobserved acquired TAP')
                require(receipt['kind']=='reobserved-acquired-tap-v1'
                        and receipt['historical_continuity_verified'] is False
                        and receipt['context']==value['tap_set']['context']
                        and receipt['original_birth_sha256']==fingerprint(item['link_birth'])
                        and receipt['name']==item['link_birth']['name'] and receipt['ifindex']==item['link_birth']['ifindex']
                        and digest(receipt['epoch']) and digest(receipt['acquisition_sha256']),
                        'reobserved TAP lineage differs')
        return value

    def _closed_proof(self, value, item):
        return dict(monitor_id=value['monitor']['id'], lease_token=item['lease_token'], fd=item['fd'],
                    actor_sha256=value['actor_sha256'], original_fd_closed=True)

    def _save(self, value):
        self.journal.db.execute('UPDATE vm_tap_handoffs SET payload=?,fingerprint=? WHERE id=?',
                                (canonical(value),fingerprint(value),value['id']))

    def _source(self, value):
        definition = self.definitions.read(value['id'])
        self.definitions._fence(definition);self.definitions._session(definition)
        self.monitor._check()
        require(self.endpoints.handoff is self and self.taps.endpoints is self.endpoints
                and definition['birth'] == value['birth']
                and self.taps.read(value['id']) == value['tap_set']
                and definition['request_fingerprint'] == value['definition_sha256']
                and self.monitor.id == value['monitor']['id'] and self.monitor.epoch == value['monitor']['epoch']
                and self.monitor.identity == value['monitor']['socket']
                and self.monitor.context == value['tap_set']['context']
                and fingerprint(self.endpoints._actor(value['id'])) == value['actor_sha256'],
                'original TAP handoff actor, monitor or definition changed')
        return definition

    def _verify_links(self, operation, names, scope):
        value = self.read(operation)
        self._source(value)
        require(sorted(source['spec']['tap']['name'] for source in value['tap_set']['items']) == names
                and scope == value['tap_set']['context'], 'original complete TAP descriptor request differs')
        for item, source in zip(value['items'], value['tap_set']['items']):
            self._link(value, item, source)
        return dict(names=names, context_sha256=fingerprint(scope), continuity_verified=True)

    def _link(self, value, item, source):
        self.monitor.verify(item['link_birth'], pump=not self.journal.db.in_transaction)
        original = self.endpoints._source(source, value['id'])
        require(original is not None and original['proof'] == source['proof'], 'original retained TAP birth differs')
        device = self.endpoints.live[item['nonce']]['device']
        expected = source['proof']['retention']['retained_proof']['link']
        require(device._links() == [expected], 'original handed-off TAP kernel configuration changed')
        return device

    def _descriptors(self, value, definition):
        record = definition.get('boot', {}).get('process_record')
        require(record is not None and record['birth'] == value['birth'], 'original durable QEMU process required')
        operation=value['id'];key=(operation,definition['boot']['source_id'])
        if key not in self.processes:
            self.processes[key] = self.descriptors_factory(self.process_factory(deepcopy(record)),
                verify_links=lambda names, scope:self._verify_links(operation,names,scope))
        observer = self.processes[key]
        require(observer.process.record == record, 'original QEMU descriptor observer cannot be replaced')
        names = sorted(source['spec']['tap']['name'] for source in value['tap_set']['items'])
        return observer.observe(names, value['tap_set']['context'])

    def observe_item(self, source, operation):
        value = self.read(operation);definition = self._source(value)
        ownership = self._ownership(value, definition)
        result = self._observe_item(value, definition, source)
        self._observation_end(value, definition, ownership)
        return result

    def observe_many(self, sources, operation):
        """One readonly pass, bracketed by fresh session and actor checks."""
        value = self.read(operation);definition = self._source(value)
        require(sources == value['tap_set']['items'], 'complete original TAP handoff observation required')
        ownership = self._ownership(value, definition)
        result = [self._observe_item(value, definition, source) for source in sources]
        self._observation_end(value, definition, ownership)
        return result

    def _observation_end(self, value, definition, ownership):
        require(self._ownership(value, definition) == ownership and self.read(value['id']) == value,
                'original QEMU TAP ownership changed during observation')
        require(self._source(value) == definition and self.read(value['id']) == value,
                'original TAP handoff changed during observation')

    def _ownership(self, value, definition):
        """Observe the whole writer/descriptor set once, not once per NIC."""
        if definition.get('boot', {}).get('process_record') is None:
            return None
        writers = self.taps._writers(value['tap_set'], definition)
        if writers:
            proof = self._descriptors(value, definition)
            if value['phase'] == 'acquired':
                require(value['acquisition'] == proof, 'original QEMU TAP acquisition changed')
            return proof
        from .vm_shutdown import stopped_proof
        proof = stopped_proof(self.definitions, definition)
        require(value['phase'] == 'acquired'
                and value['acquisition']['process_record_sha256'] ==
                    fingerprint(definition['boot']['process_record'])
                and value['acquisition']['context_sha256'] == fingerprint(value['tap_set']['context']),
                'original stopped TAP acquisition receipt required')
        return proof

    def _observe_item(self, value, definition, source):
        operation = value['id']
        matches = [(item, original) for item, original in zip(value['items'],value['tap_set']['items'])
                   if original == source]
        require(len(matches) == 1, 'original TAP handoff item required')
        item, source = matches[0]
        device = self._link(value,item,source)
        if device._fd is not None:
            require(item['phase'] in ('held','close_requested') and device._fd == item['fd']
                    and item['nonce'] not in self.closed
                    and definition.get('boot',{}).get('phase') in (None,'prepared','arming_requested','armed'),
                    'original creator FD differs or was not released before boot')
            return LocalTapEndpoints.observe(self.endpoints, source, operation)
        require(item['phase'] in ('close_requested','released')
                and self.closed.get(item['nonce']) == self._closed_proof(value,item),
                'original TAP close acknowledgement lost; no descriptor adoption')
        if definition.get('boot', {}).get('process_record') is not None:
            require(definition['boot']['phase'] not in ('resume_requested','running') or value['phase'] == 'acquired',
                    'QEMU TAP acquisition must be durable before guest resume')
        # This is the immutable retention BIRTH, not a claim that its creator
        # descriptor remains open. Current ownership was checked separately.
        return deepcopy(source['proof'])

    def drain_for_exit(self, operation):
        """Consume and record original events before shutdown's SQL publication.

        This does not assert writer absence or complete shutdown. The existing
        shutdown transaction must still qualify the original pidfd exit and
        recheck all resources with the candidate completion receipt visible.
        """
        value = self.read(operation);self._source(value)
        for item, source in zip(value['items'],value['tap_set']['items']):
            self._link(value,item,source)

    def _full(self, value):
        definition = self._source(value)
        self.definitions._resources(definition)
        return definition

    def restart_boundary(self, definition):
        """Retain the original TAPs and immutable previous acquisition proof."""
        from .vm_shutdown import stopped_proof
        value=self.read(definition['birth']['creator_operation_id'])
        require(value['phase']=='acquired' and self._full(value)==definition
                and value['acquisition']['process_record_sha256']==fingerprint(definition['boot']['process_record']),
                'original stopped QEMU TAP acquisition required')
        stopped_proof(self.definitions,definition)
        require(self.taps.observe(value['id'])==value['tap_set'],'original retained TAP set changed before restart')
        return value

    def commit_restart(self, definition, original):
        """Reset only acquisition metadata inside the atomic boot transition."""
        require(self.journal.db.in_transaction and self.read(original['id'])==original
                and self._source(original)==definition and original['phase']=='acquired',
                'original atomic TAP restart transition required')
        value=deepcopy(original);value.update(phase='released',acquisition=None)
        self._save(value)

    def _release_ready(self, value):
        definition = self._full(value)
        require(definition.get('boot',{}).get('phase') == 'armed',
                'original armed VM required before TAP release')
        domain = self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
        require(self.definitions._ack(definition,domain) == definition['ack'],
                'original inactive definition changed before TAP release')
        return definition

    def prepare(self, operation):
        with self.journal.execution_lock:
            require(callable(self.taps.writers), 'qualified writer census required before TAP handoff')
            if self.exists(operation):
                value = self.read(operation);self._full(value)
                return value
            definition = self.definitions.read(operation)
            require(definition['phase'] == 'defined' and definition.get('boot') is None,
                    'new TAP handoff intent must precede boot')
            tap_set = self.taps.observe(operation)
            require(tap_set['phase'] == 'retained', 'complete retained TAP set required')
            self.definitions._resources(definition)
            items = []
            for source in tap_set['items']:
                nonce = source['spec']['tap']['nonce'];device = self.endpoints.live[nonce]['device']
                link_birth = self.monitor.birth(source['spec']['tap']['name'],source['spec']['tap']['ifindex'])
                require(device._fd is not None, 'original creator FD required before handoff intent')
                items.append(dict(nonce=nonce, link_birth=link_birth, lease_token=device._lease_token,
                                  fd=device._fd, phase='held', close_proof=None))
            value = dict(id=operation,birth=deepcopy(definition['birth']),
                definition_sha256=definition['request_fingerprint'],tap_set=deepcopy(tap_set),
                actor_sha256=fingerprint(self.endpoints._actor(operation)),
                monitor=dict(id=self.monitor.id,epoch=self.monitor.epoch,socket=deepcopy(self.monitor.identity)),
                phase='prepared',items=items,acquisition=None)
            with self.journal.transaction():
                self._full(value)
                self.journal.db.execute('INSERT INTO vm_tap_handoffs VALUES(?,?,?,?)',
                    (operation,value['birth']['uuid'],canonical(value),fingerprint(value)))
            return self.read(operation)

    def release(self, operation):
        with self.journal.execution_lock:
            value = self.read(operation);definition = self._full(value)
            if value['phase'] in ('released','acquired'):return value
            self._release_ready(value)
            for index in range(len(value['items'])):
                self._release_ready(value);item = value['items'][index]
                if item['phase'] == 'released':continue
                if item['phase'] == 'held':
                    with self.journal.transaction():
                        self._release_ready(value)
                        value['phase']='releasing';item['phase']='close_requested';self._save(value)
                    self._release_ready(value)
                    device = self.endpoints.live[item['nonce']]['device']
                    require(device._fd == item['fd'] and device.capture() ==
                            value['tap_set']['items'][index]['proof']['retention']['retained_proof'],
                            'original creator descriptor changed before close')
                    self._link(value,item,value['tap_set']['items'][index])
                    # Invalidate the local handle before close. An ambiguous
                    # syscall cannot cause a retry/finalizer to close a reused FD.
                    device._fd = None
                    os.close(item['fd'])
                    self.closed[item['nonce']] = self._closed_proof(value,item)
                require(self.closed.get(item['nonce']) == self._closed_proof(value,item),
                        'uncertain original TAP close; no repeated close')
                self._release_ready(value)
                with self.journal.transaction():
                    self._release_ready(value)
                    item.update(phase='released',close_proof=deepcopy(self.closed[item['nonce']]))
                    self._save(value)
            with self.journal.transaction():
                self._release_ready(value);value['phase']='released';self._save(value)
            return self.read(operation)

    def acquire(self, operation):
        with self.journal.execution_lock:
            value = self.read(operation);definition = self._full(value)
            require(value['phase'] in ('released','acquired'), 'complete original TAP release required')
            proof = self._descriptors(value,definition)
            if value['phase'] == 'acquired':
                require(value['acquisition'] == proof, 'original QEMU TAP acquisition changed')
                return value
            from .vm_boot import creation_state
            state=creation_state(definition)
            require(definition['boot']['phase'] == ('activation_requested' if state==1 else 'monitored_paused')
                    and self.definitions.connection.lookupByUUIDString(value['birth']['uuid']).state(0)[0] == state,
                    'original monitored QEMU required before acquisition commit')
            with self.journal.transaction():
                self._full(value)
                require(self._descriptors(value,self.definitions.read(operation)) == proof,
                        'original QEMU TAP set changed before acquisition commit')
                require(self.definitions.connection.lookupByUUIDString(value['birth']['uuid']).state(0)[0] == state,
                        'original QEMU state changed before acquisition commit')
                value.update(phase='acquired',acquisition=proof);self._save(value)
            return self.read(operation)


class ReobservedTapEndpoints:
    """Owned endpoints after loss of an already completed creator handoff.

    Acquire a fresh RTNL interval while the recorded QEMU still owns all its
    original queues. Never reconstruct the lost creator, close acknowledgement
    or monitor. A qualified restart can acquire new QEMU queues on these same
    links. It cannot create endpoints or recover lost creator commands;
    retirement uses separate new cleanup handles after qualified domain exit.
    """
    _read = VMTapHandoff.read
    read = VMTapHandoff.read
    _creator_read = LocalTapEndpoints._read
    _closed_proof = VMTapHandoff._closed_proof

    def __init__(self, definitions, *, monitor, inventory, read_context, preflight,
                 writers, process_factory=PinnedQEMUProcess, descriptors_factory=QEMUTapDescriptors):
        from .vm_taps import VMTaps
        require(isinstance(monitor,TapLinkEvents) and monitor.runtime.journal is definitions.journal
                and monitor.socket is not None and callable(inventory)
                and callable(process_factory) and callable(descriptors_factory),
                'new retained TAP subscription and original process readers required')
        self.definitions,self.journal,self.monitor=definitions,definitions.journal,monitor
        self.endpoints=self
        self.inventory,self.process_factory,self.descriptors_factory=inventory,process_factory,descriptors_factory
        self.taps=VMTaps(definitions,endpoints=self,read_context=read_context,preflight=preflight,writers=writers)
        self.original=None;self.handoff=None;self.receipts=[];self.queues=None

    @staticmethod
    def create(*args):raise Conflict('reobserved TAP capability cannot create endpoints')

    @staticmethod
    def recover(*args):raise Conflict('reobserved TAP capability cannot recover creator commands')

    def _links(self, value):
        rows=self.inventory()
        require(type(rows) is list,'complete current TAP inventory required')
        for item in value['tap_set']['items']:
            tap=item['spec']['tap'];expected=item['proof']['retention']['retained_proof']['link']
            found=[row for row in rows if row['ifname']==tap['name'] or row['ifindex']==tap['ifindex']]
            require(found==[expected], 'original acquired TAP kernel configuration changed')

    def _source(self, operation):
        require(self.original is not None and self.handoff is not None
                and operation==self.handoff['id'],
                'original reobserved TAP lineage changed')
        definition=self.definitions.read(operation);value=self._read(operation)
        if definition.get('retirement') is not None:
            from .vm_definition_retirement import StoppedDefinitionRetirement, stopped_retirement_lineage
            reader=StoppedDefinitionRetirement.__new__(StoppedDefinitionRetirement);reader.journal=self.journal
            retirement=reader.read(definition['retirement']['id'])
            stopped_retirement_lineage(self.definitions,definition,retirement['definition'],retirement['shutdown'])
            definition=retirement['definition']
        if definition==self.original:
            require(value==self.handoff,'original acquired TAP handoff changed')
        else:
            from .vm_shutdown import _read as read_shutdown
            previous=self.original.get('boot_history',[]);history=definition.get('boot_history',[])
            require(len(history)==len(previous)+1 and history[:-1]==previous,
                    'one explicit original TAP restart boundary required')
            entry=history[-1];restored=deepcopy(definition)
            restored['boot']=deepcopy(entry['boot'])
            if previous:restored['boot_history']=deepcopy(previous)
            else:restored.pop('boot_history',None)
            require(restored==self.original and entry['resources']==self.handoff
                    and entry['next_source_id']==definition['boot']['source_id']
                    and entry['events'].get('kind') in ('reconciled-ordinary-shutdown-v1','reconciled-original-exit-v1')
                    and entry['events']['interval']==self.interval(),
                    'original reconciled TAP restart intent differs')
            shutdown=read_shutdown(self.journal,entry['shutdown_id'])
            kind=('reconciled-ordinary-shutdown-v1'
                  if shutdown['proof']['kind']=='ordinary-qemu-shutdown-v1'
                  else 'reconciled-original-exit-v1')
            require(shutdown['phase']=='completed' and shutdown['original']==self.original
                    and shutdown['proof']==entry['shutdown'] and entry['events']['kind']==kind,
                    'original TAP predecessor exit differs')
            saved=deepcopy(value);saved.update(phase=self.handoff['phase'],acquisition=self.handoff['acquisition'])
            saved.pop('observation_interval',None)
            if 'observation_interval' in self.handoff:saved['observation_interval']=deepcopy(self.handoff['observation_interval'])
            require(saved==self.handoff and value['observation_interval']==self.interval()
                    and value['phase'] in ('released','acquired'), 'current TAP restart handoff changed')
            if value['phase']=='acquired':
                require(value['acquisition']['process_record_sha256']==fingerprint(definition['boot']['process_record']),
                        'current TAP acquisition belongs to another QEMU')
        self.monitor._check()
        return value

    def _actor(self, operation):
        """The current cleanup actor, never the missing creator's identity."""
        self._source(operation)
        return deepcopy(self.monitor.runtime.check())

    def creator(self, item, operation):
        value=self._source(operation)
        require(item in value['tap_set']['items'],'original TAP item required')
        original=self._creator_read(item['spec']['tap']['nonce'])
        row=self.journal.db.execute('SELECT payload,fingerprint FROM vm_tap_actors WHERE id=?',(operation,)).fetchone()
        require(row is not None and original is not None,'original TAP creator history required')
        actor=json.loads(row['payload'])
        require(fingerprint(actor)==row['fingerprint']==value['actor_sha256']
                and actor['id']==operation and actor['birth']==value['birth']
                and original['birth']==value['birth'] and original['operation_id']==operation
                and original['spec']==item['spec'] and original['proof']==item['proof']
                and original['phase']=='retained'
                and original['worker_reference_sha256']==fingerprint(actor['reference']),
                'original historical TAP creator differs')
        return original

    def link_observation(self, nonce):
        matches=[receipt for receipt in self.receipts
                 if any(item['nonce']==nonce and item['link_birth']['name']==receipt['name']
                        and item['link_birth']['ifindex']==receipt['ifindex'] for item in self.handoff['items'])]
        require(len(matches)==1,'original reobserved TAP interval required')
        return deepcopy(matches[0])

    def register(self, operation):
        with self.journal.execution_lock:
            require(self.original is None, 'reobserved TAP capability cannot be registered twice')
            value=self._read(operation);definition=self.definitions.read(operation)
            require(value['phase']=='acquired' and definition['boot']['phase']=='running'
                    and all(item['phase']=='released' for item in value['items'])
                    and value['acquisition']['process_record_sha256']==fingerprint(definition['boot']['process_record'])
                    and value['tap_set']['context']==self.monitor.context,
                    'complete original running QEMU handoff required')
            self.definitions._fence(definition);self.definitions._session(definition)
            self._links(value)
            # The ordinary continuity callback must never be used to claim
            # the lost monitor. Only explicit acquired-queue observation runs.
            def lost(*args):raise Conflict('historical TAP event continuity unavailable')
            self.queues=self.descriptors_factory(
                self.process_factory(deepcopy(definition['boot']['process_record'])),verify_links=lost)
            def observe():
                self._links(value)
                return self.queues.reobserve_acquisition(value['acquisition'],self.monitor.context)
            receipts=[self.monitor.reobserve_acquired(item['link_birth'],value['acquisition'],
                       observe_acquisition=observe) for item in value['items']]
            require(self._read(operation)==value and self.definitions.read(operation)==definition,
                    'original TAP acquisition changed during reobservation')
            self.original,self.handoff,self.receipts=deepcopy(definition),deepcopy(value),receipts
            self._links(value);self.verify_interval(self.interval())
            return self.interval()

    def interval(self):
        require(self.original is not None and self.receipts,'current TAP interval not registered')
        return dict(kind='reobserved-running-vm-v1',original_sha256=fingerprint(self.original),
                    taps=deepcopy(self.receipts),historical_continuity_verified=False)

    def verify_interval(self, interval):
        require(interval==self.interval(),'original current TAP interval differs')
        self._source(self.handoff['id'])
        for receipt in self.receipts:
            self.monitor.verify_reobserved(receipt,pump=not self.journal.db.in_transaction)
        return fingerprint(interval)

    def observe_many(self, sources, operation):
        value=self._source(operation)
        require(sources==value['tap_set']['items'],'complete original TAP set required')
        self.verify_interval(self.interval());self._links(value)
        definition=self.definitions.read(operation)
        writers=self.taps._writers(value['tap_set'],definition)
        if writers:
            if definition==self.original:self.queues.reobserve_acquisition(value['acquisition'],self.monitor.context)
            else:
                proof=self._descriptors(value,definition)
                if value['phase']=='acquired':require(proof==value['acquisition'],'current acquired QEMU queues changed')
        # _writers requires the committed ordinary shutdown receipt when the
        # original QEMU has exited. The retained RTNL interval remains live.
        self._links(value);self.verify_interval(self.interval())
        self._source(operation)
        return [deepcopy(item['proof']) for item in sources]

    def observe(self, source, operation):
        value=self._source(operation)
        require(source in value['tap_set']['items'],'original TAP item required')
        all_items=self.observe_many(value['tap_set']['items'],operation)
        return all_items[value['tap_set']['items'].index(source)]

    def _descriptors(self, value, definition):
        names=sorted(item['spec']['tap']['name'] for item in value['tap_set']['items'])
        def verify(names_requested,context):
            require(names_requested==names and context==self.monitor.context,'current complete TAP set required')
            self._source(value['id']);self._links(value);self.verify_interval(self.interval())
            return dict(names=names,context_sha256=fingerprint(context),continuity_verified=True)
        reader=self.descriptors_factory(self.process_factory(deepcopy(definition['boot']['process_record'])),verify_links=verify)
        return reader.observe(names,self.monitor.context)

    def prepare(self, operation):return self._source(operation)

    def restart_boundary(self, definition):
        from .vm_shutdown import stopped_proof
        require(definition==self.original and self._source(self.handoff['id'])==self.handoff,
                'original acquired TAP predecessor required')
        stopped_proof(self.definitions,definition)
        self.taps.observe(self.handoff['id'])
        return deepcopy(self.handoff)

    def commit_restart(self, definition, original):
        require(self.journal.db.in_transaction and definition==self.original
                and original==self.handoff and self._source(original['id'])==original,
                'original atomic reobserved TAP restart required')
        self.verify_interval(self.interval());self._links(original)
        value=deepcopy(original);value.update(phase='released',acquisition=None,observation_interval=self.interval())
        VMTapHandoff._save(self,value)

    def release(self, operation):
        value=self._source(operation);definition=self.definitions.read(operation)
        require(definition!=self.original and definition['boot']['phase']=='armed'
                and value['phase']=='released','original reconciled armed TAP release required')
        self.taps.observe(operation)
        return value

    def acquire(self, operation):
        value=self._source(operation);definition=self.definitions.read(operation)
        from .vm_boot import creation_state
        state=creation_state(definition)
        require(definition!=self.original
                and definition['boot']['phase']==('activation_requested' if state==1 else 'monitored_paused')
                and self.definitions.connection.lookupByUUIDString(definition['birth']['uuid']).state(0)[0]==state,
                'original reconciled QEMU creation state differs')
        proof=self._descriptors(value,definition)
        if value['phase']=='acquired':
            require(value['acquisition']==proof,'current QEMU queue acquisition differs');return value
        with self.journal.transaction():
            require(self._source(operation)==value and self._descriptors(value,definition)==proof,
                    'reconciled QEMU queues changed before acquisition commit')
            value.update(phase='acquired',acquisition=proof);VMTapHandoff._save(self,value)
        return self._source(operation)

    def drain_for_exit(self, operation):
        self.monitor.drain();value=self._source(operation)
        self.verify_interval(self.interval());self._links(value)
