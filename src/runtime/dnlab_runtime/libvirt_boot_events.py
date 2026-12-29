"""Persistent consumer of one original SDK feed for native VM boot.

Registration is supplied by the original live feed; this object never opens a
connection, starts an event loop, discovers a QEMU PID or mutates a domain.
Raw events are committed before queue acknowledgement. Reopening a journal
cannot recreate collector continuity. Unknown UUID events are retained as data,
never used to adopt a domain. QEMU birth remains a separate mandatory provider.
"""
from copy import deepcopy
import json
import time
import uuid

from .manifest import Conflict, canonical, fingerprint
from .vm_events import VMEventTracker, validate_birth
from .vm_template import digest, fields, require
from .vm_managed_save import started_event
from .workload_identity import WorkloadReference
from .vm_boot import creation_state


class LibvirtBootEvents:
    def __init__(self, definitions, feed, *, runtime, observer, clock=time.monotonic,
                 pause=time.sleep, timeout=5):
        require(feed.connection is definitions.connection and callable(observer)
                and callable(getattr(runtime, 'check', None)) and callable(clock) and callable(pause)
                and type(timeout) in (int,float) and 0 < timeout <= 10,
                'original connection/feed, runtime and bounded boot event providers required')
        self.definitions, self.journal, self.feed = definitions, definitions.journal, feed
        self.runtime, self.observer = runtime, observer
        self.clock, self.pause, self.timeout = clock, pause, timeout
        self.id, self.epoch = uuid.uuid4().hex, fingerprint(runtime.check())
        self.tracker = VMEventTracker(self.journal, self._observe_birth)
        with self.journal.transaction():
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_libvirt_feeds '
                '(id TEXT PRIMARY KEY,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_libvirt_raw_events '
                '(feed_id TEXT NOT NULL,sequence INTEGER NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,'
                'PRIMARY KEY(feed_id,sequence))')
            self.journal.db.execute('CREATE TABLE IF NOT EXISTS vm_libvirt_boot_sources '
                '(id TEXT PRIMARY KEY,domain_uuid TEXT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
            require(self.journal.db.execute('SELECT 1 FROM vm_libvirt_feeds WHERE id=?',(feed.id,)).fetchone() is None,
                    'original feed collector cannot be reconstructed or adopted')
            feed.read(0)
            value=dict(id=feed.id,collector_id=self.id,loop_sha256=feed.loop_sha256,epoch_sha256=self.epoch,cursor=0)
            self.journal.db.execute('INSERT INTO vm_libvirt_feeds VALUES(?,?,?)',
                                    (feed.id,canonical(value),fingerprint(value)))
        from .libvirt_creation_events import LibvirtCreationEvents
        self.creations=LibvirtCreationEvents(self)

    def _feed(self):
        require(fingerprint(self.runtime.check()) == self.epoch, 'original boot collector runtime epoch differs')
        row=self.journal.db.execute('SELECT * FROM vm_libvirt_feeds WHERE id=?',(self.feed.id,)).fetchone()
        require(row is not None, 'original feed journal missing')
        value=json.loads(row['payload'])
        fields(value,('id','collector_id','loop_sha256','epoch_sha256','cursor'),'original feed cursor')
        require(fingerprint(value)==row['fingerprint'] and value['id']==self.feed.id
                and value['collector_id']==self.id and value['loop_sha256']==self.feed.loop_sha256
                and value['epoch_sha256']==self.epoch and type(value['cursor']) is int and value['cursor']>=0,
                'original feed journal or collector differs')
        return value

    def pump(self):
        with self.journal.execution_lock:
            value=self._feed();batch=self.feed.read(value['cursor'])
            fields(batch,('feed_id','loop_sha256','events'),'original feed batch')
            require(batch['feed_id']==value['id'] and batch['loop_sha256']==value['loop_sha256']
                    and type(batch['events']) is list and len(batch['events'])<=4096, 'original feed batch differs')
            events=deepcopy(batch['events']);cursor=value['cursor']
            for event in events:
                base={'sequence','uuid','kind','event','detail'}
                require(type(event) is dict and set(event) in (base,base|{'domain_id'}), 'raw libvirt event fields differ')
                if 'domain_id' in event:
                    require(type(event['domain_id']) is int and -1<=event['domain_id']<=2**32-1,
                            'raw libvirt domain incarnation differs')
                WorkloadReference('libvirt','vm',event['uuid'])
                require(type(event['sequence']) is int and event['sequence']==cursor+1
                        and ((event['kind']=='reboot' and event['event'] is None and event['detail'] is None)
                             or (event['kind']=='lifecycle' and type(event['event']) is int and event['event']>=0
                                 and type(event['detail']) is int and event['detail']>=0)), 'event history gap or malformed callback')
                cursor=event['sequence']
            if events:
                with self.journal.transaction():
                    require(self._feed()==value, 'original feed cursor changed before commit')
                    for event in events:
                        self.journal.db.execute('INSERT INTO vm_libvirt_raw_events VALUES(?,?,?,?)',
                            (self.feed.id,event['sequence'],canonical(event),fingerprint(event)))
                    value['cursor']=cursor
                    self.journal.db.execute('UPDATE vm_libvirt_feeds SET payload=?,fingerprint=? WHERE id=?',
                        (canonical(value),fingerprint(value),value['id']))
            # A lost ack never causes the committed raw events to be inserted twice.
            self.feed.acknowledge(cursor)
            return cursor

    def _stored_source(self, source_id):
        row=self.journal.db.execute('SELECT * FROM vm_libvirt_boot_sources WHERE id=?',(source_id,)).fetchone()
        require(row is not None, 'original boot event source missing')
        value=json.loads(row['payload'])
        keys=('id','collector_id','feed_id','epoch_sha256','birth','request_fingerprint','phase','cursor',
              'initial','reference_sha256','process_record_sha256','tracker_sequence','reason')
        fields(value,(*keys,'observation') if 'observation' in value else keys,'boot event source')
        if 'observation' in value:
            observed=value['observation']
            fields(observed,('kind','historical_continuity_verified','original_boot','original_source',
                             'domain_id','cursor'),'paused observation boundary')
            require(observed['kind']=='reobserved-paused-vm-v1'
                    and observed['historical_continuity_verified'] is False
                    and observed['original_boot']['phase']=='paused'
                    and observed['original_boot']['source_id']==value['id']
                    and observed['original_source']['id']==value['id']
                    and observed['original_source']['phase']=='armed'
                    and observed['original_source']['birth']==value['birth']
                    and 'observation' not in observed['original_source']
                    and observed['original_source']['collector_id']!=value['collector_id']
                    and fingerprint(observed['original_boot']['reference'])==value['reference_sha256']
                    and fingerprint(observed['original_boot']['process_record'])==value['process_record_sha256']
                    and type(observed['domain_id']) is int and 0<=observed['domain_id']<2**32-1
                    and type(observed['cursor']) is int and 0<=observed['cursor']<=value['cursor'],
                    'original paused observation lineage differs')
        validate_birth(value['birth'])
        fields(value['initial'],('started','paused','resumed'),'original boot lifecycle sequence')
        require(value['id']==source_id and fingerprint(value)==row['fingerprint']
                and row['domain_uuid']==value['birth']['uuid']
                and value['phase'] in ('armed','active','stopped','recovery_required') and digest(value['request_fingerprint'])
                and type(value['cursor']) is int and value['cursor']>=0
                and type(value['tracker_sequence']) is int and value['tracker_sequence']>=0
                and all(v is None or (type(v) is int and 0<v<=value['cursor']) for v in value['initial'].values()),
                'original boot source collector differs')
        require((value['reference_sha256'] is None and value['process_record_sha256'] is None)
                or (digest(value['reference_sha256']) and digest(value['process_record_sha256'])),
                'complete original event activation reference required')
        require(value['phase']!='active' or value['reference_sha256'] is not None,
                'active event source requires original paused process receipt')
        return value

    def read(self, source_id):
        value=self._stored_source(source_id)
        require(value['collector_id']==self.id and value['feed_id']==self.feed.id
                and value['epoch_sha256']==self.epoch,'original boot source collector differs')
        return value

    def _save(self, value):
        with self.journal.transaction():
            self.journal.db.execute('UPDATE vm_libvirt_boot_sources SET payload=?,fingerprint=? WHERE id=?',
                (canonical(value),fingerprint(value),value['id']))

    def _definition(self, source):
        value=self.definitions.read(source['birth']['creator_operation_id'])
        require(value['birth']==source['birth'] and value['request_fingerprint']==source['request_fingerprint']
                and value['boot']['source_id']==source['id'], 'original boot definition lineage differs')
        self.definitions._fence(value)
        return value

    def _observe_birth(self, birth):
        value=self.definitions.read(birth['creator_operation_id'])
        source=self.read(value['boot']['source_id']);value=self._definition(source);boot=value['boot']
        require(source['birth']==birth and source['reference_sha256']==fingerprint(boot['reference'])
                and source['process_record_sha256']==fingerprint(boot['process_record']), 'original paused process receipt differs')
        return self.observer(deepcopy(boot['reference']),deepcopy(boot['process_record']))(deepcopy(birth))

    def _drain(self, source_id):
        # A live feed with no new input and an already reduced source needs
        # no global mutation. Fence writers and cursor reducers still exclude
        # this bounded observation through the existing shared kernel gate.
        # Leave it before entering the exclusive path: never upgrade a flock
        # or reuse the speculative batch after another reducer may have run.
        with self.journal.execution_lock.shared():
            value=self._feed();batch=self.feed.read(value['cursor'])
            source=self.read(source_id)
            if (source['cursor']==value['cursor'] and type(batch) is dict and batch==dict(
                    feed_id=value['id'],loop_sha256=value['loop_sha256'],events=[])):
                require(source['phase']!='recovery_required',
                        'boot event source requires qualified recovery: '+source['reason'])
                # This cursor was committed before this observation. A prior
                # lost ACK may release retained queue memory, never skip data.
                self.feed.acknowledge(value['cursor'])
                return source
        with self.journal.execution_lock:
            cursor=self.pump();source=self.read(source_id)
            require(source['phase']!='recovery_required', 'boot event source requires qualified recovery: '+source['reason'])
            rows=self.journal.db.execute('SELECT * FROM vm_libvirt_raw_events WHERE feed_id=? AND sequence>? AND sequence<=? ORDER BY sequence',
                                        (self.feed.id,source['cursor'],cursor)).fetchall()
            for row in rows:
                event=json.loads(row['payload'])
                require(fingerprint(event)==row['fingerprint'] and event['sequence']==row['sequence']==source['cursor']+1,
                        'persisted raw event differs or history incomplete')
                if event['uuid']==source['birth']['uuid']:
                    self._reduce(source,event)
                source['cursor']=event['sequence'];self._save(source)
                require(source['phase']!='recovery_required', 'boot event source requires qualified recovery: '+source['reason'])
            require(source['cursor']==cursor, 'persisted raw event history incomplete')
            return source

    def _reduce(self, source, event):
        value=self._definition(source);stage=value['boot']['phase']
        if not self.creations.matches(source,event):
            source.update(phase='recovery_required',reason='original event domain incarnation changed or is missing')
            return
        early=stage in ('start_requested','paused','started','activation_requested','monitored_paused')
        code=(event['event'],event['detail'])
        started = started_event(value)
        if event['kind']=='lifecycle' and code in (started,(3,0),(4,0)):
            slot={started:'started',(3,0):'paused',(4,0):'resumed'}[code]
            allowed=early if slot!='resumed' else source['phase']=='active' and stage in ('resume_requested','running')
            ordinary=creation_state(value)==1
            if ordinary:
                # Ordinary create runs CPUs internally: this libvirt emits
                # RESUMED before STARTED, with no dNLab resume request. Bind
                # both notifications to the same original native incarnation.
                allowed=(slot!='paused' and (early or source['phase']=='active' and stage=='running'))
                if allowed:
                    require(type(event.get('domain_id')) is int and 0<=event['domain_id']<2**32-1,
                            'original ordinary creation incarnation required')
                    for sequence in source['initial'].values():
                        if sequence is not None:
                            require(self.creations._event(source,sequence)['domain_id']==event['domain_id'],
                                    'ordinary boot notifications mix domain incarnations')
            observed_resume=slot=='resumed' and 'observation' in source
            if source['initial'][slot] is not None or not allowed or (slot!='started' and source['initial']['started'] is None and not observed_resume and not ordinary):
                source.update(phase='recovery_required',reason='unexpected or repeated boot lifecycle event')
            else:
                if source['phase']=='active':self._observe_birth(source['birth'])
                source['initial'][slot]=event['sequence']
            return
        if source['phase']!='active':
            source.update(phase='recovery_required',reason='lifecycle changed before paused process activation')
            return
        kind='reboot' if event['kind']=='reboot' else {2:'started',5:'stopped',8:'crash'}.get(event['event'])
        if kind is None:
            source.update(phase='recovery_required',reason='unexpected lifecycle event requires a qualified operation')
            return
        result=self.tracker.record(source['id'],source['tracker_sequence']+1,kind)
        source['tracker_sequence']+=1
        if result['state']['phase']!='active':source.update(phase='recovery_required',reason=result['state']['reason'])

    def _armed_ack(self, source):
        return dict(source_id=source['id'],collector_id=self.id,request_fingerprint=source['request_fingerprint'],
                    birth_sha256=fingerprint(source['birth']),ready=True)

    def _active_ack(self, source):
        return dict(source_id=source['id'],collector_id=self.id,reference_sha256=source['reference_sha256'],
                    process_record_sha256=source['process_record_sha256'],active=True)

    def restart_boundary(self, value, shutdown):
        """Drain the original stop notification before preparing another boot."""
        source_id=value['boot']['source_id'];deadline=self.clock()+self.timeout
        while True:
            cursor=self.pump();source=self.read(source_id)
            require(self._definition(source)==value
                    and source['reference_sha256']==fingerprint(value['boot']['reference'])
                    and source['process_record_sha256']==fingerprint(value['boot']['process_record']),
                    'original stopped boot source differs')
            rows=self.journal.db.execute('SELECT payload,fingerprint FROM vm_libvirt_raw_events '
                'WHERE feed_id=? AND sequence<=? ORDER BY sequence',(self.feed.id,cursor)).fetchall()
            events=[]
            for row in rows:
                event=json.loads(row['payload'])
                require(fingerprint(event)==row['fingerprint'],'original stop event integrity differs')
                if event['uuid']==value['birth']['uuid']:events.append(event)
            if events and events[-1]['kind']=='lifecycle' and events[-1]['event']==5:break
            require(self.clock()<deadline,'original stop event missing before restart; no new start')
            self.pause(min(.01,max(0,deadline-self.clock())))
        initial=source['initial']
        if 'observation' in source:
            incarnation=source['observation']['domain_id'];floor=source['observation']['cursor']
        else:
            incarnation=self.creations._event(source,initial['started'])['domain_id'];floor=initial['started']
        for event in events:
            if event['sequence']<=floor:continue
            same=event.get('domain_id')==incarnation
            allowed=(event['kind']=='reboot' and same or event['kind']=='lifecycle' and (
                event['event']==3 and event['sequence']==initial['paused'] and same
                or event['event']==4 and event['sequence']==initial['resumed'] and same
                or event['event']==6 and event.get('domain_id') in (-1,incarnation)
                or event['event']==5 and event==events[-1] and event.get('domain_id') in (-1,incarnation)))
            require(allowed,'unexpected domain incarnation or lifecycle before restart')
        tracked=self.tracker.read(source_id);reference=value['boot']['reference']
        require(tracked['monitor_id']==self.tracker.monitor_id and tracked['birth']==value['birth']
                and tracked['original']['process']==shutdown['exit']['process']
                and tracked['original']['config_sha256']==fingerprint(
                    [reference['persistent_sha256'],reference['live_sha256']]),
                'original stopped event stream differs')
        return dict(feed_id=self.feed.id,collector_id=self.id,epoch_sha256=self.epoch,cursor=cursor,
            source_sha256=fingerprint(source),tracker_sha256=fingerprint(tracked),
            shutdown_sha256=fingerprint(shutdown),stop_event_sha256=fingerprint(events[-1]))

    def commit_restart(self, value, shutdown, boundary, next_source_id):
        """Join the caller's atomic definition/handoff transition; no VM IO."""
        require(self.journal.db.in_transaction and self._feed()['cursor']==boundary['cursor']
                and boundary['feed_id']==self.feed.id and boundary['collector_id']==self.id
                and boundary['epoch_sha256']==self.epoch and boundary['shutdown_sha256']==fingerprint(shutdown),
                'original atomic restart boundary required')
        pending=self.feed.read(boundary['cursor'])
        require(not any(event['uuid']==value['birth']['uuid'] for event in pending['events']),
                'domain changed after qualified stop boundary')
        source=self.read(value['boot']['source_id']);tracked=self.tracker.read(source['id'])
        require(self._definition(source)==value and fingerprint(source)==boundary['source_sha256']
                and fingerprint(tracked)==boundary['tracker_sha256'],
                'original restart source changed before commit')
        tracked.update(phase='stopped',reason='qualified original exit before next boot',
                       successor_source_id=next_source_id,guest_readiness='unknown')
        self.tracker._save(source['id'],tracked)
        source.update(phase='stopped',cursor=boundary['cursor'],reason='qualified original exit before next boot')
        self.journal.db.execute('UPDATE vm_libvirt_boot_sources SET payload=?,fingerprint=? WHERE id=?',
                                (canonical(source),fingerprint(source),source['id']))

    def reconciled_restart_boundary(self, value, shutdown, observation):
        """Begin a fresh feed after a proven original exit, retaining the gap."""
        from .vm_running_observation import VMRunningObservation, VMStoppedObservation
        from .vm_shutdown import stopped_proof
        require(isinstance(observation,(VMRunningObservation,VMStoppedObservation))
                and observation.definitions is self.definitions and observation.original==value,
                'original reobserved VM capability required')
        observation._current(value)
        require(stopped_proof(self.definitions,value)==shutdown,'original durable exit required')
        source=self._stored_source(value['boot']['source_id']);tracked=self.tracker.read(source['id'])
        old_armed=dict(self._armed_ack(source),collector_id=source['collector_id'])
        old_active=dict(self._active_ack(source),collector_id=source['collector_id'])
        require(source['birth']==value['birth'] and source['request_fingerprint']==value['request_fingerprint']
                and source['reference_sha256']==fingerprint(value['boot']['reference'])
                and source['process_record_sha256']==fingerprint(value['boot']['process_record'])
                and source['phase'] in ('active','recovery_required')
                and (source['collector_id']!=self.id or source['feed_id']!=self.feed.id)
                and tracked['birth']==value['birth']
                and tracked['monitor_id']!=self.tracker.monitor_id
                and tracked['original']['process']==shutdown['exit']['process']
                and tracked['original']['config_sha256']==fingerprint([
                    value['boot']['reference']['persistent_sha256'],value['boot']['reference']['live_sha256']])
                and value['boot']['source_ack']==old_armed
                and value['boot']['activation_ack']==old_active,
                'original lost collector lineage differs')
        cursor=self.pump()
        for row in self.journal.db.execute('SELECT payload,fingerprint FROM vm_libvirt_raw_events '
                'WHERE feed_id=? AND sequence<=?',(self.feed.id,cursor)):
            event=json.loads(row['payload'])
            require(fingerprint(event)==row['fingerprint'],'current reconciliation event differs')
            if event['uuid']==value['birth']['uuid']:
                require(event['kind']=='lifecycle' and event['event'] in (5,6),
                        'unexpected VM action in new stopped observation interval')
        observation._current(value)
        kind=('reconciled-ordinary-shutdown-v1' if shutdown['kind']=='ordinary-qemu-shutdown-v1'
              else 'reconciled-original-exit-v1')
        return dict(kind=kind,feed_id=self.feed.id,collector_id=self.id,
            epoch_sha256=self.epoch,new_tracker_id=self.tracker.monitor_id,cursor=cursor,
            source_sha256=fingerprint(source),tracker_sha256=fingerprint(tracked),
            shutdown_sha256=fingerprint(shutdown),interval=deepcopy(observation.interval),
            historical_continuity_verified=False)

    def commit_reconciled_restart(self, value, shutdown, boundary, next_source_id):
        """Close old records by exit proof, never by fabricated old events."""
        from .vm_shutdown import stopped_proof
        kind=('reconciled-ordinary-shutdown-v1' if shutdown['kind']=='ordinary-qemu-shutdown-v1'
              else 'reconciled-original-exit-v1')
        require(self.journal.db.in_transaction and boundary['kind']==kind
                and boundary['historical_continuity_verified'] is False
                and self._feed()['cursor']==boundary['cursor']
                and boundary['feed_id']==self.feed.id and boundary['collector_id']==self.id
                and boundary['epoch_sha256']==self.epoch and boundary['new_tracker_id']==self.tracker.monitor_id
                and boundary['shutdown_sha256']==fingerprint(shutdown)
                and stopped_proof(self.definitions,value)==shutdown,
                'original atomic reconciled restart boundary required')
        require(not any(event['uuid']==value['birth']['uuid']
                for event in self.feed.read(boundary['cursor'])['events']),
                'VM changed after reconciled stop boundary')
        source=self._stored_source(value['boot']['source_id']);tracked=self.tracker.read(source['id'])
        require(fingerprint(source)==boundary['source_sha256']
                and fingerprint(tracked)==boundary['tracker_sha256'],
                'historical source changed before reconciled restart')
        reason='qualified original exit after collector loss; historical gap retained'
        tracked.update(phase='stopped',reason=reason,successor_source_id=next_source_id,guest_readiness='unknown')
        self.tracker._save(source['id'],tracked)
        # Keep the old feed, epoch, monitor and cursor. Only its known exited
        # state changes; no events from the lost interval are invented.
        source.update(phase='stopped',reason=reason)
        self.journal.db.execute('UPDATE vm_libvirt_boot_sources SET payload=?,fingerprint=? WHERE id=?',
                                (canonical(source),fingerprint(source),source['id']))

    def host_restore_boundary(self, value, observation, *, prepared=None):
        """New observation interval after host shutdown, never guest-stop proof."""
        source=self._stored_source(value['boot']['source_id']);tracked=self.tracker.read(source['id'])
        current=self.definitions.session.proof()
        require(self.definitions.read(value['birth']['creator_operation_id'])==(value if prepared is None else prepared)
                and source['birth']==value['birth'] and tracked['birth']==value['birth']
                and source['request_fingerprint']==value['request_fingerprint']
                and source['reference_sha256']==fingerprint(value['boot']['reference'])
                and source['process_record_sha256']==fingerprint(value['boot']['process_record'])
                and ((prepared is None and source['phase'] in ('active','recovery_required'))
                     or (prepared is not None and source['phase']=='stopped' and tracked['phase']=='stopped'
                         and tracked['successor_source_id']==prepared['boot']['source_id']
                         and prepared['host_restore']['original']==value))
                and source['collector_id']!=self.id and source['feed_id']!=self.feed.id
                and tracked['monitor_id']!=self.tracker.monitor_id
                and tracked['original']['process']==value['boot']['process_record']['process']
                and tracked['original']['process']['boot_id']!=current['daemon']['boot_id']
                and observation['context']['boot_id']==current['daemon']['boot_id'],
                'original host-ended process and collector lineage required')
        cursor=self.pump()
        require(not any(json.loads(row['payload'])['uuid']==value['birth']['uuid']
                        for row in self.journal.db.execute('SELECT payload FROM vm_libvirt_raw_events '
                            'WHERE feed_id=? AND sequence<=?',(self.feed.id,cursor))),
                'unexpected current VM event before explicit host restore')
        return dict(kind=('reconciled-host-cold-boot-v1' if observation['managed_save'] is None else 'reconciled-host-managed-save-v1'),feed_id=self.feed.id,collector_id=self.id,
            epoch_sha256=self.epoch,new_tracker_id=self.tracker.monitor_id,cursor=cursor,
            source_sha256=fingerprint(source),tracker_sha256=fingerprint(tracked),
            observation_sha256=fingerprint(observation),historical_continuity_verified=False)

    def commit_host_restore(self, value, boundary, next_source_id):
        require(self.journal.db.in_transaction and boundary['kind'] in ('reconciled-host-managed-save-v1','reconciled-host-cold-boot-v1')
                and boundary['historical_continuity_verified'] is False
                and boundary['feed_id']==self.feed.id and boundary['collector_id']==self.id
                and boundary['epoch_sha256']==self.epoch and boundary['new_tracker_id']==self.tracker.monitor_id
                and self._feed()['cursor']==boundary['cursor']
                and not any(event['uuid']==value['birth']['uuid']
                            for event in self.feed.read(boundary['cursor'])['events']),
                'original atomic host restore boundary required')
        source=self._stored_source(value['boot']['source_id']);tracked=self.tracker.read(source['id'])
        require(fingerprint(source)==boundary['source_sha256'] and fingerprint(tracked)==boundary['tracker_sha256'],
                'host-ended source changed before restore intent')
        reason='host boot ended; explicit '+('disk-preserving cold boot' if boundary['kind']=='reconciled-host-cold-boot-v1' else 'managed restore')+'; no ordinary guest shutdown or continuous events'
        tracked.update(phase='stopped',reason=reason,successor_source_id=next_source_id,guest_readiness='unknown')
        self.tracker._save(source['id'],tracked)
        source.update(phase='stopped',reason=reason)
        self.journal.db.execute('UPDATE vm_libvirt_boot_sources SET payload=?,fingerprint=? WHERE id=?',
                                (canonical(source),fingerprint(source),source['id']))

    def arm(self, value):
        with self.journal.execution_lock:
            boot=value['boot'];require(boot['phase']=='arming_requested', 'original boot arming checkpoint required')
            require(self.definitions.read(value['birth']['creator_operation_id'])==value, 'original boot intent differs')
            self.definitions._fence(value)
            domain=self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
            require(self.definitions._ack(value,domain)==value['ack'], 'original inactive definition required before event arming')
            cursor=self.pump()
            previous=value.get('boot_history',[])
            floor=0 if not previous else previous[-1]['events']['cursor']
            if previous:
                boundary=previous[-1]['events']
                require(boundary['feed_id']==self.feed.id and boundary['collector_id']==self.id
                        and boundary['epoch_sha256']==self.epoch
                        and previous[-1]['next_source_id']==boot['source_id'],
                        'original restart event boundary differs')
            history=self.journal.db.execute('SELECT payload FROM vm_libvirt_raw_events WHERE feed_id=? AND sequence>? AND sequence<=?',
                                           (self.feed.id,floor,cursor)).fetchall()
            for row in history:
                event=json.loads(row['payload'])
                if event['uuid']==value['birth']['uuid']:
                    require(not previous and event['kind']=='lifecycle' and event['event']==0,
                            'unexpected domain lifecycle before original event arm')
            require(self.definitions._ack(value,domain)==value['ack'], 'original inactive definition changed during event arming')
            source=dict(id=boot['source_id'],collector_id=self.id,feed_id=self.feed.id,epoch_sha256=self.epoch,
                birth=deepcopy(value['birth']),request_fingerprint=value['request_fingerprint'],phase='armed',cursor=cursor,
                initial=dict(started=None,paused=None,resumed=None),reference_sha256=None,process_record_sha256=None,
                tracker_sequence=0,reason='')
            with self.journal.transaction():
                prior=self.journal.db.execute('SELECT id FROM vm_libvirt_boot_sources WHERE domain_uuid=?',
                                             (source['birth']['uuid'],)).fetchall()
                reconciled=any(item['events'].get('kind') in
                    ('reconciled-ordinary-shutdown-v1','reconciled-original-exit-v1',
                     'reconciled-host-managed-save-v1','reconciled-host-cold-boot-v1') for item in previous)
                if reconciled:self.tracker.reconciled_predecessors(source['id'],source['birth'])
                require({row['id'] for row in prior}=={item['boot']['source_id'] for item in previous}
                        and all((self._stored_source(row['id']) if reconciled else self.read(row['id']))['phase']=='stopped' for row in prior)
                        and self.journal.db.execute('SELECT 1 FROM vm_libvirt_boot_sources WHERE id=?',
                            (source['id'],)).fetchone() is None, 'original event arming cannot be repeated')
                self.journal.db.execute('INSERT INTO vm_libvirt_boot_sources VALUES(?,?,?,?)',
                    (source['id'],source['birth']['uuid'],canonical(source),fingerprint(source)))
            return self._armed_ack(source)

    def reobserve_paused(self, value, *, verify_previous_exit):
        """Fresh monitor for an owned paused QEMU; no invented start events."""
        with self.journal.execution_lock:
            boot=value['boot'];old=self._stored_source(boot['source_id'])
            require(boot['phase']=='paused' and boot['activation_ack'] is None
                    and old['phase']=='armed' and 'observation' not in old
                    and old['birth']==value['birth'] and old['request_fingerprint']==value['request_fingerprint']
                    and old['collector_id']!=self.id and old['feed_id']!=self.feed.id
                    and self.journal.db.execute('SELECT 1 FROM vm_event_streams WHERE id=?',(old['id'],)).fetchone() is None,
                    'only an original unactivated paused source can be reobserved')
            require(verify_previous_exit(deepcopy(old)) is True, 'previous collector exit not verified')
            self.definitions._session(value);self.definitions._resources(value);self.definitions._fence(value)
            self.observer(deepcopy(boot['reference']),deepcopy(boot['process_record']))(value['birth'])
            domain=self.definitions.connection.lookupByUUIDString(value['birth']['uuid'])
            incarnation=domain.ID();cursor=self.pump()
            require(domain.state(0)[0]==3 and type(incarnation) is int and 0<=incarnation<2**32-1,
                    'original paused incarnation required')
            rows=self.journal.db.execute('SELECT payload FROM vm_libvirt_raw_events WHERE feed_id=?',
                                         (self.feed.id,)).fetchall()
            require(not any(json.loads(row['payload'])['uuid']==value['birth']['uuid'] for row in rows),
                    'domain changed before paused observation')
            source=deepcopy(old)
            source.update(collector_id=self.id,feed_id=self.feed.id,epoch_sha256=self.epoch,cursor=cursor,
                phase='active',initial=dict(started=None,paused=None,resumed=None),tracker_sequence=0,reason='',
                reference_sha256=fingerprint(boot['reference']),process_record_sha256=fingerprint(boot['process_record']),
                observation=dict(kind='reobserved-paused-vm-v1',historical_continuity_verified=False,
                                 original_boot=deepcopy(boot),original_source=deepcopy(old),domain_id=incarnation,cursor=cursor))
            with self.journal.transaction():
                require(self.definitions.read(value['birth']['creator_operation_id'])==value
                        and self._stored_source(old['id'])==old
                        and verify_previous_exit(deepcopy(old)) is True,
                        'original paused source changed before publication')
                self.observer(deepcopy(boot['reference']),deepcopy(boot['process_record']))(value['birth'])
                require(domain.ID()==incarnation and domain.state(0)[0]==3
                        and not any(e['uuid']==value['birth']['uuid'] for e in self.feed.read(cursor)['events']),
                        'paused incarnation changed during observation')
                candidate=deepcopy(value)
                candidate['boot'].update(phase='monitored_paused',source_ack=self._armed_ack(source),
                    activation_ack=self._active_ack(source),error_type='',recovery_required=False)
                self.definitions._save(value['birth']['creator_operation_id'],candidate)
                self.journal.db.execute('UPDATE vm_libvirt_boot_sources SET payload=?,fingerprint=? WHERE id=?',
                    (canonical(source),fingerprint(source),source['id']))
                self.tracker.begin(source['id'],source['birth'],in_transaction=True)
            return self.definitions.read(value['birth']['creator_operation_id'])

    def activate(self, value):
        with self.journal.execution_lock:
            require(value['boot']['phase']=='activation_requested', 'original activation checkpoint required')
            source=self._drain(value['boot']['source_id']);deadline=self.clock()+self.timeout
            while source['initial']['started'] is None:
                if self.clock()>=deadline:raise Conflict('original boot event not observed before activation deadline')
                self.pause(min(0.01,max(0,deadline-self.clock())))
                source=self._drain(source['id'])
            current=self._definition(source)
            require(current==value and self.definitions.connection.lookupByUUIDString(source['birth']['uuid']).state(0)[0]==creation_state(value),
                    'original VM activation state differs')
            reference=fingerprint(value['boot']['reference']);record=fingerprint(value['boot']['process_record'])
            if source['phase']=='armed':
                source.update(reference_sha256=reference,process_record_sha256=record)
                self._observe_candidate(source,value)
                self._save(source)
                self.tracker.begin(source['id'],source['birth'])
                source['phase']='active';self._save(source)
            require(source['phase']=='active' and source['reference_sha256']==reference
                    and source['process_record_sha256']==record, 'original event activation cannot be replaced')
            self._observe_birth(source['birth'])
            return self._active_ack(source)

    def _observe_candidate(self, source, value):
        require(source['birth']==value['birth'], 'original paused event owner differs')
        return self.observer(deepcopy(value['boot']['reference']),deepcopy(value['boot']['process_record']))(deepcopy(source['birth']))

    def verify(self, ack):
        return self._verify(ack, observe_domain=True)

    def verify_console(self, ack):
        """Drain the original event source for an already pinned serial peer.

        VMConsole separately checks its held original QEMU and socket. Full
        XML/session admission brackets the serial transaction, not each byte.
        """
        return self._verify(ack, observe_domain=False)

    def _verify(self, ack, *, observe_domain):
        # Feed/cursor reduction is shared. The physical observation belongs
        # to this original source, not to the unrelated VDs on the feed.
        source=self._drain(ack['source_id'])
        require(ack in (self._armed_ack(source),self._active_ack(source)), 'original event acknowledgement differs')
        self._definition(source)
        tracked=None
        if source['phase']=='active':
            tracked=self.tracker.read(source['id'])
            require(tracked['monitor_id']==self.tracker.monitor_id and tracked['phase']=='active',
                    'original VM tracker continuity differs')
        else:require(ack==self._armed_ack(source), 'inactive source cannot verify activation')
        if tracked is not None and observe_domain:self._observe_birth(source['birth'])
        # _drain owns shared cursor mutation. These original-source equality
        # checks are readonly; they do not reserve another VM or consume feed
        # events. Physical peer checks and the mutation caller retain their
        # own fresh boundaries, without borrowing a global observation lock.
        require(self.read(source['id'])==source,'original event source changed during observation')
        self._definition(source)
        if tracked is not None:
            require(self.tracker.read(source['id'])==tracked,'original VM tracker changed during observation')
        return True

    def recover_arm(self, value):
        """Read an existing original arm receipt; never register another one."""
        with self.journal.execution_lock:
            require(value['boot']['phase']=='arming_requested', 'original uncertain arming checkpoint required')
            source=self._drain(value['boot']['source_id'])
            require(source['phase']=='armed' and self._definition(source)==value,
                    'original armed source receipt missing or changed')
            domain=self.definitions.connection.lookupByUUIDString(source['birth']['uuid'])
            require(self.definitions._ack(value,domain)==value['ack'], 'original inactive definition differs')
            ack=self._armed_ack(source);self.verify(ack)
            return ack

    def recover_activation(self, value):
        """Only the saved active receipt can resolve an uncertain activation."""
        with self.journal.execution_lock:
            require(value['boot']['phase']=='activation_requested', 'original uncertain activation checkpoint required')
            source=self._drain(value['boot']['source_id'])
            require(source['phase']=='active' and self._definition(source)==value,
                    'original active source receipt missing or changed')
            domain=self.definitions.connection.lookupByUUIDString(source['birth']['uuid'])
            require(domain.state(0)[0]==creation_state(value), 'original VM state differs during event recovery')
            ack=self._active_ack(source);self.verify(ack)
            return ack

    def creation_request(self,value,domain):
        return self.creations.request(value,domain)

    def query_preflight(self,request):
        return self.creations.preflight(request)
