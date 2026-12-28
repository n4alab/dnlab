"""Full boot/creation/proc/storage pipeline, with inert host and SDK effects."""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import select
import sys
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.backend_reservations import available
from dnlab_runtime.inspection import cleanup_inventory
from dnlab_runtime.vm_shutdown import VMShutdownDriver, stopped_proof
from dnlab_runtime.vm_writer_census import SessionWriterCensus, UNITS
from test_vm_creation_event_binding import pipeline, event_boot, creation, process, observer, boot, definition, template, instance
from test_vm_storage import make_storage
from test_vm_taps import taps as taps_fixture
from test_vm_boot import boot as boot_fixture


@pytest.fixture
def boot(definition,monkeypatch):
    taps=taps_fixture.__wrapped__(definition)
    taps[0].apply(taps[1]['id'])
    value=boot_fixture.__wrapped__(definition,monkeypatch)
    value[0].definitions._synthetic_taps=taps
    return value


@pytest.fixture
def shutdown(pipeline,template,monkeypatch):
    p=pipeline;e=p.events;definitions=p.driver.definitions
    storage,_,files,_,_=make_storage(definitions,e.original['birth'],template);storage.apply(e.operation)
    record=deepcopy(p.kernel.record);record['gid']=1001
    session=definitions.session.profile
    services={unit:dict(pid=i,start_ticks=i+100,boot_id=definitions.session.proof()['daemon']['boot_id'],
        namespaces=deepcopy(record['namespaces']),pidfd_alive=True,uids=[session['uid']]*4,
        gids=[session['gid']]*4,groups=[],executable_sha256='e'*64,argv=['synthetic'],environment={})
        for i,unit in enumerate(UNITS,10)}
    control=dict(calls=0,auto_exit=True,lost_ack=False,witness=None,after_effect=None,extra=[],qualified=True)
    def inventory():
        rows=[{key:value[key] for key in ('pid','uids','gids','groups')} for value in services.values()]
        domain = e.state['domains'].get(e.original['birth']['uuid'])
        if domain is not None and domain.isActive():
            rows.append(dict(pid=record['process']['pid'],uids=[record['uid']]*4,gids=[record['gid']]*4,groups=[]))
        return deepcopy(rows+control['extra'])
    storage.writers=SessionWriterCensus(definitions,inventory=inventory,services=services,
        observe_services=lambda:deepcopy(services),observer=p.driver.observer)
    taps,_,tapstate,_,_,_,_=definitions._synthetic_taps
    taps.writers=storage.writers;host=taps.preflight
    def host_preflight(value):
        result=host(value);result['guest_writers_absent']=not bool(storage.writers(value));return result
    taps.preflight=host_preflight
    original=definitions.preflight
    def resources(value):
        storage.observe(e.operation);taps.observe(e.operation)
        return original(value)
    definitions.preflight=resources
    running=p.driver.apply(e.operation)
    def capability(value):
        return dict(method='acpi',template_sha256=value['birth']['template_sha256'],
                    qualification_sha256='a'*64,qualified=control['qualified'])
    driver=VMShutdownDriver(p.driver,capability=capability);operation='d'*32
    domain=e.state['domains'][running['birth']['uuid']]
    e.state['shutdown_reason']=0
    monkeypatch.setattr(type(domain),'state',lambda self,flags:(e.state['cpu'],e.state['shutdown_reason']))
    def finish():
        domain.active=0;e.state.update(cpu=5,shutdown_reason=1)
        p.kernel.state['events']=[(control['witness']._fd,select.POLLIN|select.POLLHUP)]
    def request(self,flags):
        assert flags==1 and driver.read(operation)['phase']=='requested'
        assert driver.read(operation)['proof'] is None
        control['calls']+=1
        if control['auto_exit']:finish()
        if control['after_effect']:control['after_effect']()
        if control['lost_ack']:raise OSError('lost ACPI reply')
        return 0
    monkeypatch.setattr(type(domain),'shutdownFlags',request,raising=False)
    return SimpleNamespace(driver=driver,operation=operation,p=p,running=running,storage=storage,
        files=files,taps=taps,tapstate=tapstate,control=control,finish=finish,process=p.driver._observer(running).process)


def test_shutdown_admits_resources_at_exit_publication_not_each_live_check(shutdown,monkeypatch):
    e=shutdown;definitions=e.driver.definitions;original=definitions.preflight;calls=[]
    def resources(value):
        assert e.driver.read(e.operation)['phase']=='completed'
        calls.append(True)
        return original(value)
    monkeypatch.setattr(definitions,'preflight',resources)
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        e.driver.prepare(e.operation,e.p.events.operation,witness)
        assert calls==[]
        assert e.driver.apply(e.operation,witness)['phase']=='completed'
        assert calls==[True] and e.control['calls']==1


def test_shutdown_publishes_original_exit_before_writer_absence_is_accepted(shutdown):
    e=shutdown
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        prepared=e.driver.prepare(e.operation,e.p.events.operation,witness)
        assert prepared['phase']=='prepared' and e.control['calls']==0
        result=e.driver.apply(e.operation,witness)
        assert result['phase']=='completed' and result['proof']['exit']['reference']==prepared['witness']
        assert e.storage.observe(e.p.events.operation)['phase']=='ready'
        assert e.storage.writers(e.storage.read(e.p.events.operation))==[]
        assert e.taps.observe(e.p.events.operation)['phase']=='retained'
    descriptors=len(e.p.kernel.state['fds'])
    assert e.driver.apply(e.operation)==result
    assert len(e.p.kernel.state['fds'])==descriptors and e.control['calls']==1
    assert e.files['creates']==1 and e.p.events.state['starts']==e.p.events.state['resumes']==1
    assert e.p.driver.definitions.read(e.p.events.operation)==e.running


def reobserved_running(e,monkeypatch):
    from xml.etree import ElementTree as ET
    from dnlab_runtime.manifest import fingerprint
    from dnlab_runtime.vm_running_observation import VMRunningObservation
    names=[nic.find('target').get('dev') for nic in ET.fromstring(e.running['xml']).findall('devices/interface')]
    interval=dict(kind='reobserved-running-vm-v1',original_sha256=fingerprint(e.running),
        taps=[dict(kind='reobserved-acquired-tap-v1',name=name,historical_continuity_verified=False)
              for name in names],historical_continuity_verified=False)
    state=dict(current=True,reads=0,old_collector_reads=0)
    def verify(value):
        state['reads']+=1
        if not state['current']:raise RuntimeError('new retained TAP interval lost')
        assert value==interval
        return fingerprint(value)
    def lost(*args):
        state['old_collector_reads']+=1
        raise RuntimeError('historical collector unavailable')
    monkeypatch.setattr(e.p.driver.source,'verify',lost)
    view=VMRunningObservation(e.p.driver.definitions,e.running,interval=interval,
        verify_interval=verify,observer=e.p.driver.observer)
    return view,state


def test_owned_running_vm_can_shut_down_without_recreating_lost_collector(shutdown,monkeypatch):
    e=shutdown;view,state=reobserved_running(e,monkeypatch)
    driver=VMShutdownDriver(view,capability=e.driver.capability)
    assert not any(hasattr(view,name) for name in ('apply','prepare','prepare_restart','recover_creation'))
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        driver.prepare(e.operation,e.p.events.operation,witness)
        result=driver.apply(e.operation,witness)
    assert result['phase']=='completed' and result['proof']['reason']=='guest-shutdown'
    assert state['old_collector_reads']==0 and state['reads']>0
    assert driver.definitions.read(e.p.events.operation)==e.running
    assert e.control['calls']==1


def test_reobserved_running_vm_refuses_new_interval_loss_before_guest_action(shutdown,monkeypatch):
    e=shutdown;view,state=reobserved_running(e,monkeypatch)
    driver=VMShutdownDriver(view,capability=e.driver.capability)
    state['current']=False
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        with pytest.raises(RuntimeError,match='interval lost'):
            driver.prepare(e.operation,e.p.events.operation,witness)
    assert e.control['calls']==0 and state['old_collector_reads']==0
    assert driver.journal.db.execute('SELECT count(*) FROM vm_shutdown_intents').fetchone()[0]==0
    assert driver.definitions.read(e.p.events.operation)==e.running


@pytest.mark.parametrize('delivery',['complete','buffered','drained','slow-drained','timed-out','lost-reply','short','hypervisor-exit'])
def test_openwrt_serial_poweroff_uses_original_guest_exit_without_resend(shutdown,delivery,monkeypatch):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
    from openwrt_vm_probe import OpenWrtSerialShutdown
    e=shutdown;sent=[];serial=dict(open=False,queued=False,consumed_while_open=False)
    elapsed=[0.0];records=[]
    if delivery in ('slow-drained','timed-out'):
        import openwrt_vm_probe
        monkeypatch.setattr(openwrt_vm_probe,'time',SimpleNamespace(
            monotonic=lambda:elapsed[0],sleep=lambda seconds:None))
    class Stream:
        def send(self,data):
            assert data==b'\n';return len(data)
        def recv(self,size):
            assert size==65536;return b'root@OpenWrt:/# '
        def send_final(self,data):
            assert data==b'\nsync && /sbin/poweroff\n'
            assert driver.read(e.operation)['phase']=='requested'
            sent.append(data)
            if delivery=='short':return len(data)-1
            if delivery in ('buffered','drained','slow-drained','timed-out'):
                serial['queued']=True;return len(data)
            e.finish()
            if delivery=='hypervisor-exit':e.p.events.state['shutdown_reason']=2
            if delivery=='lost-reply':raise OSError('console closed after delivery')
            return len(data)
        def recv_after_final(self,size):
            assert size==65536 and serial['open'] and len(sent)==1
            if delivery=='timed-out':
                elapsed[0]=91
                raise TimeoutError('no exit yet')
            if delivery in ('drained','slow-drained'):
                if delivery=='slow-drained' and elapsed[0]==0:
                    elapsed[0]=31
                    raise TimeoutError('guest services still stopping')
                e.finish();serial['consumed_while_open']=True;serial['queued']=False
                return b'procd: shutdown complete\r\n'
            return b''
    @contextmanager
    def connect(*,timeout,exit_witness):
        assert timeout==.1 and exit_witness is e.control['witness']
        serial['open']=True
        try:yield Stream()
        finally:serial['open']=False
    console=SimpleNamespace(boot=e.p.driver,operation=e.p.events.operation,connect=connect)
    driver=OpenWrtSerialShutdown(e.p.driver,console=console,record=records.append,capability=lambda value:dict(
        method='openwrt-serial-poweroff',template_sha256=value['birth']['template_sha256'],
        policy_sha256='a'*64,explicit=True))
    with e.process.exit_witness(e.running['birth']) as witness:
        original_exited=witness.exited
        def exited():
            if delivery=='buffered' and serial['queued'] and serial['open']:
                e.finish();serial['consumed_while_open']=True;serial['queued']=False
            return original_exited()
        witness.exited=exited
        e.control['witness']=witness;driver.prepare(e.operation,e.p.events.operation,witness)
        if delivery=='hypervisor-exit':
            with pytest.raises(RuntimeErrorBase,match='ordinary guest shutdown'):
                driver.apply(e.operation,witness)
            assert driver.read(e.operation)['phase']=='requested'
            assert len(sent)==1 and e.control['calls']==0
            return
        if delivery in ('complete','buffered','drained','slow-drained'):result=driver.apply(e.operation,witness)
        else:
            with pytest.raises((OSError,RuntimeErrorBase)):driver.apply(e.operation,witness)
            assert driver.read(e.operation)['phase']=='requested'
            if delivery in ('short','timed-out'):
                assert driver.apply(e.operation,witness)['phase']=='requested'
                e.finish()
            result=driver.apply(e.operation,witness)
        assert result['phase']=='completed' and result['proof']['reason']=='guest-shutdown'
        if delivery in ('buffered','drained','slow-drained'):assert serial['consumed_while_open']
        if delivery in ('drained','slow-drained'):
            assert records[-1]['console']=='procd: shutdown complete\r\n'
            assert bytes.fromhex(records[-1]['raw_hex'])==b'procd: shutdown complete\r\n'
        if delivery=='slow-drained':assert records[-1]['seconds']==31
        assert result['proof']['kind']=='ordinary-qemu-shutdown-v1'
        assert stopped_proof(driver.definitions,e.running)==result['proof']
        assert driver.apply(e.operation)==result
    assert len(sent)==1 and e.control['calls']==0
    assert e.storage.observe(e.p.events.operation)['phase']=='ready'
    assert e.files['creates']==1


def test_requested_shutdown_only_observes_and_never_resends(shutdown):
    e=shutdown;e.control['auto_exit']=False
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness;e.driver.prepare(e.operation,e.p.events.operation,witness)
        assert e.driver.apply(e.operation,witness)['phase']=='requested'
        assert e.driver.apply(e.operation,witness)['phase']=='requested'
        assert e.control['calls']==1
        e.finish()
        assert e.driver.apply(e.operation,witness)['phase']=='completed' and e.control['calls']==1


def test_lost_reply_recovers_original_exit_without_second_acpi(shutdown):
    e=shutdown;e.control['lost_ack']=True
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness;e.driver.prepare(e.operation,e.p.events.operation,witness)
        with pytest.raises(OSError,match='lost ACPI'):e.driver.apply(e.operation,witness)
        assert e.driver.read(e.operation)['phase']=='requested' and e.driver.read(e.operation)['request_ack'] is None
        result=e.driver.apply(e.operation,witness)
        assert result['phase']=='completed' and result['request_ack'] is None and e.control['calls']==1


@pytest.mark.parametrize('fault',['overlay','writer','tap'])
def test_conflict_rolls_back_exit_publication_and_preserves_resources(shutdown,fault):
    e=shutdown;path=next(iter(e.files['files']));original=deepcopy(e.files['files'][path])
    tapname=next(iter(e.tapstate['proofs']));tap=deepcopy(e.tapstate['proofs'][tapname])
    def change():
        if fault=='overlay':e.files['files'][path]['identity']['inode']+=1
        elif fault=='writer':e.control['extra']=[dict(pid=60000,uids=[1001]*4,gids=[1001]*4,groups=[])]
        else:e.tapstate['proofs'][tapname]['worker_reference_sha256']='e'*64
    e.control['after_effect']=change
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness;e.driver.prepare(e.operation,e.p.events.operation,witness)
        with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation,witness)
        assert e.driver.read(e.operation)['phase']=='requested' and e.driver.read(e.operation)['proof'] is None
        assert e.control['calls']==1 and e.files['creates']==1
        e.files['files'][path]=original;e.control['extra']=[];e.tapstate['proofs'][tapname]=tap
        assert e.driver.apply(e.operation,witness)['phase']=='completed'
        assert e.control['calls']==1


def test_unqualified_template_is_rejected_without_request(shutdown):
    e=shutdown;e.control['qualified']=False
    with e.process.exit_witness(e.running['birth']) as witness:
        with pytest.raises(RuntimeErrorBase,match='qualified original template'):
            e.driver.prepare(e.operation,e.p.events.operation,witness)
    assert e.control['calls']==0
    assert e.driver.journal.db.execute('SELECT count(*) FROM vm_shutdown_intents').fetchone()[0]==0


def test_pending_shutdown_cannot_replace_its_original_pidfd_lease(shutdown):
    e=shutdown;e.control['auto_exit']=False
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness;e.driver.prepare(e.operation,e.p.events.operation,witness)
        e.driver.apply(e.operation,witness)
        with e.process.exit_witness(e.running['birth']) as other:
            with pytest.raises(RuntimeErrorBase,match='no reacquisition'):e.driver.apply(e.operation,other)
        assert e.control['calls']==1
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['phase']=='requested'


def test_second_shutdown_request_cannot_take_over_original_boot(shutdown):
    e=shutdown
    with e.process.exit_witness(e.running['birth']) as witness:
        original=e.driver.prepare(e.operation,e.p.events.operation,witness)
        with pytest.raises(RuntimeErrorBase,match='no replacement'):
            e.driver.prepare('e'*32,e.p.events.operation,witness)
        with pytest.raises(RuntimeErrorBase,match='another VM'):
            e.driver.prepare(e.operation,'e'*32,witness)
    assert e.driver.read(e.operation)==original and e.control['calls']==0


@pytest.mark.parametrize('qualified',[False,1])
def test_qualification_change_before_request_keeps_original_intent(shutdown,qualified):
    e=shutdown
    with e.process.exit_witness(e.running['birth']) as witness:
        e.driver.prepare(e.operation,e.p.events.operation,witness)
        e.control['qualified']=qualified
        with pytest.raises(RuntimeErrorBase,match='qualification changed'):e.driver.apply(e.operation,witness)
    assert e.driver.read(e.operation)['phase']=='prepared' and e.control['calls']==0


def test_ack_persistence_failure_retains_primary_error_and_original_exit(shutdown,monkeypatch):
    e=shutdown;write=e.driver._write
    def fail(value):
        if value['request_ack'] is not None:raise OSError('ACK persistence failed')
        if value['error_type']:raise RuntimeError('diagnostic persistence failed')
        return write(value)
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness;e.driver.prepare(e.operation,e.p.events.operation,witness)
        monkeypatch.setattr(e.driver,'_write',fail)
        with pytest.raises(OSError,match='ACK persistence failed') as caught:e.driver.apply(e.operation,witness)
        assert any('diagnostic persistence failed' in note for note in caught.value.__notes__)
        assert e.driver.read(e.operation)['phase']=='requested' and e.driver.read(e.operation)['request_ack'] is None
        monkeypatch.setattr(e.driver,'_write',write)
        assert e.driver.apply(e.operation,witness)['phase']=='completed' and e.control['calls']==1


def test_shutdown_authority_survives_missing_child_metadata(shutdown):
    e=shutdown;journal=e.driver.journal;birth=e.running['birth']
    with e.process.exit_witness(birth) as witness:
        value=e.driver.prepare(e.operation,e.p.events.operation,witness)
        # Synthetic corruption: the durable parent must independently prevent
        # a container takeover or metadata cleanup, even without child rows.
        tables=[row[0] for row in journal.db.execute("SELECT name FROM sqlite_master WHERE type='table'")
                if row[0].startswith('vm_') and row[0]!='vm_shutdown_intents']
        with journal.transaction():
            for table in tables:journal.db.execute('DROP TABLE '+table)
            journal.db.execute('DELETE FROM resources')
        with pytest.raises(RuntimeErrorBase):available(journal,birth['lab_id'],birth['node_id'],'docker')
        assert cleanup_inventory(journal,birth['lab_id'])['blocked']==['vm_shutdown_intents']
        assert e.driver.read(e.operation)==value and e.control['calls']==0


@pytest.fixture
def administrative_shutdown(shutdown,monkeypatch):
    e=shutdown;control=dict(calls=0,lost_reply=False)
    class SerialDriver(VMShutdownDriver):
        METHOD='openwrt-serial-poweroff'
        def _request_with_witness(self,domain,witness):
            control['calls']+=1
            if control['calls']>1:
                e.finish()
                if control['lost_reply']:raise OSError('administrative response lost')
            return 0
    def capability(value):
        return dict(method='openwrt-serial-poweroff',template_sha256=value['birth']['template_sha256'],
                    policy_sha256='a'*64,explicit=True)
    first=SerialDriver(e.p.driver,capability=capability)
    with e.process.exit_witness(e.running['birth']) as old_witness:
        e.control['witness']=old_witness
        first.prepare(e.operation,e.p.events.operation,old_witness)
        prior=first.apply(e.operation,old_witness)
        assert prior['phase']=='requested' and prior['request_ack']=={'return_code':0}
    view,interval=reobserved_running(e,monkeypatch)
    driver=SerialDriver(view,capability=capability)
    return SimpleNamespace(e=e,driver=driver,control=control,prior=deepcopy(prior),
                           interval=interval,recovery_id='b'*32)


@pytest.mark.parametrize('lost_reply',[False,True])
def test_administrative_serial_request_preserves_predecessor_and_is_not_replayed(administrative_shutdown,lost_reply):
    a=administrative_shutdown;e=a.e;driver=a.driver;a.control['lost_reply']=lost_reply
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        value=driver.prepare_administrative_recovery(e.operation,a.recovery_id,witness,explicit=True)
        assert value['administrative_recovery']['prior']==a.prior and value['witness']==a.prior['witness']
        assert value['administrative_recovery']['witness']==witness.reference()
        assert driver.apply(e.operation,witness)['phase']=='requested' and a.control['calls']==1
        if lost_reply:
            with pytest.raises(OSError,match='response lost'):
                driver.apply_administrative_recovery(e.operation,a.recovery_id,witness)
            assert driver.read(e.operation)['administrative_recovery']['phase']=='requested'
            result=driver.apply(e.operation,witness)  # Observation only, including after a lost response.
        else:result=driver.apply_administrative_recovery(e.operation,a.recovery_id,witness)
        assert result['phase']=='completed' and result['administrative_recovery']['phase']=='completed'
        assert result['administrative_recovery']['prior']==a.prior and result['witness']==a.prior['witness']
        assert result['proof']['exit']['reference']==witness.reference()!=a.prior['witness']
        assert driver.apply_administrative_recovery(e.operation,a.recovery_id,witness)==result
        assert a.control['calls']==2 and a.interval['old_collector_reads']==0
    assert driver.apply(e.operation)==result and a.control['calls']==2


@pytest.mark.parametrize('fault',['not-explicit','foreign-witness','interval-before-release','interval-after-checkpoint'])
def test_administrative_serial_conflicts_never_issue_a_new_command(administrative_shutdown,monkeypatch,fault):
    a=administrative_shutdown;e=a.e;driver=a.driver
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        if fault=='not-explicit':
            with pytest.raises(RuntimeErrorBase,match='explicit'):
                driver.prepare_administrative_recovery(e.operation,a.recovery_id,witness)
            assert driver.read(e.operation)==a.prior
        elif fault=='foreign-witness':
            reference=witness.reference;foreign=deepcopy(reference());foreign['birth']['generation']+=1
            monkeypatch.setattr(witness,'reference',lambda:deepcopy(foreign))
            with pytest.raises(RuntimeErrorBase,match='witness'):
                driver.prepare_administrative_recovery(e.operation,a.recovery_id,witness,explicit=True)
            assert driver.read(e.operation)==a.prior
        else:
            driver.prepare_administrative_recovery(e.operation,a.recovery_id,witness,explicit=True)
            if fault=='interval-before-release':a.interval['current']=False
            else:
                write=driver._write
                def changed(value):
                    result=write(value)
                    if value.get('administrative_recovery',{}).get('phase')=='requested':a.interval['current']=False
                    return result
                monkeypatch.setattr(driver,'_write',changed)
            with pytest.raises(RuntimeError,match='interval lost'):
                driver.apply_administrative_recovery(e.operation,a.recovery_id,witness)
            assert driver.read(e.operation)['administrative_recovery']['prior']==a.prior
        assert a.control['calls']==1 and e.p.events.state['starts']==e.p.events.state['resumes']==1


def test_administrative_recovery_rejects_rewritten_historical_witness(administrative_shutdown):
    from dnlab_runtime.manifest import fingerprint
    a=administrative_shutdown;e=a.e;driver=a.driver
    with e.process.exit_witness(e.running['birth']) as witness:
        value=driver.prepare_administrative_recovery(e.operation,a.recovery_id,witness,explicit=True)
        value['administrative_recovery']['prior']['witness']['id']='c'*32
        value['administrative_recovery']['prior_sha256']=fingerprint(value['administrative_recovery']['prior'])
        with driver.journal.transaction():driver._write(value)
        with pytest.raises(RuntimeErrorBase,match='predecessor changed'):driver.read(e.operation)
    assert a.control['calls']==1
