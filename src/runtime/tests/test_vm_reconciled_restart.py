"""Same-domain restart after a proven exit and explicit collector gap.

Controllers, journal, QMP binding and proc-file correlation are real; SDK,
kernel process files and guest shutdown effects are synthetic.
"""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.libvirt_boot_events import LibvirtBootEvents
from dnlab_runtime.libvirt_cpu_query import PausedCPUQuery
from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.vm_boot import VMBootDriver
from dnlab_runtime.vm_qemu_creation import VMQEMUCreation
from dnlab_runtime.vm_shutdown import VMShutdownDriver
from test_vm_shutdown import (
    shutdown, pipeline, event_boot, creation, process, observer, boot, definition,
    template, instance, reobserved_running,
)


@pytest.mark.parametrize('lost_interval',[False,True])
def test_explicit_stop_uses_current_interval_without_reviving_old_monitor(shutdown,monkeypatch,lost_interval):
    from dnlab_runtime.vm_shutdown import VMStopDriver
    e=shutdown;view,state=reobserved_running(e,monkeypatch);calls=[]
    def policy(value):
        return dict(method='libvirt-sigterm',template_sha256=value['birth']['template_sha256'],
                    policy_sha256='b'*64,explicit=True)
    driver=VMStopDriver(view,capability=policy)
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    def request(self,flags):
        assert flags==1 and driver.read(e.operation)['phase']=='requested'
        calls.append(flags);e.finish();e.p.events.state['shutdown_reason']=2;return 0
    monkeypatch.setattr(type(domain),'destroyFlags',request,raising=False)
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        driver.prepare(e.operation,e.p.events.operation,witness)
        state['current']=not lost_interval
        if lost_interval:
            with pytest.raises(RuntimeError,match='interval lost'):driver.apply(e.operation,witness)
            assert calls==[]
        else:
            result=driver.apply(e.operation,witness)
            assert result['phase']=='completed' and result['proof']['guest_shutdown_verified'] is False
            assert driver.apply(e.operation)['phase']=='completed' and calls==[1]
    assert state['old_collector_reads']==0


def fresh_collector(e,monkeypatch):
    p=e.p;old=p.events;definitions=p.driver.definitions
    feed=type(old.feed)();feed.id='b'*32;feed.queue=[];feed.sequence=0;feed.acknowledged=0
    runtime=SimpleNamespace(journal=definitions.journal,check=lambda:dict(id='new-runtime'))
    source=LibvirtBootEvents(definitions,feed,runtime=runtime,observer=p.driver.observer,
        clock=lambda:old.control['clock'],pause=lambda n:old.control.update(clock=old.control['clock']+n),timeout=.03)
    connection=definitions.connection;connection._event_feed=feed
    queries=PausedCPUQuery(definitions.journal,connection,runtime,p.extension,preflight=source.query_preflight)
    prior=p.capture
    capture=VMQEMUCreation(definitions,queries,runtime,request_for=source.creation_request,
        policy_for=prior.policy_for,correlator=prior.correlator,process_factory=prior.process_factory)
    driver=VMBootDriver(definitions,source=source,capture_started=capture,observer=p.driver.observer)
    domain=old.state['domains'][e.running['birth']['uuid']]
    old.state['tracker']=source.tracker
    def start(self,flags):
        assert flags==1 and driver.definitions.read(old.operation)['boot']['phase']=='start_requested'
        old.state['starts']+=1;self.active=1;old.state['cpu']=3
        old.control['domain_id']+=1
        stat=p.kernel.leader/'stat';stat.write_bytes(stat.read_bytes().replace(b'5678',b'5679'))
        p.kernel.state['events']=[]
        feed.emit(2,0);feed.emit(3,0)
        return 0
    def resume(self):
        assert driver.definitions.read(old.operation)['boot']['phase']=='resume_requested'
        old.state['resumes']+=1;old.state['cpu']=1;feed.emit(4,0);return 0
    monkeypatch.setattr(type(domain),'createWithFlags',start)
    monkeypatch.setattr(type(domain),'resume',resume)
    return driver,source


def ordinary_exit(e,view):
    shutdown=VMShutdownDriver(view,capability=e.driver.capability)
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        shutdown.prepare(e.operation,e.p.events.operation,witness)
        assert shutdown.apply(e.operation,witness)['phase']=='completed'


def test_explicit_reconciliation_restarts_same_domain_and_keeps_old_monitor_identity(shutdown,monkeypatch):
    e=shutdown;view,_=reobserved_running(e,monkeypatch)
    ordinary_exit(e,view)
    old_source=e.p.events.source._stored_source(e.running['boot']['source_id'])
    old_tracker=e.p.events.source.tracker.read(old_source['id'])
    old_storage=deepcopy(e.storage.read(e.p.events.operation))
    driver,source=fresh_collector(e,monkeypatch)
    prepared=driver.prepare_restart(e.p.events.operation,'f'*32,observation=view)
    entry=prepared['boot_history'][-1]
    assert entry['events']['historical_continuity_verified'] is False
    assert source._stored_source(old_source['id'])['collector_id']==old_source['collector_id']
    assert source._stored_source(old_source['id'])['cursor']==old_source['cursor']
    assert source.tracker.read(old_source['id'])['monitor_id']==old_tracker['monitor_id']
    assert e.p.events.state['starts']==e.p.events.state['resumes']==1
    result=driver.apply(e.p.events.operation)
    assert result['birth']==e.running['birth'] and result['ack']==e.running['ack']
    assert result['boot']['phase']=='running' and result['boot']['process_record']['process']['start_ticks']==5679
    assert result['boot']['source_id']!=e.running['boot']['source_id']
    assert source.tracker.read(result['boot']['source_id'])['monitor_id']==source.tracker.monitor_id
    assert e.storage.read(e.p.events.operation)==old_storage and e.files['creates']==1
    assert e.p.events.state['starts']==e.p.events.state['resumes']==2
    assert driver.prepare_restart(e.p.events.operation,'f'*32,observation=view)==result
    assert e.p.events.state['starts']==2


def test_fresh_collector_does_not_authorize_restart_without_ordinary_exit(shutdown,monkeypatch):
    e=shutdown;view,_=reobserved_running(e,monkeypatch);driver,_=fresh_collector(e,monkeypatch)
    before=driver.definitions.read(e.p.events.operation)
    with pytest.raises(RuntimeErrorBase,match='verified shutdown'):
        driver.prepare_restart(e.p.events.operation,'f'*32,observation=view)
    assert driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==e.p.events.state['resumes']==1


def test_lost_new_tap_interval_refuses_reconciled_restart_before_commit(shutdown,monkeypatch):
    e=shutdown;view,state=reobserved_running(e,monkeypatch);ordinary_exit(e,view)
    driver,_=fresh_collector(e,monkeypatch);state['current']=False
    before=driver.definitions.read(e.p.events.operation)
    with pytest.raises(RuntimeError,match='interval lost'):
        driver.prepare_restart(e.p.events.operation,'f'*32,observation=view)
    assert driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==e.p.events.state['resumes']==1
