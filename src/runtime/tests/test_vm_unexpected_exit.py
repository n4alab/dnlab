"""Original pidfd crash observation; all SDK, process and disk effects inert."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_shutdown import VMUnexpectedExitDriver, VMStopDriver, stopped_proof
from dnlab_runtime.vm_definition_retirement import StoppedDefinitionRetirement
from test_vm_shutdown import (
    shutdown, pipeline, event_boot, creation, process, observer, boot,
    definition, template, instance,
)
from test_vm_restart import next_process
from test_vm_reconciled_restart import fresh_collector
from dnlab_runtime.vm_running_observation import VMStoppedObservation


@pytest.fixture
def crash(shutdown,monkeypatch):
    e=shutdown
    def policy(value):
        return dict(method='observe-qemu-crash',template_sha256=value['birth']['template_sha256'],
                    policy_sha256='c'*64,explicit=True)
    e.exit_driver=VMUnexpectedExitDriver(e.p.driver,capability=policy)
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    for name in ('shutdownFlags','destroyFlags'):
        monkeypatch.setattr(type(domain),name,lambda *args:pytest.fail('unexpected guest/hypervisor request'),raising=False)
    return e


@pytest.mark.parametrize('reason',[0,1,2,3,4,5,6,8])
def test_observation_never_requests_stop_and_accepts_only_original_crash(crash,reason):
    e=crash;driver=e.exit_driver
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        driver.prepare(e.operation,e.p.events.operation,witness)
        pending=driver.apply(e.operation,witness)
        assert pending['phase']=='requested' and pending['request_ack'] is pending['proof'] is None
        e.finish();e.p.events.state['shutdown_reason']=reason
        if reason==3:
            result=driver.apply(e.operation,witness)
            assert result['phase']=='completed' and result['request_ack'] is None
            assert result['proof']['kind']=='unexpected-qemu-exit-v1'
            assert result['proof']['reason']=='qemu-crash'
            assert result['proof']['guest_shutdown_verified'] is False
            assert result['proof']['guest_flush_verified'] is False
            assert stopped_proof(driver.definitions,e.running)==result['proof']
            assert driver.apply(e.operation)==result
        else:
            with pytest.raises(RuntimeErrorBase,match='did not report QEMU crash'):
                driver.apply(e.operation,witness)
            assert driver.read(e.operation)['phase']=='requested' and driver.read(e.operation)['proof'] is None
    assert e.control['calls']==0 and e.p.events.state['starts']==1 and e.files['creates']==1


def test_crash_receipt_cannot_be_read_as_nos_shutdown_or_explicit_stop(crash):
    e=crash
    with e.process.exit_witness(e.running['birth']) as witness:
        e.exit_driver.prepare(e.operation,e.p.events.operation,witness)
        for driver in (e.driver,VMStopDriver(e.p.driver,capability=e.exit_driver.capability)):
            with pytest.raises(RuntimeErrorBase,match='no fallback'):driver.read(e.operation)
    assert e.control['calls']==0


def test_crash_observation_rejects_replaced_witness_before_progress(crash):
    e=crash
    with e.process.exit_witness(e.running['birth']) as witness:
        original=e.exit_driver.prepare(e.operation,e.p.events.operation,witness)
        reference=deepcopy(witness.reference());reference['id']='f'*32
        with pytest.raises(RuntimeErrorBase,match='original held'):
            e.exit_driver.apply(e.operation,SimpleNamespace(reference=lambda:reference))
        assert e.exit_driver.read(e.operation)['phase']=='prepared'
        assert e.exit_driver.read(e.operation)['witness']==original['witness']
    assert e.control['calls']==0


def test_crash_observation_cannot_contain_a_shutdown_acknowledgement(crash):
    e=crash
    with e.process.exit_witness(e.running['birth']) as witness:
        value=e.exit_driver.prepare(e.operation,e.p.events.operation,witness)
        value['request_ack']={'return_code':0}
        with e.exit_driver.journal.transaction():e.exit_driver._write(value)
        with pytest.raises(RuntimeErrorBase,match='cannot acknowledge'):e.exit_driver.read(e.operation)


def complete_crash(e):
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        e.exit_driver.prepare(e.operation,e.p.events.operation,witness)
        e.finish();e.p.events.state['shutdown_reason']=3
        result=e.exit_driver.apply(e.operation,witness)
    e.p.events.feed.emit(5,2,domain_id=-1)  # STOPPED_CRASHED, not SHUTDOWN.
    return result


def test_only_explicit_restart_can_follow_crash_without_replacing_disk(crash):
    e=crash;operation=e.p.events.operation;driver=e.p.driver
    disk=deepcopy(e.storage.read(operation));taps=deepcopy(e.taps.read(operation))
    result=complete_crash(e)
    assert e.p.events.state['starts']==1
    prepared=driver.prepare_restart(operation,'9'*32)
    assert prepared['boot_history'][-1]['shutdown']==result['proof']
    assert prepared['boot_history'][-1]['shutdown']['guest_shutdown_verified'] is False
    next_process(e);running=driver.apply(operation)
    assert running['boot']['phase']=='running' and running['boot_history']==prepared['boot_history']
    assert e.storage.read(operation)==disk and e.taps.read(operation)==taps and e.files['creates']==1
    assert e.p.events.state['starts']==2


def test_retirement_keeps_crash_receipt_without_claiming_guest_shutdown(crash):
    e=crash;result=complete_crash(e);definitions=e.driver.definitions
    domain=e.p.events.state['domains'][e.running['birth']['uuid']]
    domain.autostart=lambda:0;domain.hasManagedSaveImage=lambda flags:0
    domain.snapshotNum=lambda flags:0;domain.checkpointCount=lambda:0
    def undefine(flags):
        assert flags==0;e.p.events.state['domains'].pop(e.running['birth']['uuid']);return 0
    domain.undefineFlags=undefine
    def preflight(value):
        return dict(definition_sha256=value.get('retirement',{}).get('definition_sha256',fingerprint(value)),
            session_sha256=value['session_sha256'],never_started=False,
            shutdown_sha256=fingerprint(result),writers_absent=True,resources_unchanged=True)
    retirement=StoppedDefinitionRetirement(definitions,preflight=preflight)
    retirement.prepare('retire-crashed',e.p.events.operation);retired=retirement.apply('retire-crashed')
    assert retired['phase']=='retired' and retired['shutdown']==result
    assert retired['shutdown']['proof']['guest_shutdown_verified'] is False
    assert e.storage.observe(e.p.events.operation)['phase']=='ready' and e.files['creates']==1


def test_stopped_crash_can_restart_after_collector_loss_without_running_claims(crash,monkeypatch):
    e=crash;result=complete_crash(e)
    disk=deepcopy(e.storage.read(e.p.events.operation))
    observation=VMStoppedObservation(e.p.driver.definitions,e.running)
    assert observation.interval['kind']=='reobserved-stopped-vm-v1'
    assert not hasattr(observation,'_instance') and not hasattr(observation,'observer')
    driver,source=fresh_collector(e,monkeypatch)
    prepared=driver.prepare_restart(e.p.events.operation,'8'*32,observation=observation)
    boundary=prepared['boot_history'][-1]
    assert boundary['shutdown']==result['proof']
    assert boundary['events']['kind']=='reconciled-original-exit-v1'
    assert boundary['events']['historical_continuity_verified'] is False
    assert e.p.events.state['starts']==1
    running=driver.apply(e.p.events.operation)
    assert running['boot']['phase']=='running' and e.p.events.state['starts']==2
    assert e.storage.read(e.p.events.operation)==disk and e.files['creates']==1


def test_stopped_observation_requires_completed_original_exit(crash):
    e=crash
    with pytest.raises(RuntimeErrorBase):VMStoppedObservation(e.p.driver.definitions,e.running)
    assert e.p.events.state['starts']==1 and e.control['calls']==0


@pytest.mark.parametrize('change',['domain','proof','interval'])
def test_stopped_observation_rejects_changes_before_restart(crash,monkeypatch,change):
    e=crash;complete_crash(e)
    observation=VMStoppedObservation(e.p.driver.definitions,e.running)
    driver,_=fresh_collector(e,monkeypatch)
    before=driver.definitions.read(e.p.events.operation)
    if change=='domain':
        e.p.events.state['domains'][e.running['birth']['uuid']].active=1
    elif change=='proof':observation.exit_proof['guest_shutdown_verified']=True
    else:observation.interval['historical_continuity_verified']=True
    with pytest.raises(RuntimeErrorBase):
        driver.prepare_restart(e.p.events.operation,'8'*32,observation=observation)
    assert driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==1 and e.files['creates']==1
