"""Same-domain restart through real controllers and inert SDK/kernel/storage."""
from contextlib import contextmanager
from copy import deepcopy

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from test_vm_shutdown import (
    shutdown, pipeline, event_boot, creation, process, observer, boot,
    definition, template, instance,
)

REQUEST='9'*32


def stop_original(e, *, event=True):
    with e.process.exit_witness(e.running['birth']) as witness:
        e.control['witness']=witness
        e.driver.prepare(e.operation,e.p.events.operation,witness)
        result=e.driver.apply(e.operation,witness)
        assert result['phase']=='completed'
    if event:e.p.events.feed.emit(5,0,domain_id=-1)
    return result


def next_process(e):
    e.p.kernel.state['events']=[]
    path=e.p.kernel.leader/'stat';raw=path.read_bytes()
    assert b'5678' in raw;path.write_bytes(raw.replace(b'5678',b'5679'))
    e.p.events.control['domain_id']=23


def test_shutdown_restart_reuses_domain_disks_taps_and_preserves_history(shutdown):
    e=shutdown;driver=e.p.driver;operation=e.p.events.operation
    original=deepcopy(e.running);disk=deepcopy(e.storage.read(operation))
    taps=deepcopy(e.taps.read(operation));files=deepcopy(e.files['files'])
    stopped=stop_original(e)
    prepared=driver.prepare_restart(operation,REQUEST)
    assert prepared['boot']['phase']=='prepared' and prepared['birth']==original['birth']
    history=prepared['boot_history'];assert len(history)==1
    assert history[0]['boot']==original['boot'] and history[0]['shutdown']==stopped['proof']
    assert history[0]['next_source_id']==prepared['boot']['source_id']!=original['boot']['source_id']
    assert e.p.events.source.tracker.read(original['boot']['source_id'])['phase']=='stopped'
    assert driver.prepare_restart(operation,REQUEST)==prepared
    next_process(e)
    running=driver.apply(operation)
    assert running['boot']['phase']=='running' and running['boot_history']==history
    assert running['boot']['process_record']['process']['start_ticks']==5679
    assert running['birth']==original['birth'] and running['xml']==original['xml']
    assert e.storage.read(operation)==disk and e.taps.read(operation)==taps
    assert e.files['files']==files and e.files['creates']==1
    assert len(e.p.events.state['domains'])==1
    assert e.p.events.state['starts']==e.p.events.state['resumes']==2
    assert e.p.control==dict(queries=2,correlations=2)
    assert driver.prepare_restart(operation,REQUEST)==running
    assert driver.apply(operation)==running
    for table in ('vm_event_streams','vm_libvirt_boot_sources','vm_libvirt_creation_events',
                  'vm_qemu_cpu_queries','vm_qemu_process_creations'):
        assert driver.journal.db.execute('SELECT count(*) FROM '+table).fetchone()[0]==2
    assert e.p.events.state['starts']==e.p.events.state['resumes']==2


def test_restart_refuses_running_domain_without_verified_shutdown(shutdown):
    e=shutdown;before=e.p.driver.definitions.read(e.p.events.operation)
    with pytest.raises(RuntimeErrorBase,match='verified shutdown'):
        e.p.driver.prepare_restart(e.p.events.operation,REQUEST)
    assert e.p.driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==1 and e.p.control['queries']==1


def test_restart_requires_original_stop_event_without_starting(shutdown):
    e=shutdown;stop_original(e,event=False);before=e.p.driver.definitions.read(e.p.events.operation)
    with pytest.raises(RuntimeErrorBase,match='stop event missing'):
        e.p.driver.prepare_restart(e.p.events.operation,REQUEST)
    assert e.p.driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==1 and e.p.control['queries']==1


def test_domain_event_after_stop_boundary_rolls_back_restart_metadata(shutdown,monkeypatch):
    e=shutdown;stop_original(e);source=e.p.events.source;boundary=source.restart_boundary
    before=e.p.driver.definitions.read(e.p.events.operation)
    tracker=deepcopy(source.tracker.read(before['boot']['source_id']))
    def changed(value,proof):
        result=boundary(value,proof);e.p.events.feed.emit(2,0,domain_id=23);return result
    monkeypatch.setattr(source,'restart_boundary',changed)
    with pytest.raises(RuntimeErrorBase,match='domain changed'):
        e.p.driver.prepare_restart(e.p.events.operation,REQUEST)
    assert e.p.driver.definitions.read(e.p.events.operation)==before
    assert source.tracker.read(before['boot']['source_id'])==tracker
    assert e.p.events.state['starts']==1


def test_foreign_start_then_stop_cannot_be_adopted_as_original_exit(shutdown):
    e=shutdown;stop_original(e);before=e.p.driver.definitions.read(e.p.events.operation)
    e.p.events.feed.emit(2,0,domain_id=23);e.p.events.feed.emit(5,0,domain_id=-1)
    with pytest.raises(RuntimeErrorBase,match='unexpected domain incarnation'):
        e.p.driver.prepare_restart(e.p.events.operation,REQUEST)
    assert e.p.driver.definitions.read(e.p.events.operation)==before
    assert e.p.events.state['starts']==1 and e.p.control['queries']==1


def test_lost_restart_commit_reply_reuses_original_next_boot(shutdown,monkeypatch):
    e=shutdown;stop_original(e);driver=e.p.driver;journal=driver.journal
    transaction=journal.transaction;lost=[]
    @contextmanager
    def checkpoint():
        with transaction():yield
        if not lost and driver.definitions.read(e.p.events.operation).get('boot_history'):
            lost.append(True);raise OSError('lost restart commit reply')
    monkeypatch.setattr(journal,'transaction',checkpoint)
    with pytest.raises(OSError,match='lost restart commit'):
        driver.prepare_restart(e.p.events.operation,REQUEST)
    saved=driver.definitions.read(e.p.events.operation)
    assert saved['boot']['phase']=='prepared' and len(saved['boot_history'])==1
    assert driver.prepare_restart(e.p.events.operation,REQUEST)==saved
    assert e.p.events.state['starts']==1
    next_process(e)
    assert driver.apply(e.p.events.operation)['boot']['phase']=='running'
    assert e.p.events.state['starts']==2 and e.p.control['queries']==2
