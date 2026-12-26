"""Independent VD progress uses existing gates, journal and boot controllers."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Event
from types import SimpleNamespace

from test_vm_boot import boot as boot_fixture
from test_vm_definition import definition, template, instance
from test_vm_initial_start import initial, directories, census


def test_two_vm_boots_can_progress_while_original_process_capture_waits(template,instance,tmp_path,monkeypatch):
    generators=[];boots=[]
    try:
        for index in (1,2):
            spec=deepcopy(instance)
            spec['domain'].update(name=f'parallel-vd{index}',node_id=f'vd{index}',lab_id=f'lab{index}',
                uuid=f'12345678-1234-4234-8234-123456789ab{index}',creator_operation_id=str(index)*32)
            spec['overlays']['boot']=f'/persist/parallel{index}/boot.qcow2'
            spec['console_path']=f'/run/parallel{index}/console.sock'
            for port,item in spec['interfaces'].items():item['tap']=f'dt-{index}-{port}'
            generator=definition.__wrapped__(template,spec,tmp_path,SimpleNamespace())
            generators.append(generator);local=next(generator)
            boots.append(boot_fixture.__wrapped__(local,monkeypatch))
        first,operation,_,_,_=boots[0];second,other,_,_,_=boots[1]
        assert first.journal.execution_lock is second.journal.execution_lock
        assert first.journal.vm_execution_lock(first.definitions.read(operation)['birth']) is not second.journal.vm_execution_lock(second.definitions.read(other)['birth'])
        entered,release=Event(),Event();capture=first.capture_started
        def held(*args):
            entered.set()
            assert release.wait(10), 'test did not release its original synthetic capture'
            return capture(*args)
        first.capture_started=held
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending=pool.submit(first.apply,operation)
            try:
                assert entered.wait(10)
                independent=pool.submit(second.apply,other)
                assert independent.result(timeout=10)['boot']['phase']=='running'
                assert not pending.done()
            finally:release.set()
            assert pending.result(timeout=10)['boot']['phase']=='running'
        assert all(state['starts']==1 for _,_,state,_,_ in boots)
    finally:
        for generator in reversed(generators):generator.close()


def test_initial_start_does_not_hold_global_gate_during_console_connection(initial):
    e=initial;e.driver.prepare(*e.args);entered,release=Event(),Event()
    def held():
        entered.set()
        assert release.wait(10)
    e.state['console_hook']=held
    journal=e.driver.journal
    def independent():
        with journal.vm_execution_lock(dict(lab_id='independent',node_id='vd')):
            with journal.execution_lock,journal.transaction():
                journal.db.execute('CREATE TABLE parallel_probe (id INTEGER)')
        return True
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending=pool.submit(e.driver.apply,e.operation)
        try:
            assert entered.wait(10)
            assert pool.submit(independent).result(timeout=10)
            assert not pending.done()
        finally:release.set()
        assert pending.result(timeout=10)['phase']=='running'
