"""Independent VD progress uses existing gates, journal and boot controllers."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Barrier, Event
from contextlib import contextmanager
from types import SimpleNamespace

from test_vm_boot import boot as boot_fixture
from test_vm_definition import definition, template, instance
from test_vm_initial_start import initial, directories, census


def test_independent_native_defines_overlap_on_the_same_sdk_connection(template,instance,tmp_path,monkeypatch):
    generators=[];drivers=[];entered=Barrier(2)
    try:
        for index in (1,2):
            spec=deepcopy(instance)
            spec['domain'].update(name=f'parallel-vd{index}',node_id=f'vd{index}',
                uuid=f'12345678-1234-4234-8234-123456789ab{index}',creator_operation_id=str(index)*32)
            spec['overlays']['boot']=f'/persist/parallel{index}/boot.qcow2'
            spec['console_path']=f'/run/parallel{index}/console.sock'
            for port,item in spec['interfaces'].items():item['tap']=f'dt-{index}-{port}'
            generator=definition.__wrapped__(template,spec,tmp_path,SimpleNamespace(request_id=f'define-{index}'))
            generators.append(generator);drivers.append(next(generator))
        first,other=drivers;connection=first[0].connection
        drivers[1][0].connection=connection
        define=connection.defineXMLFlags
        def held(*args):
            assert not getattr(first[0].journal.execution_lock.local,'depth',0)
            assert getattr(first[0].journal.execution_lock.local,'shared_depth',0)
            entered.wait(timeout=5)
            return define(*args)
        monkeypatch.setattr(connection,'defineXMLFlags',held)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending=[pool.submit(driver.apply,birth['creator_operation_id']) for driver,birth,*_ in drivers]
            assert all(future.result(timeout=10)['phase']=='defined' for future in pending)
        assert first[3]['calls'].count(('define',))==2
    finally:
        for generator in reversed(generators):generator.close()


def test_admitted_native_starts_overlap_without_exclusive_fence_gate(template,instance,tmp_path,monkeypatch):
    generators=[];boots=[];ready=Barrier(2);native=Barrier(2)
    try:
        for index in (1,2):
            spec=deepcopy(instance)
            spec['domain'].update(name=f'parallel-vd{index}',node_id=f'vd{index}',
                uuid=f'12345678-1234-4234-8234-123456789ab{index}',creator_operation_id=str(index)*32)
            spec['overlays']['boot']=f'/persist/parallel{index}/boot.qcow2'
            spec['console_path']=f'/run/parallel{index}/console.sock'
            for port,item in spec['interfaces'].items():item['tap']=f'dt-{index}-{port}'
            generator=definition.__wrapped__(template,spec,tmp_path,SimpleNamespace(request_id=f'define-{index}'))
            generators.append(generator);local=next(generator)
            boots.append(boot_fixture.__wrapped__(local,monkeypatch))
            domain=local[3]['domains'][local[1]['uuid']];start=domain.createWithFlags
            def held(flags,start=start):
                assert getattr(local[0].journal.execution_lock.local,'shared_depth',0)
                native.wait(timeout=5)
                return start(flags)
            monkeypatch.setattr(domain,'createWithFlags',held)
        gate=boots[0][0].journal.execution_lock;shared=gate.shared
        @contextmanager
        def admitted():
            # Align already admitted effects, without serializing their RPCs.
            # Admission and shared event reduction still run normally.
            ready.wait(timeout=5)
            with shared() as value:yield value
        monkeypatch.setattr(gate,'shared',admitted)
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending=[pool.submit(driver.apply,operation) for driver,operation,*_ in boots]
            assert all(future.result(timeout=10)['boot']['phase']=='running' for future in pending)
        assert all(state['starts']==1 for _,_,state,_,_ in boots)
    finally:
        for generator in reversed(generators):generator.close()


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
