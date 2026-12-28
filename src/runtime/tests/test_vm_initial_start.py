"""Initial VM composition with real controllers and inert host/SDK providers."""
from copy import deepcopy
from contextlib import contextmanager
import stat
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.backend_reservations import available
from dnlab_runtime.inspection import cleanup_inventory
from dnlab_runtime.vm_initial_start import VMInitialStart
from dnlab_runtime.vm_resources import VMResourceRegistry
from test_vm_directory_storage import storage as storage_fixture, directories, definition, template, instance
from test_vm_taps import taps as taps_fixture
from test_vm_boot import boot as boot_fixture
from test_vm_definition_fences import install_fence
from test_vm_writer_census import census


def synthetic_console(monkeypatch,state):
    """Keep endpoint journal validation real; replace only serial transport."""
    from dnlab_runtime.vm_console import VMConsole
    from dnlab_runtime.vm_console_endpoint import remember
    state.update(console_available=True,console_connections=0,console_active=0,console_hook=None,
                 console_endpoint=None,after_console=None)
    def socket_identity(parent,name):
        assert parent=='synthetic-parent-fd'
        return deepcopy(state['console_endpoint'])
    monkeypatch.setattr('dnlab_runtime.vm_initial_start.socket_identity',socket_identity)
    class Console(VMConsole):
        @contextmanager
        def connect(self,*,timeout):
            assert timeout==1
            if state['console_hook']:state['console_hook']()
            if not state['console_available']:raise TimeoutError('synthetic console unavailable')
            original=self.boot.definitions.read(self.operation)
            directory=self.directories.read(self.operation);record=original['boot']['process_record']
            endpoint=dict(device=4,inode=5001,uid=record['uid'],gid=record['gid'],mode=stat.S_IFSOCK|0o600)
            state['console_endpoint']=deepcopy(endpoint)
            with self.boot.journal.transaction():remember(self.boot.journal,original,directory,endpoint)
            state['console_connections']+=1;state['console_active']+=1
            def no_io(*args):pytest.fail('startup must neither send input nor wait for guest output')
            try:yield SimpleNamespace(send=no_io,recv=no_io)
            finally:
                state['console_active']-=1
                if state['after_console']:state['after_console']()
    monkeypatch.setattr('dnlab_runtime.vm_initial_start.VMConsole',Console)


@pytest.fixture
def initial(directories, definition, template, monkeypatch):
    directory,definitions,birth,dstate,_,_=directories;operation=birth['creator_operation_id']
    local=(definitions,birth,definitions.read(operation)['xml'],definition[3],definition[4],definition[5])
    taps,value,tstate,_,_,_,_=taps_fixture.__wrapped__(local)
    registry=VMResourceRegistry(definitions);definitions.preflight=registry
    state=dict(storage=None,boot=None,storage_calls=0,asset_scope=True)
    synthetic_console(monkeypatch,state)
    def writers(value):
        record=definitions.read(operation).get('boot',{}).get('process_record')
        return [deepcopy(record)] if record else []
    taps.writers=writers;host=taps.preflight
    def preflight(value):
        result=host(value);result['guest_writers_absent']=not bool(writers(value));return result
    taps.preflight=preflight
    def storage_factory(op):
        assert op==operation
        state['storage_calls']+=1
        if state['storage'] is None:
            storage=storage_fixture.__wrapped__(directories,template,monkeypatch)
            state['storage'],state['files']=storage[0],storage[2]
            state['storage'].writers=writers
        return state['storage']
    def boot_factory(op):
        assert op==operation
        if state['boot'] is None:state['boot']=boot_fixture.__wrapped__(local,monkeypatch)
        return state['boot'][0]
    def assets(**request):
        assert request['birth']==birth and request['template']==template
        if not state['asset_scope'] or request['bundle_root']!='/templates/synthetic':return {}
        return dict(template_sha256=birth['template_sha256'],assets_verified=True)
    def make():
        return VMInitialStart(directory,taps,resources=registry,assets=SimpleNamespace(verify=assets),
                              storage_factory=storage_factory,boot_factory=boot_factory)
    requests=[deepcopy(item['spec']['tap']) for item in value['items']]
    args=(operation,template,'/templates/synthetic',value['context'],requests)
    return SimpleNamespace(driver=make(),make=make,operation=operation,args=args,state=state,
                           directory=dstate,taps=tstate,definitions=definitions,domains=definition[3])


def test_initial_intent_precedes_resources_and_retry_reuses_original_boot(initial):
    e=initial;prepared=e.driver.prepare(*e.args)
    assert prepared['phase']=='pending' and e.directory['creates']==0 and e.state['storage'] is None
    assert not e.taps['creates'] and not e.domains['domains']
    running=e.driver.apply(e.operation)
    assert running['phase']=='running' and running['receipt']['birth']==prepared['birth']
    assert e.directory['creates']==e.state['files']['creates']==1
    assert e.domains['calls'].count(('define',))==1
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1
    assert running['receipt']['console_endpoint_sha256'] and e.state['console_active']==0
    assert e.make().prepare(*e.args)==running and e.make().apply(e.operation)==running
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1


def test_unavailable_console_keeps_running_qemu_and_resources_without_reallocation(initial):
    e=initial;e.driver.prepare(*e.args);e.state['console_available']=False
    with pytest.raises(TimeoutError,match='console unavailable'):e.driver.apply(e.operation)
    current=e.driver.read(e.operation)
    assert current['phase']=='pending' and current['last_step']=='console' and current['receipt'] is None
    assert e.definitions.read(e.operation)['boot']['phase']=='running'
    before=(e.directory['creates'],e.state['files']['creates'],deepcopy(e.taps['creates']))
    e.state['console_available']=True
    assert e.make().apply(e.operation)['phase']=='running'
    assert before==(e.directory['creates'],e.state['files']['creates'],e.taps['creates'])
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1
    assert e.state['console_active']==0


def test_console_completion_does_not_require_guest_readiness_or_serial_io(initial):
    e=initial;e.driver.prepare(*e.args)
    result=e.driver.apply(e.operation)
    assert result['phase']=='running' and e.state['console_connections']==1
    assert e.state['console_active']==0
    source=e.definitions.read(e.operation)['boot']['source_id']
    assert e.state['boot'][2]['tracker'].read(source)['guest_readiness']=='unknown'


def test_metadata_checkpoints_do_not_revalidate_bundle_contents(initial,monkeypatch):
    e=initial;value=e.driver.prepare(*e.args);calls=[];verify=e.driver.assets.verify
    def assets(**request):calls.append(True);return verify(**request)
    monkeypatch.setattr(e.driver.assets,'verify',assets)
    e.driver._step(value,'directory')
    assert calls==[] and e.driver.read(e.operation)['last_step']=='directory'
    e.state['asset_scope']=False
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert calls and e.directory['creates']==0 and not e.taps['creates']


def test_parent_admits_complete_resources_once_at_actual_publication(initial,monkeypatch):
    import sys
    from dnlab_runtime.vm_resources import VMResourcePreflight
    e=initial;calls=[]
    class Observed(VMResourcePreflight):
        def __call__(self,value):
            if sys._getframe(1).f_code is VMInitialStart.apply.__code__:
                calls.append(e.state['console_connections'])
            return super().__call__(value)
    monkeypatch.setattr('dnlab_runtime.vm_initial_start.VMResourcePreflight',Observed)
    e.driver.prepare(*e.args);result=e.driver.apply(e.operation)
    assert result['phase']=='running' and calls==[1]
    assert e.state['console_active']==0


def test_changed_owned_tap_blocks_initial_publication_without_restarting_guest(initial):
    e=initial;e.driver.prepare(*e.args)
    def changed():
        next(iter(e.taps['proofs'].values()))['worker_reference_sha256']='f'*64
    e.state['after_console']=changed
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['phase']!='running'
    assert e.definitions.read(e.operation)['boot']['phase']=='running'
    assert e.state['boot'][2]['starts']==1 and e.domains['cpu']==1


def test_console_receipt_publication_closes_readonly_writer_layout_before_sql_write(initial,census):
    from dnlab_runtime.vm_writer_census import SessionWriterCensus
    e=initial;provider,_,state,_,_=census;definitions=e.definitions
    def inventory():
        rows=deepcopy(state['rows'])
        record=definitions.read(e.operation).get('boot',{}).get('process_record')
        if record:rows.append(dict(pid=record['process']['pid'],uids=[record['uid']]*4,
                                   gids=[record['gid']]*4,groups=[]))
        return rows
    writers=SessionWriterCensus(definitions,inventory=inventory,services=provider.services,
        observe_services=provider.observe_services,observer=provider.observer)
    factory=e.driver.storage_factory
    def storage(operation):
        result=factory(operation);result.writers=writers;return result
    e.driver.storage_factory=storage;e.driver.taps.writers=writers
    boot_factory=e.driver.boot_factory
    def boot(operation):
        result=boot_factory(operation)
        e.state['boot'][3]['boot_id']=definitions.session.proof()['daemon']['boot_id']
        return result
    e.driver.boot_factory=boot
    e.state['after_console']=lambda:e.state['boot'][0]._instance(definitions.read(e.operation),1)
    e.driver.prepare(*e.args)
    running=e.driver.apply(e.operation)
    assert running['phase']=='running' and running['receipt']['console_endpoint_sha256']
    assert writers._layout is None and e.state['console_active']==0
    assert e.state['console_connections']==1
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1


def test_fence_changed_during_console_connection_prevents_success_publication(initial):
    e=initial;e.driver.prepare(*e.args)
    def close_lab():
        with e.driver.journal.transaction():install_fence(e.driver.journal,'held')
    e.state['console_hook']=close_lab
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['phase']=='pending' and e.state['console_active']==0
    assert e.definitions.read(e.operation)['boot']['phase']=='running'
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1


def test_console_endpoint_replacement_after_connection_prevents_success_publication(initial):
    e=initial;e.driver.prepare(*e.args)
    def replaced():e.state['console_endpoint']['inode']+=1
    e.state['after_console']=replaced
    with pytest.raises(RuntimeErrorBase,match='endpoint changed before initial publication'):
        e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['phase']=='pending' and e.state['console_active']==0
    assert e.definitions.read(e.operation)['boot']['phase']=='running'
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1


def test_lost_directory_reply_recovers_original_without_allocating_disks_twice(initial):
    e=initial;e.driver.prepare(*e.args);e.directory['lost']=True
    with pytest.raises(OSError):e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['last_step']=='directory' and e.state['storage'] is None
    with pytest.raises(RuntimeErrorBase,match='explicit initial recovery'):e.driver.apply(e.operation)
    e.directory['lost']=False
    assert e.make().apply(e.operation,recover=True)['phase']=='running'
    assert e.directory['creates']==e.directory['recovers']==1 and e.state['files']['creates']==1


@pytest.mark.parametrize('fault',['bundle','tap'])
def test_changed_retry_inputs_are_rejected_without_effects(initial,fault):
    e=initial;before=e.driver.prepare(*e.args);args=list(deepcopy(e.args))
    if fault=='bundle':args[2]='/templates/foreign'
    else:args[4][0]['ifindex']+=1
    with pytest.raises(RuntimeErrorBase):e.make().prepare(*args)
    assert e.driver.read(e.operation)==before and not e.taps['creates'] and e.directory['creates']==0


def test_changed_bundle_before_apply_stops_all_resource_effects(initial):
    e=initial;e.driver.prepare(*e.args);e.state['asset_scope']=False
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert e.directory['creates']==0 and not e.taps['creates'] and e.state['storage'] is None


def test_initial_pending_intent_is_an_independent_cleanup_and_backend_fence(initial):
    e=initial;value=e.driver.prepare(*e.args);birth=value['birth'];journal=e.driver.journal
    assert 'vm_initial_starts' in cleanup_inventory(journal,birth['lab_id'])['blocked']
    # Corrupt/incomplete child history is not permission to reuse the node.
    with journal.transaction():journal.db.execute('DELETE FROM vm_definition_intents WHERE id=?',(e.operation,))
    with pytest.raises(RuntimeErrorBase):available(journal,birth['lab_id'],birth['node_id'],'docker')
    assert e.driver.read(e.operation)==value and e.directory['creates']==0


def test_lost_resume_reply_completes_original_boot_without_second_resume(initial):
    e=initial;e.driver.prepare(*e.args);factory=e.driver.boot_factory
    def lost(op):
        driver=factory(op);e.state['boot'][2]['lost_resume']=True;return driver
    e.driver.boot_factory=lost
    with pytest.raises(OSError,match='lost resume'):e.driver.apply(e.operation)
    assert e.driver.read(e.operation)['phase']=='pending'
    assert e.make().apply(e.operation,recover=True)['phase']=='running'
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1


def test_uncertain_start_is_not_reissued_by_parent_retry(initial):
    e=initial;e.driver.prepare(*e.args);factory=e.driver.boot_factory
    def lost(op):
        driver=factory(op);e.state['boot'][2]['lost_start']=True;return driver
    e.driver.boot_factory=lost
    with pytest.raises(OSError,match='lost start'):e.driver.apply(e.operation)
    with pytest.raises(RuntimeErrorBase):e.make().apply(e.operation)
    with pytest.raises(RuntimeErrorBase):e.make().apply(e.operation,recover=True)
    assert e.state['boot'][2]['starts']==1 and e.state['boot'][2]['resumes']==0
    assert e.directory['creates']==e.state['files']['creates']==1


def test_fence_after_boot_keeps_initial_publication_pending_without_stopping_guest(initial):
    e=initial;e.driver.prepare(*e.args);factory=e.driver.boot_factory
    def fenced(op):
        driver=factory(op);apply=driver.apply
        def run(operation):
            result=apply(operation)
            with driver.journal.transaction():install_fence(driver.journal,'held')
            return result
        driver.apply=run
        return driver
    e.driver.boot_factory=fenced
    with pytest.raises(RuntimeErrorBase):e.driver.apply(e.operation)
    assert e.definitions.read(e.operation)['boot']['phase']=='running'
    assert e.driver.read(e.operation)['phase']=='pending' and e.driver.read(e.operation)['receipt'] is None
    assert e.state['boot'][2]['starts']==e.state['boot'][2]['resumes']==1
