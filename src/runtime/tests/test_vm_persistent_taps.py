"""Ordinary persistent TAP coordinator; real VM journal, synthetic kernel only."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.manifest import Conflict, RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_taps import PersistentVMTaps
from test_vm_definition import definition, template, instance
from test_vm_directories import directories


@pytest.fixture
def persistent(definition):
    return persistent_case(definition)


def test_retained_tap_read_uses_kernel_ownership_not_host_or_backend_admission(persistent,monkeypatch):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    session=e.taps.definitions.session;calls=[]
    def counted():calls.append(True);raise AssertionError('kernel read re-admitted backend')
    monkeypatch.setattr(session,'observe',counted)
    monkeypatch.setattr(e.taps,'preflight',lambda *args:pytest.fail('kernel read re-admitted host/assets/helpers'))
    before=e.definitions.journal.db.total_changes;creates=e.state['creates']
    assert e.taps.observe(e.operation)==ready and calls==[]
    assert e.taps.observe(e.operation)==ready and calls==[]
    assert e.definitions.journal.db.total_changes==before and e.state['creates']==creates


def test_local_tap_checkpoint_reuses_authenticated_set_but_checks_current_definition(persistent,monkeypatch):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    def forbidden(*args):raise AssertionError('local checkpoint replanned all immutable TAP births')
    monkeypatch.setattr(e.taps,'_plan',forbidden)
    assert e.taps._local(ready)['birth']==ready['birth']
    with e.taps.journal.transaction():
        e.taps.journal.db.execute("UPDATE vm_definition_intents SET fingerprint='changed' WHERE id=?",(e.operation,))
    with pytest.raises(Conflict,match='integrity differs'):e.taps._local(ready)


@pytest.mark.parametrize('column',['domain_uuid','payload','fingerprint','missing'])
def test_local_tap_checkpoint_rejects_changed_row_without_kernel_effect(persistent,column):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    with e.taps.journal.transaction():
        if column=='missing':e.taps.journal.db.execute('DELETE FROM vm_tap_intents WHERE id=?',(e.operation,))
        else:e.taps.journal.db.execute(f'UPDATE vm_tap_intents SET {column}=? WHERE id=?',('changed',e.operation))
    links=deepcopy(e.state['links']);before=e.taps.journal.db.total_changes
    with pytest.raises(RuntimeErrorBase,match='persistent TAP intent changed'):e.taps._local(ready)
    assert e.state['links']==links and e.taps.journal.db.total_changes==before


@pytest.mark.parametrize('vm_scope',[False,True])
def test_kernel_tap_read_does_not_certify_changed_backend_generation(persistent,monkeypatch,vm_scope):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    session=e.taps.definitions.session;observe=session.observe;kernel=e.taps.kernel.observe;drift=[]
    def current():
        value=deepcopy(observe())
        if drift:value['daemon']['start_ticks']+=1
        return value
    def changed(*args):
        result=kernel(*args);drift.append(True);return result
    monkeypatch.setattr(session,'observe',current);monkeypatch.setattr(e.taps.kernel,'observe',changed)
    before=e.taps.journal.db.total_changes;links=deepcopy(e.state['links'])
    if vm_scope:
        binding=e.definitions.read(e.operation)['session_sha256']
        with pytest.raises(Conflict,match='session generation changed'):
            with session.readonly_observation(binding):assert e.taps.observe(e.operation)==ready
    else:assert e.taps.observe(e.operation)==ready
    with pytest.raises(Conflict,match='session generation changed'):
        e.definitions._session(e.definitions.read(e.operation))
    assert e.taps.read(e.operation)==ready and e.state['links']==links
    assert e.taps.journal.db.total_changes==before


@pytest.mark.parametrize('fault',['boot_id','device','inode','index-claim'])
def test_kernel_tap_read_closes_on_its_own_scope_without_host_admission(persistent,monkeypatch,fault):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    observe=e.taps.kernel.observe;changed=[];before=e.definitions.journal.db.total_changes;links=deepcopy(e.state['links'])
    def invalidate(*args):
        result=observe(*args)
        if not changed:
            changed.append(True)
            if fault=='index-claim':
                e.definitions.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
            elif fault=='boot_id':e.state['scope']['boot_id']='different-host-boot'
            else:e.state['scope'][fault]+=1
        return result
    monkeypatch.setattr(e.taps.kernel,'observe',invalidate)
    with pytest.raises(RuntimeErrorBase,match='namespace changed|index claims changed'):e.taps.observe(e.operation)
    assert e.state['links']==links and e.state['creates']==len(e.requests)
    assert e.definitions.journal.db.total_changes==before+(len(e.requests) if fault=='index-claim' else 0)


def persistent_case(definition):
    definitions,birth,xml,_,_,_=definition
    scope=dict(boot_id='12345678-1234-4234-8234-123456789abc',device=4,inode=12345)
    state=dict(scope=deepcopy(scope),writer=False,admissions=0,creates=0,links={},lost=False,deletes=0,lost_delete=False)
    class Kernel:
        def create(self,spec,context,*,uid,gid,alias,record,mutation):
            with mutation():state['creates']+=1
            index=500+state['creates']
            kernel=dict(context=deepcopy(context),request_sha256=fingerprint(spec),
                        link=dict(ifname=spec['name'],ifindex=index))
            identity=dict(device=53,inode=index+1000)
            for phase in ('opened','create_requested','created','persistent_requested','persistent','alias_requested'):
                value=dict(phase=phase)
                if phase=='created':value.update(request=spec,context=context,proof=kernel,kernel_identity=identity)
                record(deepcopy(value))
            proof=dict(context=deepcopy(context),spec_sha256=fingerprint(spec),kernel_identity=identity,
                birth_sha256=fingerprint(kernel),uid=uid,gid=gid,alias=alias,
                link=dict(ifname=spec['name'],ifindex=index,alias=alias,
                          tun=dict(user=uid,group=gid,persist=True)))
            with mutation():state['links'][spec['name']]=deepcopy(proof)
            if state['lost']:raise OSError('lost persistent creation reply')
            return proof
        def observe(self,spec,context,proof):
            actual=state['links'].get(spec['name'])
            if actual is None or any(actual.get(key)!=value for key,value in proof.items()):
                raise Conflict('original kernel TAP changed')
            return deepcopy(proof)
        def observe_birth(self,spec,context,birth,**authority):
            actual=state['links'].get(spec['name'])
            index=None if birth is None else birth['kernel']['link']['ifindex']
            if actual is None:
                if any(row['link']['ifindex']==index for row in state['links'].values()):
                    raise Conflict('original TAP index belongs to foreign name')
                return None
            if birth is None or actual['kernel_identity']!=birth['kernel_identity']:
                raise Conflict('partial TAP original birth differs')
            return {key:deepcopy(actual[key]) for key in ('context','spec_sha256','kernel_identity','link')}
        @contextmanager
        def pin(self,*args,**kwargs):yield
        def delete(self,spec,context,proof):
            self.observe(spec,context,proof);state['links'].pop(spec['name']);state['deletes']+=1
            if state['lost_delete']:state['lost_delete']=False;raise OSError('lost delete reply')
        def absent(self,spec,context,proof):
            return not any(name==spec['name'] or row['link']['ifindex']==proof['link']['ifindex'] for name,row in state['links'].items())
    def preflight(value):
        state['admissions']+=1
        return dict(definition_sha256=value['definition_sha256'],
            session_sha256=definitions.read(value['id'])['session_sha256'],
            context_sha256=fingerprint(scope),session_namespace_verified=True,
            guest_writers_absent=not state['writer'])
    kernel=Kernel()
    taps=PersistentVMTaps(definitions,kernel=kernel,read_context=lambda:deepcopy(state['scope']),preflight=preflight)
    requests=[dict(name=target.get('dev'),ifindex=None,nonce=f'{i+1:032x}',vnet_header=True)
              for i,target in enumerate(ET.fromstring(xml).findall('devices/interface/target'))]
    return SimpleNamespace(taps=taps,definitions=definitions,kernel=kernel,state=state,
                           operation=birth['creator_operation_id'],scope=scope,requests=requests,original_definition=definition)


def test_kernel_indices_are_claimed_at_birth_and_host_admits_allocation_once(persistent):
    e=persistent;prepared=e.taps.prepare(e.operation,e.scope,e.requests)
    assert prepared['phase']=='prepared'
    assert e.definitions.journal.db.execute('SELECT count(*) FROM vm_tap_ifindices').fetchone()[0]==0
    e.state['admissions']=0
    retained=e.taps.apply(e.operation)
    assert retained['phase']=='retained' and e.state['creates']==len(e.requests)
    assert e.state['admissions']==1  # allocation admission; completion observes owned kernel resources
    indices={row[0] for row in e.definitions.journal.db.execute('SELECT ifindex FROM vm_tap_ifindices')}
    assert indices=={item['proof']['link']['ifindex'] for item in retained['items']}
    assert all(item['spec']['tap']['ifindex'] is None for item in retained['items'])
    assert e.taps.apply(e.operation)==retained and e.state['creates']==len(e.requests)


def test_allocation_admission_does_not_hold_unrelated_resource_gate(persistent,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests)
    entered=threading.Event();proceed=threading.Event();preflight=e.taps.preflight
    kernel_create=e.kernel.create;gate=e.taps.journal.execution_lock
    def admission(value):
        assert not getattr(gate.local,'depth',0)
        entered.set();assert proceed.wait(timeout=5)
        return preflight(value)
    def create(*args,**kwargs):
        assert not getattr(gate.local,'depth',0)
        assert callable(kwargs['mutation'])
        return kernel_create(*args,**kwargs)
    def unrelated():
        with gate:return True
    monkeypatch.setattr(e.taps,'preflight',admission);monkeypatch.setattr(e.kernel,'create',create)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first=pool.submit(e.taps.apply,e.operation)
        try:
            assert entered.wait(timeout=5)
            assert pool.submit(unrelated).result(timeout=2)
        finally:proceed.set()
        assert first.result(timeout=10)['phase']=='retained'


@pytest.mark.parametrize('changed',['boot_id','inode','device',None])
def test_index_claim_is_scoped_to_original_boot_and_namespace(persistent,changed):
    from dnlab_runtime.vm_taps import _claim_index
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    journal=e.taps.journal;scope=deepcopy(e.scope)
    if changed=='boot_id':scope[changed]='22345678-1234-4234-8234-123456789abc'
    elif changed:scope[changed]+=1
    before=[tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]
    index=ready['items'][0]['proof']['link']['ifindex']
    class Rollback(Exception):pass
    with pytest.raises(Rollback):
        with journal.transaction():
            if changed:
                _claim_index(journal,index,'e'*32,'new-tap',scope)
                assert journal.db.execute('SELECT count(*) FROM vm_tap_ifindices WHERE ifindex=?',(index,)).fetchone()[0]==2
            else:
                with pytest.raises(Conflict,match='original boot and namespace'):
                    _claim_index(journal,index,'e'*32,'new-tap',scope)
            raise Rollback
    assert [tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]==before
    assert e.taps.read(e.operation)==ready


@pytest.mark.parametrize('corrupt',[False,True])
def test_old_index_schema_preserves_authenticated_history_or_rolls_back(persistent,corrupt):
    from dnlab_runtime.vm_taps import _initialize_indices
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    journal=e.taps.journal
    before=[tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]
    with journal.transaction():
        journal.db.execute('DROP TABLE vm_tap_ifindices')
        journal.db.execute('CREATE TABLE vm_tap_ifindices (ifindex INTEGER PRIMARY KEY,operation_id TEXT NOT NULL,interface_name TEXT NOT NULL,UNIQUE(operation_id,interface_name))')
        journal.db.executemany('INSERT INTO vm_tap_ifindices VALUES(?,?,?)',before)
        if corrupt:journal.db.execute("UPDATE vm_tap_intents SET fingerprint='invalid'")
    if corrupt:
        with pytest.raises(Conflict,match='reservation lineage'):
            with journal.transaction():_initialize_indices(journal)
        assert journal.db.execute('PRAGMA table_info(vm_tap_ifindices)').fetchall()[1]['pk']==0
    else:
        with journal.transaction():_initialize_indices(journal)
        assert journal.db.execute('PRAGMA table_info(vm_tap_ifindices)').fetchall()[1]['pk']==2
        assert e.taps.read(e.operation)==ready
    assert [tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]==before


def test_foreign_writer_blocks_before_any_kernel_create(persistent):
    e=persistent;original=e.taps.prepare(e.operation,e.scope,e.requests);e.state['writer']=True
    with pytest.raises(RuntimeErrorBase):e.taps.apply(e.operation)
    assert e.state['creates']==0 and e.taps.read(e.operation)==original


def test_lost_reply_keeps_original_birth_and_refuses_another_create(persistent):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);e.state['lost']=True
    with pytest.raises(OSError):e.taps.apply(e.operation)
    original=e.taps.read(e.operation)
    assert original['items'][0]['birth'] is not None and original['items'][0]['proof'] is None
    e.state['lost']=False
    with pytest.raises(RuntimeErrorBase,match='uncertain'):e.taps.apply(e.operation)
    assert e.state['creates']==1 and e.taps.read(e.operation)==original


def test_changed_namespace_refuses_allocation_without_mutation(persistent):
    e=persistent;original=e.taps.prepare(e.operation,e.scope,e.requests);e.state['scope']['inode']+=1
    with pytest.raises(RuntimeErrorBase):e.taps.apply(e.operation)
    assert e.state['creates']==0 and e.taps.read(e.operation)==original


def test_saved_ready_receipt_does_not_adopt_replaced_endpoint(persistent):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);original=e.taps.apply(e.operation)
    e.state['links'][e.requests[0]['name']]['alias']='foreign'
    with pytest.raises(Conflict):e.taps.observe(e.operation)
    assert e.taps.read(e.operation)==original and e.state['creates']==len(e.requests)


def test_changed_request_preserves_original_intent(persistent):
    e=persistent;original=e.taps.prepare(e.operation,e.scope,e.requests)
    changed=deepcopy(e.requests);changed[0]['nonce']='f'*32
    with pytest.raises(RuntimeErrorBase):e.taps.prepare(e.operation,e.scope,changed)
    assert e.taps.read(e.operation)==original and e.state['creates']==0


def test_missing_kernel_index_claim_blocks_observation(persistent):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);original=e.taps.apply(e.operation)
    e.definitions.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE ifindex=?',
                                    (original['items'][0]['proof']['link']['ifindex'],))
    with pytest.raises(RuntimeErrorBase):e.taps.observe(e.operation)
    assert e.taps.read(e.operation)==original


@pytest.mark.parametrize('lost',[False,True])
def test_retirement_uses_existing_domain_receipt_and_never_resends_delete(persistent,lost):
    from test_vm_definition_retirement import retirement as definition_retirement
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);e.taps.apply(e.operation)
    retire,*_=definition_retirement.__wrapped__(e.original_definition)
    retire.prepare('retire',e.operation)
    with pytest.raises(RuntimeErrorBase):e.taps.retire(e.operation,retire,'retire')
    assert e.state['deletes']==0
    retire.apply('retire');e.state['lost_delete']=lost
    if lost:
        with pytest.raises(OSError):e.taps.retire(e.operation,retire,'retire')
    removed=e.taps.retire(e.operation,retire,'retire')
    assert removed['phase']=='removed' and not e.state['links']
    assert e.state['deletes']==len(e.requests)
    assert e.definitions.journal.db.execute('SELECT count(*) FROM vm_tap_ifindices').fetchone()[0]==0
    assert e.taps.retire(e.operation,retire,'retire')==removed


def test_retirement_uses_original_claims_and_kernel_without_global_admission(persistent,monkeypatch):
    from test_vm_definition_retirement import retirement as definition_retirement
    from dnlab_runtime import backend_reservations
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);e.taps.apply(e.operation)
    retire,*_=definition_retirement.__wrapped__(e.original_definition)
    retire.prepare('retire',e.operation);retire.apply('retire')
    def forbidden(*args,**kwargs):pytest.fail('kernel deletion rebuilt unrelated admission')
    monkeypatch.setattr(e.definitions.session,'observe',forbidden)
    monkeypatch.setattr(e.taps,'preflight',forbidden)
    monkeypatch.setattr(backend_reservations,'available',forbidden)
    monkeypatch.setattr(e.definitions.connection,'lookupByUUIDString',forbidden)
    monkeypatch.setattr(e.definitions.connection,'lookupByName',forbidden)
    assert e.taps.retire(e.operation,retire,'retire')['phase']=='removed'
    assert e.state['deletes']==len(e.requests)


@pytest.mark.parametrize('fault',['namespace','claim','name-claim','lineage','queue-busy'])
def test_retirement_local_conflicts_preserve_original_taps(persistent,monkeypatch,fault):
    import errno
    from test_vm_definition_retirement import retirement as definition_retirement
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    retire,*_=definition_retirement.__wrapped__(e.original_definition)
    retire.prepare('retire',e.operation);retire.apply('retire')
    if fault=='namespace':e.state['scope']['inode']+=1
    elif fault=='claim':e.definitions.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
    elif fault=='name-claim':
        with e.definitions.journal.transaction():
            e.definitions.journal.db.execute('UPDATE resources SET operation_id=? WHERE key=?',
                ('foreign','interface:'+e.requests[0]['name']))
    elif fault=='lineage':
        value=e.definitions.read(e.operation);value['other']=True
        with e.definitions.journal.transaction():e.definitions._save(e.operation,value)
    else:
        def busy(*args):raise OSError(errno.EBUSY,'single queue occupied')
        monkeypatch.setattr(e.taps.kernel,'delete',busy)
    links=deepcopy(e.state['links'])
    with pytest.raises((RuntimeErrorBase,OSError)):e.taps.retire(e.operation,retire,'retire')
    assert e.state['links']==links and e.state['deletes']==0
    value=e.taps.read(e.operation)
    assert value==ready if fault!='queue-busy' else value['items'][0]['phase']=='remove_requested'
    if fault=='queue-busy':
        with pytest.raises(RuntimeErrorBase,match='no automatic resend'):e.taps.retire(e.operation,retire,'retire')


def test_ordinary_initial_start_uses_persistent_taps_without_creator_handoff(directories,definition,template,monkeypatch):
    from dnlab_runtime.vm_initial_start import VMInitialStart
    from dnlab_runtime.vm_resources import VMResourceRegistry
    from test_vm_directory_storage import storage as storage_fixture
    from test_vm_boot import boot as boot_fixture
    from test_vm_initial_start import synthetic_console
    directory,definitions,birth,*_=directories
    local=(definitions,birth,definitions.read(birth['creator_operation_id'])['xml'],*definition[3:])
    e=persistent_case(local);registry=VMResourceRegistry(e.definitions)
    e.definitions.preflight=registry;state=dict(storage=None,boot=None)
    synthetic_console(monkeypatch,state)
    def writers(value):
        record=e.definitions.read(e.operation).get('boot',{}).get('process_record')
        return [deepcopy(record)] if record else []
    original=e.taps.preflight
    def preflight(value):
        result=original(value);result['guest_writers_absent']=not bool(writers(value));return result
    e.taps.preflight=preflight;e.taps.writers=writers
    def storage(operation):
        if state['storage'] is None:
            state['storage']=storage_fixture.__wrapped__(directories,template,monkeypatch)[0]
            state['storage'].writers=writers
        return state['storage']
    def boot(operation):
        if state['boot'] is None:state['boot']=boot_fixture.__wrapped__(local,monkeypatch)[0]
        return state['boot']
    assets=SimpleNamespace(verify=lambda **request:dict(template_sha256=e.definitions.read(e.operation)['birth']['template_sha256'],assets_verified=True))
    start=VMInitialStart(directory,e.taps,resources=registry,assets=assets,storage_factory=storage,boot_factory=boot)
    start.prepare(e.operation,template,'/templates/synthetic',e.scope,e.requests)
    result=start.apply(e.operation)
    assert result['phase']=='running' and e.state['creates']==len(e.requests)
    assert e.taps.read(e.operation)['phase']=='retained'
    assert start.apply(e.operation)==result and e.state['creates']==len(e.requests)


@pytest.mark.parametrize('fault', [None, 'index', 'mixed', 'boot', 'controller'])
def test_host_restore_archives_real_persistent_history_without_kernel_calls(persistent, fault):
    from dnlab_runtime.vm_managed_save import _tap_history
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);ready=e.taps.apply(e.operation)
    original=deepcopy(e.definitions.read(e.operation))
    original['boot']=dict(process_record=dict(process=dict(boot_id=e.scope['boot_id'])))
    journal=e.definitions.journal
    if fault=='index':journal.db.execute('UPDATE vm_tap_ifindices SET ifindex=ifindex+200')
    if fault=='mixed':
        journal.db.execute('CREATE TABLE vm_tap_actors (id TEXT)')
        journal.db.execute('INSERT INTO vm_tap_actors VALUES(?)',(e.operation,))
    if fault=='boot':original['boot']['process_record']['process']['boot_id']='another-boot'
    control=object() if fault=='controller' else e.taps
    before=journal.db.total_changes;links=deepcopy(e.state['links'])
    if fault:
        with pytest.raises(RuntimeErrorBase):_tap_history(e.definitions,original,persistent_taps=control)
    else:
        history=_tap_history(e.definitions,original,persistent_taps=control)
        assert set(history)=={'vm_tap_intents','vm_tap_ifindices'}
        assert len(history['vm_tap_ifindices'])==len(ready['items'])
    assert journal.db.total_changes==before and e.state['links']==links


def test_running_definition_does_not_authorize_replacement_persistent_taps(persistent):
    e=persistent;value=e.definitions.read(e.operation)
    value['phase']='defined';value['boot']=dict(phase='running')
    assert e.taps._allocation_allowed(value) is False


def test_fence_changed_after_tap_metadata_blocks_first_kernel_effect(persistent,monkeypatch):
    from test_vm_definition_fences import install_fence
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);create=e.kernel.create
    def after_checkpoint(*args,**kwargs):
        value=e.taps.read(e.operation)
        assert value['phase']=='creating' and value['items'][0]['phase']=='requested'
        with e.definitions.journal.transaction():install_fence(e.definitions.journal,'closed')
        return create(*args,**kwargs)
    monkeypatch.setattr(e.kernel,'create',after_checkpoint)
    with pytest.raises(RuntimeErrorBase):e.taps.apply(e.operation)
    assert e.state['creates']==0 and not e.state['links']
    assert e.taps.read(e.operation)['phase']=='creating'


def test_tap_effect_checks_its_claim_without_readmitting_complete_set(persistent,monkeypatch):
    from dnlab_runtime import vm_taps
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests)
    gate=e.taps.journal.execution_lock
    for owner,name in ((e.definitions,'read'),(vm_taps,'verify_tap_reservations')):
        original=getattr(owner,name)
        def guarded(*args,_original=original,**kwargs):
            assert not getattr(gate.local,'depth',0),'kernel effect readmitted complete resource set'
            return _original(*args,**kwargs)
        monkeypatch.setattr(owner,name,guarded)
    assert e.taps.apply(e.operation)['phase']=='retained'
    assert e.state['creates']==len(e.requests)


def test_owned_tap_effects_share_the_fence_without_serializing_other_readers(persistent,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests)
    gate=e.taps.journal.execution_lock;create=e.kernel.create;effects=[]
    def independent():
        with gate.shared():return True
    with ThreadPoolExecutor(max_workers=1) as pool:
        def kernel(*args,**kwargs):
            original=kwargs['mutation']
            @contextmanager
            def effect():
                with original():
                    assert not getattr(gate.local,'depth',0)
                    assert getattr(gate.local,'shared_depth',0)==1
                    assert pool.submit(independent).result(timeout=3)
                    effects.append(True)
                    yield
            return create(*args,**dict(kwargs,mutation=effect))
        monkeypatch.setattr(e.kernel,'create',kernel)
        assert e.taps.apply(e.operation)['phase']=='retained'
    assert len(effects)==2*len(e.requests)


def test_tap_progress_does_not_readmit_sibling_resources(persistent,monkeypatch):
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests)
    create=e.kernel.create;local=e.taps._local;inside=[]
    def kernel(*args,**kwargs):
        inside.append(True)
        try:return create(*args,**kwargs)
        finally:inside.pop()
    def complete(*args,**kwargs):
        assert not inside,'durable child progress re-admitted complete sibling set'
        return local(*args,**kwargs)
    monkeypatch.setattr(e.kernel,'create',kernel);monkeypatch.setattr(e.taps,'_local',complete)
    assert e.taps.apply(e.operation)['phase']=='retained'
    assert e.state['creates']==len(e.requests)


@pytest.mark.parametrize('fault',['definition','payload','tap-owner','name-claim','index-claim',
                                 'namespace','closed','kernel'])
def test_tap_effect_rejects_changed_original_after_durable_progress(persistent,monkeypatch,fault):
    from test_vm_definition_fences import install_fence
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);create=e.kernel.create
    def intercepted(*args,**kwargs):
        record=kwargs['record']
        def after_progress(progress):
            record(progress)
            if progress['phase']!='alias_requested':return
            journal=e.taps.journal;name=e.requests[0]['name']
            with journal.transaction():
                if fault=='definition':
                    journal.db.execute("UPDATE vm_definition_intents SET fingerprint='changed' WHERE id=?",(e.operation,))
                elif fault=='payload':
                    journal.db.execute("UPDATE vm_tap_intents SET payload='{}' WHERE id=?",(e.operation,))
                elif fault=='tap-owner':
                    journal.db.execute("UPDATE vm_tap_intents SET domain_uuid='foreign' WHERE id=?",(e.operation,))
                elif fault=='name-claim':
                    journal.db.execute("UPDATE resources SET operation_id='foreign' WHERE key=?",('interface:'+name,))
                elif fault=='index-claim':
                    journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
                elif fault=='namespace':e.state['scope']['inode']+=1
                elif fault=='closed':install_fence(journal,'closed')
                else:e.taps.kernel=object()
        kwargs['record']=after_progress
        return create(*args,**kwargs)
    monkeypatch.setattr(e.kernel,'create',intercepted)
    with pytest.raises(RuntimeErrorBase):e.taps.apply(e.operation)
    assert e.state['creates']==1 and not e.state['links']


@pytest.fixture
def partial(persistent):
    from dnlab_runtime.vm_definition_retirement import UnstartedDefinitionRetirement
    e=persistent;e.taps.prepare(e.operation,e.scope,e.requests);e.state['lost']=True
    with pytest.raises(OSError):e.taps.apply(e.operation)
    original=e.taps.read(e.operation);assert original['items'][0]['birth'] is not None
    retire=UnstartedDefinitionRetirement(e.definitions)
    retire.prepare('partial-retire',e.operation);retire.apply('partial-retire')
    return e,retire,original


def test_partial_allocation_retirement_preserves_missing_completion_and_history(partial):
    e,retire,original=partial
    result=e.taps.retire(e.operation,retire,'partial-retire')
    assert result['phase']=='removed' and e.state['deletes']==1 and not e.state['links']
    assert result['items'][0]['proof'] is None
    assert result['items'][0]['birth']==original['items'][0]['birth']
    assert result['allocation_retirement']['original_items']==original['items']
    assert retire.read('partial-retire')['proof']['never_defined'] is True
    assert e.definitions.journal.db.execute('SELECT count(*) FROM vm_tap_ifindices').fetchone()[0]==0
    assert e.taps.retire(e.operation,retire,'partial-retire')==result and e.state['deletes']==1


def test_entirely_unallocated_taps_retire_by_absence_without_creation(persistent):
    from dnlab_runtime.vm_definition_retirement import UnstartedDefinitionRetirement
    e=persistent;original=e.taps.prepare(e.operation,e.scope,e.requests)
    retire=UnstartedDefinitionRetirement(e.definitions);retire.prepare('partial-retire',e.operation);retire.apply('partial-retire')
    result=e.taps.retire(e.operation,retire,'partial-retire')
    assert result['phase']=='removed' and e.state['creates']==e.state['deletes']==0
    assert all(item['birth'] is None and item['proof'] is None for item in result['items'])
    assert result['allocation_retirement']['original_phase']=='prepared'


@pytest.mark.parametrize('fault',['foreign-name','inode','namespace','index-claim','domain','queue-busy'])
def test_partial_retirement_conflicts_preserve_original_resources(partial,monkeypatch,fault):
    import errno
    from types import SimpleNamespace
    e,retire,original=partial
    if fault=='foreign-name':e.state['links'][e.requests[-1]['name']]=deepcopy(next(iter(e.state['links'].values())))
    elif fault=='inode':next(iter(e.state['links'].values()))['kernel_identity']['inode']+=1
    elif fault=='namespace':e.state['scope']['inode']+=1
    elif fault=='index-claim':e.definitions.journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(e.operation,))
    elif fault=='domain':e.original_definition[3]['domains'][original['birth']['uuid']]=SimpleNamespace()
    else:
        monkeypatch.setattr(e.kernel,'delete',lambda *args:(_ for _ in ()).throw(OSError(errno.EBUSY,'queue attached')))
    links=deepcopy(e.state['links'])
    with pytest.raises((RuntimeErrorBase,OSError)):e.taps.retire(e.operation,retire,'partial-retire')
    assert e.state['links']==links and e.state['deletes']==0
    if fault=='queue-busy':
        with pytest.raises(RuntimeErrorBase,match='no automatic resend'):e.taps.retire(e.operation,retire,'partial-retire')


def test_partial_retirement_lost_delete_response_recovers_absence_without_resend(partial):
    e,retire,original=partial;e.state['lost_delete']=True
    with pytest.raises(OSError,match='lost delete'):e.taps.retire(e.operation,retire,'partial-retire')
    value=e.taps.read(e.operation)
    assert value['items'][0]['proof'] is None and value['items'][0]['phase']=='remove_requested'
    assert e.taps.retire(e.operation,retire,'partial-retire')['phase']=='removed'
    assert e.state['deletes']==1
