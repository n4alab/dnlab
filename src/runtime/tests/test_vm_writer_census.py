"""Synthetic procfs and original service/QEMU receipts; no real processes."""
from copy import deepcopy
import errno
import os
import sqlite3

import pytest

from dnlab_runtime.manifest import Conflict, fingerprint
from dnlab_runtime.vm_template import TemplateError
from dnlab_runtime.vm_writer_census import DedicatedProcessInventory, SessionWriterCensus, UNITS
from dnlab_runtime.libvirt_account_process import AccountWorkerObserver
from test_vm_definition import definition, template, instance
from test_vm_storage import writer_record
from test_vm_directory_storage import storage as directory_storage, directories


@pytest.fixture
def proc_inventory(tmp_path):
    proc = tmp_path/'proc';proc.mkdir()
    (proc/'self').symlink_to(str(os.getpid()))
    own = proc/str(os.getpid());(own/'ns').mkdir(parents=True)
    context = dict(host_id='worker',boot_id='fake-boot',namespaces={})
    for name in ('pid','mnt','net','user'):
        p = own/'ns'/name;p.write_bytes(b'namespace')
        info = p.stat();context['namespaces'][name] = dict(device=info.st_dev,inode=info.st_ino)
    boot = proc/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('fake-boot\n')
    def status(pid,uid=1001,gid=1002,groups='993'):
        root = proc/str(pid);root.mkdir(exist_ok=True)
        (root/'status').write_text(f'Uid:\t{uid} {uid} {uid} {uid}\nGid:\t{gid} {gid} {gid} {gid}\nGroups:\t{groups}\n')
    status(os.getpid(),uid=0,gid=0,groups='0');status(1234);status(4321,uid=0,gid=0,groups='0')
    info = proc.stat();state = deepcopy(context)
    def make():return DedicatedProcessInventory(uid=1001,gid=1002,context=context,read_context=lambda:deepcopy(state),
        proc_identity=dict(device=info.st_dev,inode=info.st_ino),proc_root=str(proc))
    return make(),make,proc,status,state


def test_proc_inventory_selects_credentials_without_claiming_process_birth(proc_inventory):
    inventory,_,proc,_,_ = proc_inventory
    before = {str(p.relative_to(proc)):p.read_bytes() for p in proc.rglob('status')}
    assert inventory()==[dict(pid=1234,uids=[1001]*4,gids=[1002]*4,groups=[993])]
    assert {str(p.relative_to(proc)):p.read_bytes() for p in proc.rglob('status')}==before


@pytest.mark.parametrize('fault',['namespace','boot','status','symlink'])
def test_incomplete_or_changed_inventory_refuses(proc_inventory,fault):
    inventory,_,proc,_,state = proc_inventory
    if fault=='namespace':state['namespaces']['pid']['inode'] += 1
    elif fault=='boot':(proc/'sys/kernel/random/boot_id').write_text('new-boot')
    elif fault=='status':(proc/'1234/status').write_text('Uid: 1001\n')
    else:
        (proc/'1234').rename(proc/'original');(proc/'1234').symlink_to('original')
    with pytest.raises((Conflict,TemplateError,OSError)):inventory()


def test_supplementary_session_group_is_also_a_candidate(proc_inventory):
    inventory,_,_,status,_ = proc_inventory;status(4321,uid=0,gid=0,groups='0 1002')
    assert {row['pid'] for row in inventory()}=={1234,4321}


@pytest.mark.parametrize('error', [FileNotFoundError(errno.ENOENT,'gone'),
    ProcessLookupError(errno.ESRCH,'exited'),PermissionError(errno.EACCES,'denied'),
    OSError(errno.EIO,'unreadable')])
def test_process_exiting_during_status_read_is_distinct_from_incomplete_access(proc_inventory,monkeypatch,error):
    inventory,_,proc,_,_=proc_inventory;target=(proc/'1234').stat();read=AccountWorkerObserver._read_file
    before={str(p.relative_to(proc)):p.read_bytes() for p in proc.rglob('status')}
    def status(root,name,limit):
        info=os.fstat(root)
        if name=='status' and (info.st_dev,info.st_ino)==(target.st_dev,target.st_ino):raise error
        return read(root,name,limit)
    monkeypatch.setattr(AccountWorkerObserver,'_read_file',staticmethod(status))
    if isinstance(error,(FileNotFoundError,ProcessLookupError)):
        assert inventory()==[]
    else:
        with pytest.raises(type(error)):inventory()
    assert {str(p.relative_to(proc)):p.read_bytes() for p in proc.rglob('status')}==before


@pytest.fixture
def census(definition):
    definitions,birth,_,_,_,_ = definition
    namespaces = {name:dict(device=4,inode=i+100) for i,name in enumerate(('pid','mnt','net','user'))}
    services = {unit:dict(pid=i,start_ticks=i+100,boot_id='fake-boot',namespaces=deepcopy(namespaces),pidfd_alive=True,
        uids=[1001]*4,gids=[1001]*4,groups=[],executable_sha256='e'*64,argv=['synthetic'],environment={})
        for i,unit in enumerate(UNITS,10)}
    rows = [{key:value[key] for key in ('pid','uids','gids','groups')} for value in services.values()]
    state = dict(rows=deepcopy(rows),services=deepcopy(services),inventory_hook=None,observer_hook=None,calls=0)
    def inventory():
        result = deepcopy(state['rows'])
        if state['inventory_hook']:state['inventory_hook']()
        return result
    def observer(reference,record):
        def observe(original):
            state['calls'] += 1
            assert reference['birth']==original==record['birth']
            if state['observer_hook']:state['observer_hook']()
            return dict(birth=deepcopy(original),process=deepcopy(record['process']),config_sha256='f'*64)
        return observe
    driver = SessionWriterCensus(definitions,inventory=inventory,services=services,
        observe_services=lambda:deepcopy(state['services']),observer=observer)
    owner = definitions.read(birth['creator_operation_id'])
    storage = dict(id=birth['creator_operation_id'],birth=deepcopy(birth),definition_sha256=owner['request_fingerprint'])
    def boot():
        value = definitions.read(birth['creator_operation_id']);record = writer_record(birth)
        record['process']['boot_id'] = 'fake-boot'
        reference = dict(birth=deepcopy(birth),process_sha256=fingerprint(record['process']),uri='qemu:///session')
        value['boot'] = dict(phase='paused',process_record=record,reference=reference)
        with definitions.journal.transaction():definitions._save(birth['creator_operation_id'],value)
        state['rows'].append(dict(pid=record['process']['pid'],uids=[1001]*4,gids=[1001]*4,groups=[]))
        return record
    return driver,storage,state,boot,definitions


def test_no_guest_writer_with_only_original_daemons(census):
    driver,storage,state,_,_ = census
    before = driver.journal.db.total_changes
    assert driver(storage)==[] and state['calls']==0
    assert driver.journal.db.total_changes==before


def test_host_services_reuse_only_the_original_bounded_layout(census,monkeypatch):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id'])
    calls=[];observe=driver.observe_services
    def counted():calls.append(True);return observe()
    monkeypatch.setattr(driver,'observe_services',counted)
    assert driver.borrowed_services(original,counted) is None
    with driver.observe_layout(original):
        count=len(calls)
        for _ in range(10):
            result=driver.borrowed_services(original,counted)
            assert result==driver.services
            result[UNITS[0]]['start_ticks']+=1
        assert len(calls)==count
        assert driver.borrowed_services(original,lambda:observe()) is None
        changed=deepcopy(original);changed['lab_generation']+=1
        with pytest.raises(TemplateError,match='owner or generation'):
            driver.borrowed_services(changed,counted)
    assert len(calls)>count and driver.borrowed_services(original,counted) is None


def test_host_service_drift_after_borrowed_reads_refuses_whole_pass(census):
    driver,storage,state,_,definitions=census;original=definitions.read(storage['id'])
    before=definitions.journal.db.total_changes
    with pytest.raises(TemplateError,match='service generations changed'):
        with driver.observe_layout(original):
            assert driver.borrowed_services(original,driver.observe_services)==driver.services
            state['services'][UNITS[0]]['start_ticks']+=1
    assert driver._layout is None and definitions.journal.db.total_changes==before


def test_readonly_resource_pass_brackets_nested_readers_with_two_full_censuses(census,monkeypatch):
    driver,storage,state,boot,definitions=census
    writer=boot();original=definitions.read(storage['id']);calls=[];inventory=driver.inventory
    def counted():calls.append(True);return inventory()
    monkeypatch.setattr(driver,'inventory',counted)
    before=definitions.journal.db.total_changes
    with driver.observe_layout(original):
        for _ in range(10):assert driver(storage)==[writer]
        assert len(calls)==2
    assert len(calls)==4 and definitions.journal.db.total_changes==before
    assert driver(storage)==[writer] and len(calls)==6
    assert driver._layout is None


def test_foreign_writer_at_end_of_readonly_pass_refuses_admission(census):
    driver,storage,state,boot,definitions=census
    boot();original=definitions.read(storage['id']);before=definitions.journal.db.total_changes
    with pytest.raises(TemplateError,match='unqualified process'):
        with driver.observe_layout(original):
            driver(storage)
            state['rows'].append(dict(pid=9999,uids=[1001]*4,gids=[1001]*4,groups=[]))
    assert driver._layout is None and definitions.journal.db.total_changes==before


def test_readonly_pass_exception_cannot_leave_writer_receipt_cached(census):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id'])
    with pytest.raises(ValueError,match='consumer failed'):
        with driver.observe_layout(original):
            assert driver(storage)==[]
            raise ValueError('consumer failed')
    assert driver._layout is None and driver(storage)==[]


def test_nested_disk_read_uses_the_same_original_writer_pass(census,monkeypatch):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id'])
    calls=[];inventory=driver.inventory
    def counted():calls.append(True);return inventory()
    monkeypatch.setattr(driver,'inventory',counted)
    with driver.observe_layout(original):
        with driver.observe_layout(original):assert driver(storage)==[]
        assert len(calls)==2
    assert len(calls)==4 and driver._layout is None


def test_nested_resource_count_does_not_repeat_global_definition_scans(census,monkeypatch):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id'])
    scans=[];read=driver._definitions;counts=[]
    def counted(*args,**kwargs):scans.append(True);return read(*args,**kwargs)
    monkeypatch.setattr(driver,'_definitions',counted)
    before=definitions.journal.db.total_changes
    for resource_count in (1,9,18):
        scans.clear()
        with driver.observe_layout(original):
            entry=len(scans)
            for _ in range(resource_count):
                with driver.observe_layout(original):
                    assert driver(storage)==[]
                    assert driver.borrowed_services(original,driver.observe_services)==driver.services
            assert len(scans)==entry
        counts.append(len(scans))
    assert counts[0]>0 and counts==[counts[0]]*3
    assert driver._layout is None and definitions.journal.db.total_changes==before


@pytest.mark.parametrize('fault',['same-connection','other-connection','schema'])
def test_journal_writes_invalidate_layout_even_if_definition_bytes_are_unchanged(census,fault):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id']);db=definitions.journal.db
    with pytest.raises(TemplateError,match='generation changed'):
        with driver.observe_layout(original):
            if fault=='schema':db.execute('CREATE TABLE synthetic_layout_change (id INTEGER)')
            else:
                connection=db
                if fault=='other-connection':
                    path=db.execute('PRAGMA database_list').fetchone()[2]
                    connection=sqlite3.connect(path,isolation_level=None)
                try:
                    if connection is db:
                        connection.execute('UPDATE vm_definition_intents SET payload=payload WHERE id=?',(storage['id'],))
                    else:
                        # SQLite may elide a no-op UPDATE without changing
                        # data_version. Commit real changes, then restore the
                        # original bytes: the bounded snapshot must expire.
                        request=db.execute('SELECT request_id FROM vm_definition_intents WHERE id=?',(storage['id'],)).fetchone()[0]
                        connection.execute('UPDATE vm_definition_intents SET request_id=? WHERE id=?',(request+'-changed',storage['id']))
                        connection.execute('UPDATE vm_definition_intents SET request_id=? WHERE id=?',(request,storage['id']))
                finally:
                    if connection is not db:connection.close()
            driver(storage)
    assert driver._layout is None and definitions.read(storage['id'])==original
    assert driver(storage)==[]


@pytest.mark.parametrize('fault',['owner','generation'])
def test_nested_writer_pass_cannot_change_vm_or_generation(census,fault):
    driver,storage,_,_,definitions=census;original=definitions.read(storage['id'])
    changed=deepcopy(original)
    if fault=='owner':changed['birth']['creator_operation_id']='b'*32
    else:changed['lab_generation']+=1
    with pytest.raises(TemplateError,match='owner or generation'):
        with driver.observe_layout(original):
            with driver.observe_layout(changed):pytest.fail('foreign read was admitted')
    assert driver._layout is None


@pytest.mark.parametrize('native_inventory', [False, True])
def test_census_reuses_entry_proof_but_rechecks_each_call(census, monkeypatch, native_inventory):
    driver, storage, state, _, definitions = census
    if native_inventory:
        class Inventory(DedicatedProcessInventory):
            def __call__(self):return deepcopy(state['rows'])
        inventory = object.__new__(Inventory)
        inventory.uid = inventory.gid = 1001
        inventory.context = dict(host_id='worker', boot_id='fake-boot',
            namespaces=deepcopy(state['services'][UNITS[0]]['namespaces']))
        driver.inventory = inventory
    original, calls = definitions.session.proof, []
    def proof():
        calls.append(True)
        return original()
    monkeypatch.setattr(definitions.session, 'proof', proof)
    before = driver.journal.db.total_changes
    for attempt in (1, 2):
        assert driver(storage) == []
        # Binding and entry are one proof; the readonly exit stays fresh.
        assert len(calls) == attempt * 2
    assert driver.journal.db.total_changes == before


def test_census_refuses_changed_session_at_final_check(census, monkeypatch):
    driver, storage, _, _, definitions = census
    original, calls = definitions.session.proof, []
    def proof():
        calls.append(True)
        result = original()
        if len(calls) == 2:result['daemon']['boot_id'] = 'different-boot'
        return result
    monkeypatch.setattr(definitions.session, 'proof', proof)
    before = driver.journal.db.total_changes
    with pytest.raises(Conflict, match='session generation changed'):
        driver(storage)
    assert driver.journal.db.total_changes == before


def test_census_brackets_repeated_sdk_session_reads_without_authorizing_mutation(census,monkeypatch):
    driver,storage,state,boot,definitions=census;boot()
    session=definitions.session;proof=session.proof;calls=[]
    expected=definitions.read(storage['id'])['session_sha256']
    def counted():calls.append(True);return proof()
    monkeypatch.setattr(session,'proof',counted)
    def sdk_reads():
        for _ in range(20):session.verify(expected)
        with pytest.raises(TemplateError,match='mutation forbidden'):session.require_mutation()
    state['observer_hook']=sdk_reads
    before=definitions.journal.db.total_changes
    assert len(driver(storage))==1 and len(calls)==2
    session.require_mutation()
    assert len(driver(storage))==1 and len(calls)==4
    assert definitions.journal.db.total_changes==before


def test_failed_census_releases_borrowed_session_before_next_observation(census,monkeypatch):
    driver,storage,state,boot,definitions=census;boot()
    def fail():raise ValueError('original domain read failed')
    state['observer_hook']=fail
    with pytest.raises(ValueError,match='original domain read failed'):driver(storage)
    definitions.session.require_mutation()
    observe=definitions.session.observe
    def changed():
        value=observe();value['daemon']['start_ticks']+=1;return value
    monkeypatch.setattr(definitions.session,'observe',changed)
    with pytest.raises(Conflict,match='session generation changed'):driver(storage)


def test_original_registered_qemu_is_verified_before_and_after_census(census):
    driver,storage,state,boot,_ = census;record = boot()
    assert driver(storage)==[record] and state['calls']==2


@pytest.mark.parametrize('fault',['foreign-process','missing-daemon','changed-daemon','missing-qemu','changed-qemu','duplicate-pid'])
def test_unqualified_session_never_authorizes_storage(census,fault):
    driver,storage,state,boot,_ = census
    if fault in ('missing-qemu','changed-qemu'):boot()
    if fault=='foreign-process':state['rows'].append(dict(pid=999,uids=[1001]*4,gids=[1001]*4,groups=[]))
    elif fault=='missing-daemon':state['rows'].pop(0)
    elif fault=='changed-daemon':state['services'][UNITS[0]]['start_ticks'] += 1
    elif fault=='missing-qemu':state['rows'].pop()
    elif fault=='changed-qemu':state['rows'][-1]['uids'][1] = 0
    else:state['rows'].append(deepcopy(state['rows'][0]))
    with pytest.raises((Conflict,TemplateError)):driver(storage)


def test_inventory_drift_during_observation_refuses(census):
    driver,storage,state,_,_ = census
    state['inventory_hook'] = lambda:state['rows'].pop() if state['rows'] else None
    with pytest.raises(TemplateError,match='changed during'):driver(storage)


def test_vm_generation_change_during_observation_refuses(census):
    driver,storage,state,boot,definitions = census;boot()
    def change():
        value = definitions.read(storage['id']);value['diagnostic'] = 'changed'
        with definitions.journal.transaction():definitions._save(storage['id'],value)
    state['observer_hook'] = change
    with pytest.raises(TemplateError,match='generation changed'):driver(storage)


def test_uncertain_boot_without_record_does_not_prove_absence(census):
    driver,storage,_,_,definitions = census
    value = definitions.read(storage['id']);value['boot'] = dict(phase='start_requested',process_record=None)
    with definitions.journal.transaction():definitions._save(storage['id'],value)
    with pytest.raises(TemplateError,match='uncertain QEMU'):driver(storage)


def test_other_vm_owner_is_rejected_before_census(census):
    driver,storage,state,_,_ = census;storage['birth']['nonce'] = 'a'*32
    with pytest.raises(TemplateError,match='original VM owner'):driver(storage)
    assert state['calls']==0


def test_composed_directory_storage_checks_owner_without_readmitting_unrelated_processes(census,directory_storage,monkeypatch):
    _,_,state,_,_ = census
    storage,operation,files,_,_,_,definitions,_ = directory_storage
    services = deepcopy(state['services'])
    storage.writers = SessionWriterCensus(definitions,inventory=lambda:deepcopy(state['rows']),
        services=services,observe_services=lambda:deepcopy(state['services']))
    ready = storage.apply(operation)
    assert ready['phase']=='ready' and files['creates']==1
    state['rows'].append(dict(pid=999,uids=[1001]*4,gids=[1001]*4,groups=[]))
    before = definitions.journal.db.total_changes
    # Explicit admission still rejects the foreign actor. An established disk
    # read does not rerun it; native exclusion protects actual writer actions.
    with pytest.raises(TemplateError,match='unqualified process'):storage.writers(storage.read(operation))
    monkeypatch.setattr(storage.writers,'inventory',lambda:pytest.fail('established disk repeated global inventory'))
    assert storage.observe(operation)==ready
    assert files['creates']==1 and definitions.journal.db.total_changes==before


def test_standalone_formatter_checks_owner_without_unrelated_host_writer_census(census,directory_storage):
    _,_,state,_,_=census
    storage,operation,files,_,directory,_,definitions,_=directory_storage
    inventories=[]
    def inventory():inventories.append(True);return deepcopy(state['rows'])
    writers=SessionWriterCensus(definitions,inventory=inventory,services=state['services'],
        observe_services=lambda:deepcopy(state['services']))
    storage.writers=writers;preflight=directory.preflight;source=storage.read(operation)
    def host(value,*,mutating):
        assert writers(source)==[]
        return preflight(value,mutating=mutating)
    directory.preflight=host;before=definitions.journal.db.total_changes
    assert storage._overlay_preflight(source['items'][0],operation,mutating=True)==[]
    assert inventories==[] and writers._layout is None and files['creates']==0
    assert definitions.journal.db.total_changes==before
    state['rows'].append(dict(pid=99999,uids=[1001]*4,gids=[1001]*4,groups=[]))
    # Local pre-boot ownership is not a census of unrelated processes.
    assert storage._overlay_preflight(source['items'][0],operation,mutating=True)==[]
    with pytest.raises(TemplateError,match='unqualified process'):
        writers(source)
    assert files['creates']==0 and definitions.journal.db.total_changes==before


@pytest.mark.parametrize('fault',[None,'active','foreign-process'])
def test_previous_boot_inactive_owner_is_not_adopted_as_current_writer(census,monkeypatch,fault):
    driver,storage,state,boot,definitions=census
    original=definitions.apply(storage['id']);record=boot()
    value=definitions.read(storage['id']);value['boot']['process_record']['process']['boot_id']='previous-host-boot'
    value['boot']['reference']['process_sha256']=fingerprint(value['boot']['process_record']['process'])
    with definitions.journal.transaction():definitions._save(storage['id'],value)
    domain=definitions.connection.lookupByUUIDString(value['birth']['uuid'])
    monkeypatch.setattr(type(domain),'state',lambda self,flags:(1 if fault=='active' else 5,0),raising=False)
    if fault!='foreign-process':state['rows']=[r for r in state['rows'] if r['pid']!=record['process']['pid']]
    before=definitions.journal.db.total_changes
    if fault:
        with pytest.raises(TemplateError):driver(storage)
    else:
        assert driver(storage)==[] and state['calls']==0
    assert definitions.read(storage['id'])==value and definitions.journal.db.total_changes==before


def test_reserved_owner_without_boot_does_not_readmit_backend_or_claim_global_absence(census,monkeypatch):
    driver,storage,state,_,definitions=census
    def forbidden(*args,**kwargs):pytest.fail('unstarted owner requested backend or global writer admission')
    monkeypatch.setattr(definitions,'_session',forbidden)
    monkeypatch.setattr(driver,'inventory',forbidden)
    before=definitions.journal.db.total_changes
    assert driver.owner(storage)==[] and state['calls']==0
    assert definitions.journal.db.total_changes==before


def test_owned_writer_observation_does_not_scan_other_definitions_or_processes(census,monkeypatch):
    driver,storage,state,boot,definitions=census;record=boot()
    def forbidden(*args,**kwargs):pytest.fail('owned writer observation repeated global admission')
    monkeypatch.setattr(driver,'inventory',forbidden)
    monkeypatch.setattr(driver,'_definitions',forbidden)
    before=definitions.journal.db.total_changes
    assert driver.owner(storage)==[record] and state['calls']==1
    assert definitions.journal.db.total_changes==before


@pytest.mark.parametrize('fault',['owner','process','generation','uncertain'])
def test_owned_writer_observation_rejects_changed_original(census,fault):
    driver,storage,state,boot,definitions=census;boot()
    if fault=='owner':storage['birth']['nonce']='b'*32
    elif fault=='process':
        def changed():
            value=definitions.read(storage['id']);value['boot']['process_record']['process']['start_ticks']+=1
            with definitions.journal.transaction():definitions._save(storage['id'],value)
        state['observer_hook']=changed
    elif fault=='generation':
        def changed():
            value=definitions.read(storage['id']);value['diagnostic']='changed'
            with definitions.journal.transaction():definitions._save(storage['id'],value)
        state['observer_hook']=changed
    else:
        value=definitions.read(storage['id']);value['boot']=dict(phase='start_requested',process_record=None)
        with definitions.journal.transaction():definitions._save(storage['id'],value)
    with pytest.raises((Conflict,TemplateError)):driver.owner(storage)


def test_original_writer_observation_allows_unrelated_shared_mutations(census,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    driver,storage,state,boot,definitions=census;record=boot()
    def shared():
        with definitions.journal.execution_lock:return True
    with ThreadPoolExecutor(max_workers=1) as pool:
        state['observer_hook']=lambda:pool.submit(shared).result(timeout=2)
        assert driver.owner(storage)==[record]
