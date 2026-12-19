"""One host-interrupted saved VM: real journal/reducers, synthetic host only."""
from copy import deepcopy
import json
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.libvirt_boot_events import LibvirtBootEvents
from dnlab_runtime.manifest import RuntimeErrorBase, canonical, fingerprint
from dnlab_runtime.vm_boot import VMBootDriver
from dnlab_runtime.vm_managed_save import prepare_host_restore
from dnlab_runtime.vm_taps import VMTaps
from test_libvirt_boot_events import event_boot, boot, definition, template, instance
from test_vm_boot_managed_save import saved_proof

CURRENT_BOOT = '00000000-0000-4000-8000-000000000002'
PREVIOUS_BOOT = '00000000-0000-4000-8000-000000000001'
pytestmark=pytest.mark.parametrize('definition',[PREVIOUS_BOOT],indirect=True,ids=['historical-host'])

@pytest.fixture
def interrupted(event_boot, monkeypatch):
    e=event_boot;definitions=e.driver.definitions;journal=definitions.journal
    previous=definitions.session.proof();e.process['boot_id']=previous['daemon']['boot_id']
    original=e.driver.apply(e.operation)
    domain=e.state['domains'][original['birth']['uuid']]
    domain.active=0;e.state.update(cpu=5,managed_save=1)
    monkeypatch.setattr(type(domain),'autostart',lambda self:0,raising=False)
    monkeypatch.setattr(type(domain),'autostartOnce',lambda self:0,raising=False)
    current=deepcopy(previous);current['daemon'].update(boot_id=CURRENT_BOOT,pid=124,start_ticks=789)
    current['socket']['inode']+=100;current['directories']['runtime']['inode']+=100
    definitions.session.observe=lambda:deepcopy(current)
    names=[target.get('dev') for target in ET.fromstring(original['xml']).findall('devices/interface/target')]
    taps=dict(id=e.operation,birth=original['birth'],phase='retained',
        context=dict(boot_id=previous['daemon']['boot_id'],device=4,inode=100),
        items=[dict(phase='retained',spec=dict(tap=dict(name=name,ifindex=index+101,nonce=f'{index+1:032x}')))
               for index,name in enumerate(names)])
    # Only archived records are needed here. Native creation/retention schemas
    # and syscalls are exercised separately by the existing TAP suites.
    for table in ('vm_tap_intents','vm_tap_handoffs','vm_tap_actors'):
        journal.db.execute(f'CREATE TABLE {table} (id TEXT PRIMARY KEY,domain_uuid TEXT,payload TEXT,fingerprint TEXT)')
        value=taps if table=='vm_tap_intents' else dict(id=e.operation,birth=original['birth'])
        if table=='vm_tap_handoffs':value['tap_set']=deepcopy(taps)
        if table=='vm_tap_actors':
            value['command']=dict(birth=original['birth'],operation_id=e.operation)
            value['reference']=dict(token='9'*32,command_sha256=fingerprint(value['command']),
                process_record=dict(boot_id=previous['daemon']['boot_id'],pid=321,start_ticks=111,uid=0,gid=0,
                                    executable_sha256='1'*64,namespace_sha256='2'*64))
            actor=deepcopy(value)
        journal.db.execute(f'INSERT INTO {table} VALUES(?,?,?,?)',
            (e.operation,original['birth']['uuid'],canonical(value),fingerprint(value)))
    journal.db.execute('CREATE TABLE vm_tap_ifindices (ifindex INTEGER PRIMARY KEY,operation_id TEXT,interface_name TEXT)')
    journal.db.execute('CREATE TABLE vm_runtime_references (id TEXT PRIMARY KEY,operation_id TEXT UNIQUE,domain_uuid TEXT UNIQUE,payload TEXT,fingerprint TEXT)')
    reference=dict(id=actor['reference']['token'],birth=original['birth'],epoch_id='a'*32,epoch_sha256='b'*64,
                   command=actor['command'],reference=actor['reference'])
    journal.db.execute('INSERT INTO vm_runtime_references VALUES(?,?,?,?,?)',
        (reference['id'],e.operation,original['birth']['uuid'],canonical(reference),fingerprint(reference)))
    journal.db.execute('CREATE TABLE vm_tap_creators (id TEXT PRIMARY KEY,operation_id TEXT,payload TEXT,fingerprint TEXT)')
    journal.db.execute('CREATE TABLE vm_tap_retention_intents (id TEXT PRIMARY KEY,nonce TEXT,payload TEXT,fingerprint TEXT)')
    for index,name in enumerate(names):
        nonce=f'{index+1:032x}'
        creator=dict(id=nonce,birth=original['birth'],operation_id=e.operation,spec=dict(tap=dict(nonce=nonce)))
        retention=dict(spec=dict(nonce=nonce,name=name),phase='retained')
        journal.db.execute('INSERT INTO vm_tap_ifindices VALUES(?,?,?)',(index+101,e.operation,name))
        journal.db.execute('INSERT INTO vm_tap_creators VALUES(?,?,?,?)',
            (nonce,e.operation,canonical(creator),fingerprint(creator)))
        journal.db.execute('INSERT INTO vm_tap_retention_intents VALUES(?,?,?,?)',
            (nonce,nonce,canonical(retention),fingerprint(retention)))
    persistent=dict(id=e.operation,birth=original['birth'],phase='ready',spec=dict(path='/synthetic/original'))
    for table in ('vm_directory_intents','vm_storage_intents'):
        journal.db.execute(f'CREATE TABLE {table} (id TEXT PRIMARY KEY,domain_uuid TEXT,path TEXT,payload TEXT,fingerprint TEXT)')
        journal.db.execute(f'INSERT INTO {table} VALUES(?,?,?,?,?)',
            (e.operation,original['birth']['uuid'],persistent['spec']['path'],canonical(persistent),fingerprint(persistent)))
    context=dict(host_id=original['birth']['host_id'],boot_id=CURRENT_BOOT,namespaces={
        name:dict(device=4,inode=i+100) for i,name in enumerate(('pid','mnt','net','user'))})
    observed=dict(context=context,managed_save=saved_proof(e.driver,e.operation),
        directory_sha256=fingerprint(persistent),storage_sha256=fingerprint(persistent),
        taps_absent=names,writers_absent=True)
    feed=type(e.feed)();feed.id='b'*32;feed.queue=[];feed.sequence=0;feed.acknowledged=0
    source=LibvirtBootEvents(definitions,feed,runtime=SimpleNamespace(check=lambda:dict(epoch='new-epoch')),
        observer=e.driver.observer,clock=lambda:e.control['clock'],pause=e.source.pause,timeout=.03)
    driver=VMBootDriver(definitions,source=source,capture_started=e.driver.capture_started,
        observer=e.driver.observer,managed_save_observer=lambda value:deepcopy(observed['managed_save']))
    return SimpleNamespace(e=e,driver=driver,original=original,previous=previous,current=current,
        observed=observed,source=source,feed=feed,domain=domain,context=context)


def prepare(e, observe=None):
    return prepare_host_restore(e.driver,e.e.operation,'f'*32,previous_session=e.previous,
                                observe=observe or (lambda value:deepcopy(e.observed)))


def test_host_transition_preserves_ack_disk_claims_and_archives_only_original_taps(interrupted):
    e=interrupted;journal=e.driver.journal
    claims=[tuple(row) for row in journal.db.execute('SELECT * FROM resources ORDER BY key')]
    value=prepare(e)
    assert value['host_restore']['original']==e.original
    assert value['ack']==e.original['ack'] and value['creation_ack']==e.original['creation_ack']
    assert value['boot']['phase']=='prepared' and value['boot']['managed_save']==e.observed['managed_save']
    assert e.driver.definitions._session(value)==e.current
    assert value['boot_history'][-1]['shutdown'] is None
    assert [tuple(row) for row in journal.db.execute('SELECT * FROM resources ORDER BY key')]==claims
    for table,rows in value['host_restore']['tap_history'].items():
        assert rows and journal.db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]==0
    assert prepare(e)==value
    assert e.e.state['starts']==e.e.state['resumes']==1


@pytest.mark.parametrize('missing',['device','inode','boot_id'])
def test_incomplete_historical_namespace_cannot_be_archived_or_released(interrupted,missing):
    e=interrupted;journal=e.driver.journal
    original=e.driver.definitions.read(e.e.operation)
    value=json.loads(journal.db.execute('SELECT payload FROM vm_tap_intents WHERE id=?',(e.e.operation,)).fetchone()[0])
    value['context'].pop(missing)
    journal.db.execute('UPDATE vm_tap_intents SET payload=?,fingerprint=? WHERE id=?',
                      (canonical(value),fingerprint(value),e.e.operation))
    claims=[tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]
    before=journal.db.total_changes
    with pytest.raises(RuntimeErrorBase):prepare(e)
    assert journal.db.total_changes==before and e.driver.definitions.read(e.e.operation)==original
    assert [tuple(row) for row in journal.db.execute('SELECT * FROM vm_tap_ifindices')]==claims
    assert json.loads(journal.db.execute('SELECT payload FROM vm_tap_intents WHERE id=?',(e.e.operation,)).fetchone()[0])==value
    assert e.e.state['starts']==e.e.state['resumes']==1


@pytest.mark.parametrize('kind', ['storage', 'resources', 'persistent_taps'])
def test_bounded_resource_reads_use_current_session_after_host_restore(interrupted, monkeypatch, kind):
    from dnlab_runtime.vm_directory_storage import DirectoryVMStorage
    from dnlab_runtime.vm_storage import VMStorage
    from dnlab_runtime.vm_resources import VMResourcePreflight
    from dnlab_runtime.vm_taps import PersistentVMTaps
    e=interrupted;value=prepare(e);definitions=e.driver.definitions
    class Admitted(Exception):pass
    def admitted(*args, **kwargs):
        assert definitions.session.verify(fingerprint(e.current))==e.current
        raise Admitted
    if kind=='storage':
        control=DirectoryVMStorage.__new__(DirectoryVMStorage)
        control.writers=lambda value:[]
        monkeypatch.setattr(VMStorage,'observe',admitted)
    elif kind=='resources':
        control=VMResourcePreflight.__new__(VMResourcePreflight)
        control.operation=e.e.operation
        monkeypatch.setattr(definitions,'_fence',admitted)
    else:
        control=PersistentVMTaps.__new__(PersistentVMTaps)
        control.read=lambda operation:dict(phase='retained')
        control._host=admitted
    control.definitions=definitions;control.journal=definitions.journal
    with pytest.raises(Admitted):
        control(value) if kind=='resources' else control.observe(e.e.operation)
    assert definitions.read(e.e.operation)==value


@pytest.mark.parametrize('fault',['same_boot','profile','save','writer','tap','disk','checkpoint','event','closed'])
def test_conflict_keeps_original_checkpoint_and_tap_claims(interrupted,fault):
    e=interrupted;before=e.driver.definitions.read(e.e.operation)
    old=[tuple(row) for row in e.driver.journal.db.execute('SELECT * FROM vm_tap_intents')]
    if fault=='same_boot':e.current['daemon']['boot_id']=e.previous['daemon']['boot_id']
    elif fault=='profile':e.current['config_sha256']='f'*64
    elif fault=='save':e.observed['managed_save']['definition_sha256']='f'*64
    elif fault=='writer':e.observed['writers_absent']=False
    elif fault=='tap':e.observed['taps_absent']=e.observed['taps_absent'][:-1]
    elif fault=='disk':e.observed['storage_sha256']='f'*64
    calls=[]
    def observe(value):
        calls.append(True)
        result=deepcopy(e.observed)
        if fault=='checkpoint' and len(calls)>1:result['writers_absent']=False
        if fault=='event' and len(calls)>1:e.feed.emit(2,0)
        if fault=='closed' and len(calls)>1:
            from test_vm_definition_fences import install_fence
            install_fence(e.driver.journal,'closing')
        return result
    with pytest.raises(RuntimeErrorBase):prepare(e,observe)
    assert e.driver.definitions.read(e.e.operation)==before
    assert [tuple(row) for row in e.driver.journal.db.execute('SELECT * FROM vm_tap_intents')]==old
    assert e.e.state['starts']==e.e.state['resumes']==1


def test_persistent_directory_observation_uses_new_context_only_for_exact_original_birth(interrupted):
    from dnlab_runtime.vm_directories import VMDirectories
    e=interrupted;value=prepare(e)
    row=e.driver.journal.db.execute('SELECT payload FROM vm_directory_intents WHERE id=?',(e.e.operation,)).fetchone()
    directory=json.loads(row['payload'])
    control=VMDirectories.__new__(VMDirectories)
    control.window=SimpleNamespace(receipt=dict(context=dict(boot_id='historical')))
    assert control.observation_context(directory,value)==e.context
    changed=deepcopy(directory);changed['phase']='creating'
    with pytest.raises(RuntimeErrorBase):control.observation_context(changed,value)
    changed=deepcopy(directory);changed['spec']['path']='/another'
    with pytest.raises(RuntimeErrorBase):control.observation_context(changed,value)


def test_new_tap_intent_uses_same_nic_names_with_fresh_nonce_and_ifindex(interrupted):
    e=interrupted;value=prepare(e)
    prepared,requests=prepare_new_taps(e,value)
    assert prepared['phase']=='prepared' and [item['spec']['tap'] for item in prepared['items']]==requests
    assert e.driver.definitions.read(e.e.operation)==value


def prepare_new_taps(e,value):
    context=dict(boot_id=e.context['boot_id'],**e.context['namespaces']['net'])
    def preflight(source):
        return dict(definition_sha256=source['definition_sha256'],session_sha256=value['session_sha256'],
            context_sha256=fingerprint(context),session_namespace_verified=True,guest_writers_absent=True)
    endpoints=SimpleNamespace(observe=lambda *args:None,create=lambda *args:None,recover=lambda *args:None)
    taps=VMTaps(e.driver.definitions,endpoints=endpoints,read_context=lambda:context,preflight=preflight)
    requests=[dict(name=name,ifindex=index+501,nonce=f'{index+50:032x}',vnet_header=True)
              for index,name in enumerate(e.observed['taps_absent'])]
    prepared=taps.prepare(e.e.operation,context,requests)
    return prepared,requests


@pytest.mark.parametrize('fault',[None,'creator','creating','resources'])
def test_unarmed_restore_refreshes_only_lost_interval_and_archives_original_reference(interrupted,monkeypatch,fault):
    from dnlab_runtime.vm_managed_save import reobserve_prepared_restore
    e=interrupted;value=prepare(e);prepare_new_taps(e,value)
    # Reproduce the operational predecessor that had not archived this row.
    original_reference=value['host_restore']['tap_history'].pop('vm_runtime_references')[0]
    with e.driver.journal.transaction():
        e.driver.definitions._save(e.e.operation,value)
        e.driver.journal.db.execute('INSERT INTO vm_runtime_references VALUES(?,?,?,?,?)',
            tuple(original_reference[k] for k in ('id','operation_id','domain_uuid','payload','fingerprint')))
    feed=type(e.feed)();feed.id='c'*32;feed.queue=[];feed.sequence=0;feed.acknowledged=0
    source=LibvirtBootEvents(e.driver.definitions,feed,runtime=SimpleNamespace(check=lambda:dict(epoch='third-epoch')),
        observer=e.driver.observer,clock=lambda:e.e.control['clock'],pause=e.source.pause,timeout=.03)
    driver=VMBootDriver(e.driver.definitions,source=source,capture_started=e.driver.capture_started,
                       observer=e.driver.observer,managed_save_observer=e.driver.managed_save_observer)
    db=driver.journal.db
    if fault=='creator':
        actor=json.loads(value['host_restore']['tap_history']['vm_tap_actors'][0]['payload'])
        db.execute('INSERT INTO vm_tap_actors VALUES(?,?,?,?)',
            (e.e.operation,value['birth']['uuid'],canonical(actor),fingerprint(actor)))
    if fault=='creating':
        row=db.execute('SELECT payload FROM vm_tap_intents WHERE id=?',(e.e.operation,)).fetchone()
        taps=json.loads(row['payload']);taps['phase']='creating';taps['items'][0]['phase']='create_requested'
        db.execute('UPDATE vm_tap_intents SET payload=?,fingerprint=? WHERE id=?',
                   (canonical(taps),fingerprint(taps),e.e.operation))
    observation=deepcopy(e.observed)
    if fault=='resources':observation['writers_absent']=False
    if fault:
        with pytest.raises(RuntimeErrorBase):
            reobserve_prepared_restore(driver,e.e.operation,observe=lambda value:deepcopy(observation))
        assert driver.definitions.read(e.e.operation)==value
        assert db.execute('SELECT 1 FROM vm_runtime_references').fetchone() is not None
        return
    result=reobserve_prepared_restore(driver,e.e.operation,observe=lambda value:deepcopy(observation))
    assert result['boot']==value['boot'] and result['ack']==value['ack']
    assert result['host_restore']['events']['feed_id']==feed.id
    assert result['host_restore']['events']['previous_boundary']==value['host_restore']['events']
    assert result['host_restore']['tap_history']['vm_runtime_references']==[original_reference]
    assert result['boot_history'][-1]['events']==result['host_restore']['events']
    assert db.execute('SELECT 1 FROM vm_runtime_references').fetchone() is None
    assert e.e.state['starts']==e.e.state['resumes']==1
    result=run_restore(e,driver,source,feed,monkeypatch)
    assert result['boot']['phase']=='running' and result['boot']['source_id']==value['boot']['source_id']


def test_restored_boot_uses_new_collector_without_inventing_guest_stop(interrupted,monkeypatch):
    e=interrupted;value=prepare(e);state=e.e.state
    old_source=e.source._stored_source(e.original['boot']['source_id'])
    assert old_source['phase']=='stopped' and 'no ordinary guest shutdown' in old_source['reason']
    result=run_restore(e,e.driver,e.source,e.feed,monkeypatch)
    assert result['boot']['phase']=='running' and result['boot']['source_id']==value['boot']['source_id']
    assert e.source.tracker.read(result['boot']['source_id'])['monitor_id']==e.source.tracker.monitor_id
    assert result['host_restore']['original']==e.original and result['boot_history'][-1]['shutdown_id'] is None
    assert state['starts']==state['resumes']==2


@pytest.mark.parametrize('phase',['prepared','arming_requested'])
@pytest.mark.parametrize('fault',[None,'controller','kernel','writers','save','armed-source'])
def test_unstarted_restore_reobserves_original_retained_taps_without_recreation(
        interrupted,definition,phase,fault):
    from test_vm_persistent_taps import persistent_case
    from dnlab_runtime.vm_managed_save import reobserve_prepared_restore
    e=interrupted;prepare(e);definitions=e.driver.definitions
    taps=persistent_case(definition)
    scope=dict(boot_id=CURRENT_BOOT,**e.context['namespaces']['net'])
    taps.state['scope']=scope
    taps.taps.preflight=lambda value:dict(definition_sha256=value['definition_sha256'],
        session_sha256=definitions.read(value['id'])['session_sha256'],
        context_sha256=fingerprint(scope),session_namespace_verified=True,guest_writers_absent=True)
    taps.taps.prepare(e.e.operation,scope,taps.requests)
    retained=taps.taps.apply(e.e.operation)
    if phase=='arming_requested' or fault=='armed-source':
        current=e.driver._advance(e.e.operation,'prepared','arming_requested')
        if fault=='armed-source':e.source.arm(current)
        else:e.driver._error(e.e.operation,ValueError('lost empty observation interval'))
    value=definitions.read(e.e.operation)
    feed=type(e.feed)();feed.id='c'*32;feed.queue=[];feed.sequence=feed.acknowledged=0
    source=LibvirtBootEvents(definitions,feed,runtime=SimpleNamespace(check=lambda:dict(epoch='third-epoch')),
        observer=e.driver.observer,clock=lambda:e.e.control['clock'],pause=e.source.pause,timeout=.03)
    driver=VMBootDriver(definitions,source=source,capture_started=e.driver.capture_started,
        observer=e.driver.observer,managed_save_observer=e.driver.managed_save_observer)
    observation=deepcopy(e.observed);observation.pop('taps_absent')
    observation['taps_retained_sha256']=fingerprint(retained)
    if fault=='kernel':next(iter(taps.state['links'].values()))['kernel_identity']['inode']+=1
    if fault=='writers':observation['writers_absent']=False
    if fault=='save':observation['managed_save']['sha256']='0'*64
    links=deepcopy(taps.state['links']);creates=taps.state['creates'];before=driver.journal.db.total_changes
    args=dict(observe=lambda original:deepcopy(observation),
              persistent_taps=None if fault=='controller' else taps.taps)
    if fault:
        with pytest.raises(RuntimeErrorBase):reobserve_prepared_restore(driver,e.e.operation,**args)
        assert definitions.read(e.e.operation)==value and driver.journal.db.total_changes==before
    else:
        result=reobserve_prepared_restore(driver,e.e.operation,**args)
        assert result['boot']['phase']=='prepared' and result['boot']['source_ack'] is None
        assert result['boot']['source_id']==value['boot']['source_id']
        assert result['host_restore']['events']['previous_boundary']==value['host_restore']['events']
        assert result['host_restore']['events']['retained_taps_sha256']==fingerprint(retained)
        if phase=='arming_requested':assert result['host_restore']['events']['unarmed_boot']==value['boot']
        # The refreshed interval admits one fresh arm, never a QEMU start.
        current=driver._advance(e.e.operation,'prepared','arming_requested');source.arm(current)
        assert e.e.state['starts']==e.e.state['resumes']==1
    assert taps.taps.read(e.e.operation)==retained and taps.state['links']==links
    assert taps.state['creates']==creates and taps.state['deletes']==0


def run_restore(e,driver,source,feed,monkeypatch):
    state=e.e.state;state['tracker']=source.tracker
    e.e.process.update(boot_id=CURRENT_BOOT,start_ticks=5679)
    def start(self, flags):
        assert flags==5;self.active=1;state.update(cpu=3,starts=state['starts']+1,managed_save=0)
        feed.emit(2,2);feed.emit(3,0);return 0
    def resume(self):
        state.update(cpu=1,resumes=state['resumes']+1);feed.emit(4,0);return 0
    monkeypatch.setattr(type(e.domain),'createWithFlags',start)
    monkeypatch.setattr(type(e.domain),'resume',resume)
    capture=driver.capture_started
    def captured(value,domain):
        source.creation_request(value,domain)
        return capture(value,domain)
    driver.capture_started=captured
    return driver.apply(e.e.operation)


def test_persistent_tap_allocation_requires_unarmed_validated_host_restore(interrupted):
    from dnlab_runtime.vm_taps import PersistentVMTaps
    e=interrupted;control=PersistentVMTaps.__new__(PersistentVMTaps)
    assert control._allocation_allowed(e.original) is False
    value=prepare(e)
    assert control._allocation_allowed(value) is True
    changed=deepcopy(value);changed['boot']['phase']='arming_requested'
    assert control._allocation_allowed(changed) is False
    changed=deepcopy(value);changed['host_restore']['current_session']['daemon']['uid']+=1
    with pytest.raises(RuntimeErrorBase):control._allocation_allowed(changed)


@pytest.mark.parametrize('fault',[None,'pre-call','worker','writers','error','save','source','active'])
def test_only_terminal_fd_restore_rejection_can_refresh_owned_retained_taps(interrupted,definition,monkeypatch,fault):
    from test_vm_persistent_taps import persistent_case
    from dnlab_runtime.vm_managed_save import reobserve_prepared_restore
    e=interrupted;prepared=prepare(e);definitions=e.driver.definitions
    taps=persistent_case(definition)
    scope=dict(boot_id=CURRENT_BOOT,**e.context['namespaces']['net'])
    taps.scope=scope;taps.state['scope']=scope
    # The synthetic preflight closes over the original scope dictionary.
    taps.taps.preflight=lambda value:dict(definition_sha256=value['definition_sha256'],
        session_sha256=definitions.read(value['id'])['session_sha256'],context_sha256=fingerprint(scope),
        session_namespace_verified=True,guest_writers_absent=True)
    retained=taps.taps.prepare(e.e.operation,scope,taps.requests);retained=taps.taps.apply(e.e.operation)
    value=e.driver._advance(e.e.operation,'prepared','arming_requested')
    ack=e.source.arm(value)
    e.driver._advance(e.e.operation,'arming_requested','armed',source_ack=ack)
    failed=e.driver._advance(e.e.operation,'armed','start_requested')
    e.driver._error(e.e.operation,type('libvirtError',(Exception,),{})())
    if fault=='pre-call':e.driver._error(e.e.operation,type('TemplateError',(Exception,),{})())
    failed=definitions.read(e.e.operation);source=e.source._stored_source(failed['boot']['source_id'])
    feed=type(e.feed)();feed.id='c'*32;feed.queue=[];feed.sequence=feed.acknowledged=0
    current=LibvirtBootEvents(definitions,feed,runtime=SimpleNamespace(check=lambda:dict(epoch='third-epoch')),
        observer=e.driver.observer,clock=lambda:e.e.control['clock'],pause=e.source.pause,timeout=.03)
    driver=VMBootDriver(definitions,source=current,capture_started=e.driver.capture_started,
        observer=e.driver.observer,managed_save_observer=e.driver.managed_save_observer)
    proof=dict(definition_sha256=fingerprint(failed),source_sha256=fingerprint(source),
        returned_error="internal error: unable to execute QEMU command 'migrate-incoming': fd: migration to a file is not supported. Use file: instead.",
        worker_exited=True,writers_absent=True,saved_ram_unchanged=True)
    if fault=='pre-call':proof['returned_error']='initial VM start must pause CPUs'
    if fault=='worker':proof['worker_exited']=False
    if fault=='writers':proof['writers_absent']=False
    if fault=='error':proof['returned_error']='response lost'
    if fault=='save':proof['saved_ram_unchanged']=False
    if fault=='source':proof['source_sha256']='a'*64
    if fault=='active':e.e.state['cpu']=1
    arguments=dict(observe=lambda value:deepcopy(e.observed),persistent_taps=taps.taps,
                   rejected_start=lambda value,source:deepcopy(proof))
    before=definitions.journal.db.total_changes;links=deepcopy(taps.state['links'])
    if fault not in (None,'pre-call'):
        with pytest.raises(RuntimeErrorBase):reobserve_prepared_restore(driver,e.e.operation,**arguments)
        assert definitions.read(e.e.operation)==failed
        assert current._stored_source(source['id'])==source
        assert definitions.journal.db.total_changes==before
    else:
        value=reobserve_prepared_restore(driver,e.e.operation,**arguments)
        assert value['boot']['phase']=='prepared' and value['boot']['source_ack'] is None
        assert value['boot']['managed_save']==failed['boot']['managed_save']
        assert value['boot']['source_id']==failed['boot']['source_id']
        assert value['host_restore']['events']['rejected_restore']==dict(boot=failed['boot'],source=source,observation=proof)
        assert not definitions.journal.db.execute('SELECT 1 FROM vm_libvirt_boot_sources WHERE id=?',(source['id'],)).fetchone()
        assert taps.taps.read(e.e.operation)==retained
        # A fresh arm is now allowed. No start/resume or TAP create was repeated.
        value=driver._advance(e.e.operation,'prepared','arming_requested');current.arm(value)
        assert e.e.state['starts']==e.e.state['resumes']==1
    assert taps.state['links']==links


@pytest.mark.parametrize('fault',[None,'implicit','save-present','wrong-proof','writers','generation'])
def test_explicit_cold_host_restart_preserves_disks_and_never_discards_ram(interrupted,fault):
    e=interrupted;e.e.state['managed_save']=0;e.observed['managed_save']=None
    if fault=='save-present':e.e.state['managed_save']=1
    if fault=='wrong-proof':e.observed['managed_save']={'unqualified':'save'}
    if fault=='writers':e.observed['writers_absent']=False
    if fault=='generation':e.previous['daemon']['boot_id']=CURRENT_BOOT
    before=e.driver.journal.db.total_changes
    arguments=dict(previous_session=e.previous,observe=lambda value:deepcopy(e.observed),cold_boot=fault!='implicit')
    if fault:
        with pytest.raises(RuntimeErrorBase):prepare_host_restore(e.driver,e.e.operation,'f'*32,**arguments)
        assert e.driver.definitions.read(e.e.operation)==e.original
        assert e.driver.journal.db.total_changes==before
    else:
        value=prepare_host_restore(e.driver,e.e.operation,'f'*32,**arguments)
        assert 'managed_save' not in value['boot']
        assert value['host_restore']['events']['kind']=='reconciled-host-cold-boot-v1'
        assert value['creation_ack']==e.original['creation_ack'] and value['birth']==e.original['birth']
        assert value['boot_history'][-1]['shutdown'] is None
        assert prepare_host_restore(e.driver,e.e.operation,'f'*32,**arguments)==value
        with pytest.raises(RuntimeErrorBase,match='mode differs'):
            prepare_host_restore(e.driver,e.e.operation,'f'*32,previous_session=e.previous,observe=arguments['observe'])
    assert e.e.state['starts']==e.e.state['resumes']==1


def test_cold_host_restart_uses_booted_events_and_one_paused_start(interrupted,monkeypatch):
    e=interrupted;e.e.state['managed_save']=0;e.observed['managed_save']=None
    value=prepare_host_restore(e.driver,e.e.operation,'f'*32,previous_session=e.previous,
                              observe=lambda value:deepcopy(e.observed),cold_boot=True)
    state=e.e.state;e.e.process.update(boot_id=CURRENT_BOOT,pid=2345,start_ticks=7890)
    def start(self,flags):
        assert flags==1 and state['cpu']==5
        self.active=1;state.update(cpu=3,starts=state['starts']+1)
        e.feed.emit(2,0);e.feed.emit(3,0)
        return 0
    def resume(self):
        assert state['cpu']==3
        state.update(cpu=1,resumes=state['resumes']+1);e.feed.emit(4,0)
        return 0
    monkeypatch.setattr(type(e.domain),'createWithFlags',start)
    monkeypatch.setattr(type(e.domain),'resume',resume)
    running=e.driver.apply(e.e.operation)
    assert running['boot']['phase']=='running' and 'managed_save' not in running['boot']
    assert state['starts']==state['resumes']==2
    assert e.driver.apply(e.e.operation)==running
