"""Paused boot checkpoints with SDK and host providers entirely synthetic."""
from contextlib import contextmanager
from copy import deepcopy

import pytest

from dnlab_runtime.libvirt_observer import LibvirtDomainObserver, creation_reference
from dnlab_runtime.manifest import Conflict, fingerprint
from dnlab_runtime.vm_boot import VMBootDriver, creation_state
from dnlab_runtime.vm_events import VMEventTracker
from dnlab_runtime.vm_template import TemplateError
from test_vm_definition import definition, template, instance
from test_vm_definition_fences import install_fence


@pytest.fixture
def boot(definition, monkeypatch):
    definitions, birth, xml, state, _, domain_type = definition
    operation = birth['creator_operation_id']
    original = definitions.apply(operation)
    domain = state['domains'][birth['uuid']]
    state.update(cpu=5, managed_save=0, starts=0, resumes=0, lost_start=False,
                 lost_resume=False, monitor_alive=True, receipts=[], armed=False)
    process = dict(boot_id='synthetic-boot', pid=1234, start_ticks=5678, executable_sha256='e'*64)

    class Process:
        @contextmanager
        def capture(self, observed_birth):
            assert observed_birth == birth
            yield deepcopy(process)

    def observe(reference, process_record):
        assert process_record['birth'] == birth
        assert fingerprint(process_record['process']) == reference['process_sha256']
        return LibvirtDomainObserver(definitions.connection, reference,
                                     xml_inactive_flag=2, process=Process())

    class Source:
        def arm(self, value):
            assert value['boot']['phase'] == 'arming_requested'
            assert definitions.read(operation)['boot'] == value['boot']
            assert domain.active == 0
            state['armed'] = True
            ack = dict(source_id=value['boot']['source_id'], collector_id='f'*32,
                       request_fingerprint=value['request_fingerprint'],
                       birth_sha256=fingerprint(birth), ready=True)
            state['receipts'].append(deepcopy(ack))
            return ack

        def activate(self, value):
            assert state['cpu'] == creation_state(value)
            assert definitions.read(operation)['boot']['reference'] == value['boot']['reference']
            assert definitions.read(operation)['boot']['process_record'] == value['boot']['process_record']
            tracker = VMEventTracker(definitions.journal, driver.observer(value['boot']['reference'], value['boot']['process_record']))
            tracked = tracker.begin(value['boot']['source_id'], birth)
            assert tracked['guest_readiness'] == 'unknown'
            state['tracker'] = tracker
            ack = dict(source_id=value['boot']['source_id'], collector_id='f'*32,
                       reference_sha256=fingerprint(value['boot']['reference']),
                       process_record_sha256=fingerprint(value['boot']['process_record']), active=True)
            state['receipts'].append(deepcopy(ack))
            return ack

        def verify(self, receipt):
            return state['monitor_alive'] and receipt in state['receipts']

    def start(self, flags):
        value=definitions.read(operation)
        assert flags == (5 if 'managed_save' in value['boot'] else (1 if creation_state(value)==3 else 0)) and state['armed']
        assert definitions.read(operation)['boot']['phase'] == 'start_requested'
        state['starts'] += 1
        self.active = 1
        state['cpu'] = 3 if flags&1 else 1
        if state['lost_start']:raise OSError('lost start response')
        return 0

    def resume(self):
        saved = definitions.read(operation)['boot']
        assert saved['phase'] == 'resume_requested'
        assert saved['reference'] and saved['activation_ack']['active'] is True
        assert state['tracker'].read(saved['source_id'])['phase'] == 'active'
        state['resumes'] += 1
        state['cpu'] = 1
        if state['lost_resume']:raise OSError('lost resume response')
        return 0

    monkeypatch.setattr(domain_type, 'XMLDesc', lambda self, flag: self.xml)
    monkeypatch.setattr(domain_type, 'state', lambda self, flag: (state['cpu'], 0), raising=False)
    monkeypatch.setattr(domain_type, 'hasManagedSaveImage', lambda self, flag: state['managed_save'], raising=False)
    monkeypatch.setattr(domain_type, 'createWithFlags', start, raising=False)
    monkeypatch.setattr(domain_type, 'resume', resume, raising=False)

    def capture(value, current):
        assert current is domain and state['cpu'] == creation_state(value)
        assert definitions.read(operation)['boot']['phase'] == 'start_requested'
        reference = creation_reference(birth, uri=state['uri'], persistent_xml=xml, live_xml=xml, process=process)
        record = dict(birth=deepcopy(birth), process=deepcopy(process), uid=1001, gid=1001,
                      cmdline_sha256='a'*64, namespaces={name:dict(device=4,inode=index)
                          for index,name in enumerate(('pid','mnt','net','user'),1)})
        return dict(reference=reference, process_record=record)

    driver = VMBootDriver(definitions, source=Source(), capture_started=capture, observer=observe)
    # These regression cases exercise authentic pre-ordinary-start records.
    # Native-factory tests use the current driver, and new ordinary cases below
    # restore its current intent builder explicitly.
    def historical(value):
        result=VMBootDriver._new_boot(value);result.pop('start_mode');return result
    driver._new_boot=historical
    return driver, operation, state, process, original


def test_paused_boot_persists_original_process_and_events_before_resume(boot):
    driver, operation, state, process, original = boot
    result = driver.apply(operation)
    assert result['boot']['phase'] == 'running'
    assert result['birth'] == original['birth'] and result['lab_generation'] == original['lab_generation']
    assert result['request_fingerprint'] == original['request_fingerprint']
    assert result['boot']['process_record']['process'] == process
    assert driver.apply(operation) == result
    assert state['starts'] == state['resumes'] == 1
    assert state['calls'].count(('define',)) == 1


def test_ordinary_boot_metadata_is_transactional_without_global_execution_gate(boot,monkeypatch):
    driver,operation,state,_,_=boot;driver._new_boot=VMBootDriver._new_boot
    save=driver.definitions._save;seen=[];gate=driver.journal.execution_lock
    def metadata(key,value):
        phase=value.get('boot',{}).get('phase')
        if phase and phase!='prepared':
            assert driver.journal.db.in_transaction
            assert not getattr(gate.local,'depth',0),'ordinary metadata retained the common effect gate'
            seen.append(phase)
        return save(key,value)
    monkeypatch.setattr(driver.definitions,'_save',metadata)
    assert driver.apply(operation)['boot']['phase']=='running'
    assert seen==['arming_requested','armed','start_requested','started','activation_requested','running']
    assert state['starts']==1 and state['resumes']==0


def test_start_uses_fresh_native_fields_without_duplicate_session_readmission_under_gate(boot,monkeypatch):
    driver,operation,state,_,_=boot;driver._new_boot=VMBootDriver._new_boot
    session=driver.definitions.session;observation=session.readonly_observation;gate=driver.journal.execution_lock
    @contextmanager
    def admitted(binding):
        if driver.definitions.read(operation).get('boot',{}).get('phase')=='start_requested':
            assert not getattr(gate.local,'depth',0),'native effect repeated full session readmission'
        with observation(binding) as proof:yield proof
    monkeypatch.setattr(session,'readonly_observation',admitted)
    assert driver.apply(operation)['boot']['phase']=='running'
    assert state['starts']==1 and state['resumes']==0


@pytest.mark.parametrize('fault',['active','saved-ram','xml'])
def test_native_start_rechecks_original_domain_after_admission(boot,monkeypatch,fault):
    driver,operation,state,_,original=boot;driver._new_boot=VMBootDriver._new_boot
    verify=driver.source.verify;domain=state['domains'][original['birth']['uuid']]
    def changed(ack):
        result=verify(ack)
        if driver.definitions.read(operation).get('boot',{}).get('phase')=='start_requested':
            if fault=='active':domain.active=1
            elif fault=='saved-ram':state['managed_save']=1
            else:domain.xml=domain.xml.replace("managed='no'","managed='yes'").replace('managed="no"','managed="yes"')
        return result
    monkeypatch.setattr(driver.source,'verify',changed)
    with pytest.raises((Conflict,TemplateError)):driver.apply(operation)
    assert state['starts']==state['resumes']==0
    saved=driver.definitions.read(operation)
    assert saved['boot']['phase']=='start_requested' and saved['boot']['recovery_required']


@pytest.mark.parametrize('running',[False,True])
def test_domain_admission_reuses_session_for_nested_reads_but_not_next_mutation(boot,monkeypatch,running):
    driver,operation,state,_,_=boot
    value=driver.apply(operation) if running else driver.prepare(operation)
    session=driver.definitions.session;observe=session.observe;calls=[]
    def counted():calls.append(True);return observe()
    monkeypatch.setattr(session,'observe',counted)
    domain=state['domains'][value['birth']['uuid']]
    original=domain.state if running else domain.hasManagedSaveImage
    def nested(self,flags):
        for _ in range(10):driver.definitions._session(value)
        with pytest.raises(TemplateError,match='mutation forbidden'):session.require_mutation()
        return original(flags)
    monkeypatch.setattr(type(domain),'state' if running else 'hasManagedSaveImage',nested)
    result=driver._instance(value,1) if running else driver._inactive(value)
    assert result is domain and len(calls)==2
    session.require_mutation()
    if running:driver._instance(value,1)
    else:driver._inactive(value)
    assert len(calls)==4


@pytest.mark.parametrize('running',[False,True])
def test_domain_admission_rejects_service_change_before_returning_handle(boot,monkeypatch,running):
    driver,operation,state,_,_=boot
    value=driver.apply(operation) if running else driver.prepare(operation)
    session=driver.definitions.session;observe=session.observe;changed=[]
    def current():
        proof=deepcopy(observe())
        if changed:proof['daemon']['start_ticks']+=1
        return proof
    monkeypatch.setattr(session,'observe',current)
    domain=state['domains'][value['birth']['uuid']]
    original=domain.state if running else domain.hasManagedSaveImage
    def drift(self,flags):
        result=original(flags);changed.append(True);return result
    monkeypatch.setattr(type(domain),'state' if running else 'hasManagedSaveImage',drift)
    before=driver.journal.db.total_changes;starts,resumes=state['starts'],state['resumes']
    with pytest.raises(Conflict,match='session generation changed'):
        if running:driver._instance(value,1)
        else:driver._inactive(value)
    assert driver.journal.db.total_changes==before and driver.definitions.read(operation)==value
    assert (state['starts'],state['resumes'])==(starts,resumes)
    session.require_mutation()


def test_lost_start_response_retains_paused_domain_without_second_start(boot):
    driver, operation, state, _, _ = boot
    state['lost_start'] = True
    with pytest.raises(OSError, match='lost start'):driver.apply(operation)
    saved = driver.definitions.read(operation)
    assert saved['boot']['phase'] == 'start_requested' and saved['boot']['recovery_required']
    assert saved['boot']['reference'] is None
    with pytest.raises(Conflict, match='not repeated'):driver.apply(operation)
    assert state['starts'] == 1 and state['resumes'] == 0 and state['cpu'] == 3
    assert len(state['domains']) == 1


def test_monitor_checkpoints_do_not_repeat_global_resources_but_mutation_boundaries_do(boot,monkeypatch):
    driver,operation,state,_,_=boot;checks=[];check=driver._check;inactive=[];observe=driver._inactive
    def observed(value,*,resources=True):
        checks.append((value.get('boot',{}).get('phase'),resources))
        return check(value,resources=resources)
    monkeypatch.setattr(driver,'_check',observed)
    def admitted(value):
        inactive.append(value.get('boot',{}).get('phase'))
        return observe(value)
    monkeypatch.setattr(driver,'_inactive',admitted)
    assert driver.apply(operation)['boot']['phase']=='running'
    assert checks and sum(resources for _,resources in checks)<=4
    for phase in ('arming_requested','activation_requested'):
        assert any(stage==phase for stage,_ in checks) or phase in inactive
        assert all(not resources for stage,resources in checks if stage==phase)
    for phase in ('start_requested','resume_requested'):
        assert any(stage==phase and resources for stage,resources in checks)
    assert all(not resources for stage,resources in checks if stage=='running')
    assert state['starts']==state['resumes']==1


def test_running_postconditions_observe_qemu_without_repeating_resource_admission(boot,monkeypatch):
    driver,operation,state,_,_=boot;checks=[];instance=driver._instance
    def observe(value,cpu,*,resources=True):
        checks.append((cpu,resources))
        return instance(value,cpu,resources=resources)
    monkeypatch.setattr(driver,'_instance',observe)
    assert driver.apply(operation)['boot']['phase']=='running'
    assert checks==[(3,True),(3,True),(1,False),(1,False)]
    assert state['starts']==state['resumes']==1


def test_running_postcondition_still_rejects_lost_original_monitor(boot,monkeypatch):
    driver,operation,state,_,_=boot
    domain=state['domains'][driver.definitions.read(operation)['birth']['uuid']]
    resume=type(domain).resume
    def changed(self):
        result=resume(self);state['monitor_alive']=False;return result
    monkeypatch.setattr(type(domain),'resume',changed)
    with pytest.raises(TemplateError,match='event source'):
        driver.apply(operation)
    assert state['starts']==state['resumes']==1
    assert driver.definitions.read(operation)['boot']['phase']=='resume_requested'


@pytest.mark.parametrize('phase',['start_requested','resume_requested'])
def test_resource_change_after_checkpoint_blocks_original_start_or_resume(boot,monkeypatch,phase):
    driver,operation,state,_,_=boot;advance=driver._advance
    def checkpoint(identifier,before,after,**updates):
        value=advance(identifier,before,after,**updates)
        if after==phase:driver.definitions.preflight=lambda value:{}
        return value
    monkeypatch.setattr(driver,'_advance',checkpoint)
    with pytest.raises(TemplateError,match='complete qualified VM preflight'):
        driver.apply(operation)
    assert state['starts']==(phase=='resume_requested') and state['resumes']==0
    assert driver.definitions.read(operation)['boot']['phase']==phase


def test_lost_resume_response_recovers_original_running_instance_readonly(boot):
    driver, operation, state, _, _ = boot
    state['lost_resume'] = True
    with pytest.raises(OSError, match='lost resume'):driver.apply(operation)
    saved = driver.definitions.read(operation)['boot']
    assert saved['phase'] == 'resume_requested' and saved['recovery_required']
    result = driver.apply(operation)
    assert result['boot']['phase'] == 'running'
    assert result['boot']['reference'] == saved['reference']
    assert state['starts'] == state['resumes'] == 1


def test_lost_resume_recovery_refreshes_resources_before_running_postcondition(boot):
    driver,operation,state,_,_=boot;state['lost_resume']=True
    with pytest.raises(OSError,match='lost resume'):driver.apply(operation)
    driver.definitions.preflight=lambda value:{}
    with pytest.raises(TemplateError,match='complete qualified VM preflight'):
        driver.apply(operation)
    assert state['starts']==state['resumes']==1
    assert driver.definitions.read(operation)['boot']['phase']=='resume_requested'


def test_managed_save_is_not_discarded_or_restored_implicitly(boot):
    driver, operation, state, _, _ = boot
    state['managed_save'] = 1
    with pytest.raises(Conflict, match='managed save'):driver.apply(operation)
    assert state['starts'] == state['resumes'] == 0 and not state['armed']


@pytest.mark.parametrize('fault', ['monitor', 'process'])
def test_replay_refuses_replaced_process_or_lost_original_monitor(boot, fault):
    driver, operation, state, process, _ = boot
    saved = driver.apply(operation)
    if fault == 'monitor':state['monitor_alive'] = False
    else:process['start_ticks'] += 1
    expected_error = TemplateError if fault == 'monitor' else Conflict
    with pytest.raises(expected_error):driver.apply(operation)
    assert driver.definitions.read(operation)['boot']['reference'] == saved['boot']['reference']
    assert state['starts'] == state['resumes'] == 1


@pytest.mark.parametrize('stage', ['start_requested', 'resume_requested'])
@pytest.mark.parametrize('fence', ['closing', 'held'])
def test_checkpoint_fences_prevent_start_or_resume(boot, monkeypatch, stage, fence):
    driver, operation, state, _, _ = boot
    save = driver.definitions._save
    def checkpoint(identifier, value):
        save(identifier, value)
        if value.get('boot', {}).get('phase') == stage:
            install_fence(driver.journal, fence)
    monkeypatch.setattr(driver.definitions, '_save', checkpoint)
    with pytest.raises(Conflict):driver.apply(operation)
    saved = driver.definitions.read(operation)
    assert saved['boot']['phase'] == stage and saved['boot']['recovery_required']
    assert state['starts'] == (0 if stage == 'start_requested' else 1)
    assert state['resumes'] == 0


def test_crash_after_start_intent_never_repeats_start(boot, monkeypatch):
    driver, operation, state, _, _ = boot
    advance = driver._advance
    def checkpoint(identifier, before, after, **updates):
        result = advance(identifier, before, after, **updates)
        if after == 'start_requested':raise SystemExit('crash')
        return result
    monkeypatch.setattr(driver, '_advance', checkpoint)
    with pytest.raises(SystemExit):driver.apply(operation)
    monkeypatch.setattr(driver, '_advance', advance)
    assert driver.definitions.read(operation)['boot']['phase'] == 'start_requested'
    with pytest.raises(Conflict, match='not repeated'):driver.apply(operation)
    assert state['starts'] == 0 and state['resumes'] == 0


def test_ordinary_start_persists_mode_and_process_without_pause_or_resume(boot):
    driver,operation,state,_,_=boot
    driver._new_boot=VMBootDriver._new_boot
    result=driver.apply(operation)
    assert result['boot']['start_mode']=='ordinary' and result['boot']['phase']=='running'
    assert result['boot']['process_record'] is not None and result['boot']['activation_ack']['active']
    assert state['starts']==1 and state['resumes']==0 and state['cpu']==1
    assert driver.apply(operation)==result and state['starts']==1 and state['resumes']==0


def test_lost_ordinary_start_is_never_reinterpreted_as_paused_or_reissued(boot):
    driver,operation,state,_,_=boot;driver._new_boot=VMBootDriver._new_boot
    state['lost_start']=True
    with pytest.raises(OSError,match='lost start'):driver.apply(operation)
    original=driver.definitions.read(operation)
    assert original['boot']['phase']=='start_requested' and original['boot']['start_mode']=='ordinary'
    with pytest.raises(Conflict,match='uncertain'):driver.apply(operation)
    assert state['starts']==1 and state['resumes']==0


def test_ordinary_start_checks_inactive_domain_at_effect_not_each_metadata_stage(boot,monkeypatch):
    driver,operation,state,_,_=boot;driver._new_boot=VMBootDriver._new_boot
    original=driver._inactive_domain;seen=[]
    def observe(value):
        seen.append(value.get('boot',{}).get('phase'))
        return original(value)
    monkeypatch.setattr(driver,'_inactive_domain',observe)
    assert driver.apply(operation)['boot']['phase']=='running'
    assert seen==[None,'arming_requested','start_requested']
    assert state['starts']==1 and state['resumes']==0
