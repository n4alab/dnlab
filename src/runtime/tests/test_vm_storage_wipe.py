"""Disk-reset journal/controller boundary; native image effects are synthetic."""
from copy import deepcopy
from types import SimpleNamespace
import uuid

import pytest

from dnlab_runtime.manifest import Conflict,RuntimeErrorBase,fingerprint
from dnlab_runtime.vm_storage import VMStorage
from dnlab_runtime.vm_overlay_worker import snapshot_command
from test_vm_storage import storage,two_disks
from test_vm_application_lifecycle import application,shutdown,pipeline,event_boot,creation,process,observer,boot,definition,template,instance


def snapshot_provider(driver,state):
    def snapshot(item,creator,record,*,save,preflight,baseline=None):
        preflight()
        if record['phase']=='completed':return deepcopy(record)
        if record['phase']=='prepared':
            record.update(phase='arming_requested',command=snapshot_command(
                dict(operation_id=creator,nonce=item['nonce'],spec=item['spec']),
                dict(path='/usr/bin/qemu-img',sha256='e'*64),7,item['proof']['identity'],operation=record['id'],baseline=baseline))
            save()
        if record['phase']=='arming_requested':
            reference=dict(token=record['id'],command_sha256=fingerprint(record['command']),
                process_record=dict(boot_id='synthetic',pid=123,start_ticks=456,uid=0,gid=0,
                                    executable_sha256='c'*64,namespace_sha256='d'*64))
            record.update(phase='armed',reference=reference);save()
        if record['phase']=='armed':
            preflight();record['phase']='release_requested';save();preflight()
        if record['phase']=='release_requested':
            if record['id'] not in state['outcomes']:
                state['effects'].append(record['id'])
                state['outcomes'][record['id']]=dict(reference=record['reference'],exit_code=0,stdout='',stderr='')
                if state.get('after_effect'):state['after_effect']()
                if state.get('lost'):state['lost']=False;raise OSError('synthetic snapshot response lost')
            record.update(phase='formatted',outcome=deepcopy(state['outcomes'][record['id']]));save()
        preflight()
        proof=baseline or dict(id='1',name='dnlab-pristine-'+item['nonce'],l1_offset=12288,l1_entries=1,
                              table_offset=8192,table_sha256='b'*64,virtual_size=4096)
        record.update(phase='completed',proof=dict(snapshot=deepcopy(proof),inode=deepcopy(item['proof']['identity']),
                      worker_reference_sha256=fingerprint(record['reference']),exit_code=0,pristine_disk=True))
        save();return deepcopy(record)
    driver.files.snapshot=snapshot


def seed_baseline(driver):
    """Seed authentic completed pre-boot records, as the application fixture seeds its initial receipt."""
    value=driver.read(driver.operation if hasattr(driver,'operation') else driver.journal.db.execute('SELECT id FROM vm_storage_intents').fetchone()[0])
    state=dict(effects=[],outcomes={});snapshot_provider(driver,state)
    for item in value['items']:
        item['baseline']=driver._new_snapshot(uuid.uuid5(uuid.UUID(hex=value['id']),item['nonce']).hex)
        driver.files.snapshot(item,value['id'],item['baseline'],save=lambda:None,preflight=lambda:None)
    with driver.journal.transaction():driver._save(value)
    return state


def test_original_baseline_is_created_before_definition_without_reformatting(storage):
    driver,value,state,make,definitions=storage
    effects=dict(effects=[],outcomes={});snapshot_provider(driver,effects);driver.baseline_enabled=True
    ready=driver.apply(value['id']);original=deepcopy(ready['items'][0]['proof'])
    assert ready['items'][0]['baseline']['phase']=='completed' and state['creates']==1
    assert driver.apply(value['id'])==ready and len(effects['effects'])==1
    assert ready['items'][0]['proof']==original and definitions.read(value['id'])['phase']=='prepared'


@pytest.fixture
def wipe_application(application):
    e=application;storage=e.native.storage;state=seed_baseline(storage)
    class Provider:
        def __call__(self,*args):pytest.fail('must not allocate or redefine the VM')
        def wipe(self,operation,request):return storage.wipe(operation,request['binding']['creator_operation_id'])
    e.app.prepare_start=Provider()
    result=e.app.execute(e.journal.submit(e.request)['id']);assert result['phase']=='completed',result
    request={**deepcopy(e.request),'action':'wipe','request_id':'explicit-wipe','expected_revision':2}
    return e,state,request


def test_disk_wipe_keeps_vm_network_inodes_and_reservations_and_authenticates_generation(wipe_application):
    e,state,request=wipe_application;creator=e.birth['creator_operation_id'];storage=e.native.storage
    definition=deepcopy(e.native.p.driver.definitions.read(creator));taps=deepcopy(e.native.taps.read(creator))
    files=deepcopy(e.native.files);items=deepcopy(storage.read(creator)['items'])
    resources=[tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]
    result=e.app.execute(e.journal.submit(request)['id']);assert result['phase']=='completed',result
    assert result['storage_generation']==2 and result['vm_binding']==request['binding']
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['state']=='stopped'
    assert storage.read(creator)['items']==items and e.native.files==files
    assert e.native.taps.read(creator)==taps and e.native.p.driver.definitions.read(creator)==definition
    assert [tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]==resources
    effects=list(state['effects']);assert e.app.execute(result['id'])['phase']=='completed' and state['effects']==effects
    second={**request,'request_id':'next-wipe','expected_revision':3}
    next_result=e.app.execute(e.journal.submit(second)['id']);assert next_result['phase']=='completed',next_result
    assert next_result['storage_generation']==3 and e.journal.get(result['id'])['storage_generation']==2
    assert e.native.files['creates']==1 and e.native.p.events.state['starts']==1


def test_wipe_reply_loss_stays_pending_and_recovery_never_repeats_disk_effect(wipe_application):
    e,state,request=wipe_application;state['lost']=True
    operation=e.journal.submit(request)['id'];result=e.app.execute(operation)
    assert result['phase']=='recovery_required' and e.journal.node(e.birth['lab_id'],e.birth['node_id'])['revision']==2
    count=len(state['effects'])
    with pytest.raises(RuntimeErrorBase,match='pending'):e.native.storage.observe(e.birth['creator_operation_id'])
    assert e.app.execute(operation)['phase']=='recovery_required' and len(state['effects'])==count
    e.journal.queue_recovery(operation);result=e.app.execute(operation)
    assert result['phase']=='completed',result
    assert result['storage_generation']==2 and len(state['effects'])==count


def test_wipe_rejects_uncertain_writer_and_preserves_every_original_resource(wipe_application,monkeypatch):
    e,state,request=wipe_application;before=deepcopy(e.native.files);count=len(state['effects'])
    monkeypatch.setattr(e.native.storage,'_writer_state',lambda value:[dict(foreign=True)])
    operation=e.journal.submit(request)['id'];result=e.app.execute(operation)
    assert result['phase']=='recovery_required' and len(state['effects'])==count and e.native.files==before
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['revision']==2


def test_running_guest_cannot_reset_disks(application):
    e=application;seed_baseline(e.native.storage)
    request={**e.request,'action':'wipe','request_id':'unsafe-wipe'}
    class Provider:
        def __call__(self,*args):pytest.fail('initial allocation')
        def wipe(self,*args):pytest.fail('wipe must be rejected before native effects')
    e.app.prepare_start=Provider();before=e.journal.db.total_changes
    with pytest.raises(Conflict,match='stopped'):e.app.plan(request)
    assert e.journal.db.total_changes==before


def test_saved_ram_prevents_disk_reset(wipe_application,monkeypatch):
    e,state,request=wipe_application;count=len(state['effects'])
    domain=e.native.p.driver.definitions.connection.lookupByUUIDString(e.birth['uuid'])
    monkeypatch.setattr(domain,'hasManagedSaveImage',lambda flags:1)
    result=e.app.execute(e.journal.submit(request)['id'])
    assert result['phase']=='recovery_required' and len(state['effects'])==count


def test_baseline_cannot_be_added_to_a_previously_booted_disk(application):
    storage=application.native.storage;storage.baseline_enabled=True
    effects=dict(effects=[],outcomes={});snapshot_provider(storage,effects)
    with pytest.raises(RuntimeErrorBase,match='baseline must precede'):
        storage.apply(application.birth['creator_operation_id'])
    assert not effects['effects']
