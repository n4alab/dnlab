"""Application restart over real boot/history controllers, with inert host IO."""
from copy import deepcopy
import json
from pathlib import PurePosixPath
import stat
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.manifest import Conflict,RuntimeErrorBase,canonical,fingerprint
from dnlab_runtime.vm_application import restart_receipt,original_binding
from dnlab_runtime.vm_console_endpoint import remember
from test_vm_application_lifecycle import (application,shutdown,pipeline,event_boot,creation,process,observer,boot,definition,template,instance)


def serial_receipt(e,running):
    """Use the production immutable endpoint writer with synthetic kernel IDs."""
    journal=e.journal;creator=e.birth['creator_operation_id']
    path=PurePosixPath(ET.fromstring(running['xml']).find('devices/serial/source').get('path')).parent
    spec=dict(kind='directory',key='directory:'+str(path),path=str(path),uid=1001,gid=1001,mode=0o700)
    identity=dict(device=4,inode=100,uid=1001,gid=1001,mode=0o700,kind='directory')
    directory=dict(id=creator,birth=deepcopy(e.birth),definition_sha256=running['request_fingerprint'],
        root=str(path.parent),parent=dict(device=4,inode=99,uid=0,gid=0,mode=0o755),window_sha256='e'*64,
        spec=spec,nonce='a'*32,phase='ready',proof=dict(intent_id=creator,nonce='a'*32,
            spec_sha256=fingerprint(spec),identity=identity))
    journal.db.execute('CREATE TABLE IF NOT EXISTS vm_directory_intents(id TEXT PRIMARY KEY,domain_uuid TEXT UNIQUE NOT NULL,path TEXT UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')
    journal.db.execute('INSERT OR IGNORE INTO vm_directory_intents VALUES(?,?,?,?,?)',
        (creator,e.birth['uuid'],str(path),canonical(directory),fingerprint(directory)))
    journal.db.execute('CREATE TABLE IF NOT EXISTS vm_console_endpoints(id TEXT PRIMARY KEY,definition_id TEXT NOT NULL,source_id TEXT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,UNIQUE(definition_id,source_id))')
    prior=journal.db.execute('SELECT payload FROM vm_console_endpoints WHERE definition_id=? AND source_id=?',
                             (creator,running['boot']['source_id'])).fetchone()
    count=journal.db.execute('SELECT count(*) FROM vm_console_endpoints').fetchone()[0]
    endpoint=json.loads(prior[0])['endpoint'] if prior else dict(device=4,inode=200+count,uid=1001,gid=1001,mode=stat.S_IFSOCK|0o600)
    remember(journal,running,directory,endpoint)


def stop(e,request=None):
    request=request or e.request
    result=e.app.execute(e.journal.submit(request)['id'])
    assert result['phase']=='completed',result
    e.native.p.events.feed.emit(5,0,domain_id=-1)
    return result


def restart_provider(e,*,lost=False):
    class Provider:
        def __call__(self,*args):pytest.fail('must not allocate a replacement VM')
        def restart(self,operation,request):
            creator=e.birth['creator_operation_id'];driver=e.native.p.driver
            driver.prepare_restart(creator,operation)
            kernel=e.native.p.kernel;kernel.state['events']=[]
            path=kernel.leader/'stat';raw=path.read_bytes()
            path.write_bytes(raw.replace(b'5679',b'5680') if b'5679' in raw else raw.replace(b'5678',b'5679'))
            e.native.p.events.control['domain_id']+=1
            running=driver.apply(creator)
            serial_receipt(e,running)
            e.native.process=driver._observer(running).process
            if lost:raise OSError('synthetic application response lost after native completion')
            return restart_receipt(e.journal,operation,request)
    e.app.prepare_start=Provider()
    def observe(creator,receipt):
        running=e.native.p.driver.definitions.read(creator)
        state=e.native.p.events.state['cpu']
        return dict(domain_uuid=e.birth['uuid'],state='stopped' if state==5 else 'running',
                    process_record_sha256=fingerprint(running['boot']['process_record']))
    e.app.observe=observe


def request(e,key='restart'):
    return {**deepcopy(e.request),'action':'start','request_id':key,'expected_revision':2}


def test_application_stopped_start_preserves_allocation_and_historical_receipts(application):
    e=application;creator=e.birth['creator_operation_id'];original=e.journal.get(creator)['vm_binding']
    prior=e.journal.db.execute('SELECT payload,fingerprint FROM vm_initial_starts WHERE id=?',(creator,)).fetchone()
    disks=deepcopy(e.native.files);taps=deepcopy(e.native.taps.read(creator))
    reservations=[tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]
    stop(e);restart_provider(e);raw=request(e)
    assert e.app.plan(raw)['binding']==original
    operation=e.journal.submit(raw)['id'];result=e.app.execute(operation)
    assert result['phase']=='completed',result
    binding=result['vm_binding']
    assert binding['creator_operation_id']==creator and binding['domain_uuid']==original['domain_uuid']
    assert binding['process_record_sha256']!=original['process_record_sha256']
    assert binding['console_endpoint_sha256']!=original['console_endpoint_sha256']
    assert e.app.inspect(e.birth['lab_id'],e.birth['node_id'])['vm_binding']==binding
    assert e.journal.get(creator)['vm_binding']==original
    assert tuple(e.journal.db.execute('SELECT payload,fingerprint FROM vm_initial_starts WHERE id=?',(creator,)).fetchone())==tuple(prior)
    assert e.native.files==disks and e.native.taps.read(creator)==taps
    assert [tuple(r) for r in e.journal.db.execute('SELECT * FROM resources ORDER BY key')]==reservations
    assert e.app.execute(operation)['phase']=='completed' and e.native.p.events.state['starts']==2
    second={**e.request,'request_id':'next-stop','expected_revision':3,'binding':binding}
    stop(e,second)
    assert e.app.offline(e.birth['lab_id'])
    assert e.journal.get(operation)['vm_binding']==binding


def test_application_restart_requires_stopped_current_revision_and_binding(application):
    e=application;restart_provider(e)
    with pytest.raises(Conflict):e.app.plan(request(e))
    stop(e)
    raw=request(e);raw['binding']['process_record_sha256']='0'*64
    before=e.journal.db.total_changes
    with pytest.raises(Conflict):e.app.plan(raw)
    assert e.journal.db.total_changes==before and e.native.p.events.state['starts']==1


def test_interrupted_restart_never_replays_native_start_without_reconciliation(application):
    e=application;stop(e);restart_provider(e,lost=True)
    op=e.journal.submit(request(e))['id']
    assert e.app.execute(op)['phase']=='recovery_required'
    assert e.app.execute(op)['phase']=='recovery_required'
    assert e.native.p.events.state['starts']==2
    assert e.journal.node(e.birth['lab_id'],e.birth['node_id'])['state']=='stopped'


def test_prior_incarnation_binding_cannot_stop_a_restarted_guest(application):
    e=application;stop(e);restart_provider(e)
    result=e.app.execute(e.journal.submit(request(e))['id']);assert result['phase']=='completed',result
    with pytest.raises(Conflict,match='incarnation'):
        e.app.plan({**e.request,'request_id':'stale-stop','expected_revision':3})


def test_second_restart_keeps_first_restart_binding_authenticated(application):
    e=application;stop(e);restart_provider(e)
    first=e.app.execute(e.journal.submit(request(e))['id']);assert first['phase']=='completed',first
    stop(e,{**e.request,'request_id':'next-stop','expected_revision':3,'binding':first['vm_binding']})
    second_request={**request(e,'second-restart'),'expected_revision':4,'binding':first['vm_binding']}
    second=e.app.execute(e.journal.submit(second_request)['id']);assert second['phase']=='completed',second
    assert second['vm_binding']['process_record_sha256']!=first['vm_binding']['process_record_sha256']
    assert e.journal.get(first['id'])['vm_binding']==first['vm_binding']
    assert e.native.p.events.state['starts']==3 and e.native.files['creates']==1


def test_restart_refuses_a_changed_console_receipt_before_publication(application):
    e=application;stop(e);restart_provider(e)
    first=e.app.execute(e.journal.submit(request(e))['id']);assert first['phase']=='completed',first
    row=e.journal.db.execute('SELECT id,payload FROM vm_console_endpoints').fetchone()
    value=json.loads(row['payload']);value['process_record_sha256']='0'*64
    e.journal.db.execute('UPDATE vm_console_endpoints SET payload=?,fingerprint=? WHERE id=?',
                        (canonical(value),fingerprint(value),row['id']))
    with pytest.raises(RuntimeErrorBase,match='console endpoint receipt differs'):e.journal.get(first['id'])


@pytest.mark.parametrize('lost',[False,True])
def test_native_factory_routes_restart_and_console_without_allocating_again(application,monkeypatch,lost):
    from contextlib import contextmanager,nullcontext
    from types import SimpleNamespace
    from dnlab_runtime.vm_application_host import NativeVMStartFactory
    import dnlab_runtime.vm_console as console_module
    e=application;stop(e);creator=e.birth['creator_operation_id']
    factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    factory.journal=e.journal;factory.definitions=e.native.p.driver.definitions
    fake_storage=SimpleNamespace(files=SimpleNamespace(_root=nullcontext))
    directory_view={}
    factory.controllers={creator:SimpleNamespace(boot=lambda op:e.native.p.driver,
        storage=lambda op:fake_storage,directories=SimpleNamespace(read=lambda op:deepcopy(directory_view)))}
    domain=e.native.p.events.state['domains'][e.birth['uuid']];start=type(domain).createWithFlags
    def native_start(self,flags):
        path=e.native.p.kernel.leader/'stat';path.write_bytes(path.read_bytes().replace(b'5678',b'5679'))
        e.native.p.kernel.state['events']=[]
        return start(self,flags)
    monkeypatch.setattr(type(domain),'createWithFlags',native_start)
    class Console:
        def __init__(self,boot,directories,operation,*,pin_directory):
            assert boot is e.native.p.driver and operation==creator
        @contextmanager
        def connect(self,*,timeout):
            running=factory.definitions.read(creator);serial_receipt(e,running)
            directory_view.update(json.loads(e.journal.db.execute('SELECT payload FROM vm_directory_intents WHERE id=?',(creator,)).fetchone()[0]))
            yield
    monkeypatch.setattr(console_module,'VMConsole',Console)
    lost_response=[lost]
    class Provider:
        def restart(self,operation,request):
            receipt=factory.restart(operation,request)
            if lost_response and lost_response.pop():raise OSError('synthetic completed callback response lost')
            return receipt
        def __call__(self,*args):pytest.fail('initial allocation replay')
    e.app.prepare_start=Provider()
    e.journal.db.execute('INSERT INTO management_assignments VALUES(?,?,?)',
        (e.birth['lab_id'],e.birth['node_id'],canonical(dict(workload_type='vm',phase='stable',
         tap=dict(operation=creator),connection=dict(original=True)))))
    op=e.journal.submit(request(e))['id'];result=e.app.execute(op)
    if lost:
        assert result['phase']=='recovery_required'
        assert e.app.execute(op)['phase']=='recovery_required'
        e.journal.queue_recovery(op)
        result=e.app.execute(op)
    assert result['phase']=='completed',result
    assert result['vm_binding']['creator_operation_id']==creator and e.native.files['creates']==1
    assert e.native.p.events.state['starts']==2
