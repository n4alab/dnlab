"""SDK boundary tests; no socket, libvirt daemon or guest is started."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace
import stat

import pytest

from dnlab_runtime import libvirt_sdk as client
from dnlab_runtime.libvirt_session import DedicatedSession
from dnlab_runtime.manifest import Conflict, RuntimeErrorBase, fingerprint

UUID = '00000000-0000-4000-8000-000000000001'
XML = f'<domain type="kvm"><name>sample</name><uuid>{UUID}</uuid></domain>'


@pytest.fixture
def case(monkeypatch):
    profile = dict(host_id='master', uid=1001, gid=1002, uri='qemu:///session',
                   socket='/run/dnlab/libvirt-sock', runtime_root='/run/dnlab', state_root='/var/lib/dnlab')
    def resource(kind, inode):return dict(device=4, inode=inode, uid=1001, gid=1002, mode=kind | 0o700)
    proof = dict(profile_sha256=fingerprint(profile), config_sha256='a'*64,
                 daemon=dict(uid=1001, gid=1002, boot_id='synthetic', pid=123, start_ticks=1, executable_sha256='b'*64),
                 socket=resource(stat.S_IFSOCK, 10),
                 directories=dict(state=resource(stat.S_IFDIR, 11), runtime=resource(stat.S_IFDIR, 12)))
    session = DedicatedSession(profile, lambda: deepcopy(proof))
    calls = []
    class Domain:
        uuid = UUID
        def UUIDString(self):return self.uuid
        def ID(self):return 22
        def name(self):return 'sample'
        def createWithFlags(self, flags):calls.append(('start', flags))
        def resume(self):calls.append(('resume',))
        def shutdownFlags(self,flags):calls.append(('shutdown',flags));return 0
        def destroyFlags(self,flags):calls.append(('stop',flags));return 0
        def autostart(self):return 0
        def snapshotNum(self, flags):assert flags == 0;return 0
        def listAllCheckpoints(self, flags):assert flags == 0;return []
        def undefineFlags(self, flags):calls.append(('undefine',flags));return 0
    domain = Domain()
    class Raw:
        uri = None
        error = None
        hook = None
        def isAlive(self):return 1
        def getURI(self):return self.uri if self.uri is not None else self.requested_uri
        def close(self):calls.append(('close',))
        def listAllDomains(self, flags):return [domain]
        def lookupByUUIDString(self, uuid):
            if self.error:raise self.error
            return domain
        def defineXMLFlags(self, xml, flags):
            calls.append(('define', xml, flags))
            if self.hook:self.hook()
            if self.error:raise self.error
            return domain
    raw = Raw()
    def open_auth(uri, credentials, flags):
        calls.append(('open', uri, flags))
        raw.requested_uri = uri
        assert credentials[0] == [] and credentials[1]([], None) == -1
        return raw
    sdk = SimpleNamespace(VIR_CONNECT_RO=1, VIR_CONNECT_NO_ALIASES=2, openAuth=open_auth)
    endpoint = dict(path=profile['socket'], **proof['socket'], peer_pid=123, peer_uid=1001, peer_gid=1002)
    @contextmanager
    def pin(original):
        assert original == session.proof()
        yield 17, endpoint
    metadata = SimpleNamespace(**{'st_'+key:value for key,value in
        dict(dev=4, ino=10, uid=1001, gid=1002, mode=stat.S_IFSOCK|0o700).items()})
    def socket_identity(fd):
        assert fd==17
        return dict(device=metadata.st_dev,inode=metadata.st_ino,uid=metadata.st_uid,
                    gid=metadata.st_gid,mode=metadata.st_mode)
    monkeypatch.setattr(client,'_socket_identity',socket_identity)
    monkeypatch.setenv('LIBVIRT_AUTOSTART', '0')
    def connect(readonly=True,event_loop=None):
        return client.open_connection(session, pin_socket=pin, readonly=readonly, sdk=sdk,event_loop=event_loop)
    return SimpleNamespace(connect=connect, calls=calls, raw=raw, domain=domain, proof=proof,
                           endpoint=endpoint, metadata=metadata,sdk=sdk)


def test_pinned_readonly_connection_expires_domain_handles(case):
    with case.connect() as connection:
        domain = connection.listAllDomains()[0]
        assert domain.UUIDString() == UUID
    assert case.calls == [('open', 'qemu+unix:///session?socket=%2Fproc%2Fself%2Ffd%2F17&mode=legacy', 3), ('close',)]
    with pytest.raises(RuntimeErrorBase, match='expired'):domain.name()


def test_write_connection_defines_once_and_starts_paused(case):
    with case.connect(False) as connection:
        domain = connection.defineXMLFlags(XML, 1)
        domain.createWithFlags(1)
        domain.resume()
    assert case.calls[0][-1] == 2
    assert [call[0] for call in case.calls] == ['open', 'define', 'start', 'resume', 'close']


@pytest.mark.parametrize('boundary',['before','during'])
def test_native_mutation_authenticates_installation_at_effect_boundaries(case,boundary):
    with case.connect(False) as connection:
        state=dict(valid=boundary!='before',checks=0)
        def installation():
            state['checks']+=1
            if not state['valid']:raise Conflict('original installation changed')
        connection._session._mutation_check=installation
        def changed():state['valid']=False
        if boundary=='during':case.raw.hook=changed
        assert connection.lookupByUUIDString(UUID).name()=='sample'
        assert state['checks']==0
        with pytest.raises(RuntimeErrorBase,match='installation changed'):
            connection.defineXMLFlags(XML,1)
        assert sum(call[0]=='define' for call in case.calls)==(boundary=='during')
        assert state['checks']==(2 if boundary=='during' else 1)


def test_readonly_resource_pass_brackets_shared_proof_and_rejects_all_mutations(case):
    with case.connect(False) as connection:
        session=connection._session;original=session.observe;reads=[]
        def observe():
            reads.append(True)
            return original()
        session.observe=observe;expected=fingerprint(case.proof)
        with session.readonly_observation(expected):
            for _ in range(5):assert connection.lookupByUUIDString(UUID).name()=='sample'
            domain=connection.lookupByUUIDString(UUID)
            for mutate in (lambda:connection.defineXMLFlags(XML,1),lambda:domain.createWithFlags(1),
                           domain.resume,lambda:domain.shutdownFlags(1),lambda:domain.destroyFlags(1),
                           lambda:domain.undefineFlags(0)):
                with pytest.raises(RuntimeErrorBase,match='mutation forbidden'):mutate()
            assert len(reads)==1
        assert len(reads)==2 and not any(call[0] in ('define','start','resume','shutdown','stop','undefine') for call in case.calls)
        connection.defineXMLFlags(XML,1)
        assert sum(call[0]=='define' for call in case.calls)==1


@pytest.mark.parametrize('change',['daemon','configuration','directory'])
def test_readonly_resource_pass_rechecks_complete_generation_before_return(case,change):
    with case.connect() as connection:
        session=connection._session;expected=fingerprint(case.proof)
        with pytest.raises(RuntimeErrorBase,match='generation changed'):
            with session.readonly_observation(expected):
                if change=='daemon':case.proof['daemon']['start_ticks']+=1
                elif change=='configuration':case.proof['config_sha256']='c'*64
                else:case.proof['directories']['state']['inode']+=1
                assert session.verify(expected)['config_sha256']=='a'*64


def test_failed_readonly_resource_pass_never_leaves_a_cached_proof(case):
    with case.connect() as connection:
        session=connection._session;expected=fingerprint(case.proof)
        with pytest.raises(ValueError,match='resource rejected'):
            with session.readonly_observation(expected):raise ValueError('resource rejected')
        case.proof['config_sha256']='c'*64
        with pytest.raises(RuntimeErrorBase,match='generation changed'):session.verify(expected)


def test_readonly_proof_is_not_borrowed_by_another_thread(case):
    from threading import Thread
    with case.connect() as connection:
        session=connection._session;expected=fingerprint(case.proof);errors=[]
        def other_reader():
            try:session.verify(expected)
            except RuntimeErrorBase as error:errors.append(str(error))
        with session.readonly_observation(expected):
            case.proof['config_sha256']='c'*64
            worker=Thread(target=other_reader);worker.start();worker.join(2)
            assert not worker.is_alive() and errors==['original libvirt session generation changed']
            case.proof['config_sha256']='a'*64


@pytest.mark.parametrize('fault',[None,'transport','uuid'])
def test_inactive_snapshot_brackets_all_readonly_fields_with_fresh_guards(case,monkeypatch,fault):
    monkeypatch.setattr(case.domain,'isPersistent',lambda:1,raising=False)
    monkeypatch.setattr(case.domain,'isActive',lambda:0,raising=False)
    def xml(flags):
        assert flags==2
        if fault=='transport':monkeypatch.setattr(case.raw,'isAlive',lambda:0)
        if fault=='uuid':case.domain.uuid='00000000-0000-4000-8000-000000000002'
        return XML
    monkeypatch.setattr(case.domain,'XMLDesc',xml,raising=False)
    with case.connect() as connection:
        domain=connection.lookupByUUIDString(UUID);check=connection._available;calls=[]
        def guarded():calls.append(True);return check()
        monkeypatch.setattr(connection,'_available',guarded)
        if fault:
            with pytest.raises(RuntimeErrorBase):domain.inactive_definition()
            # Closing the original raw handle remains possible after refusal.
            if fault=='transport':monkeypatch.setattr(case.raw,'isAlive',lambda:1)
        else:
            assert domain.inactive_definition()==dict(uuid=UUID,name='sample',persistent=1,active=0,xml=XML)
            assert len(calls)==2
            domain.inactive_definition()
            assert len(calls)==4


@pytest.mark.parametrize('fault', ['', 'transport', 'uuid', 'inactive', 'lookup'])
def test_running_configuration_uses_two_fresh_guards_without_mutation(case, monkeypatch, fault):
    state = dict(active=1)
    monkeypatch.setattr(case.domain, 'isActive', lambda:state['active'], raising=False)
    def xml(flags):
        assert flags in (0, 2)
        if flags == 0:
            if fault == 'transport':monkeypatch.setattr(case.raw,'isAlive',lambda:0)
            if fault == 'uuid':case.domain.uuid = '00000000-0000-4000-8000-000000000002'
            if fault == 'inactive':state['active'] = 0
        return XML
    monkeypatch.setattr(case.domain, 'XMLDesc', xml, raising=False)
    with case.connect() as connection:
        check, calls = connection._available, []
        def guarded():calls.append(True);return check()
        monkeypatch.setattr(connection, '_available', guarded)
        if fault == 'lookup':case.raw.error = ValueError('synthetic lookup failure')
        if fault:
            with pytest.raises((RuntimeErrorBase, ValueError)):
                connection.running_configuration(UUID)
            if fault == 'transport':monkeypatch.setattr(case.raw,'isAlive',lambda:1)
        else:
            expected = dict(uri='qemu:///session', uuid=UUID, persistent_xml=XML, live_xml=XML)
            assert connection.running_configuration(UUID) == expected
            assert len(calls) == 2
            assert connection.running_configuration(UUID) == expected
            assert len(calls) == 4
        assert not any(call[0] in ('define', 'start', 'resume', 'stop', 'shutdown') for call in case.calls)


@pytest.mark.parametrize('active',[False,True])
def test_configuration_snapshot_does_not_readmit_session_but_mutation_does(case,monkeypatch,active):
    monkeypatch.setattr(case.domain,'isPersistent',lambda:1,raising=False)
    monkeypatch.setattr(case.domain,'isActive',lambda:int(active),raising=False)
    monkeypatch.setattr(case.domain,'XMLDesc',lambda flags:XML,raising=False)
    with case.connect(readonly=False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        case.proof['daemon']['start_ticks']+=1
        try:
            with monkeypatch.context() as guard:
                def forbidden(*args):pytest.fail('readonly snapshot repeated session admission')
                guard.setattr(connection._session,'verify',forbidden)
                if active:assert connection.running_configuration(UUID)['uuid']==UUID
                else:assert domain.inactive_definition()['uuid']==UUID
            with pytest.raises(RuntimeErrorBase,match='generation changed'):domain.resume()
            assert not any(row[0]=='resume' for row in case.calls)
        finally:case.proof['daemon']['start_ticks']-=1


@pytest.mark.parametrize('action', ['define', 'start', 'resume', 'undefine', 'shutdown', 'stop'])
def test_readonly_mutation_rejected_before_sdk(case, action):
    with case.connect() as connection:
        domain = connection.lookupByUUIDString(UUID)
        with pytest.raises(Conflict, match='readonly'):
            if action == 'define':connection.defineXMLFlags(XML, 1)
            elif action == 'start':domain.createWithFlags(1)
            elif action == 'resume':domain.resume()
            elif action == 'shutdown':domain.shutdownFlags(1)
            elif action == 'stop':domain.destroyFlags(1)
            else:domain.undefineFlags(0)
    assert [call[0] for call in case.calls] == ['open', 'close']


def test_shutdown_sdk_requests_only_explicit_acpi_without_force_or_fallback(case):
    with case.connect(False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        assert domain.shutdownFlags(1)==0
        for flag in (0,2,8,True):
            with pytest.raises(RuntimeErrorBase):domain.shutdownFlags(flag)
    assert [call for call in case.calls if call[0]=='shutdown']==[('shutdown',1)]


def test_stop_sdk_refuses_force_and_log_removal_flags(case):
    with case.connect(False) as connection:
        domain = connection.lookupByUUIDString(UUID)
        assert domain.destroyFlags(1) == 0
        for flag in (0,2,3,8,True):
            with pytest.raises(RuntimeErrorBase):domain.destroyFlags(flag)
    assert [call for call in case.calls if call[0] == 'stop'] == [('stop',1)]


@pytest.mark.parametrize('change', ['peer', 'fd'])
def test_foreign_socket_rejected_before_open(case, change):
    if change == 'peer':case.endpoint['peer_pid'] += 1
    else:case.metadata.st_ino += 1
    with pytest.raises(RuntimeErrorBase):
        with case.connect():pytest.fail('foreign socket accepted')
    assert case.calls == []


def test_autostart_must_be_disabled(case, monkeypatch):
    monkeypatch.delenv('LIBVIRT_AUTOSTART')
    with pytest.raises(RuntimeErrorBase, match='autostart'):
        with case.connect():pass
    assert case.calls == []


@pytest.mark.parametrize('uri', ['qemu:///system', 'qemu:///session', 'qemu+unix:///session?socket=/foreign&mode=legacy'])
def test_uri_mismatch_closes_without_fallback(case, uri):
    case.raw.uri = uri
    with pytest.raises(RuntimeErrorBase, match='URI'):
        with case.connect():pass
    assert [call[0] for call in case.calls] == ['open', 'close']


def test_error_identity_is_preserved_and_no_define_retry(case):
    error = OSError('lost reply')
    case.raw.error = error
    with case.connect(False) as connection:
        with pytest.raises(OSError) as caught:connection.defineXMLFlags(XML, 1)
        assert caught.value is error
    assert sum(call[0] == 'define' for call in case.calls) == 1


def test_generation_changed_during_define_latches_connection(case):
    case.raw.hook = lambda:case.proof['daemon'].update(start_ticks=2)
    with case.connect(False) as connection:
        with pytest.raises(Conflict):connection.defineXMLFlags(XML, 1)
        with pytest.raises(RuntimeErrorBase, match='unavailable'):connection.getURI()
    assert sum(call[0] == 'define' for call in case.calls) == 1


def test_replaced_domain_uuid_refused(case):
    with case.connect(False) as connection:
        domain = connection.lookupByUUIDString(UUID)
        case.domain.uuid = '00000000-0000-4000-8000-000000000002'
        with pytest.raises(Conflict, match='UUID'):domain.resume()
    assert not any(call[0] == 'resume' for call in case.calls)


def test_readonly_fields_use_admitted_transport_without_session_readmission(case,monkeypatch):
    with case.connect(False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        def unexpected(*args):pytest.fail('readonly field repeated session or UUID admission')
        monkeypatch.setattr(connection._session,'verify',unexpected)
        monkeypatch.setattr(case.domain,'UUIDString',unexpected)
        for _ in range(10):
            assert domain.name()=='sample' and domain.ID()==22
            assert domain.autostart()==0
            assert connection.getURI()=='qemu:///session'


def test_mutation_still_requalifies_session_after_readonly_fields(case):
    with case.connect(False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        case.proof['daemon']['start_ticks']+=1
        assert domain.name()=='sample'
        with pytest.raises(RuntimeErrorBase,match='generation changed'):domain.resume()
        assert not any(row[0]=='resume' for row in case.calls)


def test_dead_transport_latches_readonly_handle_without_retry(case,monkeypatch):
    with case.connect() as connection:
        domain=connection.lookupByUUIDString(UUID)
        monkeypatch.setattr(case.raw,'isAlive',lambda:0)
        with pytest.raises(RuntimeErrorBase,match='unavailable'):domain.name()
        monkeypatch.setattr(case.raw,'isAlive',lambda:1)
        with pytest.raises(RuntimeErrorBase,match='unavailable'):domain.name()


def test_readonly_uuid_query_still_rejects_mismatched_response(case):
    with case.connect() as connection:
        domain=connection.lookupByUUIDString(UUID)
        case.domain.uuid='00000000-0000-4000-8000-000000000002'
        with pytest.raises(Conflict,match='UUID'):domain.UUIDString()


@pytest.mark.parametrize('flags', [2, True])
def test_unqualified_start_flags_refused(case, flags):
    with case.connect(False) as connection:
        with pytest.raises(RuntimeErrorBase, match='pause'):connection.lookupByUUIDString(UUID).createWithFlags(flags)
    assert not any(call[0] == 'start' for call in case.calls)


def test_retained_state_queries_and_definition_only_undefine(case):
    with case.connect(False) as connection:
        domain = connection.lookupByUUIDString(UUID)
        assert domain.autostart() == domain.snapshotNum(0) == domain.checkpointCount() == 0
        assert domain.undefineFlags(0) == 0
    assert ('undefine',0) in case.calls


@pytest.mark.parametrize('flags', [1, 2, False])
def test_undefine_cannot_delete_external_state_through_flags(case, flags):
    with case.connect(False) as connection:
        with pytest.raises(RuntimeErrorBase, match='definition-only'):
            connection.lookupByUUIDString(UUID).undefineFlags(flags)
    assert not any(call[0] == 'undefine' for call in case.calls)


def test_events_require_loop_qualification_before_connection_open(case):
    with case.connect() as connection:
        with pytest.raises(RuntimeErrorBase,match='before the original SDK connection'):
            connection.events(check_loop=lambda:'a'*64)
    assert [call[0] for call in case.calls]==['open','close']


def test_loop_must_belong_to_the_same_sdk_before_open(case):
    loop=SimpleNamespace(sdk=object(),check=lambda:'a'*64)
    with pytest.raises(RuntimeErrorBase,match='original event loop SDK'):
        with case.connect(event_loop=loop):pytest.fail('foreign SDK loop accepted')
    assert not case.calls



def test_managed_save_removal_is_explicit_mutating_and_scoped(case):
    case.domain.managedSaveRemove=lambda flags:case.calls.append(('remove-save',flags)) or 0
    with case.connect(readonly=True) as connection:
        with pytest.raises(RuntimeErrorBase):
            connection.lookupByUUIDString(UUID).managedSaveRemove(0)
    assert not any(row[0]=='remove-save' for row in case.calls)
    with case.connect(readonly=False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        for flags in (1,2,True):
            with pytest.raises(RuntimeErrorBase,match='removal flags'):domain.managedSaveRemove(flags)
        assert domain.managedSaveRemove(0)==0
    assert [row for row in case.calls if row[0]=='remove-save']==[('remove-save',0)]
    with pytest.raises(RuntimeErrorBase,match='expired'):domain.managedSaveRemove(0)


def test_original_managed_save_and_once_getters_remain_readonly_and_scoped(case):
    case.domain.autostartOnce=lambda:0
    case.domain.managedSaveGetXMLDesc=lambda flags:XML if flags==0 else pytest.fail('unqualified XML flags')
    with case.connect(readonly=True) as connection:
        domain=connection.lookupByUUIDString(UUID)
        assert domain.autostartOnce()==0
        assert domain.managedSaveGetXMLDesc(0)==XML
        with pytest.raises(RuntimeErrorBase,match='XML flags'):domain.managedSaveGetXMLDesc(2)
    with pytest.raises(RuntimeErrorBase,match='expired'):domain.autostartOnce()
    assert not any(call[0] in ('start','resume','shutdown','stop','define','undefine') for call in case.calls)


@pytest.mark.parametrize('flags',[1,5,0,2,4,8,9,13,True])
def test_start_boundary_allows_ordinary_or_paused_with_optional_cache_bypass(case,flags):
    with case.connect(readonly=False) as connection:
        domain=connection.lookupByUUIDString(UUID)
        if type(flags) is int and flags in (0,1,5):
            domain.createWithFlags(flags)
            assert ('start',flags) in case.calls
        else:
            with pytest.raises(RuntimeErrorBase):domain.createWithFlags(flags)
            assert not any(row[0]=='start' for row in case.calls)
