"""Original boot/observer under test; sockets and credentials are synthetic."""
from contextlib import contextmanager
from copy import deepcopy
import os
from pathlib import PurePosixPath
import socket
import stat
import struct
from types import SimpleNamespace
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime import vm_console
from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_console_endpoint import read as endpoint_receipt
from test_vm_boot import boot, definition, template, instance


@pytest.fixture
def console(boot, tmp_path, monkeypatch):
    driver, operation, state, process, _ = boot
    original = driver.apply(operation)
    path = PurePosixPath(ET.fromstring(original['xml']).find('devices/serial/source').get('path'))
    parent = dict(device=4, inode=9, uid=1001, gid=1001, mode=0o700)
    directory = dict(phase='ready', birth=deepcopy(original['birth']),
        definition_sha256=original['request_fingerprint'], spec=dict(path=str(path.parent)),
        proof=dict(identity=dict(parent, kind='directory')))
    observed = dict(endpoint=dict(device=4, inode=10, uid=1001, gid=1001, mode=stat.S_IFSOCK|0o600),
                    peer=(process['pid'],1001,1001), connects=[], sends=[], closed=0, pinned=0,
                    hook=None, send_error=None)
    observed['parent_path'] = deepcopy(parent)
    directories = SimpleNamespace(definitions=driver.definitions, journal=driver.journal,
                                  observe=lambda op:deepcopy(directory))
    @contextmanager
    def pin():
        fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
        observed['pinned']+=1
        try:yield fd
        finally:observed['pinned']-=1;os.close(fd)
    monkeypatch.setattr(vm_console,'directory_identity',lambda fd:deepcopy(parent))
    monkeypatch.setattr(vm_console,'directory_path_identity',lambda path:deepcopy(observed['parent_path']))
    monkeypatch.setattr(vm_console,'socket_identity',lambda fd,name:deepcopy(observed['endpoint']))
    class Socket:
        def __init__(self,family,kind):assert (family,kind)==(socket.AF_UNIX,socket.SOCK_STREAM)
        def settimeout(self,timeout):assert timeout==1
        def connect(self,name):
            assert observed['pinned']==1 and name.startswith('/proc/self/fd/') and name.endswith('/'+path.name)
            observed['connects'].append(name)
            if observed['hook']:observed['hook']()
        def getsockopt(self,level,key,size):
            assert (level,key,size)==(socket.SOL_SOCKET,socket.SO_PEERCRED,12)
            return struct.pack('3i',*observed['peer'])
        def recv(self,size):
            value = observed['recv_blocks'].pop(0) if observed.get('recv_blocks') else b'guest prompt'
            if isinstance(value,BaseException):raise value
            return value
        def send(self,data):
            observed['sends'].append(data)
            if observed['send_error']:raise observed['send_error']
            if observed.get('after_send'):observed['after_send']()
            return len(data) if observed.get('full_send') else min(2,len(data))
        def close(self):observed['closed']+=1
    value=vm_console.VMConsole(driver,directories,operation,pin_directory=pin,socket_factory=Socket)
    return value,observed,directory,process,state


def test_original_console_reads_and_returns_short_write_without_replay(console):
    value,observed,_,_,state=console
    with value.connect() as stream:
        assert stream.recv()==b'guest prompt'
        assert stream.send(b'command')==2
        assert observed['sends']==[b'command'] and observed['pinned']==1
    assert observed['closed']==1 and observed['pinned']==0
    assert state['starts']==state['resumes']==1
    with pytest.raises(RuntimeErrorBase,match='closed'):stream.send(b'again')


def test_console_availability_connection_never_reads_or_writes_guest_data(console):
    value,observed,_,_,state=console
    unread=AssertionError('no output may be requested for infrastructure health')
    observed['recv_blocks']=[unread]
    with value.connect():pass
    assert observed['recv_blocks']==[unread] and observed['sends']==[]
    assert len(observed['connects'])==1 and observed['closed']==1 and observed['pinned']==0
    assert state['starts']==state['resumes']==1


def test_original_console_observation_does_not_hold_unrelated_execution_gate(console,monkeypatch):
    value,observed,_,_,_=console;gate=value.boot.journal.execution_lock;calls=[]
    for name in ('_instance','_console_check'):
        original=getattr(value.boot,name)
        def own(*args,_original=original,_name=name,**kwargs):
            assert not getattr(gate.local,'depth',0),'readonly peer observation retained shared gate'
            calls.append(_name);return _original(*args,**kwargs)
        monkeypatch.setattr(value.boot,name,own)
    with value.connect() as stream:assert stream.recv()==b'guest prompt'
    assert '_instance' in calls and '_console_check' in calls
    assert observed['closed']==1 and observed['sends']==[]


def test_console_checks_its_endpoint_and_process_without_disk_or_network_admission(console,monkeypatch):
    value,observed,_,_,_=console
    resources=value.boot.definitions.preflight;calls=[]
    def checked(original):calls.append(True);return resources(original)
    monkeypatch.setattr(value.boot.definitions,'preflight',checked)
    with value.connect() as stream:
        assert calls==[]
        stream.recv();stream.send(b'command');stream.recv()
        assert calls==[]
    with value.connect():assert calls==[]


def test_serial_polls_reuse_admission_but_refresh_live_peer_and_generation(console,monkeypatch):
    value,observed,_,_,_=console
    original=value.boot._instance;calls=[]
    def checked(*args,**kwargs):calls.append(True);return original(*args,**kwargs)
    monkeypatch.setattr(value.boot,'_instance',checked)
    with value.connect() as stream:
        assert len(calls)==2
        stream.recv();stream.send(b'command');stream.recv()
        assert len(calls)==2
    assert len(calls)==3  # Full original XML/process check at transaction completion.


def test_idle_socket_timeout_preserves_connection_and_does_not_replay_input(console):
    value,observed,_,_,_=console
    observed['recv_blocks']=[TimeoutError('no data yet'),b'\r\nroot@OpenWrt:~# ']
    with value.connect() as stream:
        with pytest.raises(TimeoutError):stream.recv()
        assert stream._active and not observed['sends']
        assert stream.recv()==b'\r\nroot@OpenWrt:~# '
    assert len(observed['connects'])==1


@pytest.mark.parametrize('fault',[ConnectionResetError('broken'),b''])
def test_socket_failure_or_eof_invalidates_stream(console,fault):
    value,observed,_,_,_=console;observed['recv_blocks']=[fault]
    with value.connect() as stream:
        if isinstance(fault,BaseException):
            with pytest.raises(ConnectionResetError):stream.recv()
        else:assert stream.recv()==b''
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.recv()


def test_identity_change_after_idle_poll_is_rejected_before_next_read(console):
    value,observed,_,_,_=console;observed['recv_blocks']=[TimeoutError('idle')]
    with value.connect() as stream:
        with pytest.raises(TimeoutError):stream.recv()
        observed['parent_path']['inode']+=1
        with pytest.raises(RuntimeErrorBase,match='replaced'):stream.recv()
        assert not stream._active and not observed['sends']


def test_owned_console_remains_available_to_diagnose_unrelated_resource_failure(console,monkeypatch):
    value,observed,_,_,_=console;resources=value.boot.definitions.preflight
    def checked(original):
        if observed['connects']:raise RuntimeError('resource changed after connect')
        return resources(original)
    monkeypatch.setattr(value.boot.definitions,'preflight',checked)
    with value.connect() as stream:
        original=value.boot.definitions.read(value.operation)
        with pytest.raises(RuntimeError,match='resource changed after connect'):
            value.boot.definitions._resources(original)
        assert stream.recv()==b'guest prompt'
    assert not observed['sends'] and observed['closed']==1


@pytest.mark.parametrize('fault',['monitor','process'])
def test_serial_io_rechecks_original_monitor_and_qemu_after_admission(console,fault):
    value,observed,_,process,state=console
    with value.connect() as stream:
        if fault=='monitor':state['monitor_alive']=False
        else:process['start_ticks']+=1
        with pytest.raises(RuntimeErrorBase):stream.send(b'never delivered')
    assert not observed['sends'] and observed['closed']==1


@pytest.mark.parametrize('fault',['pid','uid','gid','socket','process'])
def test_connect_rejects_peer_or_generation_change_without_guest_io(console,fault):
    value,observed,_,process,_=console
    def change():
        if fault in ('pid','uid','gid'):
            peer=list(observed['peer']);peer[('pid','uid','gid').index(fault)]+=1;observed['peer']=tuple(peer)
        elif fault=='socket':observed['endpoint']['inode']+=1
        else:process['start_ticks']+=1
    observed['hook']=change
    with pytest.raises(RuntimeErrorBase):
        with value.connect():pytest.fail('foreign console was exposed')
    assert observed['closed']==1 and observed['pinned']==0 and not observed['sends']


def test_replacement_after_connect_is_rejected_before_write(console):
    value,observed,_,_,_=console
    with value.connect() as stream:
        observed['endpoint']['inode']+=1
        with pytest.raises(RuntimeErrorBase):stream.send(b'never sent')
    assert not observed['sends'] and observed['closed']==1


def test_uncertain_send_cannot_be_replayed_on_original_stream(console):
    value,observed,_,_,_=console
    observed['send_error']=TimeoutError('unknown written prefix')
    with value.connect() as stream:
        with pytest.raises(TimeoutError):stream.send(b'one command')
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.send(b'one command')
    assert observed['sends']==[b'one command'] and observed['closed']==1


def shutdown_witness(value):
    original=value.boot.definitions.read(value.operation)
    record=original['boot']['process_record'];state=dict(live=True)
    reference=dict(kind='original-qemu-exit-witness-v1',id='f'*32,
        birth=deepcopy(original['birth']),process_record_sha256=fingerprint(record))
    def verify():
        if not state['live']:raise OSError('original guest already exited')
        return deepcopy(record['process'])
    return SimpleNamespace(reference=lambda:deepcopy(reference),verify_live=verify),state


def test_final_console_input_requires_original_exit_witness(console):
    value,observed,_,_,_=console
    with value.connect() as stream:
        with pytest.raises(RuntimeErrorBase,match='shutdown witness'):stream.send_final(b'poweroff\n')
    assert not observed['sends']


def test_final_console_input_allows_immediate_guest_exit_without_claiming_shutdown(console):
    value,observed,_,_,_=console;witness,state=shutdown_witness(value)
    observed['full_send']=True;observed['after_send']=lambda:state.update(live=False)
    with value.connect(exit_witness=witness) as stream:
        assert stream.send_final(b'sync && poweroff\n')==len(b'sync && poweroff\n')
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.send(b'again')
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.recv()
    assert observed['sends']==[b'sync && poweroff\n'] and observed['closed']==1
    assert observed['pinned']==0 and state['live'] is False


def test_final_console_short_write_is_returned_once_and_stream_is_closed(console):
    value,observed,_,_,_=console;witness,_=shutdown_witness(value)
    with value.connect(exit_witness=witness) as stream:
        assert stream.send_final(b'poweroff\n')==2
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.send_final(b'poweroff\n')
    assert observed['sends']==[b'poweroff\n']


def test_shutdown_output_can_be_drained_after_final_input_and_guest_exit(console):
    value,observed,_,_,_=console;witness,state=shutdown_witness(value)
    observed['full_send']=True
    observed['recv_blocks']=[TimeoutError('idle'),b'shutdown complete\r\n',b'']
    with value.connect(exit_witness=witness) as stream:
        with pytest.raises(RuntimeErrorBase,match='final shutdown input'):
            stream.recv_after_final()
        stream.send_final(b'poweroff\n');state['live']=False
        with pytest.raises(TimeoutError):stream.recv_after_final()
        assert stream.recv_after_final()==b'shutdown complete\r\n'
        assert stream.recv_after_final()==b''
        with pytest.raises(RuntimeErrorBase,match='closed'):stream.send(b'again')
    assert observed['sends']==[b'poweroff\n'] and observed['closed']==1


def test_exited_shutdown_witness_refuses_console_before_input(console):
    value,observed,_,_,_=console;witness,state=shutdown_witness(value);state['live']=False
    with pytest.raises(OSError,match='guest already exited'):
        with value.connect(exit_witness=witness):pytest.fail('exited witness accepted')
    assert not observed['connects'] and not observed['sends']


def test_lost_monitor_rejects_console_without_restarting_guest(console):
    value,observed,_,_,state=console;state['monitor_alive']=False
    with pytest.raises(RuntimeErrorBase):
        with value.connect():pytest.fail('lost monitor admitted')
    assert not observed['connects'] and state['starts']==state['resumes']==1


def test_endpoint_proof_is_durable_before_guest_io_and_immutable_on_reconnect(console):
    value,observed,directory,process,_ = console
    original = value.boot.definitions.read(value.operation)
    with value.connect() as stream:
        proof = endpoint_receipt(value.boot.journal,original,directory)
        assert proof['endpoint'] == observed['endpoint']
        assert proof['peer'] == dict(pid=process['pid'],uid=1001,gid=1001)
        assert observed['sends'] == []
        stream.send(b'one command')
    with value.connect():
        assert endpoint_receipt(value.boot.journal,original,directory) == proof
    assert len(observed['connects']) == 2
    assert value.boot.journal.db.execute('SELECT count(*) FROM vm_console_endpoints').fetchone()[0] == 1


def test_replaced_endpoint_on_new_connection_is_not_adopted(console):
    value,observed,directory,_,_ = console
    original = value.boot.definitions.read(value.operation)
    with value.connect():pass
    proof = endpoint_receipt(value.boot.journal,original,directory)
    observed['endpoint']['inode'] += 1
    with pytest.raises(RuntimeErrorBase,match='cannot be replaced'):
        with value.connect():pytest.fail('replacement console admitted')
    assert len(observed['connects']) == 1
    assert endpoint_receipt(value.boot.journal,original,directory) == proof


def test_endpoint_change_during_publication_rolls_back_proof_before_io(console,monkeypatch):
    value,observed,_,_,_ = console;remember = vm_console.remember
    def change(*args):
        result = remember(*args)
        observed['endpoint']['inode'] += 1
        return result
    monkeypatch.setattr(vm_console,'remember',change)
    with pytest.raises(RuntimeErrorBase,match='replaced'):
        with value.connect():pytest.fail('changed console exposed')
    assert value.boot.journal.db.execute('SELECT count(*) FROM vm_console_endpoints').fetchone()[0] == 0
    assert observed['sends'] == [] and observed['closed'] == 1


def test_console_receipt_alone_keeps_backend_and_cleanup_protected(console):
    from dnlab_runtime.backend_reservations import available
    from dnlab_runtime.inspection import cleanup_inventory
    value,_,directory,_,_ = console
    original = value.boot.definitions.read(value.operation);journal = value.boot.journal
    with value.connect():pass
    with journal.transaction():
        for table in ('vm_definition_intents','vm_event_streams'):
            journal.db.execute('DELETE FROM '+table)
    with pytest.raises(RuntimeErrorBase):available(journal,original['birth']['lab_id'],original['birth']['node_id'],'docker')
    assert 'vm_console_endpoints' in cleanup_inventory(journal,original['birth']['lab_id'])['blocked']
    assert endpoint_receipt(journal,original,directory)['birth'] == original['birth']
