"""Existing GUI terminal path targets a bound native VM, without Docker VD IDs."""
import asyncio
from copy import deepcopy
from types import SimpleNamespace

import pytest

from app.services.console_service import ConsoleService


def descriptor():
    binding=dict(workload_type='vm',journal_id='a'*32,creator_operation_id='b'*32,
        domain_uuid='12345678-1234-4234-8234-123456789abc',generation=1,template_sha256='c'*64,
        process_record_sha256='d'*64,console_endpoint_sha256='e'*64)
    return dict(workload_type='vm',relay_host='master',ssh_host='192.0.2.10',ssh_user='root',
        target=dict(host='master',socket_path='/run/native.sock',container_name=None),
        journal_id='a'*32,lab_id='lab',node_id='vm',vm_binding=binding)


def test_gui_console_reuses_ssh_pty_and_only_the_original_vm_metadata(monkeypatch):
    service=ConsoleService();calls=[];value=descriptor();before=deepcopy(value)
    async def run(websocket,cmd,**kwargs):calls.append(cmd)
    monkeypatch.setattr(service,'_run_session',run)
    asyncio.run(service.attach_native(object(),value))
    command=calls[0]
    assert command[0]=='ssh' and '-tt' in command and 'root@192.0.2.10' in command
    assert 'dnlab-runtime --socket /run/native.sock --expected-journal-id '+ 'a'*32+' console lab vm --original-binding ' in command[-1]
    assert 'docker' not in command[-1] and 'container_id' not in command[-1]
    assert value==before


@pytest.mark.parametrize('fault',['journal','container-id','host','uuid'])
def test_gui_console_refuses_unqualified_descriptor_before_subprocess(monkeypatch,fault):
    service=ConsoleService();value=descriptor()
    async def forbidden(*a,**k):pytest.fail('unqualified subprocess')
    monkeypatch.setattr(service,'_run_session',forbidden)
    if fault=='journal':value['journal_id']='f'*32
    elif fault=='container-id':value['vm_binding']['container_id']='f'*64
    elif fault=='host':value['ssh_host']='-oProxyCommand=unrelated'
    else:value['vm_binding']['domain_uuid']='00000000-0000-0000-0000-000000000000'
    with pytest.raises(ValueError):asyncio.run(service.attach_native(object(),value))


def test_vm_console_controller_never_constructs_legacy_container_dispatch(monkeypatch):
    from app.controllers import console_controller as module
    controller=module.ConsoleController();value=descriptor();calls=[]
    monkeypatch.setattr(controller,'_lookup_kind',lambda *a:'vm')
    async def legacy(*a):pytest.fail('legacy container resolution')
    async def resolve(*a):return value
    async def attach(ws,selected):calls.append(selected)
    monkeypatch.setattr(controller,'_resolve_runtime_info',legacy)
    monkeypatch.setattr(module.multinode,'resolve_runtime_relay',resolve)
    monkeypatch.setattr(controller._console,'attach_native',attach)
    asyncio.run(controller.open_console(object(),SimpleNamespace(netname='lab'),'vm'))
    assert calls==[value]


def test_native_detach_never_injects_telnet_quit_into_guest(monkeypatch):
    writes=[]
    async def wait():return 0
    process=SimpleNamespace(returncode=None,wait=wait)
    monkeypatch.setattr('app.services.console_service.os.write',lambda fd,data:writes.append(data))
    asyncio.run(ConsoleService._graceful_telnet_close(123,process,['ssh','native-console','lab-telnet'],native=True))
    assert writes==[b'\x1d']


def test_disconnected_ssh_does_not_send_any_guest_bytes(monkeypatch):
    monkeypatch.setattr('app.services.console_service.os.write',lambda *args:pytest.fail('input after SSH exit'))
    asyncio.run(ConsoleService._graceful_telnet_close(123,SimpleNamespace(returncode=255),['ssh','native'],native=True))
