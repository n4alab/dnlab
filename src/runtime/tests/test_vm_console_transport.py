"""Console byte transport around existing VM ownership; no guest or NOS IO."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace
import os
import socket
import threading

import pytest

from dnlab_runtime.backend import Backend
from dnlab_runtime.engine import Engine
from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.transport import Client, Server
from dnlab_runtime.vm_application_host import NativeVMStartFactory
from dnlab_runtime.vm_console import ConsoleStream
from fakes import FakeDocker, FakeLinux
from test_vm_interface_publication import published, initial, directories, definition, template, instance


def test_console_tunnel_authenticates_original_binding_and_preserves_first_serial_bytes(published,tmp_path):
    app,request,_,e=published;journal=e.definitions.journal
    original=journal.get(e.operation)['vm_binding'];seen=[];closed=threading.Event()
    # Keep socket lifetime explicit: the original console context owns both FDs.
    @contextmanager
    def provider(operation,receipt):
        assert operation==e.operation and receipt==e.driver.read(e.operation)['receipt']
        client,peer=socket.socketpair();client.settimeout(2);peer.settimeout(2)
        def terminal():
            try:peer.sendall(b'root@synthetic# ');seen.append(peer.recv(64));peer.sendall(b'ack')
            finally:peer.close()
        worker=threading.Thread(target=terminal,daemon=True);worker.start()
        try:yield ConsoleStream(client,lambda:None)
        finally:client.close();worker.join(2);closed.set()
    app.prepare_start.console=provider
    path=str(tmp_path/'s');before=journal.db.total_changes
    with Server(path,Engine(journal,Backend(FakeDocker(),FakeLinux()),vm_application=app)) as server:
        worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
        try:
            client=Client(path,expected_journal_id=journal.identity)
            with pytest.raises(RuntimeErrorBase,match='original running VM console'):
                with client.console(request['lab_id'],request['node_id'],{**original,'generation':2}):pytest.fail('foreign console')
            with client.console(request['lab_id'],request['node_id'],original) as stream:
                stream.settimeout(2)
                assert stream.recv(64)==b'root@synthetic# '
                stream.sendall(b'user bytes')
                assert stream.recv(64)==b'ack'
            assert closed.wait(2) and seen==[b'user bytes']
            assert journal.db.total_changes==before  # no serial transcript or input-derived digest
        finally:server.shutdown();worker.join(2)


def test_console_provider_has_one_interactive_owner_without_holding_global_or_vd_lifecycle_gate(published,monkeypatch):
    app,request,_,e=published;factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    factory.journal=e.definitions.journal
    saved=e.driver.read(e.operation);calls=[];stream=object()
    controller=SimpleNamespace(initial=SimpleNamespace(read=lambda op:deepcopy(saved)),boot=lambda op:object(),
        storage=lambda op:SimpleNamespace(files=SimpleNamespace(_root=lambda:None)),directories=object())
    factory.controllers={e.operation:controller}
    class Console:
        def __init__(self,*a,**k):pass
        @contextmanager
        def connect(self,**kwargs):calls.append('open');yield stream;calls.append('close')
    monkeypatch.setattr('dnlab_runtime.vm_console.VMConsole',Console)
    with factory.console(e.operation,saved['receipt']) as active:
        assert active is stream and controller.user_console_active
        with pytest.raises(RuntimeErrorBase,match='already in use'):
            with factory.console(e.operation,saved['receipt']):pytest.fail('second interactive owner')
        assert not getattr(factory.journal.execution_lock.local,'depth',0)
        assert not getattr(factory.journal.vm_execution_lock(saved['birth']).local,'depth',0)
    assert not controller.user_console_active and calls==['open','close']


def test_cli_console_escape_closes_without_guest_command_or_replay(monkeypatch):
    from dnlab_runtime import cli
    read,write=os.pipe();output_read,output_write=os.pipe();client,peer=socket.socketpair()
    monkeypatch.setattr(cli,'sys',SimpleNamespace(stdin=SimpleNamespace(fileno=lambda:read),stdout=SimpleNamespace(fileno=lambda:output_write)))
    try:
        os.write(write,b'user bytes\x1dignored')
        cli.interactive_console(client)
        peer.settimeout(1)
        assert peer.recv(64)==b'user bytes'
    finally:
        client.close();peer.close()
        for descriptor in (read,write,output_read,output_write):os.close(descriptor)
