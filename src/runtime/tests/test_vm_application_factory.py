"""Application-to-controller preparation with real journals, XML and catalog.

Host controller assembly is stopped before physical provisioning. No SDK call,
TAP, overlay, daemon or guest is created by these tests.
"""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.vm_application_host import NativeVMStartFactory
from dnlab_runtime.vm_resources import VMResourceRegistry
from test_vm_application import request as vm_request
from test_vm_template_assets import consumer, catalog
from test_vm_bundle import bundle, template
from test_vm_definition import definition
from test_vm_template import instance


def test_native_factory_persists_original_definition_before_assembly_and_reuses_birth(
        consumer, definition, monkeypatch):
    assets,_=consumer
    definitions=definition[0];journal=definitions.journal
    definitions.preflight=VMResourceRegistry(definitions)
    context=dict(host_id='worker',boot_id='synthetic-boot',
                 namespaces={name:dict(device=4,inode=100+index)
                             for index,name in enumerate(('pid','mnt','net','user'))})
    current=SimpleNamespace(runtime=SimpleNamespace(journal=journal),
        connection=definitions.connection,feed=object(),inventory=object(),qemu_sdk=object(),policy={})
    monkeypatch.setattr('dnlab_runtime.vm_application_host.LibvirtBootEvents',
        lambda *args,**kwargs:SimpleNamespace())
    assembled=[];prepared=[]
    def assemble(**values):
        birth=definitions.read(operation)['birth']
        assert birth['creator_operation_id']==operation and birth['node_id']==raw['node_id']
        assert values['definitions'] is definitions and values['assets'] is assets
        assert values['window'].receipt['operation_id']==operation
        assert values['window'].receipt['targets'][0].endswith('/'+birth['uuid'])
        assembled.append(birth)
        return SimpleNamespace(initial=SimpleNamespace(prepare=lambda *args:prepared.append(args)))
    monkeypatch.setattr('dnlab_runtime.vm_application_host.assemble_initial',assemble)
    native=SimpleNamespace(session=definitions.session)
    factory=NativeVMStartFactory(definitions=definitions,native=native,current=current,
        context=context,read_context=lambda:deepcopy(context),proc_identity={},
        storage_root=SimpleNamespace(read=lambda op:dict(spec=dict(path='/owned-vms'))),
        storage_operation='storage-root',templates={assets.publication['template_sha256']:assets},
        scope_sha256='a'*64,verify_scope=lambda:'a'*64,formatter={},image_binary={},
        verify_formatter=lambda *args:None,qemu=dict(path='/usr/bin/qemu-system-x86_64'),
        verify_qemu=lambda *args:None,shutdown_policies={assets.publication['template_sha256']:
            dict(method='acpi',template_sha256=assets.publication['template_sha256'],qualification_sha256='e'*64,qualified=True)})
    raw=vm_request(assets.publication['bundle']['template'])
    raw['node_id']='new-device'
    accepted=journal.submit(raw);operation=accepted['id']
    first=factory(operation,raw)
    assert factory(operation,raw) is first
    assert len(assembled)==1 and len(prepared)==2 and prepared[0]==prepared[1]
    assert definitions.read(operation)['phase']=='prepared'
    assert not definition[3]['domains']
    changed=deepcopy(raw)
    port=next(iter(changed['spec']['interfaces']))
    changed['spec']['interfaces'][port]['mac']='02:aa:bb:cc:dd:ee'
    with pytest.raises(RuntimeErrorBase,match='original application start intent'):
        factory(operation,changed)
    assert len(assembled)==1
    factory.close()
