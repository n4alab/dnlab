"""Safe catalog projection from the existing authenticated template capability."""
from copy import deepcopy
import json
import threading

import pytest

from dnlab_runtime.backend import Backend
from dnlab_runtime.engine import Engine
from dnlab_runtime.journal import Journal
from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.transport import Client, Server
from dnlab_runtime.vm_application import VMApplication
from dnlab_runtime.vm_application_host import NativeVMStartFactory
from dnlab_runtime.vm_template import template_digest
from fakes import FakeDocker, FakeLinux
from test_vm_template_assets import consumer, catalog
from test_vm_bundle import bundle, template
from test_vm_template import instance


def factory_for(assets):
    factory=NativeVMStartFactory.__new__(NativeVMStartFactory)
    digest=assets.publication['template_sha256']
    factory.templates={digest:assets};factory.context={'host':'synthetic'}
    factory.read_context=lambda:dict(factory.context)
    factory.scope_sha256='a'*64;factory.verify_scope=lambda:'a'*64
    factory.shutdown_policies={digest:dict(method='acpi',template_sha256=digest,qualified=True,qualification_sha256='e'*64)}
    from dnlab_runtime.manifest import fingerprint
    factory.shutdown_sha256=fingerprint(factory.shutdown_policies)
    return factory


def test_catalog_preserves_hardware_order_and_omits_private_assets(consumer):
    assets,_=consumer;factory=factory_for(assets)
    template=deepcopy(assets.publication['bundle']['template'])
    value=factory.catalog()
    assert len(value)==1 and value[0]['template_sha256']==template_digest(template)
    assert value[0]['hardware']['nics']==template['hardware']['nics']
    assert value[0]['management']==template['management']
    assert value[0]['shutdown_method']=='acpi'
    assert set(value[0])=={'template_sha256','id','hardware','management','shutdown_method'}
    assert not {'assets','source','profiles','disks','firmware'} & set(value[0]['hardware'])
    assert str(assets.catalog.root) not in json.dumps(value)
    value[0]['hardware']['nics'][0]['guest_name']='changed'
    assert assets.publication['bundle']['template']==template


def test_catalog_rejects_replaced_immutable_key_and_changed_capability(consumer):
    assets,_=consumer;factory=factory_for(assets)
    factory.templates={'f'*64:assets}
    with pytest.raises(RuntimeErrorBase,match='digest differs'):factory.catalog()
    factory=factory_for(assets);factory.verify_scope=lambda:'b'*64
    with pytest.raises(RuntimeErrorBase,match='context or source changed'):factory.catalog()


def test_http_catalog_requires_original_journal_and_has_no_workload_effects(tmp_path,consumer):
    assets,_=consumer;factory=factory_for(assets)
    journal=Journal(tmp_path/'j');docker=FakeDocker()
    vm=VMApplication(journal,resolve_template=factory.resolve_template,prepare_start=lambda *a:None,
                     observe=lambda *a:None,templates=factory.catalog)
    engine=Engine(journal,Backend(docker,FakeLinux()),vm_application=vm)
    path=str(tmp_path/'s')
    try:
        with Server(path,engine) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                assert Client(path).request('GET','/v1/capabilities')['template_catalog'] is True
                with pytest.raises(RuntimeErrorBase,match='requires journal binding'):
                    Client(path).request('GET','/v1/templates')
                with pytest.raises(RuntimeErrorBase,match='journal identity differs'):
                    Client(path,expected_journal_id='0'*32).request('GET','/v1/templates')
                result=Client(path,expected_journal_id=journal.identity).request('GET','/v1/templates')
                assert result==dict(schema_version=2,journal_id=journal.identity,templates=factory.catalog())
                assert journal.db.execute('SELECT count(*) FROM operations').fetchone()[0]==0
                assert not docker.calls
            finally:server.shutdown();thread.join(2)
    finally:journal.close()
