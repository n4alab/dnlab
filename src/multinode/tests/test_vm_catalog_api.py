"""Normal application API reads one explicitly selected template catalog."""
import asyncio

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from dnlab_multinode import api
from dnlab_multinode.services import vm_catalog


def test_catalog_api_selects_configured_host_without_mutation(monkeypatch):
    config=object();calls=[];expected={'host':'master','catalog':{'schema_version':2,'templates':[]}}
    monkeypatch.setattr(api,'load_hosts_config',lambda path:config)
    def read(cfg,host):assert cfg is config;calls.append(host);return expected
    monkeypatch.setattr(vm_catalog,'catalog_for_host',read)
    assert asyncio.run(api.vm_templates(api.VMTemplatesRequest()))==expected
    assert calls==['master']


def test_catalog_api_preserves_unavailable_backend_error(monkeypatch):
    monkeypatch.setattr(api,'load_hosts_config',lambda path:object())
    def failed(*a):raise RuntimeError('original VM catalog unavailable')
    monkeypatch.setattr(vm_catalog,'catalog_for_host',failed)
    with pytest.raises(HTTPException,match='original VM catalog unavailable') as error:
        asyncio.run(api.vm_templates(api.VMTemplatesRequest(host='worker1')))
    assert error.value.status_code==422
    with pytest.raises(ValidationError):api.VMTemplatesRequest(host='../unrelated')
