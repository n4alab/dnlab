"""Explicit saved-RAM boot uses the existing paused lifecycle, no real VM."""
from copy import deepcopy

import pytest

from dnlab_runtime.libvirt_observer import definition_fingerprint
from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from test_vm_boot import boot, definition, template, instance


def saved_proof(driver, operation):
    value = driver.definitions.read(operation)
    return dict(metadata=[1, 2, 0o100600, 1001, 1001, 2048, 3, 3], sha256='a'*64,
        definition_sha256=fingerprint(value), header_sha256='b'*64, xml_sha256='c'*64,
        configuration_sha256=definition_fingerprint(value['creation_ack']['xml'], value['birth']),
        version=2, endian='little', was_running=True, encoding=0,
        restoration_verified=False, payload_executed=False)


def enable_restore(driver, operation, state, monkeypatch, *, consume=True):
    proof = saved_proof(driver, operation)
    state['managed_save'] = 1
    driver.managed_save_observer = lambda value: deepcopy(proof)
    domain = state['domains'][driver.definitions.read(operation)['birth']['uuid']]
    original = type(domain).createWithFlags
    def restore(self, flags):
        assert flags == 5  # START_PAUSED | START_BYPASS_CACHE, no FORCE_BOOT.
        result = original(self, flags)
        if consume:state['managed_save'] = 0
        return result
    monkeypatch.setattr(type(domain), 'createWithFlags', restore)
    driver.prepare_managed_restore(operation, proof)
    return proof


def test_explicit_restore_persists_save_before_single_paused_start(boot, monkeypatch):
    driver, operation, state, _, original = boot
    proof = enable_restore(driver, operation, state, monkeypatch)
    result = driver.apply(operation)
    assert result['boot']['managed_save'] == proof and result['boot']['phase'] == 'running'
    assert result['request_fingerprint'] == original['request_fingerprint']
    assert result['creation_ack'] == original['creation_ack']
    assert state['starts'] == state['resumes'] == 1 and state['managed_save'] == 0
    assert driver.prepare_managed_restore(operation, proof) == result
    assert driver.apply(operation) == result


@pytest.mark.parametrize('fault', ['observer', 'checkpoint', 'configuration', 'missing'])
def test_restore_refuses_unqualified_or_wrong_original_save_before_mutation(boot, fault):
    driver, operation, state, _, _ = boot
    proof = saved_proof(driver, operation)
    state['managed_save'] = 1
    driver.managed_save_observer = lambda value: deepcopy(proof)
    if fault == 'observer':driver.managed_save_observer = None
    elif fault == 'checkpoint':proof['definition_sha256'] = 'f'*64
    elif fault == 'configuration':proof['configuration_sha256'] = 'f'*64
    else:state['managed_save'] = 0
    before = driver.definitions.read(operation)
    with pytest.raises(RuntimeErrorBase):driver.prepare_managed_restore(operation, proof)
    assert driver.definitions.read(operation) == before
    assert state['starts'] == state['resumes'] == 0


def test_save_replaced_after_durable_start_request_never_starts(boot, monkeypatch):
    driver, operation, state, _, _ = boot
    enable_restore(driver, operation, state, monkeypatch)
    save = driver.definitions._save
    def checkpoint(identifier, value):
        save(identifier, value)
        if value.get('boot', {}).get('phase') == 'start_requested':
            driver.managed_save_observer = lambda value: None
    monkeypatch.setattr(driver.definitions, '_save', checkpoint)
    with pytest.raises(RuntimeErrorBase, match='managed-save'):driver.apply(operation)
    assert state['starts'] == state['resumes'] == 0
    assert driver.definitions.read(operation)['boot']['recovery_required']


def test_unconsumed_save_blocks_resume(boot, monkeypatch):
    driver, operation, state, _, _ = boot
    enable_restore(driver, operation, state, monkeypatch, consume=False)
    with pytest.raises(RuntimeErrorBase, match='not consumed'):driver.apply(operation)
    assert state['starts'] == 1 and state['resumes'] == 0 and state['cpu'] == 3


def test_uncertain_restore_never_repeats_start_or_discards_ram(boot, monkeypatch):
    driver, operation, state, _, _ = boot
    proof = enable_restore(driver, operation, state, monkeypatch)
    state['lost_start'] = True
    with pytest.raises(OSError):driver.apply(operation)
    with pytest.raises(RuntimeErrorBase, match='not repeated'):driver.apply(operation)
    assert driver.definitions.read(operation)['boot']['managed_save'] == proof
    assert state['starts'] == 1 and state['resumes'] == 0


def test_ordinary_stopped_restored_vm_does_not_require_consumed_ram_again(boot,monkeypatch):
    driver,operation,state,_,_=boot
    proof=enable_restore(driver,operation,state,monkeypatch)
    running=driver.apply(operation)
    domain=state['domains'][running['birth']['uuid']];domain.active=0;state['cpu']=5
    assert state['managed_save']==0
    assert driver._inactive(running) is domain
    assert running['boot']['managed_save']==proof
    state['managed_save']=1
    with pytest.raises(RuntimeErrorBase,match='managed save requires explicit handling'):
        driver._inactive(running)
