"""Boot/exit/undefine/census composition with simulated lower file removal."""
from copy import deepcopy
import pytest

from dnlab_runtime.libvirt_provisioning import ProvisioningWindow
from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_storage_retirement import VMStorageRetirement
from test_vm_stopped_retirement import stopped, shutdown, boot, pipeline, event_boot, creation, process, observer, definition, template, instance


@pytest.mark.parametrize('fault',[None,'foreign-process','session'])
def test_stopped_boot_history_survives_storage_cleanup_with_real_writer_census(stopped,monkeypatch,fault):
    e = stopped;storage = e.storage;operation = e.p.events.operation;journal = storage.journal
    e.retire.prepare('retire-stopped',operation);receipt = e.retire.apply('retire-stopped')
    ready = storage.read(operation)
    agreement = dict(operation_id=operation,context={'host_id':'synthetic'},
        targets=['file:'+item['spec']['path'] for item in ready['items']],nonce='e'*32)
    window = ProvisioningWindow(agreement,lambda:deepcopy(agreement))

    class Lower:
        def __init__(self,files,*,window,preflight):
            self.files,self.journal,self.window,self.preflight = files,journal,window,preflight
            self.values = {}
            with journal.transaction():
                journal.db.execute('CREATE TABLE vm_overlay_retirements (operation_id TEXT,nonce TEXT)')
        def _key(self,item):return dict(spec=dict(key='file:'+item['spec']['path']))
        def read(self,item,owner):return deepcopy(self.values[item['nonce']])
        def _layout(self,value):
            actual = self.files.observe(value['item'],operation)
            assert actual == (None if value['phase'] == 'removed' else value['item']['proof'])
        def prepare(self,item,owner,*,definition_retirement_sha256):
            if item['nonce'] not in self.values:
                value = dict(operation_id=owner,item=deepcopy(item),phase='prepared',
                    definition_retirement_sha256=definition_retirement_sha256)
                self.preflight(value)
                self.values[item['nonce']] = value
                with journal.transaction():journal.db.execute('INSERT INTO vm_overlay_retirements VALUES(?,?)',(owner,item['nonce']))
            return self.read(item,owner)
        def apply(self,item,owner):
            value = self.values[item['nonce']];self.preflight(value)
            storage.definitions.session.require_mutation()
            if value['phase'] != 'removed':
                e.files['files'].pop(item['spec']['path']);value['phase'] = 'removed'
            self.preflight(value)
            return deepcopy(value)

    monkeypatch.setattr('dnlab_runtime.vm_storage_retirement.OverlayRetirement',Lower)
    inject=[]
    session=storage.definitions.session;observe=session.observe
    def current():
        result=deepcopy(observe())
        if inject and fault=='session':result['daemon']['start_ticks']+=1
        return result
    monkeypatch.setattr(session,'observe',current)
    def remaining(value):
        assert e.taps.observe(operation)['phase'] == 'retained'
        if inject and fault=='foreign-process' and not e.control['extra']:
            e.control['extra'].append(dict(pid=99999,uids=[1001]*4,gids=[1001]*4,groups=[]))
        return dict(definition_sha256=e.running['request_fingerprint'],retirement_sha256=fingerprint(receipt),
                    endpoints_verified=True,directory_verified=True)
    driver = VMStorageRetirement(storage,e.retire,window=window,preflight=remaining)
    driver.prepare('retire-storage',operation,'retire-stopped')
    inventory=storage.writers.inventory;calls=[]
    def counted():calls.append(True);return inventory()
    monkeypatch.setattr(storage.writers,'inventory',counted)
    prepared=driver.read('retire-storage');original_files=deepcopy(e.files['files'])
    if fault:
        inject.append(True)
        with pytest.raises(RuntimeErrorBase):driver._check(prepared)
        assert driver.read('retire-storage')==prepared and e.files['files']==original_files
        assert driver.files.values=={}
        session.require_mutation()
        return
    driver._check(prepared)
    assert len(calls)==4 and e.files['files']==original_files  # Two inventories per complete boundary census.
    driver._check(prepared)
    assert len(calls)==8
    session.require_mutation()
    assert driver.apply('retire-storage')['phase'] == 'removed'
    assert storage.definitions.read(operation)['boot'] == e.running['boot']
    assert storage.writers(ready) == [] and storage.read(operation) == ready
    assert e.files['files'] == {} and e.control['calls'] == e.control['undefines'] == 1
