"""Only the new composition boundary; native retirement safety stays delegated."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_application_retirement import StoppedVMRemoval


@pytest.mark.parametrize('storage_pending',[False,True])
def test_removal_preserves_original_child_order_and_stops_before_unconfirmed_storage(monkeypatch,storage_pending):
    creator='a'*32;operation='b'*32;calls=[]
    birth=dict(creator_operation_id=creator,nonce='c'*32)
    directory=dict(birth=birth,spec=dict(path='/owned/vm'))
    disks=dict(items=[dict(spec=dict(path='/owned/vm/boot.qcow2'))])
    domain_receipt=dict(phase='retired');tap_receipt=dict(phase='removed',original=True)
    disk_receipt=dict(phase='removed',original=True)
    class Domain:
        def __init__(self,definitions):self.definitions=definitions
        def prepare(self,op,owner):assert (op,owner)==(operation,creator);calls.append('domain-intent')
        def apply(self,op):assert op==operation;calls.append('undefine');return domain_receipt
    class Disks:
        def __init__(self,storage,retirement,*,window):
            assert storage is instance.storage(creator)
            assert window.receipt['operation_id']==creator
            assert window.receipt['targets']==['directory:/owned/vm','file:/owned/vm/boot.qcow2']
        def prepare(self,op,owner,retirement):assert (op,owner,retirement)==(operation,creator,operation);calls.append('disk-intent')
        def apply(self,op):
            calls.append('disk-removal')
            if storage_pending:raise RuntimeErrorBase('original storage remains pending')
            return disk_receipt
    class Directory:
        def __init__(self,*args,**kwargs):pass
        def prepare(self,op,owner,retirement,**proofs):
            assert (op,owner,retirement)==(operation,creator,operation)
            assert proofs==dict(storage_retirement_sha256=fingerprint(disk_receipt),tap_retirement_sha256=fingerprint(tap_receipt))
            calls.append('directory-intent')
        def apply(self,op):calls.append('rmdir');return dict(phase='removed')
    def taps(owner,retirement,op):
        assert (owner,op)==(creator,operation) and isinstance(retirement,Domain)
        calls.append('tap-removal');return deepcopy(tap_receipt)
    storage=SimpleNamespace(read=lambda op:deepcopy(disks))
    instance=SimpleNamespace(initial=SimpleNamespace(definitions=object()),storage=lambda op:storage,
        directories=SimpleNamespace(read=lambda op:deepcopy(directory)),taps=SimpleNamespace(retire=taps))
    monkeypatch.setattr('dnlab_runtime.vm_application_retirement.StoppedDefinitionRetirement',Domain)
    monkeypatch.setattr('dnlab_runtime.vm_application_retirement.VMStorageRetirement',Disks)
    monkeypatch.setattr('dnlab_runtime.vm_application_retirement.VMDirectoryRetirement',Directory)
    def completed_children(*args,**kwargs):
        assert calls==['domain-intent','undefine','tap-removal','disk-intent','disk-removal']
        assert not storage_pending
        return lambda value:{}
    monkeypatch.setattr('dnlab_runtime.vm_application_retirement.VMRetiredResources',completed_children)
    removal=StoppedVMRemoval(instance,creator,operation,context=dict(boot_id='synthetic'),verify=lambda:None)
    if storage_pending:
        with pytest.raises(RuntimeErrorBase,match='storage remains pending'):removal.apply()
        assert calls==['domain-intent','undefine','tap-removal','disk-intent','disk-removal']
    else:
        assert removal.apply()['phase']=='removed'
        assert calls==['domain-intent','undefine','tap-removal','disk-intent','disk-removal','directory-intent','rmdir']
