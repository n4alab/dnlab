"""Application composition of the existing stopped-VM retirement controllers."""
from .libvirt_provisioning import ProvisioningWindow
from .manifest import fingerprint
from .vm_definition_retirement import StoppedDefinitionRetirement
from .vm_directory_retirement import VMDirectoryRetirement
from .vm_retired_resources import VMRetiredResources
from .vm_storage_retirement import VMStorageRetirement
from .vm_template import require


class StoppedVMRemoval:
    def __init__(self, instance, creator, operation, *, context, verify):
        self.instance,self.creator,self.operation=instance,creator,operation
        self.verify=verify
        self.definitions=instance.initial.definitions
        self.storage=instance.storage(creator)
        self.retirement=StoppedDefinitionRetirement(self.definitions)
        directory=instance.directories.read(creator)
        disks=self.storage.read(creator)
        agreement=dict(operation_id=creator,context=context,nonce=directory['birth']['nonce'],
            targets=['directory:'+directory['spec']['path']]+['file:'+item['spec']['path'] for item in disks['items']])
        def window():verify();return agreement
        self.window=ProvisioningWindow(agreement,window)
        self.disks=VMStorageRetirement(self.storage,self.retirement,window=self.window)
        self.directory=None

    def apply(self):
        self.verify();creator=self.creator;operation=self.operation
        self.retirement.prepare(operation,creator)
        self.retirement.apply(operation)
        taps=self.instance.taps.retire(creator,self.retirement,operation)
        self.disks.prepare(operation,creator,operation)
        disks=self.disks.apply(operation)
        if self.directory is None:
            remaining=VMRetiredResources(self.disks,self.instance.taps,
                storage_operation=operation,tap_operation=creator)
            def before_directory(value):self.verify();return remaining(value)
            self.directory=VMDirectoryRetirement(self.instance.directories,self.retirement,
                window=self.window,preflight=before_directory)
        self.directory.prepare(operation,creator,operation,
            storage_retirement_sha256=fingerprint(disks),tap_retirement_sha256=fingerprint(taps))
        result=self.directory.apply(operation)
        require(result['phase']=='removed','original VM directory cleanup incomplete')
        self.verify()
        return result
