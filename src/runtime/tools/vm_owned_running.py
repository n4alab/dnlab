"""Wire existing native controllers to an interrupted, owned running VM.

No connection, worker, monitor, account or VM is started here. The caller owns
the bound writable journal, current dedicated-session lease, new RTNL monitor,
published-template/storage-root leases and a bounded operational window.
Only the old provisioning receipt is historical: directory observation needs
its immutable binding, never permission to allocate resources again.
"""
from types import SimpleNamespace

from dnlab_runtime.libvirt_install_files import InstallationFiles
from dnlab_runtime.libvirt_observer import LibvirtDomainObserver
from dnlab_runtime.libvirt_provisioning import ProvisioningWindow
from dnlab_runtime.manifest import Conflict
from dnlab_runtime.qemu_process import PinnedQEMUProcess
from dnlab_runtime.vm_console import VMConsole
from dnlab_runtime.vm_directories import VMDirectories
from dnlab_runtime.vm_directory_storage import DirectoryVMStorage
from dnlab_runtime.vm_host_preflight import VMHostPreflight
from dnlab_runtime.vm_resources import VMResourcePreflight, VMResourceRegistry
from dnlab_runtime.vm_running_observation import VMRunningObservation
from dnlab_runtime.vm_tap_handoff import ReobservedTapEndpoints
from dnlab_runtime.vm_template import require
from dnlab_runtime.vm_writer_census import DedicatedProcessInventory, SessionWriterCensus
from openwrt_vm_probe import OpenWrtSerialShutdown


def assemble(*, definitions, native, operation, context, read_context, proc_identity,
             storage_root, storage_operation, assets, template, bundle_root,
             original_window, scope_sha256, verify_scope, monitor, inventory,
             image_binary, shutdown_policy):
    journal=definitions.journal
    require(native.session is definitions.session and monitor.runtime.journal is journal
            and context==read_context() and verify_scope()==scope_sha256,
            'current owned-VM prerequisites required')
    original=definitions.read(operation)
    require(original['boot']['phase']=='running' and original['phase']=='defined',
            'original durable running VM required; no discovery or first start')
    def forbidden(*args,**kwargs):raise Conflict('owned-running observer cannot allocate resources')
    # This receipt is used only to authenticate existing directory intents.
    # Its observe callback refuses any attempt to reuse it for provisioning.
    window=ProvisioningWindow(original_window,forbidden)
    files=InstallationFiles('/',journal=journal,readonly=True)
    root=storage_root.read(storage_operation)['spec']['path']
    parent=storage_root.identity(storage_operation)
    process_inventory=DedicatedProcessInventory(uid=native.session.profile['uid'],
        gid=native.session.profile['gid'],context=context,read_context=read_context,
        proc_identity=proc_identity)
    writers=SessionWriterCensus(definitions,inventory=process_inventory,
        services=native.services(),observe_services=native.services)
    host=VMHostPreflight(definitions,context=context,read_context=read_context,
        root=root,parent_identity=parent,observe_parent=lambda:storage_root.identity(storage_operation),
        assets=assets,template=template,bundle_root=bundle_root,services=native.services,
        writers=writers,scope_sha256=scope_sha256,verify_scope=verify_scope)
    directories=VMDirectories(definitions,root=root,parent_identity=parent,files=files,
        window=window,read_context=read_context,preflight=host.directory)
    tap_context=lambda:dict(boot_id=read_context()['boot_id'],**read_context()['namespaces']['net'])
    endpoints=ReobservedTapEndpoints(definitions,monitor=monitor,inventory=inventory,
        read_context=tap_context,preflight=host.taps,writers=writers)
    interval=endpoints.register(operation)
    storage=DirectoryVMStorage(directories,operation,assets=assets,writers=writers,
        binary=image_binary,runner_factory=forbidden)
    # Allocation/formatting is unavailable even if a future caller misuses the
    # storage object. All ready-file observations retain the original births.
    storage.files.readonly=True
    resources=VMResourceRegistry(definitions)
    resources.register(VMResourcePreflight(storage,endpoints.taps))
    definitions.preflight=resources
    def observer(reference,record):
        return LibvirtDomainObserver(definitions.connection,reference,xml_inactive_flag=2,
                                     process=PinnedQEMUProcess(record))
    boot=VMRunningObservation(definitions,original,interval=interval,
        verify_interval=endpoints.verify_interval,observer=observer)
    console=VMConsole(boot,directories,operation,pin_directory=storage.files._root)
    shutdown=OpenWrtSerialShutdown(boot,console=console,capability=shutdown_policy)
    boot._instance(original,1)
    return SimpleNamespace(boot=boot,console=console,shutdown=shutdown,storage=storage,
        directories=directories,taps=endpoints.taps,endpoints=endpoints,writers=writers,
        original=original,operation=operation)
