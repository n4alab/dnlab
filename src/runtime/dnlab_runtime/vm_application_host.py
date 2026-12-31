"""Local application wiring of the already qualified native VM controllers.

The caller retains live session, runtime, catalog, storage and event capabilities.
This composition performs no native resource mutation and introduces no alternate
boot implementation, scheduler or ownership ledger.
"""
from copy import deepcopy
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import PurePosixPath
import threading
import time
from types import SimpleNamespace
import uuid
from xml.etree import ElementTree as ET

from .libvirt_boot_events import LibvirtBootEvents
from .libvirt_observer import LibvirtDomainObserver, xml_fingerprint
from .manifest import fingerprint
from .qemu_process import PinnedQEMUProcess
from .vm_directories import VMDirectories
from .vm_host_preflight import VMHostPreflight
from .vm_initial_start import VMInitialStart
from .vm_local_storage_factory import VMLocalStorageFactory
from .vm_qemu_boot_factory import VMQEMUBootFactory
from .vm_resources import VMResourceRegistry
from .vm_tap_retention import PersistentTapKernel
from .vm_taps import PersistentVMTaps
from .vm_template import require, template_digest, validate_template
from .libvirt_install_files import InstallationFiles
from .libvirt_provisioning import ProvisioningWindow
from .libvirt_xml import render_domain
from .qemu_process import validate_process_record
from .vm_request import validate_request
from .vm_application import retained_receipt,restart_receipt
from .vm_template_assets import PublishedTemplateAssets


def plan_instance(template, birth, spec, *, root, bundle_root, emulator):
    """Derive private paths/TAP names from the original durable VM birth."""
    require(birth['template_sha256'] == spec['template_sha256'] == template_digest(template)
            and set(spec['interfaces']) == {nic['id'] for nic in template['hardware']['nics']},
            'exact original template and application NIC inventory required')
    directory = str(PurePosixPath(root) / birth['uuid'])
    domain = {key: value for key, value in birth.items() if key != 'template_sha256'}
    domain.update(name='dnlab-' + birth['node_id'][:24] + '-' + birth['creator_operation_id'][:12],
                  management_port=spec['management_port'])
    interfaces, taps = {}, []
    for nic in template['hardware']['nics']:
        port = nic['id']
        tap = 'dt' + hashlib.sha256((birth['uuid'] + ':' + port).encode()).hexdigest()[:12]
        interfaces[port] = dict(tap=tap, **spec['interfaces'][port])
        taps.append(dict(name=tap, ifindex=None, vnet_header=True,
                         nonce=uuid.uuid5(uuid.UUID(hex=birth['nonce']), port).hex))
    instance = dict(domain=domain, bundle_root=bundle_root,
        overlays={disk['id']:str(PurePosixPath(directory)/(disk['id']+'.qcow2'))
                  for disk in template['hardware']['disks']},
        interfaces=interfaces, console_path=str(PurePosixPath(directory)/'console.sock'),
        emulator=emulator)
    # Reuse the qualified template/XML validator before reserving any resource.
    xml = render_domain(template, **instance)
    return instance, taps, xml


class NativeVMStartFactory:
    """Retain original host capabilities while serving application start intents."""
    def __init__(self, *, definitions, native, current, context, read_context,
                 proc_identity, storage_root, storage_operation, templates,
                 scope_sha256, verify_scope, formatter, image_binary,
                 verify_formatter, qemu, verify_qemu, shutdown_policies):
        require(current.runtime.journal is definitions.journal
                and current.connection is definitions.connection
                and native.session is definitions.session
                and isinstance(definitions.preflight, VMResourceRegistry)
                and isinstance(templates, dict) and templates
                and all(isinstance(asset, PublishedTemplateAssets)
                        and key == asset.publication['template_sha256']
                        for key, asset in templates.items()),
                'original native host, registry and published templates required')
        self.definitions, self.native, self.current = definitions, native, current
        self.journal = definitions.journal
        self.context, self.read_context = deepcopy(context), read_context
        self.proc_identity = deepcopy(proc_identity)
        self.storage_root, self.storage_operation = storage_root, storage_operation
        self.templates = dict(templates)
        self.scope_sha256, self.verify_scope = scope_sha256, verify_scope
        self.formatter, self.image_binary = deepcopy(formatter), deepcopy(image_binary)
        self.verify_formatter, self.qemu, self.verify_qemu = verify_formatter, deepcopy(qemu), verify_qemu
        self.controllers, self.processes, self.observers = {}, {}, {}
        self.shutdown_policies=deepcopy(shutdown_policies)
        self.shutdown_sha256=fingerprint(self.shutdown_policies)
        require(isinstance(self.shutdown_policies,dict) and set(self.shutdown_policies)==set(self.templates),
                'every application template requires its original ordinary shutdown capability')
        for digest in self.templates:self._shutdown_policy(dict(birth=dict(template_sha256=digest)))
        self.stops,self.removals={},{}
        self.witnesses=ExitStack()
        self.lock = threading.RLock()
        self.events = LibvirtBootEvents(definitions, current.feed,
                                       runtime=current.runtime, observer=self._observer)

    def resolve_template(self, digest):
        require(self.read_context() == self.context and self.verify_scope() == self.scope_sha256,
                'original application host context or source changed')
        require(digest in self.templates, 'template is not published on the assigned host')
        return deepcopy(self.templates[digest]._observe()['bundle']['template'])

    def catalog(self):
        """Project admitted templates, never asset paths or guest input."""
        result=[]
        for digest in sorted(self.templates):
            template=validate_template(self.resolve_template(digest))
            require(template_digest(template)==digest,'original catalog template digest differs')
            result.append(dict(template_sha256=digest,id=template['id'],
                hardware={key:deepcopy(template['hardware'][key]) for key in
                          ('arch','machine','cpu','vcpus','memory_mib','nics')},
                management=deepcopy(template['management']),
                shutdown_method=self._shutdown_policy(dict(birth=dict(template_sha256=digest)))['method']))
        return result

    def interface_bindings(self, operation, receipt):
        """Publish the original retained kernel endpoints, never guessed names."""
        require(operation in self.controllers,'original application VM interface capabilities unavailable')
        controller=self.controllers[operation]
        saved=controller.initial.read(operation)
        require(saved['phase']=='running' and retained_receipt(self.journal,operation)==receipt,
                'original completed VM interface owner required')
        observed=self.observe(operation,receipt)
        require(observed['state'] in ('running','paused','stopped'),'original retained VM required for interface publication')
        retained=controller.taps.observe(operation)
        require(retained['birth']==saved['birth'] and retained['context']==saved['tap_context'],
                'original VM TAP namespace or owner differs')
        nics=saved['template']['hardware']['nics']
        require(len(nics)==len(retained['items']),'complete original VM port mapping required')
        result=[]
        for nic,item in zip(nics,retained['items']):
            interface=ET.fromstring(item['spec']['interface_xml'])
            proof=item['proof'];link=proof['link']
            result.append(dict(id=nic['id'],host_interface=link['ifname'],ifindex=link['ifindex'],
                mac=interface.find('mac').get('address'),mtu=int(interface.find('mtu').get('size')),
                link_state=interface.find('link').get('state'),proof_sha256=fingerprint(proof)))
        return dict(context=deepcopy(retained['context']),interfaces=result)

    def tap_authority(self, operation):
        require(operation in self.controllers,'original VM TAP capability is unavailable')
        taps=self.controllers[operation].taps
        require(isinstance(taps,PersistentVMTaps) and taps.definitions is self.definitions
                and taps.journal is self.journal,'original VM TAP authority required')
        return taps

    def management(self, operation, receipt, connection):
        require(operation in self.controllers,'original application VM capability unavailable')
        controller=self.controllers[operation];saved=controller.initial.read(operation)
        require(saved['phase']=='running' and retained_receipt(self.journal,operation)==receipt,'original VM management owner differs')
        request=self.journal.get(operation,private=True)['payload']
        nics=saved['template']['hardware']['nics']
        index=next(i for i,nic in enumerate(nics) if nic['id']==request['spec']['management_port'])
        retained=controller.taps.read(operation)
        return controller.taps.management(operation,retained['items'][index]['spec']['tap']['name'],connection)

    @contextmanager
    def console(self, operation, receipt):
        """Use the original console capability, with one interactive writer."""
        from .vm_console import VMConsole
        require(operation in self.controllers,'original application console capability is unavailable')
        controller=self.controllers[operation]
        saved=controller.initial.read(operation)
        require(saved['phase']=='running' and retained_receipt(self.journal,operation)==receipt,'original VM console owner differs')
        with ExitStack() as stack:
            with self.journal.vm_execution_lock(saved['birth']):
                require(not getattr(controller,'user_console_active',False),'original VM console is already in use')
                boot=controller.boot(operation);storage=controller.storage(operation)
                console=VMConsole(boot,controller.directories,operation,pin_directory=storage.files._root)
                stream=stack.enter_context(console.connect(timeout=1))
                controller.user_console_active=True
            try:yield stream
            finally:
                with self.journal.vm_execution_lock(saved['birth']):
                    stack.close();controller.user_console_active=False

    def _shutdown_policy(self, original):
        from .vm_shutdown import _capability
        require(fingerprint(self.shutdown_policies)==self.shutdown_sha256,
                'original application shutdown policies changed')
        policy=self.shutdown_policies.get(original['birth']['template_sha256'])
        require(isinstance(policy,dict) and policy.get('method') in ('acpi','openwrt-serial-poweroff'),
                'qualified ordinary shutdown path required before application start')
        _capability(policy,original,policy['method'])
        return deepcopy(policy)

    def _process(self, record):
        record = validate_process_record(record)
        operation = (record['birth']['creator_operation_id'],fingerprint(record))
        with self.lock:
            prior = self.processes.get(operation)
            if prior is not None:
                require(prior.record == record, 'original application QEMU generation changed')
                return prior
            original = PinnedQEMUProcess(record)
            self.processes[operation] = original
            return original

    def _observer(self, reference, record):
        operation = (record['birth']['creator_operation_id'],fingerprint(record))
        process = self._process(record)
        with self.lock:
            prior = self.observers.get(operation)
            if prior is not None:
                require(prior.reference == reference and prior.process is process,
                        'original application QEMU observation changed')
                return prior
            original = LibvirtDomainObserver(self.definitions.connection, reference,
                                             xml_inactive_flag=2, process=process)
            self.observers[operation] = original
            return original

    def __call__(self, operation, raw):
        request = validate_request(raw)
        parent = self.journal.get(operation, private=True)
        require(parent['payload'] == request and parent['hash'] == fingerprint(request),
                'original application start intent required before native preparation')
        with self.journal.vm_execution_lock(request):
            template = self.resolve_template(request['spec']['template_sha256'])
            if operation in self.controllers:
                original = self.controllers[operation]
                original.initial.prepare(*original.arguments)
                return original.initial
            # An original initial controller cannot be reconstructed by names
            # after its runtime/event capabilities have been lost.
            require(self.journal.db.execute('SELECT 1 FROM sqlite_master WHERE type=\'table\' '
                    'AND name=\'vm_initial_starts\'').fetchone() is None
                    or self.journal.db.execute('SELECT 1 FROM vm_initial_starts WHERE id=?',
                                              (operation,)).fetchone() is None,
                    'original application controller capabilities missing; explicit recovery required')
            row = self.journal.db.execute('SELECT 1 FROM vm_definition_intents WHERE id=?', (operation,)).fetchone()
            if row is not None:
                saved = self.definitions.read(operation)
                birth = deepcopy(saved['birth'])
                require(saved['request_id'] == request['request_id']
                        and birth['lab_id'] == request['lab_id'] and birth['node_id'] == request['node_id']
                        and birth['template_sha256'] == request['spec']['template_sha256'],
                        'original prepared application definition differs')
            else:
                birth = dict(uuid=str(uuid.uuid4()), lab_id=request['lab_id'], node_id=request['node_id'],
                             host_id=self.context['host_id'], generation=1, creator_operation_id=operation,
                             nonce=uuid.uuid4().hex, template_sha256=request['spec']['template_sha256'])
            assets = self.templates[birth['template_sha256']]
            self._shutdown_policy(dict(birth=birth))
            root = self.storage_root.read(self.storage_operation)['spec']['path']
            instance, taps, xml = plan_instance(template, birth, request['spec'], root=root,
                bundle_root=assets.publication['directory'], emulator=self.qemu['path'])
            directory = str(PurePosixPath(instance['console_path']).parent)
            self.definitions.prepare(request['request_id'], birth, xml,
                                     lab_generation=request['lab_generation'])
            controller = self._compose(operation,template,instance,taps)
            self.controllers[operation] = controller
            controller.initial.prepare(*controller.arguments)
            return controller.initial

    def _compose(self,operation,template,instance,taps):
        original=self.definitions.read(operation);birth=original['birth']
        assets=self.templates[birth['template_sha256']]
        directory=str(PurePosixPath(instance['console_path']).parent)
        agreement = dict(operation_id=operation, context=deepcopy(self.context), nonce=birth['nonce'],
                         targets=['directory:'+directory] + ['file:'+path for path in instance['overlays'].values()])
        def window():
            require(self.read_context() == self.context and self.verify_scope() == self.scope_sha256,
                    'original application provisioning context changed')
            return deepcopy(agreement)
        current = self.current
        controller = assemble_initial(definitions=self.definitions, native=self.native,
            runtime=current.runtime, context=self.context, read_context=self.read_context,
            proc_identity=self.proc_identity, storage_root=self.storage_root,
            storage_operation=self.storage_operation, files=InstallationFiles('/', journal=self.journal),
            window=ProvisioningWindow(agreement, window), assets=assets, template=template,
            bundle_root=assets.publication['directory'], scope_sha256=self.scope_sha256,
            verify_scope=self.verify_scope, tap_inventory=current.inventory, feed=current.feed,
            qemu_sdk=current.qemu_sdk, qemu=self.qemu, policy=current.policy,
            verify_qemu=self.verify_qemu, formatter=self.formatter, image_binary=self.image_binary,
            verify_formatter=self.verify_formatter, events=self.events, process_factory=self._process,disk_baseline=True)
        tap_context = dict(boot_id=self.context['boot_id'], **self.context['namespaces']['net'])
        controller.arguments = (operation, template, assets.publication['directory'], tap_context, taps)
        return controller

    def observe(self, operation, receipt):
        from .vm_storage import storage_generation
        original = self.definitions.read(operation)
        boot = original.get('boot')
        require(boot is not None and boot['process_record'] is not None,
                'original application QEMU process required for live observation')
        record = boot['process_record']
        require(fingerprint(record) == receipt['process_record_sha256'],
                'original application QEMU process receipt changed')
        generation=storage_generation(self.journal,original['birth'])
        if original['phase']=='retired':
            from .vm_application import completed_removal
            removal=completed_removal(self.journal,operation)
            require(removal['birth']==original['birth'],'original retired VM birth differs')
            self.definitions._absent(self.definitions.connection.lookupByUUIDString,original['birth']['uuid'])
            path=removal['directory']['spec']['path']
            try:os.stat(path,follow_symlinks=False)
            except FileNotFoundError:pass
            else:require(False,'retired application directory reappeared')
            return dict(domain_uuid=original['birth']['uuid'],state='absent',
                        process_record_sha256=fingerprint(record),storage_generation=generation)
        domain = self.definitions.connection.lookupByUUIDString(original['birth']['uuid'])
        state = domain.state()[0]
        if state==5:
            from .vm_shutdown import stopped_proof
            stopped_proof(self.definitions,original)
            return dict(domain_uuid=original['birth']['uuid'],state='stopped',
                        process_record_sha256=fingerprint(record),storage_generation=generation)
        require(state in (1, 3), 'VM state requires original-controller reconciliation')
        self._observer(boot['reference'], record)(deepcopy(original['birth']))
        return dict(domain_uuid=original['birth']['uuid'], state='running' if state == 1 else 'paused',
                    process_record_sha256=fingerprint(record),storage_generation=generation)

    def _lifecycle_instance(self, request, *, reopen_stopped=False):
        from .vm_application import lifecycle_owner
        binding=lifecycle_owner(self.journal,request)
        creator=binding['creator_operation_id']
        if creator not in self.controllers and reopen_stopped:self._reopen_stopped(creator,request)
        require(creator in self.controllers,'original application VM capabilities unavailable; explicit recovery required')
        return creator,self.controllers[creator]

    def _reopen_stopped(self,creator,request):
        """Reopen owned files/TAP adapters after an authenticated ordinary exit.

        No boot monitor, process or writer is reconstructed. Cross-boot and
        running generations still require their existing dedicated recovery.
        """
        from .vm_shutdown import stopped_proof
        from .vm_resources import VMResourcePreflight
        original=self.definitions.read(creator)
        stopped_proof(self.definitions,original)
        reader=VMInitialStart.__new__(VMInitialStart);reader.journal=self.journal
        saved=reader.read(creator)
        context=dict(boot_id=self.context['boot_id'],**self.context['namespaces']['net'])
        assets=self.templates.get(original['birth']['template_sha256'])
        require(assets is not None and saved['phase']=='running' and saved['birth']==original['birth']
                and saved['tap_context']==context and saved['bundle_root']==assets.publication['directory']
                and saved['template']==self.resolve_template(original['birth']['template_sha256'])
                and fingerprint(original['boot']['process_record'])==request['binding']['process_record_sha256']
                and retained_receipt(self.journal,creator)['process_record_sha256']==request['binding']['process_record_sha256'],
                'original same-boot stopped VM receipts required; no process or ownership adoption')
        root=self.storage_root.read(self.storage_operation)['spec']['path']
        instance,taps,xml=plan_instance(saved['template'],original['birth'],request['spec'],root=root,
            bundle_root=saved['bundle_root'],emulator=self.qemu['path'])
        require(xml_fingerprint(xml,original['birth'])==xml_fingerprint(original['xml'],original['birth'])
                and taps==saved['tap_requests'],
                'original stopped VM paths, interfaces or definition changed')
        controller=self._compose(creator,saved['template'],instance,taps)
        storage=controller.storage(creator)
        require(storage.read(creator)['phase']=='ready' and controller.taps.read(creator)['phase']=='retained'
                and controller.initial.read(creator)==saved and self.definitions.unchanged(original),
                'original stopped VM resources changed while reopening')
        self.definitions.preflight.register(VMResourcePreflight(storage,controller.taps))
        self.controllers[creator]=controller

    def wipe(self,operation,request):
        creator,instance=self._lifecycle_instance(request,reopen_stopped=True)
        require(not getattr(instance,'user_console_active',False),'original interactive console is still attached')
        return instance.storage(creator).wipe(operation,creator)

    def restart(self, operation, request):
        """Ordinary start of a stopped VD, retaining its original allocation."""
        from .vm_console import VMConsole
        from .vm_console_endpoint import read as endpoint_receipt
        creator,instance=self._lifecycle_instance(request,reopen_stopped=True)
        require(not getattr(instance,'user_console_active',False),'original interactive console is still attached')
        boot=instance.boot(creator)
        boot.prepare_restart(creator,operation)
        running=boot.apply(creator)
        storage=instance.storage(creator)
        console=VMConsole(boot,instance.directories,creator,pin_directory=storage.files._root)
        with console.connect(timeout=1):pass
        endpoint=endpoint_receipt(self.journal,running,instance.directories.read(creator))
        require(endpoint is not None,'original restart console connection required')
        self.definitions.preflight(running)
        boot._instance(running,1,resources=False)
        return restart_receipt(self.journal,operation,request)

    def stop(self, operation, request):
        with self.definitions.teardown(operation):return self._stop(operation,request)

    def _stop(self, operation, request):
        from .vm_console import VMConsole
        from .vm_shutdown import VMShutdownDriver
        from tools.openwrt_vm_probe import OpenWrtSerialShutdown
        creator,instance=self._lifecycle_instance(request)
        require(not getattr(instance,'user_console_active',False),
                'close the original interactive console before ordinary guest shutdown')
        original=self.definitions.read(creator)
        require(fingerprint(original['boot']['process_record'])==request['binding']['process_record_sha256'],
                'original application stop process differs')
        attempt=self.stops.get(operation)
        if attempt is None:
            boot=instance.boot(creator);storage=instance.storage(creator)
            policy=self._shutdown_policy(original)
            def capability(value):
                require(value['birth']==original['birth'] and value['boot']['source_id']==original['boot']['source_id'],
                        'original application shutdown generation changed')
                return self._shutdown_policy(value)
            if policy['method']=='openwrt-serial-poweroff':
                console=VMConsole(boot,instance.directories,creator,pin_directory=storage.files._root)
                driver=OpenWrtSerialShutdown(boot,capability=capability,console=console)
            else:driver=VMShutdownDriver(boot,capability=capability)
            witness=self.witnesses.enter_context(boot._observer(original).process.exit_witness(original['birth']))
            attempt=SimpleNamespace(driver=driver,witness=witness,creator=creator)
            self.stops[operation]=attempt
            driver.prepare(operation,creator,witness)
        require(attempt.creator==creator,'original application shutdown attempt differs')
        deadline=time.monotonic()+90
        while True:
            value=attempt.driver.apply(operation,attempt.witness)
            if value['phase']=='completed':return value
            require(time.monotonic()<deadline,'original shutdown remains pending; no resend or forced stop')
            time.sleep(.1)

    def remove(self, operation, request):
        with self.definitions.teardown(operation):return self._remove(operation,request)

    def _remove(self, operation, request):
        from .vm_application_retirement import StoppedVMRemoval
        creator,instance=self._lifecycle_instance(request,reopen_stopped=True)
        from .management_authority import assignment
        management=assignment(self.journal,request['lab_id'],request['node_id'])
        if management and management.get('phase')!='detached':
            instance.taps.detach_management(creator)
        def verify():
            require(self.read_context()==self.context and self.verify_scope()==self.scope_sha256,
                    'original application removal context changed')
        if operation not in self.removals:
            self.removals[operation]=StoppedVMRemoval(instance,creator,operation,
                                                     context=deepcopy(self.context),verify=verify)
        original=self.removals[operation]
        require(original.instance is instance and original.creator==creator,
                'original application removal attempt changed')
        return original.apply()

    def close(self):
        # Witness contexts own their FDs. PinnedQEMUProcess itself has only
        # scoped capture/exit_witness APIs, not a persistent close operation.
        self.witnesses.close()
        self.observers.clear()
        self.processes.clear()
from .vm_writer_census import DedicatedProcessInventory, SessionWriterCensus


def assemble_initial(*, definitions, native, runtime, context, read_context, proc_identity,
             storage_root, storage_operation, files, window, assets, template,
             bundle_root, scope_sha256, verify_scope, tap_inventory,
             feed, qemu_sdk, qemu, policy, verify_qemu, formatter, image_binary,
             verify_formatter, events=None, process_factory=PinnedQEMUProcess,disk_baseline=False):
    """Wire original controllers; creates only controller journal tables.

    storage_root is the live readonly original VMStorageRoot capability. Native
    is the original NativeVMSession; feed/RTNL collectors are registered by the
    caller before any domain or TAP. No fallback providers are supplied here.
    """
    require(runtime.journal is definitions.journal and files.journal is definitions.journal
            and native.session is definitions.session
            and feed.connection is definitions.connection
            and isinstance(definitions.preflight, VMResourceRegistry)
            and definitions.preflight.definitions is definitions,
            'original runtime/session/resource registry and collectors required')
    require(context == read_context() == window.receipt['context']
            and verify_scope() == scope_sha256,
            'live host/window context required before wiring')
    parent = storage_root.identity(storage_operation)
    root = storage_root.read(storage_operation)['spec']['path']
    services = native.services
    observed_services = services()
    inventory = DedicatedProcessInventory(uid=native.session.profile['uid'],
        gid=native.session.profile['gid'], context=context, read_context=read_context,
        proc_identity=proc_identity)
    writers = SessionWriterCensus(definitions, inventory=inventory,
        services=observed_services, observe_services=services, observer=events.observer if events is not None else None)
    def observe_parent():
        return storage_root.identity(storage_operation)
    host = VMHostPreflight(definitions, context=context, read_context=read_context,
        root=root, parent_identity=parent, observe_parent=observe_parent,
        assets=assets, template=template, bundle_root=bundle_root, services=services,
        writers=writers, scope_sha256=scope_sha256, verify_scope=verify_scope)
    directories = VMDirectories(definitions, root=root, parent_identity=parent,
        files=files, window=window, read_context=read_context, preflight=host.directory)
    # Namespace reads are pure; host.taps and LocalTapEndpoints._host retain
    # full scope checks at allocation/completion; nested steps refresh local proofs.
    def tap_context():
        current = read_context()
        require(current == context,
                'original gate context changed before TAP access')
        return dict(boot_id=current['boot_id'], **current['namespaces']['net'])
    kernel = PersistentTapKernel(read_context=tap_context, inventory=tap_inventory)
    taps = PersistentVMTaps(definitions, kernel=kernel, read_context=tap_context,
        preflight=host.taps, writers=writers)
    handoff = None
    storage = VMLocalStorageFactory(directories, taps, runtime, assets=assets,
        writers=writers, formatter=formatter, binary=image_binary,
        verify_formatter=verify_formatter)
    storage.baseline_enabled=disk_baseline
    def observer(reference, record):
        return LibvirtDomainObserver(definitions.connection, reference,
            xml_inactive_flag=2, process=PinnedQEMUProcess(record))
    if events is None:
        events = LibvirtBootEvents(definitions, feed, runtime=runtime, observer=observer)
    else:
        require(isinstance(events,LibvirtBootEvents) and events.definitions is definitions
                and events.feed is feed and events.runtime is runtime,
                'original shared VM event collector required')
        events._feed()
    boot = VMQEMUBootFactory(definitions, events, runtime, qemu_sdk, qemu=qemu,
        policy=policy, verify_qemu=verify_qemu, persistent_taps=taps,process_factory=process_factory)
    initial = VMInitialStart(directories, taps, resources=definitions.preflight,
        assets=assets, storage_factory=storage, boot_factory=boot)
    require(storage_root.identity(storage_operation) == parent and read_context() == context
            and verify_scope() == scope_sha256 and services() == observed_services,
            'original prerequisites changed during native wiring')
    return SimpleNamespace(initial=initial, directories=directories, taps=taps,
        storage=storage, handoff=handoff, events=events, boot=boot, writers=writers,
        host=host, original_services=deepcopy(observed_services))
