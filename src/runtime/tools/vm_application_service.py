"""Application service composition from explicit qualified host configuration."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import os

from dnlab_runtime.libvirt_activation import validate_ready
from dnlab_runtime.manifest import fingerprint
from dnlab_runtime.vm_application import VMApplication, owned_domain_uuids
from dnlab_runtime.vm_application_host import NativeVMStartFactory
from dnlab_runtime.vm_definition import VMDefinitionDriver
from dnlab_runtime.vm_resources import VMResourceRegistry
from dnlab_runtime.vm_template import fields, require
from tools.libvirt_bus_inventory_host import host_context
from tools.vm_application_session import open_current_session
from tools.vm_application_prerequisites import storage_lease, template_lease
from tools.vm_application_runtime import open_runtime


def pin_formatter_asset(stack, selected, *, source=False):
    """Use the existing distinct proofs for an ELF or a Python worker source."""
    from dnlab_runtime.libvirt_account_runner import open_resource, source_proof
    from dnlab_runtime.libvirt_account_worker import binary_proof
    from dnlab_runtime.vm_bundle import metadata
    fd=stack.enter_context(open_resource(selected['path']))
    before=metadata(os.fstat(fd))
    (source_proof if source else binary_proof)(fd,selected['sha256'])
    require(metadata(os.fstat(fd))==before,'application formatter changed during admission')
    return fd,deepcopy(selected),before


@contextmanager
def application(journal, profile, *, sources_sha256, verify_sources, worker):
    fields(profile, ('schema_version','host_id','session_inputs','systemctl_sha256',
                     'platform','storage','templates','shutdown_policies'), 'native application configuration')
    require(type(profile['schema_version']) is int and profile['schema_version']==1
            and isinstance(profile['templates'],list) and profile['templates'],
            'explicit native application configuration required')
    context=host_context(profile['host_id'])
    def verify():
        require(host_context(profile['host_id'])==context and verify_sources()==sources_sha256,
                'original application process context or deployment source changed')
    verify()
    with ExitStack() as stack:
        original=stack.enter_context(open_current_session(profile['session_inputs'],
            systemctl_sha256=profile['systemctl_sha256'],verify=verify,
            read_context=lambda:host_context(profile['host_id'])))
        validate_ready(original.activation)
        native=original.native
        storage=profile['storage']
        root=stack.enter_context(storage_lease(storage['reference'],storage['ready'],context=context,
            verify=verify,read_context=lambda:host_context(profile['host_id']),expected_binding=storage['binding']))
        templates={}
        for selected in profile['templates']:
            published=stack.enter_context(template_lease(selected['store_inputs'],binding=selected['binding'],
                publication=selected['publication'],import_window=selected['import_window'],
                expected_binding=selected['catalog_binding'],verify=verify,host_id=profile['host_id']))
            digest=published.assets.publication['template_sha256']
            require(digest not in templates,'duplicate published application template')
            templates[digest]=published.assets
        platform=deepcopy(profile['platform']);platform['context']=context
        info=os.stat('/proc');platform['proc_identity']=dict(device=info.st_dev,inode=info.st_ino)
        # Domain preservation is checked at service admission. User requests
        # cannot select any historical domain; their UUID is created by the
        # original definition controller after the application intent is saved.
        proof=original.activation.get('inventory_proof') or original.activation['empty_proof']
        controls=[item['uuid'] for item in proof['domains']]+owned_domain_uuids(journal,profile['host_id'])
        current=open_runtime(journal=journal,native=native,platform=platform,
            sources_sha256=sources_sha256,verify_sources=verify_sources,
            read_context=lambda:host_context(profile['host_id']),owner_stack=stack,
            save=lambda name,value:None,machine=next(iter(templates.values())).publication['bundle']['template']['hardware']['machine'],
            retain=lambda value:stack.callback(value.runtime.close),sdk_journal=journal,expected_domains=controls)
        def unavailable(value):raise RuntimeError('original VM resources are not registered')
        definitions=VMDefinitionDriver(journal,current.connection,native.session,unavailable,
                                        no_domain_code=current.sdk.VIR_ERR_NO_DOMAIN)
        definitions.preflight=VMResourceRegistry(definitions)
        assets=platform['assets']
        formatter=dict(python={key:assets['python'][key] for key in ('path','sha256')},worker=deepcopy(worker))
        qemu={key:assets['qemu'][key] for key in ('path','sha256')}
        image={key:assets['qemu_img'][key] for key in ('path','sha256')}
        # Retain the same qualified binary/file proofs used by the native
        # controllers. No system emulator replacement or dependency install.
        from dnlab_runtime.libvirt_account_runner import open_resource
        from dnlab_runtime.vm_bundle import metadata
        pinned={}
        for key,selected in (('qemu',qemu),('image',image),('python',formatter['python']),('worker',formatter['worker'])):
            pinned[key]=pin_formatter_asset(stack,selected,source=key=='worker')
        def binary(selected,key):
            verify();fd,expected,stamp=pinned[key]
            require(selected==expected and metadata(os.fstat(fd))==stamp,
                    'original application executable proof changed')
            with open_resource(selected['path']) as current_fd:
                require(metadata(os.fstat(current_fd))==stamp,'original application executable path changed')
            return fingerprint(selected)
        def formatter_check(selected,image_selected):
            require(selected==formatter,'original application formatter changed')
            binary(selected['python'],'python');binary(selected['worker'],'worker');binary(image_selected,'image')
            return fingerprint(dict(formatter=selected,binary=image_selected))
        factory=NativeVMStartFactory(definitions=definitions,native=native,current=current,
            context=context,read_context=lambda:host_context(profile['host_id']),proc_identity=platform['proc_identity'],
            storage_root=root.root,storage_operation=storage['reference']['operation_id'],templates=templates,
            scope_sha256=sources_sha256,verify_scope=verify_sources,formatter=formatter,image_binary=image,
            verify_formatter=formatter_check,qemu=qemu,verify_qemu=lambda selected:binary(selected,'qemu'),
            shutdown_policies=profile['shutdown_policies'])
        stack.callback(factory.close)
        yield VMApplication(journal,resolve_template=factory.resolve_template,
                            prepare_start=factory,observe=factory.observe,stop=factory.stop,remove=factory.remove,
                            templates=factory.catalog,interfaces=factory.interface_bindings)
