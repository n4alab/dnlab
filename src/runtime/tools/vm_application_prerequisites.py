"""Open the existing authenticated storage/template capabilities for the API.

These are the qualified resource leases, with no initialization, discovery,
new ownership ledger or native effects. The service retains their lifetimes.
"""
from contextlib import contextmanager
from types import SimpleNamespace
from dnlab_runtime.libvirt_install_files import InstallationFiles
from dnlab_runtime.manifest import fingerprint
from dnlab_runtime.readonly_resource_journal import readonly_resource_journal
from dnlab_runtime.vm_storage_root import VMStorageRoot, LocalStorageParent
from dnlab_runtime.vm_template_assets import PublishedTemplateAssets
from tools.vm_template_catalog import open_catalog, store_reference, open_bundle_catalog
from dnlab_runtime.vm_template import require

@contextmanager
def storage_lease(reference, ready, *, context, verify, read_context, expected_binding):
    require(fingerprint(ready) == reference['ready_sha256'], 'original storage-root ready receipt differs')
    cache={}
    def check():
        verify()
        require(read_context() == context, 'original storage-root context changed')
    def validate(journal):
        if not cache:
            files=InstallationFiles('/',journal=journal,readonly=True)
            root=VMStorageRoot(journal,files=files,parent_reader=LocalStorageParent(files),
                context=context,read_context=read_context,readonly=True)
            cache.update(root=root,files=files,journal=journal)
        require(cache['journal'] is journal, 'original storage-root journal lease changed')
        value=cache['root'].observe(reference['operation_id'])
        require(value == ready and cache['root'].identity(reference['operation_id']) == reference['root_identity']
                and cache['files']._birth(cache['root']._item(value),reference['operation_id']) == reference['file_birth'],
                'original storage-root birth changed')
        return fingerprint(value)
    with readonly_resource_journal(reference['journal_directory'],
        journal_identity=reference['journal_identity'],resource_sha256=reference['ready_sha256'],
        verify=check,validate=validate,expected_binding=expected_binding) as lease:
        lease.check()
        yield SimpleNamespace(root=cache['root'],lease=lease)
        lease.check()


@contextmanager
def template_lease(store_inputs, *, binding, publication, import_window,
                   expected_binding, verify, host_id):
    with open_catalog(store_inputs['binding'],store_item=store_inputs['store_item'],
        store_operation=store_inputs['store_operation'],store_proof=store_inputs['store_proof'],
        import_window=store_inputs['import_window'],verify=verify) as store:
        require(store_reference(store) == store_inputs['reference'], 'original template store changed')
        with open_bundle_catalog(binding,store=store,original_store=store_inputs['reference'],
            publication=publication,import_window=import_window,verify=verify,
            expected_binding=expected_binding) as catalog:
            assets=PublishedTemplateAssets(catalog,host_id=host_id,publication=publication)
            catalog.check()
            yield SimpleNamespace(catalog=catalog,assets=assets,store=store)
            catalog.check()
