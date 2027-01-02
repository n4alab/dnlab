"""Read a completed unit exchange through the original unit and backup.

The controller can use the filesystem observation inside its live service
census. A standalone observation also requires independent resource preflight
and the progressive census. Mutation guards stay in ConfigurationSwap.
"""
from copy import deepcopy

from .libvirt_configuration import ConfigurationRevision,project_revision
from .libvirt_configuration_adapter import ConfigurationFileAdapter
from .manifest import Conflict,fingerprint,identifier


class CompletedExchangeFiles:
    """Read only the completed exchange and its two original file births."""

    def __init__(self,swap,reference,*,filesystems=None):
        self.swap,self.reference=swap,deepcopy(reference)
        self.filesystems=deepcopy(filesystems)
        self.source=project_revision(reference)
        self.request=ConfigurationFileAdapter.request(reference)
        if swap.window.sha256!=reference['window_sha256']:
            raise Conflict('original completed exchange window binding differs')

    def observe(self,*,filesystems=None):
        if filesystems is None:filesystems=self.filesystems
        with self.swap.journal.execution_lock:
            record=self.swap._read(self.request)
            if record is None or record['phase']!='completed':raise Conflict('original exchange completion pending')
            if filesystems is not None:
                return self._postboot(record,filesystems)
            old,new=self.swap._locations(self.request,'backed_up')
            receipt=dict(operation_id=self.reference['id'],nonce=self.reference['nonce'],source_proof=old,
                backup=dict(path=self.reference['backup'],identity=old['identity']),
                replacement=dict(intent_id=self.reference['id'],nonce=self.reference['nonce'],
                    spec_sha256=fingerprint(self.reference['plan']['target_spec']),identity=new['identity']))
            ConfigurationRevision._receipt(self.reference,receipt)
            if receipt!=self.reference['proof']:raise Conflict('original completed exchange receipt differs')
            if self.swap._read(self.request)!=record or self.swap._locations(self.request,'backed_up')!=(old,new):
                raise Conflict('activation exchange files changed during observation')
            return deepcopy(receipt)

    def _postboot(self,record,filesystems):
        """Requalify only the completed exchange's original two inode births."""
        import os
        from .libvirt_install_files import InstallationFiles
        from .libvirt_postboot import current_filesystem_proof
        from .vm_overlay_files import local_filesystem_identity
        value=self.reference
        source=deepcopy(value['plan']['source_item'])
        stage=self.swap.staging._read(self.request)
        if stage is None or stage['phase']!='staged':raise Conflict('original completed exchange staging required')
        candidate=dict(deepcopy(stage['item']),proof=deepcopy(stage['proof']))
        originals=(source,candidate);locations=(value['backup'],source['spec']['path'])
        files=InstallationFiles(self.swap.files.root,journal=self.swap.journal,readonly=True)
        proofs=[]
        for item,location,creator in zip(originals,locations,(value['installation']['id'],value['id'])):
            matches=[m for m in filesystems['mounts'] if m['previous_device']==item['proof']['identity']['device']]
            if len(matches)!=1:raise Conflict('original exchange filesystem binding required')
            proofs.append(files.requalify_postboot(item,creator,
                previous_context=value['installation']['context'],current_context=filesystems['context'],
                filesystem={k:v for k,v in matches[0].items() if k!='path'},
                observe_filesystem=local_filesystem_identity,destination=location))
        expected=current_filesystem_proof(value['proof'],filesystems)
        if (proofs[0]!=expected['source_proof']
                or proofs[1]['identity']!=expected['replacement']['identity']):
            raise Conflict('original completed exchange postboot identities differ')
        with files._parent(value['staging']) as (parent,name):
            try:os.stat(name,dir_fd=parent,follow_symlinks=False)
            except FileNotFoundError:pass
            else:raise Conflict('original exchange staging path occupied')
        if self.swap._read(self.request)!=record:raise Conflict('original completed exchange changed')
        return expected


class CompletedExchangeObserver(CompletedExchangeFiles):
    def __init__(self,swap,reference,*,activation_id,resources,services,state):
        identifier(activation_id,'original exchange observer activation_id')
        if not callable(resources) or not callable(state):raise Conflict('explicit activation exchange preflight required')
        super().__init__(swap,reference)
        if services.installation!=self.source:raise Conflict('original activation census installation differs')
        self.activation_id,self.resources,self.services,self.state=activation_id,resources,services,state

    def _preflight(self):
        value=self.reference
        expected=dict(revision_sha256=fingerprint(value),unchanged_sha256=value['plan']['unchanged_sha256'],
            context=deepcopy(self.source['context']))
        if self.resources(deepcopy(value))!=expected:
            raise Conflict('complete activation exchange resource preflight differs')
        state=self.state()
        if (not isinstance(state,dict) or set(state)!={'activation','inventory','receipts'}
                or state['activation'].get('id')!=self.activation_id):
            raise Conflict('original activation exchange census state required')
        census=self.services.validate(state['activation'],state['inventory'],state['receipts'])
        return dict(resources=expected,services=census,activation_id=self.activation_id)

    def observe(self):
        with self.swap.journal.execution_lock:
            before=self._preflight()
            receipt=super().observe()
            if self._preflight()!=before or super().observe()!=receipt:
                raise Conflict('activation exchange observation changed')
            return receipt
