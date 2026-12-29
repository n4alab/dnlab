"""Explicit admission of an empty postboot session and bounded capability cache.

No resource is removed or attributed to an old daemon. The approved observation
must be persisted with the successor intent before commands are released. Any
VM definition, saved state, unexpected path or changed approved tree is refused.
"""
from copy import deepcopy
import hashlib
import os
import re
import stat
from xml.etree import ElementTree as ET

from dnlab_runtime.libvirt_activation import SessionActivation
from dnlab_runtime.manifest import Conflict, fingerprint
from dnlab_runtime.vm_bundle import metadata
from tools.libvirt_initial_state import InitialSessionState
from tools.libvirt_service_generation import directory_identity
from tools.vm_host_inventory import entry


def empty_tree_layout(profile):
    mutable = profile['driver_layout']['mutable_root']
    cache = profile['client_environment']['XDG_CACHE_HOME']
    data = profile['client_environment']['XDG_DATA_HOME']
    return {
        mutable: {'': {'checkpoint', 'dump', 'lib', 'nvram', 'ram', 'save', 'snapshot'},
                  **{name:set() for name in ('checkpoint','dump','lib','nvram','ram','save','snapshot')}},
        cache: {'': {'libvirt'}, 'libvirt': {'qemu'}, 'libvirt/qemu': {'cache','log'},
                'libvirt/qemu/log':set(),
                'libvirt/qemu/cache': {'capabilities'}, 'libvirt/qemu/cache/capabilities': None},
        data: {'': set()},
    }


class PostBootEmptyState(InitialSessionState):
    def __init__(self, root, installation, predecessor, *, approved=None):
        SessionActivation._successor_source(predecessor, installation)
        super().__init__(root, installation)
        self.binding = dict(kind='postboot-empty-state-v1', installation_sha256=fingerprint(installation),
                            predecessor_sha256=fingerprint(predecessor))
        self.approved = deepcopy(approved)
        self.trees = empty_tree_layout(installation['profile'])
        self.log_cache=installation['profile']['client_environment']['XDG_CACHE_HOME']
        if approved is not None and (set(approved) != {'binding', 'trees'} or approved['binding'] != self.binding):
            raise Conflict('original postboot empty-state admission differs')

    def _owned_file(self, path, parent, name):
        return None

    def _tree(self, path, layout):
        result = {}
        uid, gid = self.session['uid'], self.session['gid']
        root_identity = self.identities[path]

        def read_directory(fd, relative):
            before = os.fstat(fd)
            if ((before.st_uid, before.st_gid) != (uid, gid) or before.st_mode != stat.S_IFDIR | 0o700
                    or before.st_dev != root_identity['device']):
                raise Conflict('private postboot directory required: ' + path + '/' + relative)
            result[relative] = dict(metadata=list(metadata(before)))
            names = sorted(os.listdir(fd))
            diagnostic = path==self.log_cache and relative=='libvirt/qemu/log'
            # Retired guest logs legitimately outnumber active definitions.
            # Keep their own bounded, metadata-only admission; configuration
            # and execution-state directories retain the smaller limit.
            if len(names) > (4096 if diagnostic else 128):
                raise Conflict('postboot directory inventory exceeds bound')
            if diagnostic:
                # Logs (including retired guests) are diagnostics, not domain
                # definitions or saved execution state. Never read or execute
                # their contents, nor bind readiness to append timestamps.
                for name in names:
                    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.log(?:\.[0-9]+)?',name):
                        raise Conflict('unexpected diagnostic log entry')
                    pin=os.open(name,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                    try:
                        info=os.fstat(pin)
                        if (info.st_mode!=stat.S_IFREG|0o600 or info.st_nlink!=1
                                or (info.st_uid,info.st_gid)!=(uid,gid) or info.st_dev!=before.st_dev):
                            raise Conflict('private regular diagnostic log required')
                    finally:os.close(pin)
                result[relative]=dict(identity=list(metadata(before)[:5]),diagnostic_only=True)
                if metadata(os.fstat(fd))[:5]!=metadata(before)[:5]:
                    raise Conflict('diagnostic log directory replaced')
                return
            allowed = layout[relative]
            for name in names:
                child = name if not relative else relative + '/' + name
                owned=self._owned_file(path,fd,child)
                if owned is not None:
                    result[child]=owned
                    continue
                if allowed is None:
                    if not re.fullmatch('[0-9a-f]{64}\\.xml', name):
                        raise Conflict('unexpected postboot capability cache entry')
                    pin = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        info = os.fstat(pin)
                        if (info.st_mode != stat.S_IFREG | 0o600 or info.st_nlink != 1
                                or (info.st_uid, info.st_gid) != (uid, gid) or info.st_dev != before.st_dev
                                or not 0 < info.st_size <= 1024*1024):
                            raise Conflict('bounded private regular capability cache required')
                        data_fd = os.open('/proc/self/fd/'+str(pin), os.O_RDONLY | os.O_CLOEXEC)
                        try:
                            if metadata(os.fstat(data_fd)) != metadata(info):raise Conflict('cache identity changed')
                            raw = bytearray()
                            while len(raw) <= 1024*1024:
                                chunk = os.read(data_fd, min(65536, 1024*1024+1-len(raw)))
                                if not chunk:break
                                raw.extend(chunk)
                            if (len(raw) != info.st_size or metadata(os.fstat(data_fd)) != metadata(info)
                                    or metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)) != metadata(info)):
                                raise Conflict('capability cache changed during observation')
                        finally:os.close(data_fd)
                    finally:os.close(pin)
                    if b'\0' in raw or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
                        raise Conflict('capability cache declarations refused')
                    try:tree = ET.fromstring(raw)
                    except ET.ParseError as error:raise Conflict('invalid capability cache XML') from error
                    if tree.tag != 'qemuCaps':raise Conflict('capability cache root differs')
                    result[child] = dict(metadata=list(metadata(info)), sha256=hashlib.sha256(raw).hexdigest())
                else:
                    if name not in allowed:raise Conflict('unexpected postboot domain or state entry: ' + path + '/' + child)
                    child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        read_directory(child_fd, child)
                        linked=metadata(os.stat(name,dir_fd=fd,follow_symlinks=False))
                        observed=metadata(os.fstat(child_fd))
                        if path==self.log_cache and child=='libvirt/qemu/log':linked,observed=linked[:5],observed[:5]
                        if observed!=linked:raise Conflict('postboot directory path changed')
                    finally:os.close(child_fd)
            if metadata(os.fstat(fd)) != metadata(before):raise Conflict('postboot directory changed during observation')

        with entry(self.root, path.lstrip('/')) as (parent, name, info):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                if directory_identity(os.fstat(fd)) != root_identity:raise Conflict('original postboot tree root differs')
                read_directory(fd, '')
                if metadata(os.fstat(fd)) != metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)):
                    raise Conflict('postboot tree root path changed')
            finally:os.close(fd)
        return result

    def capture(self):
        def read():return {path:self._tree(path, layout) for path,layout in self.trees.items()}
        trees = read()
        if read() != trees:raise Conflict('postboot empty trees changed between observations')
        return dict(binding=deepcopy(self.binding), trees=trees)

    def __call__(self, receipts):
        if receipts['dnlab-libvirtd.service'] is not None:return
        if self.approved is None or self.capture() != self.approved:
            raise Conflict('original approved postboot empty-state observation required')
        # Retain first-start checks on config/data/runtime. Only the explicitly
        # approved persistent trees replace the pristine-content requirement.
        helpers = {}
        for role in ('virtlogd', 'virtlockd'):
            if receipts['dnlab-'+role+'.service'] is not None:
                helpers.update({role+'.pid':stat.S_IFREG, role+'-sock':stat.S_IFSOCK,
                                role+'-admin-sock':stat.S_IFSOCK})
        def read():
            return {path:self._inspect(path, required, helpers if path == self.runtime else {})
                    for path,required in self.contents.items() if path not in self.trees}
        if read() != read():raise Conflict('postboot initial state changed during preflight')


class PostBootOwnedState(PostBootEmptyState):
    """Admit only authenticated persistent domains before daemon reactivation.

    This is service-start admission, never VM start or a replacement for lost
    process/TAP observations. The journal's original definition and overlay
    references stay unchanged. Saved RAM needs its explicit original proof;
    autostart links and foreign domains remain forbidden.
    """
    def __init__(self,root,installation,predecessor,*,originals,source_reader,approved=None,managed_saves=None):
        from dnlab_runtime.vm_definition import creation_acknowledgement
        if not callable(source_reader) or type(originals) is not list or not originals:
            raise Conflict('explicit original persisted VM definitions required')
        super().__init__(root,installation,predecessor)
        self.source_reader=source_reader;self.originals=deepcopy(originals);self.owned={}
        operations=set();uuids=set()
        for original in self.originals:
            ack=creation_acknowledgement(original);birth=original['birth']
            operation=birth['creator_operation_id'];name=ack['name']
            if (original['phase']!='defined' or original.get('retirement') is not None
                    or birth['host_id']!=self.session['host_id']
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',name)
                    or operation in operations or birth['uuid'] in uuids or name+'.xml' in self.owned):
                raise Conflict('distinct original owned VM definitions required')
            operations.add(operation);uuids.add(birth['uuid']);self.owned[name+'.xml']=original
        self.managed_saves=deepcopy(managed_saves or {});self.save_cache={}
        allowed={'save/'+name.removesuffix('.xml')+'.save' for name in self.owned}
        if (type(self.managed_saves) is not dict or set(self.managed_saves)-allowed):
            raise Conflict('only explicit original managed-save files admitted')
        self.mutable=installation['profile']['driver_layout']['mutable_root']
        self.trees[self.mutable][''].add('autostart')
        self.trees[self.mutable]['autostart']=set()
        self.binding.update(kind='postboot-owned-state-v1',definitions_sha256=fingerprint(self.originals))
        if self.managed_saves:self.binding['managed_saves_sha256']=fingerprint(self.managed_saves)
        self.approved=deepcopy(approved)
        keys={'binding','trees','definitions'}|({'managed_saves'} if self.managed_saves else set())
        if approved is not None and (set(approved)!=keys or approved['binding']!=self.binding
                or approved['definitions']!=self.originals or approved.get('managed_saves',{})!=self.managed_saves):
            raise Conflict('original owned postboot state admission differs')
        self._sources()

    def _sources(self):
        if any(self.source_reader(value['birth']['creator_operation_id'])!=value for value in self.originals):
            raise Conflict('original owned VM journal definition changed')

    def capture(self):
        self._sources();result=super().capture();self._sources()
        for name in self.owned:
            if name not in result['trees'][self.mutable]:raise Conflict('original persisted VM definition missing')
        if any(name not in result['trees'][self.mutable] for name in self.managed_saves):
            raise Conflict('original preserved managed-save missing')
        result['definitions']=deepcopy(self.originals)
        if self.managed_saves:result['managed_saves']=deepcopy(self.managed_saves)
        return result

    def _owned_file(self,path,parent,name):
        if path==self.mutable and name in self.managed_saves:
            from dnlab_runtime.vm_managed_save import observe
            self._sources();wanted=self.managed_saves[name]
            original=self.owned[name.removeprefix('save/').removesuffix('.save')+'.xml']
            fd=os.open(name.rsplit('/',1)[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            try:
                info=os.fstat(fd)
                if (list(metadata(info))!=wanted['metadata']
                        or wanted['definition_sha256']!=fingerprint(original)):
                    raise Conflict('original preserved managed-save identity changed')
                # Reuse only bytes already verified on this observer and exact
                # inode metadata; no RAM hash cache survives this capability.
                if name not in self.save_cache:
                    actual=observe(fd,original,uid=self.session['uid'],gid=self.session['gid'],
                                   max_bytes=wanted['metadata'][5])
                    if actual!=wanted:raise Conflict('original preserved managed-save proof differs')
                    self.save_cache[name]=deepcopy(actual)
                if (metadata(os.fstat(fd))!=metadata(info) or
                        metadata(os.stat(name.rsplit('/',1)[1],dir_fd=parent,follow_symlinks=False))!=metadata(info)):
                    raise Conflict('original preserved managed-save changed during observation')
            finally:os.close(fd)
            self._sources();return deepcopy(self.save_cache[name])
        if path!=self.mutable or name not in self.owned:return None
        from dnlab_runtime.libvirt_observer import xml_fingerprint
        original=self.owned[name];self._sources()
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
        try:
            info=os.fstat(fd)
            if (info.st_mode!=stat.S_IFREG|0o600 or info.st_nlink!=1
                    or (info.st_uid,info.st_gid)!=(self.session['uid'],self.session['gid'])
                    or info.st_dev!=self.identities[path]['device'] or not 0<info.st_size<=1024*1024):
                raise Conflict('bounded original private domain configuration required')
            raw=os.read(fd,1024*1024+1)
            if (len(raw)!=info.st_size or metadata(os.fstat(fd))!=metadata(info)
                    or metadata(os.stat(name,dir_fd=parent,follow_symlinks=False))!=metadata(info)):
                raise Conflict('original persistent domain changed during read')
        finally:os.close(fd)
        if xml_fingerprint(raw.decode('utf-8'),original['birth'])!=original['creation_ack']['persistent_sha256']:
            raise Conflict('original persisted domain XML differs')
        self._sources()
        return dict(metadata=list(metadata(info)),sha256=hashlib.sha256(raw).hexdigest(),
                    definition_sha256=fingerprint(original))
