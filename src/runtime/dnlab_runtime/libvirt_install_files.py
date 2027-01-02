"""Tracked installation files/directories; no account or service commands.

A root override is used only by filesystem tests. Production callers still need
qualified context/prerequisite checks and the account adapter before enabling
installation. Interrupted births without their nonce remain conflicts.
"""
from contextlib import contextmanager
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import PurePosixPath
import stat

from .manifest import Conflict, canonical, fingerprint
from .libvirt_run_parent import run_parent_identity

MARKER = 'user.dnlab.libvirt-install'


class InstallationFiles:
    def __init__(self, root='/', *, journal, readonly=False):
        if type(readonly) is not bool:raise Conflict('explicit filesystem observer mode required')
        self.root, self.journal, self.readonly = root, journal, readonly
        if readonly:
            if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='libvirt_install_file_births'").fetchone() is None:
                raise Conflict('original installation file birth journal missing')
            return
        with journal.transaction():
            journal.db.execute('CREATE TABLE IF NOT EXISTS libvirt_install_file_births '
                '(operation_id TEXT NOT NULL,nonce TEXT NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL,'
                'PRIMARY KEY(operation_id,nonce))')

    def _birth(self, item, operation_id):
        with self.journal.lock:
            row = self.journal.db.execute('SELECT * FROM libvirt_install_file_births WHERE operation_id=? AND nonce=?',
                (operation_id, item['nonce'])).fetchone()
        if row is None:return None
        value = json.loads(row['payload'])
        if (fingerprint(value) != row['fingerprint']
                or value['binding'] != self._marker(item, operation_id).decode()
                or value['phase'] not in ('birth_pending', 'durability_pending', 'durability_confirmed')):
            raise Conflict('original installation file birth differs')
        return value

    def _save_birth(self, item, operation_id, value):
        if self.readonly:raise Conflict('readonly installation file observer cannot save birth')
        with self.journal.transaction():
            self.journal.db.execute('UPDATE libvirt_install_file_births SET payload=?,fingerprint=? '
                'WHERE operation_id=? AND nonce=?',
                (canonical(value), fingerprint(value), operation_id, item['nonce']))

    @staticmethod
    def _kernel_id(fd):
        info = os.fstat(fd)
        return dict(device=info.st_dev, inode=info.st_ino)

    def _qualified(self, item, operation_id, parent, name, birth):
        if self._kernel_id(parent) != birth['parent']:
            raise Conflict('original installation parent directory differs')
        receipt = self._observe(item, operation_id, parent, name)
        if {key: receipt['identity'][key] for key in ('device', 'inode')} != birth['file']:
            raise Conflict('original installation file replaced')
        # Rewalk the visible path as well as checking the pinned parent FD.
        with self._parent(item['spec']['path']) as (visible, _):
            if self._kernel_id(visible) != birth['parent']:
                raise Conflict('installation parent path replaced')
        return receipt

    @contextmanager
    def _parent(self, path, *, run_parent=None):
        parts = PurePosixPath(path).parts
        if not isinstance(path, str) or not path.startswith('/') or '..' in parts or len(parts) < 2:
            raise Conflict('absolute installation path required')
        if run_parent is not None:
            run_parent=run_parent_identity(run_parent)
            if parts[1]!='run' or len(parts)<3:raise Conflict('bound /run descendant required')
        descriptors = []
        try:
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            descriptors.append(fd)
            for index,name in enumerate(parts[1:-1]):
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                descriptors.append(fd)
                if run_parent is not None and index==0:
                    info=os.fstat(fd)
                    observed=dict(device=info.st_dev,inode=info.st_ino,uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode))
                    if observed!=run_parent:raise Conflict('bound current-boot /run parent replaced or changed')
            yield fd, parts[-1]
        finally:
            for fd in reversed(descriptors):os.close(fd)

    def _marker(self, item, operation_id):
        return canonical(dict(intent_id=operation_id, nonce=item['nonce'],
                              spec_sha256=fingerprint(item['spec']))).encode()

    def _identity(self, fd, spec):
        info = os.fstat(fd)
        directory = spec['kind'] == 'directory'
        if (not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
                or info.st_uid != spec['uid'] or info.st_gid != spec['gid']
                or stat.S_IMODE(info.st_mode) != spec['mode']
                or not directory and info.st_nlink != 1):
            raise Conflict('installation file metadata differs')
        result = dict(device=info.st_dev, inode=info.st_ino, uid=info.st_uid,
                      gid=info.st_gid, mode=stat.S_IMODE(info.st_mode), kind=spec['kind'])
        if not directory:
            # Bounded by the original generated configuration, never an arbitrary read.
            expected = spec['content'].encode()
            os.lseek(fd, 0, os.SEEK_SET)
            content = b''
            while len(content) <= len(expected):
                chunk = os.read(fd, min(65536, len(expected) + 1 - len(content)))
                if not chunk:break
                content += chunk
            if content != expected or hashlib.sha256(content).hexdigest() != spec['sha256']:
                raise Conflict('installation file content differs')
            result['sha256'] = spec['sha256']
        after = os.fstat(fd)
        if (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_uid,
                after.st_gid, after.st_mode, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise Conflict('installation file changed during observation')
        return result

    def _observe(self, item, operation_id, parent, name):
        spec = item['spec']
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        if spec['kind'] == 'directory':flags |= os.O_DIRECTORY
        fd = os.open(name, flags, dir_fd=parent)
        try:
            if os.getxattr(fd, MARKER) != self._marker(item, operation_id):
                raise Conflict('installation file birth marker differs')
            identity = self._identity(fd, spec)
            linked = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (linked.st_dev, linked.st_ino) != (identity['device'], identity['inode']):
                raise Conflict('installation file replaced during observation')
            if os.getxattr(fd, MARKER) != self._marker(item, operation_id):
                raise Conflict('installation file birth marker changed')
            return dict(intent_id=operation_id, nonce=item['nonce'],
                        spec_sha256=fingerprint(spec), identity=identity)
        finally:os.close(fd)

    def observe(self, item, operation_id):
        if item['spec']['kind'] not in ('file', 'directory'):raise Conflict('filesystem target kind required')
        with self.journal.execution_lock:
            birth = self._birth(item, operation_id)
            try:
                with self._parent(item['spec']['path']) as (parent, name):
                    if birth is None:
                        try:os.stat(name, dir_fd=parent, follow_symlinks=False)
                        except FileNotFoundError:return None
                        raise Conflict('original installation file birth missing')
                    if birth['phase'] != 'durability_confirmed':
                        raise Conflict('installation file durability pending; explicit recovery required')
                    receipt = self._qualified(item, operation_id, parent, name, birth)
                    if receipt != birth['proof']:raise Conflict('confirmed installation file proof differs')
                    return receipt
            except FileNotFoundError:
                if birth is not None:raise Conflict('original installation file missing') from None
                return None
            except OSError as error:
                raise Conflict('installation filesystem observation is not qualified') from error

    def requalify_postboot(self, item, operation_id, *, previous_context, current_context,
                          filesystem, observe_filesystem, destination=None):
        """Reobserve one original birth after a block-device renumbering.

        This readonly entry is for the existing postboot qualification, never
        an alternative birth or ordinary observation. The caller supplies the
        explicitly selected filesystem UUID and current-boot observation.
        Inodes, marker, ownership, permissions, contents and durability remain
        mandatory. Return the actual current identity; retain the old receipt
        and birth unchanged in their original journal.
        """
        from .libvirt_postboot import context
        previous=context(previous_context);current=context(current_context)
        path=item['spec']['path'] if destination is None else destination
        if (not isinstance(path,str) or str(PurePosixPath(path))!=path
                or PurePosixPath(path).parent!=PurePosixPath(item['spec']['path']).parent
                or '..' in PurePosixPath(path).parts):
            raise Conflict('original file or explicit sibling postboot location required')
        if (not self.readonly or previous['host_id']!=current['host_id']
                or previous['boot_id']==current['boot_id'] or not callable(observe_filesystem)
                or not isinstance(filesystem,dict)
                or set(filesystem)!={'uuid','previous_device','device','type'}
                or filesystem['type']!='ext4'
                or not isinstance(filesystem['uuid'],str)
                or any(type(filesystem[k]) is not int or filesystem[k]<=0 for k in ('previous_device','device'))
                or filesystem['previous_device']==filesystem['device']
                or item['spec']['kind'] not in ('file','directory')
                or PurePosixPath(item['spec']['path']).is_relative_to('/run')):
            raise Conflict('explicit readonly persistent postboot filesystem qualification required')
        import uuid
        try:
            if str(uuid.UUID(filesystem['uuid']))!=filesystem['uuid']:raise ValueError
        except ValueError as error:raise Conflict('explicit filesystem UUID required') from error
        with self.journal.execution_lock:
            birth=self._birth(item,operation_id)
            if (birth is None or birth['phase']!='durability_confirmed'
                    or birth['parent']['device']!=filesystem['previous_device']
                    or birth['file']['device']!=filesystem['previous_device']):
                raise Conflict('original durable persistent file birth required')
            expected=deepcopy(birth['proof']);expected['identity']['device']=filesystem['device']
            if item.get('proof') not in (birth['proof'],expected):
                raise Conflict('original or qualified current postboot file proof required')
            parent_identity=dict(birth['parent'],device=filesystem['device'])
            wanted={k:filesystem[k] for k in ('uuid','device','type')}
            with self._parent(path) as (parent,name):
                if self._kernel_id(parent)!=parent_identity or observe_filesystem(parent)!=wanted:
                    raise Conflict('original postboot parent or filesystem UUID differs')
                observed=self._observe(item,operation_id,parent,name)
                if observed!=expected:raise Conflict('original postboot file identity or contents differ')
                with self._parent(path) as (visible,_):
                    if self._kernel_id(visible)!=parent_identity or observe_filesystem(visible)!=wanted:
                        raise Conflict('postboot filesystem or parent changed during qualification')
                if self._birth(item,operation_id)!=birth:
                    raise Conflict('original postboot file birth changed')
                return observed

    def directory_requested(self, item, operation_id):
        """Whether the original pre-mkdir intent was persisted; no filesystem IO.

        Only directories have this ordering guarantee. A caller may release the
        first mkdir after a lost outer checkpoint only if this is false AND
        ordinary observation proves the target absent. True never permits a
        second create, even if its original inode was not recorded.
        """
        if item['spec']['kind'] != 'directory':raise Conflict('directory request ordering required')
        with self.journal.execution_lock:return self._birth(item,operation_id) is not None

    def observe_relocated(self, item, operation_id, destination):
        """Read the same durable birth at an explicit sibling path; never adopt.

        The caller must bind the relocation to its own transition journal. This
        returns the original proof/marker, not a new birth for the destination.
        """
        original=PurePosixPath(item['spec']['path'])
        moved=PurePosixPath(destination)
        if (item['spec']['kind']!='file' or not isinstance(destination,str)
                or str(moved)!=destination or moved.parent!=original.parent
                or '..' in moved.parts):
            raise Conflict('explicit sibling file relocation required')
        with self.journal.execution_lock:
            birth=self._birth(item,operation_id)
            if birth is None or birth['phase']!='durability_confirmed':
                raise Conflict('original durable relocation birth required')
            try:
                with self._parent(destination) as (parent,name):
                    proof=self._qualified(item,operation_id,parent,name,birth)
                    if proof!=birth['proof']:raise Conflict('original relocated file differs')
                    return proof
            except OSError as error:
                raise Conflict('original relocated file is not qualified') from error

    def recover(self, item, operation_id, *, window=None):
        """Reconfirm durability of the exact original file, never create or rewrite."""
        if self.readonly:raise Conflict('readonly installation file observer cannot recover')
        with self.journal.execution_lock:
            birth = self._birth(item, operation_id)
            if birth is None or birth['file'] is None:
                raise Conflict('original installation file birth missing; no adoption permitted')
            if item['spec']['kind']=='directory':
                if window is None:raise Conflict('original provisioning window required for directory recovery')
                window.verify(item,operation_id,birth['window_sha256'])
            with self._parent(item['spec']['path']) as (parent, name):
                self._qualified(item, operation_id, parent, name, birth)
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
                try:
                    if self._kernel_id(fd) != birth['file']:
                        raise Conflict('original installation file replaced before durability recovery')
                    self._identity(fd, item['spec'])
                    if os.getxattr(fd, MARKER) != self._marker(item, operation_id):
                        raise Conflict('original installation file marker differs')
                    os.fsync(fd)
                    os.fsync(parent)
                    receipt = self._qualified(item, operation_id, parent, name, birth)
                    if item['spec']['kind']=='directory':
                        window.verify(item,operation_id,birth['window_sha256'])
                    birth.update(phase='durability_confirmed', proof=receipt)
                    self._save_birth(item, operation_id, birth)
                    return self.observe(item, operation_id)
                finally:os.close(fd)

    def create(self, item, operation_id, *, window=None, run_parent=None):
        if self.readonly:raise Conflict('readonly installation file observer cannot create')
        spec = item['spec']
        if spec['kind'] not in ('file', 'directory'):raise Conflict('filesystem target kind required')
        if spec['kind']=='directory' and window is None:
            raise Conflict('directory birth requires a separately qualified provisioning window')
        # Directory mkdir/open requires the agreed exclusive administration window.
        # A crash before its original FD identity is saved cannot be adopted.
        # No cleanup on failure: the installer retains create_requested.
        with self.journal.execution_lock, self._parent(spec['path'],run_parent=run_parent) as (parent, name):
            if self._birth(item, operation_id) is not None:
                raise Conflict('original installation file birth held; use durability recovery')
            birth = None
            if spec['kind']=='directory':
                window.verify(item,operation_id)
                birth = dict(binding=self._marker(item,operation_id).decode(),file=None,
                    parent=self._kernel_id(parent),phase='birth_pending',proof=None,
                    window_sha256=window.sha256)
                with self.journal.transaction():
                    self.journal.db.execute('INSERT INTO libvirt_install_file_births VALUES(?,?,?,?)',
                        (operation_id,item['nonce'],canonical(birth),fingerprint(birth)))
                window.verify(item,operation_id,birth['window_sha256'])
                os.mkdir(name,0o700,dir_fd=parent)
                # Capture this acknowledged birth before another fallible
                # external observation. Initialization stays on the original
                # FD; the full window is rechecked before confirmation below.
                fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            else:
                fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=parent)
            try:
                if birth is None:
                    birth = dict(binding=self._marker(item, operation_id).decode(),
                        file=self._kernel_id(fd), parent=self._kernel_id(parent),
                        phase='durability_pending', proof=None)
                    with self.journal.transaction():
                        self.journal.db.execute('INSERT INTO libvirt_install_file_births VALUES(?,?,?,?)',
                            (operation_id, item['nonce'], canonical(birth), fingerprint(birth)))
                else:
                    birth.update(file=self._kernel_id(fd),phase='durability_pending')
                    self._save_birth(item,operation_id,birth)
                os.setxattr(fd, MARKER, self._marker(item, operation_id), flags=os.XATTR_CREATE)
                if spec['kind'] == 'file':
                    content = memoryview(spec['content'].encode())
                    while content:
                        written = os.write(fd, content)
                        if written <= 0:raise OSError(errno.EIO, 'installation write made no progress')
                        content = content[written:]
                if (os.fstat(fd).st_uid, os.fstat(fd).st_gid) != (spec['uid'], spec['gid']):
                    os.fchown(fd, spec['uid'], spec['gid'])
                os.fchmod(fd, spec['mode'])
                self._identity(fd, spec)
                os.fsync(fd)
                os.fsync(parent)
                receipt = self._qualified(item, operation_id, parent, name, birth)
                if spec['kind']=='directory':window.verify(item,operation_id,birth['window_sha256'])
                birth.update(phase='durability_confirmed', proof=receipt)
                self._save_birth(item, operation_id, birth)
                return self.observe(item, operation_id)
            finally:os.close(fd)
