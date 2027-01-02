"""Journaled owner/group/persistence on the original creator's TAP descriptor.

The descriptor stays attached, with no bridge/IP or QEMU handoff. A lost lease
cannot be replaced from a matching interface. Release only removes persistence
on this same descriptor; explicit post-close observation confirms absence.
"""
from copy import deepcopy
from contextlib import contextmanager, ExitStack, nullcontext
import json
import fcntl
import os
import socket
import stat
import struct

from .manifest import Conflict,canonical,fingerprint,identifier
from .vm_tap_device import EphemeralTap, TUNSETIFF, TUNSETIFINDEX
from .vm_template import require

TUNSETPERSIST, TUNSETOWNER, TUNSETGROUP = 0x400454cb, 0x400454cc, 0x400454ce
PERSIST = 0x0800
COMMANDS = (TUNSETOWNER,TUNSETGROUP,TUNSETPERSIST)


class RetainedTapDevice(EphemeralTap):
    def persist_for_libvirt(self, *, uid, gid):
        """One exclusive creation batch, then close the single-queue creator.

        The caller holds its journal/execution lock and admits the batch before
        entry. Creation/ready callbacks must be durable. An uncertain callback
        leaves ownership recorded and pending; it never authorizes another
        create or adoption. No creator FD or event collector survives this call.
        """
        require(all(type(value) is int and 0<value<2**32-1 for value in (uid,gid)),
                'explicit dedicated non-root TAP owner/group required')
        require(self._birth_proof is not None and self.capture()==self._birth_proof
                and ownership(self._birth_proof)==[-1,-1,0],
                'original exclusive unconfigured TAP birth required')
        self._record('persistent_requested',dict(uid=uid,gid=gid,
                     birth_sha256=fingerprint(self._birth_proof)))
        self._change(TUNSETOWNER,uid)
        self._change(TUNSETGROUP,gid)
        self._change(TUNSETPERSIST,1)
        proof=self.capture()
        require(signature(proof)==signature(self._birth_proof) and ownership(proof)==[uid,gid,1],
                'original persistent TAP ownership differs')
        self._record('persistent',proof)
        self.close()
        return proof

    def _accepted_flags(self):
        base = super()._accepted_flags()
        return base | {value | PERSIST for value in base}

    def _change(self, command, target):
        require(command in COMMANDS and type(target) is int
            and (target in (0,1) if command == TUNSETPERSIST else 0 < target < 2**32-1),
            'explicit qualified TAP owner/group/persistence operation required')
        require(self._birth_proof is not None, 'original creator TAP acknowledgement required')
        self._iff()
        self.ioctl(self._fd, command, target)


class PersistentTapKernel:
    """Standard persistent Linux TAPs; no long-lived creator or collector.

    The VM controller owns intent, reservations and execution serialization.
    This provider pins a current sysfs identity only for the operation using it.
    """
    def __init__(self, *, inventory, read_context):
        require(callable(inventory) and callable(read_context), 'live TAP kernel providers required')
        self.inventory,self.read_context=inventory,read_context

    def _scope(self, expected):
        current=os.stat('/proc/thread-self/ns/net')
        require(self.read_context()==expected
                and (current.st_dev,current.st_ino)==(expected['device'],expected['inode']),
                'original persistent TAP namespace changed')

    @contextmanager
    def pin(self, spec, scope, identity=None, *, removing=False):
        from .vm_tap_device import request
        request(spec);self._scope(scope)
        fd=os.open('/sys/class/net/'+spec['name'],os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
        try:
            info=os.fstat(fd);observed=dict(device=info.st_dev,inode=info.st_ino)
            require(identity is None or observed==identity, 'original persistent TAP kernel identity changed')
            self._scope(scope)
            yield observed
            try:visible=os.stat('/sys/class/net/'+spec['name'])
            except FileNotFoundError:
                require(removing, 'original persistent TAP disappeared during operation')
            else:
                require((visible.st_dev,visible.st_ino)==(info.st_dev,info.st_ino),
                        'original persistent TAP replaced during operation')
            self._scope(scope)
        finally:os.close(fd)

    @staticmethod
    def projection(link):
        data=link.get('linkinfo',{}).get('info_data',{})
        return {key:link.get(key) for key in ('ifname','ifindex','address','mtu','master')} | dict(
            alias=link.get('ifalias',''),kind=link.get('linkinfo',{}).get('info_kind'),
            tun={key:data.get(key) for key in ('type','pi','vnet_hdr','multi_queue','persist','user','group')})

    def _link(self, spec, scope):
        self._scope(scope)
        observe=getattr(self.inventory,'link',None)
        rows=(observe(spec['name']) if callable(observe) else
              [link for link in self.inventory() if link['ifname']==spec['name']])
        require(len(rows)==1 and rows[0].get('linkinfo',{}).get('info_kind')=='tun',
                'original persistent TAP missing or foreign')
        self._scope(scope)
        return rows[0]

    def _netlink(self, scope, packet):
        from .kernel_endpoint import acknowledgement
        self._scope(scope)
        with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,socket.NETLINK_ROUTE) as stream:
            stream.settimeout(5);stream.bind((0,0));port=stream.getsockname()[0]
            sequence=int.from_bytes(os.urandom(4),'little') or 1
            self._scope(scope);stream.sendto(packet(sequence,port),(0,0))
            data,sender=stream.recvfrom(65536);acknowledgement(data,sender,sequence,port)
        self._scope(scope)

    def create(self, spec, scope, *, uid, gid, alias, record, mutation=nullcontext):
        require(spec['ifindex'] is None and isinstance(alias,str) and alias.startswith('dnlab-vm:')
                and 0<len(alias.encode())<256 and '\0' not in alias and callable(record) and callable(mutation),
                'kernel-assigned TAP and explicit VM ownership marker required')
        identity=None;birth=None
        def ioctl(fd,command,*arguments):
            if command in (TUNSETIFF,TUNSETIFINDEX,*COMMANDS):
                with mutation():return fcntl.ioctl(fd,command,*arguments)
            return fcntl.ioctl(fd,command,*arguments)
        with ExitStack() as stack:
            def progress(value):
                nonlocal identity,birth
                if value['phase']=='created':
                    identity=stack.enter_context(self.pin(spec,scope))
                    birth=deepcopy(value['proof'])
                    value=dict(value,kernel_identity=deepcopy(identity))
                record(value)
            with RetainedTapDevice(spec,scope,read_context=self.read_context,
                                   inventory=self.inventory,record=progress,ioctl=ioctl) as device:
                device.create();persistent=device.persist_for_libvirt(uid=uid,gid=gid)
            # The creator is already closed: single-queue QEMU can now attach.
            record(dict(phase='alias_requested',alias=alias))
            index=persistent['link']['ifindex']
            def packet(sequence,port):
                data=alias.encode()+b'\0';size=4+len(data)
                attr=struct.pack('=HH',size,20)+data+b'\0'*((-size)%4)
                body=struct.pack('=BBHiII',socket.AF_UNSPEC,0,0,index,0,0)+attr
                return struct.pack('=IHHII',16+len(body),16,5,sequence,port)+body
            with mutation():self._netlink(scope,packet)
            link=self._link(spec,scope)
            require(link['ifindex']==index and link.get('ifalias')==alias
                    and ownership(dict(flags=PERSIST,link=link))==[uid,gid,1],
                    'original persistent TAP owner or marker differs')
            return dict(context=deepcopy(scope),spec_sha256=fingerprint(spec),
                kernel_identity=deepcopy(identity),birth_sha256=fingerprint(birth),
                link=self.projection(link),uid=uid,gid=gid,alias=alias)

    def observe(self, spec, scope, proof, *, masters=None):
        require(proof['context']==scope and proof['spec_sha256']==fingerprint(spec),
                'original persistent TAP proof differs')
        with self.pin(spec,scope,proof['kernel_identity']):
            observed=self.projection(self._link(spec,scope))
            if masters is not None:
                require(type(masters) is tuple and masters and observed['master'] in masters,
                        'persistent TAP attached to an unqualified bridge')
                observed['master']=proof['link']['master']
            # Libvirt selects IFF_VNET_HDR when attaching the backend (e1000
            # disables it). This is a negotiated IO feature, not netdevice
            # identity. Keep the immutable birth receipt and every ownership,
            # queue, namespace, MAC, MTU and persistence check unchanged.
            require(type(observed['tun']['vnet_hdr']) is bool
                    and type(proof['link']['tun']['vnet_hdr']) is bool,
                    'explicit persistent TAP header capability required')
            observed['tun']['vnet_hdr']=proof['link']['tun']['vnet_hdr']
            require(observed==proof['link'],
                    'original persistent TAP configuration changed')
        return deepcopy(proof)

    def set_master(self, spec, scope, proof, index):
        """Attach and enable the original TAP; detach preserves its flags."""
        require(type(index) is int and index>=0,'qualified bridge index required')
        with self.pin(spec,scope,proof['kernel_identity']):
            link=self._link(spec,scope)
            require(link['ifindex']==proof['link']['ifindex'],'original TAP index changed before attachment')
            def packet(sequence,port):
                attr=struct.pack('=HHI',8,10,index)  # IFLA_MASTER
                # Persistent TAPs are born administratively down. Unlike the
                # data-bridge path, management has no later source_up step.
                # Change IFF_UP only, leaving all other flags untouched.
                up=1 if index else 0
                body=struct.pack('=BBHiII',socket.AF_UNSPEC,0,0,link['ifindex'],up,up)+attr
                return struct.pack('=IHHII',16+len(body),16,5,sequence,port)+body
            self._netlink(scope,packet)

    def observe_birth(self, spec, scope, birth, *, uid, gid, alias, progress):
        """Observe an incomplete original birth, never certify allocation."""
        self._scope(scope)
        index=None if birth is None else birth['kernel']['link']['ifindex']
        matches=[row for row in self.inventory()
                 if row['ifname']==spec['name'] or index is not None and row['ifindex']==index]
        if not matches:
            self._scope(scope);return None
        require(birth is not None and len(matches)==1 and matches[0]['ifname']==spec['name']
                and matches[0]['ifindex']==index,'partial TAP lacks an exclusive original birth')
        original=birth['kernel']
        require(original['context']==scope and original['request_sha256']==fingerprint(spec),
                'partial TAP birth namespace or request differs')
        with self.pin(spec,scope,birth['kernel_identity']):
            link=self._link(spec,scope);observed=self.projection(link);before=self.projection(original['link'])
            require(all(observed[key]==before[key] for key in ('ifname','ifindex','address','mtu','kind'))
                    and observed['kind']=='tun' and observed['master'] in (None,0)
                    and 'UP' not in link.get('flags',[]) and observed['tun']['multi_queue'] is False
                    and all(observed['tun'][key]==before['tun'][key] for key in ('type','pi','vnet_hdr')),
                    'partial TAP original configuration changed')
            tun=observed['tun'];owner=tun['user'];group=tun['group'];persist=tun['persist']
            require(type(persist) is bool and owner in (None,uid) and group in (None,gid)
                    and (group is None or owner==uid) and (not persist or (owner,group)==(uid,gid)),
                    'partial TAP ownership is not an authorized mutation prefix')
            require(progress in ('created','persistent_requested','persistent','alias_requested'),
                    'partial TAP has no original ownership mutation intent')
            if progress=='created':require((owner,group,persist)==(None,None,False),'unrequested TAP ownership effect')
            if progress in ('persistent','alias_requested'):
                require((owner,group,persist)==(uid,gid,True),'acknowledged TAP persistence changed')
            require(observed['alias'] in ('',alias) if progress=='alias_requested' else observed['alias']=='',
                    'partial TAP alias is not authorized by its original intent')
            # This observation intentionally omits the allocation completion
            # fields (birth_sha256/uid/gid/alias). It only permits retirement.
            return dict(context=deepcopy(scope),spec_sha256=fingerprint(spec),
                        kernel_identity=deepcopy(birth['kernel_identity']),link=observed)

    def delete(self, spec, scope, proof):
        from .kernel_endpoint import delete_packet
        from .vm_tap_device import IFREQ,TUNSETIFF,TUNGETIFF,IFF_TAP,IFF_NO_PI,IFF_VNET_HDR
        with self.pin(spec,scope,proof['kernel_identity'],removing=True):
            self.observe(spec,scope,proof)
            link=self.projection(self._link(spec,scope))
            require(link['tun']['multi_queue'] is False,
                    'single-queue persistent TAP required for exclusive removal')
            # RTM_DELLINK alone also removes a TAP attached to a live QEMU.
            # Linux permits only one owner of a single-queue TAP: attachment
            # fails EBUSY while another descriptor is attached. Hold our queue
            # until deletion, excluding a concurrent QEMU attach as well.
            fd=os.open('/dev/net/tun',os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                info=os.fstat(fd)
                require(stat.S_ISCHR(info.st_mode) and info.st_rdev==os.makedev(10,200),
                        'original Linux TUN character device required')
                flags=IFF_TAP|IFF_NO_PI|(IFF_VNET_HDR if link['tun']['vnet_hdr'] else 0)
                self._scope(scope)
                fcntl.ioctl(fd,TUNSETIFF,IFREQ.pack(spec['name'].encode(),flags))
                name,attached=IFREQ.unpack(fcntl.ioctl(fd,TUNGETIFF,bytes(IFREQ.size)))
                require(name.split(b'\0')[0].decode()==spec['name']
                        and attached==(flags|PERSIST), 'original persistent TAP queue differs')
                # Attaching by name must never authorize removal of a raced
                # replacement. Recheck the pinned sysfs inode and full birth
                # configuration after acquisition, before RTM_DELLINK.
                with self.pin(spec,scope,proof['kernel_identity'],removing=True):
                    self.observe(spec,scope,proof)
                    self._netlink(scope,lambda seq,port:delete_packet(proof['link']['ifindex'],seq,port))
                    require(not any(link['ifname']==spec['name'] or link['ifindex']==proof['link']['ifindex']
                                    for link in self.inventory()), 'owned persistent TAP removal incomplete')
            finally:os.close(fd)

    def absent(self, spec, scope, proof):
        self._scope(scope)
        result=not any(link['ifname']==spec['name'] or link['ifindex']==proof['link']['ifindex']
                       for link in self.inventory())
        self._scope(scope)
        return result


def signature(proof):
    result = deepcopy(proof);result['flags'] &= ~PERSIST
    data = result['link']['linkinfo'].get('info_data',{})
    for key in ('user','group','persist'):data.pop(key,None)
    return result


def ownership(proof):
    data = proof['link']['linkinfo'].get('info_data',{})
    values = [data.get('user',-1), data.get('group',-1), int(bool(proof['flags'] & PERSIST))]
    require(all(type(value) is int and -1 <= value < 2**32-1 for value in values),
            'numeric original TAP owner/group required')
    if 'persist' in data:
        require(type(data['persist']) is bool and data['persist'] == bool(values[2]),
                'TAP persistence observations disagree')
    return values


def request_part(value):
    return {key:value[key] for key in ('id','spec','context','lease_token','birth','uid','gid')}


class TapRetention:
    def __init__(self, journal, device, *, preflight, existing=False):
        require(isinstance(device,RetainedTapDevice) and callable(preflight),
                'original retained TAP device and complete preflight required')
        self.journal,self.device,self.preflight = journal,device,preflight
        require(type(existing) is bool, 'explicit original TAP journal mode required')
        if existing:
            require(journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_tap_retention_intents'").fetchone() is not None,
                    'original TAP retention journal missing')
            return
        with journal.transaction():
            journal.db.execute('CREATE TABLE IF NOT EXISTS vm_tap_retention_intents '
                '(id TEXT PRIMARY KEY,nonce TEXT UNIQUE NOT NULL,ifname TEXT UNIQUE NOT NULL, '
                'ifindex INTEGER UNIQUE NOT NULL,payload TEXT NOT NULL,fingerprint TEXT NOT NULL)')

    def read(self, operation):
        row = self.journal.db.execute('SELECT * FROM vm_tap_retention_intents WHERE id=?',(operation,)).fetchone()
        if row is None:raise Conflict('original TAP retention intent missing')
        value = json.loads(row['payload'])
        if (fingerprint(value) != row['fingerprint'] or value['id'] != operation
                or value['spec']['nonce'] != row['nonce'] or value['spec']['name'] != row['ifname']
                or value['spec']['ifindex'] != row['ifindex']
                or fingerprint(request_part(value)) != value['request_sha256']
                or value['phase'] not in ('prepared','requested','retained','release_requested','released','absent')
                or type(value['step']) is not int or not 0 <= value['step'] <= 3
                or (value['phase'] in ('retained','release_requested','released','absent') and value['step'] != 3)
                or (value['phase'] in ('prepared','requested') and value['step'] == 3)):
            raise Conflict('original TAP retention journal differs')
        if value['step'] == 3:
            retained = value['retained_proof']
            require(retained is not None and signature(retained) == signature(value['birth'])
                and ownership(retained) == [value['uid'],value['gid'],1], 'original retained TAP receipt differs')
        elif value['retained_proof'] is not None:raise Conflict('unexpected early retained TAP receipt')
        if value['phase'] == 'absent':
            expected = dict(request_sha256=value['request_sha256'],original_fd_closed=True,absence_verified=True)
            if value['proof'] != expected:raise Conflict('original TAP absence receipt differs')
        elif value['proof'] is not None:raise Conflict('unexpected early TAP absence receipt')
        return value

    def _save(self, value):
        self.journal.db.execute('UPDATE vm_tap_retention_intents SET payload=?,fingerprint=? WHERE id=?',
            (canonical(value),fingerprint(value),value['id']))

    def _bound(self, value, held):
        if held and self.read(value['id']) != value:raise Conflict('original TAP retention intent changed')

    def _original(self, value, *, held=True):
        self._bound(value,held)
        if (value['spec'] != self.device.spec or value['context'] != self.device.context
                or value['lease_token'] != self.device._lease_token
                or value['birth'] != self.device._birth_proof):
            raise Conflict('original TAP creator lease lost or changed; no adoption')
        self.device._scope()

    def _source(self, value, *, held=True):
        self._original(value,held=held)
        observed = self.preflight(deepcopy(value))
        require(observed == dict(request_sha256=value['request_sha256'],lease_token=value['lease_token'],
            original_birth_sha256=fingerprint(value['birth']),resources_verified=True,guest_writers_absent=True),
            'complete original TAP retention preflight required')
        self._original(value,held=held)

    def _observe(self, value, *, held=True):
        # This first capture is readonly. Qualify its original local lease
        # now, then run complete host admission at the final source check
        # before this observation can authorize an ioctl or checkpoint.
        self._original(value,held=held);proof = self.device.capture()
        if signature(proof) != signature(value['birth']):raise Conflict('original TAP kernel configuration changed')
        initial = ownership(value['birth']);targets = [value['uid'],value['gid'],1]
        before = initial[:]
        for index in range(value['step']):before[index] = targets[index]
        allowed = [before]
        if value['phase'] == 'requested':
            after = before[:];after[value['step']] = targets[value['step']];allowed.append(after)
        elif value['phase'] in ('released','absent'):allowed = [[value['uid'],value['gid'],0]]
        elif value['phase'] == 'release_requested':allowed.append([value['uid'],value['gid'],0])
        if ownership(proof) not in allowed:raise Conflict('TAP ownership/persistence differs from original step')
        self._source(value,held=held)
        again = self.device.capture()
        if again != proof:raise Conflict('original TAP changed during retention preflight')
        return proof

    def prepare(self, operation, *, birth, uid, gid):
        identifier(operation,'TAP retention operation_id')
        require(type(uid) is int and type(gid) is int and 0 < uid < 2**32-1 and 0 < gid < 2**32-1,
                'explicit non-root QEMU UID/GID required')
        with self.journal.execution_lock:
            row = self.journal.db.execute('SELECT id FROM vm_tap_retention_intents '
                'WHERE id=? OR nonce=? OR ifname=? OR ifindex=?',
                (operation,self.device.spec['nonce'],self.device.spec['name'],self.device.spec['ifindex'])).fetchone()
            if row:
                saved = self.read(row['id'])
                if saved['id'] != operation or saved['birth'] != birth or (saved['uid'],saved['gid']) != (uid,gid):
                    raise Conflict('original TAP retention request differs')
                if saved['phase'] == 'absent':self.confirm_absent(operation)
                else:self._observe(saved)
                return saved
            require(birth == self.device._birth_proof and ownership(birth)[2] == 0,
                    'original unretained TAP creation receipt required')
            value = dict(id=operation,spec=deepcopy(self.device.spec),context=deepcopy(self.device.context),
                lease_token=self.device._lease_token,birth=deepcopy(birth),uid=uid,gid=gid,
                phase='prepared',step=0,proof=None,retained_proof=None)
            value['request_sha256'] = fingerprint(request_part(value));self._observe(value,held=False)
            with self.journal.transaction():
                self._observe(value,held=False)
                self.journal.db.execute('INSERT INTO vm_tap_retention_intents VALUES(?,?,?,?,?,?)',
                    (operation,self.device.spec['nonce'],self.device.spec['name'],self.device.spec['ifindex'],
                        canonical(value),fingerprint(value)))
            return self.read(operation)

    def _advance(self, value, proof):
        with self.journal.transaction():
            self._source(value)
            value['step'] += 1;value['phase'] = 'retained' if value['step'] == 3 else 'prepared'
            if value['step'] == 3:value['retained_proof'] = deepcopy(proof)
            self._save(value);self._observe(value)

    def apply(self, operation):
        with self.journal.execution_lock:
            value = self.read(operation)
            if value['phase'] in ('release_requested','released','absent'):raise Conflict('TAP retention already releasing')
            while value['phase'] != 'retained':
                proof = self._observe(value);step = value['step'];target = [value['uid'],value['gid'],1][step]
                if value['phase'] == 'requested':
                    if ownership(proof)[step] != target:raise Conflict('original TAP change is uncertain; no resend')
                    self._advance(value,proof);continue
                with self.journal.transaction():
                    self._source(value)
                    value['phase'] = 'requested';self._save(value)
                self._observe(value)
                self.device._change(COMMANDS[step],target)
                proof = self._observe(value)
                if ownership(proof)[step] != target:raise Conflict('original TAP change not confirmed')
                self._advance(value,proof)
            self._observe(value);return self.read(operation)

    def release(self, operation):
        with self.journal.execution_lock:
            value = self.read(operation)
            if value['phase'] == 'absent':return self.confirm_absent(operation)
            if value['phase'] not in ('retained','release_requested','released'):
                raise Conflict('original retained TAP required before persistence release')
            proof = self._observe(value)
            if value['phase'] == 'retained':
                with self.journal.transaction():
                    self._source(value);value['phase'] = 'release_requested';self._save(value)
                self._observe(value);self.device._change(TUNSETPERSIST,0);proof = self._observe(value)
            elif value['phase'] == 'release_requested' and ownership(proof)[2] != 0:
                raise Conflict('original TAP persistence release uncertain; no resend')
            require(ownership(proof)[2] == 0,'original TAP persistence still enabled')
            with self.journal.transaction():
                self._source(value);value['phase'] = 'released';self._save(value);self._observe(value)
            return self.read(operation)

    def confirm_absent(self, operation):
        with self.journal.execution_lock:
            value = self.read(operation)
            if value['phase'] not in ('released','absent') or self.device._fd is not None:
                raise Conflict('original unretained TAP FD must be closed before absence confirmation')
            self._source(value)
            if self.device._links():raise Conflict('original TAP name/index absence not verified')
            proof = dict(request_sha256=value['request_sha256'],original_fd_closed=True,absence_verified=True)
            if value['phase'] == 'absent':return value
            with self.journal.transaction():
                self._source(value)
                if self.device._links():raise Conflict('TAP reappeared before absence commit')
                value.update(phase='absent',proof=proof)
                self._save(value)
                self._source(value)
                if self.device._links():raise Conflict('TAP reappeared during absence commit')
            return self.read(operation)
