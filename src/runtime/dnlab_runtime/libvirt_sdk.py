"""Official Python SDK bound to one qualified dedicated daemon/socket.

No default connection, URI alias, credentials, reconnect or retry is used.
The connection and domain handles expire together. Domain ownership, operation
intents, event continuity and disk/endpoint admission remain upper-layer checks.
"""
from contextlib import contextmanager
from copy import deepcopy
import os
import stat
from urllib.parse import urlencode
import weakref
from xml.etree import ElementTree as ET

from .manifest import Conflict, fingerprint, identifier
from .vm_template import digest, fields, require
from .workload_identity import WorkloadReference


def _socket_identity(fd):
    info = os.fstat(fd)
    return dict(device=info.st_dev, inode=info.st_ino, uid=info.st_uid, gid=info.st_gid, mode=info.st_mode)


class Domain:
    def __init__(self, connection, raw, uuid):
        WorkloadReference('libvirt', 'vm', uuid)
        self._connection, self._raw, self._uuid = connection, raw, uuid
        connection._domains.add(self)

    def _call(self, method, *args, mutate=False):
        require(self._raw is not None, 'original libvirt domain handle expired')
        return self._connection._call(self._raw, method, *args, mutate=mutate, uuid=self._uuid)

    def UUIDString(self):return self._call('UUIDString')
    def ID(self):return self._call('ID')  # libvirt incarnation ID, never a host PID
    def name(self):return self._call('name')
    def isActive(self):return self._call('isActive')
    def isPersistent(self):return self._call('isPersistent')

    def inactive_definition(self):
        """One fixed readonly definition snapshot, bracketed by live guards.

        Do not recapture the complete dedicated-session proof for each field
        of this single observation. No receipt is reused by another call.
        """
        require(self._raw is not None, 'original libvirt domain handle expired')
        connection=self._connection;connection._available()
        require(self._raw.UUIDString()==self._uuid,'original libvirt domain UUID differs')
        try:
            value=dict(uuid=self._raw.UUIDString(),name=self._raw.name(),
                       persistent=self._raw.isPersistent(),active=self._raw.isActive(),xml=self._raw.XMLDesc(2))
        except Exception as error:
            try:connection._available()
            except Exception:raise Conflict('libvirt session changed during failed snapshot') from error
            raise
        connection._available()
        require(self._raw.UUIDString()==self._uuid,'original libvirt domain UUID changed during snapshot')
        return value

    def XMLDesc(self, flags=0):
        require(type(flags) is int and flags in (0, 2), 'qualified VM XML flags required')
        return self._call('XMLDesc', flags)

    def state(self, flags=0):
        require(type(flags) is int and flags == 0, 'qualified VM state flags required')
        return self._call('state', flags)

    def hasManagedSaveImage(self, flags=0):
        require(type(flags) is int and flags == 0, 'qualified VM managed-save flags required')
        return self._call('hasManagedSaveImage', flags)

    def autostart(self):return self._call('autostart')
    def autostartOnce(self):return self._call('autostartOnce')

    def managedSaveGetXMLDesc(self, flags=0):
        require(type(flags) is int and flags==0,'qualified managed-save XML flags required')
        return self._call('managedSaveGetXMLDesc',flags)

    def managedSaveRemove(self, flags=0):
        # Explicit retirement of authenticated saved RAM. This never starts
        # the domain or removes its writable disk; callers retain the durable
        # original request and reconcile uncertain responses without resend.
        require(type(flags) is int and flags==0,'qualified managed-save removal flags required')
        return self._call('managedSaveRemove',flags,mutate=True)

    def snapshotNum(self, flags=0):
        require(type(flags) is int and flags == 0, 'complete snapshot inventory required')
        return self._call('snapshotNum', flags)

    def checkpointCount(self):
        # Do not expose SDK checkpoint handles beyond the connection lifetime.
        return len(self._call('listAllCheckpoints', 0))

    def undefineFlags(self, flags):
        require(type(flags) is int and flags == 0, 'definition-only undefine flags required')
        return self._call('undefineFlags', flags, mutate=True)

    def createWithFlags(self, flags):
        require(type(flags) is int and flags in (0, 1, 5), 'qualified ordinary or paused VM start flags required')
        return self._call('createWithFlags', flags, mutate=True)

    def resume(self):return self._call('resume', mutate=True)

    def shutdownFlags(self, flags):
        # An ACPI request is not proof that the NOS supports it or has exited.
        # The lifecycle controller must qualify capability and retain a pidfd
        # exit witness before issuing this single request.
        require(type(flags) is int and flags == 1, 'explicit ACPI shutdown flag required')
        return self._call('shutdownFlags', flags, mutate=True)

    def destroyFlags(self, flags):
        # Stop VD is an explicit lifecycle operation. Flag zero would allow
        # libvirt's SIGKILL fallback; REMOVE_LOGS and combined flags are refused.
        require(type(flags) is int and flags == 1, 'explicit SIGTERM-only hypervisor stop flag required')
        return self._call('destroyFlags', flags, mutate=True)


class Connection:
    def __init__(self, session, original, socket_fd, raw, readonly, transport_uri, event_loop=None, loop_sha256=None, sdk=None):
        self._session, self._original, self._fd = session, deepcopy(original), socket_fd
        self._raw, self._readonly, self._transport_uri = raw, readonly, transport_uri
        self._active, self._broken = True, False
        self._domains = weakref.WeakSet()
        self._event_feed = None
        self._event_loop, self._loop_sha256 = event_loop, loop_sha256
        self._sdk = sdk

    def _check(self):
        self._available()
        try:
            self._session.verify(fingerprint(self._original))
            require(_socket_identity(self._fd) == self._original['socket'], 'original libvirt socket FD changed')
            require(self._raw.getURI() == self._transport_uri, 'original libvirt connection/URI differs')
            if self._event_loop is not None:
                require(self._event_loop.check()==self._loop_sha256, 'original libvirt event loop differs')
        except Exception:
            self._broken = True
            raise
        return self._session.profile['uri']

    def _available(self):
        """Use the original authenticated transport; never reconnect or readmit.

        Libvirt handles retain their UUID and connection. Readonly SDK fields
        do not require requalifying daemon installation or another UUID query.
        Ownership/XML/process postconditions remain controller responsibilities.
        """
        require(self._active and not self._broken and self._raw is not None, 'original libvirt connection unavailable')
        try:
            if self._event_feed is not None:
                require(self._event_loop is not None
                        and self._event_feed.connection is self
                        and self._event_feed.check_loop==self._event_loop.check
                        and self._event_feed.loop_sha256==self._loop_sha256,
                        'original libvirt event feed or loop differs')
                with self._event_feed.lock:
                    require(not self._event_feed.closed and not self._event_feed.failure,
                            'original libvirt event feed unavailable: '+self._event_feed.failure)
            if self._event_loop is not None:
                require(self._event_loop.live()==self._loop_sha256, 'original libvirt event loop differs')
            require(self._raw.isAlive() == 1, 'original libvirt connection unavailable')
        except Exception:
            self._broken = True
            raise
        return self._session.profile['uri']

    def _call(self, target, method, *args, mutate=False, uuid=None):
        if mutate and self._readonly:raise Conflict('readonly libvirt connection cannot mutate')
        def admitted_mutation():
            self._session.require_mutation()
            return self._check()
        check = admitted_mutation if mutate else self._available
        check()
        if mutate and uuid is not None and target.UUIDString() != uuid:raise Conflict('original libvirt domain UUID differs')
        try:result = getattr(target, method)(*args)
        except Exception as error:
            try:check()
            except Exception:raise Conflict('libvirt session changed during failed call; outcome uncertain') from error
            raise
        check()
        if uuid is not None and ((mutate and target.UUIDString() != uuid)
                or (method=='UUIDString' and result!=uuid)):
            raise Conflict('original libvirt domain UUID changed during call')
        return result

    def getURI(self):return self._available()

    def running_configuration(self, uuid):
        """Read the original running UUID over its admitted live connection.

        The process observer still brackets its pidfd capture with two separate
        calls. Transport/event invalidation and UUID/state checks stay fresh;
        installation admission belongs to connection opening and mutation.
        No configuration result is cached across calls.
        """
        WorkloadReference('libvirt', 'vm', uuid)
        uri = self._available()
        try:
            domain = self._raw.lookupByUUIDString(uuid)
            require(domain.UUIDString() == uuid and domain.isActive() == 1,
                    'original running domain unavailable')
            value = dict(uri=uri, uuid=uuid, persistent_xml=domain.XMLDesc(2),
                         live_xml=domain.XMLDesc(0))
            require(domain.UUIDString() == uuid and domain.isActive() == 1,
                    'original running domain changed during configuration observation')
        except Exception as error:
            try:self._available()
            except Exception:raise Conflict('session changed during failed running observation') from error
            raise
        require(self._available() == uri, 'hypervisor changed during configuration observation')
        require(domain.UUIDString() == uuid and domain.isActive() == 1,
                'original running domain changed at configuration completion')
        return value

    def getType(self):return self._call(self._raw, 'getType')
    def getLibVersion(self):return self._call(self._raw, 'getLibVersion')
    def getCapabilities(self):return self._call(self._raw, 'getCapabilities')

    def events(self, *, check_loop=None, limit=4096):
        from .libvirt_event_feed import LibvirtEventFeed
        self._check()
        require(self._event_loop is not None and (check_loop is None or check_loop==self._event_loop.check),
                'event loop must be qualified before the original SDK connection is opened')
        require(self._event_feed is None, 'original event subscription cannot be replaced')
        self._event_feed = LibvirtEventFeed(self, self._event_loop.check, limit=limit)
        return self._event_feed.start()

    def listAllDomains(self, flags=0):
        require(type(flags) is int and flags == 0, 'complete dedicated-domain inventory required')
        values = self._call(self._raw, 'listAllDomains', flags)
        return [Domain(self, raw, self._call(raw, 'UUIDString')) for raw in values]

    def lookupByUUIDString(self, uuid):
        WorkloadReference('libvirt', 'vm', uuid)
        raw = self._call(self._raw, 'lookupByUUIDString', uuid)
        require(self._call(raw, 'UUIDString') == uuid, 'libvirt lookup returned another UUID')
        return Domain(self, raw, uuid)

    def lookupByName(self, name):
        # Used by definition admission to reject an occupied name, never as a
        # fallback when the original UUID is missing.
        identifier(name, 'domain name')
        raw = self._call(self._raw, 'lookupByName', name)
        return Domain(self, raw, self._call(raw, 'UUIDString'))

    def defineXMLFlags(self, xml, flags):
        require(type(flags) is int and flags == 1, 'validated VM definition flag required')
        require(isinstance(xml, str) and 0 < len(xml.encode()) <= 1024 * 1024
                and '<!DOCTYPE' not in xml.upper() and '<!ENTITY' not in xml.upper(), 'bounded VM definition XML required')
        root = ET.fromstring(xml)
        require(root.tag == 'domain' and root.get('type') == 'kvm' and len(root.findall('uuid')) == 1,
                'single KVM domain UUID required')
        uuid = root.findtext('uuid');WorkloadReference('libvirt', 'vm', uuid)
        raw = self._call(self._raw, 'defineXMLFlags', xml, flags, mutate=True)
        require(self._call(raw, 'UUIDString') == uuid, 'libvirt definition returned another UUID; recover original call')
        return Domain(self, raw, uuid)

    def close(self):
        if not self._active:return
        self._active = False
        for domain in list(self._domains):domain._raw = None
        self._domains.clear()
        errors = []
        if self._event_feed is not None:
            try:self._event_feed.close()
            except Exception as error:errors.append(error)
        raw, self._raw = self._raw, None
        if raw is not None:
            try:raw.close()
            except Exception as error:errors.append(error)
        if errors:
            for error in errors[1:]:errors[0].add_note('libvirt close also failed: ' + str(error))
            raise errors[0]


@contextmanager
def open_connection(session, *, pin_socket, readonly=True, sdk=None, event_loop=None):
    require(type(readonly) is bool and callable(pin_socket), 'explicit libvirt mode and socket provider required')
    require(os.environ.get('LIBVIRT_AUTOSTART') == '0', 'libvirt client autostart must be explicitly disabled')
    if sdk is None:
        try:import libvirt as sdk
        except ImportError as error:raise Conflict('official libvirt Python binding is not installed in this runtime') from error
    require(getattr(sdk, 'VIR_CONNECT_RO', None) == 1 and getattr(sdk, 'VIR_CONNECT_NO_ALIASES', None) == 2,
            'qualified libvirt open flags required')
    loop_sha256=None
    if event_loop is not None:
        require(event_loop.sdk is sdk and callable(getattr(event_loop,'check',None))
                and callable(getattr(event_loop,'live',None)), 'original event loop SDK required')
        loop_sha256=event_loop.check()
        require(digest(loop_sha256), 'original running event-loop receipt required before SDK connection')
    original = session.proof()
    with pin_socket(deepcopy(original)) as (fd, endpoint):
        fields(endpoint, ('path', 'device', 'inode', 'mode', 'uid', 'gid', 'peer_pid', 'peer_uid', 'peer_gid'), 'pinned SDK socket')
        require(type(fd) is int and fd >= 0 and endpoint['path'] == session.profile['socket']
                and {key:endpoint[key] for key in original['socket']} == original['socket']
                and endpoint['peer_pid'] == original['daemon']['pid']
                and endpoint['peer_uid'] == session.profile['uid'] and endpoint['peer_gid'] == session.profile['gid']
                and stat.S_ISSOCK(endpoint['mode']), 'SDK socket/peer differs from original daemon')
        session.verify(fingerprint(original))
        require(_socket_identity(fd) == original['socket'], 'original libvirt socket FD changed before connect')
        flags = sdk.VIR_CONNECT_NO_ALIASES | (sdk.VIR_CONNECT_RO if readonly else 0)
        uri = 'qemu+unix:///session?' + urlencode(dict(socket=f'/proc/self/fd/{fd}', mode='legacy'))
        raw = sdk.openAuth(uri, [[], lambda credentials, opaque: -1, None], flags)
        require(raw is not None, 'original libvirt SDK connection failed')
        connection = Connection(session, original, fd, raw, readonly, uri, event_loop, loop_sha256, sdk)
        try:
            connection._check()
            yield connection
        except BaseException as error:
            try:connection.close()
            except Exception as cleanup:error.add_note('libvirt close also failed: ' + str(cleanup))
            raise
        else:connection.close()
