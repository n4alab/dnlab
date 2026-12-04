"""Original RTNL subscription for TAP continuity across descriptor handoff.

No link mutation, descriptor transfer or adoption. Register before creation,
bind a birth from its original NEWLINK event, and drain before each handoff
boundary. Overflow, malformed input, lost provenance or failed durable recording
poisons this instance. Reopening a socket cannot reconstruct its continuity.
"""
from copy import deepcopy
import errno
import os
import socket
import stat
import struct
import uuid

from .manifest import Conflict, fingerprint
from .vm_tap_device import context as validate_context
from .vm_template import require

HEADER = struct.Struct('=IHHII')
LINK = struct.Struct('=BBHiII')
ATTRIBUTE = struct.Struct('=HH')
NEWLINK, DELLINK = 16, 17


def decode(data, sender, flags):
    """Decode one complete multicast datagram from the kernel, never a dump."""
    require(type(data) is bytes and data and type(sender) is tuple and len(sender) == 2
            and sender[0] == 0 and sender[1] == 1
            and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC),
            'complete kernel link multicast datagram required')
    offset, events = 0, []
    while offset < len(data):
        require(len(data) - offset >= HEADER.size, 'truncated netlink header')
        length, kind, mode, sequence, port = HEADER.unpack_from(data, offset)
        require(HEADER.size <= length <= len(data) - offset and port == 0
                and not mode & 0x10, 'netlink loss, sender or interrupted message differs')
        require(kind in (NEWLINK, DELLINK), 'unexpected netlink message or event loss')
        body = data[offset + HEADER.size:offset + length]
        require(len(body) >= LINK.size, 'truncated link event')
        family, pad, hardware, index, link_flags, change = LINK.unpack_from(body)
        require(index > 0, 'positive original link ifindex required')
        cursor, name = LINK.size, None
        while cursor < len(body):
            require(len(body) - cursor >= ATTRIBUTE.size, 'truncated link attribute')
            size, attribute = ATTRIBUTE.unpack_from(body, cursor)
            require(ATTRIBUTE.size <= size <= len(body) - cursor, 'invalid link attribute length')
            if attribute & 0x3fff == 3:  # IFLA_IFNAME
                raw = body[cursor + ATTRIBUTE.size:cursor + size]
                require(name is None and 2 <= len(raw) <= 16 and raw[-1:] == b'\0'
                        and b'\0' not in raw[:-1], 'single complete link name required')
                try:
                    name = raw[:-1].decode('ascii')
                except UnicodeDecodeError as error:
                    raise Conflict('non-ASCII link name') from error
            cursor += (size + 3) & ~3
        require(name is not None and cursor == len(body), 'complete aligned link name required')
        events.append(dict(kind=kind, ifindex=index, name=name,
                           flags=link_flags, change=change, kernel_sequence=sequence))
        offset += (length + 3) & ~3
    require(offset == len(data), 'complete aligned netlink datagram required')
    return events


class TapLinkEvents:
    def __init__(self, context, *, runtime, read_context, record, socket_factory=socket.socket,
                 descriptor=os.fstat):
        require(callable(getattr(runtime, 'check', None)) and callable(read_context)
                and callable(record) and callable(socket_factory) and callable(descriptor),
                'original runtime, namespace and durable event recorder required')
        self.context = validate_context(context)
        self.runtime, self.read_context, self.record = runtime, read_context, record
        self.socket_factory, self.descriptor = socket_factory, descriptor
        self.id, self.epoch = uuid.uuid4().hex, fingerprint(runtime.check())
        self.pid, self.socket, self.identity = os.getpid(), None, None
        self.poisoned, self.opened, self.events, self.births = False, False, [], {}
        self.reobserved = {}

    def _scope(self):
        current = os.stat('/proc/thread-self/ns/net')
        require(not self.poisoned and os.getpid() == self.pid
                and fingerprint(self.runtime.check()) == self.epoch
                and self.read_context() == self.context
                and (current.st_dev, current.st_ino) == (self.context['device'], self.context['inode']),
                'original TAP event monitor lost')

    def _identity(self):
        info = self.descriptor(self.socket.fileno())
        require(stat.S_ISSOCK(info.st_mode), 'original netlink socket required')
        return dict(device=info.st_dev, inode=info.st_ino, mode=info.st_mode)

    def _check(self):
        self._scope()
        require(self.socket is not None and self._identity() == self.identity
                and self.socket.getsockopt(270, 5) == 0,  # NETLINK_NO_ENOBUFS must stay disabled
                'original TAP event socket replaced or loss reporting disabled')

    def open(self):
        require(not self.opened, 'TAP event subscription cannot be reopened')
        self.opened = True
        try:
            self._scope()
            self.record(dict(phase='subscribe_requested', monitor_id=self.id,
                             epoch=self.epoch, context=deepcopy(self.context)))
            self.socket = self.socket_factory(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
            self.socket.setblocking(False)
            self.socket.bind((0, 1))  # RTMGRP_LINK, before the creator allocates any TAP
            self.identity = self._identity()
            self._check()
            self.record(dict(phase='subscribed', monitor_id=self.id, epoch=self.epoch,
                             context=deepcopy(self.context), socket=deepcopy(self.identity)))
            return self
        except BaseException:
            self.poisoned = True
            if self.socket is not None:
                self.socket.close()
                self.socket = None
            raise

    def drain(self):
        try:
            self._check()
            for _ in range(256):
                try:
                    data, ancillary, flags, sender = self.socket.recvmsg(65536)
                except BlockingIOError as error:
                    require(error.errno in (errno.EAGAIN, errno.EWOULDBLOCK), 'unknown netlink receive refusal')
                    self._check()
                    return deepcopy(self.events)
                require(not ancillary, 'unexpected netlink control data')
                batch = decode(data, sender, flags)
                self._check()
                # Save raw input and parsed events before exposing them. A failed
                # save consumes this socket's input and permanently loses proof.
                self.record(dict(phase='events', monitor_id=self.id, first=len(self.events) + 1,
                                 raw=data.hex(), sender=list(sender), flags=flags, events=deepcopy(batch)))
                self.events.extend(batch)
            raise Conflict('bounded TAP event queue not drained')
        except BaseException:
            self.poisoned = True
            raise

    def birth(self, name, ifindex):
        require(type(name) is str and type(ifindex) is int and ifindex > 0,
                'original TAP name and ifindex required')
        self.drain()
        relevant = [(n + 1, e) for n, e in enumerate(self.events)
                    if e['name'] == name or e['ifindex'] == ifindex]
        require(relevant and all(e['kind'] == NEWLINK and e['name'] == name
                                and e['ifindex'] == ifindex for _, e in relevant),
                'uninterrupted original TAP NEWLINK birth required')
        value = dict(monitor_id=self.id, epoch=self.epoch, context=deepcopy(self.context),
                     name=name, ifindex=ifindex, sequence=relevant[0][0])
        key = (name, ifindex)
        if key in self.births:
            require(self.births[key] == value, 'original TAP event birth cannot be replaced')
        else:
            try:
                self.record(dict(phase='birth_bound', birth=deepcopy(value)))
            except BaseException:
                self.poisoned = True
                raise
            self.births[key] = deepcopy(value)
        return deepcopy(value)

    def quiescent(self):
        """Do not consume input or call the recorder inside a caller transaction.

        A pending event requires an explicit drain outside that transaction.
        Loss or a bad socket still poisons this original subscription.
        """
        try:
            self._check()
            try:
                data, ancillary, flags, sender = self.socket.recvmsg(65536, 0, socket.MSG_PEEK)
            except BlockingIOError as error:
                require(error.errno in (errno.EAGAIN, errno.EWOULDBLOCK), 'unknown netlink peek refusal')
                self._check()
                return
            require(not ancillary, 'unexpected netlink control data')
            decode(data, sender, flags)
            self._check()
        except BaseException:
            self.poisoned = True
            raise
        raise Conflict('pending TAP events require durable drain outside transaction')

    def verify(self, birth, *, pump=True):
        require(type(pump) is bool, 'explicit TAP event consumption mode required')
        if pump:self.drain()
        else:self.quiescent()
        key = (birth.get('name'), birth.get('ifindex'))
        require(key in self.births and self.births[key] == birth, 'original TAP monitor birth missing')
        relevant = self.events[birth['sequence'] - 1:]
        require(all(e['kind'] == NEWLINK and e['name'] == birth['name'] and e['ifindex'] == birth['ifindex']
                    for e in relevant if e['name'] == birth['name'] or e['ifindex'] == birth['ifindex']),
                'original TAP removed, renamed or replaced')
        self._check()
        return dict(birth_sha256=fingerprint(birth), cursor=len(self.events), continuity_verified=True)

    def reobserve_acquired(self, birth, acquisition, *, observe_acquisition):
        """Begin a new interval for an original live QEMU's acquired queue.

        The caller authenticates the historical handoff and link birth from
        its existing journal. A fresh subscription must already be open. The
        original QEMU must still own its complete acquired queue set, twice;
        current kernel configuration remains the caller's separate obligation.
        No historical event continuity or new link creation is asserted.
        """
        require(type(birth) is dict and set(birth) == {
                    'monitor_id','epoch','context','name','ifindex','sequence'}
                and birth['context'] == self.context
                and type(birth['name']) is str and type(birth['ifindex']) is int
                and birth['ifindex'] > 0 and type(birth['sequence']) is int
                and birth['sequence'] > 0 and callable(observe_acquisition),
                'original acquired TAP birth and current queue reader required')
        require(type(acquisition) is dict and acquisition.get('continuity_verified') is True
                and acquisition.get('context_sha256') == fingerprint(self.context)
                and type(acquisition.get('descriptors')) is list
                and any(item.get('name') == birth['name'] for item in acquisition['descriptors']),
                'original acquired TAP queue missing')
        expected = dict(kind='current-original-qemu-queues-v1',
            acquisition_sha256=fingerprint(acquisition),
            process_record_sha256=acquisition['process_record_sha256'],
            context_sha256=fingerprint(self.context),
            descriptors=deepcopy(acquisition['descriptors']),historical_continuity_verified=False)
        key = (birth['name'],birth['ifindex'])
        require(key not in self.reobserved, 'current TAP observation interval already registered')
        self.drain()
        for _ in range(2):
            require(observe_acquisition() == expected, 'current original QEMU queue acquisition differs')
            self.drain()
            self._current_link_events(birth)
        receipt = dict(kind='reobserved-acquired-tap-v1',monitor_id=self.id,epoch=self.epoch,
            context=deepcopy(self.context),name=birth['name'],ifindex=birth['ifindex'],
            original_birth_sha256=fingerprint(birth),acquisition_sha256=fingerprint(acquisition),
            historical_continuity_verified=False)
        try:
            self.record(dict(phase='acquired_link_reobserved',receipt=deepcopy(receipt),
                             original_birth=deepcopy(birth),queues=deepcopy(expected)))
        except BaseException:
            self.poisoned = True
            raise
        self.reobserved[key] = deepcopy(receipt)
        return deepcopy(receipt)

    def _current_link_events(self, link):
        require(all(e['kind'] == NEWLINK and e['name'] == link['name']
                    and e['ifindex'] == link['ifindex'] for e in self.events
                    if e['name'] == link['name'] or e['ifindex'] == link['ifindex']),
                'reobserved acquired TAP removed, renamed or replaced')
        self._check()

    def verify_reobserved(self, receipt, *, pump=True):
        """Qualify only this new interval; never substitute for ``verify``."""
        require(type(pump) is bool and type(receipt) is dict,
                'explicit current TAP observation required')
        if pump:self.drain()
        else:self.quiescent()
        key = (receipt.get('name'),receipt.get('ifindex'))
        require(key in self.reobserved and self.reobserved[key] == receipt,
                'original current TAP interval missing or changed')
        self._current_link_events(receipt)
        return dict(receipt_sha256=fingerprint(receipt),cursor=len(self.events),
                    current_continuity_verified=True,historical_continuity_verified=False)

    def verify_removed_reobserved(self, receipt, *, pump=True):
        """Observe planned removal in the retained new interval only."""
        require(type(pump) is bool and type(receipt) is dict,'explicit current TAP removal observation required')
        if pump:self.drain()
        else:self.quiescent()
        key=(receipt.get('name'),receipt.get('ifindex'))
        require(key in self.reobserved and self.reobserved[key]==receipt,
                'original current TAP interval missing or changed')
        relevant=[(index+1,event) for index,event in enumerate(self.events)
                  if event['name']==receipt['name'] or event['ifindex']==receipt['ifindex']]
        require(relevant and relevant[-1][1]['kind']==DELLINK
                and all(event['name']==receipt['name'] and event['ifindex']==receipt['ifindex']
                        and event['kind']==(DELLINK if index==relevant[-1][0] else NEWLINK)
                        for index,event in relevant),
                'reobserved TAP removal missing or followed by replacement')
        self._check()
        return dict(birth_sha256=fingerprint(receipt),removal_sequence=relevant[-1][0],
                    original_removal_verified=True,historical_continuity_verified=False)

    def verify_removed(self, birth, *, pump=True):
        """Observe planned final deletion; never authorize deletion itself."""
        require(type(pump) is bool, 'explicit TAP event consumption mode required')
        if pump:self.drain()
        else:self.quiescent()
        key = (birth.get('name'),birth.get('ifindex'))
        require(key in self.births and self.births[key] == birth, 'original TAP monitor birth missing')
        relevant = [(n + 1,e) for n,e in enumerate(self.events) if n + 1 >= birth['sequence']
                    and (e['name'] == birth['name'] or e['ifindex'] == birth['ifindex'])]
        require(relevant and relevant[-1][1]['kind'] == DELLINK
                and all(e['name'] == birth['name'] and e['ifindex'] == birth['ifindex']
                        and e['kind'] == (DELLINK if n == relevant[-1][0] else NEWLINK)
                        for n,e in relevant), 'original final TAP deletion missing, ambiguous or followed by replacement')
        self._check()
        return dict(birth_sha256=fingerprint(birth), removal_sequence=relevant[-1][0], original_removal_verified=True)

    def close(self):
        self.poisoned = True
        if self.socket is not None:
            self.socket.close()
            self.socket = None
