"""OpenWrt shell observation and explicitly tracked serial guest poweroff.

The caller owns the original QEMU/console capability. The readiness probe uses
an already connected root shell; the shutdown driver opens that original
console and sends one fixed command under the existing lifecycle journal.
Neither path retries uncertain input or substitutes a host signal.
"""
import re
import time
import uuid
import ipaddress

from dnlab_runtime.vm_template import fields, require
from dnlab_runtime.vm_shutdown import VMShutdownDriver


def primary_prompt(text):
    return re.search(r'root@[^\s:]+:[^\r\n]*#\s*$',text) is not None


def await_primary_prompt(stream, *, timeout=15, clock=time.monotonic):
    """Activate this serial connection before submitting a shutdown command."""
    require(stream.send(b'\n')==1, 'console activation delivery uncertain')
    output=bytearray();deadline=clock()+timeout
    while clock()<deadline:
        try:block=stream.recv(65536)
        except TimeoutError:continue
        require(type(block) is bytes and block, 'console closed before primary shell prompt')
        output.extend(block)
        require(len(output)<=1024*1024, 'bounded primary shell prompt required')
        if primary_prompt(output.decode(errors='replace').replace('\r','')):return
    require(False, 'primary shell prompt not observed before shutdown')


class OpenWrtSerialShutdown(VMShutdownDriver):
    """One explicit sync/poweroff over the original qualified serial console.

    Inherits durable request, original pidfd and ordinary guest-exit checks.
    A short write or a console failure after delivery stays requested. Recovery
    observes that same guest exit; it never sends another command or signal.
    The policy authorizes the attempt, not a prior shutdown qualification.
    """
    METHOD='openwrt-serial-poweroff'
    REQUEST_ERROR='original OpenWrt serial poweroff delivery did not complete'
    COMMAND=b'\nsync && /sbin/poweroff\n'

    def __init__(self, boot, *, capability, console, record=None):
        require(console.boot is boot and callable(getattr(console,'connect',None)),
                'original OpenWrt console provider required')
        self.console=console
        require(record is None or callable(record), 'shutdown console recorder required')
        self.record = record or (lambda value: None)
        super().__init__(boot,capability=capability)

    def _request_with_witness(self, domain, witness):
        original=self.definitions.read(self.console.operation)
        require(original['birth']['creator_operation_id']==self.console.operation
                and domain.UUIDString()==original['birth']['uuid']
                and domain.name()==original['ack']['name'] and domain.isPersistent()==1,
                'original OpenWrt shutdown console/domain differs')
        with self.console.connect(timeout=.1,exit_witness=witness) as stream:
            await_primary_prompt(stream)
            require(stream.send_final(self.COMMAND)==len(self.COMMAND),self.REQUEST_ERROR)
            # A successful Unix send only queues input. Closing this QEMU
            # chardev immediately can discard the tail before ash consumes
            # it. Retain the same connection until the original pidfd exits;
            # expiry remains requested, with no second command or signal.
            deadline=time.monotonic()+90
            output=bytearray();eof=False;started=time.monotonic()
            try:
                while witness.exited() is None:
                    require(time.monotonic()<deadline, 'original serial shutdown pending; no resend')
                    if eof:
                        time.sleep(.05)
                        continue
                    try:block=stream.recv_after_final(65536)
                    except TimeoutError:continue
                    require(type(block) is bytes, 'shutdown console bytes required')
                    eof=not block
                    output.extend(block)
                    require(len(output)<=1024*1024, 'bounded shutdown console output required')
            finally:
                self.record(dict(phase='shutdown-console',console=output.decode(errors='replace'),
                    raw_hex=bytes(output).hex(),eof=eof,seconds=time.monotonic()-started))
        return 0


def _link_command(link):
    require(type(link) is dict and set(link) in (
            {'mode','mac','address','peer'}, {'mode','mac','address','peer','section'},
            {'mode','mac','address','peer','section','gateway'}), 'explicit OpenWrt native link fields required')
    section = link.get('section', 'dnlabp1')
    require(isinstance(section,str) and re.fullmatch(r'dnlabp[12][ab]?',section),
            'dedicated reference-lab network section required')
    require(link['mode'] in ('configure', 'read', 'ping', 'ping-blocked', 'forwarding',
                            'management-configure', 'management-read',
                            'management-ping', 'management-ping-blocked')
            and isinstance(link['mac'], str) and re.fullmatch(r'02(:[0-9a-f]{2}){5}', link['mac']),
            'explicit native link mode and unicast guest MAC required')
    network = ipaddress.IPv4Interface(link['address'])
    peer = ipaddress.IPv4Address(link['peer'])
    gateway = ipaddress.IPv4Address(link['gateway']) if 'gateway' in link else peer
    require(str(network) == link['address'] and str(peer) == link['peer']
            and ('gateway' not in link or str(gateway)==link['gateway'])
            and gateway in network.network and peer != network.ip and gateway != network.ip
            and network.network.prefixlen == 30
            and network.ip not in (network.network.network_address, network.network.broadcast_address)
            and gateway not in (network.network.network_address, network.network.broadcast_address),
            'usable guest address and local next hop in the same /30 required')
    # Select the actual PCI NIC by MAC, excluding guest bridges with copied MACs.
    select = ("d=; n=0; for p in /sys/class/net/*; do if [ -e \"$p/device\" ] && "
              "[ \"$(cat \"$p/address\")\" = '" + link['mac'] + "' ]; then "
              "d=${p##*/}; n=$((n+1)); fi; done; [ \"$n\" = 1 ]")
    if link['mode'].startswith('management-'):
        require('section' not in link and 'gateway' not in link,
                'fixed original OpenWrt LAN management profile required')
        # Explicit functional qualification of the reference image's OOB
        # eth0/LAN bridge. This is never ordinary infrastructure readiness.
        # Refuse a different guest layout before changing its configuration.
        binding = ("[ \"$d\" = eth0 ] && "
            "[ \"$(uci get network.lan.device)\" = br-lan ] && "
            "[ \"$(uci get network.lan.proto)\" = static ] && "
            "[ -d \"/sys/class/net/br-lan/brif/$d\" ] && "
            "[ \"$(ls -1 /sys/class/net/br-lan/brif | wc -l)\" -eq 1 ] && "
            "[ \"$(uci get firewall.@zone[0].name)\" = lan ] && "
            "[ \"$(uci get firewall.@zone[0].input)\" = ACCEPT ]")
        configured = ("[ \"$(uci get network.lan.ipaddr)\" = '" + str(network.ip)
            + "' ] && [ \"$(uci get network.lan.netmask)\" = 255.255.255.252 ]")
        if link['mode'] == 'management-configure':
            action = (binding + " && uci set network.lan.ipaddr='" + str(network.ip)
                + "' && uci set network.lan.netmask='255.255.255.252' && "
                  "uci commit network && sync && /etc/init.d/network reload")
        elif link['mode'] == 'management-read':
            action = binding + ' && ' + configured
        else:
            ping = "ping -I br-lan -c 3 -W 2 '" + str(peer) + "'"
            if link['mode'] == 'management-ping-blocked':
                ping = '{ ' + ping + '; r=$?; [ "$r" = 1 ]; }'
            action = binding + ' && ' + configured + ' && ' + ping
    elif link['mode'] == 'configure':
        action = ("! uci -q get network.dnlabp1 >/dev/null && "
            "[ \"$(uci get firewall.@zone[0].name)\" = lan ] && "
            "[ \"$(uci get firewall.@zone[0].input)\" = ACCEPT ] && "
            "uci set network.dnlabp1=interface && uci set network.dnlabp1.device=\"$d\" && "
            "uci set network.dnlabp1.proto=static && uci set network.dnlabp1.ipaddr='" + str(network.ip)
            + "' && uci set network.dnlabp1.netmask='255.255.255.252' && "
            "uci add_list firewall.@zone[0].network=dnlabp1 && uci commit network && "
            "uci commit firewall && sync && ifup dnlabp1 && /etc/init.d/firewall reload")
        if 'gateway' in link:
            action=action.replace('uci commit network',
                "uci set network.dnlabp1.gateway='"+str(gateway)+"' && uci commit network",1)
    elif link['mode'] == 'read':
        action = ("[ \"$(uci get network.dnlabp1.device)\" = \"$d\" ] && "
            "[ \"$(uci get network.dnlabp1.proto)\" = static ] && "
            "[ \"$(uci get network.dnlabp1.ipaddr)\" = '" + str(network.ip) + "' ] && "
            "[ \"$(uci get network.dnlabp1.netmask)\" = 255.255.255.252 ]")
        if 'gateway' in link:
            action += " && [ \"$(uci get network.dnlabp1.gateway)\" = '"+str(gateway)+"' ]"
    elif link['mode'] == 'forwarding':
        action=("[ \"$(cat /proc/sys/net/ipv4/ip_forward)\" = 1 ] && "
                "[ \"$(uci get firewall.@zone[0].name)\" = lan ] && "
                "[ \"$(uci get firewall.@zone[0].forward)\" = ACCEPT ]")
    else:
        action = "ping -I \"$d\" -c 3 -W 2 '" + str(peer) + "'"
        if link['mode']=='ping-blocked':action += '; r=$?; [ "$r" = 1 ]'
    action=action.replace('dnlabp1',section)
    return ("; { " + select + " && { " + action
            + "; } && printf '%s\\n' \"$d\" '__DNLAB_LINK_OK__'; } || "
              "printf '%s\\n' '__DNLAB_LINK_FAILED__'\n").encode()


def observe_shell(stream, nonce, *, record, timeout=120, clock=time.monotonic,
                  persistence=None, native_link=None):
    require(isinstance(nonce, str) and re.fullmatch('[0-9a-f]{32}', nonce)
            and callable(record) and callable(clock)
            and type(timeout) in (int, float) and 0 < timeout <= 120,
            'explicit OpenWrt probe nonce, recorder and bounded deadline required')
    marker = '__DNLAB_VM_' + nonce + '__'
    # Neither this command nor its terminal echo contains the complete marker.
    command = ("printf '%s%s\\n' '__DNLAB_VM_' '" + nonce
               + "__'; uname -r; cat /proc/sys/kernel/random/boot_id\n").encode()
    require(persistence is None or native_link is None, 'separate persistence and native link transactions required')
    if native_link is not None:
        command = command[:-1] + _link_command(native_link)
        # OpenWrt ash truncates long edited serial lines (observed at 512
        # bytes). Parse the entire compound before emitting the response
        # marker; short physical lines also keep continuation echoes outside
        # the framed result. This is one delivery, never an input retry.
        command = b'{ ' + command.rstrip(b'\n') + b'; }\n'
        command = command.replace(b'; ', b';\n').replace(b' && ', b' &&\n').replace(b' || ', b' ||\n')
        require(len(command) <= 1600 and all(len(line) <= 240 for line in command.splitlines()),
                'bounded native link shell lines required')
    persistent = None
    if persistence is not None:
        fields(persistence, ('mode', 'nonce'), 'explicit OpenWrt persistence probe')
        require(persistence['mode'] in ('write', 'read')
                and isinstance(persistence['nonce'], str)
                and re.fullmatch('[0-9a-f]{32}', persistence['nonce']),
                'original persistence nonce and explicit write/read mode required')
        persistent = dict(persistence, path='/root/.dnlab-p0-' + persistence['nonce'])
        read = "cat '" + persistent['path'] + "'"
        if persistent['mode'] == 'write':
            # Never overwrite an existing guest file or repeat an uncertain
            # write. sync must finish before the nonce is reported back.
            read = ("(set -C; printf '%s\\n' '" + persistent['nonce'] + "' > '"
                    + persistent['path'] + "') && sync && " + read)
        command = command[:-1] + ("; { " + read
            + "; } || printf '%s\\n' '__DNLAB_PERSIST_FAILED__'\n").encode()
    output = bytearray()
    started = clock()
    deadline = started + timeout
    last = started
    sent = False
    invitation_answered = False
    idle_polls = 0
    response_start = None
    prepared = dict(phase='prepared', nonce=nonce, command=command.decode(), timeout=timeout)
    if persistent is not None:prepared['persistence'] = persistent
    if native_link is not None:prepared['native_link'] = dict(native_link)
    record(prepared)
    try:
        require(stream.send(b'\n') == 1, 'initial console input delivery uncertain; no resend')
        while True:
            now = clock()
            require(last <= now < deadline, 'OpenWrt shell probe deadline exceeded or clock changed')
            last = now
            # The caller selects a short socket polling interval. Inactivity
            # is bounded by this overall deadline, with no activation/command
            # resend and no replacement connection.
            try:block = stream.recv(65536)
            except TimeoutError:
                idle_polls += 1
                continue
            require(type(block) is bytes and block, 'original OpenWrt console closed')
            output.extend(block)
            require(len(output) <= 1024 * 1024, 'OpenWrt console output exceeds bound')
            text = output.decode('utf-8', errors='replace').replace('\r', '')
            if (not sent and not invitation_answered and not primary_prompt(text)
                    and 'Please press Enter to activate this console' in text):
                # With a fast native boot, the initial newline can precede
                # init's serial console. Answer its explicit invitation once;
                # never retry the guest command or blindly repeat activation.
                record(dict(phase='activation_invitation_observed', nonce=nonce))
                invitation_answered = True
                require(stream.send(b'\n') == 1, 'invited console activation delivery uncertain; no resend')
            if not sent and primary_prompt(text):
                record(dict(phase='command_requested', nonce=nonce))
                response_start = len(output)
                # A short send is an uncertain result, never a replay request.
                require(stream.send(command) == len(command), 'guest command delivery uncertain; no resend')
                sent = True
            if sent:
                # A partial final line is not a malformed guest response.
                response = output[response_start:].decode('utf-8', errors='replace').replace('\r', '')
                # The observed 8021q notice can split the boot UUID itself,
                # not just appear between complete lines. Remove that exact
                # kernel notice and its newline before framing; retain the
                # unmodified serial transcript in the observation record.
                response = re.sub(r'\[\s*[0-9]+\.[0-9]+\] 8021q: adding VLAN 0 to HW filter on device '
                                  r'[A-Za-z0-9_.:-]+\n', '', response)
                # printk may appear between uname, boot ID and nonce. Keep the
                # raw transcript, but exclude only recognizable kernel log lines
                # from the framed response. Unknown/malformed values still fail.
                lines = [line for line in response.split('\n')[:-1]
                         if re.fullmatch(r'\[\s*[0-9]+\.[0-9]+\] .*',line) is None]
                matches = [index for index, line in enumerate(lines) if line == marker]
                require(len(matches) <= 1, 'ambiguous OpenWrt probe response')
                required = 2 if persistent is None else 3
                if matches and len(lines) > matches[0] + required:
                    kernel, boot = lines[matches[0]+1:matches[0]+3]
                    require(re.fullmatch(r'[0-9]+\.[0-9]+[^\s\x00]*', kernel)
                            and str(uuid.UUID(boot)) == boot, 'OpenWrt kernel/boot response differs')
                    require(last <= clock() < deadline, 'OpenWrt probe expired during response')
                    result = dict(nonce=nonce, kernel_release=kernel, guest_boot_id=boot,
                                  guest_shell_verified=True, guest_shutdown_verified=False)
                    if persistent is not None:
                        require(lines[matches[0]+3] == persistent['nonce'],
                                'OpenWrt persistent guest nonce missing or changed')
                        # The lifecycle caller must additionally prove same
                        # disk/domain and a new boot before claiming survival
                        # across stop/start. This is one shell observation.
                        result['persistence'] = dict(persistent, verified=True)
                    # Do not close a serial transaction while its command is
                    # still producing output or the shell is at continuation >.
                    if not primary_prompt(response):continue
                    if native_link is not None:
                        payload = lines[matches[0]+3:]
                        require('__DNLAB_LINK_FAILED__' not in payload
                                and payload.count('__DNLAB_LINK_OK__') == 1,
                                'OpenWrt native link command failed; inspect serial transcript')
                        index = payload.index('__DNLAB_LINK_OK__')
                        require(index > 0 and re.fullmatch(r'eth[0-9]+', payload[index-1]),
                                'original guest PCI network interface required')
                        result['native_link'] = dict(native_link, device=payload[index-1], verified=True)
                    record(dict(phase='observed', result=result, console=text,
                                raw_hex=bytes(output).hex(), temporary_read_timeouts=idle_polls))
                    return result
    except BaseException as error:
        try:
            record(dict(phase='failed', nonce=nonce, command_sent=sent,
                        error_type=type(error).__name__, error=str(error),
                        console=bytes(output).decode('utf-8', errors='replace'),
                        raw_hex=bytes(output).hex(), temporary_read_timeouts=idle_polls))
        except BaseException as recording_error:
            error.add_note('console diagnostic persistence failed: ' + str(recording_error))
        raise
