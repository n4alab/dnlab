"""Read-only qualification of vIOS guest names against QEMU NIC MACs."""
import json
import re
import time


_NXOS_LOG = (r'20\d{2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) '
             r'\d{1,2} \d{2}:\d{2}:\d{2} [A-Za-z0-9_.-]+ '
             r'%\$ VDC-\d+ %\$ %[A-Z0-9_-]+:')
_PROMPT = re.compile(r'^[A-Za-z0-9_.-]+(?:\([A-Za-z0-9_.-]+\))?[>#][ \t]*(?=$|'+_NXOS_LOG+r')', re.MULTILINE)


def safe_console_text(text, *, secrets=()):
    """Remove known credentials and NOS credential lines before recording."""
    for secret in secrets:
        if secret:text=text.replace(secret,'[REDACTED]')
    # Config output can expose password hashes even when login disables echo.
    pattern=r'(?im)^(\s*(?:(?:username\s+\S+[^\r\n]*?\s+|enable\s+)(?:password|secret)|(?:snmp-server\s+(?:community|user)|tacacs-server\s+key|radius-server\s+key)|(?:password|secret))\b)[^\r\n]*'
    return re.sub(pattern,lambda match:match[1]+' [REDACTED]',text)


def bootstrap_console(stream, *, record, timeout=270, clock=time.monotonic):
    """Answer the IOS setup prompts once, retaining coalesced boot output.

    Serial reads are arbitrary chunks: asynchronous logs may follow a request
    in the same read. A RETURN request therefore need not end the chunk.
    """
    if not callable(record) or not 0 < timeout <= 900:
        raise ValueError('bounded IOS bootstrap and transcript recorder required')
    raw=bytearray();segment=bytearray();sent=[];handled=set();started=clock()
    def send(packet):
        if stream.send(packet)!=len(packet):
            raise RuntimeError('IOS bootstrap delivery uncertain; no resend')
        sent.append(packet.hex())
    try:
        send(b'\r')
        while clock()-started<timeout:
            try:part=stream.recv(65536)
            except TimeoutError:continue
            if not isinstance(part,bytes) or not part:
                raise RuntimeError('IOS serial closed before bootstrap prompt')
            raw.extend(part);segment.extend(part)
            if len(raw)>1024*1024:raise RuntimeError('IOS bootstrap output exceeds bound')
            text=segment.decode(errors='replace').replace('\r','')
            dialog=re.search(r'Would you like to enter the initial configuration dialog\? \[yes/no\]:',text)
            if dialog and 'dialog' not in handled:
                handled.add('dialog');send(b'no\r')
                text=text[dialog.end():]
            ready=re.search(r'(?:^|\n)Press RETURN to get started[!.]',text)
            if ready and 'return' not in handled:
                handled.add('return');send(b'\r')
            if _PROMPT.search(text):return text
        raise RuntimeError('IOS bootstrap prompt timed out')
    finally:
        record(dict(raw_hex=bytes(raw).hex(),response=raw.decode(errors='replace'),
                    sent_hex=sent,seconds=clock()-started))


def serial_command(stream, command, *, record, timeout=30, clock=time.monotonic):
    """One IOS command on an already qualified native VM serial connection.

    The VMConsole caller retains ownership and peer checks. No TCP connection,
    reconnect or input retry is performed here. Preserve partial raw output on
    all failures, as for the existing interface queries.
    """
    if (not isinstance(command,str) or len(command)>240 or any(c in command for c in '\r\n\0')
            or not callable(record) or not 0<timeout<=300):
        raise ValueError('bounded single IOS command and transcript recorder required')
    packet=command.encode()+b'\r';output=bytearray();started=clock()
    try:
        if stream.send(packet)!=len(packet):raise RuntimeError('IOS input delivery uncertain; no resend')
        while clock()-started<timeout:
            try:part=stream.recv(65536)
            except TimeoutError:continue
            if not isinstance(part,bytes) or not part:raise RuntimeError('IOS serial closed before prompt')
            output.extend(part)
            if len(output)>1024*1024:raise RuntimeError('IOS serial output exceeds bound')
            text=output.decode(errors='replace').replace('\r','')
            prompts=list(_PROMPT.finditer(text))
            # Logs may follow a completed prompt in the same read. A prompt
            # buffered before this command's echo is not its completion.
            echo=text.find(command) if command else -1
            if prompts and (not command or echo>=0 and prompts[-1].start()>=echo+len(command)):
                if re.search(r'(?:^|\n)%\s*(?:Invalid|Incomplete|Ambiguous|Bad|Error)\b',text):
                    raise RuntimeError('IOS rejected console command')
                return safe_console_text(text)
        raise RuntimeError('IOS serial prompt timed out')
    finally:
        safe=safe_console_text(output.decode(errors='replace'))
        record(dict(command=safe_console_text(command),response=safe,raw_hex=safe.encode().hex(),
                    seconds=clock()-started))


def collect_interface_macs(console, root, warm_ports, timeout=20):
    """Checkpoint each bounded query, including partial output on failure."""
    observed = {}
    records = []
    path = root / 'interface-mac-queries.json'
    def save():
        path.touch(mode=0o600, exist_ok=True)
        path.write_text(json.dumps(records, indent=2) + '\n')
        path.chmod(0o600)
    for index in range(warm_ports + 1):
        interface = f'GigabitEthernet0/{index}'
        command = 'show interfaces ' + interface
        record = {'command': command, 'status': 'pending', 'response': ''}
        records.append(record)
        save()
        try:
            response = console.send(command, timeout=timeout)
            record['response'] = response
            macs = interface_macs(response)
            if set(macs) != {interface}:
                raise RuntimeError('vIOS query returned an unexpected interface: ' + interface)
            observed.update(macs)
            record['status'] = 'passed'
            save()
        except Exception as exc:
            if not record['response'] and getattr(console, 'last_command', None) == command:
                record['response'] = getattr(console, 'last_response', '')
            record.update(status='failed', error_type=type(exc).__name__, error=str(exc))
            save()
            raise
    return observed


def interface_macs(output):
    result = {}
    current = None
    for line in output.splitlines():
        header = re.match(r'^(GigabitEthernet\d+/\d+)\s+is\b', line.strip())
        if header:
            current = header[1]
        elif current:
            match = re.search(r'\baddress is\s+([0-9a-fA-F.:]+)', line)
            if match:
                compact = match[1].replace('.', '').replace(':', '').lower()
                if not re.fullmatch(r'[0-9a-f]{12}', compact) or current in result:
                    raise RuntimeError('vIOS interface MAC is invalid or ambiguous')
                result[current] = ':'.join(compact[i:i+2] for i in range(0, 12, 2))
                current = None
    if not result or len(set(result.values())) != len(result):
        raise RuntimeError('vIOS interface MAC inventory is absent or duplicated')
    return result


def match_slots(guest, observed, warm_ports, management_slot=0):
    if type(management_slot) is not int or not 0 <= management_slot <= warm_ports:
        raise RuntimeError('vIOS management slot is outside the candidate profile')
    if len(guest) != 1:
        raise RuntimeError('vIOS port mapping requires a single QEMU VM')
    nics = {}
    for description in guest[0]['nics']:
        values = dict(part.split('=', 1) for part in description.split(',') if '=' in part)
        backend, mac = values.get('netdev'), values.get('mac')
        if backend in nics or not backend or not mac:
            raise RuntimeError('QEMU port MAC inventory is incomplete or duplicated')
        nics[backend] = mac.lower()
    expected = {f'GigabitEthernet0/{index}' for index in range(warm_ports + 1)}
    if set(observed) != expected or set(nics) != {f'p{index:02d}' for index in range(warm_ports + 1)}:
        raise RuntimeError('vIOS guest port inventory differs from the candidate slot profile')
    rows = []
    for index in range(warm_ports + 1):
        interface, backend = f'GigabitEthernet0/{index}', f'p{index:02d}'
        if observed[interface] != nics[backend]:
            raise RuntimeError('vIOS guest MAC does not match the expected QEMU slot: ' + interface)
        rows.append({'guest_iface': interface, 'qemu_backend': backend, 'linux_iface': 'mgmt0' if index == management_slot else f'eth{index}', 'mac': observed[interface]})
    return rows
