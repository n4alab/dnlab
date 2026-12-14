"""Small native NX-OS serial probe; the caller owns the VMConsole capability.

No connection, guest recreation or input retry is performed here. Reuse the
existing command/prompt reader after the documented first-boot setup dialogue.
"""
import re
import time

from vios_port_mapping import _PROMPT, serial_command, safe_console_text


def bootstrap_console(stream, *, password, record, timeout=900, clock=time.monotonic,
                      allow_login=False):
    """Initialize an account, or log in with credentials qualified by the caller.

    A generated first-boot password is not an existing login credential until
    the setup dialogue has accepted its entry and confirmation. A later boot
    may explicitly reuse the password established by that original setup.
    """
    if (not isinstance(password,str) or not 8<=len(password)<=128
            or any(ord(c)<32 or ord(c)>126 for c in password)
            or not callable(record) or not 0<timeout<=900 or type(allow_login) is not bool):
        raise ValueError('bounded NX-OS setup and transcript recorder required')
    started=clock();raw=bytearray();segment='';sent=[];handled=set()
    patterns=[
        # POAP also copies the question into timestamped syslog messages.
        # Only a question starting its own serial line is interactive.
        ('poap',r'(?:^|\n)[ \t]*Abort[^\n]*Provisioning[^\n]*normal setup[^\n]*:',b'yes\r'),
        ('poap-options',r'(?:^|\n)[ \t]*Abort[^\n]*Provisioning[\s\S]*?\(yes/skip/no\)\[no\]:',b'yes\r'),
        ('strength',r'secure password standard[^\n]*:',b'y\r'),
        ('admin',r'Enter the password for ["\']admin["\']\s*:',password.encode()+b'\r'),
        ('confirm',r'Confirm the password for ["\']admin["\']\s*:',password.encode()+b'\r'),
        ('dialog',r'basic configuration dialog[^\n]*:',b'no\r'),
        # A syslog line may immediately follow the un-terminated login prompt.
        ('login',r'(?:^|\n)[ \t]*(?:[A-Za-z0-9_.-]+[ \t]+)?login:[ \t]*',b'admin\r'),
        ('authentication',r'(?:^|\n)Password:\s*$',password.encode()+b'\r'),
    ]
    def send(action,packet):
        if stream.send(packet)!=len(packet):
            raise RuntimeError('NX-OS setup delivery uncertain; no resend')
        sent.append(dict(action=action,sensitive=True) if action in ('admin','confirm','authentication')
                    else dict(action=action,bytes=len(packet)))
    try:
        send('initial-return',b'\r')
        while clock()-started<timeout:
            try:part=stream.recv(65536)
            except TimeoutError:continue
            if not isinstance(part,bytes) or not part:raise RuntimeError('NX-OS serial closed before readiness')
            raw.extend(part)
            if len(raw)>2*1024*1024:raise RuntimeError('NX-OS bootstrap output exceeds bound')
            segment+=part.decode(errors='replace').replace('\r','')
            # The observed boot loader prints "loader >" with terminal
            # padding/backspaces. It needs an explicit boot action, not a
            # readiness timeout or an inferred filename sent by this probe.
            if re.search(r'(?:^|\n)[ \t]*loader[ \t]+>',segment,re.I):
                raise RuntimeError('NX-OS loader prompt requires explicit boot; NOS is not ready')
            if re.search(r'(?:Login incorrect|Authentication failed|Passwords did not match)',segment,re.I):
                raise RuntimeError('NX-OS setup credentials rejected; no retry')
            for action,pattern,packet in patterns:
                match=re.search(pattern,segment,re.I)
                if match is None:continue
                if action in handled or action.startswith('poap') and handled.intersection({'poap','poap-options'}):
                    raise RuntimeError('NX-OS setup prompt repeated; no resend')
                if action=='login' and not (allow_login or {'admin','confirm'} <= handled):
                    raise RuntimeError('NX-OS login needs previously configured credentials; no guess')
                if action=='authentication' and 'login' not in handled:
                    raise RuntimeError('NX-OS authentication without original login')
                handled.add(action);send(action,packet);segment=segment[match.end():]
            if _PROMPT.search(segment):return segment
        raise RuntimeError('NX-OS readiness prompt timed out')
    finally:
        safe=safe_console_text(raw.decode(errors='replace'),secrets=(password,))
        record(dict(raw_hex=safe.encode().hex(),response=safe,sent=sent,seconds=clock()-started))


def interface_macs(output):
    """Read NX-OS interface/BIA display, without inferring a port from order."""
    result={};current=None
    for line in output.splitlines():
        header=re.match(r'^(mgmt0|Ethernet\d+/\d+)\s+is\b',line.strip())
        if header:current=header[1]
        elif current:
            match=re.search(r'\baddress(?:\s+is|:)\s*([0-9a-fA-F.:]+)',line)
            if match:
                value=match[1].replace('.','').replace(':','').lower()
                if not re.fullmatch('[0-9a-f]{12}',value) or current in result:
                    raise RuntimeError('NX-OS interface MAC invalid or duplicated')
                result[current]=':'.join(value[i:i+2] for i in range(0,12,2));current=None
    if not result or len(set(result.values()))!=len(result):
        raise RuntimeError('NX-OS interface MAC inventory absent or repeated')
    return result


def vnic_macs(mapped, info):
    """Read hypervisor NIC identities from the Nexus platform vNIC tables.

    Front-panel addresses in show interface can be shared logical addresses;
    they are not the vNIC MACs. Require the complete mapped data-port set and
    its separate management NIC, as reported by the two platform commands.
    """
    mac_pattern = r'(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2}'
    def mac(value):
        value = value.replace('.', '').replace(':', '').lower()
        return ':'.join(value[index:index+2] for index in range(0, 12, 2))
    result = {}
    for line in mapped.replace('\r', '').splitlines():
        if not line.lstrip().lower().startswith('ethernet'):continue
        row = re.fullmatch(r'[ \t]*Ethernet([1-9][0-9]*)/([1-9][0-9]*)[ \t]+('
                          + mac_pattern + r')[ \t]+(phyEth[0-9]+-[0-9]+)[ \t]*', line, re.I)
        if row is None:raise RuntimeError('NX-OS vNIC mapping row invalid')
        name = 'Ethernet' + row[1] + '/' + row[2]
        if name in result or row[4].lower() != ('phyEth'+row[1]+'-'+row[2]).lower():
            raise RuntimeError('NX-OS vNIC mapping repeated or internal port differs')
        result[name] = mac(row[3])
    text = info.replace('\r', '')
    schemes = re.findall(r'^[ \t]*VNIC Scheme:[ \t]*(Sequential|Mac-Encoded)[ \t]*$', text, re.M | re.I)
    management = re.findall(r'^[ \t]*mgmt0 interface:[ \t]*eth[0-9]+[ \t]+\(('
                            + mac_pattern + r')\)[ \t]*$', text, re.M | re.I)
    counts = {}
    for name in ('passed', 'mapped', 'unmapped'):
        values = re.findall(r'^[ \t]*VNICs '+name+r':[ \t]*([0-9]+)[ \t]*$', text, re.M | re.I)
        if len(values) != 1:raise RuntimeError('NX-OS vNIC count missing or repeated')
        counts[name] = int(values[0])
    if (not result or len(schemes) != 1 or len(management) != 1
            or counts['unmapped'] != 0 or counts['passed'] != counts['mapped']
            or counts['mapped'] != len(result)):
        raise RuntimeError('NX-OS vNIC inventory incomplete or inconsistent')
    result['mgmt0'] = mac(management[0])
    if len(set(result.values())) != len(result):
        raise RuntimeError('NX-OS vNIC MAC repeated')
    return result
