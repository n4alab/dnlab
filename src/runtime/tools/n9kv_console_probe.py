"""Small native NX-OS serial probe; the caller owns the VMConsole capability.

No connection, guest recreation or input retry is performed here. Reuse the
existing command/prompt reader after the documented first-boot setup dialogue.
"""
import hashlib
import re
import time

from vios_port_mapping import _PROMPT, serial_command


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
        sent.append(dict(action=action,bytes=len(packet),sha256=hashlib.sha256(packet).hexdigest()))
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
        record(dict(raw_hex=bytes(raw).hex(),response=raw.decode(errors='replace'),
                    sent=sent,seconds=clock()-started))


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
