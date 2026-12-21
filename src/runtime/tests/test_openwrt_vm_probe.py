"""Serial bytes only; no socket, subprocess, VM or host files are opened."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from openwrt_vm_probe import observe_shell
from dnlab_runtime.vm_template import TemplateError

NONCE = 'a' * 32
BOOT = '12345678-1234-4234-8234-123456789abc'


@pytest.mark.parametrize('mode',['management-configure','management-read',
                                 'management-ping','management-ping-blocked'])
def test_management_probe_uses_original_oob_lan_and_bounded_shell(mode):
    import subprocess
    link=dict(mode=mode,mac='02:00:00:00:00:01',address='198.18.170.1/30',peer='198.18.170.2')
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT+
         '\neth0\n__DNLAB_LINK_OK__\nroot@OpenWrt:/# ').encode()])
    result=observe_shell(serial,NONCE,record=lambda value:None,native_link=link)
    assert result['native_link']==dict(link,device='eth0',verified=True)
    command=serial.sent[-1]
    assert b'/sys/class/net/br-lan/brif/$d' in command and b'"$d" = eth0' in command
    assert b'network.dnlabp1' not in command and b'firewall.@zone[0].input' in command
    assert all(len(line)<=240 for line in command.splitlines()) and len(command)<=1600
    if mode=='management-configure':
        assert b'uci set network.lan.ipaddr=' in command and b'/etc/init.d/network reload' in command
    else:
        assert b'uci set ' not in command and b'network.lan.netmask' in command
    if mode.endswith('blocked'):assert b'[ "$r" = 1 ]' in command
    if 'ping' in mode:assert b'ping -I br-lan -c 3 -W 2' in command
    parsed=subprocess.run(['/bin/sh','-n'],input=command,capture_output=True,timeout=2)
    assert parsed.returncode==0,parsed.stderr.decode()


@pytest.mark.parametrize('mode',['management-configure','management-read',
                                 'management-ping','management-ping-blocked'])
@pytest.mark.parametrize('extra',[{'section':'dnlabp1'},{'gateway':'198.18.170.2'}])
def test_management_probe_refuses_overridden_layout_before_console_input(mode,extra):
    serial=Serial([])
    link=dict(mode=mode,mac='02:00:00:00:00:01',address='198.18.170.1/30',peer='198.18.170.2',**extra)
    message=('fixed original OpenWrt LAN management profile' if 'section' in extra
             else 'explicit OpenWrt native link fields required')
    with pytest.raises(TemplateError,match=message):
        observe_shell(serial,NONCE,record=lambda value:None,native_link=link)
    assert serial.sent==[]


class Serial:
    def __init__(self, blocks, *, short=False):
        self.blocks, self.sent, self.short = list(blocks), [], short

    def send(self, value):
        self.sent.append(value)
        return len(value) - 1 if self.short and len(value) > 1 else len(value)

    def recv(self, size):
        assert size == 65536
        value = self.blocks.pop(0) if self.blocks else b''
        if isinstance(value, BaseException):
            raise value
        return value


def test_shell_output_proves_nonce_kernel_and_boot_id_across_chunks():
    serial = Serial([b'OpenWrt\r\nroot@OpenWrt:/# ',
        b'__DNLAB_VM_' + NONCE.encode(),
        ('__\r\n6.12.1\r\n' + BOOT + '\r\nroot@OpenWrt:/# ').encode()])
    records = []
    proof = observe_shell(serial, NONCE, record=records.append)
    assert proof['guest_shell_verified'] and proof['guest_boot_id'] == BOOT
    assert proof['guest_shutdown_verified'] is False
    assert len(serial.sent) == 2 and serial.sent[0] == b'\n'
    assert ('__DNLAB_VM_' + NONCE + '__').encode() not in serial.sent[1]
    assert [row['phase'] for row in records] == ['prepared', 'command_requested', 'observed']


def test_terminal_echo_alone_cannot_certify_the_guest():
    command = ("printf '%s%s\\n' '__DNLAB_VM_' '" + NONCE
               + "__'; uname -r; cat /proc/sys/kernel/random/boot_id\n").encode()
    serial = Serial([b'root@OpenWrt:/# ', command])
    records = []
    with pytest.raises(TemplateError, match='console closed'):
        observe_shell(serial, NONCE, record=records.append)
    assert len(serial.sent) == 2 and records[-1]['phase'] == 'failed'


def test_early_activation_answers_only_the_explicit_guest_invitation_once():
    serial=Serial([b'Booting Linux...\r\nPlease press Enter to activate ',
        b'this console.\r\n',TimeoutError('idle'),b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.1\n'+BOOT+'\nroot@OpenWrt:/# ').encode()])
    records=[]
    assert observe_shell(serial,NONCE,record=records.append)['guest_shell_verified']
    assert serial.sent[:2]==[b'\n',b'\n'] and len(serial.sent)==3
    assert sum(row['phase']=='activation_invitation_observed' for row in records)==1
    assert sum(row['phase']=='command_requested' for row in records)==1


def test_boot_output_without_activation_invitation_does_not_repeat_input():
    serial=Serial([b'Booting Linux...\r\n',TimeoutError('idle'),b''])
    with pytest.raises(TemplateError,match='console closed'):
        observe_shell(serial,NONCE,record=lambda value:None)
    assert serial.sent==[b'\n']


def test_partial_boot_id_waits_for_the_rest_of_the_same_response():
    serial = Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_' + NONCE + '__\n6.12.1\n' + BOOT[:16]).encode(),
        (BOOT[16:] + '\nroot@OpenWrt:/# ').encode()])
    assert observe_shell(serial, NONCE, record=lambda row: None)['guest_boot_id'] == BOOT
    assert len(serial.sent) == 2


def test_short_command_delivery_is_never_retried():
    serial = Serial([b'root@OpenWrt:/# '], short=True)
    with pytest.raises(TemplateError, match='uncertain; no resend'):
        observe_shell(serial, NONCE, record=lambda row: None)
    assert len(serial.sent) == 2


def test_expired_deadline_stops_before_guest_command():
    serial = Serial([b'root@OpenWrt:/# '])
    times = iter([0, 2])
    with pytest.raises(TemplateError, match='deadline'):
        observe_shell(serial, NONCE, record=lambda row: None, timeout=1, clock=lambda: next(times))
    assert serial.sent == [b'\n']


def test_real_openwrt_prompt_and_wrapped_echo_survive_seven_idle_polls():
    # Actual OpenWrt console: CRLF prompt, CR CR LF visual wrapping, and
    # seven idle socket polls before activation; no command is resent.
    serial = Serial([*[TimeoutError('no serial data') for _ in range(7)],
        b'\r\nroot@OpenWrt:~# ',
        b"printf '%s%s\\n' '__DNLAB_VM_'\r\r\n 'echo only'; uname -r\r\n",
        ('__DNLAB_VM_' + NONCE + '__\r\n6.12.74\r\n' + BOOT + '\r\nroot@OpenWrt:~# ').encode()])
    records = []
    result = observe_shell(serial, NONCE, record=records.append)
    assert result['guest_boot_id'] == BOOT and len(serial.sent) == 2
    assert serial.sent[0] == b'\n' and not serial.blocks
    assert '\r\r\n' not in records[-1]['console']
    assert b'\r\r\n' in bytes.fromhex(records[-1]['raw_hex'])
    assert records[-1]['temporary_read_timeouts'] == 7


def test_repeated_idle_polls_expire_only_at_overall_deadline():
    serial = Serial([TimeoutError('idle'), TimeoutError('idle')])
    times = iter([0, .2, .7, 1.1])
    records = []
    with pytest.raises(TemplateError, match='deadline'):
        observe_shell(serial, NONCE, record=records.append, timeout=1, clock=lambda:next(times))
    assert serial.sent == [b'\n'] and not serial.blocks
    assert records[-1]['phase'] == 'failed'


def test_actual_socket_failure_is_not_an_idle_poll():
    serial = Serial([ConnectionResetError('connection reset'), b'root@OpenWrt:~# '])
    with pytest.raises(ConnectionResetError):observe_shell(serial, NONCE, record=lambda value:None)
    assert serial.sent == [b'\n'] and len(serial.blocks) == 1


@pytest.mark.parametrize('response', ['6.12.1\nnot-a-boot-id\n', 'not-a-kernel\n' + BOOT + '\n'])
def test_malformed_guest_response_is_rejected(response):
    serial = Serial([b'root@OpenWrt:/# ', ('__DNLAB_VM_' + NONCE + '__\n' + response).encode()])
    with pytest.raises((TemplateError, ValueError)):
        observe_shell(serial, NONCE, record=lambda row: None)
    assert len(serial.sent) == 2


@pytest.mark.parametrize('mode', ['write', 'read'])
def test_persistent_nonce_is_observed_after_guest_boot_response(mode):
    disk_nonce = 'b' * 32
    serial = Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_' + NONCE + '__\n6.12.1\n' + BOOT + '\n' + disk_nonce[:9]).encode(),
        (disk_nonce[9:] + '\nroot@OpenWrt:/# ').encode()])
    records = []
    proof = observe_shell(serial, NONCE, record=records.append,
                          persistence=dict(mode=mode, nonce=disk_nonce))
    assert proof['persistence'] == dict(mode=mode, nonce=disk_nonce,
        path='/root/.dnlab-p0-' + disk_nonce, verified=True)
    assert proof['guest_shutdown_verified'] is False
    assert records[0]['persistence']['nonce'] == disk_nonce
    command = serial.sent[1]
    assert ('__DNLAB_VM_' + NONCE + '__').encode() not in command
    if mode == 'write':
        assert b'set -C;' in command and b') && sync && cat ' in command
    else:
        assert b'set -C' not in command and b' > ' not in command and b'sync' not in command
    assert len(serial.sent) == 2


@pytest.mark.parametrize('value', ['c' * 32, '__DNLAB_PERSIST_FAILED__'])
def test_persistence_failure_or_wrong_nonce_cannot_pass(value):
    serial = Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_' + NONCE + '__\n6.12.1\n' + BOOT + '\n' + value + '\n').encode()])
    records = []
    with pytest.raises(TemplateError, match='nonce missing or changed'):
        observe_shell(serial, NONCE, record=records.append,
                      persistence=dict(mode='read', nonce='b' * 32))
    assert len(serial.sent) == 2 and records[-1]['phase'] == 'failed'


def test_uncertain_persistence_write_is_not_replayed():
    serial = Serial([b'root@OpenWrt:/# '], short=True)
    with pytest.raises(TemplateError, match='uncertain; no resend'):
        observe_shell(serial, NONCE, record=lambda value: None,
                      persistence=dict(mode='write', nonce='b' * 32))
    assert len(serial.sent) == 2


def test_persistence_input_cannot_inject_guest_commands():
    serial = Serial([])
    with pytest.raises(TemplateError):
        observe_shell(serial, NONCE, record=lambda value: None,
                      persistence=dict(mode='read', nonce='x; poweroff'))
    assert serial.sent == []



def test_kernel_log_interleaving_and_primary_prompt_do_not_spoof_guest_values():
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n[    6.455757] kmodloader: loading modules\n'+BOOT+'\n').encode(),
        b'root@OpenWrt:/# '])
    records=[]
    proof=observe_shell(serial,NONCE,record=records.append)
    assert proof['guest_boot_id']==BOOT and not serial.blocks
    assert 'kmodloader' in records[-1]['console']


@pytest.mark.parametrize('chunked',[False,True])
def test_observed_vlan_kernel_notice_inside_boot_uuid_is_reassembled(chunked):
    notice='[ 1689.608856] 8021q: adding VLAN 0 to HW filter on device eth2\n'
    first='__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT[:13]+notice
    last=BOOT[13:]+'\nroot@OpenWrt:/# '
    blocks=[first.encode(),last.encode()] if chunked else [(first+last).encode()]
    serial=Serial([b'root@OpenWrt:/# ',*blocks]);records=[]
    proof=observe_shell(serial,NONCE,record=records.append)
    assert proof['guest_boot_id']==BOOT and len(serial.sent)==2
    assert notice in records[-1]['console']


def test_unknown_inline_output_cannot_repair_a_malformed_boot_uuid():
    serial=Serial([b'root@OpenWrt:/# ',('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'
        +BOOT[:13]+'[ 1689.608856] unknown output\n'+BOOT[13:]+'\nroot@OpenWrt:/# ').encode()])
    with pytest.raises((ValueError,TemplateError)):
        observe_shell(serial,NONCE,record=lambda row:None)
    assert len(serial.sent)==2


def test_shutdown_activation_refuses_a_continuation_prompt_without_poweroff():
    from openwrt_vm_probe import await_primary_prompt
    serial=Serial([b'> ',b''])
    with pytest.raises(TemplateError,match='primary shell prompt'):
        await_primary_prompt(serial)
    assert serial.sent==[b'\n']


def test_primary_prompt_wait_survives_temporary_inactivity_without_reactivation():
    from openwrt_vm_probe import await_primary_prompt
    serial=Serial([TimeoutError('idle'), b'\r\nroot@Open', b'Wrt:~# '])
    await_primary_prompt(serial)
    assert serial.sent==[b'\n'] and not serial.blocks


@pytest.mark.parametrize('mode', ['configure', 'read', 'ping'])
def test_native_link_uses_original_guest_mac_and_actual_command_completion(mode):
    link=dict(mode=mode,mac='02:00:00:00:01:02',address='198.18.42.1/30',peer='198.18.42.2')
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT+'\n'
         '3 packets transmitted, 3 packets received, 0% packet loss\neth2\n__DNLAB_LINK_OK__\nroot@OpenWrt:/# ').encode()])
    result=observe_shell(serial,NONCE,record=lambda value:None,native_link=link)
    assert result['native_link']==dict(link,device='eth2',verified=True)
    command=serial.sent[1]
    assert b'/device' in command and b'02:00:00:00:01:02' in command
    assert len(command)<=1600 and len(serial.sent)==2
    assert command.startswith(b'{ ') and all(len(line)<=240 for line in command.splitlines())
    if mode=='configure':assert b'uci commit network' in command and b'! uci -q get' in command
    elif mode=='read':assert b'uci set' not in command and b'uci commit' not in command
    else:assert b'ping -I "$d" -c 3 -W 2' in command


def test_native_link_multiline_compound_parses_before_emitting_the_marker():
    import subprocess
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT+'\neth2\n__DNLAB_LINK_OK__\nroot@OpenWrt:/# ').encode()])
    observe_shell(serial,NONCE,record=lambda value:None,native_link=dict(
        mode='configure',mac='02:00:00:00:01:02',address='198.18.42.1/30',peer='198.18.42.2'))
    command=serial.sent[1]
    # Syntax only: no guest command, lookup or network action is executed.
    assert subprocess.run(['/bin/sh','-n'],input=command,capture_output=True,timeout=5).returncode==0
    assert command.count(b'\n')>10 and command.rstrip().endswith(b';\n}')


@pytest.mark.parametrize('payload', [
    'eth2\n__DNLAB_LINK_FAILED__\n', 'eth2\n',
    'eth2\n__DNLAB_LINK_OK__\n__DNLAB_LINK_OK__\n', 'br-lan\n__DNLAB_LINK_OK__\n'])
def test_native_link_failure_or_echo_cannot_pass(payload):
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT+'\n'+payload+'root@OpenWrt:/# ').encode()])
    records=[]
    with pytest.raises(TemplateError):
        observe_shell(serial,NONCE,record=records.append,native_link=dict(
            mode='ping',mac='02:00:00:00:01:02',address='198.18.42.1/30',peer='198.18.42.2'))
    assert records[-1]['phase']=='failed' and payload in records[-1]['console']
    assert len(serial.sent)==2


@pytest.mark.parametrize('change', [dict(mac="02:00:00:00:01:02'; poweroff"),
    dict(mode='exec'),dict(address='198.18.42.1/24'),dict(peer='198.18.43.2'),dict(peer='198.18.42.1')])
def test_invalid_native_link_request_never_reaches_serial(change):
    serial=Serial([])
    with pytest.raises((TemplateError,ValueError)):
        observe_shell(serial,NONCE,record=lambda value:None,native_link=dict(
            dict(mode='configure',mac='02:00:00:00:01:02',address='198.18.42.1/30',peer='198.18.42.2'),**change))
    assert serial.sent==[]


@pytest.mark.parametrize('mode',['configure','read','ping','ping-blocked','forwarding'])
def test_forwarding_reference_lab_keeps_sections_and_next_hops_explicit(mode):
    link=dict(mode=mode,mac='02:00:00:00:01:02',address='198.18.42.1/30',
              peer='198.18.43.2',section='dnlabp2a',gateway='198.18.42.2')
    serial=Serial([b'root@OpenWrt:/# ',
        ('__DNLAB_VM_'+NONCE+'__\n6.12.74\n'+BOOT+'\neth2\n__DNLAB_LINK_OK__\nroot@OpenWrt:/# ').encode()])
    assert observe_shell(serial,NONCE,record=lambda v:None,native_link=link)['native_link']['verified']
    command=serial.sent[1]
    assert all(len(line)<=240 for line in command.splitlines())
    if mode=='configure':assert b"network.dnlabp2a.gateway='198.18.42.2'" in command
    if mode=='read':assert b'uci set' not in command and b'network.dnlabp2a.gateway' in command
    if mode=='ping':assert b"'198.18.43.2'" in command
    if mode=='ping-blocked':assert b'r=$?' in command and b'[ "$r" = 1 ]' in command
    if mode=='forwarding':assert b'/proc/sys/net/ipv4/ip_forward' in command


@pytest.mark.parametrize('change',[dict(section='lan'),dict(section='dnlabp2; poweroff'),
    dict(gateway='198.18.43.1'),dict(gateway='198.18.42.0'),dict(gateway='198.18.42.1')])
def test_forwarding_reference_lab_refuses_foreign_sections_and_invalid_next_hops(change):
    serial=Serial([])
    with pytest.raises((TemplateError,ValueError)):
        observe_shell(serial,NONCE,record=lambda v:None,native_link=dict(dict(
            mode='configure',mac='02:00:00:00:01:02',address='198.18.42.1/30',
            peer='198.18.43.2',section='dnlabp2a',gateway='198.18.42.2'),**change))
    assert serial.sent==[]
