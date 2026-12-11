import importlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
probe = importlib.import_module('vios_port_mapping')


class NativeSerial:
    def __init__(self, chunks, short=False):
        self.chunks=iter(chunks);self.sent=[];self.short=short
    def send(self, data):
        self.sent.append(data);return len(data)-int(self.short)
    def recv(self, size):
        item=next(self.chunks)
        if isinstance(item,BaseException):raise item
        return item


def test_bootstrap_return_request_followed_by_logs_in_the_same_read():
    chunks=[b'Would you like to enter the initial configuration dialog? [yes/no]: ',
            b'no\r\nPress RETURN to get started!\r\n*Dec 11: IOS boot log\r\n',
            TimeoutError(),b'\r\nRouter>']
    stream=NativeSerial(chunks);records=[]
    assert probe.bootstrap_console(stream,record=records.append).endswith('Router>')
    assert stream.sent==[b'\r',b'no\r',b'\r']
    assert bytes.fromhex(records[0]['raw_hex'])==b''.join(c for c in chunks if isinstance(c,bytes))


def test_bootstrap_existing_prompt_does_not_repeat_setup_inputs():
    stream=NativeSerial([b'\r\nRouter#']);records=[]
    assert probe.bootstrap_console(stream,record=records.append).endswith('Router#')
    assert stream.sent==[b'\r']


def test_bootstrap_preserves_partial_transcript_on_eof_without_resending():
    stream=NativeSerial([b'Press RETURN to get started!\r\nlogs\r\n',b'']);records=[]
    with pytest.raises(RuntimeError,match='closed'):
        probe.bootstrap_console(stream,record=records.append)
    assert stream.sent==[b'\r',b'\r'] and records[0]['response'].endswith('logs\r\n')


def test_native_command_retains_raw_output_and_waits_through_idle_timeout():
    stream=NativeSerial([TimeoutError(),b'Router#show ver',b'sion\r\nCisco IOS Software\r\nRou',b'ter#'])
    records=[]
    result=probe.serial_command(stream,'show version',record=records.append)
    assert 'Cisco IOS Software' in result and stream.sent==[b'show version\r']
    assert bytes.fromhex(records[0]['raw_hex']).endswith(b'Router#')


def test_native_command_does_not_accept_buffered_prompt_before_command_echo():
    stream=NativeSerial([b'Router#',b'show version\r\nCisco IOS Software\r\nRouter#'])
    assert 'Cisco IOS Software' in probe.serial_command(stream,'show version',record=lambda v:None)


def test_native_command_accepts_prompt_before_coalesced_asynchronous_logs():
    stream=NativeSerial([b'end\r\nRouter#\r\n*Dec 11: %LINK-3-UPDOWN: interface up\r\n'])
    assert '%LINK-3-UPDOWN' in probe.serial_command(stream,'end',record=lambda v:None)
    assert stream.sent==[b'end\r']


def test_native_command_waits_for_prompt_after_echo_despite_earlier_prompt_line():
    stream=NativeSerial([b'Router#\r\n',b'show version\r\npartial output',b'\r\ncompleted output\r\nRouter#'])
    assert 'completed output' in probe.serial_command(stream,'show version',record=lambda v:None)


@pytest.mark.parametrize('chunks,short,error',[
    ([b'show version\r\npartial',b''],False,'closed'),
    ([b'show bogus\r\n% Invalid input detected\r\nRouter#'],False,'rejected'),
    ([],True,'delivery uncertain'),
])
def test_native_command_preserves_failure_transcript_without_resend(chunks,short,error):
    stream=NativeSerial(chunks,short=short);records=[]
    with pytest.raises(RuntimeError,match=error):
        probe.serial_command(stream,'show bogus' if error=='rejected' else 'show version',record=records.append)
    assert len(stream.sent)==len(records)==1
    assert records[0]['response']==b''.join(chunks).decode()


class QueryConsole:
    def __init__(self, fail=None, wrong=False):
        self.commands = []
        self.fail, self.wrong = fail, wrong

    def send(self, command, timeout):
        self.commands.append((command, timeout))
        index = len(self.commands) - 1
        self.last_command = command
        self.last_response = 'partial CLI output'
        if index == self.fail:
            raise RuntimeError('console prompt timed out')
        slot = index + 1 if self.wrong else index
        return f'GigabitEthernet0/{slot} is down\n Hardware is iGbE, address is 0200.0000.{slot:04x}\nRouter#'


def test_individual_queries_checkpoint_every_port_with_finite_timeout(tmp_path):
    console = QueryConsole()
    result = probe.collect_interface_macs(console, tmp_path, 15)
    assert console.commands == [(f'show interfaces GigabitEthernet0/{i}', 20) for i in range(16)]
    assert len(result) == 16
    path = tmp_path / 'interface-mac-queries.json'
    assert all(row['status'] == 'passed' for row in json.loads(path.read_text()))
    assert path.stat().st_mode & 0o777 == 0o600


def test_timeout_saves_partial_response_and_previous_success_without_retry(tmp_path):
    console = QueryConsole(fail=1)
    with pytest.raises(RuntimeError, match='timed out'):
        probe.collect_interface_macs(console, tmp_path, 15)
    records = json.loads((tmp_path / 'interface-mac-queries.json').read_text())
    assert len(console.commands) == len(records) == 2
    assert records[0]['status'] == 'passed'
    assert records[1]['status'] == 'failed'
    assert records[1]['response'] == 'partial CLI output'
    assert records[1]['error_type'] == 'RuntimeError'


def test_query_rejects_response_for_another_interface(tmp_path):
    with pytest.raises(RuntimeError, match='unexpected interface'):
        probe.collect_interface_macs(QueryConsole(wrong=True), tmp_path, 15)
    records = json.loads((tmp_path / 'interface-mac-queries.json').read_text())
    assert len(records) == 1 and records[0]['status'] == 'failed'
    assert 'GigabitEthernet0/1' in records[0]['response']


def test_guest_hardware_mac_uses_active_address_instead_of_bia():
    output = '''GigabitEthernet0/4 is administratively down, line protocol is down
  Hardware is iGbE, address is 0200.0000.0004 (bia 0200.0000.0099)
  Internet address is 192.0.2.4/24
GigabitEthernet0/8 is administratively down, line protocol is down
  Hardware is iGbE, address is 02:00:00:00:00:08 (bia 0200.0000.0008)
'''
    assert probe.interface_macs(output) == {'GigabitEthernet0/4': '02:00:00:00:00:04', 'GigabitEthernet0/8': '02:00:00:00:00:08'}


@pytest.mark.parametrize('output', ['', 'GigabitEthernet0/4 is down\n Hardware is iGbE, address is 0000.0004', 'GigabitEthernet0/4 is down\n Hardware is iGbE, address is 0200.0000.0004\nGigabitEthernet0/8 is down\n Hardware is iGbE, address is 0200.0000.0004'])
def test_mac_inventory_refuses_absent_invalid_or_duplicated_addresses(output):
    with pytest.raises(RuntimeError):
        probe.interface_macs(output)


def fixture():
    macs = {f'GigabitEthernet0/{index}': f'02:00:00:00:00:{index:02x}' for index in range(16)}
    guest = [{'nics': [f'e1000,netdev=p{index:02d},mac={macs[f"GigabitEthernet0/{index}"]}' for index in range(16)]}]
    return guest, macs


def test_guest_names_correlate_to_every_slot_including_first_middle_last():
    guest, macs = fixture()
    rows = probe.match_slots(guest, macs, 15)
    assert [(rows[index]['linux_iface'], rows[index]['guest_iface'], rows[index]['qemu_backend']) for index in (1, 4, 8, 15)] == [('eth1','GigabitEthernet0/1','p01'),('eth4','GigabitEthernet0/4','p04'),('eth8','GigabitEthernet0/8','p08'),('eth15','GigabitEthernet0/15','p15')]


@pytest.mark.parametrize('bad', ['guest-name','guest-mac','missing-slot','duplicate-slot','missing-mac'])
def test_mismatch_or_ambiguous_inventory_blocks_port_qualification(bad):
    guest, macs = fixture()
    if bad == 'guest-name': macs['GigabitEthernet1/0'] = macs.pop('GigabitEthernet0/4')
    if bad == 'guest-mac': macs['GigabitEthernet0/4'] = '02:00:00:00:00:99'
    if bad == 'missing-slot': guest[0]['nics'].pop()
    if bad == 'duplicate-slot': guest[0]['nics'][4] = guest[0]['nics'][3]
    if bad == 'missing-mac': guest[0]['nics'][4] = 'e1000,netdev=p04'
    with pytest.raises(RuntimeError):
        probe.match_slots(guest, macs, 15)


@pytest.mark.parametrize('slot',[0,1,8,15])
def test_selected_management_mapping_has_one_stable_port(slot):
    guest,macs=fixture()
    rows=probe.match_slots(guest,macs,15,management_slot=slot)
    assert [r['guest_iface'] for r in rows if r['linux_iface']=='mgmt0']==[f'GigabitEthernet0/{slot}']
    assert all(r['linux_iface']==f'eth{i}' for i,r in enumerate(rows) if i!=slot)
