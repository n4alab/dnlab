"""Documented NX-OS setup fragments; no VM, socket or vendor image needed."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0,str(Path(__file__).parents[1]/'tools'))
from n9kv_console_probe import bootstrap_console,interface_macs,vnic_macs


class Serial:
    def __init__(self,parts):self.parts=iter(parts);self.sent=[]
    def send(self,value):self.sent.append(value);return len(value)
    def recv(self,size):return next(self.parts,b'')


@pytest.mark.parametrize('poap',[
    b'Abort Power On Auto Provisioning and continue with normal setup ?(yes/no)[n]:',
    b'Abort Power On Auto Provisioning [yes - continue with normal setup,\n'
    b'skip - bypass password and basic configuration, no - continue with Power On Auto Provisioning] (yes/skip/no)[no]:'])
def test_documented_setup_inputs_are_each_sent_once(poap):
    serial=Serial([poap,b'Do you want to enforce secure password standard (yes/no) [y]:',
        b'Enter the password for "admin":',b'Confirm the password for "admin":',
        b'Would you like to enter the basic configuration dialog (yes/no):',
        b'switch#\r\n% asynchronous startup message'])
    records=[];secret='Native1!synthetic'
    assert 'switch#' in bootstrap_console(serial,password=secret,record=records.append)
    assert serial.sent==[b'\r',b'yes\r',b'y\r',secret.encode()+b'\r',secret.encode()+b'\r',b'no\r']
    assert [v['action'] for v in records[0]['sent']]==['initial-return','poap' if b'(yes/no)' in poap else 'poap-options','strength','admin','confirm','dialog']
    assert secret not in str(records)


def test_existing_saved_configuration_uses_login_without_setup():
    serial=Serial([b'switch login:',b'Password:',b'switch#']);records=[]
    assert 'switch#' in bootstrap_console(serial,password='Native1!synthetic',record=records.append,allow_login=True)
    assert serial.sent==[b'\r',b'admin\r',b'Native1!synthetic\r']


@pytest.mark.parametrize('login',[
    b'^C\r\n login: 2026 Dec 12 19:16:10 switch %$ VDC-1 %$ %COPP-2-COPP_NO_POLICY: Control-plane is unprotected.\r\r\n',
    b'\r\n  switch login: ',
])
def test_login_whitespace_and_same_line_syslog_do_not_hide_prompt(login):
    serial=Serial([login,b'Password:',b'switch#']);records=[]
    assert 'switch#' in bootstrap_console(serial,password='Native1!synthetic',record=records.append,allow_login=True)
    assert serial.sent==[b'\r',b'admin\r',b'Native1!synthetic\r']


def test_syslog_copy_of_login_is_not_interactive():
    serial=Serial([b'2026 Dec 12 switch %POAP: login: ignored\r\n',b'switch#']);records=[]
    assert 'switch#' in bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r']


def test_rejected_login_keeps_transcript_without_retry():
    serial=Serial([b'switch login:',b'Password:',b'Login incorrect']);records=[]
    with pytest.raises(RuntimeError,match='rejected'):
        bootstrap_console(serial,password='Native1!synthetic',record=records.append,allow_login=True)
    assert len(serial.sent)==3 and 'Login incorrect' in records[0]['response']


def test_generated_password_is_not_guessed_at_existing_login():
    serial=Serial([b'\r\n login: ']);records=[]
    with pytest.raises(RuntimeError,match='previously configured credentials'):
        bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r']
    assert [v['action'] for v in records[0]['sent']]==['initial-return']


def test_password_initialized_in_this_dialogue_can_be_used_at_login():
    serial=Serial([b'Enter the password for "admin":',b'Confirm the password for "admin":',
        b'Would you like to enter the basic configuration dialog (yes/no):',
        b'\r\nlogin:',b'Password:',b'switch#']);records=[]
    secret='Native1!synthetic'
    assert 'switch#' in bootstrap_console(serial,password=secret,record=records.append)
    assert [v['action'] for v in records[0]['sent']]==[
        'initial-return','admin','confirm','dialog','login','authentication']


def test_repeated_prompt_is_not_replayed():
    serial=Serial([b'Enter the password for "admin":',b'Enter the password for "admin":']);records=[]
    with pytest.raises(RuntimeError,match='repeated'):
        bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert len(serial.sent)==2 and len(records)==1


@pytest.mark.parametrize('split_log',[False,True])
def test_poap_syslog_copy_is_not_an_interactive_prompt(split_log):
    question=(b'Abort Power On Auto Provisioning [yes - continue with normal setup, '
              b'no - continue with Power On Auto Provisioning] (yes/no)[no]:')
    log=b'\r\n2026 Dec 12 19:03:06 switch %$ VDC-1 %$ %POAP-2-POAP_INFO:   - '+question+b'\r\r\n'
    parts=[question,b' yes\r\n']
    parts.extend([log[:80],log[80:]] if split_log else [log])
    serial=Serial(parts+[b'\r\nswitch#']);records=[]
    assert 'switch#' in bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r',b'yes\r']
    assert '%POAP-2-POAP_INFO' in records[0]['response']


def test_actual_repeated_poap_question_still_refuses_resend():
    question=b'Abort Power On Auto Provisioning and continue with normal setup ?(yes/no)[n]:'
    serial=Serial([question,b'\r\n'+question]);records=[]
    with pytest.raises(RuntimeError,match='repeated'):
        bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r',b'yes\r']


@pytest.mark.parametrize('parts',[
    [b'\r\n\r\n\rloader >'+b' '*71+b'\x08'*71],
    [b'\r\n\rloader',b' >'+b' '*71+b'\x08'*71],
])
def test_observed_loader_prompt_fails_without_waiting_or_boot_guess(parts):
    serial=Serial(parts);records=[]
    with pytest.raises(RuntimeError,match='loader prompt requires explicit boot'):
        bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r']
    assert 'loader >' in records[0]['response']


def test_loader_log_copy_and_nos_hostname_are_not_boot_loader():
    serial=Serial([b'2026 Dec 12 switch %LOG: previous loader >\r\n',b'loader#']);records=[]
    assert 'loader#' in bootstrap_console(serial,password='Native1!synthetic',record=records.append)
    assert serial.sent==[b'\r']


def test_nxos_names_and_macs_are_read_from_actual_headers():
    text='mgmt0 is up\n Hardware: Ethernet, address: 0200.0000.0001 (bia 0200.0000.0001)\nEthernet1/2 is down\n Hardware: 1000 Ethernet, address: 0200.0000.0003 (bia 0200.0000.0003)'
    assert interface_macs(text)=={'mgmt0':'02:00:00:00:00:01','Ethernet1/2':'02:00:00:00:00:03'}


@pytest.mark.parametrize('text',['','Ethernet1/1 is down\n Hardware: Ethernet, address: 0200.0000',
    'mgmt0 is up\n address: 0200.0000.0001\nEthernet1/1 is down\n address: 0200.0000.0001'])
def test_absent_invalid_or_repeated_mac_is_rejected(text):
    with pytest.raises(RuntimeError):interface_macs(text)


VNIC_MAPPED = '''show platform vnic mapped
        NXOS Interface          VNIC MAC-Address        Internal VNIC
        --------------          ----------------        -------------
        Ethernet1/1             0200.0000.0002          phyEth1-1
        Ethernet1/2             0200.0000.0003          phyEth1-2
        Ethernet1/3             0200.0000.0004          phyEth1-3
switch# '''
VNIC_INFO = '''show platform vnic info
        VNIC Scheme: Sequential
        mgmt0 interface: eth1  (0200.0000.0001)
        Module          # VNICs Mapped
        ------          --------------
        1               3
        ------          --------------
        VNICs passed: 3
        VNICs mapped: 3
        VNICs unmapped: 0
switch# '''


def test_platform_tables_identify_hypervisor_nics_without_front_panel_addresses():
    assert vnic_macs(VNIC_MAPPED, VNIC_INFO) == {
        'mgmt0':'02:00:00:00:00:01', 'Ethernet1/1':'02:00:00:00:00:02',
        'Ethernet1/2':'02:00:00:00:00:03', 'Ethernet1/3':'02:00:00:00:00:04'}


@pytest.mark.parametrize('mapped,info',[
    ('', VNIC_INFO),
    (VNIC_MAPPED, ''),
    (VNIC_MAPPED.replace('0200.0000.0003','0200.0000.0002'), VNIC_INFO),
    (VNIC_MAPPED.replace('0200.0000.0004','0200.0000.0001'), VNIC_INFO),
    (VNIC_MAPPED.replace('Ethernet1/2','Ethernet1/1'), VNIC_INFO),
    (VNIC_MAPPED.replace('phyEth1-2','phyEth1-3'), VNIC_INFO),
    (VNIC_MAPPED.replace('0200.0000.0003','invalid'), VNIC_INFO),
    (VNIC_MAPPED, VNIC_INFO.replace('VNICs passed: 3','VNICs passed: 4')),
    (VNIC_MAPPED, VNIC_INFO.replace('VNICs mapped: 3','VNICs mapped: 2')),
    (VNIC_MAPPED, VNIC_INFO.replace('VNICs unmapped: 0','VNICs unmapped: 1')),
    (VNIC_MAPPED, VNIC_INFO+'\nVNICs passed: 3\n'),
    (VNIC_MAPPED, VNIC_INFO+'\nmgmt0 interface: eth1 (0200.0000.0001)\n'),
])
def test_incomplete_ambiguous_or_mismatched_platform_inventory_is_refused(mapped, info):
    with pytest.raises(RuntimeError):vnic_macs(mapped, info)


def test_password_echo_fragments_and_credential_hashes_are_not_recorded():
    import hashlib,json
    secret='Synthetic9!only'
    serial=Serial([b'switch login:',b'Password:',secret[:5].encode(),secret[5:].encode()+b'\r\nswitch#'])
    records=[];bootstrap_console(serial,password=secret,record=records.append,allow_login=True)
    encoded=json.dumps(records)
    assert secret not in encoded and secret.encode().hex() not in encoded
    assert hashlib.sha256((secret+'\r').encode()).hexdigest() not in encoded
    assert 'sha256' not in encoded
    assert '[REDACTED]' in records[0]['response']


def test_serial_configuration_response_redacts_password_hash_and_input():
    from vios_port_mapping import serial_command
    secret='$5$synthetic$not-real'
    serial=Serial([('show startup-config\r\nusername admin password 5 '+secret+' role network-admin\r\nswitch#').encode()])
    records=[];result=serial_command(serial,'show startup-config',record=records.append)
    import json
    assert secret not in result and secret not in json.dumps(records)
    assert secret.encode().hex() not in json.dumps(records)
    assert 'username admin password [REDACTED]' in result


@pytest.mark.parametrize('fragmented',[False,True])
def test_actual_nxos_prompt_followed_by_inline_syslog_completes_command(fragmented):
    from vios_port_mapping import serial_command
    packet=(b'show startup-config\r\ninterface mgmt0\r\n ip address 198.18.56.1/30\r\n'
        b'\rdnlabnx1234# 2026 Dec 14 09:22:19 dnlabnx1234 %$ VDC-1 %$ %PLATFORM-2-MOD_DETECT: Module 1 detected\r\n')
    cut=packet.index(b'2026')+6
    serial=Serial([packet[:cut],packet[cut:]] if fragmented else [packet]);records=[]
    assert 'Module 1 detected' in serial_command(serial,'show startup-config',record=records.append)
    assert serial.sent==[b'show startup-config\r']


@pytest.mark.parametrize('suffix',[b'not a syslog line',b'2026 Dec 14 09:22:19 host arbitrary text'])
def test_prompt_with_unrecognized_inline_text_is_not_completion(suffix):
    from vios_port_mapping import serial_command
    serial=Serial([b'show startup-config\r\nhost# '+suffix]);records=[]
    with pytest.raises(RuntimeError):serial_command(serial,'show startup-config',record=records.append)


def test_snmp_user_localized_auth_and_priv_keys_are_redacted():
    from vios_port_mapping import serial_command
    import json
    key1='A1'*16;key2='B2'*16
    output='show startup-config\r\nsnmp-server user admin network-admin auth md5 '+key1+' priv aes-128 '+key2+' localizedV2key\r\nswitch# '
    records=[];value=serial_command(Serial([output.encode()]),'show startup-config',record=records.append)
    text=json.dumps(records)
    assert key1 not in value and key2 not in value and key1 not in text and key2 not in text
    assert key1.encode().hex() not in text and key2.encode().hex() not in text
    assert 'snmp-server user [REDACTED]' in value
