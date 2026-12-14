"""Saved RAM stays opaque; only its original owner/configuration is admitted."""
from copy import deepcopy
import os
import struct
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.vm_managed_save import observe, saved_configuration
from test_libvirt_postboot_state import owned, tree, activation, request_profile, template, instance


def image(path,definition,*,magic=b'LibvirtQemudSave',xml=None):
    xml=(xml or definition['creation_ack']['xml']).encode()+b'\0'
    section=xml+b'opaque-cookie\0'
    path.write_bytes(struct.pack('<16s19I',magic,2,len(section),1,0,len(xml),*[0]*14)+section+b'opaque-RAM')
    path.chmod(0o600)


def test_original_saved_state_is_observed_without_executing_payload(owned,tmp_path):
    _,_,definition,_,_=owned;path=tmp_path/'original.save';image(path,definition)
    before=path.read_bytes()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        proof=observe(fd,definition,uid=os.getuid(),gid=os.getgid(),max_bytes=1024*1024)
    finally:os.close(fd)
    assert proof['definition_sha256'] and proof['version']==2 and proof['was_running']
    assert proof['payload_executed'] is False and proof['restoration_verified'] is False
    assert path.read_bytes()==before


@pytest.mark.parametrize('fault',['partial','network','truncated'])
def test_unqualified_saved_state_is_refused(owned,tmp_path,fault):
    _,_,definition,_,_=owned;path=tmp_path/'original.save'
    xml=definition['creation_ack']['xml']
    if fault=='network':xml=xml.replace('02:00:00:00:00:01','02:00:00:00:00:09')
    image(path,definition,magic=b'LibvirtQemudPart' if fault=='partial' else b'LibvirtQemudSave',xml=xml)
    if fault=='truncated':path.write_bytes(path.read_bytes()[:95])
    before=path.read_bytes();fd=os.open(path,os.O_RDONLY)
    try:
        with pytest.raises(RuntimeErrorBase):observe(fd,definition,uid=os.getuid(),gid=os.getgid(),max_bytes=1024*1024)
    finally:os.close(fd)
    assert path.read_bytes()==before


def test_migratable_defaults_do_not_relax_nic_identity(owned):
    from dnlab_runtime.manifest import fingerprint
    _,_,definition,_,_=owned;definition=deepcopy(definition)
    root=ET.fromstring(definition['creation_ack']['xml']);root.find('os/type').set('machine','pc-i440fx-10.0')
    devices=root.find('devices')
    usb=ET.SubElement(devices,'controller',type='usb',index='0',model='piix3-uhci')
    ET.SubElement(usb,'address',type='pci',domain='0x0000',bus='0x00',slot='0x01',function='0x2')
    ET.SubElement(devices,'input',type='mouse',bus='ps2');keyboard=ET.SubElement(devices,'input',type='keyboard',bus='ps2')
    audio=ET.SubElement(devices,'audio',id='1',type='none')
    from dnlab_runtime.libvirt_observer import xml_fingerprint
    xml=ET.tostring(root,encoding='unicode')
    definition['creation_ack'].update(xml=xml,persistent_sha256=xml_fingerprint(xml,definition['birth']))
    for node in (usb,keyboard,audio):devices.remove(node)
    saved=ET.tostring(root,encoding='unicode')
    assert saved_configuration(saved,definition)
    mac=devices.find('interface/mac');mac.set('address','02:00:00:00:00:99')
    with pytest.raises(RuntimeErrorBase,match='hardware, disks or network'):
        saved_configuration(ET.tostring(root,encoding='unicode'),definition)


@pytest.mark.parametrize('saved',[True,False])
def test_original_once_disarm_preserves_all_vm_data(owned,tmp_path,saved):
    from dnlab_runtime.vm_managed_save import once_marker,disarm_once
    from dnlab_runtime.manifest import fingerprint
    _,_,definition,_,_=owned;name=definition['creation_ack']['name']+'.xml.once'
    target='/qualified/qemu/'+definition['creation_ack']['name']+'.xml'
    link=tmp_path/name;link.symlink_to(target);records=[]
    qualification=dict(definition_sha256=fingerprint(definition),managed_save_sha256='a'*64,
        services_inactive=True,writers_absent=True,configuration_verified=True,context={'boot_id':'current'})
    if not saved:qualification.update(managed_save_sha256=None,managed_save_absent=True)
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        original=once_marker(fd,name,definition,target=target,uid=os.getuid(),gid=os.getgid())
        result=disarm_once(fd,name,definition,target=target,uid=os.getuid(),gid=os.getgid(),original=original,
            qualification=qualification,preflight=lambda:deepcopy(qualification),record=records.append)
        assert result['autostart_once_absent'] and result['domain_started'] is False
        assert [r['phase'] for r in records]==['unlink_requested','disarmed']
        assert not link.is_symlink()
        with pytest.raises(FileNotFoundError):
            disarm_once(fd,name,definition,target=target,uid=os.getuid(),gid=os.getgid(),original=original,
                qualification=qualification,preflight=lambda:deepcopy(qualification),record=records.append)
        assert len(records)==2
    finally:os.close(fd)


def test_once_replacement_after_durable_request_is_not_unlinked(owned,tmp_path):
    from dnlab_runtime.vm_managed_save import once_marker,disarm_once
    from dnlab_runtime.manifest import fingerprint
    _,_,definition,_,_=owned;name=definition['creation_ack']['name']+'.xml.once'
    target='/qualified/qemu/'+definition['creation_ack']['name']+'.xml';link=tmp_path/name;link.symlink_to(target)
    qualification=dict(definition_sha256=fingerprint(definition),managed_save_sha256='a'*64,
        services_inactive=True,writers_absent=True,configuration_verified=True)
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    def record(value):
        assert value['phase']=='unlink_requested'
        link.unlink();link.symlink_to('/foreign/domain.xml')
    try:
        original=once_marker(fd,name,definition,target=target,uid=os.getuid(),gid=os.getgid())
        with pytest.raises(RuntimeErrorBase,match='marker identity or target'):
            disarm_once(fd,name,definition,target=target,uid=os.getuid(),gid=os.getgid(),original=original,
                qualification=qualification,preflight=lambda:deepcopy(qualification),record=record)
        assert os.readlink(link)=='/foreign/domain.xml'
    finally:os.close(fd)



def test_owned_session_preserves_verified_saved_ram_and_refuses_later_change(owned,monkeypatch):
    from dnlab_runtime.libvirt_activation import owned_domains
    from dnlab_runtime import vm_managed_save
    from tools.libvirt_empty_session import OwnedSessionInventory
    make,_,definition,receipts,mutable=owned
    name=definition['creation_ack']['name'];path=mutable/'save'/(name+'.save');image(path,definition)
    fd=os.open(path,os.O_RDONLY)
    try:proof=observe(fd,definition,uid=os.getuid(),gid=os.getgid(),max_bytes=1024*1024)
    finally:os.close(fd)
    saves={'save/'+name+'.save':proof}
    with pytest.raises(RuntimeErrorBase,match='unexpected postboot'):make().capture()
    count=[];actual=vm_managed_save.observe
    def counted(*args,**kwargs):
        count.append(True);return actual(*args,**kwargs)
    monkeypatch.setattr(vm_managed_save,'observe',counted)
    observer=make(managed_saves=saves);admission=observer.capture()
    assert len(count)==1  # two inventories, one payload hash on this exact inode
    verified=make(admission,managed_saves=saves);verified(receipts)
    assert admission['managed_saves']==saves
    expected=owned_domains(admission)
    assert expected[0]['managed_save_sha256']==proof['sha256']
    probe=OwnedSessionInventory.__new__(OwnedSessionInventory)
    probe.admission=admission;probe.reader=lambda operation:deepcopy(definition);probe.expected=expected
    def query(args):
        if args[0] in ('dumpxml','managedsave-dumpxml'):return definition['creation_ack']['xml'].encode()
        return b'' if '--autostart' in args else (expected[0]['uuid']+'\n').encode()
    assert probe.observe(query)==expected
    before=len(count);path.write_bytes(path.read_bytes()+b'changed')
    with pytest.raises(RuntimeErrorBase,match='managed-save identity changed'):verified(receipts)
    assert len(count)==before
