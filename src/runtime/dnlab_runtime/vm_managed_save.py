"""Read an original libvirt v2 managed-save as data, never restore its payload.

The caller pins the file, owns the session window and supplies an authenticated
original definition. libvirt's cookie and QEMU RAM stream remain opaque.
Format reference: libvirt v11.3.0 src/qemu/qemu_saveimage.h.
"""
from copy import deepcopy
import hashlib
import os
import stat
import struct
from xml.etree import ElementTree as ET

from .libvirt_observer import definition_fingerprint, xml_fingerprint
from .manifest import fingerprint
from .vm_bundle import metadata
from .vm_definition import creation_acknowledgement
from .vm_template import digest, fields, require

HEADER = struct.Struct('<16s19I')
MAGIC = b'LibvirtQemudSave'


def validate_restore_proof(proof, definition):
    """Bind an explicit restore to the immutable original hardware response."""
    fields(proof, ('metadata','sha256','definition_sha256','header_sha256','xml_sha256',
        'configuration_sha256','version','endian','was_running','encoding',
        'restoration_verified','payload_executed'), 'original managed-save proof')
    ack = creation_acknowledgement(definition)
    require(all(digest(proof[key]) for key in ('sha256','definition_sha256','header_sha256','xml_sha256'))
            and proof['configuration_sha256'] == definition_fingerprint(ack['xml'], definition['birth'])
            and type(proof['metadata']) is list and len(proof['metadata']) == 8
            and all(type(v) is int and v >= 0 for v in proof['metadata'])
            and proof['metadata'][1] > 0 and proof['metadata'][2] == stat.S_IFREG | 0o600
            and proof['metadata'][5] > HEADER.size
            and type(proof['version']) is int and proof['version'] == 2
            and proof['endian'] in ('little','big') and type(proof['was_running']) is bool
            and type(proof['encoding']) is int and 0 <= proof['encoding'] <= 6
            and proof['restoration_verified'] is False and proof['payload_executed'] is False,
            'original managed-save identity or configuration differs')
    return deepcopy(proof)


def started_event(definition):
    # libvirt v11.3.0 qemuSaveImageStartVM: explicit START_PAUSED restores
    # emit STARTED_RESTORED followed by SUSPENDED_PAUSED, never BOOTED.
    return (2, 2) if 'managed_save' in definition['boot'] else (2, 0)


def saved_configuration(xml, definition):
    """Materialize only qualified i440fx defaults omitted by migratable XML."""
    ack=creation_acknowledgement(definition)
    xml_fingerprint(xml,definition['birth'])  # bounded XML and exact original owner
    observed=ET.fromstring(xml);expected=ET.fromstring(ack['xml'])
    machine=expected.find('os/type')
    if machine is not None and machine.attrib==dict(arch='x86_64',machine='pc-i440fx-10.0'):
        devices=observed.find('devices');original=expected.find('devices')
        require(devices is not None and original is not None,'original managed-save devices required')
        keyboard=original.find("input[@type='keyboard']")
        if (keyboard is not None and keyboard.attrib==dict(type='keyboard',bus='ps2')
                and not list(keyboard) and devices.find("input[@type='keyboard']") is None):
            devices.append(deepcopy(keyboard))
    actual=definition_fingerprint(ET.tostring(observed,encoding='unicode'),definition['birth'])
    require(actual==definition_fingerprint(ack['xml'],definition['birth']),
            'managed-save hardware, disks or network identity differs')
    return actual


def observe(fd,definition,*,uid,gid,max_bytes):
    """Qualify identity/configuration and bytes; this is not restore readiness."""
    require(type(max_bytes) is int and max_bytes>HEADER.size and type(uid) is int and type(gid) is int,
            'explicit managed-save ownership and size bound required')
    before=os.fstat(fd)
    require(before.st_mode==stat.S_IFREG|0o600 and before.st_nlink==1
            and (before.st_uid,before.st_gid)==(uid,gid) and HEADER.size<before.st_size<=max_bytes,
            'bounded original private managed-save file required')
    raw=os.pread(fd,HEADER.size,0)
    require(len(raw)==HEADER.size,'complete managed-save header required')
    values=HEADER.unpack(raw);endian='little'
    if values[1]!=2:
        values=struct.unpack('>16s19I',raw);endian='big'
    magic,version,length,running,encoding,cookie,*reserved=values
    require(magic==MAGIC and version==2 and 0<length<=1024*1024
            and HEADER.size+length<before.st_size and running in (0,1)
            and 0<=encoding<=6 and (cookie==0 or 0<cookie<length) and reserved==[0]*14,
            'complete supported managed-save v2 header required')
    section=os.pread(fd,length,HEADER.size)
    require(len(section)==length,'complete managed-save XML section required')
    xml_end=section.find(b'\0')
    require(xml_end>0 and (cookie==0 or xml_end+1==cookie),'managed-save XML/cookie boundary differs')
    configuration=saved_configuration(section[:xml_end].decode('utf-8'),definition)
    digest=hashlib.sha256();offset=0
    while offset<before.st_size:
        chunk=os.pread(fd,min(1024*1024,before.st_size-offset),offset)
        require(bool(chunk),'managed-save shortened during read')
        digest.update(chunk);offset+=len(chunk)
    require(metadata(os.fstat(fd))==metadata(before),'managed-save changed during observation')
    return dict(metadata=list(metadata(before)),sha256=digest.hexdigest(),definition_sha256=fingerprint(definition),
        header_sha256=hashlib.sha256(raw).hexdigest(),xml_sha256=hashlib.sha256(section[:xml_end]).hexdigest(),
        configuration_sha256=configuration,version=version,endian=endian,was_running=bool(running),encoding=encoding,
        restoration_verified=False,payload_executed=False)


def once_marker(parent,name,definition,*,target,uid,gid):
    """Observe a single original domain's one-shot symlink without following it."""
    ack=creation_acknowledgement(definition)
    require(name==ack['name']+'.xml.once' and '/' not in name and '\0' not in name
            and isinstance(target,str) and target.startswith('/') and '\0' not in target
            and '..' not in target.split('/') and target.endswith('/'+ack['name']+'.xml'),
            'explicit original domain one-shot target required')
    info=os.stat(name,dir_fd=parent,follow_symlinks=False)
    require(stat.S_ISLNK(info.st_mode) and info.st_nlink==1 and (info.st_uid,info.st_gid)==(uid,gid)
            and os.readlink(name,dir_fd=parent)==target
            and metadata(os.stat(name,dir_fd=parent,follow_symlinks=False))==metadata(info),
            'original one-shot marker identity or target differs')
    return dict(metadata=list(metadata(info)),target=target,definition_sha256=fingerprint(definition))


def disarm_once(parent,name,definition,*,target,uid,gid,original,qualification,preflight,record):
    """One qualified unlink; never start a domain or repeat an uncertain unlink.

    ``record`` must durably save the request before returning. A caller that
    loses the response reconciles that same request; a missing marker is not a
    fresh authorization. RAM, overlay and persistent domain XML remain intact.
    """
    require(callable(preflight) and callable(record) and isinstance(qualification,dict)
            and qualification.get('definition_sha256')==fingerprint(definition)
            and isinstance(qualification.get('managed_save_sha256'),str)
            and len(qualification['managed_save_sha256'])==64
            and qualification.get('services_inactive') is True
            and qualification.get('writers_absent') is True
            and qualification.get('configuration_verified') is True,
            'qualified original VM, saved RAM and inactive-session observers required')
    def check():
        require(preflight()==qualification,'original VM one-shot disarm preflight changed')
    def marker():
        require(once_marker(parent,name,definition,target=target,uid=uid,gid=gid)==original,
                'original one-shot marker replaced')
    check();marker()
    record(dict(phase='unlink_requested',marker=deepcopy(original),qualification=deepcopy(qualification)))
    check();marker()
    os.unlink(name,dir_fd=parent)
    os.fsync(parent)
    try:os.stat(name,dir_fd=parent,follow_symlinks=False)
    except FileNotFoundError:pass
    else:require(False,'one-shot autostart name reoccupied after disarm')
    check()
    receipt=dict(phase='disarmed',marker=deepcopy(original),qualification_sha256=fingerprint(qualification),
                 autostart_once_absent=True,domain_started=False)
    record(deepcopy(receipt))
    return receipt
