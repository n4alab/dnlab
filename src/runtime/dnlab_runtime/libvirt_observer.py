"""Read-only observation of an original persistent libvirt VM generation.

The reference must come from the durable qualified creation acknowledgement,
not from discovery of a currently matching domain. No connection is opened and
no process is discovered here. A host pidfd/process provider is mandatory; the
libvirt domain ID is never treated as a QEMU PID.
"""
from copy import deepcopy
from xml.etree import ElementTree as ET

from .libvirt_xml import OWNER_NS
from .manifest import Conflict, fingerprint
from .vm_events import validate_birth, validate_observation
from .vm_template import digest, fields, require


def _i440fx_defaults(root):
    """The inactive XML defaults observed for the P0 i440fx-10.0 profile.

    Materialize exact defaults rather than discard devices or attributes from
    observed XML. Different values, extra devices and NIC order stay visible.
    Other machine profiles retain their strict original comparison.
    """
    machine = root.find('os/type')
    if machine is None or machine.attrib != dict(arch='x86_64',machine='pc-i440fx-10.0'):
        return
    for tag in ('memory','currentMemory'):
        element=root.find(tag)
        if element is not None and element.attrib==dict(unit='MiB'):
            require(element.text is not None and element.text.isdecimal(), 'integer VM memory required')
            element.set('unit','KiB');element.text=str(int(element.text)*1024)
    cpu=root.find('cpu')
    if cpu is not None and cpu.get('mode')=='host-passthrough':cpu.attrib.setdefault('migratable','on')
    if root.find('clock') is None:ET.SubElement(root,'clock',offset='utc')
    devices=root.find('devices')
    if devices is None:return
    for controller in devices.findall('controller'):
        if controller.get('type')=='pci' and controller.get('model')=='pci-bridge':
            if controller.find('model') is None:ET.SubElement(controller,'model',name='pci-bridge')
            if controller.find('target') is None:
                ET.SubElement(controller,'target',chassisNr=controller.get('index',''))
    if not any(c.get('type')=='usb' for c in devices.findall('controller')):
        controller=ET.SubElement(devices,'controller',type='usb',index='0',model='piix3-uhci')
        ET.SubElement(controller,'address',type='pci',domain='0x0000',bus='0x00',slot='0x01',function='0x2')
    serials=devices.findall('serial')
    for serial in serials:
        target=serial.find('target')
        if target is not None and target.attrib==dict(type='isa-serial',port='0') and target.find('model') is None:
            ET.SubElement(target,'model',name='isa-serial')
    if len(serials)==1 and not devices.findall('console'):
        serial=serials[0]
        if serial.attrib==dict(type='unix') and serial.find('source') is not None:
            console=ET.SubElement(devices,'console',type='unix')
            console.append(deepcopy(serial.find('source')))
            ET.SubElement(console,'target',type='serial',port='0')
    if not devices.findall('input'):
        ET.SubElement(devices,'input',type='mouse',bus='ps2')
        ET.SubElement(devices,'input',type='keyboard',bus='ps2')
    if not devices.findall('audio'):ET.SubElement(devices,'audio',id='1',type='none')
    if not devices.findall('memballoon'):
        balloon=ET.SubElement(devices,'memballoon',model='virtio')
        ET.SubElement(balloon,'address',type='pci',domain='0x0000',bus='0x00',slot='0x02',function='0x0')
    # Libvirt groups unlike device types, preserving order within each type.
    devices[:]=sorted(devices,key=lambda child:child.tag)
    for element in devices:
        tags=[child.tag for child in element]
        if len(tags)==len(set(tags)):element[:]=sorted(element,key=lambda child:child.tag)


def xml_fingerprint(xml, birth):
    return _xml_fingerprint(xml,birth,definition_defaults=False)


def definition_fingerprint(xml, birth):
    """Admission comparison only; never rewrite saved observation hashes."""
    return _xml_fingerprint(xml,birth,definition_defaults=True)


def _xml_fingerprint(xml, birth, *, definition_defaults):
    require(isinstance(xml, str) and 0 < len(xml.encode()) <= 1024 * 1024
            and '<!DOCTYPE' not in xml.upper() and '<!ENTITY' not in xml.upper(), 'bounded domain XML without DTD required')
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise Conflict('invalid libvirt domain XML') from error
    require(root.tag == 'domain' and root.get('type') == 'kvm'
            and len(root.findall('uuid')) == 1 and root.findtext('uuid') == birth['uuid'], 'domain XML UUID or backend differs')
    owners = root.findall('metadata/{' + OWNER_NS + '}owner')
    require(len(root.findall('metadata')) == 1 and len(owners) == 1, 'unique original domain owner required')
    owner = owners[0].attrib
    expected = {key: str(value) for key, value in birth.items() if key != 'uuid'}
    require(set(owner) == set(expected) | {'management_port'}
            and all(owner[key] == value for key, value in expected.items()) and owner['management_port'],
            'domain XML original birth differs')
    # domaincontents is an interleave in libvirt's domain schema. Normalize
    # order only for unique root elements; repeated roots need their own
    # qualified profile. Device/NIC/disk/boot child order remains significant.
    tags = [child.tag for child in root]
    require(len(tags) == len(set(tags)), 'unique root VM elements required for qualified XML comparison')
    if definition_defaults:_i440fx_defaults(root)
    def describe(element):
        text = element.text if element.text and element.text.strip() else None
        tail = element.tail if element.tail and element.tail.strip() else None
        children = sorted(element,key=lambda child:child.tag) if element is root else element
        return [element.tag, dict(element.attrib), text, tail, [describe(child) for child in children]]
    return fingerprint(describe(root))


def creation_reference(birth, *, uri, persistent_xml, live_xml, process):
    """Serialize supplied creation proofs; never acquire or adopt a domain."""
    validate_birth(birth)
    persistent = xml_fingerprint(persistent_xml, birth)
    live = xml_fingerprint(live_xml, birth)
    validate_observation({'birth': birth, 'config_sha256': fingerprint([persistent, live]), 'process': process}, birth)
    require(process is not None and isinstance(uri, str) and uri, 'original running creation acknowledgement required')
    return {'birth': deepcopy(birth), 'uri': uri, 'persistent_sha256': persistent,
            'live_sha256': live, 'process_sha256': fingerprint(process)}


class LibvirtDomainObserver:
    def __init__(self, connection, reference, *, xml_inactive_flag, process):
        fields(reference, ('birth', 'uri', 'persistent_sha256', 'live_sha256', 'process_sha256'), 'domain creation reference')
        validate_birth(reference['birth'])
        require(isinstance(reference['uri'], str) and reference['uri']
                and all(digest(reference[key]) for key in ('persistent_sha256', 'live_sha256', 'process_sha256'))
                and type(xml_inactive_flag) is int and xml_inactive_flag == 2
                and callable(getattr(process, 'capture', None)), 'pinned domain reference and process provider required')
        self.connection, self.reference = connection, deepcopy(reference)
        self.flag, self.process = xml_inactive_flag, process

    def _configuration(self):
        reference = self.reference; birth = reference['birth']
        snapshot = getattr(self.connection, 'running_configuration', None)
        if callable(snapshot):
            value = snapshot(birth['uuid'])
            fields(value, ('uri', 'uuid', 'persistent_xml', 'live_xml'), 'running domain configuration')
            if value['uri'] != reference['uri'] or value['uuid'] != birth['uuid']:
                raise Conflict('original running domain or hypervisor differs')
            persistent = xml_fingerprint(value['persistent_xml'], birth)
            live = xml_fingerprint(value['live_xml'], birth)
            if persistent != reference['persistent_sha256'] or live != reference['live_sha256']:
                raise Conflict('original persistent or live VM configuration changed')
            return fingerprint([persistent, live])
        if self.connection.getURI() != reference['uri']:raise Conflict('original hypervisor URI differs')
        domain = self.connection.lookupByUUIDString(birth['uuid'])
        if domain.UUIDString() != birth['uuid'] or domain.isActive() != 1:
            raise Conflict('original running domain unavailable')
        persistent = xml_fingerprint(domain.XMLDesc(self.flag), birth)
        live = xml_fingerprint(domain.XMLDesc(0), birth)
        if persistent != reference['persistent_sha256'] or live != reference['live_sha256']:
            raise Conflict('original persistent or live VM configuration changed')
        if domain.UUIDString() != birth['uuid'] or domain.isActive() != 1 or self.connection.getURI() != reference['uri']:
            raise Conflict('domain or hypervisor changed during observation')
        return fingerprint([persistent, live])

    def __call__(self, birth):
        if birth != self.reference['birth']:raise Conflict('domain observer original birth differs')
        first = self._configuration()
        with self.process.capture(deepcopy(birth)) as proof:
            result = {'birth': deepcopy(birth), 'config_sha256': first, 'process': deepcopy(proof)}
            validate_observation(result, birth)
            if proof is None or fingerprint(proof) != self.reference['process_sha256']:
                raise Conflict('original QEMU process incarnation changed')
            if self._configuration() != first:raise Conflict('VM changed during process observation')
            return result
