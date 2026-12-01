"""Redacted original request/response from the first P0 host define.

No libvirt connection: preserve strict observation hashes while admitting
the exact i440fx defaults, never arbitrary hardware or resource changes.
"""
from copy import deepcopy
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.libvirt_observer import definition_fingerprint, xml_fingerprint
from dnlab_runtime.libvirt_xml import OWNER_NS
from dnlab_runtime.manifest import RuntimeErrorBase


@pytest.fixture
def pair():
    root=Path(__file__).parent/'fixtures/libvirt'
    requested=(root/'openwrt-i440fx-requested.xml').read_text()
    defined=(root/'openwrt-i440fx-defined.xml').read_text()
    tree=ET.fromstring(requested)
    owner=tree.find('metadata/{'+OWNER_NS+'}owner').attrib
    birth={key:value for key,value in owner.items() if key!='management_port'}
    birth['generation']=int(birth['generation']);birth['uuid']=tree.findtext('uuid')
    return requested,defined,birth


def test_observed_default_expansion_is_equivalent_only_for_definition_admission(pair):
    requested,defined,birth=pair
    assert definition_fingerprint(requested,birth)==definition_fingerprint(defined,birth)
    # Saved original-response evidence retains its precise observed structure.
    assert xml_fingerprint(requested,birth)!=xml_fingerprint(defined,birth)


@pytest.mark.parametrize('fault',['disk','tap','mac','nic-order','memory','usb','balloon','console','extra-disk'])
def test_real_normalization_profile_does_not_hide_configuration_changes(pair,fault):
    requested,defined,birth=pair;tree=ET.fromstring(defined);devices=tree.find('devices')
    if fault=='disk':devices.find('disk/source').set('file','/foreign.qcow2')
    elif fault=='tap':devices.find('interface/target').set('dev','foreign0')
    elif fault=='mac':devices.find('interface/mac').set('address','02:ff:ff:ff:ff:ff')
    elif fault=='nic-order':
        nics=devices.findall('interface');a,b=map(list(devices).index,nics[:2]);devices[a],devices[b]=devices[b],devices[a]
    elif fault=='memory':tree.find('memory').text='262144'
    elif fault=='usb':
        next(c for c in devices.findall('controller') if c.get('type')=='usb').set('model','qemu-xhci')
    elif fault=='balloon':devices.find('memballoon/address').set('slot','0x03')
    elif fault=='console':devices.find('console/source').set('path','/foreign.sock')
    else:devices.append(deepcopy(devices.find('disk')))
    assert definition_fingerprint(requested,birth)!=definition_fingerprint(ET.tostring(tree,encoding='unicode'),birth)


def test_default_profile_is_not_applied_to_an_unqualified_machine(pair):
    requested,defined,birth=pair
    requested=requested.replace('pc-i440fx-10.0','pc-i440fx-9.0')
    defined=defined.replace('pc-i440fx-10.0','pc-i440fx-9.0')
    assert definition_fingerprint(requested,birth)!=definition_fingerprint(defined,birth)


def test_original_owner_remains_required(pair):
    requested,defined,birth=pair
    with pytest.raises(RuntimeErrorBase):
        definition_fingerprint(defined.replace('nonce="'+'d'*32,'nonce="'+'f'*32),birth)
