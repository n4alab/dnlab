"""Private host planning for application requests; no host or SDK operations."""
from copy import deepcopy
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase
from dnlab_runtime.vm_application_host import plan_instance
from dnlab_runtime.vm_template import template_digest
from test_vm_template import template, instance
from test_vm_application import request as vm_request


def plan(template, instance, **changes):
    birth = {k: v for k, v in instance['domain'].items() if k not in ('name', 'management_port')}
    birth['template_sha256'] = template_digest(template)
    birth.update(changes)
    spec = vm_request(template)['spec']
    return plan_instance(template, birth, spec, root='/vm/workloads',
                         bundle_root='/templates/synthetic', emulator='/usr/bin/qemu-system-x86_64')


def test_host_plan_preserves_nic_identity_and_pci_order_without_user_host_paths(template, instance):
    before = deepcopy((template, instance))
    value, taps, xml = plan(template, instance)
    assert (template, instance) == before
    assert value['console_path'] == '/vm/workloads/' + instance['domain']['uuid'] + '/console.sock'
    assert value['overlays'] == {'boot': '/vm/workloads/' + instance['domain']['uuid'] + '/boot.qcow2'}
    assert value['interfaces']['p0']['mac'] == '02:00:00:00:00:01'
    assert all(tap['ifindex'] is None and len(tap['name']) <= 15 for tap in taps)
    assert len({tap['name'] for tap in taps}) == len(taps)
    nics = ET.fromstring(xml).findall('devices/interface')
    assert [int(n.find('address').get('slot'), 16) for n in nics] == [5, 6]
    assert all(n.find('target').get('managed') == 'no' for n in nics)


def test_original_birth_reuses_private_paths_and_tap_nonces(template, instance):
    assert plan(template, instance) == plan(template, instance)
    _, first, _ = plan(template, instance)
    _, other, _ = plan(template, instance, uuid='87654321-1234-4234-8234-123456789abc', nonce='e'*32)
    assert not {tap['name'] for tap in first} & {tap['name'] for tap in other}


def test_host_plan_cannot_silently_drop_extra_nic_or_replace_template(template, instance):
    birth = {k: v for k, v in instance['domain'].items() if k not in ('name', 'management_port')}
    birth['template_sha256'] = template_digest(template)
    spec = vm_request(template)['spec']
    spec['interfaces']['extra'] = {'mac': '02:00:00:00:00:03', 'mtu': 1500, 'link_state': 'up'}
    with pytest.raises(RuntimeErrorBase, match='exact original template'):
        plan_instance(template, birth, spec, root='/vm/workloads', bundle_root='/templates/synthetic',
                      emulator='/usr/bin/qemu-system-x86_64')
    with pytest.raises(RuntimeErrorBase, match='exact original template'):
        plan(template, instance, template_sha256='0'*64)
