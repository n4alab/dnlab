"""Focused source-backport checks; no QEMU or host installation is executed."""
import importlib.util
from pathlib import Path

import pytest

spec=importlib.util.spec_from_file_location('qemu_queue_fix',
    Path(__file__).resolve().parents[1]/'tools/qemu_10_0_13_pci_queue_fix.py')
fix=importlib.util.module_from_spec(spec);spec.loader.exec_module(fix)


@pytest.fixture
def sources():
    return {
        'hw/virtio/virtio.c':'    queue_size = VIRTQUEUE_MAX_SIZE;\n',
        'include/hw/virtio/virtio-bus.h':'#define TYPE_VIRTIO_BUS "virtio-bus"\n',
        'include/hw/virtio/virtio-mmio.h':'    VirtIOMMIOQueue vqs[VIRTIO_QUEUE_MAX];\n',
        'hw/virtio/virtio-mmio.c':
            '        if (!virtio_queue_get_num(vdev, vdev->queue_sel)) {\n'
            '            return 0;\n'
            '        }\n'
            '        return VIRTQUEUE_MAX_SIZE;\n'
            '    DEFINE_PROP_BOOL("force-legacy", VirtIOMMIOProxy, legacy, true),\n',
    }


def test_override_is_transport_scoped_and_mmio_protection_is_retained(sources):
    result=fix.transform(sources)
    assert 'object_property_find(OBJECT(qbus->parent), VIRTIO_QUEUE_SIZE_OVERRIDE)' in result['hw/virtio/virtio.c']
    assert 'queue_size = VIRTQUEUE_MAX_SIZE;' not in result['hw/virtio/virtio.c']
    assert 'override_queue_size, 1024)' in result['hw/virtio/virtio-mmio.c']
    assert 'return virtio_queue_get_max_num(vdev, vdev->queue_sel);' in result['hw/virtio/virtio-mmio.c']
    assert sources['hw/virtio/virtio.c']=='    queue_size = VIRTQUEUE_MAX_SIZE;\n'


def test_foreign_source_context_refuses_before_writing_any_member(tmp_path,sources):
    sources['hw/virtio/virtio-mmio.c']='foreign source\n'
    for name,value in sources.items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value)
    with pytest.raises(ValueError,match='context differs'):fix.apply(tmp_path)
    assert {name:(tmp_path/name).read_text() for name in sources}==sources


def test_second_application_is_rejected_without_changing_patched_source(tmp_path,sources):
    for name,value in sources.items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(value)
    receipt=fix.apply(tmp_path)
    after={name:(tmp_path/name).read_text() for name in sources}
    assert all(v['before']!=v['after'] for v in receipt.values())
    with pytest.raises(ValueError,match='context differs'):fix.apply(tmp_path)
    assert {name:(tmp_path/name).read_text() for name in sources}==after
