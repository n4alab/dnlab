"""Apply the transport-scoped upstream virtqueue fix to QEMU 10.0.13.

Upstream a5cff318f06cd06b37224e15ee74d64d1df8b12b fixes
CVE-2026-50626 for virtio-mmio. The 10.0.13 stable backport instead
unconditionally forces *all* virtio queues to 1024, ignoring PCI disk
queue-size. Retain the 1024 override for MMIO on every machine supported by
10.0.13, while honoring PCI device queue sizes. No security fix is removed.

This changes source files only. It never builds, installs or runs QEMU.
"""
from pathlib import Path
import hashlib


def transform(sources):
    replacements = {
        'hw/virtio/virtio.c': (
            '    queue_size = VIRTQUEUE_MAX_SIZE;\n',
            '    BusState *qbus = qdev_get_parent_bus(DEVICE(vdev));\n'
            '    if (qbus && qbus->parent &&\n'
            '        object_property_find(OBJECT(qbus->parent), VIRTIO_QUEUE_SIZE_OVERRIDE)) {\n'
            '        int override = object_property_get_int(OBJECT(qbus->parent),\n'
            '                                               VIRTIO_QUEUE_SIZE_OVERRIDE,\n'
            '                                               &error_abort);\n'
            '        if (override) {\n'
            '            queue_size = override;\n'
            '        }\n'
            '    }\n'),
        'include/hw/virtio/virtio-bus.h': (
            '#define TYPE_VIRTIO_BUS "virtio-bus"\n',
            '#define TYPE_VIRTIO_BUS "virtio-bus"\n'
            '#define VIRTIO_QUEUE_SIZE_OVERRIDE "x-override-queue-size"\n'),
        'include/hw/virtio/virtio-mmio.h': (
            '    VirtIOMMIOQueue vqs[VIRTIO_QUEUE_MAX];\n',
            '    VirtIOMMIOQueue vqs[VIRTIO_QUEUE_MAX];\n'
            '    uint16_t override_queue_size;\n'),
    }
    result = dict(sources)
    for path, (old, new) in replacements.items():
        if result[path].count(old) != 1:
            raise ValueError('QEMU 10.0.13 source context differs: ' + path)
        result[path] = result[path].replace(old, new)
    result['hw/virtio/virtio.c'] = result['hw/virtio/virtio.c'].replace(
        'Always set to max queue size for qemu <11.1.',
        'Retain the maximum queue size only on legacy virtio-mmio.')
    path = 'hw/virtio/virtio-mmio.c'
    old = ('        if (!virtio_queue_get_num(vdev, vdev->queue_sel)) {\n'
           '            return 0;\n'
           '        }\n'
           '        return VIRTQUEUE_MAX_SIZE;\n')
    new = '        return virtio_queue_get_max_num(vdev, vdev->queue_sel);\n'
    prop = ('    DEFINE_PROP_BOOL("force-legacy", VirtIOMMIOProxy, legacy, true),\n')
    if result[path].count(old) != 1 or result[path].count(prop) != 1:
        raise ValueError('QEMU 10.0.13 MMIO source context differs')
    result[path] = result[path].replace(old, new).replace(prop, prop +
        '    DEFINE_PROP_UINT16(VIRTIO_QUEUE_SIZE_OVERRIDE, VirtIOMMIOProxy,\n'
        '                       override_queue_size, 1024),\n')
    return result


PATHS = ('hw/virtio/virtio.c', 'include/hw/virtio/virtio-bus.h',
         'include/hw/virtio/virtio-mmio.h', 'hw/virtio/virtio-mmio.c')


def apply(root):
    root = Path(root)
    before = {name: (root / name).read_text() for name in PATHS}
    after = transform(before)  # Validate every context before any write.
    result = {}
    for name in PATHS:
        path = root / name
        if path.is_symlink():
            raise ValueError('QEMU source symlink refused: ' + name)
    for name in PATHS:
        (root / name).write_text(after[name])
        result[name] = dict(before=hashlib.sha256(before[name].encode()).hexdigest(),
                           after=hashlib.sha256(after[name].encode()).hexdigest())
    return result
