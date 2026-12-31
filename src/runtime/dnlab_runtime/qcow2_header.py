"""Read bounded storage identity fields, not qcow2 allocation-table consistency.

Follows QEMU's interop/qcow2 specification. No backing file is opened here.
The caller owns the FD, verifies the base separately and qualifies any writer.
"""
import os
import struct
import hashlib

from .vm_template import require


def inspect_header(fd, *, allow_dirty=False, snapshot=None):
    initial = os.pread(fd, 104, 0)
    require(len(initial) >= 72 and initial[:4] == b'QFI\xfb', 'complete qcow2 header required')
    version = struct.unpack_from('>I', initial, 4)[0]
    backing, length, bits = struct.unpack_from('>QII', initial, 8)
    size, crypt = struct.unpack_from('>QI', initial, 24)
    snapshots = struct.unpack_from('>I', initial, 60)[0]
    require(version in (2, 3) and 9 <= bits <= 21 and 0 < size < 2**63 and crypt == 0
            and snapshots == (1 if snapshot is not None else 0),
            'qualified unencrypted qcow2 layout with only the original disk baseline required')
    header_length = 72
    dirty = False
    if version == 3:
        require(len(initial) == 104, 'complete version-3 qcow2 header required')
        incompatible, compatible, autoclear = struct.unpack_from('>QQQ', initial, 72)
        header_length = struct.unpack_from('>I', initial, 100)[0]
        require(incompatible & ~1 == 0 and compatible == 0 and autoclear == 0
                and header_length in (104, 112), 'unsupported qcow2 features or header version')
        dirty = bool(incompatible & 1)
    require(allow_dirty or not dirty, 'dirty qcow2 requires an original qualified writer')
    cluster = os.pread(fd, 1 << bits, 0)
    require(len(cluster) == 1 << bits, 'complete first qcow2 cluster required')
    before, after = bytearray(initial), bytearray(cluster[:len(initial)])
    if version == 3 and allow_dirty:
        dirty = dirty or bool(after[79] & 1)
        before[79] &= ~1; after[79] &= ~1
    require(before == after, 'qcow2 header changed during observation')
    if header_length > 104:
        require(cluster[104:header_length] == b'\0' * (header_length - 104), 'unsupported qcow2 compression/header fields')
    require((backing == 0 and length == 0) or (0 < length <= 4096
            and header_length <= backing and backing + length <= len(cluster)), 'bounded qcow2 backing filename required')
    limit = backing or len(cluster)
    offset = header_length
    extensions = {}
    while offset + 8 <= limit:
        kind, count = struct.unpack_from('>II', cluster, offset)
        offset += 8
        if kind == 0:
            require(count == 0, 'malformed qcow2 extension terminator')
            break
        end = offset + count
        require(kind not in extensions and end <= limit and kind not in (0x44415441, 0x0537BE77, 0x23852875),
                'duplicate, truncated or unsupported qcow2 storage extension')
        extensions[kind] = cluster[offset:end]
        offset = (end + 7) & ~7
    else:
        require(False, 'qcow2 extension terminator missing')
    name = os.fsdecode(cluster[backing:backing + length]) if backing else None
    require(name is None or '\0' not in name, 'qcow2 backing filename contains NUL')
    raw_format = extensions.get(0xE2792ACA)
    require(raw_format is None or raw_format in (b'raw', b'qcow2'), 'unsupported qcow2 backing format')
    result=dict(format='qcow2', virtual_size=size, backing_path=name,
                backing_format=raw_format.decode('ascii') if raw_format else None, dirty=dirty)
    if snapshot is not None:
        observed=disk_snapshot(fd)
        require(observed['name']==snapshot if isinstance(snapshot,str) else observed==snapshot,
                'original qcow2 disk baseline differs')
    return result


def disk_snapshot(fd, *, pristine=False, active=False):
    """One bounded disk-only baseline; never admit arbitrary VM snapshots."""
    header=os.pread(fd,104,0)
    require(len(header)==104 and header[:4]==b'QFI\xfb','complete qcow2 baseline header required')
    count,offset=struct.unpack_from('>IQ',header,60)
    bits=struct.unpack_from('>I',header,20)[0];size=struct.unpack_from('>Q',header,24)[0]
    require(count==1 and 9<=bits<=21,'one original qcow2 disk baseline required')
    cluster=1<<bits;length=os.fstat(fd).st_size
    require(offset>=cluster and offset%cluster==0 and offset+40<=length,'bounded qcow2 baseline table required')
    record=os.pread(fd,40,offset)
    require(len(record)==40,'complete qcow2 baseline record required')
    l1,entries,id_size,name_size=struct.unpack_from('>QIHH',record,0)
    state,extra=struct.unpack_from('>II',record,32)
    require(0<entries<=131072 and l1>=cluster and l1%cluster==0 and l1+entries*8<=length
            and 0<id_size<=64 and 0<name_size<=128 and state==0 and 16<=extra<=64,
            'bounded disk-only qcow2 baseline fields required')
    raw=os.pread(fd,40+extra+id_size+name_size,offset)
    require(len(raw)==40+extra+id_size+name_size and struct.unpack_from('>QQ',raw,40)==(0,size),
            'qcow2 baseline disk size or VM state differs')
    try:
        identity=raw[40+extra:40+extra+id_size].decode('ascii')
        name=raw[40+extra+id_size:].decode('ascii')
    except UnicodeError:require(False,'canonical qcow2 baseline name required')
    require(identity.isdecimal() and int(identity)>0 and name.startswith('dnlab-pristine-')
            and len(name)==len('dnlab-pristine-')+32
            and all(c in '0123456789abcdef' for c in name[len('dnlab-pristine-'):]),
            'original qcow2 baseline identity required')
    if pristine or active:
        target=l1;number=entries
        if active:number,target=struct.unpack_from('>IQ',header,36)
        require(number==entries and target>=cluster and target%cluster==0 and target+number*8<=length,
                'bounded original qcow2 disk map required')
        data=os.pread(fd,number*8,target)
        require(len(data)==number*8 and not any(data),'pristine qcow2 disk map required')
    require(os.pread(fd,40+extra+id_size+name_size,offset)==raw,'qcow2 baseline changed during read')
    return dict(id=identity,name=name,l1_offset=l1,l1_entries=entries,table_offset=offset,
                table_sha256=hashlib.sha256(raw).hexdigest(),virtual_size=size)


def pristine_map(fd):
    header=os.pread(fd,104,0)
    require(len(header)==104 and header[:4]==b'QFI\xfb','complete pristine qcow2 header required')
    entries,offset=struct.unpack_from('>IQ',header,36)
    bits=struct.unpack_from('>I',header,20)[0]
    require(9<=bits<=21 and 0<entries<=131072 and offset>=1<<bits and offset%(1<<bits)==0
            and offset+entries*8<=os.fstat(fd).st_size,'bounded pristine qcow2 disk map required')
    data=os.pread(fd,entries*8,offset)
    require(len(data)==entries*8 and not any(data),'pristine qcow2 disk map required')
