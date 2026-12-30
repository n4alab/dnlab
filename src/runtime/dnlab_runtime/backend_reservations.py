"""One logical node owner across Docker and libvirt in the existing journal.

Existing operation/birth records are the reservations: no second ownership
ledger is introduced. Mutating callers must check inside BEGIN IMMEDIATE, so
native submission and VM preparation cannot both win on different connections.
Workload resource release is not implemented, so definition, retirement and
stream records stay held even after definition-only undefine.
"""
import json
import re
from xml.etree import ElementTree as ET

from .manifest import Conflict, RuntimeErrorBase, fingerprint


class BackendOwnershipConflict(Conflict):
    pass


def verify_vm_tap_claims(journal, *, operations=None):
    """Authenticate affected claims, or the complete set at allocation/cleanup.

    Ordinary owner reads need not decode all other TAP history. Unattributable
    orphan claims still block every admission; allocation and global cleanup
    retain the complete namespace/collision validation via the default call.
    """
    tables={row[0] for row in journal.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {'vm_tap_intents','vm_tap_ifindices'} & tables:return
    try:
        if operations is not None:
            if (type(operations) is not tuple or any(not isinstance(op,str) or not op for op in operations)
                    or len(set(operations))!=len(operations)):raise ValueError('claim scope')
            if 'vm_tap_ifindices' in tables:
                orphan=('SELECT 1 FROM vm_tap_ifindices c LEFT JOIN vm_tap_intents t '
                        'ON t.id=c.operation_id WHERE t.id IS NULL LIMIT 1'
                        if 'vm_tap_intents' in tables else 'SELECT 1 FROM vm_tap_ifindices LIMIT 1')
                if journal.db.execute(orphan).fetchone() is not None:raise ValueError('orphan claims')
        def suffix(column):
            if operations is None:return '',()
            if not operations:return ' WHERE 0',()
            return ' WHERE '+column+' IN ('+','.join('?' for _ in operations)+')',operations
        wanted=set();scoped=set()
        if 'vm_tap_intents' in tables:
            where,parameters=suffix('id')
            for row in journal.db.execute('SELECT * FROM vm_tap_intents'+where,parameters):
                value=json.loads(row['payload'])
                if fingerprint(value)!=row['fingerprint'] or value['id']!=row['id']:raise ValueError('integrity')
                persistent=value.get('protocol')=='linux-persistent-tap-v1'
                for item in value['items']:
                    tap=item['spec']['tap']
                    if persistent:
                        if tap['ifindex'] is not None:raise ValueError('kernel-assigned ifindex')
                        if item['birth'] is None or value['phase']=='removed':continue
                        index=item['birth']['kernel']['link']['ifindex']
                    else:index=tap['ifindex']
                    if type(index) is not int or index<=0:raise ValueError('ifindex')
                    from .vm_tap_device import context
                    scope=context(value['context'])
                    key=(scope['boot_id'],scope['device'],scope['inode'],index)
                    if key in scoped:raise ValueError('duplicate scoped ifindex')
                    scoped.add(key)
                    wanted.add((index,value['id'],tap['name']))
        actual=set()
        if 'vm_tap_ifindices' in tables:
            where,parameters=suffix('operation_id')
            actual={tuple(row) for row in journal.db.execute(
                'SELECT ifindex,operation_id,interface_name FROM vm_tap_ifindices'+where,parameters)}
        if actual!=wanted:raise ValueError('claims')
    except (ValueError,KeyError,TypeError) as error:
        raise BackendOwnershipConflict('VM TAP ifindex reservation lineage requires qualified recovery') from error


def _reservation_rows(journal, table, lab, node, domain_uuid, owners):
    """Select related owners in SQLite before decoding/authenticating history.

    Inspect both indexed ownership and payload ownership: disagreement must not
    hide a record from either owner. Unattributable payloads remain fail-closed.
    Unrelated, attributable history is verified by its own operation, not every
    VM field read. The existing resources UNIQUE keys still exclude collisions.
    """
    columns={row['name'] for row in journal.db.execute(f'PRAGMA table_info({table})')}
    clauses=[];parameters=[]
    if {'lab','node'} <= columns:
        clauses.append('(lab=? AND node=?)');parameters.extend((lab,node))
    uuids={uuid for _,uuid in owners}
    if domain_uuid is not None:uuids.add(domain_uuid)
    if 'domain_uuid' in columns and uuids:
        values=sorted(uuids);clauses.append('domain_uuid IN ('+','.join('?' for _ in values)+')');parameters.extend(values)
    operations=sorted(operation for operation,_ in owners)
    if operations:
        for column in ('id','definition_id','operation_id'):
            if column in columns:
                clauses.append(column+' IN ('+','.join('?' for _ in operations)+')');parameters.extend(operations)
    unknown=' OR '.join(f"json_type(payload,'$.birth.{key}') IS NOT 'text' OR json_extract(payload,'$.birth.{key}')=''"
                        for key in ('lab_id','node_id','uuid'))
    clauses.append("CASE WHEN json_valid(payload) THEN ("+unknown+
                   " OR (json_extract(payload,'$.birth.lab_id')=? AND json_extract(payload,'$.birth.node_id')=?)"
                   " OR json_extract(payload,'$.birth.uuid')=?) ELSE 1 END")
    parameters.extend((lab,node,domain_uuid))
    return journal.db.execute(f'SELECT * FROM {table} WHERE '+ ' OR '.join(clauses)+' ORDER BY id',parameters)


def vm_reservations(journal, lab, node, *, domain_uuid=None):
    with journal.lock:
        verify_vm_tap_claims(journal,operations=())
        tables = {row[0] for row in journal.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        owners=[]
        if 'vm_definition_intents' in tables:
            owners=[tuple(row) for row in journal.db.execute(
                'SELECT id,domain_uuid FROM vm_definition_intents WHERE (lab=? AND node=?) OR domain_uuid=?',
                (lab,node,domain_uuid))]
        result = []
        for table in ('vm_definition_intents', 'vm_event_streams', 'vm_storage_intents', 'vm_definition_retirements',
                      'vm_tap_intents','vm_tap_actors','vm_tap_creators','vm_tap_tasks','vm_runtime_references',
                      'vm_directory_intents','vm_initial_starts','vm_shutdown_intents','vm_storage_retirements','vm_tap_retirements','vm_console_endpoints','vm_directory_retirements','vm_tap_handoffs'):
            if table not in tables:continue
            for row in _reservation_rows(journal,table,lab,node,domain_uuid,owners):
                try:
                    value = json.loads(row['payload'])
                    if fingerprint(value) != row['fingerprint']:raise ValueError('integrity')
                    from .vm_events import validate_birth
                    birth = value['birth']; validate_birth(birth)
                    if table == 'vm_definition_intents' and (row['lab'] != birth['lab_id']
                            or row['node'] != birth['node_id'] or row['id'] != birth['creator_operation_id']
                            or row['domain_uuid'] != birth['uuid']):raise ValueError('owner')
                    if table == 'vm_event_streams' and row['domain_uuid'] != birth['uuid']:raise ValueError('owner')
                    if table == 'vm_storage_intents' and (row['domain_uuid'] != birth['uuid']
                            or row['id'] != birth['creator_operation_id']):raise ValueError('owner')
                    if table == 'vm_initial_starts' and (row['id'] != birth['creator_operation_id']
                            or value['id'] != row['id'] or value['phase'] not in ('pending','running')):
                        raise ValueError('owner')
                    if table == 'vm_shutdown_intents' and (row['definition_id'] != birth['creator_operation_id']
                            or value['definition_id'] != row['definition_id'] or value['id'] != row['id']
                            or row['boot_source_id'] != value['original']['boot']['source_id']
                            or value['original']['birth'] != birth):raise ValueError('owner')
                    if table == 'vm_directory_retirements' and (row['id'] != value['id']
                            or row['definition_id'] != birth['creator_operation_id']
                            or value['directory']['birth'] != birth or value['definition']['birth'] != birth
                            or value['retirement']['birth'] != birth):raise ValueError('owner')
                    if table == 'vm_console_endpoints' and (row['id'] != value['id']
                            or row['definition_id'] != birth['creator_operation_id']
                            or value['definition_id'] != row['definition_id']
                            or value['source_id'] != row['source_id']):raise ValueError('owner')
                    if table in ('vm_storage_retirements','vm_tap_retirements') and (row['id'] != value['id']
                            or row['definition_id'] != birth['creator_operation_id']
                            or value['storage' if table == 'vm_storage_retirements' else 'tap_set']['birth'] != birth
                            or value['definition']['birth'] != birth
                            or value['retirement']['birth'] != birth):raise ValueError('owner')
                    if table == 'vm_directory_intents' and (row['domain_uuid'] != birth['uuid']
                            or row['id'] != birth['creator_operation_id'] or value['id'] != row['id']
                            or value['spec']['path'] != row['path']):raise ValueError('owner')
                    if table == 'vm_tap_intents' and (row['domain_uuid'] != birth['uuid']
                            or row['id'] != birth['creator_operation_id']):raise ValueError('owner')
                    if table == 'vm_tap_intents':verify_vm_tap_claims(journal,operations=(row['id'],))
                    if table == 'vm_tap_handoffs' and (row['id'] != value['id']
                            or row['id'] != birth['creator_operation_id'] or row['domain_uuid'] != birth['uuid']
                            or value['tap_set']['birth'] != birth):raise ValueError('owner')
                    if table == 'vm_tap_actors' and (row['domain_uuid'] != birth['uuid']
                            or row['id'] != birth['creator_operation_id'] or value['id'] != row['id']
                            or value['command']['birth'] != birth or value['command']['operation_id'] != row['id']):
                        raise ValueError('owner')
                    if table == 'vm_tap_creators' and (value['id'] != row['id']
                            or value['spec']['tap']['nonce'] != row['id'] or value['operation_id'] != row['operation_id']
                            or row['operation_id'] != birth['creator_operation_id']):raise ValueError('owner')
                    if table == 'vm_tap_tasks' and (row['id'] != birth['creator_operation_id']
                            or row['domain_uuid'] != birth['uuid'] or value['id'] != row['id']
                            or value['phase'] != row['phase']):raise ValueError('owner')
                    if table == 'vm_runtime_references' and (value['id'] != row['id']
                            or value['reference']['token'] != row['id'] or row['operation_id'] != birth['creator_operation_id']
                            or row['domain_uuid'] != birth['uuid'] or value['command']['birth'] != birth
                            or value['command']['operation_id'] != row['operation_id']):raise ValueError('owner')
                    if table == 'vm_definition_retirements' and (row['id'] != value['id']
                            or row['definition_id'] != birth['creator_operation_id']
                            or value['definition']['birth'] != birth
                            or value['definition_sha256'] != fingerprint(value['definition'])):raise ValueError('owner')
                except (ValueError, KeyError, TypeError, RuntimeErrorBase) as error:
                    raise BackendOwnershipConflict('VM backend reservation requires qualified recovery') from error
                if ((birth['lab_id'] == lab and birth['node_id'] == node)
                        or domain_uuid is not None and birth['uuid'] == domain_uuid):
                    result.append({'table': table, 'birth': birth, 'fingerprint': row['fingerprint']})
        return result


def tap_keys(xml):
    """Host-local interface reservations, derived from the original request XML."""
    interfaces = ET.fromstring(xml).findall('devices/interface')
    keys = []
    for interface in interfaces:
        targets = interface.findall('target')
        if (interface.get('type') != 'ethernet' or len(targets) != 1
                or targets[0].get('managed') != 'no'):
            raise BackendOwnershipConflict('qualified unmanaged TAP inventory required')
        name = targets[0].get('dev', '')
        if (not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,14}', name)
                or name.startswith(('vnet', 'vif', 'macvtap', 'macvlan'))):
            raise BackendOwnershipConflict('qualified TAP name required')
        keys.append('interface:' + name)
    if not keys or len(set(keys)) != len(keys):
        raise BackendOwnershipConflict('distinct nonempty TAP inventory required')
    return set(keys)


def storage_keys(xml):
    """Reserve writable disk/NVRAM paths, never immutable backing assets."""
    from .libvirt_xml import absolute
    root = ET.fromstring(xml)
    paths = []
    for disk in root.findall('devices/disk'):
        sources = disk.findall('source')
        if (disk.get('type') != 'file' or disk.get('device') != 'disk'
                or len(sources) != 1 or set(sources[0].attrib) != {'file'}
                or disk.find('readonly') is not None or disk.find('shareable') is not None):
            raise BackendOwnershipConflict('exclusive writable VM disk paths required')
        paths.append(absolute(sources[0].get('file')))
    for nvram in root.findall('os/nvram'):
        paths.append(absolute(nvram.text))
    if not paths or len(paths) != len(set(paths)):
        raise BackendOwnershipConflict('distinct writable VM storage paths required')
    return {'storage:' + path for path in paths}


def verify_tap_reservations(journal, birth, xml):
    expected = tap_keys(xml) | storage_keys(xml)
    rows = journal.db.execute('SELECT key,operation_id FROM resources WHERE lab=? AND node=?',
        (birth['lab_id'], birth['node_id'])).fetchall()
    if ({row['key'] for row in rows} != expected
            or any(row['operation_id'] != birth['creator_operation_id'] for row in rows)):
        raise BackendOwnershipConflict('original VM TAP reservations differ or storage reservations changed; qualified recovery required')


def available(journal, lab, node, backend, *, vm_birth=None):
    if backend not in ('docker', 'libvirt'):raise BackendOwnershipConflict('unknown node backend')
    with journal.lock:
        reservations = vm_reservations(journal, lab, node,
            domain_uuid=vm_birth.get('uuid') if backend=='libvirt' and isinstance(vm_birth,dict) else None)
        if backend == 'docker':
            if reservations:raise BackendOwnershipConflict('node is reserved by VM definition or recovery')
            return reservations
        if vm_birth is None or any(row['birth'] != vm_birth for row in reservations):
            raise BackendOwnershipConflict('node is reserved by another VM generation')
        current = journal.node(lab, node)
        from .vm_request import established_matches,parent_matches,lifecycle_matches
        established=established_matches(journal,vm_birth,current)
        if current and current['state'] != 'stopped' and not established:
            raise BackendOwnershipConflict('node is owned by a container workload')
        pending = journal.db.execute("SELECT id FROM operations WHERE lab=? AND node=? AND phase NOT IN ('completed','cancelled','failed')", (lab,node)).fetchall()
        if pending:
            pending = [row for row in pending if not (
                row['id']==vm_birth['creator_operation_id'] and parent_matches(journal,vm_birth)
                or established and lifecycle_matches(journal,vm_birth,row['id']))]
        birth = journal.db.execute('SELECT phase FROM workload_generations WHERE lab=? AND node=? ORDER BY generation DESC LIMIT 1', (lab,node)).fetchone()
        resources = journal.db.execute('SELECT 1 FROM resources WHERE lab=? AND node=? LIMIT 1', (lab,node)).fetchone()
        definitions = [row for row in reservations if row['table'] == 'vm_definition_intents']
        if definitions:
            original = journal.db.execute('SELECT payload FROM vm_definition_intents WHERE id=?',
                (vm_birth['creator_operation_id'],)).fetchone()
            verify_tap_reservations(journal, vm_birth, json.loads(original['payload'])['xml'])
            resources = None
        stop = journal.db.execute('SELECT 1 FROM stop_reservations WHERE lab=? AND node=? LIMIT 1', (lab,node)).fetchone()
        if pending or resources or stop or birth and birth['phase'] != 'cleaned' or current and birth is None and not established:
            raise BackendOwnershipConflict('node container operation or qualified cleanup is still pending')
        return reservations
