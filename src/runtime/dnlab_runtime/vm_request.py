"""VM-only application requests; host paths and native handles stay private."""
import json
import re
import uuid

from .manifest import RuntimeErrorBase, canonical, identifier


def validate_request(value):
    required = {'schema_version', 'request_id', 'lab_id', 'node_id',
                'lab_generation', 'expected_revision', 'action', 'spec'}
    if isinstance(value,dict) and (value.get('action') in ('stop','remove','wipe')
            or value.get('action')=='start' and value.get('expected_revision')!=0):
        required.add('binding')
    if not isinstance(value, dict) or set(value) != required:
        raise RuntimeErrorBase('complete VM application request required')
    if type(value['schema_version']) is not int or value['schema_version'] != 2:
        raise RuntimeErrorBase('VM application schema_version must be 2')
    for key in ('request_id', 'lab_id', 'node_id'):
        identifier(value[key], key)
    if type(value['lab_generation']) is not int or value['lab_generation'] < 1:
        raise RuntimeErrorBase('positive VM lab generation required')
    if type(value['expected_revision']) is not int or value['expected_revision'] < 0:
        raise RuntimeErrorBase('nonnegative VM revision required')
    if value['action'] not in ('start','stop','remove','wipe'):
        raise RuntimeErrorBase('supported VM actions: start, stop, remove, wipe')
    if 'binding' in required:validate_binding(value['binding'])
    spec = value['spec']
    if (not isinstance(spec, dict)
            or set(spec) != {'kind', 'template_sha256', 'management_port', 'interfaces'}
            or spec['kind'] != 'vm'
            or not isinstance(spec['template_sha256'], str)
            or not re.fullmatch('[0-9a-f]{64}', spec['template_sha256'])):
        raise RuntimeErrorBase('immutable VM template reference required')
    identifier(spec['management_port'], 'management_port')
    interfaces = spec['interfaces']
    if not isinstance(interfaces, dict) or not 1 <= len(interfaces) <= 256:
        raise RuntimeErrorBase('explicit VM NIC identities required')
    macs = set()
    for port, nic in interfaces.items():
        identifier(port, 'VM port')
        if not isinstance(nic, dict) or set(nic) != {'mac', 'mtu', 'link_state'}:
            raise RuntimeErrorBase('complete VM MAC, MTU and carrier required')
        mac = nic['mac']
        if (not isinstance(mac, str) or not re.fullmatch('[0-9a-f]{2}(?::[0-9a-f]{2}){5}', mac)
                or int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00' or mac in macs):
            raise RuntimeErrorBase('distinct canonical unicast VM MACs required')
        macs.add(mac)
        if type(nic['mtu']) is not int or not 576 <= nic['mtu'] <= 9216 or nic['link_state'] not in ('up', 'down'):
            raise RuntimeErrorBase('invalid VM MTU or carrier')
    if spec['management_port'] not in interfaces:
        raise RuntimeErrorBase('management port must belong to this VM')
    return json.loads(canonical(value))


def validate_binding(value):
    names={'workload_type','journal_id','creator_operation_id','domain_uuid','generation',
           'template_sha256','process_record_sha256','console_endpoint_sha256'}
    if (not isinstance(value,dict) or set(value)!=names or value['workload_type']!='vm'
            or any(not isinstance(value[k],str) or not re.fullmatch('[0-9a-f]{32}',value[k])
                   for k in ('journal_id','creator_operation_id'))
            or type(value['generation']) is not int or value['generation']<1
            or any(not isinstance(value[k],str) or not re.fullmatch('[0-9a-f]{64}',value[k])
                   for k in ('template_sha256','process_record_sha256','console_endpoint_sha256'))):
        raise RuntimeErrorBase('original VM publication binding required')
    try:
        domain=uuid.UUID(value['domain_uuid'])
        if not domain.int or str(domain)!=value['domain_uuid']:raise ValueError()
    except (ValueError,TypeError,AttributeError):
        raise RuntimeErrorBase('canonical original VM UUID required') from None
    return value


def parent_matches(journal, birth):
    """The native allocator may share only its own authenticated queued intent."""
    from .manifest import fingerprint
    row = journal.db.execute('SELECT * FROM operations WHERE id=?',
                             (birth['creator_operation_id'],)).fetchone()
    if row is None:
        return False
    request = validate_request(json.loads(row['payload']))
    if (request['action']!='start' or fingerprint(request) != row['hash'] or row['lab'] != request['lab_id']
            or row['node'] != request['node_id'] or row['request_id'] != request['request_id']
            or birth['lab_id'] != request['lab_id'] or birth['node_id'] != request['node_id']
            or birth['template_sha256'] != request['spec']['template_sha256']):
        raise RuntimeErrorBase('original VM application owner differs')
    from .lab_closure import check
    check(journal, request)
    return True


def established_matches(journal,birth,current):
    """Recognize a committed VM owner, never a container or an unbound node."""
    from .manifest import fingerprint
    if not current or current['spec'].get('kind')!='vm' or not parent_matches(journal,birth):return False
    row=journal.db.execute('SELECT phase,payload FROM operations WHERE id=?',(birth['creator_operation_id'],)).fetchone()
    if row['phase']!='completed' or json.loads(row['payload'])['spec']!=current['spec']:return False
    native=journal.db.execute('SELECT payload,fingerprint FROM vm_initial_starts WHERE id=?',(birth['creator_operation_id'],)).fetchone()
    if native is None:return False
    value=json.loads(native['payload'])
    return fingerprint(value)==native['fingerprint'] and value['birth']==birth and value['phase']=='running'


def lifecycle_matches(journal,birth,operation):
    from .manifest import fingerprint
    from .vm_application import original_binding
    row=journal.db.execute('SELECT * FROM operations WHERE id=?',(operation,)).fetchone()
    if row is None:return False
    raw=json.loads(row['payload'])
    if raw.get('schema_version')!=2:return False
    request=validate_request(raw)
    if request['action'] not in ('stop','remove'):return False
    if (fingerprint(request)!=row['hash'] or row['lab']!=birth['lab_id'] or row['node']!=birth['node_id']):
        raise RuntimeErrorBase('original VM lifecycle owner differs')
    binding=original_binding(journal,request)
    return (binding['creator_operation_id']==birth['creator_operation_id'] and binding['domain_uuid']==birth['uuid']
            and binding['generation']==birth['generation'] and binding['template_sha256']==birth['template_sha256'])
