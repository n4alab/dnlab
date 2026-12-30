"""Application boundary for the qualified VM controllers and existing journal.

No native effects are implemented here. Template resolution and controller
wiring are host-owned capabilities; initial allocation/boot remains exclusively
VMInitialStart. The ordinary operation ledger owns delivery and revisions.
"""
from copy import deepcopy
import json
from xml.etree import ElementTree as ET

from .journal import TERMINAL
from .libvirt_xml import OWNER_NS
from .manifest import Conflict, RuntimeErrorBase, fingerprint
from .vm_initial_start import VMInitialStart
from .vm_request import validate_request
from .vm_template import template_digest, validate_template


def completed_binding(journal, operation, request):
    """Publish the original VM identity from its authenticated completion only."""
    row = journal.db.execute('SELECT * FROM vm_initial_starts WHERE id=?', (operation,)).fetchone()
    if row is None:
        raise Conflict('original completed VM owner missing')
    value = json.loads(row['payload'])
    birth = value['birth']
    if (fingerprint(value) != row['fingerprint'] or value['id'] != operation
            or birth['creator_operation_id'] != operation or value['phase'] != 'running'
            or birth['lab_id'] != request['lab_id'] or birth['node_id'] != request['node_id']
            or birth['template_sha256'] != request['spec']['template_sha256']
            or value['receipt']['birth'] != birth):
        raise Conflict('VM completion differs from original application owner')
    return {'workload_type': 'vm', 'journal_id': journal.identity,
            'creator_operation_id': operation, 'domain_uuid': birth['uuid'],
            'generation': birth['generation'], 'template_sha256': birth['template_sha256'],
            'process_record_sha256': value['receipt']['process_record_sha256'],
            'console_endpoint_sha256': value['receipt']['console_endpoint_sha256']}


class VMApplication:
    def __init__(self, journal, *, resolve_template, prepare_start, observe):
        if not all(callable(fn) for fn in (resolve_template, prepare_start, observe)):
            raise Conflict('original VM application capabilities required')
        self.journal = journal
        self.resolve_template, self.prepare_start, self.observe = resolve_template, prepare_start, observe

    def plan(self, raw):
        request = validate_request(raw)
        template = validate_template(self.resolve_template(request['spec']['template_sha256']))
        spec = request['spec']
        if (template_digest(template) != spec['template_sha256']
                or set(spec['interfaces']) != {nic['id'] for nic in template['hardware']['nics']}
                or spec['management_port'] not in template['management']['eligible_ports']):
            raise Conflict('VM request differs from the original qualified template')
        from .lab_closure import check
        check(self.journal, request)
        prior = self.journal.find_matching_request(request)
        node = self.journal.node(request['lab_id'], request['node_id'])
        if prior is None and (node is not None or request['expected_revision'] != 0):
            raise Conflict('initial VM start requires an unallocated node at revision zero')
        return {'schema_version': 2, 'workload_type': 'vm', 'request_fingerprint': fingerprint(request),
                'mutations_performed': False, 'affected_nodes': [request['node_id']],
                'expected_revision': request['expected_revision'],
                'template_sha256': spec['template_sha256'],
                'hardware': {key: deepcopy(template['hardware'][key]) for key in ('arch', 'machine', 'vcpus', 'memory_mib')},
                'operation': prior}

    def _bound(self, initial, operation, request):
        if not isinstance(initial, VMInitialStart) or initial.journal is not self.journal:
            raise Conflict('original VM initial-start controller and journal required')
        value = initial.read(operation)
        birth = value['birth']
        definition = initial.definitions.read(operation)
        if (birth['creator_operation_id'] != operation or birth['lab_id'] != request['lab_id']
                or birth['node_id'] != request['node_id']
                or birth['template_sha256'] != request['spec']['template_sha256']
                or definition['lab_generation'] != request['lab_generation']
                or definition['request_id'] != request['request_id']):
            raise Conflict('VM controller differs from original application request')
        root = ET.fromstring(definition['xml'])
        owner = root.find('metadata/{' + OWNER_NS + '}owner')
        if owner is None or owner.get('management_port') != request['spec']['management_port']:
            raise Conflict('VM management selection differs from original request')
        interfaces = root.findall('devices/interface')
        nics = value['template']['hardware']['nics']
        if len(interfaces) != len(nics):
            raise Conflict('VM NIC mapping differs from original request')
        for nic, actual in zip(nics, interfaces):
            wanted = request['spec']['interfaces'][nic['id']]
            if (actual.find('mac').get('address') != wanted['mac']
                    or actual.find('mtu').get('size') != str(wanted['mtu'])
                    or actual.find('link').get('state') != wanted['link_state']):
                raise Conflict('VM NIC identity differs from original request')
        return value

    def execute(self, operation):
        original = self.journal.get(operation, private=True)
        request = validate_request(original['payload'])
        if fingerprint(request) != original['hash']:
            raise Conflict('VM application request integrity differs')
        with self.journal.vm_execution_lock(request):
            current = self.journal.get(operation)
            if current['phase'] in TERMINAL:
                return current
            # A daemon restart must not replay a partly executed native call.
            # Explicit reconciliation remains the existing operation contract.
            if current['phase'] != 'queued':
                self.journal.phase(operation, 'recovery_required', 'VM operation interrupted; explicit reconciliation required')
                return self.journal.get(operation)
            try:
                self.plan(request)
                if current['cancel_requested']:
                    self.journal.phase(operation, 'cancelled')
                    return self.journal.get(operation)
                self.journal.phase(operation, 'applying')
                initial = self.prepare_start(operation, deepcopy(request))
                self._bound(initial, operation, request)
                if self.journal.get(operation)['cancel_requested']:
                    raise Conflict('VM cancellation after preparation requires qualified cleanup')
                initial.apply(operation)
                completion = self._bound(initial, operation, request)
                self.journal.finish(operation, request['spec'], 'running', vm_completion=completion)
            except Exception as error:
                detail = str(error) if isinstance(error,RuntimeErrorBase) else type(error).__name__
                self.journal.phase(operation, 'recovery_required',
                    'VM operation requires original-controller reconciliation: ' + detail)
            return self.journal.get(operation)

    def inspect(self, lab, node):
        current = self.journal.node(lab, node)
        if current is None or current['spec'].get('kind') != 'vm':
            raise Conflict('committed VM application owner required')
        row = self.journal.db.execute('SELECT * FROM vm_initial_starts WHERE '
            "json_extract(payload,'$.birth.lab_id')=? AND json_extract(payload,'$.birth.node_id')=?",
            (lab, node)).fetchall()
        if len(row) != 1:
            raise Conflict('unique original VM initial owner required')
        value = json.loads(row[0]['payload'])
        if (fingerprint(value) != row[0]['fingerprint'] or value['phase'] != 'running'
                or value['id'] != row[0]['id'] or value['birth']['creator_operation_id'] != value['id']
                or value['birth']['lab_id'] != lab or value['birth']['node_id'] != node
                or value['birth']['template_sha256'] != current['spec']['template_sha256']
                or value['receipt']['birth'] != value['birth']):
            raise Conflict('original completed VM application receipt differs')
        observed = self.observe(value['id'], deepcopy(value['receipt']))
        if (not isinstance(observed, dict)
                or set(observed) != {'domain_uuid', 'state', 'process_record_sha256'}
                or observed['domain_uuid'] != value['birth']['uuid']
                or observed['process_record_sha256'] != value['receipt']['process_record_sha256']
                or observed['state'] not in ('running', 'paused', 'stopped', 'absent')):
            raise Conflict('live VM observation differs from original generation')
        return {'lab_id': lab, 'node_id': node, 'revision': current['revision'],
                'journal_id': self.journal.identity, 'guest_readiness': 'unknown',
                'workload_type': 'vm', 'committed_state': current['state'],
                'observed_state': observed['state'], 'domain_uuid': value['birth']['uuid'],
                'generation': value['birth']['generation'],
                'template_sha256': value['birth']['template_sha256'],
                'console_endpoint_sha256': value['receipt']['console_endpoint_sha256']}
