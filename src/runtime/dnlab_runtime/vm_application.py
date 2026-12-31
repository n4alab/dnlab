"""Application boundary for the qualified VM controllers and existing journal.

No native effects are implemented here. Template resolution and controller
wiring are host-owned capabilities; initial allocation/boot remains exclusively
VMInitialStart. The ordinary operation ledger owns delivery and revisions.
"""
from copy import deepcopy
import json
import re
from xml.etree import ElementTree as ET

from .journal import TERMINAL
from .libvirt_xml import OWNER_NS
from .manifest import Conflict, RuntimeErrorBase, canonical, fingerprint
from .vm_initial_start import VMInitialStart
from .vm_request import validate_request
from .vm_template import template_digest, validate_template


def completed_binding(journal, operation, request):
    """Publish the original VM identity from its authenticated completion only."""
    if request['action']!='start':return original_binding(journal,request)
    if request['expected_revision']:
        receipt=restart_receipt(journal,operation,request)
        return {**request['binding'],'process_record_sha256':receipt['process_record_sha256'],
                'console_endpoint_sha256':receipt['console_endpoint_sha256']}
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


def restart_receipt(journal,operation,request):
    """Read the existing boot history and serial receipt for this exact restart.

    Historical start receipts are never overwritten by the next incarnation.
    This performs no process discovery, native call or allocation admission.
    """
    from .vm_definition import VMDefinitionDriver
    from .vm_console_endpoint import read as endpoint_receipt
    from .vm_directories import VMDirectories
    binding=original_binding(journal,request);creator=binding['creator_operation_id']
    reader=VMDefinitionDriver.__new__(VMDefinitionDriver);reader.journal=journal
    value=reader.read(creator);history=value.get('boot_history',[])
    entries=[i for i,entry in enumerate(history) if entry['request_id']==operation]
    if len(entries)!=1:raise Conflict('original application restart history required')
    index=entries[0];entry=history[index]
    from .vm_shutdown import _read as read_shutdown
    shutdown=read_shutdown(journal,entry['shutdown_id'])
    boot=value['boot'] if index==len(history)-1 else history[index+1]['boot']
    if (fingerprint(entry['boot']['process_record'])!=binding['process_record_sha256']
            or shutdown['phase']!='completed' or shutdown['birth']!=value['birth']
            or shutdown['original']['boot']!=entry['boot'] or shutdown['proof']!=entry['shutdown']
            or boot['phase']!='running' or boot['source_id']!=entry['next_source_id']
            or boot['reference']['birth']!=value['birth'] or boot['process_record']['birth']!=value['birth']
            or boot['process_record']==entry['boot']['process_record']):
        raise Conflict('original restart process or source differs')
    # The console authenticates the complete running definition at capture.
    # Reconstruct that historical view from immutable boot history, including
    # after subsequent shutdown/removal, without inventing a live process.
    snapshot=deepcopy(value);snapshot.pop('retirement',None);snapshot['phase']='defined'
    snapshot['boot']=deepcopy(boot);snapshot['boot_history']=deepcopy(history[:index+1])
    row=journal.db.execute('SELECT * FROM vm_directory_intents WHERE id=?',(creator,)).fetchone()
    if row is None:raise Conflict('original restart directory receipt required')
    directory=json.loads(row['payload'])
    if (fingerprint(directory)!=row['fingerprint'] or directory['id']!=creator
            or directory['birth']!=value['birth'] or row['domain_uuid']!=value['birth']['uuid']
            or directory['definition_sha256']!=value['request_fingerprint']
            or row['path']!=directory['spec']['path'] or directory['phase']!='ready'):
        raise Conflict('original restart directory lineage differs')
    VMDirectories._proof(directory,directory['proof'])
    endpoint=endpoint_receipt(journal,snapshot,directory)
    if endpoint is None:raise Conflict('verified original restart console receipt required')
    resources=dict(request_fingerprint=value['request_fingerprint'],session_sha256=value['session_sha256'],
                   assets_verified=True,overlays_verified=True,endpoints_verified=True)
    return dict(birth=deepcopy(value['birth']),definition_sha256=value['request_fingerprint'],
                reference=deepcopy(boot['reference']),process_record_sha256=fingerprint(boot['process_record']),
                resource_sha256=fingerprint(resources),console_endpoint_sha256=fingerprint(endpoint))


def start_operations(journal,lab,node):
    for row in journal.db.execute("SELECT id,payload,hash FROM operations WHERE lab=? AND node=? AND phase='completed' ORDER BY rowid DESC",(lab,node)).fetchall():
        request=validate_request(json.loads(row['payload']))
        if fingerprint(request)!=row['hash']:raise Conflict('original VM application start integrity differs')
        if request['action']=='start':yield row['id'],request


def retained_receipt(journal,creator):
    original=journal.get(creator,private=True)['payload']
    operation,request=next(start_operations(journal,original['lab_id'],original['node_id']))
    if request['expected_revision']:return restart_receipt(journal,operation,request)
    completed_binding(journal,operation,request)
    return json.loads(journal.db.execute('SELECT payload FROM vm_initial_starts WHERE id=?',(creator,)).fetchone()[0])['receipt']


def original_binding(journal, request):
    """Established ownership, without reopening allocation admission."""
    binding=request['binding']
    row=journal.db.execute('SELECT * FROM operations WHERE id=?',(binding['creator_operation_id'],)).fetchone()
    if row is None:raise Conflict('original VM application start owner missing')
    original=validate_request(json.loads(row['payload']))
    if (row['phase']!='completed' or original['action']!='start'
            or fingerprint(original)!=row['hash'] or row['lab']!=request['lab_id']
            or row['node']!=request['node_id'] or original['spec']!=request['spec']
            or original['lab_generation']!=request['lab_generation']):
        raise Conflict('original VM application binding differs')
    # Only the preceding start owns this revision. Do not authenticate every
    # unrelated historical incarnation during an ordinary observation.
    prior=next(((operation,start) for operation,start in start_operations(journal,request['lab_id'],request['node_id'])
                if start['expected_revision']<request['expected_revision']),None)
    if prior is None or completed_binding(journal,*prior)!=binding:
        raise Conflict('current VM incarnation binding required')
    return deepcopy(binding)


def lifecycle_owner(journal,request):
    binding=original_binding(journal,request)
    node=journal.node(request['lab_id'],request['node_id'])
    expected='running' if request['action']=='stop' else 'stopped'
    if (node is None or node['revision']!=request['expected_revision']
            or node['spec']!=request['spec'] or node['state']!=expected):
        raise Conflict('VM lifecycle requires the original node revision and '+expected+' state')
    starts=list(start_operations(journal,request['lab_id'],request['node_id']))
    if not starts or completed_binding(journal,*starts[0])!=binding:
        raise Conflict('current VM incarnation binding required')
    return binding


def owned_domain_uuids(journal,host_id):
    """Existing acknowledged application domains, never discovery/adoption."""
    from .vm_definition import VMDefinitionDriver
    if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_definition_intents'").fetchone() is None:return []
    reader=VMDefinitionDriver.__new__(VMDefinitionDriver);reader.journal=journal
    result=[]
    for row in journal.db.execute("SELECT id FROM vm_definition_intents WHERE json_extract(payload,'$.phase') IS NOT 'retired'").fetchall():
        value=reader.read(row['id']);birth=value['birth']
        if value.get('creation_ack') is None:continue
        parent=journal.db.execute('SELECT * FROM operations WHERE id=?',(row['id'],)).fetchone()
        if parent is None:raise Conflict('original application domain parent missing')
        request=validate_request(json.loads(parent['payload']))
        if (request['action']!='start' or fingerprint(request)!=parent['hash'] or birth['host_id']!=host_id
                or parent['lab']!=request['lab_id'] or parent['node']!=request['node_id']
                or parent['request_id']!=request['request_id'] or value['lab_generation']!=request['lab_generation']
                or birth['lab_id']!=request['lab_id'] or birth['node_id']!=request['node_id']
                or birth['template_sha256']!=request['spec']['template_sha256']):
            raise Conflict('original application domain ownership differs')
        result.append(birth['uuid'])
    return result


def verify_lifecycle_completion(journal,operation,request,value,state):
    """Authenticate the exact native completion already verified by its owner."""
    binding=original_binding(journal,request)
    if request['action']=='wipe':
        if state!='stopped' or value!=completed_wipe(journal,operation,request):
            raise Conflict('original completed disk reset required')
        return
    if request['action']=='stop':
        from .vm_shutdown import _read
        original=_read(journal,operation)
        valid=state=='stopped' and value==original and value['phase']=='completed'
    else:
        from .vm_shutdown import _read
        from .vm_directory_retirement import VMDirectoryRetirement
        row=journal.db.execute('SELECT payload,fingerprint FROM vm_directory_retirements WHERE id=?',(operation,)).fetchone()
        valid=(state=='removed' and isinstance(value,dict) and row is not None and row['payload']==canonical(value)
               and row['fingerprint']==fingerprint(value) and value['phase']=='removed'
               and value['proof']==VMDirectoryRetirement._proof(value)
               and value['retirement']['proof'].get('never_started') is False
               and value['retirement'].get('shutdown',{}).get('phase')=='completed'
               and _read(journal,value['retirement']['shutdown']['id'])==value['retirement']['shutdown'])
    if (not valid or value['id']!=operation or value['birth']['uuid']!=binding['domain_uuid']
            or value['birth']['creator_operation_id']!=binding['creator_operation_id']
            or value['birth']['generation']!=binding['generation']
            or value['birth']['template_sha256']!=binding['template_sha256']
            or value['birth']['lab_id']!=request['lab_id'] or value['birth']['node_id']!=request['node_id']):
        raise Conflict('original native VM lifecycle completion required')


def completed_wipe(journal,operation,request):
    from .vm_storage import VMStorage
    from .vm_shutdown import _read as read_shutdown
    binding=original_binding(journal,request);creator=binding['creator_operation_id']
    row=journal.db.execute('SELECT * FROM vm_storage_intents WHERE id=?',(creator,)).fetchone()
    if row is None:raise Conflict('original VM storage reset receipt missing')
    value=json.loads(row['payload']);birth=value['birth']
    if (fingerprint(value)!=row['fingerprint'] or value['id']!=creator or birth['creator_operation_id']!=creator
            or birth['uuid']!=row['domain_uuid'] or birth['uuid']!=binding['domain_uuid']
            or birth['lab_id']!=request['lab_id'] or birth['node_id']!=request['node_id']
            or birth['template_sha256']!=binding['template_sha256'] or birth['generation']!=binding['generation']):
        raise Conflict('original VM disk reset owner differs')
    reader=VMStorage.__new__(VMStorage);reader.journal=journal
    wipe=reader.read_wipe(operation,value)
    if (wipe['phase']!='completed' or wipe['proof']!=VMStorage._wipe_proof(value,wipe)
            or len(wipe['items'])!=len(value['items'])):raise Conflict('original VM disk reset receipt differs')
    shutdown=read_shutdown(journal,wipe['shutdown_id'])
    if not (shutdown['phase']=='completed' and shutdown['birth']==birth and fingerprint(shutdown['proof'])==wipe['shutdown_sha256']
            and fingerprint(shutdown['original']['boot']['process_record'])==binding['process_record_sha256']):
        raise Conflict('original disk reset shutdown proof differs')
    return deepcopy(wipe['proof'])


def release_removed_resources(journal,operation,request,completion):
    """Release only this original allocation after authenticated child cleanup.

    Caller owns the existing SQLite transaction; this performs no host action.
    """
    from .backend_reservations import verify_tap_reservations
    verify_lifecycle_completion(journal,operation,request,completion,'removed')
    birth=completion['birth']
    rows=journal.db.execute('SELECT key FROM resources WHERE lab=? AND node=?',
                           (birth['lab_id'],birth['node_id'])).fetchall()
    if not rows:return
    verify_tap_reservations(journal,birth,completion['definition']['xml'])
    journal.db.execute('DELETE FROM resources WHERE lab=? AND node=? AND operation_id=?',
                       (birth['lab_id'],birth['node_id'],birth['creator_operation_id']))


def completed_removal(journal,creator):
    """Read an original completed application receipt, without live adapters."""
    row=journal.db.execute('SELECT id,payload,fingerprint FROM vm_directory_retirements WHERE definition_id=?',
                           (creator,)).fetchone()
    if row is None:raise Conflict('original completed application removal missing')
    value=json.loads(row['payload'])
    parent=journal.get(row['id'],private=True)
    if parent['phase']!='completed' or parent['payload']['action']!='remove':
        raise Conflict('original application removal is not committed')
    verify_lifecycle_completion(journal,row['id'],parent['payload'],value,'removed')
    return value


class VMApplication:
    def __init__(self, journal, *, resolve_template, prepare_start, observe, stop=None, remove=None, templates=None, interfaces=None):
        if not all(callable(fn) for fn in (resolve_template, prepare_start, observe)):
            raise Conflict('original VM application capabilities required')
        self.journal = journal
        self.resolve_template, self.prepare_start, self.observe = resolve_template, prepare_start, observe
        if any(value is not None and not callable(value) for value in (stop,remove)):
            raise Conflict('original VM lifecycle callbacks required')
        self.stop,self.remove=stop,remove
        if templates is not None and not callable(templates):
            raise Conflict('original VM template catalog required')
        self.templates=templates
        if interfaces is not None and not callable(interfaces):raise Conflict('original VM interface publisher required')
        self.interface_bindings=interfaces

    def catalog(self):
        if self.templates is None:raise Conflict('VM template catalog is not configured')
        return dict(schema_version=2,journal_id=self.journal.identity,templates=self.templates())

    def management(self, lab, node, binding, connection):
        from .vm_request import validate_binding
        validate_binding(binding)
        with self.journal.vm_execution_lock(dict(lab_id=lab,node_id=node)):
            current,value=self._committed(lab,node)
            operation,request=next(start_operations(self.journal,lab,node))
            from .lab_closure import check
            check(self.journal,request)
            if self.journal.db.execute("SELECT 1 FROM operations WHERE lab=? AND node=? AND phase NOT IN ('completed','cancelled','failed')",
                                       (lab,node)).fetchone():
                raise Conflict('VM lifecycle operation is pending before management attachment')
            provider=getattr(self.prepare_start,'management',None)
            if (current['state'] not in ('running','stopped') or not callable(provider)
                    or binding!=completed_binding(self.journal,operation,request)):
                raise Conflict('original retained VM management capability required')
            attachment=provider(value['id'],deepcopy(value['receipt']),deepcopy(connection))
            return dict(journal_id=self.journal.identity,lab_id=lab,node_id=node,
                        vm_binding=binding,attachment=attachment)

    @property
    def local_bridges(self):
        return self.interface_bindings is not None and callable(getattr(self.prepare_start,'tap_authority',None))

    def tap_authority(self,operation):
        if not self.local_bridges:raise Conflict('original VM bridge capability is unavailable')
        return self.prepare_start.tap_authority(operation)

    def console(self,lab,node,binding):
        from .vm_request import validate_binding
        validate_binding(binding)
        current,value=self._committed(lab,node)
        operation,request=next(start_operations(self.journal,lab,node))
        provider=getattr(self.prepare_start,'console',None)
        if (current['state']!='running' or binding!=completed_binding(self.journal,operation,request)
                or not callable(provider)):
            raise Conflict('original running VM console capability required')
        return provider(value['id'],deepcopy(value['receipt']))

    @property
    def actions(self):
        return ['start']+(['stop'] if self.stop is not None else [])+(['remove'] if self.remove is not None else [])+(
            ['wipe'] if callable(getattr(self.prepare_start,'wipe',None)) else [])

    def plan(self, raw):
        request = validate_request(raw)
        if request['action'] not in self.actions:raise Conflict('VM lifecycle action is not configured')
        if request['action']!='start' or request['expected_revision']:
            from .lab_closure import check
            check(self.journal,request)
            prior=self.journal.find_matching_request(request)
            binding=original_binding(self.journal,request) if prior is not None and prior['phase']=='completed' else lifecycle_owner(self.journal,request)
            if request['action']=='start' and not callable(getattr(self.prepare_start,'restart',None)):
                raise Conflict('original stopped VM start capability is not configured')
            return dict(schema_version=2,workload_type='vm',request_fingerprint=fingerprint(request),
                mutations_performed=False,affected_nodes=[request['node_id']],expected_revision=request['expected_revision'],
                template_sha256=request['spec']['template_sha256'],binding=binding,operation=prior)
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
                if request['action']!='start':
                    callback=self.prepare_start.wipe if request['action']=='wipe' else getattr(self,request['action'])
                    completion=callback(operation,deepcopy(request))
                    self.journal.finish(operation,request['spec'],
                        'removed' if request['action']=='remove' else 'stopped',
                        stop_finished=request['action'] in ('stop','wipe'),vm_completion=completion)
                    return self.journal.get(operation)
                if request['expected_revision']:
                    completion=self.prepare_start.restart(operation,deepcopy(request))
                    self.journal.finish(operation,request['spec'],'running',vm_completion=completion)
                    return self.journal.get(operation)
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

    def _committed(self, lab, node):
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
        starts=list(start_operations(self.journal,lab,node))
        if not starts:raise Conflict('original completed VM start missing')
        operation,request=starts[0]
        if request['expected_revision']:
            value['receipt']=restart_receipt(self.journal,operation,request)
        return current,value

    def ports(self, lab, node):
        from .vm_tap_device import context as namespace
        current,value=self._committed(lab,node)
        if self.interface_bindings is None or current['state'] not in ('running','stopped'):
            raise Conflict('original retained VM interface publisher required')
        result=self.interface_bindings(value['id'],deepcopy(value['receipt']))
        if (not isinstance(result,dict) or set(result)!={'context','interfaces'}
                or not isinstance(result['interfaces'],list) or result['context']!=value['tap_context']):
            raise Conflict('complete original VM interface publication required')
        namespace(result['context'])
        ports=result['interfaces'];nics=value['template']['hardware']['nics'];names=set();indices=set()
        if len(ports)!=len(nics):raise Conflict('complete original VM NIC mapping required')
        for port,nic in zip(ports,nics):
            if (not isinstance(port,dict) or set(port)!={'id','host_interface','ifindex','mac','mtu','link_state','proof_sha256'}
                    or port['id']!=nic['id'] or not isinstance(port['host_interface'],str)
                    or not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,14}',port['host_interface'])
                    or port['host_interface'] in names or type(port['ifindex']) is not int or port['ifindex']<=0
                    or port['ifindex'] in indices or {k:port[k] for k in ('mac','mtu','link_state')}!=current['spec']['interfaces'][nic['id']]
                    or not isinstance(port['proof_sha256'],str) or not re.fullmatch('[0-9a-f]{64}',port['proof_sha256'])):
                raise Conflict('VM interface publication differs from original NIC identity')
            names.add(port['host_interface']);indices.add(port['ifindex'])
        original=self.journal.get(next(start_operations(self.journal,lab,node))[0],private=True)
        return dict(schema_version=2,journal_id=self.journal.identity,lab_id=lab,node_id=node,
                    revision=current['revision'],vm_binding=completed_binding(self.journal,original['id'],original['payload']),
                    **deepcopy(result))

    def inspect(self, lab, node):
        current,value=self._committed(lab,node)
        observed = self.observe(value['id'], deepcopy(value['receipt']))
        if (not isinstance(observed, dict)
                or set(observed) not in ({'domain_uuid', 'state', 'process_record_sha256'},
                                        {'domain_uuid','state','process_record_sha256','storage_generation'})
                or 'storage_generation' in observed and (type(observed['storage_generation']) is not int or observed['storage_generation']<1)
                or observed['domain_uuid'] != value['birth']['uuid']
                or observed['process_record_sha256'] != value['receipt']['process_record_sha256']
                or observed['state'] not in ('running', 'paused', 'stopped', 'absent')):
            raise Conflict('live VM observation differs from original generation')
        with self.journal.lock:
            if self.journal.node(lab,node)!=current:raise Conflict('VM revision changed during observation')
            rows=self.journal.db.execute("SELECT id FROM operations WHERE lab=? AND node=? AND phase NOT IN ('completed','cancelled','failed')",(lab,node)).fetchall()
            if len(rows)>1:raise Conflict('ambiguous pending VM operation')
            operation=None
            if rows:
                saved=self.journal.get(rows[0]['id'],private=True);request=validate_request(saved['payload'])
                if request['expected_revision']!=current['revision'] or request['spec']!=current['spec']:
                    raise Conflict('pending VM operation differs from committed owner')
                operation={k:saved[k] for k in ('id','request_id','phase','cancel_requested')}
                operation['action']=request['action']
        result={'lab_id': lab, 'node_id': node, 'revision': current['revision'],
                'journal_id': self.journal.identity, 'guest_readiness': 'unknown',
                'workload_type': 'vm', 'committed_state': current['state'],
                'observed_state': observed['state'], 'domain_uuid': value['birth']['uuid'],
                'generation': value['birth']['generation'],
                'operation':operation,
                'vm_binding':self.journal.get(next(start_operations(self.journal,lab,node))[0])['vm_binding'],
                'template_sha256': value['birth']['template_sha256'],
                'console_endpoint_sha256': value['receipt']['console_endpoint_sha256']}
        if 'storage_generation' in observed:result['storage_generation']=observed['storage_generation']
        return result

    def offline(self, lab, *, retired=False):
        """Qualify this lab's quiescent owners, not physical resource absence."""
        db=self.journal.db
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ('operations','link_operations'):
            if table in tables and db.execute(
                    f"SELECT 1 FROM {table} WHERE lab=? AND phase NOT IN ('completed','cancelled','failed')",(lab,)).fetchone():
                raise Conflict('offline VM lab has an unresolved operation')
        nodes={};retained={};bindings={}
        for row in db.execute('SELECT node FROM nodes WHERE lab=? ORDER BY node',(lab,)).fetchall():
            current=self.journal.node(lab,row['node'])
            if current['spec'].get('kind')!='vm' or current['state'] not in (('removed',) if retired else ('stopped','removed')):
                raise Conflict('offline VM lab requires verified stopped owners')
            view=self.inspect(lab,row['node'])
            if view.get('operation') or view['observed_state']!=('absent' if current['state']=='removed' else 'stopped'):
                raise Conflict('original VM guest exit is not verified')
            binding=view['vm_binding'];bindings[row['node']]=binding
            original=self.journal.get(binding['creator_operation_id'],private=True)['payload']
            original_binding(self.journal,{**original,'action':'stop','expected_revision':current['revision'],
                                          'spec':current['spec'],'binding':binding})
            if current['state']=='stopped':retained[row['node']]=binding['creator_operation_id']
            nodes[row['node']]={k:view[k] for k in ('revision','committed_state','vm_binding')}
        if any(retained.get(r['node'])!=r['operation_id'] for r in db.execute('SELECT node,operation_id FROM resources WHERE lab=?',(lab,))):
            raise Conflict('offline VM lab contains orphan reservations')
        if 'vm_storage_intents' in tables:
            for row in db.execute("SELECT payload,fingerprint FROM vm_storage_intents WHERE json_extract(payload,'$.birth.lab_id')=?",(lab,)):
                storage=json.loads(row['payload'])
                if fingerprint(storage)!=row['fingerprint']:
                    raise Conflict('offline VM disk reset requires original recovery')
                if 'wipe_id' in storage:
                    from .vm_storage import VMStorage
                    reader=VMStorage.__new__(VMStorage);reader.journal=self.journal
                    if reader.read_wipe(storage['wipe_id'],storage)['phase']!='completed':
                        raise Conflict('offline VM disk reset requires original recovery')
        if 'vm_definition_intents' in tables:
            from .vm_definition import VMDefinitionDriver
            reader=VMDefinitionDriver.__new__(VMDefinitionDriver);reader.journal=self.journal
            for row in db.execute("SELECT id FROM vm_definition_intents WHERE json_extract(payload,'$.birth.lab_id')=?",(lab,)).fetchall():
                definition=reader.read(row['id'])
                if retained.get(definition['birth']['node_id'])==row['id']:continue
                if definition['phase']!='retired':raise Conflict('offline VM lab contains an orphan definition')
                completed_removal(self.journal,row['id'])
        for row in db.execute('SELECT node,payload FROM management_assignments WHERE lab=?',(lab,)):
            owner=json.loads(row['payload'])
            if (row['node'] not in bindings or owner.get('workload_type')!='vm'
                    or owner.get('phase') not in (('detached',) if retired or nodes[row['node']]['committed_state']=='removed'
                                                else ('stable','detached'))
                    or owner.get('tap',{}).get('operation')!=bindings[row['node']]['creator_operation_id']):
                raise Conflict('offline VM management ownership requires recovery')
        self.offline_networks(lab,retired=retired,owners=set(retained.values()))
        if retired and 'committed_links' in tables and db.execute(
                "SELECT 1 FROM committed_links WHERE lab=? AND state!='deleted'",(lab,)).fetchone():
            raise Conflict('VM lab link retirement is incomplete')
        return nodes

    def offline_networks(self,lab,*,retired,owners):
        db=self.journal.db
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ('local_bridges','local_vxlans'):
            if table not in tables:continue
            for row in db.execute(f"SELECT payload,phase FROM {table} WHERE phase!='cleaned'"):
                payload=json.loads(row['payload']);owner=payload.get('lab_id')
                if owner is None or owner==lab and (retired or row['phase']!='active' or table!='local_bridges'
                        or not payload.get('config',{}).get('vm_ports')
                        or any(p.get('operation') not in owners for p in payload['config']['vm_ports'].values())):
                    raise Conflict('offline VM network resource requires retirement or recovery')
