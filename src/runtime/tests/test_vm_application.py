"""Application admission/publication around real VM controllers and inert host IO."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import threading
import time
from xml.etree import ElementTree as ET

import pytest

from dnlab_runtime.backend import Backend
from dnlab_runtime.backend_reservations import available, BackendOwnershipConflict
from dnlab_runtime.engine import Engine
from dnlab_runtime.journal import Journal
from dnlab_runtime.libvirt_xml import OWNER_NS
from dnlab_runtime.manifest import Busy, Conflict, RuntimeErrorBase, canonical, fingerprint, validate_request
from dnlab_runtime.vm_application import VMApplication
from dnlab_runtime.vm_template import template_digest
from dnlab_runtime.transport import Client, Server
from fakes import FakeDocker, FakeLinux
from test_vm_initial_start import initial, directories, definition, template
from test_vm_template import instance


def request(template, *, lab='lab', node='vd', key='start'):
    return {'schema_version': 2, 'request_id': key, 'lab_id': lab, 'node_id': node,
            'lab_generation': 1, 'expected_revision': 0, 'action': 'start',
            'spec': {'kind': 'vm', 'template_sha256': template_digest(template),
                     'management_port': template['management']['eligible_ports'][-1],
                     'interfaces': {nic['id']: {'mac': '02:00:00:00:00:' + format(index + 1, '02x'),
                                              'mtu': 1500, 'link_state': 'up'}
                                    for index, nic in enumerate(template['hardware']['nics'])}}}


@pytest.mark.parametrize('field,value', [('image', 'linux:latest'), ('container_name', 'legacy'),
    ('bundle_root', '/host/path'), ('emulator', '/host/qemu'), ('env', {'PASSWORD': 'synthetic'})])
def test_vm_request_rejects_container_or_host_execution_inputs(template, field, value):
    raw = request(template)
    raw['spec'][field] = value
    with pytest.raises(RuntimeErrorBase):
        validate_request(raw)


def test_vm_request_requires_distinct_network_identity_and_explicit_epoch(template):
    raw = request(template)
    raw['spec']['interfaces']['p1']['mac'] = raw['spec']['interfaces']['p0']['mac']
    with pytest.raises(RuntimeErrorBase, match='distinct'):
        validate_request(raw)
    raw = request(template)
    raw['lab_generation'] = True
    with pytest.raises(RuntimeErrorBase, match='generation'):
        validate_request(raw)


def test_submit_reuses_operation_ledger_and_excludes_another_native_owner(tmp_path, template):
    journal = Journal(tmp_path / 'journal')
    try:
        raw = request(template)
        op = journal.submit(raw)
        assert journal.submit(raw)['id'] == op['id']
        assert journal.db.execute('SELECT count(*) FROM operations').fetchone()[0] == 1
        assert journal.db.execute('SELECT count(*) FROM resources').fetchone()[0] == 0
        other = request(template, key='another')
        with pytest.raises(Conflict, match='active operation'):
            journal.submit(other)
        birth = dict(lab_id='lab', node_id='vd', uuid='12345678-1234-4234-8234-123456789abc',
                     host_id='worker', generation=1, nonce='a'*32,
                     creator_operation_id=op['id'], template_sha256=raw['spec']['template_sha256'])
        assert available(journal, 'lab', 'vd', 'libvirt', vm_birth=birth) == []
        with pytest.raises(BackendOwnershipConflict):
            available(journal, 'lab', 'vd', 'libvirt', vm_birth={**birth, 'creator_operation_id': 'f'*32})
        journal.db.execute('UPDATE operations SET hash=? WHERE id=?', ('0'*64, op['id']))
        with pytest.raises(RuntimeErrorBase, match='owner differs'):
            available(journal, 'lab', 'vd', 'libvirt', vm_birth=birth)
    finally:
        journal.close()


def test_missing_vm_wiring_never_uses_docker(tmp_path, template):
    journal = Journal(tmp_path / 'journal')
    docker = FakeDocker()
    try:
        engine = Engine(journal, Backend(docker, FakeLinux()))
        with pytest.raises(Busy, match='no workload fallback'):
            engine.plan(request(template))
        op = journal.submit(request(template))
        assert engine.execute(op['id'])['phase'] == 'recovery_required'
        assert not docker.containers
    finally:
        journal.close()


def test_real_initial_controller_publishes_vm_identity_without_container_birth(initial):
    e = initial
    journal = e.driver.journal
    definition = e.definitions.read(e.operation)
    raw = request(e.args[1], lab=definition['birth']['lab_id'], node=definition['birth']['node_id'],
                  key=definition['request_id'])
    root = ET.fromstring(definition['xml'])
    raw['spec']['management_port'] = root.find('metadata/{'+OWNER_NS+'}owner').get('management_port')
    for nic, xml in zip(e.args[1]['hardware']['nics'], root.findall('devices/interface')):
        raw['spec']['interfaces'][nic['id']] = {'mac': xml.find('mac').get('address'),
            'mtu': int(xml.find('mtu').get('size')), 'link_state': xml.find('link').get('state')}
    # This fixture already contains an original definition; seed its matching
    # application intent to qualify the new adapter without replaying allocation.
    journal.db.execute('INSERT INTO operations(id,lab,node,request_id,payload,hash,phase) VALUES(?,?,?,?,?,?,?)',
        (e.operation, raw['lab_id'], raw['node_id'], raw['request_id'], canonical(raw), fingerprint(raw), 'queued'))
    def prepare(operation, wanted):
        assert operation == e.operation and wanted == raw
        e.driver.prepare(*e.args)
        return e.driver
    def observe(operation, receipt):
        assert operation == e.operation
        return {'domain_uuid': receipt['birth']['uuid'], 'state': 'running',
                'process_record_sha256': receipt['process_record_sha256']}
    app = VMApplication(journal, resolve_template=lambda sha: deepcopy(e.args[1]),
                        prepare_start=prepare, observe=observe)
    result = app.execute(e.operation)
    assert result['phase'] == 'completed', result
    view = app.inspect(raw['lab_id'], raw['node_id'])
    assert view['observed_state'] == 'running' and view['domain_uuid'] == definition['birth']['uuid']
    assert 'container_id' not in view
    assert journal.db.execute('SELECT count(*) FROM workload_generations').fetchone()[0] == 0
    before = len(e.domains['calls'])
    assert app.execute(e.operation)['phase'] == 'completed'
    assert len(e.domains['calls']) == before
    changed = deepcopy(raw)
    changed['spec']['interfaces'][next(iter(changed['spec']['interfaces']))]['mac'] = '02:aa:bb:cc:dd:ee'
    journal.db.execute('UPDATE operations SET payload=? WHERE id=?', (canonical(changed), e.operation))
    with pytest.raises(Conflict, match='request integrity differs'):
        journal.get(e.operation)


def test_independent_application_starts_reach_native_preparation_concurrently(tmp_path, template):
    journal = Journal(tmp_path / 'journal')
    barrier = threading.Barrier(2)
    seen = []
    def prepare(operation, raw):
        seen.append(raw['node_id'])
        barrier.wait(timeout=5)
        # Stop before native effects: this test qualifies dispatch/exclusion,
        # not another real or synthetic VM lifecycle.
        raise RuntimeError('synthetic stop after concurrent admission')
    try:
        app = VMApplication(journal, resolve_template=lambda sha: deepcopy(template),
                            prepare_start=prepare, observe=lambda *args: None)
        engine = Engine(journal, Backend(FakeDocker(), FakeLinux()), vm_application=app)
        ops = [journal.submit(request(template, node=node, key=node)) for node in ('a', 'b')]
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda op: engine.execute(op['id']), ops))
        assert sorted(seen) == ['a', 'b']
        assert all(v['phase'] == 'recovery_required' for v in results)
    finally:
        journal.close()


def test_http_acceptance_dispatches_independent_vms_without_sequential_worker_barrier(tmp_path, template):
    journal = Journal(tmp_path / 'journal')
    barrier = threading.Barrier(2)
    reached = threading.Event()
    seen = []
    def prepare(operation, raw):
        seen.append(raw['node_id'])
        barrier.wait(timeout=5)
        reached.set()
        raise RuntimeError('synthetic stop before native allocation')
    app = VMApplication(journal, resolve_template=lambda sha: deepcopy(template),
                        prepare_start=prepare, observe=lambda *args: None)
    docker = FakeDocker()
    engine = Engine(journal, Backend(docker, FakeLinux()), vm_application=app)
    server = Server(str(tmp_path / 'socket'), engine)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
    thread.start()
    try:
        client = Client(str(tmp_path / 'socket'), expected_journal_id=journal.identity)
        assert client.request('GET', '/v1/capabilities')['vm_request_schema'] == 2
        assert client.request('GET', '/v1/capabilities')['kinds'] == ['vm']
        legacy = {'schema_version':1,'lab_id':'lab','node_id':'linux','request_id':'legacy',
                  'action':'start','expected_revision':0,'spec':{'kind':'linux','container_name':'vd',
                  'image':'sha256:'+'a'*64}}
        with pytest.raises(RuntimeErrorBase, match='container VD execution is disabled'):
            client.request('POST','/v1/operations',legacy)
        with pytest.raises(RuntimeErrorBase, match='original runtime journal binding'):
            Client(str(tmp_path / 'socket')).request('POST', '/v1/operations', request(template, node='unbound'))
        with pytest.raises(RuntimeErrorBase, match='committed VM application owner'):
            client.request('GET', '/v1/nodes/lab/absent')
        assert journal.db.execute('SELECT count(*) FROM operations').fetchone()[0] == 0
        # Sequential callers must receive acceptance while the first native
        # preparation waits. Otherwise they cannot satisfy this two-VD barrier.
        ops = [client.request('POST', '/v1/operations', request(template, node=node, key=node))
               for node in ('a', 'b')]
        assert reached.wait(timeout=5)
        assert sorted(seen) == ['a', 'b']
        deadline = time.monotonic() + 5
        while any(journal.get(op['id'])['phase'] != 'recovery_required' for op in ops):
            assert time.monotonic() < deadline
            time.sleep(.01)
        assert not docker.containers
        assert not docker.calls
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        journal.close()
