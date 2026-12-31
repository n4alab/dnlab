"""VM application identity through the existing coordinator and SSH client."""
from copy import deepcopy
import json

import pytest

from dnlab_multinode.services.custom_runtime import RuntimeClient, CustomRuntimeError
from dnlab_multinode.services.runtime_operations import OperationDriver, OperationStore, RuntimeOperationError
from .test_runtime_operations import Client as CoordinatorClient, JOURNAL, TARGET


REQUEST = {'schema_version': 2, 'request_id': 'vm-start', 'lab_id': 'lab', 'node_id': 'vm',
           'lab_generation': 1, 'expected_revision': 0, 'action': 'start',
           'spec': {'kind': 'vm', 'template_sha256': 'b'*64, 'management_port': 'p0',
                    'interfaces': {'p0': {'mac': '02:00:00:00:00:01', 'mtu': 1500, 'link_state': 'up'}}}}
CAPS = {'schema_version': 2, 'journal_id': JOURNAL, 'persistent_operations': True,
        'vm_request_schema': 2, 'vm_actions': ['start'], 'request_content_check': True}
BINDING = {'workload_type': 'vm', 'journal_id': JOURNAL, 'creator_operation_id': '1'*32,
           'domain_uuid': '12345678-1234-4234-8234-123456789abc', 'generation': 1,
           'template_sha256': 'b'*64, 'process_record_sha256': 'c'*64, 'console_endpoint_sha256': 'd'*64}


def test_vm_interfaces_use_original_binding_and_actual_runtime_endpoint_without_readmission():
    value=dict(schema_version=2,journal_id=JOURNAL,lab_id='lab',node_id='vm',revision=1,vm_binding=BINDING,
        context=dict(boot_id='12345678-1234-4234-8234-123456789abc',device=4,inode=100),
        interfaces=[dict(id='p0',host_interface='dt-original',ifindex=42,mac='02:00:00:00:00:01',
                         mtu=1500,link_state='up',proof_sha256='e'*64)])
    ssh=SSH([value]);client=RuntimeClient(ssh).bound_to(JOURNAL)
    assert client.vm_interfaces('lab','vm',original_binding=BINDING)==value
    assert len(ssh.calls)==1 and ssh.calls[0][0].endswith('interfaces lab vm')
    for changed in ({'vm_binding':{**BINDING,'generation':2}},
                    {'context':{'boot_id':'unqualified','device':4,'inode':100}},
                    {'interfaces':[{**value['interfaces'][0],'ifindex':True}]}):
        ssh=SSH([{**value,**changed}])
        with pytest.raises(CustomRuntimeError):RuntimeClient(ssh).bound_to(JOURNAL).vm_interfaces('lab','vm',original_binding=BINDING)


def test_vm_bridge_client_requires_original_journal_and_no_container_contract():
    caps={**CAPS,'link_actions':['create','delete','recover'],'link_kinds':['bridge'],
          'link_endpoint_ownership':'original VM UUID, generation and retained TAP kernel identity'}
    request=dict(schema_version=1,kind='bridge',request_id='link',lab_id='lab',link_id='data',action='create',
        endpoints=[dict(node_id='R1',host_interface='rt-original-a',expected_node_revision=1),
                   dict(node_id='R2',host_interface='rt-original-b',expected_node_revision=1)],spec=dict(mtu=1500))
    ssh=SSH([caps,dict(mutations_performed=False)])
    assert RuntimeClient(ssh).plan(request)==dict(mutations_performed=False)
    assert '--expected-journal-id '+JOURNAL in ssh.calls[-1][0]
    ssh=SSH([caps])
    with pytest.raises(CustomRuntimeError,match='original runtime journal binding'):RuntimeClient(ssh).submit(request)
    assert len(ssh.calls)==1
    operation=dict(id='1'*32,phase='queued',error='')
    ssh=SSH([caps,operation])
    assert RuntimeClient(ssh).bound_to(JOURNAL).submit(request)==operation
    assert json.loads(ssh.calls[-1][1])==request


class SSH:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def run(self, command):
        self.calls.append((command, None))
        return json.dumps(self.replies.pop(0))

    def run_input(self, command, payload):
        self.calls.append((command, payload))
        return json.dumps(self.replies.pop(0))


def test_vm_client_uses_existing_stdin_transport_and_vm_capabilities():
    operation = {'id': '1'*32, 'lab': 'lab', 'node': 'vm', 'request_id': 'vm-start', 'phase': 'queued', 'error': ''}
    ssh = SSH([CAPS, operation])
    result = RuntimeClient(ssh).bound_to(JOURNAL).submit_node(REQUEST)
    assert result == operation
    assert json.loads(ssh.calls[-1][1]) == REQUEST
    assert 'submit' in ssh.calls[-1][0] and '--expected-journal-id' in ssh.calls[-1][0]
    assert all('containerlab' not in command and 'docker' not in command for command, _ in ssh.calls)


def test_vm_client_rejects_container_only_runtime_before_submission():
    ssh = SSH([{'schema_version': 1, 'kinds': ['linux'], 'journal_id': JOURNAL}])
    with pytest.raises(CustomRuntimeError, match='VM application protocol'):
        RuntimeClient(ssh).bound_to(JOURNAL).submit_node(REQUEST)
    assert len(ssh.calls) == 1


def test_vm_submission_cannot_implicitly_bind_to_a_different_runtime():
    ssh = SSH([])
    with pytest.raises(CustomRuntimeError, match='original runtime journal binding'):
        RuntimeClient(ssh).submit_node(REQUEST)
    assert not ssh.calls


def test_vm_inspection_requires_original_publication_and_keeps_guest_readiness_unknown():
    view = {'lab_id': 'lab', 'node_id': 'vm', 'workload_type': 'vm', 'journal_id': JOURNAL,
            'revision': 1, 'committed_state': 'running', 'observed_state': 'paused',
            'domain_uuid': BINDING['domain_uuid'], 'generation': 1,
            'template_sha256': 'b'*64, 'console_endpoint_sha256': 'd'*64, 'guest_readiness': 'unknown', 'vm_binding': BINDING}
    ssh = SSH([view])
    assert RuntimeClient(ssh).bound_to(JOURNAL).inspect_vm('lab', 'vm', original_binding=BINDING) == view
    for changed in ({'domain_uuid': '87654321-1234-4234-8234-123456789abc'},
                    {'guest_readiness': 'ready'}, {'container_id': 'e'*64}):
        ssh = SSH([{**view, **changed}])
        with pytest.raises(CustomRuntimeError, match='original application publication'):
            RuntimeClient(ssh).bound_to(JOURNAL).inspect_vm('lab', 'vm', original_binding=BINDING)


def test_existing_coordinator_retains_authenticated_vm_binding(tmp_path):
    class Client(CoordinatorClient):
        def qualify_node(self, **kwargs):
            assert kwargs['kind'] == 'vm'
            return CAPS
    store = OperationStore(tmp_path / 'coordinator')
    client = Client()
    try:
        driver = OperationDriver(store, lambda target: client)
        assert driver.prepare(REQUEST, TARGET)['phase'] == 'prepared'
        assert driver.advance('lab', 'vm-start')['phase'] == 'queued'
        client.remote['vm-start'].update(phase='completed', vm_binding=deepcopy(BINDING))
        result = driver.advance('lab', 'vm-start')
        assert result['phase'] == 'completed'
        assert store.get('lab', 'vm-start', private=True)['receipt']['vm_binding'] == BINDING
    finally:
        store.close()


@pytest.mark.parametrize('change', [{'creator_operation_id': '2'*32}, {'template_sha256': 'e'*64},
                                   {'journal_id': 'f'*32}, {'domain_uuid': 'not-a-uuid'}])
def test_coordinator_rejects_foreign_vm_completion_without_adoption(tmp_path, change):
    store = OperationStore(tmp_path / 'coordinator')
    try:
        store.prepare(REQUEST, TARGET, JOURNAL)
        receipt = {'id': '1'*32, 'lab': 'lab', 'node': 'vm', 'request_id': 'vm-start',
                   'phase': 'completed', 'error': '', 'vm_binding': {**BINDING, **change}}
        with pytest.raises(RuntimeOperationError):
            store.observe('lab', 'vm-start', receipt)
        assert store.get('lab', 'vm-start')['phase'] == 'prepared'
    finally:
        store.close()


def test_vm_lifecycle_client_qualifies_the_requested_action_and_original_state():
    request={**deepcopy(REQUEST),'request_id':'vm-stop','action':'stop','expected_revision':1,'binding':deepcopy(BINDING)}
    caps={**CAPS,'vm_actions':['start','stop','remove']}
    receipt=dict(id='2'*32,lab='lab',node='vm',request_id='vm-stop',phase='queued',error='')
    ssh=SSH([caps,receipt])
    assert RuntimeClient(ssh).bound_to(JOURNAL).submit_node(request)==receipt
    assert json.loads(ssh.calls[-1][1])['binding']==BINDING
    with pytest.raises(CustomRuntimeError,match='VM application protocol'):
        RuntimeClient(SSH([CAPS])).bound_to(JOURNAL).submit_node(request)


@pytest.mark.parametrize('change',[{}, {'domain_uuid':'87654321-1234-4234-8234-123456789abc'},{'generation':2}])
def test_coordinator_stop_retains_exact_original_binding_not_the_stop_operation_id(tmp_path,change):
    store=OperationStore(tmp_path/'coordinator')
    request={**deepcopy(REQUEST),'request_id':'vm-stop','action':'stop','expected_revision':1,'binding':deepcopy(BINDING)}
    try:
        store.prepare(request,TARGET,JOURNAL)
        receipt=dict(id='2'*32,lab='lab',node='vm',request_id='vm-stop',phase='completed',error='',vm_binding={**BINDING,**change})
        if change:
            with pytest.raises(RuntimeOperationError):store.observe('lab','vm-stop',receipt)
        else:
            result=store.observe('lab','vm-stop',receipt)
            assert result['receipt']['vm_binding']==BINDING
    finally:store.close()


def test_vm_admission_validates_requested_action_and_relevant_capabilities():
    assert RuntimeClient(SSH([{**CAPS,'vm_actions':['stop']}])).qualify_node(kind='vm',action='stop')['vm_actions']==['stop']
    with pytest.raises(CustomRuntimeError,match='VM application protocol'):
        RuntimeClient(SSH([CAPS])).qualify_node(kind='vm',action='remove')
    with pytest.raises(CustomRuntimeError,match='interface bindings'):
        RuntimeClient(SSH([CAPS])).qualify_node(kind='vm',action='start',data_endpoints=True)
    assert RuntimeClient(SSH([{**CAPS,'vm_interfaces':True}])).qualify_node(kind='vm',action='start',data_endpoints=True)
    with pytest.raises(CustomRuntimeError,match='coordinated stop'):
        RuntimeClient(SSH([CAPS])).qualify_node(kind='vm',coordinated_stop=True)


def test_vm_management_handoff_uses_original_journal_and_stdin():
    connection=dict(plan=dict(lab='lab'),context=dict(boot_id='synthetic'),segment='default',resources={})
    response=dict(journal_id=JOURNAL,lab_id='lab',node_id='vm',vm_binding=BINDING,
                  attachment=dict(workload_type='vm',phase='stable',connection=connection))
    ssh=SSH([response]);client=RuntimeClient(ssh).bound_to(JOURNAL)
    assert client.vm_management('lab','vm',original_binding=BINDING,connection=connection)==response
    assert ssh.calls[0][0].endswith('vm-management lab vm')
    assert json.loads(ssh.calls[0][1])==dict(vm_binding=BINDING,connection=connection)
