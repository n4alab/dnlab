"""Publish an original initial batch into existing public lifecycle state.

This does not schedule, start workloads, attach links or finalize deployment.
The caller persists the returned candidate through its existing state store.
"""
from copy import deepcopy

from ..models.state import NodeRuntimeState
from ..services.runtime_operations import RuntimeOperationError, encoded, digest
from ..services.runtime_lab_closure import check


def cancelled_candidate(batch,lab,key,state):
    """Publish only authenticated removed births of an unpublished VM batch."""
    from ..services import native_public
    result=deepcopy(state)
    if (state.lab_name!=lab or state.runtime_mode!='custom' or not state.teardown_requested
            or state.node_runtime or state.runtime_links or batch.get(lab,key)['phase']!='cancelled'):
        raise RuntimeOperationError('original unpublished cancelled VM deployment required')
    for member in batch.members(lab,key):
        request=member['request']
        if request.get('schema_version')!=2 or request['action']!='start' or request['expected_revision']!=0:
            raise RuntimeOperationError('original initial VM cancellation member required')
        if member['phase']=='cancelled':continue
        if member['phase']!='completed':raise RuntimeOperationError('uncertain initial VM cancellation remains pending')
        node=member['node'];binding=member['receipt']['vm_binding']
        runtime=NodeRuntimeState(node=node,host=member['target']['host'],kind='vm',
            image='sha256:'+request['spec']['template_sha256'],state='removed',runtime_binding=dict(
                workload_type='vm',journal_id=member['journal_id'],birth_request_id=member['request_id'],
                revision=3,vm_binding=deepcopy(binding)))
        prior=result.retired_native_nodes.get(node)
        if prior is not None and prior!=runtime:raise RuntimeOperationError('original cancelled VM publication differs')
        result.retired_native_nodes[node]=runtime
        view,_=native_public.inspect_owned(batch.store,result,node,batch.client(member))
        if (view.get('operation') or view['revision']!=3 or view['committed_state']!='removed'
                or view['observed_state']!='absent'):
            raise RuntimeOperationError('original cancelled VM removal is not verified')
    return result


def candidate(batch, lab, key, state):
    """Observe every original generation before constructing any public update."""
    if state.lab_name != lab or state.runtime_mode != 'custom' or state.teardown_requested:
        raise RuntimeOperationError('original custom deployment state required for publication')
    value = batch.get(lab, key, private=True)
    if value['phase'] != 'completed' or value['cancel_requested']:
        raise RuntimeOperationError('completed uncancelled initial batch required for publication')
    batch.management_usage.verify(lab,key)
    payload = value['payload']
    compilation = payload.get('compilation')
    if (not isinstance(compilation, dict)
            or compilation.get('fingerprint') != digest({k: v for k, v in compilation.items() if k != 'fingerprint'})
            or encoded(compilation.get('members')) != encoded(payload['original'])):
        raise RuntimeOperationError('original compiled topology required for publication')
    if 'management_plan' in compilation and compilation['management_plan'] != state.management_plan:
        raise RuntimeOperationError('public management ledger differs from initial compilation')
    members = batch.members(lab, key)
    nodes = {member['node'] for member in members}
    if state.retired_native_nodes or set(state.node_runtime) - nodes:
        raise RuntimeOperationError('initial publication cannot replace existing or retired workloads')
    for member in members:
        check(batch.store, member['request'])
        host = member['target']['host']
        scheduled = state.scheduling.get(host)
        if scheduled is None or member['node'] not in scheduled.vd:
            raise RuntimeOperationError('public placement differs from original initial batch')
    placements = [(host, node) for host, assignment in state.scheduling.items() for node in assignment.vd]
    if sorted(placements) != sorted((m['target']['host'], m['node']) for m in members):
        raise RuntimeOperationError('complete original public placement required for publication')
    # bindings() re-observes each original workload with the generation guard.
    # Nothing is assigned to the caller's state, even if the last one fails.
    bindings = batch.bindings(lab, key)
    result = deepcopy(state)
    for member in members:
        node = member['node']; spec = member['request']['spec']
        vm = member['request'].get('schema_version') == 2
        if vm:
            assignments = [a for a in compilation['management_attachments']
                           if a['node'] == node and a['host'] == member['target']['host']
                           and a['port'] == spec['management_port']]
            if len(assignments) != 1:
                raise RuntimeOperationError('original VM management publication required')
            management = assignments[0]
        else:
            management = spec.get('management', {})
        published = NodeRuntimeState(
            node=node, host=member['target']['host'], container='' if vm else spec['container_name'],
            kind=spec['kind'], image='sha256:'+spec['template_sha256'] if vm else spec['image'],
            mgmt_ipv4=management.get('ipv4', ''),
            runtime_binding=bindings[node], state='running',
        )
        prior = state.node_runtime.get(node)
        if prior is not None:
            fields = ('node', 'host', 'container', 'kind', 'image', 'mgmt_ipv4', 'runtime_binding')
            if any(getattr(prior, field) != getattr(published, field) for field in fields):
                raise RuntimeOperationError('public workload differs from original initial generation')
            # Preserve already-published access/status metadata on replay.
            published = deepcopy(prior)
        result.node_runtime[node] = published
    return result


def publish(batch, lab, key, state, load_current, checkpoint):
    """Persist one candidate under the same lock as public lifecycle changes.

    A failed or uncertain checkpoint propagates. Retrying re-observes the saved
    batch; it never creates another generation or mutates the caller's snapshot.
    """
    state = deepcopy(state)
    with batch.store.executing(lab, 'management-barrier'):
        with batch.store.executing(lab, 'public-lifecycle'):
            with batch.store.executing(lab, 'initial-deployment:all'):
                batch.store.sync_directory()
                result = candidate(batch, lab, key, state)
                # Serialize closure/admission checkpoints too. Re-read the
                # existing public store so stale caller snapshots cannot erase
                # teardown or another persisted lifecycle update.
                with batch.store.transaction():
                    for member in batch.members(lab, key):
                        check(batch.store, member['request'])
                    current = load_current()
                    if current is None or encoded(current.to_dict()) != encoded(state.to_dict()):
                        raise RuntimeOperationError('public deployment changed before initial publication')
                    checkpoint(result)
                return result
