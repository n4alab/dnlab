"""Host admission wired to real directory controllers and inert observers."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from dnlab_runtime.manifest import RuntimeErrorBase, fingerprint
from dnlab_runtime.vm_host_preflight import VMHostPreflight, UNITS
from test_vm_directories import directories
from test_vm_definition import definition, template, instance


@pytest.fixture
def host(directories, template):
    directory, definitions, birth, allocation, _, _ = directories
    operation = birth['creator_operation_id']
    context = deepcopy(allocation['context'])
    state = dict(context=deepcopy(context), parent=deepcopy(directory.parent), scope='f'*64,
                 assets=True, writers=[], hook=None)
    state['services'] = {unit:dict(pid=index+200, start_ticks=index+300, pidfd_alive=True,
        boot_id=context['boot_id'], namespaces=deepcopy(context['namespaces']),
        uids=[1001]*4, gids=[1001]*4) for index, unit in enumerate(UNITS)}
    class Assets:
        def verify(self, **request):
            assert request == dict(birth=birth, template=template, bundle_root='/templates/synthetic')
            if state['hook']:state['hook']()
            return dict(template_sha256=birth['template_sha256'], assets_verified=state['assets'])
    def writers(value):
        if state.get('writer_hook'):state['writer_hook']()
        return deepcopy(state['writers'])
    driver = VMHostPreflight(definitions, context=context, read_context=lambda:deepcopy(state['context']),
        root=directory.root, parent_identity=directory.parent, observe_parent=lambda:deepcopy(state['parent']),
        assets=Assets(), template=template, bundle_root='/templates/synthetic',
        services=lambda:deepcopy(state['services']), writers=writers,
        scope_sha256='f'*64, verify_scope=lambda:state['scope'])
    directory.preflight = driver.directory
    tap_request = dict(id=operation, birth=deepcopy(birth),
        definition_sha256=definitions.read(operation)['request_fingerprint'],
        context=dict(boot_id=context['boot_id'], **context['namespaces']['net']))
    return SimpleNamespace(driver=driver, directory=directory, operation=operation,
                           state=state, allocation=allocation, taps=tap_request)


def test_current_capabilities_admit_one_directory_and_the_original_tap_namespace(host):
    e = host
    e.directory.prepare(e.operation);ready = e.directory.apply(e.operation)
    proof = e.driver.directory(ready, mutating=False)
    assert proof['parent_sha256'] == fingerprint(dict(root=e.directory.root, identity=e.directory.parent))
    assert 'exclusive_writer' not in proof and e.allocation['creates'] == 1
    taps = e.driver.taps(e.taps)
    assert taps['session_namespace_verified'] and taps['guest_writers_absent']
    assert taps['context_sha256'] == fingerprint(e.taps['context'])


def test_nested_tap_checks_defer_only_global_census(host):
    e=host;calls=[]
    original=e.driver.verify_scope
    def scope():calls.append(True);return original()
    e.driver.verify_scope=scope
    e.driver._providers=(*e.driver._providers[:-1],scope)
    assert e.driver.local_taps(e.taps)['prestart_intent_unchanged']
    assert calls==[]
    e.driver.taps(e.taps)
    assert len(calls)==2


def test_owned_directory_read_does_not_reenter_global_admission(host,monkeypatch):
    e=host;e.directory.prepare(e.operation);ready=e.directory.apply(e.operation)
    def unrelated(*args,**kwargs):raise AssertionError('unrelated global observation')
    # Keep provider identities fixed. A child directory read must not invoke
    # these operations; the separate mutating and disk/TAP paths still do.
    monkeypatch.setattr(e.driver.assets,'verify',unrelated)
    monkeypatch.setattr(e.driver,'_scope',unrelated)
    monkeypatch.setattr(e.driver,'_source',unrelated)
    e.state['writers']=[{'other-running-VM':True}]
    assert e.directory.observe(e.operation)==ready
    proof=e.driver.directory(ready,mutating=False)
    assert proof['directory_parent_verified'] and 'assets_verified' not in proof
    with pytest.raises(AssertionError,match='unrelated global'):
        e.driver.directory(ready,mutating=True)


def test_local_directory_read_is_independent_of_daemon_admission(host,monkeypatch):
    e=host;e.directory.prepare(e.operation);ready=e.directory.apply(e.operation)
    def unavailable(*args,**kwargs):raise AssertionError('live daemon unavailable')
    monkeypatch.setattr(e.driver.definitions,'_session',unavailable)
    assert e.directory.observe(e.operation)==ready
    assert e.driver.directory(ready,mutating=False)['directory_parent_verified']
    assert e.driver.directory(ready,mutating=True)['directory_parent_verified']
    with pytest.raises(AssertionError,match='live daemon unavailable'):
        e.driver.taps(e.taps)
    assert e.allocation['creates']==1


@pytest.mark.parametrize('fault',['context','parent','owner','template','binding'])
def test_local_directory_read_keeps_its_live_identity_boundaries(host,fault):
    e=host;e.directory.prepare(e.operation);ready=e.directory.apply(e.operation)
    if fault=='context':e.state['context']['namespaces']['mnt']['inode']+=1
    elif fault=='parent':e.state['parent']['inode']+=1
    elif fault=='owner':ready['birth']['node_id']='foreign'
    elif fault=='template':e.driver.template['hardware']['memory_mib']+=1
    else:ready['definition_sha256']='0'*64
    with pytest.raises(RuntimeErrorBase):e.driver.directory(ready,mutating=False)
    assert e.allocation['creates']==1


@pytest.mark.parametrize('fault',['context','parent'])
def test_nested_tap_checks_still_reject_live_resource_conflicts(host,fault):
    e=host
    if fault=='context':e.state['context']['namespaces']['net']['inode']+=1
    elif fault=='parent':e.state['parent']['inode']+=1
    elif fault=='assets':e.state['assets']=False
    elif fault=='service':e.state['services'][UNITS[0]]['pidfd_alive']=False
    else:e.state['writers']=[{'foreign':True}]
    with pytest.raises(RuntimeErrorBase):e.driver.local_taps(e.taps)


@pytest.mark.parametrize('fault', ['context','parent','scope','assets','daemon-pid',
                                  'daemon-namespace','daemon-credentials','daemon-exit','writer'])
def test_changed_prerequisites_are_rejected_by_the_responsible_resource(host, fault):
    e = host
    if fault == 'context':e.state['context']['namespaces']['net']['inode'] += 1
    elif fault == 'parent':e.state['parent']['inode'] += 1
    elif fault == 'scope':e.state['scope'] = 'e'*64
    elif fault == 'assets':e.state['assets'] = False
    elif fault == 'writer':e.state['writers'] = [{'foreign':True}]
    else:
        daemon = e.state['services'][UNITS[0]]
        if fault == 'daemon-pid':daemon['pid'] = e.state['services'][UNITS[1]]['pid']
        elif fault == 'daemon-namespace':daemon['namespaces']['net']['inode'] += 1
        elif fault == 'daemon-credentials':daemon['uids'][0] = 0
        else:daemon['pidfd_alive'] = False
    if fault in ('context','parent','scope'):
        with pytest.raises(RuntimeErrorBase):e.directory.prepare(e.operation)
        assert e.allocation['creates']==0 and not e.allocation['requests']
    else:
        e.directory.prepare(e.operation);assert e.directory.apply(e.operation)['phase']=='ready'
        with pytest.raises(RuntimeErrorBase):e.driver.taps(e.taps)
        assert e.allocation['creates']==1


def test_parent_change_during_local_observation_stops_before_allocation(host):
    e=host;observe=e.driver.observe_parent;calls=[]
    def changed():
        result=observe();calls.append(True)
        if len(calls)==1:e.state['parent']['inode']+=1
        return result
    e.driver.observe_parent=changed
    prior=e.driver._providers;e.driver._providers=(prior[0],changed,*prior[2:])
    with pytest.raises(RuntimeErrorBase,match='parent changed'):e.directory.prepare(e.operation)
    assert e.allocation['creates']==0


@pytest.mark.parametrize('fault', ['owner','namespace','writer','provider','template'])
def test_tap_preflight_rejects_other_generations_or_replaced_capabilities(host,fault):
    e = host;request = deepcopy(e.taps)
    if fault == 'owner':request['birth']['node_id'] = 'foreign'
    elif fault == 'namespace':request['context']['inode'] += 1
    elif fault == 'writer':e.state['writers'] = [{'foreign':True}]
    elif fault == 'provider':e.driver.services = lambda:deepcopy(e.state['services'])
    else:e.driver.template['hardware']['memory_mib'] += 1
    with pytest.raises(RuntimeErrorBase):e.driver.taps(request)
    assert e.allocation['creates'] == 0


def test_host_scope_brackets_the_complete_tap_observation(host,monkeypatch):
    e=host;observations=[];original=e.driver._scope
    def scope():
        observations.append(True)
        return original()
    monkeypatch.setattr(e.driver,'_scope',scope)
    assert e.driver.taps(e.taps)['guest_writers_absent']
    assert len(observations)==2


@pytest.mark.parametrize('fault',['scope','parent','context'])
def test_final_scope_still_refuses_changes_during_writer_census(host,fault):
    e=host
    def changed():
        if fault=='scope':e.state['scope']='e'*64
        elif fault=='parent':e.state['parent']['inode']+=1
        else:e.state['context']['namespaces']['net']['inode']+=1
    e.state['writer_hook']=changed
    with pytest.raises(RuntimeErrorBase):e.driver.taps(e.taps)
    assert e.allocation['creates']==0


def test_local_taps_do_not_repeat_global_capabilities(host, monkeypatch):
    e=host
    def forbidden(*args, **kwargs):raise AssertionError('global observation repeated inside TUN step')
    monkeypatch.setattr(e.driver.definitions, '_session', forbidden)
    monkeypatch.setattr(e.driver.assets, 'verify', forbidden)
    # Keep provider identities pinned while making their invocation observable.
    e.state['writer_hook']=forbidden
    proof=e.driver.local_taps(e.taps)
    assert proof['prestart_intent_unchanged'] is True
    assert 'guest_writers_absent' not in proof and 'session_namespace_verified' not in proof
    with pytest.raises(AssertionError):e.driver.taps(e.taps)


def test_owned_host_resources_do_not_repeat_session_writer_inventory(host,monkeypatch):
    from dnlab_runtime.vm_writer_census import SessionWriterCensus
    e=host;prior=e.driver
    for process in e.state['services'].values():
        process.update(groups=[],executable_sha256='e'*64,argv=['synthetic-daemon'],environment={})
    def forbidden(*args,**kwargs):pytest.fail('owned host resource repeated whole-session writer admission')
    writers=SessionWriterCensus(e.directory.definitions,inventory=forbidden,
        services=deepcopy(e.state['services']),observe_services=prior.services)
    monkeypatch.setattr(SessionWriterCensus,'__call__',forbidden)
    current=VMHostPreflight(prior.definitions,context=prior.context,read_context=prior.read_context,
        root=prior.root,parent_identity=prior.parent,observe_parent=prior.observe_parent,
        assets=prior.assets,template=prior.template,bundle_root=prior.bundle_root,
        services=prior.services,writers=writers,scope_sha256=prior.scope_sha256,verify_scope=prior.verify_scope)
    e.directory.preflight=current.directory
    e.directory.prepare(e.operation)
    assert e.directory.apply(e.operation)['phase']=='ready'
    assert current.taps(e.taps)['guest_writers_absent'] is True
