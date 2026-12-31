"""The existing coordinator fence accepts original staged VM teardown children."""
from copy import deepcopy

import pytest

from dnlab_multinode.services import runtime_lab_closure as closure
from dnlab_multinode.services.runtime_operations import RuntimeOperationError,digest,encoded
from .test_vm_initial_deployment import batch
from .test_vm_runtime_client import SSH,CAPS,JOURNAL
from dnlab_multinode.services.custom_runtime import RuntimeClient


def staged(batch):
    driver,client,store,members=batch
    driver.prepare('lab','deploy',members);driver.advance('lab','deploy');client.complete();driver.advance('lab','deploy')
    keys=[]
    for member in members:
        node=member['request']['node_id'];binding=driver.bindings('lab','deploy')[node]['vm_binding'];requests={}
        for index,(action,revision) in enumerate((('stop',1),('remove',2))):
            request={**deepcopy(member['request']),'action':action,'request_id':action+'-'+node,
                     'expected_revision':revision,'binding':binding}
            if action=='stop':store.prepare(request,member['target'],JOURNAL)
            requests[str(index)]=request;keys.append(request['request_id'])
        origin=dict(workload_type='vm',vm_binding=binding,revision=1,target=member['target'],journal_id=JOURNAL)
        public_key='retire-'+node
        payload=dict(origin=origin,requests=requests,origin_fingerprint=digest(dict(lab='lab',request_id=public_key,
                     node=node,action='remove',force=False,origin=origin)))
        with store.transaction():store.db.execute('INSERT INTO public_requests VALUES(?,?,?,?,?,?,?)',
            ('lab',public_key,node,'remove',0,'pending',encoded(payload)))
    return driver,client,store,members,keys


def test_vm_future_teardown_intents_are_fenced_without_starting_or_releasing_resources(batch):
    driver,client,store,members,keys=staged(batch)
    before=deepcopy(client.calls)
    value=closure.begin(store,'lab',keys)
    assert value['phase']=='closing' and set(value['allowed'])==set(keys) and client.calls==before
    assert closure.begin(store,'lab',keys)==value
    fresh={**members[0]['request'],'node_id':'other','request_id':'new-start'}
    with pytest.raises(RuntimeOperationError,match='closing or closed'):store.prepare(fresh,members[0]['target'],JOURNAL)


def test_vm_closure_accepts_only_original_local_bridge_children(batch):
    driver,client,store,members,keys=staged(batch)
    request=dict(schema_version=1,kind='bridge',lab_id='lab',request_id='delete-data',link_id='data',action='delete',
        endpoints=[dict(node_id=node,host_interface='tap-'+node,expected_node_revision=2) for node in ('R1','R2')])
    with store.transaction():store.db.execute('INSERT INTO public_link_requests VALUES(?,?,?,?,?,?,?)',
        ('lab',request['request_id'],encoded(request),encoded(members[0]['target']),JOURNAL,'prepared',''))
    assert closure.begin(store,'lab',[*keys,'delete-data'])['allowed']['delete-data']==digest(request)


def test_vm_closure_rejects_foreign_binding_before_persisting_fence(batch):
    driver,client,store,members,keys=staged(batch)
    request=store.get('lab',keys[0],private=True)['request'];request['binding']['generation']=99
    store.db.execute('UPDATE operations SET request=?,fingerprint=? WHERE lab=? AND request_id=?',
        (encoded(request),digest(dict(request=request,target=members[0]['target'],journal_id=JOURNAL)),'lab',keys[0]))
    with pytest.raises(RuntimeOperationError):closure.begin(store,'lab',keys)
    assert closure.get(store,'lab') is None


def test_common_control_admission_requires_its_contract_not_linux_start():
    management='offline workload fence v2; read-only preflight; acquisition cancellation tombstones; provisioning seal'
    payload=dict(barrier_id='a'*32,generation=1,plan_fingerprint='b'*64)
    value=dict(**payload,lab_id='lab',journal_id=JOURNAL,phase='planned',workload_fingerprint='c'*64,mutations_performed=False)
    ssh=SSH([{**CAPS,'management_barrier':management},value])
    assert RuntimeClient(ssh).bound_to(JOURNAL).management_barrier('lab','plan',payload)==value
    assert len(ssh.calls)==2
    closure_contract='durable closing fence; qualified stop children only; explicit generation reopen'
    response=dict(closure_id='a'*32,generation=1,lab_id='lab',journal_id=JOURNAL,phase='closing')
    ssh=SSH([{**CAPS,'lab_closure':closure_contract},response])
    assert RuntimeClient(ssh).bound_to(JOURNAL).lab_closure('lab','close',dict(closure_id='a'*32,generation=1,stops=[]))==response
