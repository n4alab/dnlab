"""Private coordinator fence; runtime receipts are bound to immutable targets."""
import json
import uuid

from .runtime_operations import RuntimeOperationError,digest,encoded,FINAL


def get(store,lab):
    with store.lock:
        row=store.db.execute('SELECT payload FROM lab_closures WHERE lab=?',(lab,)).fetchone()
    return json.loads(row[0]) if row else None


def put(store,lab,value):
    store.db.execute('INSERT INTO lab_closures VALUES(?,?) ON CONFLICT(lab) DO UPDATE SET payload=excluded.payload',(lab,encoded(value)))


def check(store,request):
    from .management_barrier import check as management_check
    management_check(store,request['lab_id'])
    value=get(store,request['lab_id']);epoch=request.get('lab_generation',1)
    if type(epoch) is not int or epoch<1 or epoch!=(value['generation'] if value else 1):
        raise RuntimeOperationError('coordinator lab generation differs')
    if not value or value['phase']=='open':return
    if value['phase']=='closing' and value['allowed'].get(request['request_id'])==digest(request):return
    raise RuntimeOperationError('coordinator lab is closing or closed')


def teardown_intent(store,lab,key):
    """Resolve existing node/link intents or a future child of a public job.

    Future children stay in that job until their predecessor completes. They
    must not defeat the existing one-unfinished-operation-per-VD constraint.
    """
    if store.contains(lab,key):return store.get(lab,key,private=True)
    row=store.db.execute('SELECT * FROM public_link_requests WHERE lab=? AND request_id=?',(lab,key)).fetchone()
    if row:return dict(request=json.loads(row['payload']),target=json.loads(row['target']),journal_id=row['journal_id'])
    matches=[]
    for job in store.db.execute("SELECT * FROM public_requests WHERE lab=? AND phase='pending'",(lab,)):
        payload=json.loads(job['payload']);origin=payload.get('origin')
        children=[*payload.get('requests',{}).values(),*payload.get('link_requests',{}).values()]
        for request in children:
            if request.get('request_id')!=key:continue
            if (job['action'] not in ('stop','remove') or job['force'] or not origin
                    or origin.get('workload_type')!='vm'
                    or payload.get('origin_fingerprint')!=digest(dict(lab=lab,request_id=job['request_id'],
                        node=job['node'],action=job['action'],force=False,origin=origin))
                    or request.get('kind')!='bridge' and (request.get('node_id')!=job['node']
                        or request.get('binding')!=origin['vm_binding'])):
                raise RuntimeOperationError('original public VM teardown child differs')
            matches.append(dict(request=request,node=request.get('node_id'),target=origin['target'],journal_id=origin['journal_id']))
    if len(matches)!=1:raise RuntimeOperationError('original teardown intent missing or ambiguous')
    return matches[0]


def begin(store,lab,keys):
    with store.transaction():
        from .management_barrier import check as management_check
        management_check(store,lab)
        previous=get(store,lab);epoch=previous['generation'] if previous else 1;allowed={}
        if len(set(keys))!=len(keys):raise RuntimeOperationError('complete distinct teardown intents required')
        vm=False;node_requests=[];link_requests=[];node_targets={};link_targets={}
        for key in keys:
            current=teardown_intent(store,lab,key);request=current['request']
            if request.get('kind')=='bridge':
                link_requests.append(request);link_targets[key]=(encoded(current['target']),current['journal_id'])
                if request.get('action')!='delete':
                    raise RuntimeOperationError('only original bridge deletion is allowed during teardown')
            else:
                node_requests.append(request)
                if request.get('schema_version')==2:
                    from .custom_runtime import validate_vm_binding
                    binding=request.get('binding');validate_vm_binding(binding,journal_id=current['journal_id'])
                    rows=store.db.execute("SELECT request_id FROM operations WHERE lab=? AND node=? AND phase='completed'",
                                           (lab,request['node_id'])).fetchall()
                    starts=[store.get(lab,r[0],private=True) for r in rows]
                    matches=[v for v in starts if v['request'].get('action')=='start' and v['receipt'].get('vm_binding')==binding]
                    if len(matches)!=1:raise RuntimeOperationError('original VM teardown birth missing')
                    original=matches[0]
                    if (original['phase']!='completed' or original['request'].get('action')!='start'
                            or original['request'].get('spec')!=request.get('spec')
                            or original['receipt'].get('vm_binding')!=binding or original['target']!=current['target']
                            or original['journal_id']!=current['journal_id'] or request.get('action') not in ('stop','remove')):
                        raise RuntimeOperationError('original VM teardown owner differs')
                    vm=True;node_targets[request['node_id']]=(encoded(current['target']),current['journal_id'])
                elif request.get('action')!='stop' or request.get('stop_mode')!='coordinated':
                    raise RuntimeOperationError('qualified current-generation teardown intent required')
            if request.get('lab_id')!=lab or request.get('request_id')!=key or request.get('lab_generation',1)!=epoch:
                raise RuntimeOperationError('qualified current-generation teardown intent required')
            allowed[key]=digest(request)
        if link_requests and not vm or vm and any(r.get('schema_version')!=2 for r in node_requests):
            raise RuntimeOperationError('consistent VM-only teardown manifest required')
        for request in link_requests:
            if any(node_targets.get(e.get('node_id'))!=link_targets[request['request_id']] for e in request['endpoints']):
                raise RuntimeOperationError('VM teardown bridge target or owner differs')
        if not keys:
            latest={}
            for row in store.db.execute('SELECT node,request_id FROM operations WHERE lab=? ORDER BY rowid DESC',(lab,)):
                original=store.get(lab,row['request_id'],private=True)
                if original['request'].get('lab_generation',1)==epoch and row['node'] not in latest:latest[row['node']]=original
            def retired(value):
                request=value['request']
                if request.get('schema_version')!=2:return False
                if value['phase']=='completed' and request.get('action')=='remove':return True
                # Cancellation authenticates no VM birth. The original target
                # must still perform native close/finish and verify no resources.
                return (value['phase']=='cancelled' and request.get('action')=='start' and request.get('expected_revision')==0
                    and bool(value['operation_id']) and value['receipt'].get('id')==value['operation_id']
                    and value['receipt'].get('phase')=='cancelled')
            if not latest or not all(retired(v) for v in latest.values()):
                raise RuntimeOperationError('complete distinct teardown intents required')
            vm=True
        if previous and previous['phase']!='open':
            if previous['allowed']!=allowed:raise RuntimeOperationError('coordinator closure manifest changed')
            return previous
        for row in store.db.execute("SELECT request_id,payload FROM public_link_requests WHERE lab=? AND phase NOT IN ('completed','failed','cancelled')",(lab,)):
            if allowed.get(row['request_id'])!=digest(json.loads(row['payload'])):
                raise RuntimeOperationError('public native link recovery still pending')
        for job in store.db.execute("SELECT action,payload FROM public_requests WHERE lab=? AND phase='pending'",(lab,)):
            requests=json.loads(job['payload']).get('requests',{})
            payload=json.loads(job['payload']);children=[*requests.values(),*payload.get('link_requests',{}).values()]
            def qualified(request):
                if allowed.get(request['request_id'])==digest(request):return True
                if not vm or not store.contains(lab,request['request_id']):return False
                previous=store.get(lab,request['request_id'],private=True)
                return previous['phase']=='completed' and previous['request']==request
            if job['action'] not in (('stop','remove') if vm else ('stop',)) or not requests or any(
                    not qualified(r) for r in children):
                raise RuntimeOperationError('public native operation still pending')
        if any(owner==lab and key not in allowed for owner,key in store.pending()):
            raise RuntimeOperationError('lab has an intent outside qualified teardown')
        value={'closure_id':uuid.uuid4().hex,'generation':epoch,'phase':'closing','allowed':allowed,'receipts':{}}
        put(store,lab,value)
    return value


def receipt(store,lab,token,target,journal,remote):
    with store.transaction():
        value=get(store,lab)
        if (not value or value['closure_id']!=token or remote.get('lab_id')!=lab or remote.get('journal_id')!=journal
                or remote.get('closure_id')!=token or remote.get('generation')!=value['generation']
                or remote.get('phase') not in ('closing','closed')):
            raise RuntimeOperationError('runtime lab closure receipt differs')
        key=digest({'target':target,'journal_id':journal})
        value['receipts'][key]={'target':target,'journal_id':journal,'receipt':remote}
        put(store,lab,value)


def finish(store,lab,token,targets):
    with store.transaction():
        value=get(store,lab)
        if not value or value['closure_id']!=token or set(value['receipts'])!=set(targets):
            raise RuntimeOperationError('incomplete runtime lab closure receipts')
        if any(v['receipt']['phase']!='closed' for v in value['receipts'].values()) or any(owner==lab for owner,key in store.pending()):
            raise RuntimeOperationError('runtime lab closure still pending')
        value['phase']='closed';put(store,lab,value)
    return value


def reopen(store,lab,token,request_id,client_factory,*,deployment_state_absent):
    """Explicit local reopen. Never infer it from start or daemon reconciliation.

    Caller must qualify absence of old deployment state under its lifecycle lock.
    The ledger stays fenced through partial/unknown remote acknowledgements.
    """
    if deployment_state_absent is not True:raise RuntimeOperationError('old deployment state must be absent')
    if not isinstance(request_id,str) or not request_id:raise RuntimeOperationError('reopen request identity required')
    with store.transaction():
        value=get(store,lab)
        if not value or value['closure_id']!=token:raise RuntimeOperationError('coordinator closure changed')
        if value['phase']=='open':
            if value.get('reopen_request_id')!=request_id:raise RuntimeOperationError('coordinator reopening identity differs')
            return value
        if len(value['receipts'])!=1:raise RuntimeOperationError('distributed reopening is not qualified')
        if value['phase'] not in ('closed','reopening'):raise RuntimeOperationError('verified closed lab required')
        if value.get('reopen_request_id',request_id)!=request_id:raise RuntimeOperationError('coordinator reopening identity differs')
        value.update(phase='reopening',reopen_request_id=request_id);put(store,lab,value)
    original=next(iter(value['receipts'].values()))
    client=client_factory(original['target']).bound_to(original['journal_id'])
    remote=client.lab_closure(lab,'reopen',{'closure_id':token,'generation':value['generation'],'request_id':request_id})
    if (remote.get('lab_id')!=lab or remote.get('journal_id')!=original['journal_id'] or remote.get('closure_id')!=token
            or remote.get('generation')!=value['generation']+1 or remote.get('phase')!='open' or remote.get('reopen_request_id')!=request_id):
        raise RuntimeOperationError('runtime reopening receipt differs')
    with store.transaction():
        current=get(store,lab)
        if current!=value:raise RuntimeOperationError('coordinator closure changed during reopening')
        store.db.execute('INSERT INTO lab_closure_history VALUES(?,?,?)',(lab,value['generation'],encoded(value)))
        value.update(phase='open',generation=value['generation']+1);put(store,lab,value)
    return value
