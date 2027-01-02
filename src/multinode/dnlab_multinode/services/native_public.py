"""Public lifecycle bridge for already-qualified local native VD bindings.

Placement and initial deployment remain with multinode. No name-based adoption,
Containerlab fallback, implicit recovery/force, or NOS readiness inference.
"""
from contextlib import contextmanager
from copy import deepcopy
import json
import re
import time
import uuid

from .custom_runtime import RuntimeClient,validate_vm_binding
from .runtime_operations import OperationStore,OperationDriver,RuntimeOperationError,digest,encoded,FINAL
from .runtime_cleanup import operation_directory,make_binding
from . import runtime_lab_closure as closure,state as state_svc


class NativeOwnershipError(RuntimeOperationError):pass


def owners(state):return {**state.retired_native_nodes,**state.node_runtime}


def required_hosts(state):
    """Original workload and infrastructure hosts, not the configured fleet."""
    from .lab_cleanup import expected_artifacts_from_state
    result=set(state.scheduling)|{r.host for r in owners(state).values()}|{'master'}
    result.update(a.host for a in expected_artifacts_from_state(state) if a.host)
    if state.mgmt:result.update(state.mgmt.infrastructure.get('plans',{}))
    return result


def runtime_for(state,node):return owners(state)[node]


FIELDS={'backend','journal_id','birth_request_id','stop_request_id','container_id','generation','spec_fingerprint','revision'}
VM_FIELDS={'workload_type','journal_id','birth_request_id','revision','vm_binding'}


def backend(state,node=None):
    bindings=[r.runtime_binding for r in owners(state).values()]
    mode=state.runtime_mode
    if mode not in ('','legacy','per-vd','custom'):raise NativeOwnershipError('unknown persisted runtime backend')
    if any(bindings) or mode=='custom':
        vm=any(isinstance(b,dict) and b.get('workload_type')=='vm' for b in bindings)
        if any(not isinstance(b,dict) or (set(b)!=VM_FIELDS or b.get('workload_type')!='vm' if vm
                                        else set(b)!=FIELDS or b.get('backend')!='custom') for b in bindings):
            raise NativeOwnershipError('native lab contains an incomplete or unknown owner binding')
        if node is not None and node not in owners(state):raise NativeOwnershipError('native spawn requires an original qualified deployment intent')
        return 'custom'
    return 'containerlab'


def store_for(directory):
    path=operation_directory(directory)
    if not (path/'operations.sqlite3').is_file():raise NativeOwnershipError('private native operation ledger missing')
    return OperationStore(path)


@contextmanager
def state_guard(state,directory):
    """Shared with daemon finalization; status inspection never takes this lock."""
    if not any(r.runtime_binding for r in owners(state).values()):yield;return
    if all(r.kind=='vm' for r in owners(state).values()):
        backend(state)
        if not state.teardown_requested:raise NativeOwnershipError('original VM lab teardown intent required')
        # VM children own per-VD gates and publish under the short common
        # gate. Holding that gate across cleanup would deadlock publication.
        # The existing durable closing fence excludes new VM mutations;
        # Delegate preflight/finish qualify all original children/resources.
        yield;return
    store=store_for(directory)
    try:
        with store.executing(state.lab_name,'public-lifecycle'):yield
    finally:store.close()


def source(store,state,node):
    runtime=runtime_for(state,node);b=runtime.runtime_binding
    backend(state,node)
    if b.get('workload_type')=='vm':
        validate_vm_binding(b['vm_binding'],journal_id=b['journal_id'])
        original=store.get(state.lab_name,b['birth_request_id'],private=True)
        request=original['request'];spec=request.get('spec',{})
        if (type(b['revision']) is not int or b['revision']<1 or original['node']!=node
                or original['phase']!='completed' or request.get('schema_version')!=2
                or request.get('action')!='start' or original['target']['host']!=runtime.host
                or original['journal_id']!=b['journal_id'] or runtime.kind!='vm' or runtime.container
                or spec.get('kind')!='vm' or runtime.image!='sha256:'+spec.get('template_sha256','')
                or original['receipt'].get('vm_binding')!=b['vm_binding']):
            raise NativeOwnershipError('original VM birth, template, host or binding differs')
        return original
    if (type(b['generation']) is not int or b['generation']<1 or type(b['revision']) is not int or b['revision']<1
            or not isinstance(b['container_id'],str) or not re.fullmatch(r'[0-9a-f]{64}',b['container_id'])):
        raise NativeOwnershipError('invalid native generation binding')
    original=store.get(state.lab_name,b['birth_request_id'],private=True)
    if (original['node']!=node or original['phase']!='completed' or original['request'].get('action')!='start'
            or original['target']['host']!=runtime.host or original['journal_id']!=b['journal_id']
            or original['request']['spec']['container_name']!=runtime.container
            or original['request']['spec'].get('kind')!='linux'
            or runtime.kind not in ('','linux') or digest(original['request']['spec'])!=b['spec_fingerprint']):
        raise NativeOwnershipError('native birth intent, host or specification differs')
    return original


def client_for(ssh,original):
    target=original['target']
    return RuntimeClient(ssh,socket_path=target['socket_path'],container_name=target['container_name'],require_management_identity=bool(original.get('request',{}).get('spec',{}).get('management'))).bound_to(original['journal_id'])


def inspect_owned(store,state,node,client):
    original=source(store,state,node);b=runtime_for(state,node).runtime_binding
    if b.get('workload_type')=='vm':
        binding=deepcopy(b['vm_binding']);candidate=original
        revision=original['request']['expected_revision']+1
        records=[store.get(state.lab_name,row[0],private=True) for row in store.db.execute(
            'SELECT request_id FROM operations WHERE lab=? AND node=? ORDER BY rowid',(state.lab_name,node))]
        for value in records:
            request=value['request']
            if value['request_id']==original['request_id']:continue
            if (value['phase']=='completed' and request.get('schema_version')==2
                    and request.get('expected_revision')==revision):
                if (value['target']!=original['target'] or value['journal_id']!=original['journal_id']
                        or request.get('binding')!=binding or request.get('spec')!=original['request']['spec']):
                    raise NativeOwnershipError('completed VM lifecycle provenance differs')
                if request['action']=='start':
                    next_binding=value['receipt']['vm_binding']
                    if any(next_binding[k]!=binding[k] for k in binding if k not in ('process_record_sha256','console_endpoint_sha256')):
                        raise NativeOwnershipError('restarted VM allocation identity differs')
                    binding=deepcopy(next_binding);candidate=value
                revision+=1
        view=client.inspect_vm(state.lab_name,node,original_binding=binding)
        if view['revision']!=revision:raise NativeOwnershipError('VM revision lacks original lifecycle receipt')
        operation=view.get('operation')
        if operation:
            matches=[v for v in records if v['operation_id']==operation['id']
                     and v['target']==original['target'] and v['journal_id']==original['journal_id']
                     and v['request']['expected_revision']==revision
                     and v['request']['action']==operation['action'] and v['request'].get('binding')==binding]
            if len(matches)!=1:raise NativeOwnershipError('pending VM operation lacks original coordinator provenance')
        return view,candidate
    view=client.inspect_node(state.lab_name,node);birth=view.get('workload') or {}
    creator=birth.get('creator_operation_id');candidate=original
    if creator!=original['operation_id']:
        # Transition specs come exclusively from original private intents. A
        # lost submission ACK may require a content-matching read-only lookup.
        candidates=[]
        for row in store.db.execute('SELECT request_id FROM operations WHERE lab=? AND node=?',(state.lab_name,node)).fetchall():
            entry=store.get(state.lab_name,row[0],private=True)
            if entry['request'].get('action')!='start' or entry['target']!=original['target'] or entry['journal_id']!=original['journal_id']:continue
            if digest(entry['request']['spec'])!=birth.get('spec_fingerprint'):continue
            if entry['operation_id'] and entry['operation_id']!=creator:continue
            active=view.get('operation') or {}
            receipt=entry['receipt'] if entry['operation_id']==creator and active.get('id')==creator else client.find_node_request(entry['request'],verify_content=True)
            if receipt and receipt['id']==creator:
                if entry['operation_id'] and entry['operation_id']!=creator:raise NativeOwnershipError('native creator receipt changed')
                candidates.append((entry,receipt))
        if len(candidates)!=1:raise NativeOwnershipError('native workload lacks its original tracked start')
        candidate,receipt=candidates[0]
        if (birth.get('generation',0)<=b['generation'] or candidate['request']['expected_revision']<b['revision']+1
                or candidate['request']['spec']['container_name']!=runtime_for(state,node).container):
            raise NativeOwnershipError('native workload transition differs from its birth intent')
        operation=view.get('operation')
        if operation:
            if operation.get('id')!=creator or operation.get('action')!='start' or view['revision']!=candidate['request']['expected_revision']:
                raise NativeOwnershipError('pending native workload lacks original start context')
        elif (receipt['phase']!='completed' or view['revision']!=candidate['request']['expected_revision']+1
              or view['committed_state']!='running' or birth.get('phase')!='running'):
            if (receipt['phase'] not in ('cancelled','failed') or birth.get('phase')!='cleaned'
                    or view['revision']!=candidate['request']['expected_revision'] or view['container_state']!='absent'
                    or view['committed_state']!='stopped' or view.get('committed_spec_fingerprint')!=b['spec_fingerprint']):
                raise NativeOwnershipError('native transition requires explicit recovery')
            candidate={**candidate,'qualified_abort_receipt':receipt}
    elif (birth.get('generation')!=b['generation'] or birth.get('container_id')!=b['container_id']
          or birth.get('spec_fingerprint')!=b['spec_fingerprint']):
        raise NativeOwnershipError('native workload generation differs')
    if creator==original['operation_id']:
        expected=b['revision']+(view['committed_state']=='stopped')
        if view['revision']!=expected:raise NativeOwnershipError('native committed revision differs from original coordinator intent')
    operation=view.get('operation')
    if operation:
        matches=[]
        for row in store.db.execute('SELECT request_id FROM operations WHERE lab=? AND node=?',(state.lab_name,node)).fetchall():
            value=store.get(state.lab_name,row[0],private=True)
            if value['target']!=original['target'] or value['journal_id']!=original['journal_id']:continue
            if value['operation_id'] and value['operation_id']!=operation['id']:continue
            receipt=value['receipt'] if value['operation_id']==operation['id'] else client.find_node_request(value['request'],verify_content=True)
            if receipt and receipt['id']==operation['id']:
                if operation.get('request_id')!=value['request_id']:raise NativeOwnershipError('native pending request context differs')
                if (value['operation_id'] and value['operation_id']!=operation['id']
                        or value['request']['action']!=operation['action'] or value['request']['expected_revision']!=view['revision']):
                    raise NativeOwnershipError('native pending operation provenance differs')
                matches.append(value)
        if len(matches)!=1:raise NativeOwnershipError('native pending operation lacks original coordinator provenance')
    if view.get('container_id') is not None and view['container_id']!=birth.get('container_id'):
        raise NativeOwnershipError('native container identity differs')
    return view,candidate


def projected(runtime,view):
    result=deepcopy(runtime);operation=view.get('operation')
    if result.kind=='vm':
        observed=view['observed_state'];committed=view['committed_state']
        if operation:
            result.state='error' if operation['phase']=='recovery_required' else {'stop':'stopping','remove':'removing','wipe':'wiping'}.get(operation['action'],'starting')
        elif (committed,observed) in (('running','running'),('stopped','stopped'),('removed','absent')):
            result.state=committed
        elif committed=='running' and observed=='paused':result.state='paused'
        else:result.state='error'
        result.last_error='Native VM operation or state requires recovery' if result.state=='error' else ''
        result.runtime_binding['revision']=view['revision']
        result.runtime_status={k:deepcopy(view.get(k)) for k in ('journal_id','revision','committed_state',
            'observed_state','domain_uuid','generation','template_sha256','operation','guest_readiness')}
        if 'storage_generation' in view:result.runtime_status['storage_generation']=view['storage_generation']
        result.runtime_status.update(backend='custom',workload_type='vm',qualified=True)
        return result
    if operation:
        phase=operation['phase']
        result.state=('error' if phase=='recovery_required' else 'cancelling' if operation.get('cancel_requested')
                      else 'stopping' if operation['action']=='stop' else 'reconciling' if phase=='verifying' else 'starting')
        result.last_error='Native operation requires explicit recovery' if phase=='recovery_required' else ''
    elif view['committed_state']=='running' and view['container_state']=='running':result.state='running';result.last_error=''
    elif view['committed_state']=='stopped' and view['container_state']=='absent':result.state='stopped';result.last_error=''
    else:result.state='error';result.last_error='Native committed and workload states disagree'
    result.runtime_status={k:deepcopy(view.get(k)) for k in ('journal_id','revision','committed_state','container_state','container_id','workload','operation','guest_readiness')}
    result.runtime_status['backend']='custom';result.runtime_status['qualified']=True
    return result


def project(state,directory,clients):
    result=deepcopy(state.node_runtime);store=store_for(directory)
    try:
        backend(state)
        for node,runtime in state.node_runtime.items():
            try:
                original=source(store,state,node)
                view,_=inspect_owned(store,state,node,client_for(clients[runtime.host],original))
                result[node]=projected(runtime,view)
            except Exception:
                result[node].state='unknown';result[node].last_error='Native identity or status unavailable; recovery required'
                result[node].runtime_status={'backend':'custom','qualified':False,'guest_readiness':'unknown'}
        return result
    finally:store.close()


def observe_abort(store,lab,candidate):
    receipt=candidate['qualified_abort_receipt']
    store.observe(lab,candidate['request_id'],receipt)
    # Seal only a parent whose final start child is exactly the qualified
    # terminal attempt; no implicit cancellation of other pending steps.
    with store.transaction():
        for row in store.db.execute("SELECT * FROM public_requests WHERE lab=? AND node=? AND phase='pending'",(lab,candidate['node'])).fetchall():
            payload=json.loads(row['payload']);index='0' if row['action']=='start' else '1' if row['action']=='restart' else None
            request=payload.get('requests',{}).get(index)
            if request==candidate['request'] and (index=='0' or payload.get('0')=='completed'):
                store.db.execute('UPDATE public_requests SET phase=? WHERE lab=? AND request_id=?',(receipt['phase'],lab,row['request_id']))


class PublicLifecycle:
    def __init__(self,controller,clients,store):
        self.ctrl=controller;self.state=controller.state;self.clients=clients;self.store=store
        self.driver=OperationDriver(store,lambda target:client_for(clients[target['host']],{'target':target,'journal_id':self.journal}))

    def refresh(self,node,*,save=False):
        original=source(self.store,self.state,node);self.journal=original['journal_id'];self.target=original['target']
        self.client=client_for(self.clients[self.target['host']],original)
        view,candidate=inspect_owned(self.store,self.state,node,self.client)
        if candidate.get('qualified_abort_receipt'):
            observe_abort(self.store,self.state.lab_name,candidate)
        if candidate['request_id']!=original['request_id'] and view.get('operation') is None and view['committed_state']=='running':
            if runtime_for(self.state,node).kind=='vm':
                runtime_for(self.state,node).runtime_binding=dict(workload_type='vm',journal_id=self.journal,
                    birth_request_id=candidate['request_id'],revision=view['revision'],vm_binding=deepcopy(view['vm_binding']))
            else:
                receipt=self.client.find_node_request(candidate['request'],verify_content=True)
                self.store.observe(self.state.lab_name,candidate['request_id'],receipt)
                runtime_for(self.state,node).runtime_binding=make_binding(self.store,self.state.lab_name,node,candidate['request_id'],view)
        table=self.state.node_runtime if node in self.state.node_runtime else self.state.retired_native_nodes
        table[node]=projected(runtime_for(self.state,node),view)
        callback=getattr(self.ctrl,'phase_callback',None)
        if callback:callback(table[node].state)
        if save:state_svc.save_state(self.state,self.ctrl.state_dir)
        self.view=view;return view

    def desired_links(self,node):
        result=[]
        for link in self.ctrl.topo.links:
            if node not in (link.source,link.target):continue
            if any(n not in self.state.node_runtime for n in (link.source,link.target)):continue
            endpoints=[];mtus=[]
            for name,iface in ((link.source,link.source_iface),(link.target,link.target_iface)):
                original=source(self.store,self.state,name)
                if original['target']!=self.target:raise NativeOwnershipError('cross-host native public link is not qualified')
                client=client_for(self.clients[self.target['host']],original)
                inspect_owned(self.store,self.state,name,client)
                if original['request'].get('schema_version')==2:
                    ports=client.vm_interfaces(self.state.lab_name,name,original_binding=runtime_for(self.state,name).runtime_binding['vm_binding'])
                    if iface==original['request']['spec']['management_port']:
                        raise NativeOwnershipError('VM management port cannot be used by a data link')
                    matches=[e for e in ports['interfaces'] if e['id']==iface]
                else:
                    matches=[e for e in original['request']['spec'].get('endpoints',[]) if e['node_interface']==iface]
                if len(matches)!=1:raise NativeOwnershipError('native desired link lacks its qualified endpoint mapping')
                endpoints.append({'node_id':name,'host_interface':matches[0]['host_interface']})
                mtus.append(matches[0].get('mtu',1500))
            if len(set(mtus))!=1:raise NativeOwnershipError('native local link MTUs differ')
            canonical=sorted(((link.source,link.source_iface),(link.target,link.target_iface)))
            prior=next((entry for entry in self.state.runtime_links if sorted(((entry.endpoint_a.get('node'),entry.endpoint_a.get('iface')),(entry.endpoint_b.get('node'),entry.endpoint_b.get('iface'))))==canonical),None)
            result.append({'link_id':prior.id if prior else 'local-'+digest({'lab':self.state.lab_name,'ports':canonical})[:24],
                'endpoints':endpoints,'spec':{'mtu':mtus[0]},'logical':canonical})
        return result

    def restore_links(self,node,request_key):
        from dnlab_multinode.models.state import RuntimeLinkState
        lab=self.state.lab_name
        for desired in self.desired_links(node):
            endpoints=[]
            for edge in desired['endpoints']:
                intent=source(self.store,self.state,edge['node_id'])
                view,_=inspect_owned(self.store,self.state,edge['node_id'],client_for(self.clients[self.target['host']],intent))
                actual=view.get('observed_state') if intent['request'].get('schema_version')==2 else view['container_state']
                if view['committed_state']!='running' or actual!='running' or view.get('operation'):break
                endpoints.append({**edge,'expected_node_revision':view['revision']})
            if len(endpoints)!=2:continue
            request={'schema_version':1,'kind':'bridge','lab_id':lab,'link_id':desired['link_id'],
                'request_id':'restore-'+digest({'request':request_key,'link':desired['link_id'],'endpoints':endpoints})[:40],
                'action':'create','endpoints':endpoints,'spec':desired['spec']}
            epoch=source(self.store,self.state,node)['request'].get('lab_generation',1)
            if epoch!=1:request['lab_generation']=epoch
            receipt=self.link_request(request)
            for edge in endpoints:
                actual=self.client.invoke('link-inspect',lab,desired['link_id'],edge['host_interface'])
                if (actual.get('lab_id')!=lab or actual.get('node_id')!=edge['node_id'] or actual.get('committed_state')!='active'
                        or actual.get('runtime_phase')!='active' or actual.get('kernel_state')!='present'):
                    raise NativeOwnershipError('native restored link is not verified active')
            entry=next((r for r in self.state.runtime_links if r.id==desired['link_id']),None)
            if entry is None:
                (a,ia),(b,ib)=desired['logical']
                entry=RuntimeLinkState(id=desired['link_id'],link_type='local',lab_name=lab,endpoint_a={'node':a,'iface':ia},endpoint_b={'node':b,'iface':ib},host_a=self.target['host'],host_b=self.target['host'])
                self.state.runtime_links.append(entry)
            entry.state='up';entry.resource_identities['native_runtime']={'journal_id':self.journal,'request_id':request['request_id'],'operation_id':receipt['id']}
            if runtime_for(self.state,node).kind=='vm':
                with self.store.executing(lab,'public-lifecycle',wait=True):
                    fresh=state_svc.load_state(lab,self.ctrl.state_dir)
                    if fresh is None or any(runtime_for(fresh,e['node_id']).runtime_binding['vm_binding']!=
                                            runtime_for(self.state,e['node_id']).runtime_binding['vm_binding'] for e in endpoints):
                        raise NativeOwnershipError('original VM owners changed before link publication')
                    fresh.runtime_links=[r for r in fresh.runtime_links if r.id!=entry.id]+[deepcopy(entry)]
                    state_svc.save_state(fresh,self.ctrl.state_dir);self.ctrl.state=self.state=fresh
            else:state_svc.save_state(self.state,self.ctrl.state_dir)


    def link_request(self,request):
        lab=request['lab_id']
        key=request['request_id'];target=encoded(self.target)
        with self.store.transaction():
            prior=self.store.db.execute('SELECT * FROM public_link_requests WHERE lab=? AND request_id=?',(lab,key)).fetchone()
            if prior and (prior['payload']!=encoded(request) or prior['target']!=target or prior['journal_id']!=self.journal):
                raise NativeOwnershipError('native link restoration intent differs')
            if not prior:
                closure.check(self.store,request)
                self.store.db.execute('INSERT INTO public_link_requests VALUES(?,?,?,?,?,?,?)',(lab,key,encoded(request),target,self.journal,'prepared',''))
        self.store.sync_directory()
        receipt=self.client.invoke('link-status',prior['operation_id']) if prior and prior['operation_id'] else self.client.submit(request)
        if (receipt.get('lab')!=lab or receipt.get('request_id')!=key or prior and prior['operation_id'] and prior['operation_id']!=receipt['id']):
            raise NativeOwnershipError('native link receipt identity differs')
        if prior and prior['phase']=='completed':
            if receipt['phase']!='completed':raise NativeOwnershipError('completed original link receipt changed')
            return receipt
        with self.store.transaction():self.store.db.execute('UPDATE public_link_requests SET phase=?,operation_id=? WHERE lab=? AND request_id=?',(receipt['phase'],receipt['id'],lab,key))
        if receipt['phase']=='completed':return receipt
        deadline=time.monotonic()+30
        while receipt['phase'] not in ('completed','failed','cancelled','recovery_required'):
            if time.monotonic()>=deadline:raise NativeOwnershipError('native link restoration pending; recovery retained')
            receipt=self.client.invoke('link-status',receipt['id']);time.sleep(.1)
        with self.store.transaction():self.store.db.execute('UPDATE public_link_requests SET phase=? WHERE lab=? AND request_id=?',(receipt['phase'],lab,key))
        if receipt['phase']!='completed':raise NativeOwnershipError('native link restoration requires recovery')
        return receipt

    def drive(self,node,request):
        if request.get('schema_version')==2:return self.drive_vm(node,request)
        lab=self.state.lab_name;key=request['request_id']
        if self.store.contains(lab,key):
            original=self.store.get(lab,key,private=True)['request']
            if {k:v for k,v in original.items() if k not in ('expected_stop_fingerprint','management_preflight')}!={k:v for k,v in request.items() if k not in ('expected_stop_fingerprint','management_preflight')}:
                raise NativeOwnershipError('native request replay differs from its original intent')
            if 'management_preflight' in request and encoded(request['management_preflight'])!=encoded(original.get('management_preflight')):
                raise NativeOwnershipError('native management preflight replay differs from original intent')
            request=original
        elif request['action']=='stop':
            caps=self.client.qualify_node(coordinated_stop=True)
            if caps.get('stop_plan_binding')!='exact preflight footprint fingerprint before shutdown':
                raise NativeOwnershipError('native runtime lacks stop footprint binding')
            plan=self.client.plan_node(request);owners=plan.get('link_affected_nodes')
            if not isinstance(owners,list) or node not in owners or not re.fullmatch(r'[0-9a-f]{64}',str(plan.get('stop_fingerprint',''))):
                raise NativeOwnershipError('native stop preflight is incomplete')
            if any(link.get('kind')!='bridge' for link in plan.get('local_links',[])):
                raise NativeOwnershipError('distributed native stop is not qualified')
            for owner in owners:
                if owner not in self.state.node_runtime or self.state.node_runtime[owner].host!=self.target['host']:
                    raise NativeOwnershipError('native stop preflight owner unavailable')
                intent=source(self.store,self.state,owner)
                inspect_owned(self.store,self.state,owner,client_for(self.clients[self.target['host']],intent))
            request={**request,'expected_stop_fingerprint':plan['stop_fingerprint']}
        self.driver.prepare(request,self.target)
        request=self.store.get(lab,key,private=True)['request']
        self.ctrl._native_intent=(str(self.store.directory),lab,key)
        if request['action']=='stop':
            runtime_for(self.state,node).runtime_binding['stop_request_id']=key
            state_svc.save_state(self.state,self.ctrl.state_dir)
        from dnlab_multinode.controllers.runtime_node import RuntimeNodeController
        local=RuntimeNodeController(self.store,lambda target:self.client)
        deadline=time.monotonic()+max(30,source(self.store,self.state,node)['request']['spec'].get('stop_timeout',30)+10)
        while True:
            if self.ctrl._cancelled() and request['action']=='start':self.store.request_cancel(lab,key)
            current=self.driver.advance(lab,key)
            if current['phase'] in ('awaiting_link_cleanup','awaiting_finalization'):
                # Persisted stop footprint must agree with every owner binding
                # before the first link stage request.
                view=self.refresh(node);op=view['operation'] or {}
                owners=op.get('footprint_nodes')
                if op.get('cleanup_scope')!='local' or not isinstance(owners,list) or node not in owners:
                    raise NativeOwnershipError('distributed or unqualified native stop footprint')
                for owner in owners:
                    if owner not in self.state.node_runtime or self.state.node_runtime[owner].host!=self.target['host']:
                        raise NativeOwnershipError('native stop footprint owner missing')
                    original=source(self.store,self.state,owner)
                    inspect_owned(self.store,self.state,owner,client_for(self.clients[self.target['host']],original))
                current=local.advance_local_stop(lab,key,participating_hosts=[self.target['host']])
            view=self.refresh(node,save=True)
            wanted='running' if request['action']=='start' else 'stopped'
            if current['phase'] not in FINAL and view.get('operation') is None and view['committed_state']==wanted:
                observed=self.client.find_node_request(request,verify_content=True)
                if observed and observed['id']==current['operation_id']:
                    current=self.store.observe(lab,key,observed)
            if current['phase']=='completed':
                if request['action']=='start' and self.ctrl._cancelled():
                    view=self.refresh(node,save=True)
                    shutdown={'schema_version':1,'lab_id':lab,'node_id':node,'action':'stop','stop_mode':'coordinated',
                        'expected_revision':view['revision'],'request_id':'cancel-stop-'+digest({'start':key})[:40]}
                    if request.get('lab_generation',1)!=1:shutdown['lab_generation']=request['lab_generation']
                    job=self.current_job
                    payload=json.loads(self.store.db.execute('SELECT payload FROM public_requests WHERE lab=? AND request_id=?',(lab,job['request_id'])).fetchone()[0])
                    payload['cancellation_stop']=shutdown;self.save_job(job,payload)
                    self.drive(node,shutdown)
                    return {**current,'public_cancelled':True}
                return current
            if (current['phase']=='cancelled' and request['action']=='start'
                    and view['committed_state']=='stopped' and view['container_state']=='absent'
                    and (view.get('workload') or {}).get('phase')=='cleaned'):
                return {**current,'public_cancelled':True}
            if current['phase'] in ('failed','cancelled','recovery_required'):
                raise NativeOwnershipError('Native operation '+current['phase']+'; resources and recovery evidence retained')
            if time.monotonic()>=deadline:raise NativeOwnershipError('Native operation pending; retry the original request')
            time.sleep(.1)

    def existing_job(self,node,action,force,request_id):
        lab=self.state.lab_name
        if request_id is not None and (not isinstance(request_id,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}',request_id)):
            raise NativeOwnershipError('invalid public native request_id')
        if request_id is None:
            row=self.store.db.execute("SELECT request_id FROM public_requests WHERE lab=? AND node=? AND action=? AND force=? AND phase='pending'",(lab,node,action,int(force))).fetchone()
            if not row:return None
            request_id=row[0]
        row=self.store.db.execute('SELECT * FROM public_requests WHERE lab=? AND request_id=?',(lab,request_id)).fetchone()
        if not row:return None
        if row['node']!=node or row['action']!=action or bool(row['force'])!=force:
            raise NativeOwnershipError('public native request identity differs')
        result=dict(row);payload=json.loads(result['payload'])
        if payload.get('origin_fingerprint')!=digest({'lab':lab,'request_id':request_id,'node':node,'action':action,'force':force,'origin':payload.get('origin')}):
            raise NativeOwnershipError('public native origin integrity differs')
        return result

    def publication_fence(self,request_id=None):
        for pending in self.store.db.execute("SELECT request_id,payload FROM public_requests WHERE lab=? AND phase='pending'",(self.state.lab_name,)):
            if json.loads(pending['payload']).get('inventory_phase') and pending['request_id']!=request_id:
                raise NativeOwnershipError('native inventory publication pending; retry the original request')

    def job(self,node,action,force,request_id):
        lab=self.state.lab_name
        with self.store.transaction():
            previous=self.existing_job(node,action,force,request_id)
            if previous:
                if previous['phase']=='pending':self.publication_fence(previous['request_id'])
                return previous
            self.publication_fence()
            request_id=request_id or 'public-'+uuid.uuid4().hex
            from .management_barrier import check as management_check
            management_check(self.store,lab)
            value=closure.get(self.store,lab)
            original_stop=None
            stop_key=runtime_for(self.state,node).runtime_binding.get('stop_request_id','')
            if action=='stop' and stop_key and (self.view.get('operation') or {}).get('action')=='stop':
                original_stop=self.store.get(lab,stop_key,private=True)
                if original_stop['operation_id']!=self.view['operation']['id']:raise NativeOwnershipError('original stop operation differs')
            if value and value['phase']!='open' and (not original_stop or value['phase']!='closing'
                    or value['allowed'].get(stop_key)!=digest(original_stop['request'])):
                raise NativeOwnershipError('lab is closing or closed')
            if self.state.teardown_requested and not original_stop and not (
                    runtime_for(self.state,node).kind=='vm' and action=='remove'):
                raise NativeOwnershipError('lab teardown intent prevents public mutations')
            if runtime_for(self.state,node).kind=='vm':
                origin={'workload_type':'vm','vm_binding':deepcopy(self.view['vm_binding']),
                        'revision':self.view['revision'],'target':self.target,'journal_id':self.journal}
            else:
                birth=self.view['workload']
                origin={'generation':birth['generation'],'container_id':birth['container_id'],'creator':birth['creator_operation_id'],
                        'revision':self.view['revision'],'target':self.target,'journal_id':self.journal}
            payload={'origin':origin,'origin_fingerprint':digest({'lab':lab,'request_id':request_id,'node':node,'action':action,'force':force,'origin':origin})}
            self.store.db.execute('INSERT INTO public_requests VALUES(?,?,?,?,?,?,?)',(lab,request_id,node,action,int(force),'pending',encoded(payload)))
        return {'lab':lab,'request_id':request_id,'node':node,'action':action,'force':int(force),'phase':'pending','payload':encoded(payload)}

    def verify_job_generation(self,payload):
        origin=payload['origin']
        if origin['target']!=self.target or origin['journal_id']!=self.journal:
            raise NativeOwnershipError('public operation generation target differs')
        if origin.get('workload_type')=='vm':
            if origin['vm_binding']!=self.view.get('vm_binding'):
                matches=[]
                for request in payload.get('requests',{}).values():
                    if request['action']!='start' or request.get('binding')!=origin['vm_binding']:continue
                    if not self.store.contains(self.state.lab_name,request['request_id']):continue
                    completed=self.store.get(self.state.lab_name,request['request_id'],private=True)
                    if (completed['request']==request and completed['phase']=='completed'
                            and completed['target']==self.target and completed['journal_id']==self.journal
                            and completed['receipt'].get('vm_binding')==self.view.get('vm_binding')):matches.append(completed)
                if len(matches)!=1:raise NativeOwnershipError('public VM operation generation identity differs')
            return
        birth=self.view['workload']
        if birth['generation']==origin['generation']:
            if birth['creator_operation_id']!=origin['creator'] or origin['container_id'] is not None and birth['container_id']!=origin['container_id']:
                raise NativeOwnershipError('public operation generation identity differs')
            return
        for request in payload.get('requests',{}).values():
            if request.get('action')!='start' or not self.store.contains(self.state.lab_name,request['request_id']):continue
            original=self.store.get(self.state.lab_name,request['request_id'],private=True)
            if ({k:v for k,v in original['request'].items() if k!='management_preflight'}!={k:v for k,v in request.items() if k!='management_preflight'}
                    or 'management_preflight' in request and encoded(request['management_preflight'])!=encoded(original['request'].get('management_preflight'))
                    or original['target']!=self.target or original['journal_id']!=self.journal):continue
            receipt=self.client.find_node_request(original['request'],verify_content=True)
            if receipt and receipt['id']==birth['creator_operation_id']:return
        raise NativeOwnershipError('public operation generation changed; original request cannot mutate this workload')

    def execute(self,node,action,*,force=False,request_id=None):
        if runtime_for(self.state,node).kind=='vm':
            return self.execute_vm(node,action,force=force,request_id=request_id)
        self.refresh(node)
        if action in ('start','restart'):self.desired_links(node)
        previous=self.existing_job(node,action,force,request_id)
        if previous and previous['phase'] in ('completed','cancelled'):return self.state
        self.publication_fence(previous['request_id'] if previous else None)
        previous_payload=json.loads(previous['payload']) if previous else {}
        if previous:self.verify_job_generation(previous_payload)
        marked=False
        if (action in ('start','restart') and self.state.mgmt
                and not previous_payload.get('management_marked') and not previous_payload.get('inventory_phase')):
            from .netsetup import network_action
            network_action(self.state,self.clients,'mark-used',checkpoint=lambda:state_svc.save_state(self.state,self.ctrl.state_dir))
            marked=True
        job=self.job(node,action,force,request_id);payload=json.loads(job['payload']);self.current_job=job
        self.verify_job_generation(payload)
        if marked:payload['management_marked']=True;self.save_job(job,payload)
        if payload.get('cancellation_stop'):
            if self.view['committed_state']!='stopped' or self.view['container_state']!='absent':self.drive(node,payload['cancellation_stop'])
            with self.store.transaction():self.store.db.execute("UPDATE public_requests SET phase='cancelled' WHERE lab=? AND request_id=?",(self.state.lab_name,job['request_id']))
            self.refresh(node,save=True);return self.state
        actions=['stop','start'] if action=='restart' else ['stop'] if action=='remove' else [action]
        for index,step in enumerate(actions):
            key=str(index)
            if payload.get(key)=='completed':continue
            view=self.refresh(node)
            self.verify_job_generation(payload)
            wanted='running' if step=='start' else 'stopped'
            if view.get('operation'):
                op=view['operation'];pending=[]
                for row in self.store.db.execute('SELECT request_id FROM operations WHERE lab=? AND node=?',(self.state.lab_name,node)).fetchall():
                    value=self.store.get(self.state.lab_name,row[0],private=True)
                    if value['operation_id']==op['id']:pending.append(value)
                if len(pending)!=1 or pending[0]['request']['action']!=step:
                    raise NativeOwnershipError('another native operation is pending; reconcile its original intent')
                request=pending[0]['request']
                if force and step=='stop' and op['phase']=='recovery_required':
                    # The durable recovery request is written before sending.
                    self.store.request_native_force(self.state.lab_name,pending[0]['request_id'])
            elif view['committed_state']==wanted and view['container_state']==('running' if step=='start' else 'absent'):
                payload[key]='completed';self.save_job(job,payload);continue
            else:
                original=source(self.store,self.state,node)
                request={'schema_version':1,'lab_id':self.state.lab_name,'node_id':node,
                    'request_id':'public-'+digest({'job':job['request_id'],'step':index})[:40],
                    'expected_revision':view['revision'],'action':step}
                epoch=original['request'].get('lab_generation',1)
                if epoch!=1:request['lab_generation']=epoch
                if step=='start':request['spec']=original['request']['spec']
                else:
                    request['stop_mode']='coordinated'
                    if force:request['force']=True
            payload.setdefault('requests',{})[key]=request
            self.save_job(job,payload)
            try:receipt=self.drive(node,request)
            except Exception:
                if self.store.contains(self.state.lab_name,request['request_id']):
                    phase=self.store.get(self.state.lab_name,request['request_id'])['phase']
                    if phase in ('failed','cancelled'):
                        with self.store.transaction():self.store.db.execute('UPDATE public_requests SET phase=? WHERE lab=? AND request_id=?',(phase,self.state.lab_name,job['request_id']))
                raise
            if receipt.get('public_cancelled'):
                with self.store.transaction():self.store.db.execute("UPDATE public_requests SET phase='cancelled' WHERE lab=? AND request_id=?",(self.state.lab_name,job['request_id']))
                return self.state
            payload[key]='completed';self.save_job(job,payload)
        if action in ('start','restart') and not payload.get('links_restored'):
            self.restore_links(node,job['request_id'])
            payload['links_restored']=True;self.save_job(job,payload)
        if self.state.jumphost or payload.get('inventory_phase'):
            if not self.state.jumphost:raise NativeOwnershipError('original inventory jumphost metadata missing')
            from . import native_inventory
            if 'inventory_phase' not in payload:
                payload['inventory_phase']='preparing';self.save_job(job,payload)
            if 'inventory' not in payload:
                payload['inventory']=native_inventory.prepare(self.state,self.store,self.clients,job['request_id'],
                    exclude=node if action=='remove' else None)
                self.save_job(job,payload)
            native_inventory.apply(self.state,self.store,self.clients,payload['inventory'])
            payload['inventory']['phase']='published';payload['inventory_phase']='published';self.save_job(job,payload)
        if action=='remove':
            # Keep the verified stopped owner as a tombstone until whole-lab
            # cleanup, rather than discarding its birth proof or guest disk.
            if node in self.state.node_runtime:
                self.state.retired_native_nodes[node]=self.state.node_runtime.pop(node)
            self.state.runtime_links=[link for link in self.state.runtime_links if node not in {link.endpoint_a.get('node'),link.endpoint_b.get('node')}]
            self.state.webui_allocations.pop(node,None)
            for schedule in self.state.scheduling.values():schedule.vd=[n for n in schedule.vd if n!=node]
        self.refresh(node,save=True)
        with self.store.transaction():
            self.store.db.execute("UPDATE public_requests SET phase='completed',payload=? WHERE lab=? AND request_id=?",(encoded(payload),self.state.lab_name,job['request_id']))
        return self.state

    def save_vm_node(self,node,*,removed=False):
        """Merge this VD under the existing short publication gate only."""
        with self.store.executing(self.state.lab_name,'public-lifecycle',wait=True):
            fresh=state_svc.load_state(self.state.lab_name,self.ctrl.state_dir)
            if fresh is None:raise NativeOwnershipError('original VM public state missing')
            previous=runtime_for(fresh,node);observed=runtime_for(self.state,node)
            if any(getattr(previous,k)!=getattr(observed,k) for k in ('host','kind','image','container')):
                raise NativeOwnershipError('VM public owner changed before publication')
            if previous.runtime_binding.get('vm_binding')!=observed.runtime_binding.get('vm_binding'):
                latest=source(self.store,self.state,node)
                if (latest['request'].get('binding')!=previous.runtime_binding.get('vm_binding')
                        or latest['request']['expected_revision']!=previous.runtime_binding['revision']
                        or latest['receipt'].get('vm_binding')!=observed.runtime_binding.get('vm_binding')):
                    raise NativeOwnershipError('VM public owner changed before publication')
            if removed:
                attached=[link for link in fresh.runtime_links if node in (link.endpoint_a.get('node'),link.endpoint_b.get('node'))]
                if any(link.id not in getattr(self,'verified_removed_links',set()) for link in attached):
                    raise NativeOwnershipError('original VM data link retirement receipt missing')
                fresh.runtime_links=[link for link in fresh.runtime_links if link not in attached]
                fresh.node_runtime.pop(node,None);fresh.retired_native_nodes[node]=deepcopy(observed)
                fresh.webui_allocations.pop(node,None)
                for schedule in fresh.scheduling.values():schedule.vd=[v for v in schedule.vd if v!=node]
            else:
                table=fresh.node_runtime if node in fresh.node_runtime else fresh.retired_native_nodes
                table[node]=deepcopy(observed)
            state_svc.save_state(fresh,self.ctrl.state_dir)
            self.ctrl.state=self.state=fresh

    def drive_vm(self,node,request):
        lab=self.state.lab_name;key=request['request_id']
        if not self.store.contains(lab,key):self.driver.prepare(request,self.target)
        saved=self.store.get(lab,key,private=True)
        if saved['request']!=request or saved['journal_id']!=self.journal:
            raise NativeOwnershipError('original public VM lifecycle intent differs')
        self.ctrl._native_intent=(str(self.store.directory),lab,key)
        deadline=time.monotonic()+60
        while True:
            current=self.driver.advance(lab,key)
            if current['phase']=='completed':
                # The native worker can finish after an applying snapshot.
                # Authenticate/store its completed receipt before reading the
                # new node revision; those observations are not atomic.
                self.refresh(node);self.save_vm_node(node)
                return current
            if current['phase'] in FINAL or current['phase']=='recovery_required':
                raise NativeOwnershipError('original VM operation requires recovery; no force or replay sent')
            if time.monotonic()>=deadline:
                raise NativeOwnershipError('original VM operation remains pending')
            time.sleep(.1)

    def execute_vm(self,node,action,*,force=False,request_id=None):
        if force:raise NativeOwnershipError('VM lifecycle does not permit implicit forced termination')
        if action not in ('start','stop','restart','remove','wipe'):
            raise NativeOwnershipError('VM action is not yet available through the application lifecycle')
        original=source(self.store,self.state,node)
        self.journal,self.target=original['journal_id'],original['target']
        self.client=client_for(self.clients[self.target['host']],original)
        previous=self.existing_job(node,action,force,request_id)
        if previous:
            payload=json.loads(previous['payload'])
            for request in payload.get('requests',{}).values():
                if self.store.contains(self.state.lab_name,request['request_id']):
                    saved=self.store.get(self.state.lab_name,request['request_id'],private=True)
                    if (saved['request']!=request or saved['target']!=self.target or saved['journal_id']!=self.journal
                            or request.get('binding')!=payload['origin']['vm_binding']):
                        raise NativeOwnershipError('pending public VM request provenance differs')
                    self.driver.advance(self.state.lab_name,request['request_id'])
        self.refresh(node)
        if previous and previous['phase']=='completed':return self.state
        job=self.job(node,action,force,request_id);payload=json.loads(job['payload']);self.current_job=job
        self.verify_job_generation(payload)
        links_checked=False
        for index,step in enumerate(('stop','remove') if action=='remove' else ('stop','start') if action=='restart'
                                    else ('stop','wipe') if action=='wipe' else (action,)):
            key=str(index)
            if payload.get(key)=='completed':continue
            view=self.refresh(node);self.verify_job_generation(payload)
            if step=='remove':self.remove_vm_links(node,job,payload);links_checked=True
            wanted={'start':'running','stop':'stopped','remove':'removed','wipe':'stopped'}[step]
            if step!='wipe' and key not in payload.get('requests',{}) and view['committed_state']==wanted and not view.get('operation'):
                payload[key]='completed';self.save_job(job,payload);continue
            request=payload.setdefault('requests',{}).get(key)
            if request is None:
                if view.get('operation'):raise NativeOwnershipError('another original VM operation is pending')
                request={**deepcopy(original['request']),'action':step,'binding':payload['origin']['vm_binding'],
                         'request_id':'public-'+digest({'job':job['request_id'],'step':index})[:40],
                         'expected_revision':view['revision']}
                payload['requests'][key]=request;self.save_job(job,payload)
            self.drive_vm(node,request)
            payload[key]='completed';self.save_job(job,payload)
        if action=='remove' and not links_checked:self.remove_vm_links(node,job,payload)
        self.refresh(node);self.save_vm_node(node,removed=action=='remove')
        with self.store.transaction():
            self.store.db.execute("UPDATE public_requests SET phase='completed',payload=? WHERE lab=? AND request_id=?",
                                  (encoded(payload),self.state.lab_name,job['request_id']))
        return self.state

    def remove_vm_links(self,node,job,payload):
        """Retire the application's original bridges before their VM TAPs."""
        lab=self.state.lab_name;self.verified_removed_links=set()
        for link in self.state.runtime_links:
            if node not in (link.endpoint_a.get('node'),link.endpoint_b.get('node')):continue
            native=link.resource_identities.get('native_runtime') or {}
            row=self.store.db.execute('SELECT * FROM public_link_requests WHERE lab=? AND request_id=?',
                                      (lab,native.get('request_id',''))).fetchone()
            if (row is None or row['phase']!='completed' or row['operation_id']!=native.get('operation_id')
                    or row['journal_id']!=self.journal or native.get('journal_id')!=self.journal
                    or row['target']!=encoded(self.target)):
                raise NativeOwnershipError('original VM application link receipt missing')
            create=json.loads(row['payload'])
            if (create.get('kind')!='bridge' or create.get('action')!='create' or create['link_id']!=link.id
                    or {e['node_id'] for e in create['endpoints']}!={link.endpoint_a['node'],link.endpoint_b['node']}):
                raise NativeOwnershipError('original VM bridge ownership differs')
            request=payload.setdefault('link_requests',{}).get(link.id)
            if request is None:
                endpoints=[]
                for edge in create['endpoints']:
                    original=source(self.store,self.state,edge['node_id'])
                    if original['target']!=self.target:raise NativeOwnershipError('local VM bridge target differs')
                    view,_=inspect_owned(self.store,self.state,edge['node_id'],self.client)
                    if view.get('operation'):raise NativeOwnershipError('VM bridge endpoint lifecycle is pending')
                    endpoints.append({**edge,'expected_node_revision':view['revision']})
                request={k:deepcopy(v) for k,v in create.items() if k not in ('spec','request_id','action','endpoints')}
                request.update(action='delete',endpoints=endpoints,
                               request_id='remove-link-'+digest({'job':job['request_id'],'link':link.id})[:40])
                payload['link_requests'][link.id]=request;self.save_job(job,payload)
            self.link_request(request)
            for edge in request['endpoints']:
                observed=self.client.invoke('link-inspect',lab,link.id,edge['host_interface'])
                if (observed.get('node_id')!=edge['node_id'] or observed.get('committed_state')!='deleted'
                        or observed.get('runtime_phase')!='cleaned' or observed.get('kernel_state')!='absent'):
                    raise NativeOwnershipError('original VM bridge removal is not verified')
            self.verified_removed_links.add(link.id)

    def save_job(self,job,payload):
        with self.store.transaction():
            self.store.db.execute('UPDATE public_requests SET payload=? WHERE lab=? AND request_id=?',(encoded(payload),self.state.lab_name,job['request_id']))


def run(controller,action,node,*,force=False,request_id=None):
    from .ssh import create_clients
    backend(controller.state,node)
    store=store_for(controller.state_dir);clients={}
    try:
        vm=runtime_for(controller.state,node).kind=='vm'
        with store.executing(controller.state.lab_name,'public-lifecycle:'+node if vm else 'public-lifecycle'):
            fresh=state_svc.load_state(controller.state.lab_name,controller.state_dir)
            if not fresh:raise NativeOwnershipError('native deployment state missing; recovery required')
            controller.state=fresh;backend(fresh,node)
            original=source(store,fresh,node)
            required={r.host for r in owners(fresh).values()}
            if fresh.jumphost:required.add(fresh.jumphost.node)
            if fresh.mgmt:required.update(fresh.mgmt.infrastructure.get('plans',{}))
            if required-set(controller.topo.all_hosts):raise NativeOwnershipError('native placement host unavailable')
            if fresh.realnets or getattr(controller.topo,'real_net_links',[]):raise NativeOwnershipError('native RealNet lifecycle requires its qualified data attachment coordinator')
            factory=getattr(controller,'_native_clients_factory',create_clients)
            clients=factory({h:controller.topo.all_hosts[h] for h in required})
            controller._set_active_clients(clients)
            for client in clients.values():client.connect()
            handler=PublicLifecycle(controller,clients,store)
            if vm and action=='reconcile':
                if force:raise NativeOwnershipError('VM recovery does not permit implicit force')
                pending=[dict(row) for row in store.db.execute(
                    "SELECT * FROM public_requests WHERE lab=? AND node=? AND phase='pending'",(fresh.lab_name,node))]
                if len(pending)>1:raise NativeOwnershipError('ambiguous original public VM recovery')
                if not pending:handler.refresh(node);return controller.state
                job=pending[0];payload=json.loads(job['payload'])
                # Authenticate the existing job before asking an existing
                # native controller to reconcile its original child intent.
                handler.existing_job(node,job['action'],bool(job['force']),job['request_id'])
                client=client_for(clients[original['target']['host']],original)
                for request in payload.get('requests',{}).values():
                    if not store.contains(fresh.lab_name,request['request_id']):continue
                    saved=store.get(fresh.lab_name,request['request_id'],private=True)
                    if (saved['request']!=request or saved['target']!=original['target']
                            or saved['journal_id']!=original['journal_id']
                            or request.get('binding')!=payload['origin']['vm_binding']):
                        raise NativeOwnershipError('original VM recovery child provenance differs')
                    if saved['phase']=='recovery_required' and saved['operation_id']:
                        receipt=client.node_operation(saved['operation_id'],action='reconcile',force=False)
                        store.observe(fresh.lab_name,request['request_id'],receipt)
                return handler.execute(node,job['action'],request_id=job['request_id'])
            if vm:return handler.execute(node,action,force=force,request_id=request_id)
            if action=='start' and node in fresh.retired_native_nodes:
                handler.refresh(node)
                job=handler.job(node,action,force,request_id)
                if job['phase'] in ('completed','cancelled'):return controller.state
                request_id=job['request_id']
                if handler.view['committed_state']!='stopped' or handler.view['container_state']!='absent':
                    raise NativeOwnershipError('retired native owner is not verified clean')
                fresh.node_runtime[node]=fresh.retired_native_nodes.pop(node)
                state_svc.save_state(fresh,controller.state_dir)
            if action=='reconcile':
                publications=[dict(row) for row in store.db.execute("SELECT * FROM public_requests WHERE lab=? AND phase='pending'",(fresh.lab_name,))
                              if json.loads(row['payload']).get('inventory_phase')]
                if len(publications)>1:raise NativeOwnershipError('ambiguous native inventory publication')
                if publications:
                    job=publications[0]
                    if job['node']!=node:raise NativeOwnershipError('native inventory publication pending; reconcile the original node')
                    return handler.execute(node,job['action'],force=bool(job['force']),request_id=job['request_id'])
                handler.refresh(node,save=True)
                pending=handler.view.get('operation')
                if pending:
                    record=next((store.get(fresh.lab_name,k,private=True) for lab,k in store.pending()
                                 if lab==fresh.lab_name and store.get(lab,k)['operation_id']==pending['id']),None)
                    if not record:raise NativeOwnershipError('native pending operation lacks original coordinator intent')
                    handler.drive(node,record['request'])
                handler.restore_links(node,'reconcile-'+uuid.uuid4().hex)
                return controller.state
            return handler.execute(node,action,force=force,request_id=request_id)
    finally:
        controller._native_intent=None;controller._clear_active_clients(clients)
        for client in clients.values():client.close()
        store.close()
