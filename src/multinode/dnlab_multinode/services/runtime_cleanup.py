"""Conservative VD cleanup delegation; topology/placement remain with multinode."""
import re
import json
from copy import deepcopy
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from dnlab_multinode.controllers.runtime_node import RuntimeNodeController
from .custom_runtime import RuntimeClient
from .paths import PATHS
from .runtime_operations import OperationStore,RuntimeOperationError,digest,encoded


class CleanupBlocked(RuntimeOperationError):pass


def operation_directory(state_directory):
    # This ledger is private state adjacent to the existing topology state,
    # not a configurable host installation path or an arbitrary path from JSON.
    if PATHS.runtime_operations_dir:
        path=Path(PATHS.runtime_operations_dir)
        if not path.is_absolute():raise CleanupBlocked('runtime intent path must be absolute')
        return path
    return Path(state_directory)/'.runtime-operations'


def management_cleanup_check(store,lab):
    """An empty VD ledger never concludes an original management operation."""
    from . import management_barrier as barrier
    value=barrier.get(store,lab)
    if value is None:return None
    barrier.validate(lab,value['request_id'],value['plan'],value['targets'],value['generation'])
    if not re.fullmatch('[0-9a-f]{32}',value.get('barrier_id','')):
        raise CleanupBlocked('management cleanup requires original barrier identity')
    if value.get('phase') not in ('released','cancelled'):
        raise CleanupBlocked('management operation active; original intent recovery required before cleanup')
    terminal='released' if value['phase']=='released' else 'cancelled'
    receipts=value.get(terminal,{})
    if set(receipts)!=set(value['targets']):
        raise CleanupBlocked('management terminal receipts incomplete; state retained')
    for host,entry in value['targets'].items():
        receipt=receipts[host]
        expected={'lab_id':lab,'journal_id':entry['journal_id'],'barrier_id':value['barrier_id'],
            'generation':value['generation'],'plan_fingerprint':value['plan_fingerprint'],'phase':terminal,
            'workload_fingerprint':value['preflights'][host]['workload_fingerprint']}
        if terminal=='released':
            evidence=value.get('readiness')
            if (not isinstance(evidence,dict) or evidence.get('plan_fingerprint')!=value['plan_fingerprint']
                    or set(evidence.get('hosts',{}))!=set(value['targets'])
                    or value.get('readiness_fingerprint')!=digest(evidence)):
                raise CleanupBlocked('management readiness evidence incomplete; state retained')
            expected['readiness_fingerprint']=value['readiness_fingerprint']
        if not isinstance(receipt,dict) or any(receipt.get(k)!=v for k,v in expected.items()):
            raise CleanupBlocked('management terminal receipt identity differs; state retained')
    if value.get('services') and value['services'].get('phase') not in ('materialized','ready'):
        raise CleanupBlocked('management service recovery pending; state retained')
    return value


@contextmanager
def management_cleanup_guard(lab,state,state_directory):
    """Exclude provisioning for the complete daemon mutation/finalization span.

    No barrier cancellation, release or remote recovery is inferred here. The
    existing coordinator must first conclude its original operation explicitly.
    """
    if state_directory is None:
        if state and state.runtime_mode=='custom':
            raise CleanupBlocked('management cleanup requires original intent directory')
        yield;return
    path=operation_directory(state_directory)
    if not (path/'operations.sqlite3').is_file():
        if state and state.runtime_mode=='custom':
            raise CleanupBlocked('management cleanup private intent ledger missing')
        yield;return
    store=OperationStore(path)
    try:
        with store.executing(lab,'management-barrier'):
            management_cleanup_check(store,lab)
            store.sync_directory()
            yield
    except RuntimeOperationError as error:
        if isinstance(error,CleanupBlocked):raise
        raise CleanupBlocked('management cleanup guard refused: '+str(error)) from error
    finally:store.close()


def make_binding(store,lab,node,birth_request_id,view,*,stop_request_id=''):
    original=store.get(lab,birth_request_id,private=True)
    birth=view.get('workload') or {}
    if (original['node']!=node or original['request']['action']!='start'
            or original['phase']!='completed' or view.get('lab_id')!=lab or view.get('node_id')!=node
            or view.get('journal_id')!=original['journal_id'] or view.get('committed_state')!='running'
            or view.get('container_state')!='running' or view.get('operation') is not None
            or birth.get('creator_operation_id')!=original['operation_id']
            or birth.get('spec_fingerprint')!=digest(original['request']['spec'])
            or birth.get('container_id')!=view.get('container_id') or birth.get('phase')!='running'):
        raise CleanupBlocked('cannot bind cleanup to an unqualified committed workload')
    return {'backend':'custom','journal_id':original['journal_id'],'birth_request_id':birth_request_id,
            'stop_request_id':stop_request_id,'container_id':birth['container_id'],
            'generation':birth['generation'],'spec_fingerprint':birth['spec_fingerprint'],'revision':view['revision']}


class Delegate:
    def __init__(self,state,clients,state_directory):
        self.state,self.clients=state,clients
        self.state_directory=state_directory
        path=operation_directory(state_directory)
        if not (path/'operations.sqlite3').is_file():raise CleanupBlocked('private runtime intent ledger missing')
        self.store=OperationStore(path);self.entries={}

    def close(self):self.store.close()

    def preflight(self,artifacts):
        state=self.state
        bindings={name:r for name,r in {**state.retired_native_nodes,**state.node_runtime}.items() if r.runtime_binding}
        if bindings and all(r.kind=='vm' for r in bindings.values()):return self._vm_preflight(bindings)
        if not bindings and self.store.db.execute('SELECT 1 FROM operations WHERE lab=?',(state.lab_name,)).fetchone():
            if state.runtime_mode=='custom':return self._cancelled_vm_preflight()
            raise CleanupBlocked('runtime intents exist without qualified VD bindings')
        for node,runtime in bindings.items():
            b=runtime.runtime_binding
            if (not isinstance(b,dict) or set(b)!={'backend','journal_id','birth_request_id','stop_request_id','container_id','generation','spec_fingerprint','revision'}
                    or b['backend']!='custom' or runtime.host not in self.clients
                    or type(b['generation']) is not int or b['generation']<1
                    or type(b['revision']) is not int or b['revision']<1
                    or not isinstance(b['container_id'],str) or not re.fullmatch(r'[0-9a-f]{64}',b['container_id'])):
                raise CleanupBlocked('invalid or unavailable VD runtime binding')
            original=self.store.get(state.lab_name,b['birth_request_id'],private=True)
            if (original['node']!=node or original['request']['action']!='start' or original['phase']!='completed'
                    or original['target']['host']!=runtime.host or original['journal_id']!=b['journal_id']
                    or original['request']['spec']['container_name']!=runtime.container
                    or digest(original['request']['spec'])!=b['spec_fingerprint']):
                raise CleanupBlocked('VD birth intent or target differs from binding')
            client=RuntimeClient(self.clients[runtime.host],socket_path=original['target']['socket_path'],
                                 container_name=original['target']['container_name'],require_management_identity=bool(original['request']['spec'].get('management'))).bound_to(b['journal_id'])
            client.qualify_node(cleanup=True,inspection=True,coordinated_stop=True,request_controls=True)
            view=client.inspect_node(state.lab_name,node);birth=view.get('workload') or {}
            if (birth.get('container_id')!=b['container_id'] or birth.get('generation')!=b['generation']
                    or birth.get('creator_operation_id')!=original['operation_id']
                    or birth.get('spec_fingerprint')!=b['spec_fingerprint']):
                from .native_public import inspect_owned
                verified,attempt=inspect_owned(self.store,state,node,client)
                if verified!=view or not attempt.get('qualified_abort_receipt'):
                    raise CleanupBlocked('VD workload generation differs from binding')
            else:attempt=None
            if view['container_id'] is not None:
                records=[a for a in artifacts if a.kind=='container' and a.host==runtime.host
                         and a.name==runtime.container and a.metadata.get('container_id')==b['container_id']]
                if len(records)!=1 or records[0].metadata.get('runtime_owner',{}).get('node')!=node:
                    raise CleanupBlocked('live VD inventory lacks its exact runtime identity')
            entry={'runtime':runtime,'binding':b,'client':client,'view':view,'done':False,'ready':False,'target':original['target'],'aborted_attempt':attempt}
            key=b['stop_request_id']
            if key:
                stop=self.store.get(state.lab_name,key,private=True);request=stop['request']
                if (stop['node']!=node or request.get('action')!='stop' or request.get('stop_mode')!='coordinated'
                        or request.get('expected_revision')!=b['revision'] or stop['target']!=original['target']
                        or stop['journal_id']!=b['journal_id']):raise CleanupBlocked('cleanup stop intent differs from binding')
                remote=client.find_node_request(request,verify_content=True)
                if remote and stop['operation_id'] and remote['id']!=stop['operation_id']:
                    raise CleanupBlocked('cleanup operation generation changed')
                if remote and remote['phase']=='completed':
                    entry['done']=(view['revision']==b['revision']+1 and view['committed_state']=='stopped'
                                   and view['container_state']=='absent' and birth['phase']=='cleaned'
                                   and view['operation'] is None and remote.get('stop_stage')=='finished'
                                   and remote.get('shutdown_verified') is True)
                    if not entry['done']:raise CleanupBlocked('completed cleanup is not verified absent')
                elif remote:
                    if remote['phase'] in ('failed','cancelled','recovery_required'):
                        raise CleanupBlocked('VD cleanup requires explicit recovery')
                    operation=view['operation'] or {}
                    entry['ready']=(remote['phase'] in ('awaiting_link_cleanup','awaiting_finalization')
                        and operation.get('id')==remote['id'] and operation.get('cleanup_scope')=='local'
                        and operation.get('shutdown_verified') is True and view['container_state']=='stopped')
                    if entry['ready']:
                        owners=operation.get('footprint_nodes')
                        if (not isinstance(owners,list) or node not in owners or len(set(owners))!=len(owners)
                                or any(n not in bindings or bindings[n].host!=runtime.host for n in owners)):
                            raise CleanupBlocked('cleanup footprint includes an unqualified VD or host')
                entry['key']=key;entry['receipt']=remote;entry['stop_request']=request
            elif view['revision']!=b['revision'] or view['committed_state']!='running' or view.get('operation') is not None:
                raise CleanupBlocked('VD revision changed without its cleanup intent')
            self.entries[node]=entry
        for entry in self.entries.values():
            inventory=entry['view'].get('cleanup_inventory')
            if (not isinstance(inventory,dict) or set(inventory)!={'nodes','blocked'}
                    or not isinstance(inventory['nodes'],list) or not isinstance(inventory['blocked'],list)
                    or any(node not in bindings for node in inventory['nodes'])):
                raise CleanupBlocked('runtime lab contains an unqualified workload or inventory')
        for lab,key in self.store.pending():
            if lab!=state.lab_name:continue
            original=self.store.get(lab,key,private=True)
            entry=self.entries.get(original['node'])
            if entry and entry.get('aborted_attempt') and key==entry['aborted_attempt']['request_id']:continue
            if not entry or key!=entry['binding']['stop_request_id']:
                raise CleanupBlocked('another runtime intent still requires recovery')
        return self

    def fence(self):
        if getattr(self,'vm',False):return self._vm_fence()
        from . import runtime_lab_closure as closure
        if not self.entries:return
        if any(not e['binding']['stop_request_id'] for e in self.entries.values()):
            raise CleanupBlocked('complete teardown intents required before closing lab')
        lab=self.state.lab_name
        from .native_public import observe_abort
        for entry in self.entries.values():
            if entry.get('aborted_attempt'):observe_abort(self.store,lab,entry['aborted_attempt'])
        self.closure=closure.begin(self.store,lab,[e['key'] for e in self.entries.values()])
        self.targets={}
        for entry in self.entries.values():
            key=digest({'target':entry['target'],'journal_id':entry['binding']['journal_id']})
            group=self.targets.setdefault(key,{'entry':entry,'stops':[]})
            group['stops'].append(entry['stop_request'])
        for key,group in self.targets.items():
            entry=group['entry']
            remote=entry['client'].lab_closure(lab,'close',{'closure_id':self.closure['closure_id'],
                'generation':self.closure['generation'],'stops':sorted(group['stops'],key=lambda r:r['node_id'])})
            closure.receipt(self.store,lab,self.closure['closure_id'],entry['target'],entry['binding']['journal_id'],remote)

    def seal(self):
        from . import runtime_lab_closure as closure
        if not self.verified():raise CleanupBlocked('lab closure cleanup not verified')
        lab=self.state.lab_name
        if not getattr(self,'vm',False):
            for entry in self.entries.values():self.store.observe(lab,entry['key'],entry['receipt'])
        for key,group in self.targets.items():
            entry=group['entry']
            remote=entry['client'].lab_closure(lab,'finish',{'closure_id':self.closure['closure_id'],'generation':self.closure['generation']})
            closure.receipt(self.store,lab,self.closure['closure_id'],entry['target'],entry['binding']['journal_id'],remote)
        closure.finish(self.store,lab,self.closure['closure_id'],self.targets)

    def advance(self):
        if getattr(self,'vm',False):
            # Every endpoint reaches its original stopped revision before any
            # shared data bridge is retired. Future remove children are not
            # submitted until their stop predecessors complete.
            for node,entry in self.entries.items():
                payload=entry['payload'];request=payload.get('requests',{}).get('0')
                if request and not payload.get('0')=='completed':
                    with self.store.executing(self.state.lab_name,'public-lifecycle:'+node):
                        self.handler.refresh(node)
                        self.handler.drive_vm(node,request)
                    payload['0']='completed';self.handler.save_job(entry['job'],payload)
            for node,entry in self.entries.items():
                with self.store.executing(self.state.lab_name,'public-lifecycle:'+node):
                    self.handler.execute(node,'remove',request_id=entry['job']['request_id'])
            self.state=self.handler.state
            return self.verified()
        # All entries have been checked before the first remote stage request.
        for entry in self.entries.values():
            if entry['done']:
                self.store.observe(self.state.lab_name,entry['key'],entry['receipt'])
            if entry['ready']:
                RuntimeNodeController(self.store,lambda target,e=entry:e['client']).advance_local_stop(
                    self.state.lab_name,entry['key'],participating_hosts=[entry['runtime'].host])
        return self.verified()

    def verified(self):
        if getattr(self,'vm',False):
            for node in self.entries:
                view=self.handler.refresh(node)
                if view.get('operation') or view['committed_state']!='removed' or view['observed_state']!='absent':return False
            return bool(self.entries or getattr(self,'empty_vm_targets',{}))
        if not self.entries or not all(e['done'] for e in self.entries.values()):return False
        for entry in self.entries.values():
            inventory=entry['view'].get('cleanup_inventory')
            if (not isinstance(inventory,dict) or set(inventory)!={'nodes','blocked'}
                    or inventory['blocked']!=[] or not isinstance(inventory['nodes'],list)
                    or any(node not in self.entries for node in inventory['nodes'])):
                raise CleanupBlocked('runtime journal contains unresolved or unqualified lab resources')
        return True

    def _cancelled_vm_preflight(self):
        """No birth is adopted: native closure must still verify empty resources."""
        from .runtime_lab_closure import get
        lab=self.state.lab_name;epoch=(get(self.store,lab) or {}).get('generation',1)
        targets={}
        for row in self.store.db.execute('SELECT request_id FROM operations WHERE lab=?',(lab,)):
            original=self.store.get(lab,row[0],private=True);request=original['request']
            if request.get('lab_generation',1)!=epoch:continue
            if (request.get('schema_version')!=2 or request.get('action')!='start' or request.get('expected_revision')!=0
                    or original['phase']!='cancelled' or original['receipt'].get('phase')!='cancelled'
                    or not original['operation_id'] or original['receipt'].get('id')!=original['operation_id']
                    or original['target']['host'] not in self.clients):
                raise CleanupBlocked('unpublished VM intent requires original cancellation recovery')
            target=original['target'];journal=original['journal_id']
            key=digest(dict(target=target,journal_id=journal))
            targets[key]=dict(target=target,binding=dict(journal_id=journal),
                client=RuntimeClient(self.clients[target['host']],socket_path=target['socket_path'],
                    container_name=target['container_name']).bound_to(journal))
        if not targets:raise CleanupBlocked('original cancelled VM targets missing')
        self.empty_vm_targets=targets
        return self._vm_preflight({})

    def _vm_preflight(self,bindings):
        from .native_public import PublicLifecycle,source,client_for,inspect_owned
        if self.state.realnets:raise CleanupBlocked('VM RealNet retirement requires its qualified data attachment coordinator')
        self.vm=True
        controller=SimpleNamespace(state=self.state,state_dir=self.state_directory,phase_callback=None)
        self.handler=PublicLifecycle(controller,self.clients,self.store)
        for node,runtime in sorted(bindings.items()):
            if runtime.host not in self.clients:raise CleanupBlocked('VM cleanup host unavailable')
            original=source(self.store,self.state,node);client=client_for(self.clients[runtime.host],original)
            pending=[dict(r) for r in self.store.db.execute("SELECT * FROM public_requests WHERE lab=? AND node=? AND phase='pending'",(self.state.lab_name,node))]
            if pending and (len(pending)!=1 or pending[0]['action']!='remove'):
                raise CleanupBlocked('another VM public operation requires recovery')
            if pending:
                job=self.handler.existing_job(node,'remove',False,pending[0]['request_id'])
                payload=json.loads(job['payload'])
                for request in payload.get('requests',{}).values():
                    if not self.store.contains(self.state.lab_name,request['request_id']):continue
                    intent=self.store.get(self.state.lab_name,request['request_id'],private=True)
                    if (intent['request']!=request or intent['target']!=original['target']
                            or intent['journal_id']!=original['journal_id']
                            or request.get('binding')!=payload['origin']['vm_binding']):
                        raise CleanupBlocked('original VM retirement child provenance differs')
                    if intent['phase']=='completed':continue
                    receipt=client.find_node_request(request,verify_content=True)
                    if receipt:self.store.observe(self.state.lab_name,request['request_id'],receipt)
            view,_=inspect_owned(self.store,self.state,node,client)
            caps=client.qualify_node(kind='vm',action='remove',request_controls=True)
            if view['committed_state']=='running' and 'stop' not in caps.get('vm_actions',[]):
                raise CleanupBlocked('ordinary VM shutdown unavailable before lab retirement')
            if view['committed_state'] not in ('running','stopped','removed'):
                raise CleanupBlocked('VM cleanup requires its original stable owner')
            if view.get('operation'):
                requests=json.loads(pending[0]['payload']).get('requests',{}) if pending else {}
                if not any(self.store.contains(self.state.lab_name,r['request_id']) and
                           self.store.get(self.state.lab_name,r['request_id'])['operation_id']==view['operation']['id']
                           for r in requests.values()):
                    raise CleanupBlocked('another native VM operation requires recovery')
            self.entries[node]=dict(runtime=runtime,binding=deepcopy(runtime.runtime_binding),client=client,
                                    view=view,target=original['target'])
        return self

    def _vm_fence(self):
        from . import runtime_lab_closure as closure
        from .native_public import source
        lab=self.state.lab_name;previous=closure.get(self.store,lab)
        epoch=previous['generation'] if previous else 1
        # Stage durable ordinary public children in the existing job, never
        # concurrent stop/remove reservations for the same VD.
        for node,entry in self.entries.items():
            view=self.handler.refresh(node)
            key='retire-vm-'+digest(dict(lab=lab,node=node,epoch=epoch,
                 creator=view['vm_binding']['creator_operation_id']))[:40]
            pending=[r[0] for r in self.store.db.execute("SELECT request_id FROM public_requests WHERE lab=? AND node=? AND action='remove' AND phase='pending'",(lab,node))]
            job=self.handler.job(node,'remove',False,pending[0] if pending else key)
            payload=json.loads(job['payload']);self.handler.verify_job_generation(payload)
            for index,step,revision in ((0,'stop',view['revision']),(1,'remove',view['revision']+(view['committed_state']=='running'))):
                slot=str(index)
                if slot in payload.get('requests',{}):continue
                if step=='stop' and view['committed_state']!='running' or view['committed_state']=='removed':
                    payload[slot]='completed';continue
                original=source(self.store,self.handler.state,node)['request']
                payload.setdefault('requests',{})[slot]={**deepcopy(original),'action':step,
                    'binding':deepcopy(view['vm_binding']),'expected_revision':revision,
                    'request_id':'public-'+digest(dict(job=job['request_id'],step=index))[:40]}
            self.handler.save_job(job,payload);entry.update(job=job,payload=payload)
            if view['committed_state']=='removed' and not payload.get('requests'):
                # The authenticated native tombstone already establishes this
                # VD's completed removal. Conclude only the empty public job;
                # lab closure still verifies all native resources separately.
                with self.store.transaction():
                    self.store.db.execute("UPDATE public_requests SET phase='completed' WHERE lab=? AND request_id=?",
                                          (lab,job['request_id']))
                job['phase']='completed'
        for link in self.handler.state.runtime_links:
            a,b=link.endpoint_a.get('node'),link.endpoint_b.get('node')
            if a not in self.entries or b not in self.entries:raise CleanupBlocked('VM link owner outside lab retirement')
            entry=self.entries[min(a,b)];native=link.resource_identities.get('native_runtime') or {}
            row=self.store.db.execute('SELECT * FROM public_link_requests WHERE lab=? AND request_id=?',(lab,native.get('request_id',''))).fetchone()
            if (row is None or row['phase']!='completed' or row['operation_id']!=native.get('operation_id')
                    or row['journal_id']!=entry['binding']['journal_id'] or row['target']!=encoded(entry['target'])):
                raise CleanupBlocked('original VM bridge receipt unavailable before lab closure')
            create=json.loads(row['payload'])
            if create.get('kind')!='bridge' or create.get('action')!='create' or create['link_id']!=link.id:
                raise CleanupBlocked('original VM bridge teardown identity differs')
            if link.id not in entry['payload'].get('link_requests',{}):
                endpoints=[]
                for endpoint in create['endpoints']:
                    owner=self.entries.get(endpoint['node_id'])
                    if owner is None or owner['target']!=entry['target']:raise CleanupBlocked('VM local bridge owner target differs')
                    removal=owner['payload'].get('requests',{}).get('1')
                    if removal is None:raise CleanupBlocked('VM bridge endpoint retirement missing')
                    endpoints.append({**endpoint,'expected_node_revision':removal['expected_revision']})
                request={k:deepcopy(v) for k,v in create.items() if k not in ('spec','request_id','action','endpoints')}
                request.update(action='delete',endpoints=endpoints,
                    request_id='remove-link-'+digest(dict(job=entry['job']['request_id'],link=link.id))[:40])
                entry['payload'].setdefault('link_requests',{})[link.id]=request
                self.handler.save_job(entry['job'],entry['payload'])
        keys=[]
        for entry in self.entries.values():
            for request in [*entry['payload'].get('requests',{}).values(),*entry['payload'].get('link_requests',{}).values()]:
                if (not self.store.contains(lab,request['request_id']) or self.store.get(lab,request['request_id'])['phase']!='completed'):
                    keys.append(request['request_id'])
        if previous and previous['phase']!='open':keys=list(previous['allowed'])
        self.closure=closure.begin(self.store,lab,keys);self.targets={}
        for entry in self.entries.values():
            key=digest(dict(target=entry['target'],journal_id=entry['binding']['journal_id']))
            self.targets.setdefault(key,dict(entry=entry,stops=[]))
        for key,entry in getattr(self,'empty_vm_targets',{}).items():
            self.targets.setdefault(key,dict(entry=entry,stops=[]))
        parent=management_cleanup_check(self.store,lab)
        if parent:
            for original in parent['targets'].values():
                target=original['target'];journal=original['journal_id']
                if target['host'] not in self.clients:raise CleanupBlocked('management closure host unavailable')
                key=digest(dict(target=target,journal_id=journal))
                entry=dict(target=target,binding=dict(journal_id=journal),client=RuntimeClient(self.clients[target['host']],
                    socket_path=target['socket_path'],container_name=target['container_name']).bound_to(journal))
                self.targets.setdefault(key,dict(entry=entry,stops=[]))
        for key in keys:
            intent=closure.teardown_intent(self.store,lab,key)
            target=digest(dict(target=intent['target'],journal_id=intent['journal_id']))
            self.targets[target]['stops'].append(intent['request'])
        for group in self.targets.values():
            entry=group['entry']
            remote=entry['client'].lab_closure(lab,'close',dict(closure_id=self.closure['closure_id'],
                generation=epoch,stops=sorted(group['stops'],key=lambda r:r['request_id'])))
            closure.receipt(self.store,lab,self.closure['closure_id'],entry['target'],entry['binding']['journal_id'],remote)
