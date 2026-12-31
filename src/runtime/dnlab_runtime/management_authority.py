"""Current management assignment, separate from immutable workload birth spec.

Call reserve/finish under the journal transaction and the shared execution gate.
No topology placement or distributed scheduling lives in this local view.
"""
import ipaddress
import json
import os
import stat
import fcntl
from contextlib import contextmanager
from pathlib import Path

from .manifest import Conflict,canonical,fingerprint

DONE={'completed','cancelled','failed'}


@contextmanager
def infrastructure_bridge(binding, *, inventory, read_context, directory='/var/lib/dnlab/management'):
    """Use the original management worker's journal and exclusion, not a name.

    Only the selected bridge/VRF identity is refreshed here. The coordinator
    owns service, firewall and network readiness; attaching one original TAP
    does not readmit every infrastructure resource or require Docker IPAM.
    """
    from .vm_tap_device import context
    from .vm_template import require
    require(isinstance(binding,dict) and set(binding)=={'plan','context','segment','resources'},
            'original infrastructure bridge binding required')
    plan=binding['plan'];scope=context(binding['context'])
    require(isinstance(plan,dict) and set(plan)=={'lab','generation','vrf','table','segments'}
            and binding['segment'] in plan['segments'] and read_context()==scope,
            'original management plan and namespace required')
    segment=plan['segments'][binding['segment']];bridge_name=segment['bridge']
    require(set(binding['resources'])=={bridge_name,plan['vrf']},'selected management resource identities required')
    root=Path(directory)
    require(root.resolve()==root.absolute(),'management journal path is a symlink')
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    lockfd=None
    try:
        info=os.fstat(rootfd)
        require(info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700,'management journal ownership differs')
        # Linux flock shares this inode with the original worker even through
        # a read-only host bind mount; no management file write is needed.
        lockfd=os.open('.lock',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=rootfd)
        info=os.fstat(lockfd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o600,
                'management lock ownership differs')
        fcntl.flock(lockfd,fcntl.LOCK_EX)
        name=fingerprint(['management-host-v1',plan['lab']])+'.json'
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=rootfd)
        with os.fdopen(fd) as stream:
            info=os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o600
                    and info.st_size<=1024*1024,'management record ownership differs')
            record=json.load(stream)
        current=record['plan'];selected=current['segments'].get(binding['segment'])
        require({k:v for k,v in current.items() if k!='segments'}=={k:v for k,v in plan.items() if k!='segments'}
                and selected is not None
                and {k:v for k,v in selected.items() if k!='remotes'}=={k:v for k,v in segment.items() if k!='remotes'}
                and set(segment['remotes'])<=set(selected['remotes'])
                and record['context']==scope and record['phase']=='active'
                and binding['segment'] not in record.get('cleaned_segments',[]),
                'original active infrastructure generation differs')
        rows=inventory();selected={}
        for name,identity in binding['resources'].items():
            owner=record['resources'].get(name)
            require(owner and owner['phase']=='active' and owner['identity']==identity,
                    'original management resource birth differs')
            matches=[r for r in rows if r['ifname']==name or r['ifindex']==identity['ifindex']]
            require(len(matches)==1,'management resource missing or replaced')
            actual=matches[0]
            observed={k:actual.get(k) for k in ('ifname','ifindex','address','ifalias')}
            observed['kind']=actual.get('linkinfo',{}).get('info_kind')
            require(observed==identity and 'UP' in actual.get('flags',[]),
                    'original management kernel identity changed')
            selected[name]=actual
        bridge=selected[bridge_name];vrf=selected[plan['vrf']]
        require(bridge.get('linkinfo',{}).get('info_kind')=='bridge'
                and vrf.get('linkinfo',{}).get('info_kind')=='vrf'
                and vrf['linkinfo'].get('info_data',{}).get('table')==plan['table']
                and bridge.get('master') in (plan['vrf'],vrf['ifindex']) and read_context()==scope,
                'original management routing domain differs')
        yield bridge
        require(read_context()==scope,'management namespace changed during attachment')
    finally:
        if lockfd is not None:os.close(lockfd)
        os.close(rootfd)


def bind_backend(backend,journal):
    path=str(Path(journal.db.execute('PRAGMA database_list').fetchone()[2]).resolve())
    previous=getattr(backend,'management_journal',None)
    if previous is not None and previous is not journal:
        previous_path=getattr(backend,'management_journal_path',None)
        if previous_path is None and not getattr(previous,'closed',False):
            previous_path=str(Path(previous.db.execute('PRAGMA database_list').fetchone()[2]).resolve())
        if previous_path!=path:raise Conflict('backend already belongs to another management authority journal')
        if not getattr(previous,'closed',False):return
    backend.management_journal=journal;backend.management_journal_path=path


def assignment(journal,lab,node):
    with journal.lock:
        row=journal.db.execute('SELECT payload FROM management_assignments WHERE lab=? AND node=?',(lab,node)).fetchone()
    return json.loads(row[0]) if row else None


def put(journal,lab,node,value):
    journal.db.execute('INSERT INTO management_assignments VALUES(?,?,?) ON CONFLICT(lab,node) DO UPDATE SET payload=excluded.payload',
                       (lab,node,canonical(value)))


def available(journal,lab,node):
    value=assignment(journal,lab,node)
    if value and value['phase'] in ('pending','detaching'):raise Conflict('node management requires completion or recovery')


def reserve(handoff,request_id,container,source,expected_revision):
    journal=handoff.journal;lab=handoff.request['lab_id'];node=handoff.request['node_id']
    from .stop_protocol import unreserved
    unreserved(journal,lab,node)
    if expected_revision is not None and (type(expected_revision) is not int or expected_revision<1):raise Conflict('valid management node revision required')
    current=journal.node(lab,node)
    if current is None:
        if expected_revision is not None:raise Conflict('management node revision missing')
        return None  # Standalone probes remain supported; no node adoption.
    if (current['state']!='running' or fingerprint(current['spec'])!=fingerprint(handoff.spec)
            or expected_revision is not None and current['revision']!=expected_revision):
        raise Conflict('management node revision or birth specification differs')
    owned=handoff.backend.inspect(handoff.request,current['spec'])
    if not owned or owned['Id']!=container['Id']:raise Conflict('management container generation differs')
    available(journal,lab,node)
    rows=journal.db.execute('SELECT phase FROM operations WHERE lab=? AND node=?',(lab,node)).fetchall()
    if any(row[0] not in DONE for row in rows):raise Conflict('node lifecycle is pending or requires recovery')
    tables={r[0] for r in journal.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'link_operations' in tables:
        from .bridge_request import endpoints
        for row in journal.db.execute('SELECT payload,phase FROM link_operations WHERE lab=?',(lab,)):
            if row[1] not in DONE and any(edge['node_id']==node for edge in endpoints(json.loads(row[0]))):
                raise Conflict('node link operation is pending or requires recovery')
    prior=assignment(journal,lab,node)
    if prior and (prior['container_id']!=container['Id'] or prior['birth_fingerprint']!=fingerprint(current['spec']) or prior['connection']!=source):
        raise Conflict('current management assignment differs from observed source')
    binding={'lab':lab,'node':node,'revision':current['revision'],'birth_fingerprint':fingerprint(current['spec']),'container_id':container['Id']}
    put(journal,lab,node,{**binding,'connection':source,'phase':'pending','move_id':request_id})
    return binding


def finish(journal,move,payload,phase):
    binding=payload.get('node_binding')
    if not binding:return
    lab,node=binding['lab'],binding['node'];current=journal.node(lab,node)
    value=assignment(journal,lab,node)
    if (not current or current['state']!='running' or current['revision']!=binding['revision']
            or fingerprint(current['spec'])!=binding['birth_fingerprint'] or not value
            or value['phase']!='pending' or value['move_id']!=move or value['container_id']!=binding['container_id']):
        raise Conflict('management authority changed before commit')
    connection=payload['target'] if phase=='completed' else payload['source']
    revision=current['revision']+(phase!='rejected')
    put(journal,lab,node,{**binding,'revision':revision,'phase':'stable','connection':connection,'move_id':move})
    journal.db.execute('UPDATE nodes SET revision=? WHERE lab=? AND node=?',(revision,lab,node))


def effective(journal,request,spec,container=None):
    value=assignment(journal,request['lab_id'],request['node_id']) if journal else None
    if not value:return spec.get('management')
    candidate=value.get('restart')
    if candidate and candidate['birth_fingerprint']==fingerprint(spec):
        operation=journal.get(candidate['operation_id'])
        if operation['phase'] in ('completed','cancelled','failed'):raise Conflict('management restart operation is terminal')
        if container is not None and candidate['container_id']!=container['Id']:raise Conflict('management restart container differs')
        if candidate['clear']:return spec.get('management')
        value={**value,**candidate,'phase':'stable'}
    if value['birth_fingerprint']!=fingerprint(spec):
        current=journal.node(request['lab_id'],request['node_id'])
        if not current or current['state']!='stopped' or value['phase']!='stopped' or fingerprint(current['spec'])!=value['birth_fingerprint']:
            raise Conflict('management birth identity differs')
        if spec.get('management')!=current['spec'].get('management'):return spec.get('management')
    if value['phase']=='pending':raise Conflict('node management requires completion or recovery')
    if container is not None and value['container_id']!=container['Id']:raise Conflict('management container generation differs')
    connection=value['connection'];address=ipaddress.ip_interface(connection['cidr'])
    result={'network':connection['network_name'],'ipv4':str(address.ip),'network_id':connection['network_id'],'gateway':connection['gateway']}
    if (spec.get('management') or {}).get('mac'):result['mac']=spec['management']['mac']
    return result


def rebind(journal,request,spec,container,operation_id):
    value=assignment(journal,request['lab_id'],request['node_id'])
    if not value:return
    if value['phase']=='stopped':
        from .backend import LABEL
        current=journal.node(request['lab_id'],request['node_id'])
        if (not current or current['state']!='stopped' or fingerprint(current['spec'])!=value['birth_fingerprint']
                or container.get('Config',{}).get('Labels',{}).get(LABEL+'.creator')!=operation_id):
            raise Conflict('management restart generation is not owned by this operation')
        with journal.transaction():
            value['restart']={'container_id':container['Id'],'birth_fingerprint':fingerprint(spec),'operation_id':operation_id,
                              'clear':spec.get('management')!=current['spec'].get('management')}
            put(journal,request['lab_id'],request['node_id'],value)


def check(handoff,payload,move_id):
    binding=payload.get('node_binding')
    if not binding:return
    current=handoff.journal.node(binding['lab'],binding['node'])
    value=assignment(handoff.journal,binding['lab'],binding['node'])
    owned=handoff.backend.inspect(handoff.request,handoff.spec)
    if (not current or current['revision']!=binding['revision'] or current['state']!='running'
            or fingerprint(current['spec'])!=binding['birth_fingerprint'] or fingerprint(handoff.spec)!=binding['birth_fingerprint']
            or not owned or owned['Id']!=binding['container_id'] or not value or value['phase']!='pending'
            or value['move_id']!=move_id or value['container_id']!=binding['container_id']):
        raise Conflict('management operation lost its node/container generation')


def stop_allowed(journal,request,spec,container):
    value=assignment(journal,request['lab_id'],request['node_id'])
    if not value or container is None:return
    if (value['phase']!='stable' or value['birth_fingerprint']!=fingerprint(spec)
            or value['container_id']!=container['Id']):
        raise Conflict('refusing lifecycle stop of a changed management workload generation')
