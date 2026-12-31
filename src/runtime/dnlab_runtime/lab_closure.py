"""Durable local lab closure. No scheduling or distributed topology authority."""
import json
import re

from .manifest import Conflict,canonical,fingerprint,identifier,validate_request

CONTRACT='durable closing fence; qualified stop children only; explicit generation reopen'
DONE={'completed','cancelled','failed'}


def initialize(db):
    db.execute('CREATE TABLE IF NOT EXISTS lab_closures (lab TEXT PRIMARY KEY,payload TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS lab_closure_history (lab TEXT NOT NULL,generation INTEGER NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(lab,generation))')


def get(journal,lab):
    with journal.lock:
        row=journal.db.execute('SELECT payload FROM lab_closures WHERE lab=?',(lab,)).fetchone()
    return json.loads(row[0]) if row else None


def generation(journal,lab):
    value=get(journal,lab)
    return value['generation'] if value else 1


def put(journal,lab,value):
    journal.db.execute('INSERT INTO lab_closures VALUES(?,?) ON CONFLICT(lab) DO UPDATE SET payload=excluded.payload',(lab,canonical(value)))


def check(journal,request,*,stop_parent=None):
    """Called inside the submission transaction and before workload mutations."""
    lab=request['lab_id']
    from .management_barrier import check as management_check
    management_check(journal,lab)
    value=get(journal,lab)
    epoch=request.get('lab_generation',1)
    if type(epoch) is not int or epoch<1 or epoch!=(value['generation'] if value else 1):
        raise Conflict('lab generation differs; explicit reopening context required')
    if not value or value['phase']=='open':return
    if value['phase']=='closing':
        if fingerprint(request) in value['stops']:return
        if stop_parent is not None:
            parent=journal.get(stop_parent,private=True)
            if parent['lab']==lab and parent['hash'] in value['stops']:
                # The stop protocol additionally checks the exact child body,
                # original endpoint proofs and verified process exit.
                return
    raise Conflict('lab is closing or closed; new mutations are fenced')


def public(journal,lab,value):
    return {'lab_id':lab,'journal_id':journal.identity,
            **{k:value[k] for k in ('closure_id','generation','phase')},
            'reopen_request_id':value.get('reopen_request_id')}


def clean(engine,lab):
    if engine.vm_application is not None:
        engine.vm_application.offline(lab,retired=True)
        return {'nodes':[],'blocked':[]}
    from .inspection import cleanup_inventory
    value=cleanup_inventory(engine.journal,lab)
    if value['blocked']:raise Conflict('lab cleanup still pending: '+','.join(value['blocked']))
    for row in engine.journal.db.execute('SELECT node FROM nodes WHERE lab=?',(lab,)).fetchall():
        node=row[0]
        view=engine.inspect(lab,node)
        if view['committed_state']!='stopped' or view['container_state']!='absent' or view['operation'] is not None:
            raise Conflict('lab workload absence is not verified')
    return value


def vm_manifest(engine,lab,epoch,requests):
    """Authenticate existing VM stop/remove and original bridge child intents."""
    from .vm_application import original_binding
    grouped={};links=[];stops={}
    for raw in requests:
        if not isinstance(raw,dict):raise Conflict('original VM teardown request required')
        if raw.get('kind')=='bridge':
            from .link_engine import validate
            request=validate(raw)
            if request['action']!='delete':raise Conflict('VM closure permits only original bridge deletion')
            links.append(request)
        else:
            request=validate_request(raw)
            if request['schema_version']!=2 or request['action'] not in ('stop','remove'):
                raise Conflict('VM closure requires ordinary stop/remove intents')
            original_binding(engine.journal,request)
            grouped.setdefault(request['node_id'],[]).append(request)
        if request['lab_id']!=lab or request.get('lab_generation',1)!=epoch:
            raise Conflict('VM closure lab generation differs')
        key=fingerprint(request)
        if key in stops:raise Conflict('duplicate VM teardown intent')
        stops[key]=request.get('node_id') or request['endpoints'][0]['node_id']
    return grouped,links,stops


def qualify_vm_manifest(engine,lab,grouped,links):
    db=engine.journal.db;owners={};retained={}
    for row in db.execute('SELECT node FROM nodes WHERE lab=?',(lab,)).fetchall():
        current,value=engine.vm_application._committed(lab,row['node'])
        owners[row['node']]=value['id']
        if current['state']=='removed':
            from .vm_application import completed_removal
            completed_removal(engine.journal,value['id'])
            if row['node'] in grouped:raise Conflict('retired VM cannot acquire another teardown')
            continue
        if current['state'] not in ('running','stopped'):raise Conflict('VM teardown requires original committed owner')
        retained[row['node']]=value['id']
        entries=sorted(grouped.get(row['node'],[]),key=lambda r:r['expected_revision'])
        actions=['stop','remove'] if current['state']=='running' else ['remove']
        if ([r['action'] for r in entries]!=actions
                or [r['expected_revision'] for r in entries]!=list(range(current['revision'],current['revision']+len(actions)))
                or any(r['spec']!=current['spec'] for r in entries)):
            raise Conflict('complete original VM teardown sequence required')
    if set(grouped)-owners.keys():raise Conflict('VM teardown contains an unknown owner')
    if any(retained.get(r['node'])!=r['operation_id'] for r in db.execute('SELECT node,operation_id FROM resources WHERE lab=?',(lab,))):
        raise Conflict('VM lab has orphan reservations before closure')
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='vm_definition_intents'").fetchone():
        from .vm_definition import VMDefinitionDriver
        from .vm_application import completed_removal
        reader=VMDefinitionDriver.__new__(VMDefinitionDriver);reader.journal=engine.journal
        for row in db.execute("SELECT id FROM vm_definition_intents WHERE json_extract(payload,'$.birth.lab_id')=?",(lab,)).fetchall():
            definition=reader.read(row['id'])
            if retained.get(definition['birth']['node_id'])==row['id']:continue
            if definition['phase']!='retired':raise Conflict('VM lab has an orphan definition before closure')
            completed_removal(engine.journal,row['id'])
    engine.vm_application.offline_networks(lab,retired=False,owners=set(retained.values()))
    active={row[0] for row in db.execute("SELECT DISTINCT link_id FROM committed_links WHERE lab=? AND state!='deleted'",(lab,))}
    if active!={link['link_id'] for link in links}:
        raise Conflict('complete original VM bridge teardown intents required')
    for link in links:
        for endpoint in link['endpoints']:
            chain=grouped.get(endpoint['node_id'],[])
            current=engine.links.state(lab,link['link_id'],endpoint['host_interface'])
            if (not chain or endpoint['expected_node_revision']!=chain[-1]['expected_revision']
                    or not current or current['state']!='active' or current['node']!=endpoint['node_id']
                    or current['spec'].get('kind')!='bridge'
                    or {(e['node_id'],e['host_interface']) for e in current['spec']['endpoints']}!=
                       {(e['node_id'],e['host_interface']) for e in link['endpoints']}):
                raise Conflict('VM teardown bridge differs from original application link')


def control(engine,lab,action,raw):
    lab=identifier(lab,'lab_id');journal=engine.journal
    allowed={'closure_id','generation','stops'} if action=='close' else {'closure_id','generation'} if action=='finish' else {'closure_id','generation','request_id'}
    if not isinstance(raw,dict) or set(raw)!=allowed:raise Conflict('invalid lab closure fields')
    token=raw['closure_id'];epoch=raw['generation']
    if not isinstance(token,str) or not re.fullmatch(r'[0-9a-f]{32}',token) or type(epoch) is not int or epoch<1:
        raise Conflict('invalid lab closure identity')
    if action=='reopen':identifier(raw['request_id'],'reopen request_id')
    stops={};vm=engine.vm_application is not None
    if action=='close':
        if not isinstance(raw['stops'],list) or not raw['stops'] and not vm:raise Conflict('complete teardown intents required')
        nodes=set()
        if vm:
            grouped,links,stops=vm_manifest(engine,lab,epoch,raw['stops']);nodes=set(grouped)
        for original in (() if vm else raw['stops']):
            request=validate_request(original)
            if (request['lab_id']!=lab or request['action']!='stop' or request.get('stop_mode')!='coordinated'
                    or request.get('lab_generation',1)!=epoch or request['node_id'] in nodes):
                raise Conflict('lab closure requires distinct qualified stop intents')
            nodes.add(request['node_id']);stops[fingerprint(request)]=request['node_id']
    # Serialize against actual execution in other workers as well as new SQL
    # submissions. A crash can release this lock, never the durable fence.
    with journal.execution_lock, journal.transaction():
        from .management_barrier import check as management_check
        management_check(journal,lab)
        value=get(journal,lab)
        if action=='close':
            if value and value['phase']!='open':
                if value['closure_id']!=token or value['generation']!=epoch or value['stops']!=stops:
                    raise Conflict('lab closure identity or teardown manifest differs')
                return public(journal,lab,value)
            if epoch!=(value['generation'] if value else 1):raise Conflict('lab closure generation differs')
            if vm:
                qualify_vm_manifest(engine,lab,grouped,links)
                inventory={'nodes':list(nodes),'blocked':[]}
                if not nodes:clean(engine,lab)
            else:
                from .inspection import cleanup_inventory
                inventory=cleanup_inventory(journal,lab)
            if not set(inventory['nodes'])<=nodes:raise Conflict('lab contains an unqualified workload')
            db=journal.db
            for row in db.execute('SELECT id,hash,phase FROM operations WHERE lab=?',(lab,)):
                if row['phase'] not in DONE and row['hash'] not in stops:
                    raise Conflict('lab has an operation outside the qualified teardown')
            for row in db.execute("SELECT id,hash FROM link_operations WHERE lab=? AND phase NOT IN ('completed','cancelled','failed')",(lab,)):
                if vm and row['hash'] in stops:continue
                child=db.execute('SELECT parent_id FROM stop_link_children WHERE operation_id=?',(row[0],)).fetchone()
                if not child or journal.get(child[0],private=True)['hash'] not in stops:
                    raise Conflict('lab has an unqualified pending link operation')
            if 'management_moves' in inventory['blocked'] or any(
                    json.loads(row[0]).get('phase') in ('pending','detaching') for row in db.execute('SELECT payload FROM management_assignments WHERE lab=?',(lab,))):
                raise Conflict('management requires recovery before lab closure')
            value={'closure_id':token,'generation':epoch,'phase':'closing','stops':stops}
            put(journal,lab,value)
        else:
            if not value or value['closure_id']!=token:raise Conflict('lab closure not found or changed')
            if action=='reopen' and value['phase']=='open':
                if value.get('reopen_request_id')!=raw['request_id'] or value['generation']!=epoch+1:
                    raise Conflict('lab reopening identity differs')
                return public(journal,lab,value)
            if value['generation']!=epoch:raise Conflict('lab closure generation differs')
            clean(engine,lab)
            if action=='finish':
                if value['phase'] not in ('closing','closed'):raise Conflict('lab is not closing')
                value={**value,'phase':'closed'};put(journal,lab,value)
            elif action=='reopen':
                if value['phase']!='closed':raise Conflict('verified closed lab required for reopening')
                journal.db.execute('INSERT INTO lab_closure_history VALUES(?,?,?) ON CONFLICT(lab,generation) DO NOTHING',(lab,epoch,canonical(value)))
                value={**value,'phase':'open','generation':epoch+1,'reopen_request_id':raw['request_id']};put(journal,lab,value)
            else:raise Conflict('invalid lab closure action')
        return public(journal,lab,value)
