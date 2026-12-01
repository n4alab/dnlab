"""Retire unused monitor metadata while preserving the completed reload."""

import json
from copy import deepcopy

from .manifest import Conflict, canonical, fingerprint


def retire_unused_monitors(controller, reference):
    journal = controller.journal
    with journal.execution_lock, journal.transaction():
        value = controller._reference(reference)
        reload = value['items'][0]
        if reload['spec']['kind'] != 'reload' or reload['phase'] not in ('requested', 'confirmed'):
            raise Conflict('original completed reload required before monitor recovery')
        if controller.commands.original_completion(reload, value['id']) is None:
            raise Conflict('original reload exit evidence missing')
        for item in value['items'][1:]:
            command = controller.command_builder(controller.source, item, value['id'], controller.binary)
            if (item['phase'] != 'prepared' or controller.commands.inspect_intent(item, value['id']) is not None
                    or journal.db.execute('SELECT 1 FROM libvirt_activation_acknowledgements WHERE activation_id=? AND nonce=?',
                                          (value['id'], item['nonce'])).fetchone()
                    or journal.db.execute('SELECT 1 FROM libvirt_activation_start_jobs WHERE request_sha256=?',
                                          (command['request_sha256'],)).fetchone()):
                raise Conflict('service start already tracked; original monitor cannot be replaced')
            controller._window(item)
        binding = journal.db.execute('SELECT * FROM libvirt_activation_monitor_bindings WHERE activation_id=?',
                                     (value['id'],)).fetchone()
        rows = journal.db.execute('SELECT * FROM libvirt_activation_event_monitors WHERE activation_id=?',
                                  (value['id'],)).fetchall()
        if binding is None or len(rows) != 3:
            raise Conflict('complete unused original monitor inventory required')
        saved = json.loads(binding['payload'])
        if (fingerprint(saved) != binding['fingerprint'] or saved['activation_id'] != value['id']
                or saved['installation_sha256'] != fingerprint(controller.source)
                or saved['window_sha256'] != controller.window.sha256 or set(saved['references']) != {
                item['spec']['unit'] for item in value['items'][1:]}):
            raise Conflict('original unused monitor binding differs')
        records = []
        for row in rows:
            record = json.loads(row['payload'])
            matches = [item for item in value['items'][1:] if item['nonce'] == row['nonce']]
            if (len(matches) != 1 or fingerprint(record) != row['fingerprint']
                    or record['request'] != controller.monitor_request(value, matches[0])
                    or record['reference'] != saved['references'][matches[0]['spec']['unit']]
                    or record['cursor'] != record['subscription']['barrier']
                    or any(record[key] is not None for key in ('job', 'invocation', 'proof'))
                    or record['completed'] or record['phase'] != 'tracking'):
                raise Conflict('original monitor contains observed service activity')
            records.append(record)
        controller.observe(value)
        archive = dict(binding=saved, monitors=records, reload=controller.commands.original_completion(reload, value['id']))
        journal.db.execute('CREATE TABLE IF NOT EXISTS libvirt_activation_retired_monitors '
                           '(sha256 TEXT PRIMARY KEY,payload TEXT NOT NULL)')
        journal.db.execute('INSERT INTO libvirt_activation_retired_monitors VALUES(?,?)',
                           (fingerprint(archive), canonical(archive)))
        journal.db.execute('DELETE FROM libvirt_activation_event_monitors WHERE activation_id=?', (value['id'],))
        journal.db.execute('DELETE FROM libvirt_activation_monitor_bindings WHERE activation_id=?', (value['id'],))


def confirmed_prefix(controller, reference):
    """Read exact confirmed births and an untouched tail; no host adoption."""
    journal=controller.journal
    value=controller._reference(reference)
    if value['items'][0]['phase']!='confirmed' or controller.commands.original_completion(value['items'][0],value['id']) is None:
        raise Conflict('confirmed original reload required for activation resume')
    binding=journal.db.execute('SELECT * FROM libvirt_activation_monitor_bindings WHERE activation_id=?',(value['id'],)).fetchone()
    rows=journal.db.execute('SELECT * FROM libvirt_activation_event_monitors WHERE activation_id=?',(value['id'],)).fetchall()
    tail_retired=binding is None
    if tail_retired:
        # A previous resume may have committed the unused-tail retirement but
        # lost its new subscription before registering the tail. Reuse that
        # exact archive, never infer an executed start from current unit state.
        archives=[]
        if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='libvirt_activation_retired_monitors'").fetchone() is None:
            raise Conflict('original unused-tail archive missing')
        for row in journal.db.execute('SELECT * FROM libvirt_activation_retired_monitors'):
            record=json.loads(row['payload'])
            if record.get('kind')!='confirmed-prefix-unused-tail-v1':continue
            prior=record.get('original',{});activation=prior.get('activation',{})
            if activation.get('id')!=value['id']:continue
            if fingerprint(record)!=row['sha256']:raise Conflict('original unused-tail archive changed')
            if (activation['installation']!=value['installation']
                    or [(i['spec'],i['nonce']) for i in activation['items']]!=[(i['spec'],i['nonce']) for i in value['items']]
                    or record.get('event_gap_claimed_continuous') is not False):
                raise Conflict('original unused-tail archive lineage differs')
            archives.append(prior)
        if len(archives)!=1:raise Conflict('one original unused-tail archive required')
        prior=archives[0];confirmed=[i for i in value['items'][1:] if i['phase']=='confirmed']
        if len(rows)!=len(confirmed):raise Conflict('partial replacement monitor inventory cannot be adopted')
        for item in value['items'][1:]:
            if item['phase']=='confirmed':
                matching=[r for r in rows if r['nonce']==item['nonce']]
                if len(matching)!=1 or json.loads(matching[0]['payload'])!=prior['monitors'][item['spec']['unit']]:
                    raise Conflict('archived confirmed monitor changed')
                continue
            if item['phase']!='prepared':raise Conflict('retired unused-tail phase differs')
            record=prior['monitors'][item['spec']['unit']]
            rows.append(dict(nonce=item['nonce'],payload=canonical(record),fingerprint=fingerprint(record)))
        saved=prior['binding'];binding=dict(payload=canonical(saved),fingerprint=fingerprint(saved))
    saved=json.loads(binding['payload'])
    if (fingerprint(saved)!=binding['fingerprint'] or saved['activation_id']!=value['id']
            or saved['installation_sha256']!=value['installation_sha256'] or saved['window_sha256']!=controller.window.sha256
            or set(saved['references'])!={i['spec']['unit'] for i in value['items'][1:]}):
        raise Conflict('original resume monitor binding differs')
    records={};acks={};tail=False
    if len(rows)!=3:raise Conflict('complete original resume monitor inventory required')
    for item in value['items'][1:]:
        unit=item['spec']['unit'];request=controller.monitor_request(value,item)
        matching=[r for r in rows if r['nonce']==item['nonce']]
        if len(matching)!=1:raise Conflict('original resume monitor nonce differs')
        row=matching[0];record=json.loads(row['payload'])
        if (fingerprint(record)!=row['fingerprint'] or record['request']!=request
                or record['reference']!=saved['references'][unit] or record['phase']!='tracking'):
            raise Conflict('original resume monitor record differs')
        ackrow=journal.db.execute('SELECT * FROM libvirt_activation_acknowledgements WHERE activation_id=? AND nonce=?',
            (value['id'],item['nonce'])).fetchone()
        ack=None if ackrow is None else json.loads(ackrow['payload'])
        if ack is not None and (fingerprint(ack)!=ackrow['fingerprint'] or ack['request']!=request
                or ack['monitor_reference']!=record['reference'] or ack['window_sha256']!=controller.window.sha256):
            raise Conflict('original resume acknowledgement differs')
        if item['phase']=='confirmed':
            if (tail or ack is None or ack['phase']!='confirmed' or ack['proof']!=item['proof']
                    or ack['witness']!=record['proof'] or not record['completed']
                    or record['invocation'] is None or record['job'] is None
                    or record['proof'] is None or record['proof']['service']!=item['proof']['identity']['service']
                    or controller.commands.original_completion(item,value['id'])!=item['proof']['identity']['command']):
                raise Conflict('confirmed original service evidence missing or changed')
        else:
            tail=True
            command=controller.command_builder(controller.source,item,value['id'],controller.binary)
            if (item['phase'] not in ('prepared','requested') or controller.commands.inspect_intent(item,value['id']) is not None
                    or journal.db.execute('SELECT 1 FROM libvirt_activation_start_jobs WHERE request_sha256=?',(command['request_sha256'],)).fetchone()
                    or ack is not None and (ack['phase']!='prepared' or ack['proof'] is not None or ack['witness'] is not None)
                    or record['cursor']!=record['subscription']['barrier'] or record['completed']
                    or any(record[k] is not None for k in ('job','invocation','proof'))):
                raise Conflict('unconfirmed service activity cannot be resumed or resent')
        records[unit]=record;acks[unit]=ack
    if not tail or all(i['phase']!='confirmed' for i in value['items'][1:]):
        raise Conflict('partial confirmed service prefix and unused tail required')
    return dict(activation=value,binding=saved,monitors=records,acknowledgements=acks,tail_retired=tail_retired)


def retire_unstarted_tail(controller, reference, original):
    """Archive unused observations, preserving confirmed births/commands intact."""
    journal=controller.journal
    with journal.execution_lock,journal.transaction():
        if confirmed_prefix(controller,reference)!=original:raise Conflict('resume boundary changed')
        value=deepcopy(original['activation']);controller.observe(value)
        archive=dict(kind='confirmed-prefix-unused-tail-v1',original=original,
            event_gap_claimed_continuous=False,confirmed_generations_reobserved=True)
        journal.db.execute('CREATE TABLE IF NOT EXISTS libvirt_activation_retired_monitors (sha256 TEXT PRIMARY KEY,payload TEXT NOT NULL)')
        journal.db.execute('INSERT INTO libvirt_activation_retired_monitors VALUES(?,?)',(fingerprint(archive),canonical(archive)))
        for item in value['items'][1:]:
            if item['phase']=='confirmed':continue
            controller._window(item)
            journal.db.execute('DELETE FROM libvirt_activation_event_monitors WHERE activation_id=? AND nonce=?',(value['id'],item['nonce']))
            journal.db.execute('DELETE FROM libvirt_activation_acknowledgements WHERE activation_id=? AND nonce=?',(value['id'],item['nonce']))
            item['phase']='prepared'
        journal.db.execute('DELETE FROM libvirt_activation_monitor_bindings WHERE activation_id=?',(value['id'],))
        controller.driver._save(value)
