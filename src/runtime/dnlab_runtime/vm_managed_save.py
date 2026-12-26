"""Read an original libvirt v2 managed-save as data, never restore its payload.

The caller pins the file, owns the session window and supplies an authenticated
original definition. libvirt's cookie and QEMU RAM stream remain opaque.
Format reference: libvirt v11.3.0 src/qemu/qemu_saveimage.h.
"""
from copy import deepcopy
import hashlib
import json
import os
import re
import stat
import struct
from xml.etree import ElementTree as ET

from .libvirt_observer import definition_fingerprint, xml_fingerprint
from .manifest import fingerprint
from .vm_bundle import metadata
from .vm_definition import creation_acknowledgement
from .vm_template import digest, fields, require

HEADER = struct.Struct('<16s19I')
MAGIC = b'LibvirtQemudSave'


def validate_restore_proof(proof, definition):
    """Bind an explicit restore to the immutable original hardware response."""
    fields(proof, ('metadata','sha256','definition_sha256','header_sha256','xml_sha256',
        'configuration_sha256','version','endian','was_running','encoding',
        'restoration_verified','payload_executed'), 'original managed-save proof')
    ack = creation_acknowledgement(definition)
    require(all(digest(proof[key]) for key in ('sha256','definition_sha256','header_sha256','xml_sha256'))
            and proof['configuration_sha256'] == definition_fingerprint(ack['xml'], definition['birth'])
            and type(proof['metadata']) is list and len(proof['metadata']) == 8
            and all(type(v) is int and v >= 0 for v in proof['metadata'])
            and proof['metadata'][1] > 0 and proof['metadata'][2] == stat.S_IFREG | 0o600
            and proof['metadata'][5] > HEADER.size
            and type(proof['version']) is int and proof['version'] == 2
            and proof['endian'] in ('little','big') and type(proof['was_running']) is bool
            and type(proof['encoding']) is int and 0 <= proof['encoding'] <= 6
            and proof['restoration_verified'] is False and proof['payload_executed'] is False,
            'original managed-save identity or configuration differs')
    return deepcopy(proof)


def started_event(definition):
    # libvirt v11.3.0 qemuSaveImageStartVM: explicit START_PAUSED restores
    # emit STARTED_RESTORED followed by SUSPENDED_PAUSED, never BOOTED.
    return (2, 2) if 'managed_save' in definition['boot'] else (2, 0)


def host_restore_binding(value):
    """Validate the explicit postboot binding without rewriting creation ACKs."""
    recovery = value.get('host_restore')
    if recovery is None:return value['session_sha256']
    fields(recovery, ('request_id','original','previous_session','current_session','observation',
                      'tap_history','events','next_source_id'), 'original host restore')
    old = recovery['original'];previous = recovery['previous_session'];current = recovery['current_session']
    saved = recovery['observation']['managed_save']
    if saved is not None:validate_restore_proof(saved, old)
    require((saved is None or saved['definition_sha256'] == fingerprint(old))
            and all(value[key] == old[key] for key in ('birth','xml','request_fingerprint','session_sha256',
                                                       'creation_ack','ack','lab_generation','request_id'))
            and fingerprint(previous) == host_restore_binding(old)
            and previous['daemon']['boot_id'] != current['daemon']['boot_id']
            and old['boot']['process_record']['process']['boot_id'] == previous['daemon']['boot_id']
            and all(previous[key] == current[key] for key in ('profile_sha256','config_sha256'))
            and previous['directories']['state'] == current['directories']['state']
            and all(previous['daemon'][key] == current['daemon'][key]
                    for key in ('uid','gid','executable_sha256'))
            and recovery['observation']['context']['boot_id'] == current['daemon']['boot_id']
            and recovery['observation']['context']['host_id'] == value['birth']['host_id'],
            'original postboot session or persistent VM identity differs')
    history = value.get('boot_history', [])
    require(any(item['next_source_id'] == recovery['next_source_id']
                and item['boot'] == old['boot'] and item['events'] == recovery['events']
                and item['events']['kind'] == ('reconciled-host-cold-boot-v1' if saved is None else 'reconciled-host-managed-save-v1')
                and item['shutdown_id'] is None and item['shutdown'] is None for item in history),
            'postboot restore must retain the interrupted boot without a guest shutdown')
    return fingerprint(current)


def _tap_history(definitions, original, *, persistent_taps=None):
    """Read only this VM's volatile records; preserve their bytes in lineage."""
    journal = definitions.journal;operation = original['birth']['creator_operation_id']
    if persistent_taps is not None:
        from .vm_taps import PersistentVMTaps
        require(isinstance(persistent_taps, PersistentVMTaps)
                and persistent_taps.definitions is definitions
                and persistent_taps.journal is journal,
                'original persistent TAP controller required')
        taps = persistent_taps.read(operation)
        require(taps['phase'] == 'retained'
                and taps['context']['boot_id'] == original['boot']['process_record']['process']['boot_id'],
                'original retained persistent TAP set required')
        for table, column in (('vm_tap_actors','id'), ('vm_tap_handoffs','id'),
                              ('vm_tap_creators','operation_id'), ('vm_runtime_references','operation_id')):
            if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                require(journal.db.execute(f'SELECT 1 FROM {table} WHERE {column}=?', (operation,)).fetchone() is None,
                        'mixed original TAP protocols are not restorable')
        rows = [dict(row) for row in journal.db.execute(
            'SELECT * FROM vm_tap_ifindices WHERE operation_id=?', (operation,))]
        expected = {(item['proof']['link']['ifindex'], item['spec']['tap']['name']) for item in taps['items']}
        require(len(expected) == len(taps['items']) == len(rows)
                and {(row['ifindex'], row['interface_name']) for row in rows} == expected,
                'complete original persistent TAP index claims required')
        row = dict(journal.db.execute('SELECT * FROM vm_tap_intents WHERE id=?', (operation,)).fetchone())
        return dict(vm_tap_intents=[row], vm_tap_ifindices=rows)
    result = {}
    tables = {'vm_tap_intents':('id',operation), 'vm_tap_handoffs':('id',operation),
              'vm_tap_actors':('id',operation), 'vm_tap_creators':('operation_id',operation),
              'vm_tap_ifindices':('operation_id',operation)}
    for table,(column,key) in tables.items():
        require(journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                   (table,)).fetchone() is not None, 'original TAP history missing')
        rows = [dict(row) for row in journal.db.execute(f'SELECT * FROM {table} WHERE {column}=?', (key,))]
        for row in rows:
            if 'payload' in row:
                payload=json.loads(row['payload'])
                require(fingerprint(payload)==row['fingerprint'] and payload['birth']==original['birth'],
                        'original TAP history identity differs')
        result[table]=rows
    require(len(result['vm_tap_intents']) == len(result['vm_tap_handoffs']) == len(result['vm_tap_actors']) == 1,
            'complete original TAP set, actor and handoff required')
    taps=json.loads(result['vm_tap_intents'][0]['payload'])
    require(taps['phase']=='retained' and taps['context']['boot_id']==original['boot']['process_record']['process']['boot_id']
            and all(item['phase']=='retained' for item in taps['items']), 'original retained TAP set required')
    names={item['spec']['tap']['name'] for item in taps['items']}
    nonces={item['spec']['tap']['nonce'] for item in taps['items']}
    require(len(names)==len(nonces)==len(taps['items'])
            and {row['interface_name'] for row in result['vm_tap_ifindices']}==names
            and {row['id'] for row in result['vm_tap_creators']}==nonces,
            'complete original TAP index and creator claims required')
    retained=[]
    for nonce in sorted(nonces):
        rows=list(journal.db.execute('SELECT * FROM vm_tap_retention_intents WHERE nonce=?',(nonce,)))
        require(len(rows)==1,'original TAP retention history missing')
        row=dict(rows[0]);payload=json.loads(row['payload'])
        require(fingerprint(payload)==row['fingerprint'] and payload['spec']['nonce']==nonce
                and payload['spec']['name'] in names and payload['phase']=='retained',
                'original TAP retention history differs')
        retained.append(row)
    result['vm_tap_retention_intents']=retained
    result['vm_runtime_references']=_original_tap_reference(definitions,original,result)
    return result


def _original_tap_reference(definitions, original, history):
    from .libvirt_account_commands import reference_proof
    operation=original['birth']['creator_operation_id']
    rows=[dict(row) for row in definitions.journal.db.execute(
        'SELECT * FROM vm_runtime_references WHERE operation_id=?',(operation,))]
    require(len(rows)==1,'original TAP runtime reference missing')
    row=rows[0];value=json.loads(row['payload'])
    actor=json.loads(history['vm_tap_actors'][0]['payload'])
    reference_proof(value['reference'],value['command'])
    require(fingerprint(value)==row['fingerprint'] and value['id']==row['id']==value['reference']['token']
            and value['birth']==original['birth'] and row['domain_uuid']==original['birth']['uuid']
            and value['command']==actor['command'] and value['reference']==actor['reference']
            and value['command']['operation_id']==operation
            and value['reference']['process_record']['boot_id']==original['boot']['process_record']['process']['boot_id'],
            'original historical TAP runtime reference differs')
    return rows


def reobserve_prepared_restore(driver, operation, *, observe, rejected_start=None, persistent_taps=None):
    """Refresh a lost collector before any VM start or completed event arm.

    The VM/source ID, saved RAM and prepared endpoint requests stay fixed.
    Superseded empty observation intervals are retained inside the boundary;
    no old event feed, runtime reference or worker is adopted.
    """
    if rejected_start is not None:
        return _reobserve_rejected_restore(driver, operation, rejected_start, persistent_taps)
    definitions=driver.definitions;journal=definitions.journal
    require(callable(observe),'live original managed-restore observer required')
    with journal.execution_lock:
        value=definitions.read(operation);boot=driver._boot(value)
        recovery=value.get('host_restore')
        require(recovery is not None and boot['phase'] in ('prepared','arming_requested')
                and boot['source_ack'] is None
                and recovery['next_source_id']==boot['source_id'],
                'only an unarmed original host restore can be reobserved')
        definitions._fence(value);definitions._session(value);driver._inactive(value)
        row=journal.db.execute('SELECT payload,fingerprint FROM vm_tap_intents WHERE id=?',(operation,)).fetchone()
        require(row is not None,'original prepared replacement TAP set required')
        taps=json.loads(row['payload'])
        retained = taps.get('protocol') == 'linux-persistent-tap-v1' and taps['phase']=='retained'
        require(fingerprint(taps)==row['fingerprint'] and taps['birth']==value['birth']
                and (retained or (taps['phase']=='prepared'
                    and all(item['phase']=='prepared' and item['proof'] is None for item in taps['items']))),
                'TAP creation pending; original worker recovery required')
        if retained:
            from .vm_taps import PersistentVMTaps
            require(isinstance(persistent_taps,PersistentVMTaps)
                    and persistent_taps.definitions is definitions,
                    'original retained persistent TAP controller required')
        elif taps.get('protocol') == 'linux-persistent-tap-v1':
            require(all(item['birth'] is None and item['progress'] == '' for item in taps['items']),
                    'persistent TAP creation already requested')
        def untouched():
            for table,column,key in (('vm_tap_actors','id',operation),('vm_tap_handoffs','id',operation),
                    ('vm_tap_creators','operation_id',operation),
                    ('vm_libvirt_boot_sources','id',boot['source_id']),('vm_event_streams','id',boot['source_id'])):
                if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                    require(journal.db.execute(f'SELECT 1 FROM {table} WHERE {column}=?',(key,)).fetchone() is None,
                            'original restore already released a creator or boot monitor')
            require(journal.db.execute('SELECT fingerprint FROM vm_tap_intents WHERE id=?',
                                        (operation,)).fetchone()[0]==row['fingerprint'],
                    'original prepared replacement TAP set changed')
            if retained:
                require(persistent_taps.observe(operation)==taps,
                        'original retained replacement TAPs changed')
        def resources():
            observed=observe(deepcopy(recovery['original']))
            expected=deepcopy(recovery['observation'])
            if retained:
                # The earlier absence is historical. Require fresh evidence
                # of the already retained set, never claim it is still absent.
                expected.pop('taps_absent')
                expected['taps_retained_sha256']=fingerprint(taps)
            require(observed==expected,
                    'original host restore resources changed during reobservation')
        untouched()
        resources()
        references=(list(journal.db.execute('SELECT id FROM vm_runtime_references WHERE operation_id=?',(operation,)))
                    if journal.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='vm_runtime_references'").fetchone()
                    else [])
        old_reference=(_original_tap_reference(definitions,recovery['original'],recovery['tap_history'])
                       if references else [])
        boundary=driver.source.host_restore_boundary(deepcopy(recovery['original']),
                    deepcopy(recovery['observation']),prepared=deepcopy(value))
        if recovery['events']['feed_id']==boundary['feed_id']:
            require(recovery['events']==boundary,'original prepared restore interval changed')
            return value
        boundary['previous_boundary']=deepcopy(recovery['events'])
        if retained:boundary['retained_taps_sha256']=fingerprint(taps)
        if boot['phase']=='arming_requested':boundary['unarmed_boot']=deepcopy(boot)
        updated=deepcopy(value);updated['host_restore']['events']=deepcopy(boundary)
        updated['boot'].update(phase='prepared',error_type='',recovery_required=False)
        require(updated['boot_history'][-1]['next_source_id']==boot['source_id'],
                'original prepared restore predecessor changed')
        updated['boot_history'][-1]['events']=deepcopy(boundary)
        if old_reference:
            require('vm_runtime_references' not in recovery['tap_history'],
                    'historical TAP reference already archived; no replacement adoption')
            updated['host_restore']['tap_history']['vm_runtime_references']=old_reference
        host_restore_binding(updated)
        with journal.transaction():
            require(definitions.read(operation)==value,'original restore changed before observation refresh')
            untouched();definitions._fence(value);definitions._session(value);driver._inactive(value)
            resources()
            untouched();definitions._fence(value)
            if old_reference:
                require(_original_tap_reference(definitions,recovery['original'],recovery['tap_history'])==old_reference,
                        'historical runtime reference changed during observation refresh')
                journal.db.execute('DELETE FROM vm_runtime_references WHERE id=?',(old_reference[0]['id'],))
            definitions._save(operation,updated)
        return definitions.read(operation)


def _reobserve_rejected_restore(driver, operation, observe, taps):
    """Settle the demonstrated fd/file or pre-call flag rejection, never an unknown start.

    This explicit continuation retains the rejected boot/source in the existing
    boundary lineage and reuses the already owned TAPs, disks and saved RAM.
    No VM action or allocation occurs here. Other failures remain pending.
    """
    from .vm_taps import PersistentVMTaps
    definitions=driver.definitions;journal=definitions.journal
    require(callable(observe) and isinstance(taps,PersistentVMTaps)
            and taps.definitions is definitions, 'original rejected restore observers required')
    with journal.execution_lock:
        value=definitions.read(operation);boot=driver._boot(value);recovery=value.get('host_restore')
        require(recovery is not None and boot['phase']=='start_requested'
                and boot['error_type'] in ('libvirtError','TemplateError') and boot['recovery_required'] is True
                and boot['reference'] is None and boot['process_record'] is None
                and boot['activation_ack'] is None and boot['managed_save']==recovery['observation']['managed_save'],
                'only the rejected original managed restore can be continued')
        source=driver.source._stored_source(boot['source_id'])
        require(source['phase']=='armed' and source['birth']==value['birth']
                and source['request_fingerprint']==value['request_fingerprint']
                and source['initial']==dict(started=None,paused=None,resumed=None)
                and source['reference_sha256'] is None and source['process_record_sha256'] is None
                and source['collector_id']!=driver.source.id and source['feed_id']!=driver.source.feed.id,
                'original unactivated rejected source required')
        def check():
            definitions._fence(value);definitions._session(value);domain=driver._inactive(value)
            require(domain.state(0)[0]==5 and domain.isActive()==0,
                    'original rejected restore must remain inactive')
            require(definitions.read(operation)==value
                    and driver.source._stored_source(boot['source_id'])==source
                    and journal.db.execute('SELECT 1 FROM vm_event_streams WHERE id=?',(boot['source_id'],)).fetchone() is None,
                    'original rejected restore or event source changed')
            retained=taps.observe(operation)
            require(retained['phase']=='retained','original retained replacement TAPs required')
            proof=observe(deepcopy(value),deepcopy(source))
            fields(proof,('definition_sha256','source_sha256','returned_error','worker_exited',
                          'writers_absent','saved_ram_unchanged'), 'rejected restore observation')
            require(proof['definition_sha256']==fingerprint(value) and proof['source_sha256']==fingerprint(source)
                    and (boot['error_type'],proof['returned_error']) in (
                        ('libvirtError',"internal error: unable to execute QEMU command 'migrate-incoming': fd: migration to a file is not supported. Use file: instead."),
                        ('TemplateError','initial VM start must pause CPUs'))
                    and all(proof[k] is True for k in ('worker_exited','writers_absent','saved_ram_unchanged')),
                    'terminal fd/file rejection and original resource observations required')
            driver._inactive(value);definitions._fence(value)
            return proof
        proof=check()
        boundary=driver.source.host_restore_boundary(deepcopy(recovery['original']),
            deepcopy(recovery['observation']),prepared=deepcopy(value))
        require(boundary['feed_id']!=recovery['events']['feed_id'],'fresh restore observation interval required')
        boundary['previous_boundary']=deepcopy(recovery['events'])
        boundary['rejected_restore']=dict(boot=deepcopy(boot),source=deepcopy(source),observation=deepcopy(proof))
        updated=deepcopy(value);updated['host_restore']['events']=deepcopy(boundary)
        require(updated['boot_history'][-1]['next_source_id']==boot['source_id'],'original restore predecessor differs')
        updated['boot_history'][-1]['events']=deepcopy(boundary)
        updated['boot'].update(phase='prepared',source_ack=None,error_type='',recovery_required=False)
        host_restore_binding(updated);driver._boot(updated)
        with journal.transaction():
            require(check()==proof,'rejected restore changed before observation commit')
            journal.db.execute('DELETE FROM vm_libvirt_boot_sources WHERE id=?',(boot['source_id'],))
            definitions._save(operation,updated)
        return definitions.read(operation)


def prepare_host_restore(driver, operation, request_id, *, previous_session, observe, persistent_taps=None, cold_boot=False):
    """Rebind one owned saved VM after a verified host boot transition.

    cold_boot=True is an explicit disk-preserving restart only when no saved
    RAM exists. It never falls back from an invalid or failed RAM restore.
    No host mutation occurs here. The live observer must qualify original
    persistent resources and complete absence of writers and old TAP names.
    Old volatile rows are archived atomically before their names can be reused;
    original storage/name reservations and definition ACKs stay unchanged.
    """
    from .backend_reservations import available
    require(isinstance(request_id,str) and re.fullmatch('[0-9a-f]{32}',request_id)
            and callable(observe) and type(cold_boot) is bool, 'explicit host restore request and observer required')
    definitions=driver.definitions;journal=definitions.journal
    with journal.execution_lock:
        old=definitions.read(operation)
        if old.get('host_restore',{}).get('request_id')==request_id:
            host_restore_binding(old);definitions._session(old)
            require((old['host_restore']['observation']['managed_save'] is None)==cold_boot,
                    'original host restart mode differs')
            return old
        definitions._fence(old)
        available(journal,old['birth']['lab_id'],old['birth']['node_id'],'libvirt',vm_birth=old['birth'])
        require(old['phase']=='defined' and old['boot']['phase']=='running' and old.get('retirement') is None
                and old['boot']['process_record'] is not None,
                'original interrupted running checkpoint required')
        current=definitions.session.proof()
        require(fingerprint(previous_session)==host_restore_binding(old)
                and previous_session['daemon']['boot_id']!=current['daemon']['boot_id'],
                'explicit original and current host boot required')
        domain=driver._domain(old)
        def inactive():
            require(definitions._ack(old,domain)==old['ack'] and domain.state(0)[0]==5
                    and domain.hasManagedSaveImage(0)==(0 if cold_boot else 1)
                    and domain.autostart()==0 and domain.autostartOnce()==0,
                    'original inactive saved VM without autostart required')
        inactive();history=_tap_history(definitions,old,persistent_taps=persistent_taps)
        observed=observe(deepcopy(old))
        fields(observed,('context','managed_save','directory_sha256','storage_sha256',
                         'taps_absent','writers_absent'), 'current owned host restore observation')
        saved=observed['managed_save']
        if cold_boot:require(saved is None,'explicit cold boot requires absent saved RAM')
        else:validate_restore_proof(saved,old)
        names=[item['spec']['tap']['name'] for item in json.loads(history['vm_tap_intents'][0]['payload'])['items']]
        require((saved is None or saved['definition_sha256']==fingerprint(old)) and observed['writers_absent'] is True
                and observed['taps_absent']==names, 'complete original VM restore preflight required')
        for table,key in (('vm_directory_intents','directory_sha256'),('vm_storage_intents','storage_sha256')):
            row=journal.db.execute(f'SELECT payload,fingerprint FROM {table} WHERE id=?',(operation,)).fetchone()
            require(row is not None and row['fingerprint']==observed[key]
                    and fingerprint(json.loads(row['payload']))==row['fingerprint']
                    and json.loads(row['payload'])['birth']==old['birth']
                    and json.loads(row['payload'])['phase']=='ready',
                    'original persistent resource journal differs')
        boundary=driver.source.host_restore_boundary(deepcopy(old),deepcopy(observed))
        fresh=driver._new_boot(old)
        if saved is not None:fresh.update(start_mode='paused',managed_save=deepcopy(saved))
        value=deepcopy(old)
        value['host_restore']=dict(request_id=request_id,original=deepcopy(old),
            previous_session=deepcopy(previous_session),current_session=deepcopy(current),
            observation=deepcopy(observed),tap_history=history,events=deepcopy(boundary),next_source_id=fresh['source_id'])
        value['boot_history']=[*old.get('boot_history',[]),dict(request_id=request_id,boot=deepcopy(old['boot']),
            shutdown_id=None,shutdown=None,events=deepcopy(boundary),resources=None,next_source_id=fresh['source_id'])]
        value['boot']=fresh;host_restore_binding(value);driver._boot(value)
        with journal.transaction():
            require(definitions.read(operation)==old and _tap_history(definitions,old,persistent_taps=persistent_taps)==history,
                    'original VM changed before host restore intent')
            definitions._fence(old);inactive();definitions.session.verify(fingerprint(current))
            require(observe(deepcopy(old))==observed,'host restore preflight changed after checkpoint')
            definitions._fence(old)
            require(definitions.read(operation)==old and _tap_history(definitions,old,persistent_taps=persistent_taps)==history,
                    'original VM changed at host restore commit boundary')
            driver.source.commit_host_restore(deepcopy(old),deepcopy(boundary),fresh['source_id'])
            for table,rows in history.items():
                if table=='vm_tap_ifindices':
                    journal.db.execute('DELETE FROM vm_tap_ifindices WHERE operation_id=?',(operation,))
                else:
                    for row in rows:journal.db.execute(f'DELETE FROM {table} WHERE id=?',(row['id'],))
            definitions._save(operation,value)
        return definitions.read(operation)


def saved_configuration(xml, definition):
    """Materialize only qualified i440fx defaults omitted by migratable XML."""
    ack=creation_acknowledgement(definition)
    xml_fingerprint(xml,definition['birth'])  # bounded XML and exact original owner
    observed=ET.fromstring(xml);expected=ET.fromstring(ack['xml'])
    machine=expected.find('os/type')
    if machine is not None and machine.attrib==dict(arch='x86_64',machine='pc-i440fx-10.0'):
        devices=observed.find('devices');original=expected.find('devices')
        require(devices is not None and original is not None,'original managed-save devices required')
        keyboard=original.find("input[@type='keyboard']")
        if (keyboard is not None and keyboard.attrib==dict(type='keyboard',bus='ps2')
                and not list(keyboard) and devices.find("input[@type='keyboard']") is None):
            devices.append(deepcopy(keyboard))
    actual=definition_fingerprint(ET.tostring(observed,encoding='unicode'),definition['birth'])
    require(actual==definition_fingerprint(ack['xml'],definition['birth']),
            'managed-save hardware, disks or network identity differs')
    return actual


def observe(fd,definition,*,uid,gid,max_bytes):
    """Qualify identity/configuration and bytes; this is not restore readiness."""
    require(type(max_bytes) is int and max_bytes>HEADER.size and type(uid) is int and type(gid) is int,
            'explicit managed-save ownership and size bound required')
    before=os.fstat(fd)
    require(before.st_mode==stat.S_IFREG|0o600 and before.st_nlink==1
            and (before.st_uid,before.st_gid)==(uid,gid) and HEADER.size<before.st_size<=max_bytes,
            'bounded original private managed-save file required')
    raw=os.pread(fd,HEADER.size,0)
    require(len(raw)==HEADER.size,'complete managed-save header required')
    values=HEADER.unpack(raw);endian='little'
    if values[1]!=2:
        values=struct.unpack('>16s19I',raw);endian='big'
    magic,version,length,running,encoding,cookie,*reserved=values
    require(magic==MAGIC and version==2 and 0<length<=1024*1024
            and HEADER.size+length<before.st_size and running in (0,1)
            and 0<=encoding<=6 and (cookie==0 or 0<cookie<length) and reserved==[0]*14,
            'complete supported managed-save v2 header required')
    section=os.pread(fd,length,HEADER.size)
    require(len(section)==length,'complete managed-save XML section required')
    xml_end=section.find(b'\0')
    require(xml_end>0 and (cookie==0 or xml_end+1==cookie),'managed-save XML/cookie boundary differs')
    configuration=saved_configuration(section[:xml_end].decode('utf-8'),definition)
    digest=hashlib.sha256();offset=0
    while offset<before.st_size:
        chunk=os.pread(fd,min(1024*1024,before.st_size-offset),offset)
        require(bool(chunk),'managed-save shortened during read')
        digest.update(chunk);offset+=len(chunk)
    require(metadata(os.fstat(fd))==metadata(before),'managed-save changed during observation')
    return dict(metadata=list(metadata(before)),sha256=digest.hexdigest(),definition_sha256=fingerprint(definition),
        header_sha256=hashlib.sha256(raw).hexdigest(),xml_sha256=hashlib.sha256(section[:xml_end]).hexdigest(),
        configuration_sha256=configuration,version=version,endian=endian,was_running=bool(running),encoding=encoding,
        restoration_verified=False,payload_executed=False)


def once_marker(parent,name,definition,*,target,uid,gid):
    """Observe a single original domain's one-shot symlink without following it."""
    ack=creation_acknowledgement(definition)
    require(name==ack['name']+'.xml.once' and '/' not in name and '\0' not in name
            and isinstance(target,str) and target.startswith('/') and '\0' not in target
            and '..' not in target.split('/') and target.endswith('/'+ack['name']+'.xml'),
            'explicit original domain one-shot target required')
    info=os.stat(name,dir_fd=parent,follow_symlinks=False)
    require(stat.S_ISLNK(info.st_mode) and info.st_nlink==1 and (info.st_uid,info.st_gid)==(uid,gid)
            and os.readlink(name,dir_fd=parent)==target
            and metadata(os.stat(name,dir_fd=parent,follow_symlinks=False))==metadata(info),
            'original one-shot marker identity or target differs')
    return dict(metadata=list(metadata(info)),target=target,definition_sha256=fingerprint(definition))


def disarm_once(parent,name,definition,*,target,uid,gid,original,qualification,preflight,record):
    """One qualified unlink; never start a domain or repeat an uncertain unlink.

    ``record`` must durably save the request before returning. A caller that
    loses the response reconciles that same request; a missing marker is not a
    fresh authorization. RAM, overlay and persistent domain XML remain intact.
    """
    require(callable(preflight) and callable(record) and isinstance(qualification,dict)
            and qualification.get('definition_sha256')==fingerprint(definition)
            and ((isinstance(qualification.get('managed_save_sha256'),str)
                  and len(qualification['managed_save_sha256'])==64
                  and qualification.get('managed_save_absent') is not True)
                 or (qualification.get('managed_save_sha256') is None
                     and qualification.get('managed_save_absent') is True))
            and qualification.get('services_inactive') is True
            and qualification.get('writers_absent') is True
            and qualification.get('configuration_verified') is True,
            'qualified original VM, saved RAM or explicit absence, and inactive-session observers required')
    def check():
        require(preflight()==qualification,'original VM one-shot disarm preflight changed')
    def marker():
        require(once_marker(parent,name,definition,target=target,uid=uid,gid=gid)==original,
                'original one-shot marker replaced')
    check();marker()
    record(dict(phase='unlink_requested',marker=deepcopy(original),qualification=deepcopy(qualification)))
    check();marker()
    os.unlink(name,dir_fd=parent)
    os.fsync(parent)
    try:os.stat(name,dir_fd=parent,follow_symlinks=False)
    except FileNotFoundError:pass
    else:require(False,'one-shot autostart name reoccupied after disarm')
    check()
    receipt=dict(phase='disarmed',marker=deepcopy(original),qualification_sha256=fingerprint(qualification),
                 autostart_once_absent=True,domain_started=False)
    record(deepcopy(receipt))
    return receipt
