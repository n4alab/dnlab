"""Resume a confirmed prefix and never-started tail with synthetic bus only."""
from copy import deepcopy
import json

import pytest

from dnlab_runtime.libvirt_activation_prestart import confirmed_prefix,retire_unstarted_tail
from dnlab_runtime.manifest import Conflict,canonical,fingerprint
from tools.libvirt_native_activation import OriginalMonitor
from test_libvirt_activation_bus_controller import bus_controller,controller,service,install,request_profile


def interrupted(bus_controller,monkeypatch):
    driver,reference,state,data,_=bus_controller
    execute=driver.commands.execute
    def fail(item,operation):
        if item['spec']['role']=='virtlockd':raise OSError('owner lost before command creation')
        return execute(item,operation)
    # Reload has no role.
    def dispatch(item,operation):
        if item['spec'].get('role')=='virtlockd':return fail(item,operation)
        return execute(item,operation)
    monkeypatch.setattr(driver.commands,'execute',dispatch)
    with pytest.raises(OSError,match='before command'):driver.apply_original(reference)
    monkeypatch.setattr(driver.commands,'execute',execute)
    assert state['calls']==['manager-reload','dnlab-virtlogd.service']
    return driver,reference,state,data


def restored_monitor(driver,original,state):
    previous=driver.monitor
    monitor=OriginalMonitor();monitor.monitor=previous
    monitor.resume=original;monitor.resume_journal=driver.journal
    monitor.resume_observe=lambda request,invocation:deepcopy(state['events'][request['spec']['unit']])
    monitor.resume_verify=lambda record:state['events'][record['request']['spec']['unit']]['process']==record['proof']['service']['process']
    driver.monitor=monitor;driver.acknowledgements.monitor=monitor
    return monitor,previous


def test_resume_preserves_confirmed_birth_and_starts_only_unused_tail(bus_controller,monkeypatch):
    driver,reference,state,data=interrupted(bus_controller,monkeypatch)
    original=confirmed_prefix(driver,reference)
    confirmed=deepcopy(original['monitors']['dnlab-virtlogd.service'])
    monitor,previous=restored_monitor(driver,original,state)
    read=previous.read_original;verify=previous.verify
    def no_old_read(ref,request):
        assert request['spec']['unit']!='dnlab-virtlogd.service','lost stream reused for confirmed birth'
        return read(ref,request)
    def no_old_verify(ref,request):
        assert request['spec']['unit']!='dnlab-virtlogd.service','lost stream reused for confirmed birth'
        return verify(ref,request)
    monkeypatch.setattr(previous,'read_original',no_old_read);monkeypatch.setattr(previous,'verify',no_old_verify)
    retire_unstarted_tail(driver,reference,original)
    monitor.resume=dict(original,monitors={'dnlab-virtlogd.service':confirmed})
    bindings={'dnlab-virtlogd.service':confirmed['reference']}
    for index,item in enumerate(reference['items'][2:]):
        unit=item['spec']['unit'];entry=data['subscriptions'][unit]
        entry['reference']['token']=format(index+40,'032x')
        bindings[unit]=previous.register(entry['request'],entry['reference'])
    driver.bind_monitors(bindings,after_confirmed=True)
    assert driver.apply_original(reference)['phase']=='ready_empty'
    assert state['calls']==['manager-reload',*driver.source['profile']['service_order']]
    row=driver.journal.db.execute('SELECT payload FROM libvirt_activation_event_monitors WHERE activation_id=? AND nonce=?',
        (reference['id'],reference['items'][1]['nonce'])).fetchone()
    assert json.loads(row[0])==confirmed
    assert driver.journal.db.execute('SELECT COUNT(*) FROM libvirt_activation_retired_monitors').fetchone()[0]==1


@pytest.mark.parametrize('change',['service-replaced','tail-activity','confirmed-command-missing','checkpoint-conflict'])
def test_resume_conflicts_preserve_original_journal_and_never_send_commands(bus_controller,monkeypatch,change):
    driver,reference,state,data=interrupted(bus_controller,monkeypatch)
    original=confirmed_prefix(driver,reference)
    monitor,_=restored_monitor(driver,original,state)
    if change=='service-replaced':state['events']['dnlab-virtlogd.service']['process']['start_ticks']+=1
    else:
        item=reference['items'][2 if change!='confirmed-command-missing' else 1]
        if change=='confirmed-command-missing':
            driver.journal.db.execute('DELETE FROM libvirt_activation_commands WHERE activation_id=? AND nonce=?',(reference['id'],item['nonce']))
        else:
            record=deepcopy(original['monitors'][item['spec']['unit']]);record['cursor']+=1
            driver.journal.db.execute('UPDATE libvirt_activation_event_monitors SET payload=?,fingerprint=? WHERE activation_id=? AND nonce=?',
                (canonical(record),fingerprint(record),reference['id'],item['nonce']))
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict):retire_unstarted_tail(driver,reference,original)
    assert driver.journal.db.total_changes==before
    assert state['calls']==['manager-reload','dnlab-virtlogd.service']



def test_resume_after_unused_tail_retirement_uses_archive_without_restarting_prefix(bus_controller,monkeypatch):
    driver,reference,state,data=interrupted(bus_controller,monkeypatch)
    original=confirmed_prefix(driver,reference);monitor,previous=restored_monitor(driver,original,state)
    retire_unstarted_tail(driver,reference,original)
    before=driver.journal.db.total_changes
    recovered=confirmed_prefix(driver,reference)
    assert recovered['tail_retired'] is True and driver.journal.db.total_changes==before
    confirmed=deepcopy(recovered['monitors']['dnlab-virtlogd.service'])
    monitor.resume=dict(recovered,monitors={'dnlab-virtlogd.service':confirmed})
    refs={'dnlab-virtlogd.service':confirmed['reference']}
    for index,item in enumerate(reference['items'][2:]):
        unit=item['spec']['unit'];entry=data['subscriptions'][unit];entry['reference']['token']=format(index+60,'032x')
        refs[unit]=previous.register(entry['request'],entry['reference'])
    driver.bind_monitors(refs,after_confirmed=True)
    assert driver.apply_original(reference)['phase']=='ready_empty'
    assert state['calls']==['manager-reload',*driver.source['profile']['service_order']]


def test_archived_tail_cannot_hide_new_unconfirmed_monitor_activity(bus_controller,monkeypatch):
    driver,reference,state,data=interrupted(bus_controller,monkeypatch)
    original=confirmed_prefix(driver,reference);restored_monitor(driver,original,state)
    retire_unstarted_tail(driver,reference,original)
    item=reference['items'][2];record=deepcopy(original['monitors'][item['spec']['unit']])
    record['cursor']+=1
    driver.journal.db.execute('INSERT INTO libvirt_activation_event_monitors VALUES(?,?,?,?)',
        (reference['id'],item['nonce'],canonical(record),fingerprint(record)))
    before=driver.journal.db.total_changes
    with pytest.raises(Conflict,match='partial replacement'):confirmed_prefix(driver,reference)
    assert driver.journal.db.total_changes==before and len(state['calls'])==2



def test_native_resume_yields_original_prepared_reference_and_completes_only_tail(bus_controller,monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace as N
    from tools import libvirt_native_activation as native
    driver,reference,state,data=interrupted(bus_controller,monkeypatch)
    old_monitor=driver.monitor;runner=driver.commands.runner
    def controller(*args,**kwargs):
        driver.monitor=kwargs['monitor'];driver.acknowledgements.monitor=kwargs['monitor']
        return driver
    monkeypatch.setattr(native,'ActivationController',controller)
    monkeypatch.setattr(native,'NativeActivationRunner',lambda *args:runner)
    monkeypatch.setattr(native,'ActivationEventMonitor',lambda *args,**kwargs:old_monitor)
    monkeypatch.setattr(native,'ServiceSocketReader',lambda *args:N(close=lambda:None))
    monkeypatch.setattr(native,'ServiceUnitReader',lambda *args,**kwargs:lambda:{})
    monkeypatch.setattr(native,'NativeServiceObserver',lambda *args,**kwargs:lambda request,invocation:deepcopy(state['events'][request['spec']['unit']]))
    monkeypatch.setattr(native,'EmptySessionInventory',lambda *args,**kwargs:driver.empty)
    monkeypatch.setattr(native,'InitialSessionState',lambda *args:lambda receipts:None)
    @contextmanager
    def stream(root,inventory,requests,**kwargs):
        for index,item in enumerate(reference['items'][2:]):
            data['subscriptions'][item['spec']['unit']]['reference']['token']=format(index+80,'032x')
        def repin(pin,request,subscription,expected):
            assert pin==data['pins'][pin['token']] and expected==state['events'][request['spec']['unit']]['process']
        yield N(subscription=lambda unit:data['subscriptions'][unit]['reference'],resume_confirmed=lambda *a:None),N(
            repin_confirmed=repin,verify=lambda pin,request,subscription:pin==data['pins'][pin['token']])
    monkeypatch.setattr(native,'open_activation_stream',stream)
    profile=dict(python=dict(path='/synthetic/python',sha256='a'*64),worker=dict(path='/synthetic/worker',sha256='1'*64))
    inventory=dict(context=driver.source['context'],status='collected',passes=2,library_present=True,
        proof=dict(library=dict(object=dict(sha256='2'*64))))
    with native.open_native_activation(driver.journal,driver.source,root=None,operation=reference['id'],window=driver.window,
            binary=driver.binary,reload_profile=profile,start_profile=profile,sources_sha256='e'*64,bus_inventory=inventory,
            read_context=lambda:driver.source['context'],source_reader=driver.source_reader,resources=driver.resources,
            inventory=driver.inventory,virsh={},files=None,unit_query=lambda *a,**k:None,resume_reference=reference) as (resumed,prepared):
        assert prepared==reference and prepared['phase']=='prepared'
        assert resumed.apply_original(prepared)['phase']=='ready_empty'
    assert state['calls']==['manager-reload',*driver.source['profile']['service_order']]
