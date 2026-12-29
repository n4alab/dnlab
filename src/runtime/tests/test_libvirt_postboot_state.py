"""Bounded postboot tree admission using synthetic lineage and temp files."""
from copy import deepcopy
import os

import pytest

from dnlab_runtime.manifest import Conflict, canonical, fingerprint
from test_libvirt_activation import activation
from test_libvirt_install import request_profile
from tools.libvirt_postboot_state import PostBootEmptyState, PostBootOwnedState
from test_vm_template import template, instance
from tools.libvirt_service_generation import directory_identity


@pytest.fixture
def tree(activation, tmp_path):
    driver, _, value, _ = activation
    previous = deepcopy(driver.apply(value['id']))
    old = previous['installation']
    # Filesystem-only fixture uses the invoking test UID/GID; journal tests
    # independently exercise the dedicated non-root profile contract.
    old['profile']['session'].update(uid=os.getuid(), gid=os.getgid())
    for item in old['items']:
        if item['spec']['kind'] == 'directory' and item['phase'] == 'created':
            path = tmp_path / item['spec']['path'].lstrip('/')
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.chmod(0o700)
            item['proof']['identity'] = directory_identity(path.stat())
    profile = old['profile']
    (tmp_path / profile['driver_layout']['qemu_config'].lstrip('/')).touch()
    previous['installation_sha256'] = fingerprint(old)
    previous['empty_proof']['installation_sha256'] = fingerprint(old)
    source = deepcopy(old)
    source['context'] = dict(boot_id='new-boot')
    source['postboot'] = dict(kind='postboot-session-view-v1', source_sha256=fingerprint(old),
                              qualification_id='new-qualification', recovery_id='new-recovery')
    mutable = tmp_path / profile['driver_layout']['mutable_root'].lstrip('/')
    for name in ('checkpoint','dump','lib','nvram','ram','save','snapshot'):
        (mutable/name).mkdir(mode=0o700)
    caps = tmp_path / profile['client_environment']['XDG_CACHE_HOME'].lstrip('/') / 'libvirt/qemu/cache/capabilities'
    caps.mkdir(parents=True, mode=0o700)
    for parent in (caps.parent, caps.parent.parent, caps.parent.parent.parent):parent.chmod(0o700)
    cache = caps / ('a'*64+'.xml')
    cache.write_text('<qemuCaps><emulator>/usr/bin/qemu-system-x86_64</emulator></qemuCaps>')
    cache.chmod(0o600)
    root = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    def observer(approved=None):return PostBootEmptyState(root, source, previous, approved=approved)
    observer.owned=lambda originals,reader,approved=None,**options:PostBootOwnedState(
        root,source,previous,originals=originals,source_reader=reader,approved=approved,**options)
    try:yield observer, mutable, cache, dict.fromkeys(profile['service_order']), source
    finally:os.close(root)


def test_capture_is_explicit_and_approved_tree_rechecked(tree):
    observer, _, _, receipts, _ = tree
    with pytest.raises(Conflict, match='approved'):observer()(receipts)
    approved = observer().capture()
    observer(approved)(receipts)
    assert observer().capture() == approved


@pytest.mark.parametrize('name', ['guest.xml', 'autostart', 'save/guest.save', 'nvram/guest.fd', 'lib/guest'])
def test_any_domain_or_state_entry_refused(tree, name):
    observer, mutable, _, _, _ = tree
    (mutable/name).touch()
    with pytest.raises(Conflict, match='unexpected postboot'):observer().capture()


@pytest.mark.parametrize('change', ['content', 'replace', 'mode', 'symlink', 'hardlink', 'fifo', 'entity', 'root'])
def test_unqualified_cache_or_changed_approval_refused(tree, change):
    observer, _, cache, receipts, _ = tree
    approved = observer().capture()
    if change == 'content':cache.write_text('<qemuCaps><changed/></qemuCaps>')
    elif change == 'replace':
        cache.rename(cache.with_suffix('.original'))
        cache.write_text('<qemuCaps/>');cache.chmod(0o600)
    elif change == 'mode':cache.chmod(0o644)
    elif change == 'symlink':cache.unlink();cache.symlink_to('/unrelated')
    elif change == 'hardlink':os.link(cache,cache.with_name('b'*64+'.xml'))
    elif change == 'fifo':cache.unlink();os.mkfifo(cache,0o600)
    elif change == 'entity':cache.write_text('<!DOCTYPE qemuCaps><qemuCaps/>')
    else:cache.write_text('<domain/>')
    with pytest.raises((Conflict,OSError)):observer(approved)(receipts)


def test_admission_is_bound_to_exact_successor_source(tree):
    observer, _, _, receipts, source = tree
    approved = observer().capture()
    source['context']['boot_id'] = 'different-new-boot'
    with pytest.raises(Conflict, match='admission differs'):observer(approved)(receipts)


def test_approved_tree_still_rejects_runtime_domain_state(tree):
    observer, _, _, receipts, source = tree
    approved = observer().capture()
    root = observer().root
    runtime = source['profile']['session']['runtime_root']+'/libvirt'
    fd=os.open(runtime.lstrip('/'), os.O_RDONLY|os.O_DIRECTORY, dir_fd=root)
    try:
        os.mkdir('qemu', dir_fd=fd)
        with pytest.raises(Conflict, match='pre-existing libvirt state'):observer(approved)(receipts)
    finally:os.close(fd)


@pytest.fixture
def owned(tree,template,instance):
    from dnlab_runtime.libvirt_xml import render_domain
    from dnlab_runtime.libvirt_observer import xml_fingerprint
    from dnlab_runtime.vm_template import template_digest
    observer,mutable,_,receipts,source=tree
    instance=deepcopy(instance);instance['domain']['host_id']='master'
    xml=render_domain(template,**instance)
    birth={key:instance['domain'][key] for key in ('uuid','lab_id','node_id','host_id','generation','creator_operation_id','nonce')}
    birth['template_sha256']=template_digest(template)
    original=dict(birth=birth,xml=xml,phase='defined',session_sha256='a'*64,request_id='original-define',lab_generation=1)
    from dnlab_runtime.vm_definition import request_part
    original['request_fingerprint']=fingerprint(request_part(original))
    original['creation_ack']=dict(uuid=birth['uuid'],name=instance['domain']['name'],xml=xml,
        persistent_sha256=xml_fingerprint(xml,birth),request_fingerprint=original['request_fingerprint'],session_sha256='a'*64)
    path=mutable/(instance['domain']['name']+'.xml');path.write_text(xml);path.chmod(0o600)
    (mutable/'autostart').mkdir(mode=0o700)
    current=deepcopy(original)
    def reader(operation):
        assert operation==birth['creator_operation_id']
        return deepcopy(current)
    def make(approved=None,**options):return observer.owned([original],reader,approved,**options)
    return make,path,current,receipts,mutable


def test_owned_domain_survives_postboot_service_admission_without_execution(owned):
    make,path,current,receipts,_=owned
    approved=make().capture();before=path.read_bytes()
    make(approved)(receipts)
    assert approved['binding']['kind']=='postboot-owned-state-v1'
    assert path.read_bytes()==before


@pytest.mark.parametrize('change',['xml','journal','autostart','foreign','missing'])
def test_owned_postboot_refuses_changed_or_unowned_state(owned,change):
    make,path,current,receipts,mutable=owned
    approved=make().capture()
    if change=='xml':path.write_text(path.read_text().replace('</domain>','<description>changed</description></domain>'))
    elif change=='journal':current['request_fingerprint']='c'*64
    elif change=='autostart':(mutable/'autostart'/path.name).symlink_to(path)
    elif change=='foreign':(mutable/'foreign.xml').write_text('<domain/>')
    else:path.unlink()
    with pytest.raises((Conflict,OSError)):make(approved)(receipts)



def test_owned_activation_and_native_connector_preserve_historical_empty_receipt(activation,owned):
    from dnlab_runtime.libvirt_activation import inventory_proof,owned_domains,SessionActivation
    from test_libvirt_activation_successor import successor
    from tools.libvirt_vm_session import NativeVMSession
    make,_,_,_,_=owned
    driver,adapter,prepared,installed=activation
    previous=driver.read(prepared['id']);adapter.rows.clear()
    current=successor(driver,installed)
    admission=make().capture()
    admission['binding'].update(installation_sha256=fingerprint(current),predecessor_sha256=fingerprint(previous))
    adapter.domains=owned_domains(admission)
    driver.prepare_successor('owned-next',current,predecessor_id=previous['id'],state_admission=admission)
    ready=driver.apply('owned-next')
    assert ready['phase']=='ready_owned' and ready['empty_proof'] is None
    assert ready['inventory_proof']==inventory_proof(ready)
    assert driver.read(previous['id'])==previous and previous['phase']=='ready_empty'
    connector=NativeVMSession.__new__(NativeVMSession)
    connector.activation_id=ready['id'];connector.activation_sha256=fingerprint(ready)
    # Native connectors consume encoded rows, unlike SessionActivation.read's
    # authenticated dictionary. This isolated parser test bypasses __init__;
    # initialize its receipt state exactly as a real connector does.
    connector._validated_activation=None;connector._activation_value=None
    connector.read_activation=lambda operation:canonical(driver.read(operation))
    assert connector._activation()==ready
    assert connector._activation()==ready
    reopened=SessionActivation(driver.journal,adapter)
    count=len(adapter.calls)
    assert reopened.apply('owned-next')==ready and len(adapter.calls)==count
    next_source=successor(driver,current,boot='third-boot')
    next_admission=deepcopy(admission)
    next_admission['binding'].update(installation_sha256=fingerprint(next_source),predecessor_sha256=fingerprint(ready))
    adapter.rows.clear()
    assert driver.prepare_successor('owned-third',next_source,predecessor_id=ready['id'],state_admission=next_admission)['phase']=='prepared'


def test_owned_inventory_checks_inactive_autostart_xml_and_original_journal(owned):
    from dnlab_runtime.libvirt_activation import owned_domains
    from tools.libvirt_empty_session import OwnedSessionInventory
    make,path,current,_,_=owned;admission=make().capture()
    probe=OwnedSessionInventory.__new__(OwnedSessionInventory)
    probe.admission=admission;probe.reader=lambda operation:deepcopy(current);probe.expected=owned_domains(admission)
    uuid=probe.expected[0]['uuid'];calls=[]
    def query(args):
        calls.append(args)
        if args[0]=='dumpxml':return path.read_bytes()
        return b'' if '--autostart' in args else (uuid+'\n\n').encode()
    assert probe.observe(query)==probe.expected and len(calls)==8
    def active(args):return b'' if '--inactive' in args else query(args)
    with pytest.raises(Conflict,match='inactive'):probe.observe(active)
    current['request_fingerprint']='e'*64
    before=len(calls)
    with pytest.raises(Conflict,match='journal changed'):probe.observe(query)
    assert len(calls)==before



def test_old_guest_logs_are_diagnostic_and_appends_do_not_invalidate_admission(tree):
    observer,_,cache,receipts,_=tree
    logs=cache.parents[2]/'log';logs.mkdir(mode=0o700)
    old=logs/'dnlab-closed-earlier.log';old.write_text('old diagnostics');old.chmod(0o600)
    approved=observer().capture()
    old.write_text('new diagnostics without any execution state')
    observer(approved)(receipts)
    assert observer().capture()==approved


@pytest.mark.parametrize('fault',[None,'symlink','mode','name'])
def test_retired_log_history_exceeds_domain_limit_without_adopting_foreign_entries(tree,fault):
    observer,_,cache,_,_=tree;logs=cache.parents[2]/'log';logs.mkdir(mode=0o700)
    for i in range(141):
        path=logs/('dnlab-retired-'+str(i)+'.log');path.touch(mode=0o600)
    if fault=='symlink':(logs/'z-foreign.log').symlink_to('/foreign/unrelated')
    elif fault=='mode':(logs/'dnlab-retired-140.log').chmod(0o644)
    elif fault=='name':(logs/'z-execution.xml').touch(mode=0o600)
    if fault:
        with pytest.raises(Conflict,match='diagnostic log'):observer().capture()
    else:
        captured=observer().capture()
        assert any(value.get('diagnostic_only') is True for tree in captured['trees'].values() for value in tree.values())


def test_diagnostic_log_directory_does_not_follow_foreign_symlinks(tree):
    observer,_,cache,_,_=tree
    logs=cache.parents[2]/'log';logs.mkdir(mode=0o700)
    (logs/'foreign.log').symlink_to('/foreign/unrelated')
    with pytest.raises(Conflict,match='regular diagnostic log'):observer().capture()
