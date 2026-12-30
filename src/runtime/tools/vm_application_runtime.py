"""Reuse the qualified native runtime/SDK/event setup for the application API.

No effects on import; caller owns the stack and original runtime lifetime.
No daemon activation, VM creation or backend fallback occurs here.
"""
from copy import deepcopy
import os
from types import SimpleNamespace
from xml.etree import ElementTree as ET

from dnlab_runtime.libvirt_account_process import AccountWorkerObserver
from dnlab_runtime.libvirt_event_loop import LibvirtEventLoop
from dnlab_runtime.manifest import fingerprint
from dnlab_runtime.vm_runtime_process import RuntimeProcess
from dnlab_runtime.vm_tap_inventory import TapInventory
from dnlab_runtime.vm_tap_link_events import TapLinkEvents
from dnlab_runtime.vm_template import require
from tools.libvirt_loop_sdk import LoopSDK, QEMUSDK


def open_runtime(*, journal, native, platform, sources_sha256, verify_sources,
          read_context, owner_stack, save, machine, retain, sdk_journal, expected_domains):
    context=platform['context'];assets=platform['assets']
    # Service availability belongs to the supervised dedicated daemons. A
    # client connection must never spawn a replacement libvirt instance.
    os.environ['LIBVIRT_AUTOSTART']='0'
    require(read_context()==context and verify_sources()==sources_sha256,
            'original native runtime source/context required')
    reader=AccountWorkerObserver(journal)
    own=reader.read_process(os.getpid())
    require(own['record']['executable_sha256']==assets['python']['sha256']
            and own['namespaces']==context['namespaces']
            and own['record']['boot_id']==context['boot_id'],
            'original application interpreter/context differs')
    profile=dict(host_id=context['host_id'],executable_sha256=assets['python']['sha256'],
        cmdline_sha256=own['cmdline_sha256'],namespaces=deepcopy(context['namespaces']),
        sources_sha256=sources_sha256)
    runtime=RuntimeProcess(journal,profile,verify_sources=verify_sources)
    require(callable(retain), 'original runtime retention callback required')
    current=SimpleNamespace(runtime=runtime,epoch=None,loop=None,connection=None)
    retain(current)
    epoch=runtime.start();current.epoch=epoch;save('runtime-epoch.json',epoch)
    project=lambda name:{key:assets[name][key] for key in ('path','sha256')}
    main_profile=dict(source=project('libvirt'),extension=project('libvirtmod'))
    qemu_profile=dict(source=project('libvirt_qemu'),extension=project('libvirtmod_qemu'))
    def sdk_check(profile):
        require(read_context()==context and verify_sources()==sources_sha256,
                'original SDK runtime source/context changed')
        return fingerprint(profile)
    loader=LoopSDK(sdk_journal,main_profile,preflight=lambda:sdk_check(main_profile),runtime=runtime)
    sdk=loader.load()
    qemu_loader=QEMUSDK(sdk_journal,qemu_profile,base=loader,preflight=lambda:sdk_check(qemu_profile),runtime=runtime)
    qemu_sdk=qemu_loader.load()
    loop=LibvirtEventLoop(runtime,sdk);current.loop=loop
    loop.start();save('event-loop.json',loop.receipt)
    connection=owner_stack.enter_context(native.connect(sdk=sdk,readonly=False,event_loop=loop))
    current.connection=connection
    require(sorted(domain.UUIDString() for domain in connection.listAllDomains(0))==sorted(expected_domains), 'only original controls and the explicit P4 generation are allowed')
    capabilities=connection.getCapabilities();current.capabilities=capabilities;save('writer-capabilities.json',dict(xml=capabilities))
    candidates=[arch for arch in ET.fromstring(capabilities).findall('guest/arch')
                if arch.get('name')=='x86_64']
    require(len(candidates)==1 and any(d.get('type')=='kvm' for d in candidates[0].findall('domain'))
            and any(item.text==machine or item.get('canonical')==machine
                    for item in candidates[0].findall('.//machine')),
            'declared KVM machine unavailable; no TCG fallback')
    feed=connection.events()
    save('sdk-event-feed.json',dict(id=feed.id,loop_sha256=feed.loop_sha256))
    def tap_context():
        require(read_context()==context and verify_sources()==sources_sha256,
                'original TAP runtime context changed')
        return dict(boot_id=context['boot_id'],**context['namespaces']['net'])
    inventory=TapInventory(deepcopy(assets['ip']),tap_context(),read_context=tap_context)
    policy=dict(uid=native.session.profile['uid'],gid=native.session.profile['gid'],
        boot_id=context['boot_id'],executable_sha256=assets['qemu']['sha256'],
        proc_identity=deepcopy(platform['proc_identity']),
        shared_namespaces={key:deepcopy(context['namespaces'][key]) for key in ('pid','net','user')},
        minimum_start_ticks=epoch['snapshot']['record']['start_ticks'])
    current.loader=loader;current.qemu_loader=qemu_loader;current.sdk=sdk
    current.qemu_sdk=qemu_sdk;current.feed=feed;current.inventory=inventory
    current.policy=policy;current.tap_context=tap_context
    return current
