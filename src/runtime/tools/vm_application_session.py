"""Open the published dedicated backend for a normal application service.

Only the existing installation's completed activation for the actual host boot
is eligible. Reuse its authenticated reader and service/socket pins; never
activate a daemon, adopt a service by name or manufacture a new generation.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import hashlib
import json
import os
import subprocess
from types import SimpleNamespace

from dnlab_runtime.libvirt_account_worker import binary_proof
from dnlab_runtime.libvirt_activation import SessionActivation
from dnlab_runtime.manifest import Conflict, fingerprint
from dnlab_runtime.vm_bundle import pinned_file
from dnlab_runtime.vm_template import require
from tools.libvirt_postboot_readonly_journal import readonly_bound_journal
from tools.libvirt_service_generation import ServiceSocketReader
from tools.libvirt_service_process import open_service_process_pins
from tools.libvirt_service_units import ServiceUnitReader
from tools.libvirt_vm_session import NativeVMSession


def current_activation(journal, installation, context):
    """Select an existing unique publication, then authenticate its full lineage."""
    rows=[]
    with journal.lock:
        for table in ('libvirt_activation_intents','libvirt_activation_successors'):
            for row in journal.db.execute('SELECT id,payload FROM '+table+' WHERE installation_id=?',
                                          (installation['id'],)):
                try:value=json.loads(row['payload'])
                except (ValueError,TypeError) as error:raise Conflict('original activation publication is malformed') from error
                if value.get('installation',{}).get('context',{}).get('boot_id')==context['boot_id']:
                    rows.append(row['id'])
        if len(rows)!=1:
            raise Conflict('unique completed activation for the current host boot required; activate existing backend first')
        value=SessionActivation.read_only_completed(journal,rows[0])
    require(value['installation']['id']==installation['id']
            and value['installation']['context']==context,
            'published activation belongs to another installation or host context')
    return value


@contextmanager
def open_current_session(inputs, *, systemctl_sha256, verify, read_context):
    inputs=deepcopy(inputs)
    context=read_context()
    def check():
        verify()
        require(read_context()==context,'original application backend host context changed')
    check()
    original=inputs['journal-reference.json']
    with ExitStack() as stack:
        journal,binding=stack.enter_context(readonly_bound_journal(original['directory'],
            inputs['installed.json'],binding=inputs['journal-binding.json'],verify=check))
        completed=current_activation(journal,inputs['installed.json'],context)
        source=completed['installation'];operation=completed['id'];sha=fingerprint(completed)
        def activation(requested):
            check()
            require(requested==operation,'original published activation ID required')
            row=journal.db.execute('SELECT payload,fingerprint FROM libvirt_activation_successors WHERE id=?',
                                    (operation,)).fetchone()
            if row is None:
                row=journal.db.execute('SELECT payload,fingerprint FROM libvirt_activation_intents WHERE id=?',
                                        (operation,)).fetchone()
            require(row is not None and type(row['payload']) is str and row['fingerprint']==sha,
                    'original completed application activation changed')
            return row['payload']
        root=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC);stack.callback(os.close,root)
        binary,info=stack.enter_context(pinned_file(root,'usr/bin/systemctl',mutable_parent_contents=True))
        binary_proof(binary,systemctl_sha256)
        def query(argv,*,env,timeout):
            check()
            result=subprocess.run(argv,executable='/proc/self/fd/'+str(binary),pass_fds=(binary,),
                env=env,cwd='/',stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,check=False)
            check()
            return dict(exit_code=result.returncode,stdout=result.stdout.decode(),stderr=result.stderr.decode())
        def files():
            check();observed={}
            for item in source['items']:
                spec=item['spec']
                if spec['kind']!='file':continue
                with pinned_file(root,spec['path'].lstrip('/'),mutable_parent_contents=True) as (fd,info):
                    raw=os.read(fd,1024*1024+1)
                    current=dict(device=info.st_dev,inode=info.st_ino,uid=info.st_uid,gid=info.st_gid,
                        kind='file',mode=info.st_mode&0o7777,sha256=hashlib.sha256(raw).hexdigest())
                    require(len(raw)<=1024*1024 and current==item['proof']['identity'],
                            'original dedicated application service configuration changed')
                observed[spec['path']]=item['proof']
            check();return observed
        def source_check(expected):
            check();files()
            require(expected==source,'original application activation source changed')
            return fingerprint(source)
        pins=stack.enter_context(open_service_process_pins(context,read_context=read_context))
        sockets=ServiceSocketReader(root,source);stack.callback(sockets.close)
        native=NativeVMSession(activation_id=operation,activation_sha256=sha,read_activation=activation,
            root=root,pins=pins,unit_reader=ServiceUnitReader(source,query=query,files=files),
            socket_reader=sockets,verify_source=source_check)
        native.check()
        yield SimpleNamespace(native=native,activation=deepcopy(completed),journal_binding=binding)
        native.check();check()
