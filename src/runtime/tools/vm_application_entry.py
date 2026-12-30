"""Bind the normal service to its installed code and operator host inputs."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat

from dnlab_runtime.libvirt_account_runner import open_resource
from dnlab_runtime.manifest import fingerprint
from dnlab_runtime.vm_bundle import metadata, unique_pairs
from dnlab_runtime.vm_template import require


@contextmanager
def configured_application(journal, path):
    path=Path(path)
    require(path.is_absolute() and '..' not in path.parts,'absolute native application configuration required')
    with open_resource(str(path)) as descriptor:
        original=metadata(os.fstat(descriptor))
        raw=os.read(descriptor,4*1024*1024+1)
        require(0<len(raw)<=4*1024*1024 and metadata(os.fstat(descriptor))==original,
                'bounded original native configuration required')
        profile=json.loads(raw,object_pairs_hook=unique_pairs)
        profile_sha256=fingerprint(profile)
        root=Path(__file__).resolve().parents[1]
        stamps={};sources={}
        for directory in ('dnlab_runtime','tools'):
            for item in (root/directory).glob('*.py'):
                info=item.stat(follow_symlinks=False)
                require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                        'root-controlled application sources required')
                content=item.read_bytes()
                require(metadata(item.stat(follow_symlinks=False))==metadata(info),
                        'application source changed during admission')
                stamps[item]=metadata(info)
                sources[str(item.relative_to(root))]=hashlib.sha256(content).hexdigest()
        require(sources,'installed native application sources required')
        binding=fingerprint(dict(sources=sources,configuration_sha256=profile_sha256))
        def verify():
            require(metadata(os.fstat(descriptor))==original
                    and metadata(path.stat(follow_symlinks=False))==original
                    and fingerprint(profile)==profile_sha256
                    and all(metadata(item.stat(follow_symlinks=False))==stamp for item,stamp in stamps.items()),
                    'original native application deployment changed')
            return binding
        worker_path=root/'tools/vm_overlay_worker_main.py'
        worker=dict(path=str(worker_path),sha256=sources[str(worker_path.relative_to(root))])
        from tools.vm_application_service import application
        with application(journal,profile,sources_sha256=binding,verify_sources=verify,worker=worker) as app:
            yield app
