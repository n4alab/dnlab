"""Normal service packaging without experimental runners or backend fallback."""
import ast
import os
from pathlib import Path
import subprocess
import sys

import pytest

from dnlab_runtime import cli
from dnlab_runtime.manifest import RuntimeErrorBase


def test_normal_serve_requires_native_configuration_before_state_or_docker(monkeypatch):
    args=cli.parser().parse_args(['serve'])
    assert args.native_config==Path('/etc/dnlab/runtime/native.json')
    monkeypatch.setattr(cli.os,'geteuid',lambda:0)
    def forbidden(*a,**k):pytest.fail('state or Docker fallback opened')
    monkeypatch.setattr(cli,'Instance',forbidden);monkeypatch.setattr(cli,'Docker',forbidden)
    args.native_config=None
    with pytest.raises(RuntimeErrorBase,match='no workload fallback'):cli.serve(args)


def test_built_package_has_complete_service_provider_closure_and_isolated_entry(tmp_path):
    root=Path(__file__).parents[1];egg=tmp_path/'egg';egg.mkdir();library=tmp_path/'lib'
    result=subprocess.run([sys.executable,'-B','setup.py','--quiet','egg_info','--egg-base',str(egg),
                           'build_py','--build-lib',str(library)],cwd=root,text=True,capture_output=True,timeout=60,
                          env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
    assert result.returncode==0,result.stderr
    providers={path.stem for path in (library/'tools').glob('*.py')}
    assert len(providers)==20 and 'vm_overlay_worker_main' in providers and 'openwrt_vm_probe' in providers
    assert not (library/'tests').exists() and 'managed_http_workload_fixture' not in providers
    # Include lazy imports from every shipped controller, not only the entry.
    for path in library.rglob('*.py'):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node,ast.ImportFrom) and node.module and node.module.startswith('tools.'):
                assert node.module.split('.')[1] in providers,(path,node.module)
            elif isinstance(node,ast.Import):
                for selected in node.names:
                    if selected.name.startswith('tools.'):assert selected.name.split('.')[1] in providers
    result=subprocess.run([sys.executable,'-B','-I','-S',str(library/'dnlab_runtime/host_main.py'),'--help'],
                          cwd=tmp_path,text=True,capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr
    assert 'console' in result.stdout and 'templates' in result.stdout
    probe='''
import sys
sys.path.insert(0,sys.argv[1])
def reject(event,args):
    if event in ('socket.connect','subprocess.Popen'):raise AssertionError('host effect during import')
sys.addaudithook(reject)
from tools.vm_application_entry import configured_application
from tools.vm_application_service import application
from tools.openwrt_vm_probe import OpenWrtSerialShutdown
assert callable(configured_application) and callable(application)
'''
    result=subprocess.run([sys.executable,'-B','-I','-S','-c',probe,str(library)],cwd=tmp_path,
                          text=True,capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr
