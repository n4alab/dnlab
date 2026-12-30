"""Read published activation lineage; only synthetic databases and source files."""
from contextlib import contextmanager, ExitStack
import hashlib
from pathlib import Path
import sqlite3
import threading
from types import SimpleNamespace

import pytest

from dnlab_runtime.libvirt_activation import SessionActivation
from dnlab_runtime.manifest import RuntimeErrorBase
from test_libvirt_activation import activation
from test_libvirt_install import request_profile
from test_libvirt_activation_successor import complete_old
from tools.vm_application_session import current_activation
from tools.vm_application_service import pin_formatter_asset


@contextmanager
def readonly(driver):
    database=driver.journal.db.execute('PRAGMA database_list').fetchone()[2]
    connection=sqlite3.connect(Path(database).as_uri()+'?mode=ro',uri=True)
    connection.row_factory=sqlite3.Row
    connection.execute('PRAGMA query_only=ON')
    try:yield SimpleNamespace(db=connection,lock=threading.RLock())
    finally:connection.close()


def test_current_boot_uses_authenticated_successor_without_database_mutations(activation):
    driver,adapter,previous,current=complete_old(activation)
    driver.prepare_successor('next',current,predecessor_id=previous['id'])
    completed=driver.apply('next')
    before=driver.journal.db.total_changes
    with readonly(driver) as journal:
        assert current_activation(journal,current,current['context'])==completed
        assert SessionActivation.read_only_completed(journal,previous['id'])==previous
        assert journal.db.total_changes==0
    assert driver.journal.db.total_changes==before and len(adapter.calls)==8


@pytest.mark.parametrize('case',['wrong-boot','pending','modified-payload','wrong-context'])
def test_publication_requires_completed_original_context_and_authenticated_bytes(activation,case):
    driver,adapter,value,installed=activation
    if case!='pending':driver.apply(value['id'])
    context=dict(installed['context'])
    if case=='wrong-boot':context['boot_id']='another-boot'
    elif case=='wrong-context':context['host_id']='foreign'
    elif case=='modified-payload':
        driver.journal.db.execute('UPDATE libvirt_activation_intents SET payload=replace(payload,?,?) WHERE id=?',
            ('ready_empty','ready_owned',value['id']))
    before=driver.journal.db.total_changes
    with readonly(driver) as journal,pytest.raises(RuntimeErrorBase):
        current_activation(journal,installed,context)
    assert driver.journal.db.total_changes==before


def test_completed_reader_refuses_writable_journal(activation):
    driver,_,value,_=activation
    driver.apply(value['id'])
    with pytest.raises(RuntimeErrorBase,match='readonly'):
        SessionActivation.read_only_completed(driver.journal,value['id'])


def test_formatter_source_uses_source_proof_and_preserves_elf_requirement(tmp_path):
    path=tmp_path/'worker.py'
    raw=b'print("synthetic formatter")\n'
    path.write_bytes(raw);path.chmod(0o600)
    selected=dict(path=str(path),sha256=hashlib.sha256(raw).hexdigest())
    with ExitStack() as stack:
        fd,expected,stamp=pin_formatter_asset(stack,selected,source=True)
        assert fd>=0 and expected==selected and stamp
    with ExitStack() as stack,pytest.raises(RuntimeErrorBase,match='content differs'):
        pin_formatter_asset(stack,selected)
    with ExitStack() as stack,pytest.raises(RuntimeErrorBase,match='hash differs'):
        pin_formatter_asset(stack,dict(selected,sha256='0'*64),source=True)


def test_source_profile_entry_import_has_no_host_effects():
    from tools import vm_application_entry, vm_application_prerequisites
    assert callable(vm_application_entry.configured_application)
    assert callable(vm_application_prerequisites.LocalStorageParent)
