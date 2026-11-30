"""A vanished status candidate invalidates, rather than qualifies, a scan."""
from copy import deepcopy
from pathlib import Path
import sys
import io
from types import SimpleNamespace as N

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from cleanup_census import CleanupCensus, process_groups
from cleanup_execution import canonical_digest
from cleanup_healthcheck import ARGV, COMMAND_SHA256, CensusRefreshRequired, StatusHealthcheck
from cleanup_container_observer import ProcessObservationExited
import cleanup_healthcheck as healthcheck_module


@pytest.mark.parametrize('fault', [None, 'still_present', 'other_path', 'main_changed'])
def test_incomplete_child_observation_is_discarded_without_claiming_exit(fault):
    checker = object.__new__(StatusHealthcheck)
    row = dict(pid=3, start_ticks='42', cmdline_sha256=COMMAND_SHA256)
    original = FileNotFoundError(2, 'synthetic gone process',
        '/proc/99/exe' if fault == 'other_path' else '/proc/3/exe')

    def qualify(value):
        assert value == row
        raise original

    def observe_main():
        if fault == 'main_changed':
            raise ValueError('main generation changed')

    checker._qualify = qualify
    checker._original = observe_main
    checker._absent = lambda pid: pytest.fail('discarding a scan must not qualify child absence')
    if fault in (None, 'still_present'):
        with pytest.raises(CensusRefreshRequired) as caught:
            checker(row)
        assert caught.value.process == row
    elif fault == 'main_changed':
        with pytest.raises(ValueError, match='main generation'):
            checker(row)
    else:
        with pytest.raises(FileNotFoundError) as caught:
            checker(row)
        assert caught.value is original


def test_original_main_exit_cannot_be_discarded_as_child_transition():
    checker = object.__new__(StatusHealthcheck)
    error = ProcessObservationExited('original daemon exited', pid=1)
    def qualify(row):raise error
    checker._qualify = qualify
    checker._original = lambda: pytest.fail('main exit is an immediate conflict')
    with pytest.raises(ProcessObservationExited) as caught:
        checker(dict(pid=3, start_ticks='42', cmdline_sha256=COMMAND_SHA256))
    assert caught.value is error


@pytest.mark.parametrize('fault', [None, 'foreign', 'repeated_exit', 'primary_missing'])
def test_refresh_is_bounded_and_requires_two_complete_fresh_observations(fault):
    primary = [dict(pid=1, start_ticks='10', argv=['dnlab-lab-cleanup', 'daemon']),
               dict(pid=2, start_ticks='20', argv=['dnlab-multinode-api'])]
    child = dict(pid=3, start_ticks='42', argv=list(ARGV))
    if fault == 'foreign':
        child['argv'][-1] = '--foreign'
    calls, qualified = [], []

    def inventory():
        calls.append(True)
        rows = deepcopy(primary)
        if len(calls) == 1 or fault == 'repeated_exit':
            rows.append(deepcopy(child))
        if fault == 'primary_missing' and len(calls) > 1:
            rows.pop(0)
        return rows

    def qualifier(row):
        qualified.append(row)
        raise CensusRefreshRequired(row)

    sources = dict(complete=True, candidates=[])
    census = CleanupCensus(context={'boot_id': 'original'},
        expected_processes=process_groups(primary)['cleanup'],
        scheduled_sha256=canonical_digest(sources), read_context=lambda: {'boot_id': 'original'},
        process_inventory=inventory, sources=lambda: deepcopy(sources), qualify_healthcheck=qualifier)
    if fault:
        with pytest.raises(ValueError):
            census()
    else:
        result = census()
        assert result['processes'] == process_groups(primary)['cleanup']
        assert len(census.diagnostics['observations']) == 3
        assert census.diagnostics['observations'][0]['discarded_status_process'] == qualified[0]
        assert all(obs['healthchecks'] == [] for obs in census.diagnostics['observations'][1:])
    assert len(calls) <= 3
    if fault == 'foreign':
        assert qualified == [] and len(calls) == 1


@pytest.mark.parametrize('flags,ticks,expected', [(1, '42', True), (17, '42', True),
    (8, '42', False), (32, '42', False), (0, '42', False), (1, '99', False)])
def test_zombie_requires_original_starttime_and_valid_pidfd_exit(monkeypatch, flags, ticks, expected):
    row = dict(pid=3, start_ticks='42', cmdline_sha256=COMMAND_SHA256)
    raw = b'3 (status) '+b'Z '+b'0 '*18+ticks.encode()+b' 0\n'
    closed = []
    with monkeypatch.context() as patch:
        patch.setattr(StatusHealthcheck, '_proc_absent', lambda pid: False)
        patch.setattr(healthcheck_module.os, 'pidfd_open', lambda pid, flags: 55)
        patch.setattr(healthcheck_module.os, 'close', closed.append)
        patch.setattr(healthcheck_module.select, 'poll', lambda: N(register=lambda *args: None,
            poll=lambda timeout: [(55, flags)] if flags else []))
        patch.setattr(healthcheck_module, 'open', lambda *args: io.BytesIO(raw), raising=False)
        assert StatusHealthcheck._absent(row) is expected
    assert closed == [55]


@pytest.mark.parametrize('flags', [1, 17])
def test_exiting_status_child_has_a_bounded_pidfd_wait(monkeypatch, flags):
    row = dict(pid=3, start_ticks='42', cmdline_sha256=COMMAND_SHA256)
    raw = b'3 (status) '+b'Z '+b'0 '*18+b'42 0\n'
    waits, closed = [], []

    def poll(timeout):
        waits.append(timeout)
        # exe may already be gone while the original task is still exiting.
        return [(55, flags)] if timeout else []

    with monkeypatch.context() as patch:
        patch.setattr(StatusHealthcheck, '_proc_absent', lambda pid: False)
        patch.setattr(healthcheck_module.os, 'pidfd_open', lambda pid, flags: 55)
        patch.setattr(healthcheck_module.os, 'close', closed.append)
        patch.setattr(healthcheck_module.select, 'poll', lambda: N(
            register=lambda *args: None, poll=poll))
        patch.setattr(healthcheck_module, 'open', lambda *args: io.BytesIO(raw), raising=False)
        assert StatusHealthcheck._absent(row) is True
    assert waits == [100, 100]
    assert closed == [55]


@pytest.mark.parametrize('exit_on', [1, 2])
def test_status_exit_in_either_observation_leaves_room_for_a_fresh_pair(exit_on):
    primary = [dict(pid=1, start_ticks='10', argv=['dnlab-lab-cleanup', 'daemon']),
               dict(pid=2, start_ticks='20', argv=['dnlab-multinode-api'])]
    child = dict(pid=3, start_ticks='42', argv=list(ARGV))
    calls = []

    def inventory():
        calls.append(True)
        return deepcopy(primary + ([child] if len(calls) == exit_on else []))

    def qualifier(row):
        raise CensusRefreshRequired(row)

    sources = dict(complete=True, candidates=[])
    census = CleanupCensus(context={'boot_id': 'original'},
        expected_processes=process_groups(primary)['cleanup'],
        scheduled_sha256=canonical_digest(sources), read_context=lambda: {'boot_id': 'original'},
        process_inventory=inventory, sources=lambda: deepcopy(sources), qualify_healthcheck=qualifier)
    result = census()
    assert result['processes'] == process_groups(primary)['cleanup']
    assert len(calls) == exit_on + 2
    observations = census.diagnostics['observations']
    assert 'discarded_status_process' in observations[exit_on - 1]
    assert all(row['healthchecks'] == [] for row in observations[-2:])
