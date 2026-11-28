"""Session instances are diagnostic; administrative sources stay pinned."""
from copy import deepcopy
from pathlib import Path
import stat
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import cleanup_scope_sources as policy
import cleanup_census_readers as readers


def descriptor():
    root = policy.ROOT
    names = ['configured.service', 'session-c1.scope', 'session-c1.scope.d']
    rows = [dict(source_id=root, kind='directory', names=names,
                 metadata=[57, 1, stat.S_IFDIR | 0o755, 0, 0, 100, 20, 20])]
    for index, name in enumerate(names, 2):
        directory = name.endswith('.d')
        row = dict(source_id=root+'/'+name, kind='directory' if directory else 'file',
                   metadata=[57, index, (stat.S_IFDIR | 0o755) if directory else (stat.S_IFREG | 0o644),
                             0, 0, 10, 20, 20])
        row.update(names=['override.conf']) if directory else row.update(sha256='a'*64)
        rows.append(row)
    rows.append(dict(source_id=root+'/session-c1.scope.d/override.conf', kind='file',
                     metadata=[57, 9, stat.S_IFREG | 0o644, 0, 0, 10, 20, 20], sha256='b'*64))
    return dict(complete=True, candidates=rows)


def verifier(baseline):
    context = {key: 'original' for key in policy.CONTEXT}
    context['image_build_hold_sha256'] = 'c'*64
    return policy.QualifiedScopeSources(baseline, context=context,
        definition_profile_sha256='d'*64, transitions=lambda: [], verify=lambda *args: None)


def test_session_birth_exit_and_content_changes_are_not_configuration_changes():
    raw = descriptor()
    original = deepcopy(raw)
    baseline = policy.administrative_sources(raw)
    current = deepcopy(raw)
    current['candidates'][0]['metadata'][5:] = [200, 30, 30]
    current['candidates'][0]['names'].remove('session-c1.scope')
    current['candidates'][0]['names'].append('session-c2.scope')
    child = current['candidates'][2]
    child.update(source_id=policy.ROOT+'/session-c2.scope', sha256='e'*64)
    assert verifier(baseline)(policy.administrative_sources(current)) == baseline
    assert raw == original
    assert any(row['source_id'].endswith('override.conf') for row in baseline['candidates'])


@pytest.mark.parametrize('fault', ['configuration', 'dropin', 'parent_inode', 'parent_mode', 'foreign_unit'])
def test_non_session_sources_and_parent_identity_remain_authoritative(fault):
    raw = descriptor()
    baseline = policy.administrative_sources(raw)
    changed = deepcopy(raw)
    if fault == 'configuration':
        changed['candidates'][1]['sha256'] = 'f'*64
    elif fault == 'dropin':
        changed['candidates'][-1]['sha256'] = 'f'*64
    elif fault == 'parent_inode':
        changed['candidates'][0]['metadata'][1] += 1
    elif fault == 'parent_mode':
        changed['candidates'][0]['metadata'][2] = stat.S_IFDIR | 0o700
    else:
        changed['candidates'][0]['names'].append('foreign.scope')
    with pytest.raises(ValueError):
        verifier(baseline)(policy.administrative_sources(changed))


@pytest.mark.parametrize('fault', ['symlink', 'directory', 'group_write'])
def test_scope_filename_does_not_exempt_unsafe_objects(fault):
    raw = descriptor()
    row = raw['candidates'][2]
    if fault == 'group_write':
        row['metadata'][2] |= 0o020
    else:
        row['kind'] = fault
    with pytest.raises(ValueError):
        policy.administrative_sources(raw)


@pytest.mark.parametrize('diagnostic', [False, True])
def test_reader_keeps_session_churn_diagnostic_only_when_explicitly_selected(tmp_path, monkeypatch, diagnostic):
    root = tmp_path/'transient'
    root.mkdir()
    monkeypatch.setattr(policy, 'ROOT', str(root))
    (root/'configured.service').write_text('original configuration')
    session = root/'session-c1.scope'
    session.write_text('session instance')
    original = readers.read_regular
    changed = []

    def read(path, limit=1024*1024):
        result = original(path, limit)
        if path == session and not changed:
            changed.append(True)
            session.unlink()
            (root/'session-c2.scope').write_text('next session instance')
        return result

    monkeypatch.setattr(readers, 'read_regular', read)
    observations = []
    if not diagnostic:
        with pytest.raises((ValueError, FileNotFoundError)):
            readers.scheduled_sources([str(root)])
    else:
        result = readers.scheduled_sources([str(root)], session_scopes=observations.append)
        assert [Path(row['source_id']).name for row in result['candidates']] == ['transient', 'configured.service']
        assert result['candidates'][0]['names'] == ['configured.service']
        assert result['candidates'][0]['metadata'][5:] == [0, 0, 0]
        assert len(observations) == 1
        assert {Path(row['source_id']).name for row in observations[0]['candidates']} == {
            'session-c1.scope', 'session-c2.scope'}


def test_reader_still_refuses_new_configuration_during_session_observation(tmp_path, monkeypatch):
    root = tmp_path/'transient'
    root.mkdir()
    monkeypatch.setattr(policy, 'ROOT', str(root))
    (root/'session-c1.scope').write_text('session instance')
    original = readers.read_regular

    def read(path, limit=1024*1024):
        result = original(path, limit)
        (root/'foreign.service').write_text('foreign configuration')
        return result

    monkeypatch.setattr(readers, 'read_regular', read)
    with pytest.raises(ValueError, match='administrative transient directory changed'):
        readers.scheduled_sources([str(root)], session_scopes=lambda value: None)
