"""tools/release_ci.py: the Release workflow reuses a suite's result only for runs on exactly the tagged code."""
from __future__ import annotations

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('release_ci', ROOT / 'tools' / 'release_ci.py')
release_ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_ci)

TESTS, CARDS = release_ci.SUITES['tests'], release_ci.SUITES['card-safety']


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    env = {'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 't',
           'GIT_COMMITTER_EMAIL': 't@example.invalid', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_NOSYSTEM': '1'}
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    def run(*args: str) -> str:
        return subprocess.run(['git', *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(name: str) -> str:
        Path(name).write_text(name, encoding='utf-8')
        run('add', name)
        run('commit', '-q', '-m', name)
        return run('rev-parse', 'HEAD')

    run('init', '-q', '-b', 'main')
    run.commit = commit
    return run


def merge(repo, branch: str) -> str:
    repo('merge', '-q', '--no-ff', '-m', f'Merge {branch}', branch)
    return repo('rev-parse', 'HEAD')


def test_an_up_to_date_pull_request_head_has_the_merge_commits_code(repo):
    repo.commit('base')
    repo('switch', '-q', '-c', 'pr')
    head = repo.commit('fix')
    repo('switch', '-q', 'main')
    tagged = merge(repo, 'pr')
    assert release_ci.same_code(tagged) == [tagged, head]


def test_a_head_behind_main_or_a_plain_commit_has_only_itself(repo):
    repo.commit('base')
    repo('switch', '-q', '-c', 'pr')
    head = repo.commit('fix')
    repo('switch', '-q', 'main')
    repo.commit('other')  # main moved; the pull request was not rebased.
    tagged = merge(repo, 'pr')
    assert release_ci.same_code(tagged) == [tagged]  # CI never ran the merged files.
    assert head not in release_ci.same_code(tagged)
    plain = repo.commit('plain')
    assert release_ci.same_code(plain) == [plain]


def test_an_unknown_commit_stops_the_release(repo):
    repo.commit('base')
    with pytest.raises(SystemExit):
        release_ci.same_code('0' * 40)


def run(path, sha, conclusion, updated, status='completed'):
    return {'path': path, 'head_sha': sha, 'status': status, 'conclusion': conclusion, 'updated_at': updated}


def test_the_newest_finished_run_on_the_same_code_decides():
    commits = ['merge', 'head']
    passed = run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z')
    decided = release_ci.decide([passed, run(CARDS, 'head', 'success', '2026-12-02T09:00:00Z')], commits)
    assert decided['tests'] is passed and decided['card-safety'] is not None
    assert decided['password-fields'] is None and decided['private-import'] is None  # No run: run it again.
    # A newer failure on the same code wins over the older pass (a flaky failure is rerun, never hidden).
    failed = run(TESTS, 'merge', 'failure', '2026-12-02T10:00:00Z')
    assert release_ci.decide([passed, failed], commits)['tests'] is None
    # Running, cancelled and skipped runs decide nothing.
    for other in (run(TESTS, 'merge', None, '2026-12-02T11:00:00Z', status='in_progress'),
                  run(TESTS, 'merge', 'cancelled', '2026-12-02T11:00:00Z'),
                  run(TESTS, 'merge', 'skipped', '2026-12-02T11:00:00Z')):
        assert release_ci.decide([passed, other], commits)['tests'] is passed


def test_runs_of_other_code_or_other_workflows_are_never_reused():
    assert release_ci.decide([run(TESTS, 'older', 'success', '2026-12-02T09:00:00Z'),
                              run('.github/workflows/tests-copy.yml', 'merge', 'success', '2026-12-02T09:00:00Z')],
                             ['merge', 'head'])['tests'] is None


def test_the_release_workflow_skips_only_the_suites_that_passed():
    text = (ROOT / '.github' / 'workflows' / 'release.yml').read_text(encoding='utf-8')
    assert 'python tools/release_ci.py "$GITHUB_SHA"' in text and 'actions: read' in text
    for key in release_ci.SUITES:
        job = text[text.index(f'\n  {key}:\n'):]
        job = job[:job.index('\n\n')] if '\n\n' in job else job
        assert f"if: needs.verify.outputs.{key} != 'true'" in job
        assert f'{key}: ${{{{ steps.reuse.outputs.{key} }}}}' in text
    # Jobs after a skipped suite still run, but never after a failed or cancelled one.
    for job in ('build', 'install', 'extension', 'publish', 'npm'):
        body = text[text.index(f'\n  {job}:\n'):]
        assert body.index('if: ${{ !cancelled() && !failure() }}') < body.index('steps:')
