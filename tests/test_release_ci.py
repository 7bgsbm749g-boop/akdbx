"""tools/release_ci.py: the Release workflow reuses a suite's result only for runs on exactly the tagged code.
tools/ci_macos.py: the macOS jobs run only for a macOS change."""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


release_ci, ci_macos = tool('release_ci'), tool('ci_macos')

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


def test_the_tagged_merge_commit_gives_its_tree_and_the_merged_head(repo):
    repo.commit('base')
    repo('switch', '-q', '-c', 'pr')
    head = repo.commit('fix')
    repo('switch', '-q', 'main')
    tagged = merge(repo, 'pr')
    assert release_ci.tagged(tagged) == (tagged, repo('rev-parse', f'{tagged}^{{tree}}'), head)
    plain = repo.commit('plain')
    assert release_ci.tagged(plain)[2] is None


def test_an_unknown_commit_stops_the_release(repo):
    repo.commit('base')
    with pytest.raises(SystemExit):
        release_ci.tagged('0' * 40)


def run(path, sha, conclusion, updated, status='completed', event='pull_request', tested='tree'):
    return {'path': path, 'head_sha': sha, 'status': status, 'conclusion': conclusion, 'updated_at': updated,
            'event': event, 'tested': tested}


def decide(runs, head='head'):
    return release_ci.decide(runs, 'merge', 'tree', head, lambda run: run['tested'])


def test_a_pull_request_run_counts_only_when_its_test_merge_had_the_tagged_tree():
    passed = run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z')
    assert decide([passed])['tests'] is passed
    # The run tested the head merged into another base (a retargeted or stacked PR): other files.
    assert decide([run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z', tested='other')])['tests'] is None
    assert decide([run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z', tested=None)])['tests'] is None
    # No merged head (a plain tagged commit): pull request runs never count.
    assert decide([passed], head=None)['tests'] is None
    # A push run counts only for the tagged commit itself, and other events never.
    pushed = run(TESTS, 'merge', 'success', '2026-12-02T09:00:00Z', event='push', tested=None)
    assert decide([pushed])['tests'] is pushed
    assert decide([run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z', event='push')])['tests'] is None
    assert decide([run(TESTS, 'merge', 'success', '2026-12-02T09:00:00Z', event='workflow_dispatch')])['tests'] is None


def test_the_newest_finished_run_on_the_same_code_decides():
    passed = run(TESTS, 'head', 'success', '2026-12-02T09:00:00Z')
    decided = decide([passed, run(CARDS, 'head', 'success', '2026-12-02T09:00:00Z')])
    assert decided['tests'] is passed and decided['card-safety'] is not None
    assert decided['password-fields'] is None and decided['private-import'] is None  # No run: run it again.
    # A newer failure on the same code wins over the older pass (a flaky failure is rerun, never hidden).
    failed = run(TESTS, 'merge', 'failure', '2026-12-02T10:00:00Z', event='push')
    assert decide([passed, failed])['tests'] is None
    # Running, cancelled and skipped runs, and runs of other code, decide nothing.
    for other in (run(TESTS, 'merge', None, '2026-12-02T11:00:00Z', status='in_progress', event='push'),
                  run(TESTS, 'merge', 'cancelled', '2026-12-02T11:00:00Z', event='push'),
                  run(TESTS, 'merge', 'skipped', '2026-12-02T11:00:00Z', event='push'),
                  run(TESTS, 'head', 'failure', '2026-12-02T11:00:00Z', tested='other'),
                  run('.github/workflows/tests-copy.yml', 'merge', 'failure', '2026-12-02T11:00:00Z', event='push')):
        assert decide([passed, other])['tests'] is passed


def test_the_test_merge_is_read_from_the_checkout_log():
    log = ('[command]git -c protocol.version=2 fetch --no-tags --prune --no-recurse-submodules --depth=1 origin '
           '+46094bacaf6cbcebc759b3f33da2825f9cd0cb95:refs/remotes/pull/132/merge\n')
    calls = []

    class Fake(release_ci.GitHub):
        def get(self, path, raw=False):
            calls.append(path)
            if path.endswith('/jobs?per_page=100'):
                return {'jobs': [{'id': 1, 'conclusion': 'skipped'}, {'id': 2, 'conclusion': 'failure'},
                                 {'id': 3, 'conclusion': 'success'}]}
            if path == 'actions/jobs/2/logs':
                return 'the job failed before its checkout\n'
            if path == 'actions/jobs/3/logs':
                return log
            return {'tree': {'sha': 'tree-of-46094ba'}}

    assert Fake('o/r', 't').tested_tree({'id': 7}) == 'tree-of-46094ba'
    assert calls[-1] == 'git/commits/46094bacaf6cbcebc759b3f33da2825f9cd0cb95' and 'actions/jobs/1/logs' not in calls


def test_a_failed_lookup_runs_every_suite(repo, monkeypatch, tmp_path, capsys):
    tagged = repo.commit('base')
    monkeypatch.setenv('GITHUB_REPOSITORY', 'o/r')
    monkeypatch.setenv('GITHUB_TOKEN', 't')
    monkeypatch.setenv('GITHUB_OUTPUT', str(tmp_path / 'out'))

    def down(self, sha):
        raise OSError('HTTP Error 502')

    monkeypatch.setattr(release_ci.GitHub, 'runs', down)
    assert release_ci.main([tagged]) == 0
    assert (tmp_path / 'out').read_text() == ''.join(f'{key}=false\n' for key in release_ci.SUITES)
    assert 'runs every suite' in capsys.readouterr().out


def test_the_release_workflow_skips_only_the_suites_that_passed():
    text = (ROOT / '.github' / 'workflows' / 'release.yml').read_text(encoding='utf-8')
    assert 'python tools/release_ci.py "$GITHUB_SHA"' in text and 'actions: read' in text

    def job(name):
        body = text[text.index(f'\n  {name}:\n') + 1:]
        end = re.search(r'\n  [a-z-]+:\n', body)
        return body[:end.start()] if end else body

    for key in release_ci.SUITES:
        assert f"if: needs.verify.outputs.{key} != 'true'" in job(key)
        assert f'{key}: ${{{{ steps.reuse.outputs.{key} }}}}' in text
    # A skipped (reused) suite lets the build run; a failed, cancelled or timed-out one never does,
    # and every later job needs each job before it to have succeeded.
    assert ("if: ${{ !cancelled() && needs.verify.result == 'success' && !contains(needs.*.result, 'failure') "
            "&& !contains(needs.*.result, 'cancelled') }}") in job('build')
    for name, needed in (('install', ['build']), ('extension', ['build']),
                         ('publish', ['build', 'install', 'extension']), ('npm', ['build', 'install', 'publish'])):
        condition = re.search(r'\n    if: (.*)\n', job(name)).group(1)
        assert condition.startswith('${{ !cancelled() && ')
        assert sorted(re.findall(r"needs\.([a-z]+)\.result == 'success'", condition)) == sorted(needed)


def test_the_token_is_not_sent_to_the_log_storage_redirect():
    """GitHub answers a job-log request with a redirect to signed storage, which refuses (401) the token."""
    import urllib.request
    request = urllib.request.Request('https://api.github.com/repos/o/r/actions/jobs/1/logs',
                                     headers={'Authorization': 'Bearer t', 'Accept': 'application/vnd.github+json'})
    new = release_ci._NoTokenOnRedirect().redirect_request(
        request, None, 302, 'Found', {}, 'https://productionresultssa0.blob.core.windows.net/log?sig=x')
    assert new.full_url.startswith('https://productionresultssa0.') and not new.has_header('Authorization')


def save(repo, name: str, text: str) -> str:
    Path(name).parent.mkdir(parents=True, exist_ok=True)
    Path(name).write_text(text, encoding='utf-8')
    repo('add', name)
    repo('commit', '-q', '-m', name)
    return repo('rev-parse', 'HEAD')


def macos(monkeypatch, capsys, ref='refs/pull/1/merge', before=''):
    monkeypatch.setenv('GITHUB_REF', ref)
    monkeypatch.setenv('BEFORE', before)
    monkeypatch.delenv('GITHUB_OUTPUT', raising=False)
    assert ci_macos.main() == 0
    return capsys.readouterr().out.startswith('macos=true')


@pytest.mark.parametrize('name, text, expected', [
    ('src/akdbx/macos_acl.py', 'x = 1\n', True),
    ('tests/test_isolate_macos.py', 'x = 1\n', True),
    ('src/akdbx/broker.py', "if sys.platform == 'darwin':\n", True),
    ('pyproject.toml', "pyobjc; platform_system == 'Darwin'\n", True),
    ('tools/check_install.sh', 'case macOS\n', True),
    ('src/akdbx/broker.py', 'x = 1\n', False),
    ('tests/test_broker.py', "sys.platform == 'darwin'\n", False),
    ('docs/macos.md', 'macOS\n', False),
    ('.github/workflows/tests.yml', 'runs-on: macos-15\n', False),
])
def test_only_a_macos_change_in_the_pull_request_needs_macos(repo, monkeypatch, capsys, name, text, expected):
    save(repo, 'src/akdbx/macos.py', 'base\n')
    repo('switch', '-q', '-c', 'pr')
    save(repo, name, text)
    repo('switch', '-q', 'main')
    save(repo, 'src/akdbx/macos.py', 'changed on the base branch\n')
    merge(repo, 'pr')
    assert macos(monkeypatch, capsys) is expected


def test_removed_macos_code_is_a_macos_change(repo, monkeypatch, capsys):
    save(repo, 'src/akdbx/broker.py', "sys.platform == 'darwin'\n")
    save(repo, 'src/akdbx/broker.py', 'x = 1\n')
    assert macos(monkeypatch, capsys)


def test_a_tag_counts_every_change_since_the_previous_version(repo, monkeypatch, capsys):
    save(repo, 'src/akdbx/macos.py', 'one\n')
    repo('tag', 'v1.0.0')
    # The first version has nothing to compare with.
    assert macos(monkeypatch, capsys, 'refs/tags/v1.0.0')
    repo.commit('other')
    repo('tag', 'v1.0.1')
    assert not macos(monkeypatch, capsys, 'refs/tags/v1.0.1')
    save(repo, 'src/akdbx/macos.py', 'two\n')
    repo.commit('later')
    repo('tag', 'v1.0.2')
    assert macos(monkeypatch, capsys, 'refs/tags/v1.0.2')


def test_a_push_counts_every_pushed_commit(repo, monkeypatch, capsys):
    before = repo.commit('base')
    save(repo, 'src/akdbx/macos.py', 'one\n')
    repo.commit('later')
    assert macos(monkeypatch, capsys, 'refs/heads/main', before)
    # A new branch or an unknown commit: the last commit decides.
    assert not macos(monkeypatch, capsys, 'refs/heads/main', '0' * 40)


def test_every_macos_job_waits_for_a_macos_change():
    workflows = ROOT / '.github' / 'workflows'
    tests = (workflows / 'tests.yml').read_text(encoding='utf-8')
    gate = "    needs: changes\n    if: needs.changes.outputs.macos == 'true'\n    runs-on: macos-15\n"
    assert tests.count('runs-on: macos') == tests.count(gate) == 3
    for path in workflows.glob('*.yml'):
        for line in path.read_text(encoding='utf-8').splitlines():
            if re.search(r'^\s*(os|runs-on):.*macos', line):
                assert "outputs.macos == 'true' &&" in line or path.name == 'tests.yml' and 'runs-on:' in line, line
