"""Which release gate suites already passed on the tagged code.

The Release workflow runs the Tests, Card safety, Password field safety and
Private authenticator import workflows before it builds. When CI already ran a
suite on exactly the tagged code and it passed, running it again proves
nothing new, so the release reuses that result.

The tagged code is the same as:
- the tagged commit itself (the push run on main), and
- for a merge commit, its pull request head, but only when that head already
  contained main (the first parent). Then the pull request's test merge had the
  same files as the head, and the merge commit has them too.

For each suite, the newest finished run on one of those commits decides:
success reuses it; anything else (or no run) runs the suite again. Cancelled
and skipped runs decide nothing.

Usage: python tools/release_ci.py SHA  (GITHUB_REPOSITORY, GITHUB_TOKEN set)
Prints one line per suite and, with GITHUB_OUTPUT, writes `<key>=true|false`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request

SUITES = {
    'tests': '.github/workflows/tests.yml',
    'card-safety': '.github/workflows/card-safety.yml',
    'password-fields': '.github/workflows/password-fields.yml',
    'private-import': '.github/workflows/private-import.yml',
}
UNDECIDED = {'cancelled', 'skipped'}


def git(*args: str) -> str:
    done = subprocess.run(['git', *args], capture_output=True, text=True, check=False)
    return done.stdout.strip() if done.returncode == 0 else ''


def same_code(sha: str) -> list[str]:
    """The commits whose files are the tagged commit's files, as CI tested them."""
    sha = git('rev-parse', '--verify', f'{sha}^{{commit}}')
    if not sha:
        raise SystemExit('the tagged commit is not in this checkout')
    commits = [sha]
    parents = git('rev-list', '--parents', '-n', '1', sha).split()[1:]
    if len(parents) == 2:
        base, head = parents
        if (git('rev-parse', f'{head}^{{tree}}') == git('rev-parse', f'{sha}^{{tree}}')
                and subprocess.run(['git', 'merge-base', '--is-ancestor', base, head],
                                   capture_output=True, check=False).returncode == 0):
            commits.append(head)
    return commits


def decide(runs: list[dict], commits: list[str]) -> dict[str, dict | None]:
    """For each suite, the passed run to reuse, or None to run it again."""
    result: dict[str, dict | None] = {}
    for key, path in SUITES.items():
        finished = [run for run in runs
                    if run.get('path') == path and run.get('head_sha') in commits
                    and run.get('status') == 'completed' and run.get('conclusion') not in UNDECIDED]
        newest = max(finished, key=lambda run: run.get('updated_at') or '', default=None)
        result[key] = newest if newest and newest.get('conclusion') == 'success' else None
    return result


def runs_for(repo: str, token: str, sha: str) -> list[dict]:
    request = urllib.request.Request(
        f'https://api.github.com/repos/{repo}/actions/runs?head_sha={sha}&per_page=100',
        headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
                 'X-GitHub-Api-Version': '2022-11-28'})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)['workflow_runs']


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit(__doc__)
    repo, token = os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_TOKEN']
    commits = same_code(argv[0])
    runs = [run for sha in commits for run in runs_for(repo, token, sha)]
    lines = []
    for key, run in decide(runs, commits).items():
        lines.append(f'{key}={"true" if run else "false"}')
        print(f'{key}: ' + (f'passed in {run["html_url"]} ({run["event"]}, {run["head_sha"][:12]}); not run again'
                            if run else 'no passed run on this code; the release runs it'))
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(''.join(line + '\n' for line in lines))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
