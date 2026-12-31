"""Whether the code under test changes something specific to macOS.

GitHub's macOS runners are scarce, so the macOS jobs of the Tests workflow run
only when this prints true. A version tag always prints false: a release never
waits for a macOS runner, and the change ran these jobs before its tag, on its
pull request and on the push to main. Else the change counts when it touches:
- a file in src or tests with "macos" in its name;
- a line that names macOS or Darwin in src, pyproject.toml or the install check.

The change is, for a pull request, its test merge against the base branch; for a
branch push, the pushed commits.

Usage: python tools/ci_macos.py  (in a full checkout; GITHUB_REF and BEFORE set)
Prints `macos=true|false` and, with GITHUB_OUTPUT, writes it there.
"""
from __future__ import annotations

import os
import re
import subprocess

FILE = re.compile(r'(src|tests)/(.*/)?[^/]*macos[^/]*')
LINE = re.compile(r'[+-].*(macos|darwin)', re.IGNORECASE)
LINES_IN = ('src', 'pyproject.toml', 'tools/check_install.sh')


def git(*args: str, check: bool = True) -> str:
    return subprocess.run(['git', *args], capture_output=True, text=True, encoding='utf-8', errors='replace',
                          check=check).stdout


def base(before: str) -> str:
    """The commit to compare HEAD with."""
    if before and git('rev-parse', '--quiet', '--verify', f'{before}^{{commit}}', check=False):
        return before
    return 'HEAD^'


def changed(since: str) -> bool:
    if any(FILE.fullmatch(name) for name in git('diff', '--name-only', '--no-renames', since, 'HEAD').splitlines()):
        return True
    diff = git('diff', '--unified=0', '--no-renames', since, 'HEAD', '--', *LINES_IN)
    return any(LINE.match(line) and not line.startswith(('+++ ', '--- ')) for line in diff.splitlines())


def main() -> int:
    if os.environ.get('GITHUB_REF', '').startswith('refs/tags/'):
        result, why = 'macos=false', 'a release does not wait for macOS'
    else:
        since = base(os.environ.get('BEFORE', ''))
        result, why = f'macos={"true" if changed(since) else "false"}', f'compared with {since}'
    print(f'{result} ({why})')
    if output := os.environ.get('GITHUB_OUTPUT'):
        with open(output, 'a', encoding='utf-8') as stream:
            stream.write(result + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
