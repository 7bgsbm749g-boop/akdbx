"""Check a signed card processor list submission, and bump the version for its release.

Run from the base branch's checkout only, never from the pull request's code:

  python tools/processor_submission.py check --base BASE.json --head HEAD.json --submitters FILE
      Exit 0 and print {"action", "origin", "signer"} when the head list is the
      base list plus exactly one signed record that a trusted key made, with
      every rule of docs/card-processors.md; exit 1 with the reason otherwise.
  python tools/processor_submission.py branch --pull PULL.json --start LINE --base LINE --head LINE
      Exit 0 when GitHub's compare of the pull request (base...head) shows that
      its own change touches only the list file, and the list file's
      `git ls-tree` line is the same regular file where the branch starts and
      at the base commit (so the merged list is the head's list), and a regular
      file at the head; exit 1 otherwise.
  python tools/processor_submission.py bump
      Raise the patch version in pyproject.toml, src/akdbx/__init__.py and the
      version the tests expect; print the new version.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from akdbx.processor_records import RecordError, check  # noqa: E402


def bump(root: Path = ROOT) -> str:
    project = root / 'pyproject.toml'
    module = root / 'src' / 'akdbx' / '__init__.py'
    text = project.read_text(encoding='utf-8')
    found = re.search(r'^version = "([0-9]+)\.([0-9]+)\.([0-9]+)"$', text, re.M)
    if found is None:
        raise SystemExit('pyproject.toml has no version')
    old = '.'.join(found.groups())
    new = f'{found[1]}.{found[2]}.{int(found[3]) + 1}'
    source = module.read_text(encoding='utf-8')
    if f'__version__ = "{old}"' not in source:
        raise SystemExit('pyproject.toml and __init__.py versions differ')
    project.write_text(text.replace(f'version = "{old}"', f'version = "{new}"', 1), encoding='utf-8')
    module.write_text(source.replace(f'__version__ = "{old}"', f'__version__ = "{new}"', 1), encoding='utf-8')
    # The version the tests expect (docs/releasing.md): exact quoted literals only.
    for path in sorted((root / 'tests').glob('*.py')):
        content = path.read_text(encoding='utf-8')
        changed = content.replace(f'"{old}"', f'"{new}"').replace(f"'{old}'", f"'{new}'")
        if changed != content:
            path.write_text(changed, encoding='utf-8')
    return new


LIST = 'src/akdbx/card_processors.json'


def _entry(line: str) -> tuple:
    """(mode, type, object) of the list file from its `git ls-tree` line."""
    meta, _, path = line.strip('\n').partition('\t')
    parts = meta.split(' ')
    if path != LIST or len(parts) != 3:
        raise RecordError(f'{LIST} is missing')
    return tuple(parts)


def branch(pull: dict, start: str, base: str, head: str) -> None:
    """Refuse a pull request whose own change is more than the list, or whose list changed on the base."""
    files = [(f['filename'], f['status'], f.get('previous_filename')) for f in pull['files']]
    if files != [(LIST, 'modified', None)]:
        raise RecordError(f'a submission changes only {LIST}: {files}')
    start, base, head = _entry(start), _entry(base), _entry(head)
    if start != base:
        raise RecordError('the list changed on the default branch since this branch started; update the branch')
    if base[:2] != ('100644', 'blob') or head[:2] != ('100644', 'blob'):
        raise RecordError('the list must stay a regular file')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    checked = sub.add_parser('check')
    checked.add_argument('--base', type=Path, required=True)
    checked.add_argument('--head', type=Path, required=True)
    checked.add_argument('--submitters', type=Path, required=True)
    compared = sub.add_parser('branch')
    compared.add_argument('--pull', type=Path, required=True)
    for name in ('start', 'base', 'head'):
        compared.add_argument('--' + name, required=True, help='the list file\'s `git ls-tree` line at that commit')
    sub.add_parser('bump')
    args = parser.parse_args(argv)
    if args.command == 'bump':
        print(bump())
        return 0
    if args.command == 'branch':
        try:
            branch(json.loads(args.pull.read_text(encoding='utf-8')), args.start, args.base, args.head)
        except (RecordError, OSError, ValueError, KeyError, TypeError) as exc:
            print(f'submission refused: {exc}', file=sys.stderr)
            return 1
        return 0
    try:
        submission, signer = check(args.base.read_text(encoding='utf-8'), args.head.read_text(encoding='utf-8'),
                                   args.submitters.read_text(encoding='utf-8'), datetime.now(timezone.utc))
    except (RecordError, OSError, UnicodeDecodeError) as exc:
        print(f'submission refused: {exc}', file=sys.stderr)
        return 1
    print(json.dumps({'action': submission['action'], 'origin': submission['origin'], 'signer': signer}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
