"""`akdbx ssh`: list and create vault SSH keys, and set up SSH and Git signing.

Every command prints public data only: public keys, fingerprints and paths.
The private keys stay in the broker, which signs through its ssh-agent
endpoint (`akdbx serve --ssh-agent`).
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from .ssh_agent import PROTOCOL as AGENT_PROTOCOL
from .ssh_keys import KEY_TYPES, SSH_PROTOCOL

COMMAND = 'ssh'
PROGRAM_NAME = 'git-ssh-sign'
PROGRAM_MARKER = "# Written by 'akdbx ssh git-setup'."
SIGNERS_NAME = 'allowed_signers'
NOT_RUNNING = 'broker is not running; start it with --ssh-agent'


def add_parser(commands):
    ssh = commands.add_parser(COMMAND, help='SSH keys in the vault: list, create, use with ssh and sign Git commits; '
                              'private keys stay in the broker')
    sub = ssh.add_subparsers(dest='ssh_command', required=True)
    sub.add_parser('list', help='list SSH-key entries (KeeAgent format): public key, fingerprint and whether '
                   'the agent offers it')
    generate = sub.add_parser('generate', help='create a new key entry in the vault; prints only its public key')
    generate.add_argument('--title', required=True, help='title of the new entry')
    generate.add_argument('--group', required=True, help="existing group path, '' for the top level")
    generate.add_argument('--username', default='', help='optional account name for the entry')
    generate.add_argument('--type', dest='key_type', choices=KEY_TYPES, default='ed25519', help='key type (default ed25519)')
    env = sub.add_parser('env', help="print the SSH_AUTH_SOCK setting for the broker's agent "
                         '(eval it in a POSIX shell, or Invoke-Expression in PowerShell)')
    env.add_argument('--shell', choices=('sh', 'fish', 'powershell'),
                     default='powershell' if os.name == 'nt' else 'sh')
    git = sub.add_parser('git-setup', help='make Git sign commits with a vault key through the broker agent')
    git.add_argument('--key', required=True, help='key fingerprint (SHA256:...) or exact entry title from ssh list')
    scope = git.add_mutually_exclusive_group()
    scope.add_argument('--global', dest='global_scope', action='store_true', help='set it for all repositories of this user')
    scope.add_argument('--repo', type=Path, help='repository to set it for (default: the current directory)')
    git.add_argument('--no-sign-commits', dest='sign_commits', action='store_false',
                     help='set the signing key but do not sign every commit (use git commit -S)')
    git.add_argument('--sign-tags', action='store_true', help='also sign every annotated tag')
    git.add_argument('--email', help='principal for the allowed-signers file (default: git config user.email)')


def _emit(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def private_dir() -> Path:
    if os.name == 'nt':
        return Path(os.environ['LOCALAPPDATA']) / 'akdbx'
    base = os.environ.get('XDG_CONFIG_HOME', '')
    return (Path(base) if os.path.isabs(base) else Path.home() / '.config') / 'akdbx'


def _agent(request):
    """The broker's agent endpoint, or an error dict."""
    try:
        caps = request({'action': 'ping'})
    except (FileNotFoundError, ConnectionRefusedError):
        return None, {'ok': False, 'error': NOT_RUNNING}
    except Exception:
        return None, {'ok': False, 'error': 'broker connection or capability check failed'}
    if caps.get('ok') is not True or caps.get('ssh_agent_protocol') != AGENT_PROTOCOL:
        return None, {'ok': False, 'error': 'broker lacks the SSH agent; update the broker to 0.59.0 or newer'}
    if caps.get('ssh_agent') is not True and caps.get('broker_own_account') is True:
        # akdbx isolate writes the broker's start command: a restart by hand does not add the agent.
        return None, {'ok': False, 'error': 'the broker in its own account runs without its SSH agent; an '
                                            'administrator runs akdbx isolate again with --ssh-agent (0.83.0 or newer '
                                            'on Windows), or starts the broker with serve --ssh-agent'}
    if caps.get('ssh_agent') is not True or not isinstance(caps.get('ssh_auth_sock'), str):
        return None, {'ok': False, 'error': 'the broker runs without its SSH agent; restart it with '
                                            "'akdbx serve --ssh-agent' (or AKDBX_SSH_AGENT=1)"}
    return caps, None


def env_line(endpoint: str, shell: str) -> str:
    if shell == 'powershell':
        return "$env:SSH_AUTH_SOCK = '" + endpoint.replace("'", "''") + "'"
    if shell == 'fish':
        return 'set -gx SSH_AUTH_SOCK ' + shlex.quote(endpoint) + ';'
    return 'SSH_AUTH_SOCK=' + shlex.quote(endpoint) + '; export SSH_AUTH_SOCK;'


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def ssh_keygen_path() -> str | None:
    if os.name == 'nt':
        # Git for Windows' own ssh-keygen cannot reach a Windows named pipe;
        # the Windows OpenSSH client can.
        native = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'OpenSSH' / 'ssh-keygen.exe'
        return str(native).replace('\\', '/') if native.is_file() else None
    return shutil.which('ssh-keygen')


def signing_program(endpoint: str, keygen: str, *, windows: bool = os.name == 'nt') -> str:
    """The gpg.ssh.program wrapper: ssh-keygen with the broker's agent.

    Git for Windows runs it with its own sh. A native ssh-keygen.exe started
    from that sh never sees the end of a piped message, so on Windows the
    message that verify and check-novalidate read is saved to a file first.
    """
    run = _sh_quote(keygen) + ' "$@"'
    if windows:
        run = '\n'.join([
            'case "$2" in',
            '  verify|check-novalidate)',
            '    message=$(mktemp) || exit 1',
            '    cat > "$message"',
            '    ' + _sh_quote(keygen) + ' "$@" < "$message"',
            '    status=$?',
            '    rm -f "$message"',
            '    ;;',
            '  *)',
            '    ' + _sh_quote(keygen) + ' "$@"',
            '    status=$?',
            '    ;;',
            'esac'])
    else:
        run += '\nstatus=$?'
    hint = ("  echo \"akdbx: SSH signing failed. If the vault is locked, run 'akdbx status' for the unlock link;"
            " 'akdbx ssh list' shows which keys the agent offers.\" >&2")
    # Without a key in the agent, ssh-keygen would ask for a passphrase on the
    # console (Windows also without a terminal): fail at once instead.
    add = str(Path(keygen).with_name('ssh-add' + Path(keygen).suffix)).replace('\\', '/')
    check = ['if [ "$1" = "-Y" ] && [ "$2" = "sign" ] && ! ' + _sh_quote(add) + ' -L > /dev/null 2>&1 < /dev/null; then',
             hint, '  exit 1', 'fi'] if Path(add).is_file() else []
    return '\n'.join([
        '#!/bin/sh',
        PROGRAM_MARKER,
        '# Git runs it as gpg.ssh.program. It signs with the akdbx SSH agent;',
        '# the private key stays in the broker.',
        'SSH_AUTH_SOCK=' + _sh_quote(endpoint),
        'export SSH_AUTH_SOCK',
        *check,
        run,
        'if [ "$status" -ne 0 ] && [ "$1" = "-Y" ] && [ "$2" = "sign" ]; then',
        hint,
        'fi',
        'exit "$status"',
        '',
    ])


def _write_private(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name('.' + path.name + '.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), mode)
    try:
        os.write(descriptor, text.encode('utf-8'))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def _git(args, scope_args, *items, check=True):
    command = ['git', *(['-C', str(args.repo)] if args.repo is not None else []), 'config', *scope_args, *items]
    return subprocess.run(command, capture_output=True, text=True, check=check)


def _select(keys, wanted):
    by_fingerprint = [key for key in keys if key.get('fingerprint') == wanted]
    # The same key in several entries is one key; prefer an entry the agent offers.
    by_fingerprint.sort(key=lambda key: key.get('agent') is not True)
    matches = by_fingerprint[:1] or [key for key in keys if key.get('title') == wanted]
    if len(matches) != 1:
        return None, ('no key has that fingerprint or title' if not matches
                      else 'several keys have that title; use the fingerprint')
    key = matches[0]
    if key.get('agent') is not True:
        return None, 'the agent does not offer this key: ' + str(key.get('reason', 'unknown reason'))
    return key, None


def program_path(folder: Path, endpoint: str) -> Path:
    """One wrapper per agent endpoint, so repositories set up for different brokers keep their own."""
    return folder / (PROGRAM_NAME + '-' + hashlib.sha256(endpoint.encode('utf-8')).hexdigest()[:12])


CONDITIONAL = 'conditional'


def _configured_signers(args, scope_args, folder: Path) -> str | None:
    """An allowed-signers file Git already uses for this setup, other than akdbx's own.

    Git itself reports every value with its scope (system, global including the
    XDG file and includes, local, worktree). Repository setup sees the values
    that apply in that repository. Global setup cannot see values that a
    conditional include (includeIf) applies only in some folders, so with any
    such include it returns CONDITIONAL and sets nothing.
    """
    def rows(*items):
        found = _git(args, [], '--show-scope', *items, check=False)
        return [row.partition('\t')[::2] for row in found.stdout.splitlines()] if found.returncode == 0 else []

    wide = scope_args == ['--global']
    if wide and any(scope in {'system', 'global'} for scope, _ in rows('--name-only', '--get-regexp', r'^includeif\.')):
        return CONDITIONAL
    values = [value.strip() for scope, value in rows('--get-all', 'gpg.ssh.allowedSignersFile')
              if value.strip() and (not wide or scope in {'system', 'global'})]
    own = str(folder / SIGNERS_NAME).replace('\\', '/')
    # The last value is the one Git uses.
    return values[-1] if values and values[-1].replace('\\', '/') != own else None


def git_setup(args, request) -> int:
    caps, error = _agent(request)
    if error:
        _emit(error)
        return 1
    if caps.get('locked') is not False:
        _emit({'ok': False, 'error': 'vault locked; unlock it first (akdbx status shows the link)'})
        return 1
    listed = request({'action': 'ssh-list'})
    if listed.get('ok') is not True:
        _emit({'ok': False, 'error': listed.get('error', 'SSH key list failed')})
        return 1
    key, error = _select(listed.get('keys', []), args.key)
    if error:
        _emit({'ok': False, 'error': error})
        return 1
    if shutil.which('git') is None:
        _emit({'ok': False, 'error': 'git is not installed'})
        return 1
    keygen = ssh_keygen_path()
    if keygen is None:
        _emit({'ok': False, 'error': 'ssh-keygen (OpenSSH 8.2 or newer) is not installed'
                                     + ('; install the Windows OpenSSH client' if os.name == 'nt' else '')})
        return 1
    scope_args = ['--global'] if args.global_scope else ['--local']
    if not args.global_scope:
        inside = subprocess.run(['git', *(['-C', str(args.repo)] if args.repo is not None else []),
                                 'rev-parse', '--git-dir'], capture_output=True, text=True)
        if inside.returncode != 0:
            _emit({'ok': False, 'error': 'not a Git repository; use --repo PATH or --global'})
            return 1
    folder = private_dir()
    program = program_path(folder, caps['ssh_auth_sock'])
    if program.exists() and PROGRAM_MARKER not in program.read_text(encoding='utf-8', errors='replace'):
        _emit({'ok': False, 'error': f'{program} exists and was not written by akdbx; move it and run again'})
        return 1
    _write_private(program, signing_program(caps['ssh_auth_sock'], keygen), 0o700)
    email = args.email
    if email is None:
        found = _git(args, [], 'user.email', check=False)
        email = found.stdout.strip() if found.returncode == 0 else ''
    signers, kept, line = None, None, None
    if email:
        line = f'{email} namespaces="git" {key["public_key"]}'
        # A file the user already set (for example with teammates' keys and their limits) stays as it is.
        kept = _configured_signers(args, scope_args, folder)
        if kept is None:
            signers = folder / SIGNERS_NAME
            existing = signers.read_text(encoding='utf-8').splitlines() if signers.exists() else []
            if line not in existing:
                _write_private(signers, '\n'.join([*existing, line]) + '\n', 0o600)
    program_value = str(program).replace('\\', '/') if os.name == 'nt' else str(program)
    settings = [('gpg.format', 'ssh'), ('user.signingkey', 'key::' + key['public_key']),
                ('gpg.ssh.program', program_value)]
    if signers is not None:
        settings.append(('gpg.ssh.allowedSignersFile', str(signers).replace('\\', '/') if os.name == 'nt' else str(signers)))
    settings.append(('commit.gpgsign', 'true' if args.sign_commits else 'false'))
    if args.sign_tags:
        settings.append(('tag.gpgsign', 'true'))
    done = []
    for name, value in settings:
        try:
            _git(args, scope_args, name, value)
        except subprocess.CalledProcessError as exc:
            _emit({'ok': False, 'error': f'git config {name} failed: ' + (exc.stderr or '').strip()[:300], 'set': done})
            return 1
        done.append(name)
    _emit({'ok': True, 'scope': 'global' if args.global_scope else 'repository',
           'fingerprint': key['fingerprint'], 'public_key': key['public_key'], 'program': str(program),
           'allowed_signers': str(signers) if signers is not None else None,
           'sign_commits': args.sign_commits, 'sign_tags': args.sign_tags,
           'set': [name for name, _ in settings],
           **({'allowed_signers_kept': None if kept == CONDITIONAL else kept,
               'note': ('Your Git config has conditional includes (includeIf), so akdbx cannot tell which '
                        'allowed-signers file applies where and set none. ' if kept == CONDITIONAL else
                        'Git already uses that allowed-signers file; akdbx did not change it. ')
                       + 'Add this line to the allowed-signers file you use so git verify-commit accepts the key: '
                       + line} if kept is not None else {})})
    return 0


def run(args, request) -> int:
    command = args.ssh_command
    if command == 'git-setup':
        return git_setup(args, request)
    if command == 'env':
        caps, error = _agent(request)
        if error:
            print(error['error'], file=sys.stderr)
            return 1
        print(env_line(caps['ssh_auth_sock'], args.shell))
        return 0
    try:
        if command == 'list':
            response = request({'action': 'ssh-list'})
        else:
            response = request({'action': 'ssh-generate', 'ssh_key_protocol': SSH_PROTOCOL, 'title': args.title,
                                'group': args.group, 'username': args.username, 'key_type': args.key_type},
                               timeout=240)
    except (FileNotFoundError, ConnectionRefusedError):
        _emit({'ok': False, 'error': 'broker is not running'})
        return 1
    except Exception:
        _emit({'ok': False, 'error': 'broker request failed' + ('; check ssh list before any retry'
                                                                  if command == 'generate' else '')})
        return 1
    _emit(response)
    return 0 if response.get('ok') is True else 1
