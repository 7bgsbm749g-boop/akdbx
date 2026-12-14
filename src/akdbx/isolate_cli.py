"""`sudo akdbx isolate`: run a desktop user's broker in its own system account (Linux).

Programs of the desktop user can stop a broker that runs as that user, change
the files that start it, and start a fake broker with a fake unlock page. This
command moves the broker into a system account that those programs cannot
reach: it creates the account, installs akdbx in a folder that only root can
change, writes a system unit and the trust file that the user's CLI and
browser extension host follow, and gives the account the vault (in place,
with POSIX ACLs, or as a copy in the account's home). `--undo` gives the
broker back to the user.

The command runs as root and works on the user's files only through file
descriptors that it opened without following symbolic links. It checks what
it can before the first change, and it writes a root-owned record before the
first change and after the last, so that `--undo` can reverse an interrupted
run too.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from . import __version__, posix_acl
from .setup_cli import run_command, shell_command, systemd_environment, systemd_exec

COMMAND = 'isolate'
MARKER = 'akdbx-isolate'
ACCOUNT_PREFIX = 'akdbx-'
ACCOUNT_NAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
USER_UNIT = 'akdbx.service'
RELEASE_URL = 'https://github.com/7bgsbm749g-boop/akdbx/releases/download/v{version}/{name}'
WHEEL_LIMIT = 64 * 1024 * 1024
SUMS_LIMIT = 64 * 1024
STATE_LIMIT = 64 * 1024
RECORD_VERSION = 1
START_TIMEOUT = 30
PLACES = ('keep', 'move')
ACCESS = ('tailscale', 'relay')
TAILNET_NAME = re.compile(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+')
LOCAL_REFUSAL = (
    'local access cannot be isolated: when the broker is stopped, a program of your user can serve a fake page '
    'on its loopback port, with a certificate from your own mkcert authority. Use --access tailscale (Tailscale '
    'Serve to the broker\'s Unix socket, which only root can reach) or --access relay.')
FIXED = ('the vault, its key file and the vault place stay as they are while the broker runs in its own account: '
         'run akdbx isolate --undo first, then isolate again with the new values')
NO_NAME = {'present': False, 'enabled': False, 'active': False}


def add_parser(commands):
    command = commands.add_parser(
        COMMAND, help='Linux, as root: run a desktop user\'s broker in its own system account',
        description=(
            'Run as root (for example sudo "$(command -v akdbx)" isolate). Creates the system account '
            'akdbx-USER, installs akdbx for it in /opt/akdbx/venv from the release wheel (checked against the '
            "release's SHA256SUMS) or --wheel, stops the user's own broker, gives the account the vault, writes "
            'and starts the system unit akdbx-USER.service, and writes /etc/akdbx/client-UID.json so that the '
            "user's CLI and browser extension host use that broker. Run it again to update the install, the access "
            'or the SSH agent. Values come from the flags, then from the last run, then from the answers that '
            'akdbx setup saved for the user.'))
    command.add_argument('--user', help='desktop user to serve (default: the user who ran sudo)')
    command.add_argument('--vault', type=Path, help='the vault (default: the one akdbx setup saved)')
    command.add_argument('--keyfile', type=Path, help='key file of the vault (default: the one akdbx setup saved)')
    command.add_argument('--no-keyfile', action='store_true', help='the vault has no key file')
    command.add_argument('--vault-place', choices=PLACES, default=None,
                         help=('keep (default): the vault stays in your folder, and POSIX ACLs give the broker account '
                               'access, so KeePassXC and sync tools keep working; move: the broker account gets its '
                               'own copy in its home, and your file is no longer used until --undo copies it back'))
    command.add_argument('--access', choices=ACCESS,
                         help='how the unlock page is reached (default: the one akdbx setup saved; local is refused)')
    command.add_argument('--tailscale-name', help="this computer's MagicDNS name, for example node.tailnet.ts.net")
    command.add_argument('--tailnet-port', type=int, help='tailnet HTTPS port of the page (default 9443)')
    command.add_argument('--relay-url', help='relay control URL for a new relay registration of the broker account')
    command.add_argument('--ssh-agent', action='store_true', default=None, help='the broker also serves its SSH agent')
    command.add_argument('--no-ssh-agent', action='store_false', dest='ssh_agent')
    command.add_argument('--wheel', type=Path, help='install this akdbx wheel instead of the release wheel')
    command.add_argument('--python', type=Path, default=Path('/usr/bin/python3'),
                         help='root-owned Python for the install (default /usr/bin/python3)')
    command.add_argument('--undo', action='store_true',
                         help=("stop the broker account's unit, remove the trust file, give the vault back (its "
                               "ownership and ACL entries, or the moved copy) and start the user's own broker "
                               'again if it ran before; the account, its home and the install stay'))
    command.add_argument('--dry-run', action='store_true', help='show the planned changes; change nothing')
    command.add_argument('--json', action='store_true', help='print a machine-readable summary on stdout')


class Refusal(Exception):
    """A reason to stop before (or between) changes; the message says what to do."""


class Paths:
    """System locations; a test points them into a temporary folder."""

    def __init__(self, root=Path('/')):
        root = Path(root)
        self.etc = root / 'etc' / 'akdbx'
        self.units = root / 'etc' / 'systemd' / 'system'
        self.homes = root / 'var' / 'lib' / 'akdbx'
        self.install = root / 'opt' / 'akdbx'
        self.run = root / 'run'

    def trust(self, uid):
        return self.etc / f'client-{uid}.json'

    def record(self, uid):
        return self.etc / f'isolated-{uid}.json'


# ----- files, opened without following links ---------------------------------

# Linux flags; the module also loads on Windows, where the command refuses at once.
_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
O_DIR = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | _NOFOLLOW
O_FILE = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | _NOFOLLOW
COPY_CHUNK = 1024 * 1024


class Chain:
    """Open file descriptors of an absolute path's folders and its last part, opened without following links."""

    def __init__(self, path, *, directory=False):
        path = Path(path)
        if not path.is_absolute() or '..' in path.parts or str(path) != os.path.normpath(path):
            raise Refusal(f'{path}: use an absolute path without "." or ".." parts')
        self.path = path
        self.items = []  # (path, fd, stat)
        current = os.open('/', O_DIR)
        self.items.append((Path('/'), current, os.fstat(current)))
        try:
            for index, part in enumerate(path.parts[1:]):
                last = index == len(path.parts) - 2
                try:
                    current = os.open(part, O_DIR if (directory or not last) else O_FILE, dir_fd=current)
                except OSError as exc:
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        raise Refusal(f'{path}: a part of this path is a symbolic link or not a folder') from None
                    raise
                sub = Path(*path.parts[:index + 2])
                self.items.append((sub, current, os.fstat(current)))
        except BaseException:
            self.close()
            raise

    @property
    def leaf(self):
        return self.items[-1]

    @property
    def folders(self):
        return self.items[:-1]

    def close(self):
        for _, fd, _ in self.items:
            os.close(fd)
        self.items = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def chown_tree(directory, name, uid, gid, changed):
    """Give ``name`` in an open folder, and everything below it, to ``uid``; links are left alone."""
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        return
    if (info.st_uid, info.st_gid) != (uid, gid):
        os.chown(name, uid, gid, dir_fd=directory, follow_symlinks=False)
        changed.append(name)
    if stat.S_ISDIR(info.st_mode):
        fd = os.open(name, O_DIR, dir_fd=directory)
        try:
            for child in os.listdir(fd):
                chown_tree(fd, child, uid, gid, changed)
        finally:
            os.close(fd)


def _exists(name, folder):
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def copy_file(source, folder, name, uid, gid, mode=0o600):
    """Copy the open regular file ``source`` to ``name`` in the open ``folder``: the whole file or nothing.

    The bytes go to a new private file beside the target; a rename then puts
    the complete copy in place (and replaces an earlier file of that name).
    """
    if not stat.S_ISREG(os.fstat(source).st_mode):
        raise Refusal(f'{name}: the source is not a regular file')
    temporary = f'.{name}.akdbx-copy-{secrets.token_hex(8)}'
    out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=folder)
    try:
        try:
            os.lseek(source, 0, os.SEEK_SET)
            with os.fdopen(os.dup(out), 'wb') as stream:  # a buffered writer writes every byte or raises
                while chunk := os.read(source, COPY_CHUNK):
                    stream.write(chunk)
            os.fchown(out, uid, gid)
            os.fchmod(out, mode)
            os.fsync(out)
        finally:
            os.close(out)
        os.replace(temporary, name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=folder)
        except FileNotFoundError:
            pass
        raise
    os.fsync(folder)


def copy_tree(source_folder, name, folder, uid, gid, *, replace=False):
    """Copy a file or folder ``name`` (links are left out) between two open folders; the copies belong to ``uid``.

    Files that exist in the target stay unless ``replace`` is set.
    """
    info = os.stat(name, dir_fd=source_folder, follow_symlinks=False)
    if stat.S_ISREG(info.st_mode):
        if replace or not _exists(name, folder):
            fd = os.open(name, O_FILE, dir_fd=source_folder)
            try:
                copy_file(fd, folder, name, uid, gid)
            finally:
                os.close(fd)
    elif stat.S_ISDIR(info.st_mode):
        if not _exists(name, folder):
            os.mkdir(name, 0o700, dir_fd=folder)
        source = os.open(name, O_DIR, dir_fd=source_folder)
        try:
            target = os.open(name, O_DIR, dir_fd=folder)
            try:
                os.fchown(target, uid, gid)
                for child in os.listdir(source):
                    copy_tree(source, child, target, uid, gid, replace=replace)
            finally:
                os.close(target)
        finally:
            os.close(source)


def _digest(fd):
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while chunk := os.read(fd, COPY_CHUNK):
        digest.update(chunk)
    return digest.digest()


def _stamp():
    return time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())


def recovery_files(vault_name):
    """A test for the names of a vault's merge records and snapshot locator, which go with a copy of the vault."""
    return lambda name: (name.startswith('.' + vault_name + '.akdbx-merge-')
                         or name == '.' + vault_name + '.akdbx-admission.json')


def read_private_json(path, uid):
    """A small JSON object from a regular file of ``uid`` (None when it does not exist)."""
    try:
        chain = Chain(path)
    except FileNotFoundError:
        return None
    with chain:
        _, fd, info = chain.leaf
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > STATE_LIMIT:
            raise Refusal(f'{path} is not a small regular file of its user')
        data = os.read(fd, STATE_LIMIT + 1)
    value = json.loads(data)
    if not isinstance(value, dict):
        raise Refusal(f'{path} does not hold a JSON object')
    return value


def write_root_file(path, text, mode=0o644):
    """Write a root-owned file by a private temporary file and a rename."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    temporary = path.with_name('.' + path.name + '.tmp')
    temporary.unlink(missing_ok=True)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def unit_text(account, home, runtime, argv):
    """The system unit of the broker account."""
    lines = [
        f'# {MARKER}: written by sudo akdbx isolate. Run it again to change it, or with --undo to remove it.',
        '[Unit]',
        f'Description=akdbx broker in its own account ({account})',
        'Wants=network-online.target',
        'After=network-online.target',
        '',
        '[Service]',
        'Type=simple',
        f'User={account}',
        f'Group={account}',
        systemd_environment('HOME', home),
        systemd_environment('LANG', 'C.UTF-8'),
        f'RuntimeDirectory={runtime}',
        'RuntimeDirectoryMode=0711',
        'UMask=0077',
        'NoNewPrivileges=yes',
        'ExecStart=' + systemd_exec(argv),
        # Exit status 2 is a refusal (for example untrusted files): restarting would only repeat it.
        'Restart=on-failure',
        'RestartSec=10',
        'RestartPreventExitStatus=2',
        '',
        '[Install]',
        'WantedBy=multi-user.target',
        '',
    ]
    return '\n'.join(lines)


# ----- the run --------------------------------------------------------------


class Isolation:
    def __init__(self, args, *, runner=run_command, paths=None, users=None, euid=None, which=shutil.which,
                 sleep=time.sleep, fetch=None, out=sys.stdout, platform=sys.platform):
        if users is None and platform == 'linux':
            import pwd as users
        euid = euid or getattr(os, 'geteuid', lambda: -1)
        self.args, self.runner, self.paths, self.users = args, runner, paths or Paths(), users
        self.euid, self.which, self.sleep, self.out, self.platform = euid, which, sleep, out, platform
        self.fetch = fetch or self._fetch
        self.dry = bool(args.dry_run)
        self.changes, self.notes, self.next = [], [], []
        self.installed = self.install_needed = self.relay_changed = self.touched = self.moved = False
        self.recorded = False  # a record of this run exists: --undo can reverse it
        self.granted, self.snapshots = [], []
        self.previous = None
        self.unit_state = self.user_unit = NO_NAME
        self.wheel_path = self.workdir = self.base_python = None
        self._config_home = None
        self.ssh_socket = None
        self.root_uid = 0  # the owner of the record file

    # -- output
    def say(self, text):
        if not self.args.json:
            print(text, file=self.out, flush=True)

    def change(self, text, action=None):
        """Record one change; run it unless this is a dry run."""
        self.changes.append(text)
        self.say(('would ' if self.dry else '') + text)
        if action is not None and not self.dry:
            return action()
        return None

    def note(self, text):
        self.notes.append(text)
        self.say('note: ' + text)

    # -- commands
    def run(self, argv, *, timeout=120, umask=None):
        return self.runner(argv, timeout=timeout, umask=umask)

    def checked(self, argv, *, timeout=120, umask=None):
        result = self.run(argv, timeout=timeout, umask=umask)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or '').strip()[-400:] or f'exit status {result.returncode}'
            raise Refusal(f'{shell_command(argv, False)} failed: {detail}')
        return result

    def tool(self, name):
        found = self.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin')
        if not found:
            raise Refusal(f'this system has no {name}')
        return found

    def as_account(self, *argv):
        return [self.tool('runuser'), '-u', self.account, '--', 'env', '-i', f'HOME={self.home}',
                'PATH=/usr/bin:/bin', 'LANG=C.UTF-8', *map(str, argv)]

    def as_user(self, *argv):
        return [self.tool('runuser'), '-u', self.user.pw_name, '--', 'env', '-i', f'HOME={self.user.pw_dir}',
                'PATH=/usr/bin:/bin', 'LANG=C.UTF-8', *map(str, argv)]

    def user_systemctl(self, *argv):
        return [self.tool('systemctl'), '--user', '-M', self.user.pw_name + '@', *argv]

    # -- who and what
    def resolve(self):
        if self.platform != 'linux':
            raise Refusal('akdbx isolate is for Linux; Windows and macOS isolation come later')
        if self.euid() != 0:
            raise Refusal('run akdbx isolate as root, for example: sudo "$(command -v akdbx)" isolate')
        name = self.args.user or os.environ.get('SUDO_USER')
        if not name:
            raise Refusal('name the desktop user with --user (or run it with sudo from that user)')
        try:
            self.user = self.users.getpwnam(name)
        except KeyError:
            raise Refusal(f'no user {name!r}') from None
        if self.user.pw_uid == 0:
            raise Refusal('the desktop user must not be root')
        self.account = ACCOUNT_PREFIX + self.user.pw_name
        if not ACCOUNT_NAME.fullmatch(self.account):
            raise Refusal(f'the account name {self.account!r} is not a valid user name (at most 32 characters)')
        self.home = self.paths.homes / self.user.pw_name
        self.runtime = 'akdbx-' + self.user.pw_name
        self.socket = self.paths.run / self.runtime / 'akdbx.sock'
        self.venv = self.paths.install / 'venv'
        self.python = self.venv / 'bin' / 'python'
        self.unit_name = f'akdbx-{self.user.pw_name}.service'
        self.unit_path = self.paths.units / self.unit_name

    def absolute(self, value):
        """A path of the desktop user as an absolute path (``~`` is that user's home, not root's)."""
        text = str(value)
        if text == '~' or text.startswith('~/'):
            text = self.user.pw_dir + text[1:]
        return Path(os.path.normpath(os.path.abspath(text)))

    def config_home(self):
        """The user's XDG config folder, as their service manager knows it (setup puts its files there)."""
        if self._config_home is None:
            result = self.run(self.user_systemctl('show-environment'), timeout=30)
            base = ''
            if result.returncode == 0:
                base = next((line.split('=', 1)[1] for line in result.stdout.splitlines()
                             if line.startswith('XDG_CONFIG_HOME=')), '')
            self._config_home = Path(base) if os.path.isabs(base) else Path(self.user.pw_dir) / '.config'
        return self._config_home

    def saved_answers(self):
        """The answers that `akdbx setup` saved for the desktop user (empty when there are none)."""
        path = self.config_home() / 'akdbx' / 'setup.json'
        try:
            return read_private_json(path, self.user.pw_uid) or {}
        except (Refusal, OSError, ValueError) as exc:
            self.note(f'the saved setup answers in {path} are not used ({exc})')
            return {}

    def settings(self):
        record = self.previous = self.load_record()
        prior = record or {}
        saved = self.saved_answers()
        asked_key = None if self.args.no_keyfile else (self.absolute(self.args.keyfile) if self.args.keyfile else None)
        if record is not None:
            # The vault, key file and place of the last run stay: the broker account may hold the only current copy.
            self.vault = Path(record['vault'])
            self.keyfile = Path(record['keyfile']) if record.get('keyfile') else None
            self.place = record['vault_place']
            if ((self.args.vault is not None and self.absolute(self.args.vault) != self.vault)
                    or (self.args.no_keyfile and self.keyfile is not None)
                    or (asked_key is not None and asked_key != self.keyfile)
                    or (self.args.vault_place is not None and self.args.vault_place != self.place)):
                raise Refusal(FIXED)
        else:
            vault = self.args.vault or saved.get('vault')
            if not vault:
                raise Refusal('name the vault with --vault (akdbx setup saved none for this user)')
            self.vault = self.absolute(vault)
            keyfile = None if self.args.no_keyfile else (asked_key or saved.get('keyfile'))
            self.keyfile = self.absolute(keyfile) if keyfile else None
            self.place = self.args.vault_place or 'keep'
        access = self.args.access or prior.get('access') or saved.get('access') or 'local'
        if access not in ACCESS:
            raise Refusal(LOCAL_REFUSAL if access == 'local' else
                          f'{access} access cannot be isolated; use --access tailscale or --access relay')
        self.access = access
        self.tailscale_name = self.tailnet_port = None
        if access == 'tailscale':
            name = self.args.tailscale_name or prior.get('tailscale_name') or saved.get('tailscale_name')
            port = next((value for value in (self.args.tailnet_port, prior.get('tailnet_port'),
                                             saved.get('tailnet_port')) if value is not None), 9443)
            try:
                port = int(port)
            except (TypeError, ValueError):
                port = 0
            if not name or not TAILNET_NAME.fullmatch(str(name)) or not 0 < port < 65536:
                raise Refusal('Tailscale access needs --tailscale-name (the MagicDNS name) and a --tailnet-port '
                              'from 1 to 65535')
            self.tailscale_name, self.tailnet_port = str(name), port
            self.origin = f'https://{name}' + ('' if port == 443 else f':{port}')
        else:
            self.origin = None  # the relay registration of the broker account decides it
        ssh = self.args.ssh_agent
        self.ssh_agent = bool(ssh if ssh is not None else prior.get('ssh_agent', saved.get('ssh_agent')))
        if self.place == 'keep':
            self.served_vault, self.served_key = self.vault, self.keyfile
        else:
            self.served_vault, self.served_key = self.moved_paths()

    # -- checks before the first change
    def user_unit_state(self):
        """Whether the user's own broker service exists, is enabled and runs, from their service manager."""
        result = self.run(self.user_systemctl('show', USER_UNIT, '--property=LoadState,UnitFileState,ActiveState'),
                          timeout=30)
        if result.returncode == 0:
            values = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
            if values.get('LoadState', 'not-found') == 'not-found':
                return dict(NO_NAME)
            return {'present': True, 'enabled': values.get('UnitFileState') == 'enabled',
                    'active': values.get('ActiveState') in {'active', 'activating', 'reloading'}}
        for path in {self.config_home() / 'systemd' / 'user' / USER_UNIT,
                     Path(self.user.pw_dir) / '.config' / 'systemd' / 'user' / USER_UNIT}:
            if os.path.lexists(path):
                raise Refusal(f"{path} exists, but {self.user.pw_name}'s service manager does not answer, so their "
                              f'own broker cannot be stopped or started: log in as {self.user.pw_name} (or run '
                              f'loginctl enable-linger {self.user.pw_name}) and run this again')
        return dict(NO_NAME)

    def account_uid(self):
        try:
            return self.users.getpwnam(self.account).pw_uid
        except KeyError:
            return None

    def check_files(self):
        """The vault, key file and snapshot folder must be reachable without links before anything changes."""
        if self.place == 'move' and (self.previous or {}).get('moved'):
            return  # the broker account has its copy; the user's old file is not needed
        with Chain(self.vault) as chain:
            _, _, info = chain.leaf
            owners = {self.user.pw_uid, self.account_uid()}
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in owners:
                raise Refusal(f'{self.vault} must be a regular file of {self.user.pw_name} with one link')
            snapshot = self.bound_snapshot(chain.folders[-1][1])
        if snapshot is not None and str(snapshot) not in self.snapshots:
            self.snapshots.append(str(snapshot))
        if self.keyfile is not None:
            with Chain(self.keyfile) as chain:
                if not stat.S_ISREG(chain.leaf[2].st_mode):
                    raise Refusal(f'{self.keyfile} is not a regular file')
        for snapshot in self.snapshots:
            with Chain(Path(snapshot), directory=True):
                pass

    def check_unit(self):
        if os.path.lexists(self.unit_path):
            current = self.unit_path.read_text(encoding='utf-8') if self.unit_path.is_file() else ''
            if not current.startswith(f'# {MARKER}:'):
                raise Refusal(f'{self.unit_path} exists and was not written by akdbx isolate')

    def check_python(self):
        python = Path(os.path.realpath(self.args.python))
        for folder in [*reversed(python.parents), python]:
            info = os.stat(folder)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise Refusal(f'{folder} must belong to root and be writable by root only (use --python)')
        return python

    def installed_version(self):
        if not self.python.exists():
            return None
        result = self.run([self.python, '-I', '-c', 'import akdbx; print(akdbx.__version__)'], timeout=60)
        return result.stdout.strip() if result.returncode == 0 else None

    def _fetch(self, url, limit):
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - a fixed https URL
            data = response.read(limit + 1)
        if len(data) > limit:
            raise Refusal(f'{url} is larger than expected')
        return data

    def release_wheel(self, folder):
        name = f'akdbx-{__version__}-py3-none-any.whl'
        sums = self.fetch(RELEASE_URL.format(version=__version__, name='SHA256SUMS'), SUMS_LIMIT).decode()
        expected = next((line.split()[0] for line in sums.splitlines()
                         if len(line.split()) == 2 and line.split()[1].lstrip('*') == name), None)
        if not expected or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise Refusal(f'the release SHA256SUMS of {__version__} names no {name}')
        data = self.fetch(RELEASE_URL.format(version=__version__, name=name), WHEEL_LIMIT)
        if hashlib.sha256(data).hexdigest() != expected:
            raise Refusal(f'the downloaded {name} does not match the release SHA256SUMS; nothing was installed')
        path = Path(folder) / name
        path.write_bytes(data)
        return path

    def plan_install(self):
        """Check the Python and get the wheel now, before the user's broker stops."""
        if self.args.wheel is None and self.installed_version() == __version__:
            return
        self.base_python = self.check_python()
        if self.args.wheel is not None:
            self.wheel_path = self.absolute(self.args.wheel)
            if not self.dry and not self.wheel_path.is_file():
                raise Refusal(f'{self.wheel_path} is not a file')
        elif not self.dry:
            self.workdir = tempfile.mkdtemp(prefix='akdbx-isolate-')
            self.wheel_path = self.release_wheel(self.workdir)
        self.install_needed = True

    def preflight(self):
        for name in ('systemctl', 'runuser', 'useradd'):
            self.tool(name)
        self.check_unit()
        self.check_files()
        self.plan_install()
        self.unit_state = self.user_unit_state()

    def cleanup(self):
        if self.workdir is not None:
            shutil.rmtree(self.workdir, ignore_errors=True)
            self.workdir = None

    # -- the record
    def record(self):
        return {'version': RECORD_VERSION, 'user': self.user.pw_name, 'account': self.account,
                'unit': self.unit_name, 'vault': str(self.vault),
                'keyfile': str(self.keyfile) if self.keyfile else None, 'vault_place': self.place,
                'served_vault': str(self.served_vault), 'served_keyfile': str(self.served_key) if self.served_key
                else None, 'moved': self.moved, 'access': self.access, 'origin': self.origin,
                'tailscale_name': self.tailscale_name, 'tailnet_port': self.tailnet_port, 'ssh_agent': self.ssh_agent,
                'user_unit': self.user_unit, 'granted': self.granted, 'snapshots': self.snapshots}

    def save_record(self):
        if not self.dry:
            write_root_file(self.paths.record(self.user.pw_uid), json.dumps(self.record(), indent=2) + '\n', 0o600)
            self.recorded = True

    def begin_record(self):
        """Take over what earlier runs changed, and write the record before the first change."""
        previous = self.previous or {}
        # The state of the user's own broker before the first run is what --undo gives back.
        self.user_unit = previous.get('user_unit') or self.unit_state
        self.granted = [list(item) for item in previous.get('granted', [])]
        self.snapshots = list(dict.fromkeys([*previous.get('snapshots', []), *self.snapshots]))
        self.moved = bool(previous.get('moved')) and self.place == 'move'
        self.save_record()

    def load_record(self):
        """The record of the last run for this user, or None."""
        path = self.paths.record(self.user.pw_uid)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.root_uid or info.st_mode & 0o022:
            raise Refusal(f'{path} must be a regular file of root, writable by root only')
        try:
            record = json.loads(path.read_text(encoding='utf-8'))
        except ValueError:
            record = None
        if not isinstance(record, dict) or record.get('version') != RECORD_VERSION:
            raise Refusal(f'{path} is not a record of this version of akdbx isolate')
        return record

    # -- steps
    def stop_own_broker(self):
        state = self.unit_state
        if not state['present'] or not (state['enabled'] or state['active']):
            return
        self.change(f"stop and disable {self.user.pw_name}'s own broker ({USER_UNIT})",
                    lambda: self.checked(self.user_systemctl('disable', '--now', USER_UNIT), timeout=60))

    def ensure_account(self):
        try:
            existing = self.users.getpwnam(self.account)
        except KeyError:
            existing = None
        if existing is not None and Path(existing.pw_dir) != self.home:
            raise Refusal(f'the account {self.account} exists with another home ({existing.pw_dir})')
        if existing is None:
            self.change(f'create the system account {self.account} (home {self.home})', lambda: self.checked([
                self.tool('useradd'), '--system', '--user-group', '--home-dir', str(self.home), '--no-create-home',
                '--shell', '/usr/sbin/nologin', '--comment', f'akdbx broker of {self.user.pw_name}', self.account]))

        def home():
            self.paths.homes.mkdir(parents=True, exist_ok=True, mode=0o755)
            os.chmod(self.paths.homes, 0o755)
            account = self.users.getpwnam(self.account)
            self.home.mkdir(mode=0o700, exist_ok=True)
            try:
                fd = os.open(self.home, O_DIR)
            except OSError:
                raise Refusal(f'{self.home} is not a folder') from None
            try:
                os.fchown(fd, account.pw_uid, account.pw_gid)
                os.fchmod(fd, 0o700)
            finally:
                os.close(fd)
        if existing is None or not self.home.is_dir():
            self.change(f'create the private home {self.home} (mode 0700)', home)
        elif not self.dry:
            home()

    def account_ids(self):
        if self.dry:
            try:
                account = self.users.getpwnam(self.account)
            except KeyError:
                return None, None
        else:
            account = self.users.getpwnam(self.account)
        return account.pw_uid, account.pw_gid

    def install(self):
        if not self.install_needed:
            return
        source = str(self.wheel_path) if self.args.wheel else f'the {__version__} release wheel (checked against SHA256SUMS)'

        def install():
            self.paths.install.mkdir(parents=True, exist_ok=True, mode=0o755)
            if not self.python.exists():
                self.checked([self.base_python, '-m', 'venv', self.venv], umask=0o022, timeout=300)
            pip = [self.python, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input']
            self.checked([*pip, '--upgrade', self.wheel_path], umask=0o022, timeout=900)
            # The same version from another build (an explicit --wheel) replaces the installed files.
            self.checked([*pip, '--force-reinstall', '--no-deps', self.wheel_path], umask=0o022, timeout=300)
        self.change(f'install akdbx in {self.venv} from {source}', install)
        self.installed = True

    # -- the vault
    def grant(self, path, fd, uid, perms, kind):
        """Give ``uid`` the ``perms`` (``kind``: access, default or default-user); record what it was before."""
        default = kind != 'access'
        known = any(item[:2] == [str(path), kind] for item in self.granted)
        existed, before = posix_acl.entry(fd, uid, default=default)
        if not posix_acl.grant(fd, uid, perms, default=default):
            return False
        if not known:
            self.granted.append([str(path), kind, before, existed])
        return True

    def grant_folders(self, items, uid):
        # Only folders of the desktop user get an entry; the broker needs read and search on each.
        for path, fd, info in items:
            if info.st_uid == self.user.pw_uid:
                self.grant(path, fd, uid, posix_acl.READ | posix_acl.EXECUTE, 'access')

    def keep_vault(self, uid, gid):
        """Give the broker account the vault in place: ACLs, and the vault's akdbx files."""
        rwx = posix_acl.READ | posix_acl.WRITE | posix_acl.EXECUTE
        rw = posix_acl.READ | posix_acl.WRITE
        changed = []
        with Chain(self.vault) as chain:
            path, fd, info = chain.leaf
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in {self.user.pw_uid, uid}:
                raise Refusal(f'{self.vault} must be a regular file of {self.user.pw_name} with one link')
            folder_path, folder, _ = chain.folders[-1]
            self.grant_folders(chain.folders[1:-1], uid)
            self.grant(folder_path, folder, uid, rwx, 'access')
            self.grant(folder_path, folder, uid, rw, 'default')
            self.grant(folder_path, folder, self.user.pw_uid, rw, 'default-user')
            # A vault that the broker saved belongs to the account already. An entry would only change the file's
            # ctime, which the running broker reads as a change on disk.
            if info.st_uid != uid and self.grant(path, fd, uid, rw, 'access'):
                self.touched = True
            prefix = '.' + self.vault.name + '.akdbx'
            for name in os.listdir(folder):
                if name.startswith(prefix):
                    chown_tree(folder, name, uid, gid, changed)
        if self.keyfile is not None:
            with Chain(self.keyfile) as chain:
                self.grant_folders(chain.folders[1:], uid)
                if self.grant(chain.leaf[0], chain.leaf[1], uid, posix_acl.READ, 'access'):
                    self.touched = True
        return changed

    def give_snapshots(self, uid, gid):
        changed = []
        for snapshot in map(Path, self.snapshots):
            with Chain(snapshot, directory=True) as chain:
                self.grant_folders(chain.folders[1:], uid)
                chown_tree(chain.folders[-1][1], snapshot.name, uid, gid, changed)
        return changed

    def bound_snapshot(self, folder):
        """The external snapshot folder that `admit --snapshot-dir` bound to this vault, or None."""
        name = '.' + self.vault.name + '.akdbx-admission.json'
        try:
            fd = os.open(name, O_FILE, dir_fd=folder)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise Refusal(f'{name} beside the vault is not a regular file')
            try:
                value = json.loads(stream.read(4096))['snapshot_directory']
            except (ValueError, KeyError, TypeError):
                raise Refusal(f'{name} beside the vault is not a valid snapshot locator') from None
        if not isinstance(value, str) or not os.path.isabs(value) or value != os.path.normpath(value):
            raise Refusal(f'{name} beside the vault names no absolute folder')
        return Path(value)

    def moved_paths(self):
        folder = self.home / 'vault'
        return folder / self.vault.name, (folder / ('key-' + self.keyfile.name) if self.keyfile is not None else None)

    def move_vault(self, uid, gid):
        """Copy the vault, its key file and its merge records into the broker account's home.

        The user's files stay as they are. A copy from an earlier run is used
        only when the record says that this run's vault made it; any other
        folder there is kept under a new name.
        """
        target, key_target = self.moved_paths()
        if self.moved:
            return
        with Chain(self.home, directory=True) as home:
            home_fd = home.leaf[1]
            if _exists('vault', home_fd):
                aside = f'vault.previous-{_stamp()}'
                os.rename('vault', aside, src_dir_fd=home_fd, dst_dir_fd=home_fd)
                self.note(f'the earlier copy in {target.parent} is kept as {self.home / aside}')
            os.mkdir('vault', 0o700, dir_fd=home_fd)
            folder = os.open('vault', O_DIR, dir_fd=home_fd)
            try:
                os.fchown(folder, uid, gid)
                with Chain(self.vault) as source:
                    source_folder = source.folders[-1][1]
                    for name in sorted(filter(recovery_files(self.vault.name), os.listdir(source_folder))):
                        copy_tree(source_folder, name, folder, uid, gid)
                    if self.keyfile is not None:
                        with Chain(self.keyfile) as key:
                            copy_file(key.leaf[1], folder, key_target.name, uid, gid)
                    # The vault comes last: its copy marks a complete move.
                    copy_file(source.leaf[1], folder, target.name, uid, gid)
            finally:
                os.close(folder)
        self.moved = True

    # -- access, unit and trust
    def relay_origin(self):
        argv = [self.python, '-I', '-m', 'akdbx.cli', '--socket', self.socket, 'relay', 'enable']
        if self.args.relay_url:
            argv += ['--relay', self.args.relay_url]
        result = self.run(self.as_account(*argv), timeout=600)
        try:
            value = json.loads(result.stdout)
        except ValueError:
            value = {}
        if result.returncode != 0 or not value.get('ok') or not str(value.get('origin', '')).startswith('https://'):
            raise Refusal('the broker account could not enable its relay: '
                          + (value.get('error') or (result.stderr or '').strip()[-300:] or 'no answer'))
        self.relay_changed = bool(value.get('changed', True))
        return value['origin']

    def serve_argv(self):
        argv = [str(self.python), '-I', '-m', 'akdbx.cli', '--socket', str(self.socket)]
        if self.access == 'tailscale':
            argv += ['--unlock-origin', self.origin]
        # Pending unlock subscriptions must outlive a restart; the runtime folder does not.
        argv += ['serve', str(self.served_vault), '--client-uid', str(self.user.pw_uid), '--no-print-unlock-link',
                 '--default-fill-route', 'extension', '--notification-state',
                 str(self.home / 'unlock-notifications.json')]
        if self.access == 'relay':
            argv += ['--relay']
        if self.served_key is not None:
            argv += ['--keyfile', str(self.served_key)]
        if self.ssh_agent:
            argv += ['--ssh-agent']
        return argv

    def write_unit(self, text):
        self.check_unit()
        current = self.unit_path.read_text(encoding='utf-8') if self.unit_path.is_file() else None
        if current == text:
            return False
        self.change(f'write the system unit {self.unit_path}', lambda: write_root_file(self.unit_path, text))
        return True

    def write_if_changed(self, path, text, what):
        try:
            if path.read_text(encoding='utf-8') == text:
                return
        except FileNotFoundError:
            pass
        self.change(f'write {what} {path}', lambda: write_root_file(path, text))

    def trust_text(self, uid):
        return json.dumps({'version': 1, 'broker_uid': uid, 'socket': str(self.socket),
                           'unlock_origin': self.origin}, indent=2) + '\n'

    def wait_and_check(self):
        """Ask the broker for its status as the desktop user until it answers (or the start time ends)."""
        deadline = time.monotonic() + START_TIMEOUT
        detail = f'{self.socket} does not exist'
        while True:
            if self.socket.exists():
                result = self.run(self.as_user(self.python, '-I', '-m', 'akdbx.cli', 'status'), timeout=60)
                try:
                    value = json.loads(result.stdout)
                except ValueError:
                    value = None
                if isinstance(value, dict) and value.get('ok'):
                    break
                detail = (result.stderr or '').strip()[-300:] or result.stdout.strip()[-300:] or 'no answer'
            if time.monotonic() > deadline:
                raise Refusal(f'{self.user.pw_name} could not reach the isolated broker ({detail}); '
                              f'see journalctl -u {self.unit_name}')
            self.sleep(0.5)
        if self.ssh_agent:
            if value.get('ssh_agent') and value.get('ssh_auth_sock'):
                self.ssh_socket = value['ssh_auth_sock']
            else:
                self.note(f'the broker runs without its SSH agent; see journalctl -u {self.unit_name}')
        return value

    def location_problem(self):
        """Why the broker account could not open or save the vault (metadata only): (kind, text) or None."""
        script = ('import sys; from pathlib import Path; from akdbx import runtime; '
                  'runtime.set_client_uid(int(sys.argv[2])); from akdbx.persistence import VaultStore; '
                  'store = VaultStore(Path(sys.argv[1])); problem = store.check_location(); '
                  'len(sys.argv) > 3 and store.check_keyfile_location(sys.argv[3]); print(problem or "")')
        argv = [self.python, '-I', '-c', script, self.served_vault, self.user.pw_uid]
        if self.served_key is not None:
            argv.append(self.served_key)
        result = self.run(self.as_account(*argv), timeout=60)
        if result.returncode != 0:
            lines = (result.stderr or '').strip().splitlines()
            return 'open', (lines[-1] if lines else 'no answer')
        text = result.stdout.strip()
        return ('save', text) if text else None

    def own_code_note(self):
        """Say when this command runs from files that a user other than root can change."""
        here = Path(__file__).resolve()
        for folder in [*here.parents, here]:
            info = os.stat(folder)
            if info.st_uid != 0 or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
                self.note(f'this akdbx runs from {here.parent}, which another user than root can change; '
                          f'after this run, use {self.venv / "bin" / "akdbx"}')
                return

    def execute(self):
        self.resolve()
        self.own_code_note()
        self.settings()
        self.preflight()
        self.begin_record()
        try:
            self.stop_own_broker()
            self.ensure_account()
            uid, gid = self.account_ids()
            self.install()
            if self.place == 'keep':
                self.change(f'give {self.account} access to {self.vault} in place (POSIX ACLs) and its akdbx files',
                            lambda: self.keep_vault(uid, gid))
            elif not self.moved:
                self.change(f'copy {self.vault} and its merge records into {self.served_vault.parent} (your file is '
                            'not used until --undo copies the vault back)', lambda: self.move_vault(uid, gid))
            if self.snapshots:
                self.change(f'give {self.account} the snapshot folder {", ".join(self.snapshots)}',
                            lambda: self.give_snapshots(uid, gid))
            if self.access == 'relay':
                if self.dry:
                    self.change(f'enable the relay registration of {self.account}')
                    self.origin = 'https://NEW-NAME.<relay>'
                else:
                    self.origin = self.change(f'enable the relay registration of {self.account}', self.relay_origin)
            unit_changed = self.write_unit(unit_text(self.account, self.home, self.runtime, self.serve_argv()))
            if not self.dry:
                problem = self.location_problem()
                if problem and problem[0] == 'open':
                    self.note(f'the broker account cannot open the vault or its key file: {problem[1]}')
                elif problem:
                    self.note(f'the broker can open the vault but not save it: {problem[1]}')
            self.write_if_changed(self.paths.trust(self.user.pw_uid), self.trust_text(uid), 'the trust file')
        finally:
            self.save_record()
        # A changed unit, install, relay registration or vault file needs a restart (the vault is then locked again).
        restart = unit_changed or self.installed or self.touched or self.access == 'relay' and self.relay_changed
        verb = 'restart' if restart else 'start'
        systemctl = self.tool('systemctl')

        def start():
            self.checked([systemctl, 'daemon-reload'], timeout=60)
            self.checked([systemctl, 'enable', self.unit_name], timeout=60)
            self.checked([systemctl, verb, self.unit_name], timeout=60)
        self.change(f'enable and {verb} {self.unit_name}', start)
        status = None if self.dry else self.wait_and_check()
        self.next_steps()
        return {'ok': True, 'dry_run': self.dry, 'user': self.user.pw_name, 'account': self.account,
                'unit': self.unit_name, 'socket': str(self.socket), 'vault': str(self.served_vault),
                'vault_place': self.place, 'access': self.access, 'origin': self.origin,
                'status': status, 'changes': self.changes, 'notes': self.notes, 'next': self.next}

    def next_steps(self):
        self.next.append(f"As {self.user.pw_name}, run 'akdbx status' to get the unlock link, then unlock the vault.")
        if self.access == 'tailscale':
            self.next.append("Point Tailscale Serve at the broker's Unix socket (this replaces the earlier target of "
                             f'that port): sudo tailscale serve --bg --https={self.tailnet_port} '
                             f'"unix:{self.socket.with_name("akdbx-unlock.sock")}"')
        else:
            self.next.append(f'The page now opens at {self.origin}. Forget the old relay address: it is no longer used.')
        self.next.append('The browser extension asks you once to confirm the new broker (it has a new identity key). '
                         f'If you installed its launcher with --socket, run as {self.user.pw_name}: '
                         f'akdbx --socket {self.socket} extension refresh')
        if self.ssh_socket:
            self.next.append(f'Use SSH_AUTH_SOCK={self.ssh_socket} for ssh and Git.')
        if self.place == 'move':
            self.next.append(f'Your vault now lives in {self.served_vault.parent}; your old file is not used until '
                             '--undo copies the vault back. Do not edit it in KeePassXC: changes there do not reach '
                             'the broker.')
        self.next.append('Fills use the browser extension route; CDP, X11, AT-SPI and Android routes are not yet '
                         'available with a broker in its own account. SMS sources start empty: add them again.')
        for line in self.next:
            self.say('next: ' + line)

    # -- undo
    def undo(self):
        self.resolve()
        path = self.paths.record(self.user.pw_uid)
        record = self.load_record()
        if record is None:
            raise Refusal(f'{self.user.pw_name} has no isolated broker (no {path})')
        self.recorded = True
        systemctl = self.tool('systemctl')
        if os.path.lexists(self.unit_path):
            self.check_unit()

            def stop():
                self.checked([systemctl, 'disable', '--now', self.unit_name], timeout=60)
                self.unit_path.unlink()
                self.checked([systemctl, 'daemon-reload'], timeout=60)
            self.change(f'stop, disable and remove {self.unit_name}', stop)
        trust = self.paths.trust(self.user.pw_uid)
        if os.path.lexists(trust):
            self.change(f'remove the trust file {trust}', trust.unlink)
        if record.get('vault_place') == 'keep':
            self.change(f'give {record["vault"]} and its akdbx files back to {self.user.pw_name}, and put the ACL '
                        'entries back as they were', lambda: self.give_back(record))
        elif record.get('moved'):
            self.change(f'copy the broker account\'s vault {record["served_vault"]} and its merge records back to '
                        f'{record["vault"]}', lambda: self.copy_back(record))
        if record.get('snapshots'):
            self.change(f'give the snapshot folder {", ".join(record["snapshots"])} back to {self.user.pw_name}',
                        lambda: self.snapshots_back(record))
        state = record.get('user_unit') or NO_NAME
        if state.get('enabled'):
            self.change(f"enable {self.user.pw_name}'s own broker ({USER_UNIT})",
                        lambda: self.checked(self.user_systemctl('enable', USER_UNIT), timeout=60))
        if state.get('active'):
            self.change(f"start {self.user.pw_name}'s own broker ({USER_UNIT})",
                        lambda: self.checked(self.user_systemctl('start', USER_UNIT), timeout=60))
        self.change(f'remove the record {path}', path.unlink)
        self.undo_steps(record)
        return {'ok': True, 'dry_run': self.dry, 'undone': True, 'user': self.user.pw_name, 'changes': self.changes,
                'notes': self.notes, 'next': self.next}

    def undo_steps(self, record):
        if record.get('access') == 'tailscale' and record.get('tailnet_port'):
            port = record['tailnet_port']
            saved = self.saved_answers()
            if saved.get('access') == 'tailscale' and saved.get('local_port'):
                own = saved.get('tailnet_port') or port
                if own != port:
                    self.next.append(f'Remove the Tailscale Serve route of the broker account: '
                                     f'sudo tailscale serve --https={port} off')
                self.next.append('Point Tailscale Serve back at your own broker: sudo tailscale serve --bg '
                                 f'--https={own} https://127.0.0.1:{saved["local_port"]}')
            else:
                self.next.append(f'Remove the Tailscale Serve route of the broker account: '
                                 f'sudo tailscale serve --https={port} off')
        self.next.append("If you installed the browser extension's launcher with --socket, run akdbx --socket "
                         "YOUR_BROKER_SOCKET extension refresh again.")
        if record.get('vault_place') == 'move' and not record.get('moved'):
            self.next.append(f'The vault was not moved: {record["vault"]} is still your current vault.')
        self.next.append(f'The account {self.account}, its home {self.home} and {self.venv} stay. To remove them: '
                         f'sudo userdel {self.account} && sudo rm -rf {self.home}')
        for line in self.next:
            self.say('next: ' + line)

    def give_back(self, record):
        uid, gid = self.user.pw_uid, self.user.pw_gid
        account = self.account_uid()
        for path_text, kind, before, existed in record.get('granted', []):
            try:
                chain = Chain(Path(path_text), directory=kind != 'access' or os.path.isdir(path_text))
            except (FileNotFoundError, Refusal) as exc:
                self.note(f'the ACL of {path_text} is left as it is ({exc})')
                continue
            with chain:
                who = uid if kind == 'default-user' else account
                if who is not None:
                    posix_acl.restore(chain.leaf[1], who, before, existed=existed, default=kind != 'access')
        vault = Path(record['vault'])
        changed = []
        try:
            chain = Chain(vault.parent, directory=True)
        except FileNotFoundError:
            self.note(f'{vault.parent} does not exist; no vault file was given back')
            return changed
        with chain:
            folder = chain.leaf[1]
            prefix = '.' + vault.name + '.akdbx'
            for name in os.listdir(folder):
                if name.startswith(prefix) or name == vault.name:
                    chown_tree(folder, name, uid, gid, changed)
        return changed

    def copy_back(self, record):
        """Put the broker account's current vault (and new merge records) back in the user's place.

        A user's file that differs from it is kept beside it under a new name first.
        """
        uid, gid = self.user.pw_uid, self.user.pw_gid
        served, vault = Path(record['served_vault']), Path(record['vault'])
        with Chain(served.parent, directory=True) as account_folder, \
                Chain(vault.parent, directory=True) as user_folder:
            source_folder, folder = account_folder.leaf[1], user_folder.leaf[1]
            source = os.open(served.name, O_FILE, dir_fd=source_folder)
            try:
                try:
                    current = os.open(vault.name, O_FILE, dir_fd=folder)
                except FileNotFoundError:
                    current = None
                mode, same = 0o600, False
                try:
                    if current is not None:
                        info = os.fstat(current)
                        if not stat.S_ISREG(info.st_mode):
                            raise Refusal(f'{vault} is not a regular file; nothing was copied back')
                        mode = stat.S_IMODE(info.st_mode) & 0o666 or 0o600
                        same = _digest(current) == _digest(source)
                        if not same:
                            backup = f'{vault.stem}.before-akdbx-undo-{_stamp()}{vault.suffix}'
                            copy_file(current, folder, backup, uid, gid, mode)
                            self.note(f"your earlier {vault.name} differed from the broker's vault; it is kept as "
                                      f'{vault.parent / backup}')
                finally:
                    if current is not None:
                        os.close(current)
                # The merge records of the broker account are the current ones.
                for name in sorted(filter(recovery_files(served.name), os.listdir(source_folder))):
                    copy_tree(source_folder, name, folder, uid, gid, replace=True)
                if not same:
                    copy_file(source, folder, vault.name, uid, gid, mode)
            finally:
                os.close(source)

    def snapshots_back(self, record):
        uid, gid = self.user.pw_uid, self.user.pw_gid
        changed = []
        for snapshot in map(Path, record.get('snapshots', [])):
            try:
                chain = Chain(snapshot, directory=True)
            except (FileNotFoundError, Refusal) as exc:
                self.note(f'the snapshot folder {snapshot} is left as it is ({exc})')
                continue
            with chain:
                chown_tree(chain.folders[-1][1], snapshot.name, uid, gid, changed)
        return changed


def run(args, **options):
    isolation = Isolation(args, **options)
    try:
        result = isolation.undo() if args.undo else isolation.execute()
        code = 0
    except (Refusal, OSError, subprocess.SubprocessError, posix_acl.AclError) as exc:
        code = 2 if isinstance(exc, Refusal) else 1
        error = str(exc) if code == 2 else f'{type(exc).__name__}: {exc}'
        if isolation.recorded and not isolation.dry:
            error += ('. Run --undo again after the fix.' if args.undo else
                      '. Fix this and run akdbx isolate again, or run it with --undo to give the broker back.')
        result = {'ok': False, 'error': error, 'changes': isolation.changes, 'notes': isolation.notes}
        isolation.say(f'akdbx isolate: {error}')
    finally:
        isolation.cleanup()
    if args.json:
        print(json.dumps(result), file=isolation.out)
    return code
