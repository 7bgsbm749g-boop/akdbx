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
descriptors that it opened without following symbolic links.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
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
LOCAL_REFUSAL = (
    'local access cannot be isolated: when the broker is stopped, a program of your user can serve a fake page '
    'on its loopback port, with a certificate from your own mkcert authority. Use --access tailscale (Tailscale '
    'Serve to the broker\'s Unix socket, which only root can reach) or --access relay.')


def add_parser(commands):
    command = commands.add_parser(
        COMMAND, help='Linux, as root: run a desktop user\'s broker in its own system account',
        description=(
            'Run as root (for example sudo "$(command -v akdbx)" isolate). Creates the system account '
            'akdbx-USER, installs akdbx for it in /opt/akdbx/venv from the release wheel (checked against the '
            "release's SHA256SUMS) or --wheel, stops the user's own broker, gives the account the vault, writes "
            'and starts the system unit akdbx-USER.service, and writes /etc/akdbx/client-UID.json so that the '
            "user's CLI and browser extension host use that broker. Run it again to update the install or the "
            'settings. Values come from the flags, then from the answers that akdbx setup saved for the user.'))
    command.add_argument('--user', help='desktop user to serve (default: the user who ran sudo)')
    command.add_argument('--vault', type=Path, help='the vault (default: the one akdbx setup saved)')
    command.add_argument('--keyfile', type=Path, help='key file of the vault (default: the one akdbx setup saved)')
    command.add_argument('--no-keyfile', action='store_true', help='the vault has no key file')
    command.add_argument('--vault-place', choices=PLACES, default=None,
                         help=('keep (default): the vault stays in your folder, and POSIX ACLs give the broker account '
                               'access, so KeePassXC and sync tools keep working; move: the broker account gets its '
                               'own copy in its home, and your file is no longer used'))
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
                         help=("stop the broker account's unit, remove the trust file, give the vault files back and "
                               "start the user's own broker again; the account, its home and the install stay"))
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


# ----- files of the desktop user, opened without following links ---------

# Linux flags; the module also loads on Windows, where the command refuses at once.
_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
O_DIR = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | _NOFOLLOW
O_FILE = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | _NOFOLLOW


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
        self.installed = self.relay_changed = False
        self.granted, self.snapshot = [], None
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

    def saved_answers(self):
        """The answers that `akdbx setup` saved for the desktop user (empty when there are none)."""
        path = Path(self.user.pw_dir) / '.config' / 'akdbx' / 'setup.json'
        try:
            return read_private_json(path, self.user.pw_uid) or {}
        except (Refusal, OSError, ValueError) as exc:
            self.note(f'the saved setup answers in {path} are not used ({exc})')
            return {}

    def settings(self):
        saved = self.saved_answers()
        vault = self.args.vault or (Path(saved['vault']) if saved.get('vault') else None)
        if vault is None:
            raise Refusal('name the vault with --vault (akdbx setup saved none for this user)')
        self.vault = Path(os.path.normpath(Path(vault).expanduser()))
        keyfile = None if self.args.no_keyfile else (self.args.keyfile or saved.get('keyfile'))
        self.keyfile = Path(os.path.normpath(Path(keyfile).expanduser())) if keyfile else None
        self.place = self.args.vault_place or 'keep'
        access = self.args.access or saved.get('access') or 'local'
        if access not in ACCESS:
            raise Refusal(LOCAL_REFUSAL if access == 'local' else
                          f'{access} access cannot be isolated; use --access tailscale or --access relay')
        self.access = access
        if access == 'tailscale':
            name = self.args.tailscale_name or saved.get('tailscale_name')
            port = self.args.tailnet_port or saved.get('tailnet_port') or 9443
            if not name or not re.fullmatch(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+',
                                            str(name)) or not 0 < int(port) < 65536:
                raise Refusal('Tailscale access needs --tailscale-name (the MagicDNS name) and a valid --tailnet-port')
            self.origin = f'https://{name}' + ('' if int(port) == 443 else f':{int(port)}')
        else:
            self.origin = None  # the relay registration of the broker account decides it
        self.ssh_agent = self.args.ssh_agent if self.args.ssh_agent is not None else bool(saved.get('ssh_agent'))

    # -- steps
    def stop_own_broker(self):
        unit = Path(self.user.pw_dir) / '.config' / 'systemd' / 'user' / USER_UNIT
        if not os.path.lexists(unit):
            return
        states = [self.run(self.user_systemctl(verb, USER_UNIT), timeout=30).stdout.strip()
                  for verb in ('is-enabled', 'is-active')]
        if states[0] not in {'enabled', ''} and states[1] not in {'active', 'activating', ''}:
            return
        def stop():
            result = self.run(self.user_systemctl('disable', '--now', USER_UNIT), timeout=60)
            if result.returncode != 0:
                self.note("could not stop your own broker's login service (" + (result.stderr or '').strip()[-200:]
                          + f"); run as {self.user.pw_name}: systemctl --user disable --now {USER_UNIT}")
        self.change(f"stop and disable {self.user.pw_name}'s own broker ({USER_UNIT})", stop)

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

    def install(self):
        wheel = self.args.wheel
        version = self.installed_version()
        if wheel is None and version == __version__:
            return
        python = self.check_python()
        source = str(wheel) if wheel else f'the {__version__} release wheel (checked against SHA256SUMS)'
        def install():
            self.paths.install.mkdir(parents=True, exist_ok=True, mode=0o755)
            if not self.python.exists():
                self.checked([python, '-m', 'venv', self.venv], umask=0o022, timeout=300)
            with tempfile.TemporaryDirectory(prefix='akdbx-isolate-') as folder:
                path = Path(wheel).resolve() if wheel else self.release_wheel(folder)
                pip = [self.python, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input']
                self.checked([*pip, '--upgrade', path], umask=0o022, timeout=900)
                # The same version from another build (an explicit --wheel) replaces the installed files.
                self.checked([*pip, '--force-reinstall', '--no-deps', path], umask=0o022, timeout=300)
        self.change(f'install akdbx in {self.venv} from {source}', install)
        self.installed = True

    # -- the vault
    def keep_vault(self, uid, gid):
        """Give the broker account the vault in place: ACLs, and the vault's akdbx files."""
        granted = []

        def grant(path, fd, perms, *, default=False):
            if posix_acl.grant(fd, uid, perms, default=default):
                granted.append([str(path), 'default' if default else 'access'])

        def folders(items):
            # Only folders of the desktop user get an entry; the broker needs read and search on each.
            for path, fd, info in items:
                if info.st_uid == self.user.pw_uid:
                    grant(path, fd, posix_acl.READ | posix_acl.EXECUTE)

        rwx = posix_acl.READ | posix_acl.WRITE | posix_acl.EXECUTE
        rw = posix_acl.READ | posix_acl.WRITE
        with Chain(self.vault) as chain:
            path, fd, info = chain.leaf
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in {self.user.pw_uid, uid}:
                raise Refusal(f'{self.vault} must be a regular file of {self.user.pw_name} with one link')
            folder_path, folder, _ = chain.folders[-1]
            folders(chain.folders[1:-1])
            grant(folder_path, folder, rwx)
            grant(folder_path, folder, rw, default=True)
            if posix_acl.grant(folder, self.user.pw_uid, rw, default=True):
                granted.append([str(folder_path), 'default-user'])
            grant(path, fd, rw)
            changed = []
            prefix = '.' + self.vault.name + '.akdbx'
            for name in os.listdir(folder):
                if name.startswith(prefix):
                    chown_tree(folder, name, uid, gid, changed)
            snapshot = self.bound_snapshot(folder)
        if self.keyfile is not None:
            with Chain(self.keyfile) as chain:
                folders(chain.folders[1:])
                grant(chain.leaf[0], chain.leaf[1], posix_acl.READ)
        if snapshot is not None:
            with Chain(snapshot, directory=True) as chain:
                folders(chain.folders[1:])
                chown_tree(chain.folders[-1][1], snapshot.name, uid, gid, changed)
        self.granted, self.snapshot = granted, snapshot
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
        if not isinstance(value, str) or not os.path.isabs(value):
            raise Refusal(f'{name} beside the vault names no absolute folder')
        return Path(value)

    def moved_paths(self):
        folder = self.home / 'vault'
        return folder / self.vault.name, (folder / ('key-' + self.keyfile.name) if self.keyfile is not None else None)

    def move_vault(self, uid, gid):
        """Copy the vault (and key file) into the broker account's home; the user's files stay as they are."""
        target, key_target = self.moved_paths()
        folder = target.parent
        folder.mkdir(mode=0o700, exist_ok=True)
        os.chown(folder, uid, gid, follow_symlinks=False)
        for source, destination in ((self.vault, target), (self.keyfile, key_target)):
            if source is None:
                continue
            if os.path.lexists(destination):
                self.note(f'{destination} exists and is kept: the broker account already has its own copy')
                continue
            with Chain(source) as chain:
                _, fd, info = chain.leaf
                if not stat.S_ISREG(info.st_mode):
                    raise Refusal(f'{source} is not a regular file')
                data = b''
                while chunk := os.read(fd, 1024 * 1024):
                    data += chunk
            out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(out, data)
                os.fchown(out, uid, gid)
                os.fsync(out)
            finally:
                os.close(out)
        return target, key_target

    # -- access, unit and trust
    def relay_origin(self):
        if self.dry:
            return 'https://NEW-NAME.<relay>'
        argv = [self.python, '-I', '-m', 'akdbx.cli', '--socket', self.socket, 'relay', 'enable']
        if self.args.relay_url:
            argv += ['--relay-url', self.args.relay_url]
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

    def serve_argv(self, vault, keyfile, uid):
        argv = [str(self.python), '-I', '-m', 'akdbx.cli', '--socket', str(self.socket)]
        if self.access == 'tailscale':
            argv += ['--unlock-origin', self.origin]
        argv += ['serve', str(vault), '--client-uid', str(self.user.pw_uid), '--no-print-unlock-link',
                 '--default-fill-route', 'extension']
        if self.access == 'relay':
            argv += ['--relay']
        if keyfile is not None:
            argv += ['--keyfile', str(keyfile)]
        if self.ssh_agent:
            argv += ['--ssh-agent']
        return argv

    def write_unit(self, text):
        current = None
        if os.path.lexists(self.unit_path):
            current = self.unit_path.read_text(encoding='utf-8') if self.unit_path.is_file() else ''
            if not current.startswith(f'# {MARKER}:'):
                raise Refusal(f'{self.unit_path} exists and was not written by akdbx isolate')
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
        """Wait for the broker's socket, then ask it for its status as the desktop user."""
        deadline = time.monotonic() + START_TIMEOUT
        while not self.socket.exists():
            if time.monotonic() > deadline:
                raise Refusal(f'{self.unit_name} did not open {self.socket}; see journalctl -u {self.unit_name}')
            self.sleep(0.5)
        result = self.run(self.as_user(self.python, '-I', '-m', 'akdbx.cli', 'status'), timeout=60)
        try:
            value = json.loads(result.stdout)
        except ValueError:
            value = {}
        if not value.get('ok'):
            raise Refusal(f'{self.user.pw_name} could not reach the isolated broker: '
                          + ((result.stderr or '').strip()[-300:] or json.dumps(value)))
        return value

    def location_problem(self, vault, uid):
        """Why the broker account could not save the vault (metadata only), or None."""
        script = ('import sys; from pathlib import Path; from akdbx import runtime; '
                  'runtime.set_client_uid(int(sys.argv[2])); from akdbx.persistence import VaultStore; '
                  'print(VaultStore(Path(sys.argv[1])).check_location() or "")')
        result = self.run(self.as_account(self.python, '-I', '-c', script, vault, self.user.pw_uid), timeout=60)
        if result.returncode != 0:
            lines = (result.stderr or '').strip().splitlines()
            return lines[-1] if lines else 'the broker account cannot open the vault'
        return result.stdout.strip() or None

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
        for name in ('systemctl', 'runuser', 'useradd'):
            self.tool(name)
        self.stop_own_broker()
        self.ensure_account()
        uid, gid = self.account_ids()
        self.install()
        if self.place == 'keep':
            self.change(f'give {self.account} access to {self.vault} in place (POSIX ACLs) and its akdbx files',
                        lambda: self.keep_vault(uid, gid))
            served_vault, served_key = self.vault, self.keyfile
        else:
            served_vault, served_key = self.moved_paths()
            self.change(f'copy {self.vault} into {served_vault} (your file is no longer used)',
                        lambda: self.move_vault(uid, gid))
        if self.access == 'relay':
            self.origin = self.change(f'enable a new relay registration for {self.account}', self.relay_origin) \
                or self.origin
        text = unit_text(self.account, self.home, self.runtime, self.serve_argv(served_vault, served_key, uid))
        unit_changed = self.write_unit(text)
        systemctl = self.tool('systemctl')
        if not self.dry:
            problem = self.location_problem(served_vault, uid)
            if problem:
                self.note(f'the broker can open the vault but not save it: {problem}')
        self.write_if_changed(self.paths.trust(self.user.pw_uid), self.trust_text(uid), 'the trust file')
        previous = self.load_record() or {}
        # Keep the ACL entries of earlier runs: --undo removes all of them.
        if previous.get('vault') == str(self.vault):
            kept = list(previous.get('granted', []))
            self.granted = kept + [item for item in self.granted if item not in kept]
        if self.snapshot is None and previous.get('snapshot') and previous.get('vault') == str(self.vault):
            self.snapshot = Path(previous['snapshot'])
        record = {'version': RECORD_VERSION, 'user': self.user.pw_name, 'account': self.account,
                  'vault': str(self.vault), 'served_vault': str(served_vault),
                  'keyfile': str(self.keyfile) if self.keyfile else None, 'vault_place': self.place,
                  'access': self.access, 'origin': self.origin, 'unit': self.unit_name,
                  'granted': self.granted, 'snapshot': str(self.snapshot) if self.snapshot else None}
        self.write_if_changed(self.paths.record(self.user.pw_uid), json.dumps(record, indent=2) + '\n', 'the record')
        # A changed unit, install or relay registration needs a restart (the vault is then locked again).
        verb = 'restart' if unit_changed or self.installed or self.access == 'relay' and self.relay_changed else 'start'
        def start():
            self.checked([systemctl, 'daemon-reload'], timeout=60)
            self.checked([systemctl, 'enable', self.unit_name], timeout=60)
            self.checked([systemctl, verb, self.unit_name], timeout=60)
        self.change(f'enable and {verb} {self.unit_name}', start)
        status = None if self.dry else self.wait_and_check()
        self.next_steps()
        return {'ok': True, 'dry_run': self.dry, 'user': self.user.pw_name, 'account': self.account,
                'unit': self.unit_name, 'socket': str(self.socket), 'vault': str(served_vault),
                'vault_place': self.place, 'access': self.access, 'origin': self.origin,
                'status': status, 'changes': self.changes, 'notes': self.notes, 'next': self.next}

    def next_steps(self):
        self.next.append(f"As {self.user.pw_name}, run 'akdbx status' to get the unlock link, then unlock the vault.")
        if self.access == 'tailscale':
            host = self.origin.split('//', 1)[1]
            port = host.rsplit(':', 1)[1] if ':' in host else '443'
            self.next.append("Point Tailscale Serve at the broker's Unix socket (this replaces the earlier target of "
                             f'that port): sudo tailscale serve --bg --https={port} '
                             f'"unix:{self.socket.with_name("akdbx-unlock.sock")}"')
        else:
            self.next.append(f'The page now opens at {self.origin}. Forget the old relay address: it is no longer used.')
        self.next.append('The browser extension asks you once to confirm the new broker (it has a new identity key). '
                         "If you installed its launcher with --socket, run 'akdbx extension refresh'.")
        if self.ssh_agent:
            self.next.append(f'Use SSH_AUTH_SOCK={self.socket.with_name("akdbx-ssh.sock")} for ssh and Git.')
        if self.place == 'move':
            self.next.append(f'Your vault now lives in {self.home}/vault; your old file is no longer used. Do not edit '
                             'it in KeePassXC: changes there do not reach the broker.')
        self.next.append('Fills use the browser extension route; CDP, X11, AT-SPI and Android routes are not yet '
                         'available with a broker in its own account. SMS sources start empty: add them again.')
        for line in self.next:
            self.say('next: ' + line)

    # -- undo
    def load_record(self):
        """The record of the last run for this user, or None."""
        path = self.paths.record(self.user.pw_uid)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.root_uid or info.st_mode & 0o022:
            raise Refusal(f'{path} must be a regular file of root, writable by root only')
        record = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(record, dict) or record.get('version') != RECORD_VERSION:
            raise Refusal(f'{path} is not a record of this version of akdbx isolate')
        return record

    def undo(self):
        self.resolve()
        path = self.paths.record(self.user.pw_uid)
        record = self.load_record()
        if record is None:
            raise Refusal(f'{self.user.pw_name} has no isolated broker (no {path})')
        systemctl = self.tool('systemctl')
        def stop():
            self.run([systemctl, 'disable', '--now', self.unit_name], timeout=60)
            if self.unit_path.is_file() and self.unit_path.read_text(encoding='utf-8').startswith(f'# {MARKER}:'):
                self.unit_path.unlink()
            self.run([systemctl, 'daemon-reload'], timeout=60)
        self.change(f'stop, disable and remove {self.unit_name}', stop)
        trust = self.paths.trust(self.user.pw_uid)
        if trust.exists():
            self.change(f'remove the trust file {trust}', trust.unlink)
        if record.get('vault_place') == 'keep':
            self.change(f'give {record["vault"]} and its akdbx files back to {self.user.pw_name}, and remove the '
                        "broker account's ACL entries", lambda: self.give_back(record))
        else:
            self.next.append(f'The current vault is {record.get("served_vault")} (the broker account\'s copy). '
                             f'Copy it over {record.get("vault")} before you use your own broker again.')
        self.change(f'remove the record {path}', path.unlink)
        unit = Path(self.user.pw_dir) / '.config' / 'systemd' / 'user' / USER_UNIT
        if os.path.lexists(unit) and record.get('vault_place') == 'keep':
            def start():
                result = self.run(self.user_systemctl('enable', '--now', USER_UNIT), timeout=60)
                if result.returncode != 0:
                    self.note(f'run as {self.user.pw_name}: systemctl --user enable --now {USER_UNIT}')
            self.change(f"enable and start {self.user.pw_name}'s own broker ({USER_UNIT})", start)
        self.next.append(f'The account {self.account}, its home {self.home} and {self.venv} stay. To remove them: '
                         f'sudo userdel {self.account} && sudo rm -rf {self.home}')
        for line in self.next:
            self.say('next: ' + line)
        return {'ok': True, 'dry_run': self.dry, 'undone': True, 'user': self.user.pw_name, 'changes': self.changes,
                'notes': self.notes, 'next': self.next}

    def give_back(self, record):
        uid, gid = self.user.pw_uid, self.user.pw_gid
        account = self.users.getpwnam(self.account).pw_uid
        for path_text, kind in record.get('granted', []):
            try:
                chain = Chain(Path(path_text), directory=kind != 'access' or os.path.isdir(path_text))
            except (FileNotFoundError, Refusal):
                continue
            with chain:
                fd = chain.leaf[1]
                who = self.user.pw_uid if kind == 'default-user' else account
                posix_acl.revoke(fd, who, default=kind != 'access')
        vault = Path(record['vault'])
        changed = []
        with Chain(vault) as chain:
            folder = chain.folders[-1][1]
            prefix = '.' + vault.name + '.akdbx'
            for name in os.listdir(folder):
                if name.startswith(prefix):
                    chown_tree(folder, name, uid, gid, changed)
            chown_tree(folder, vault.name, uid, gid, changed)
        if record.get('snapshot'):
            snapshot = Path(record['snapshot'])
            with Chain(snapshot, directory=True) as chain:
                chown_tree(chain.folders[-1][1], snapshot.name, uid, gid, changed)
        return changed


def run(args, **options):
    isolation = Isolation(args, **options)
    try:
        result = isolation.undo() if args.undo else isolation.execute()
        code = 0
    except Refusal as exc:
        result = {'ok': False, 'error': str(exc), 'changes': isolation.changes, 'notes': isolation.notes}
        isolation.say(f'akdbx isolate: {exc}')
        code = 2
    except (OSError, subprocess.SubprocessError, posix_acl.AclError) as exc:
        result = {'ok': False, 'error': f'{type(exc).__name__}: {exc}', 'changes': isolation.changes,
                  'notes': isolation.notes}
        isolation.say(f'akdbx isolate: {type(exc).__name__}: {exc}')
        code = 1
    if args.json:
        print(json.dumps(result), file=isolation.out)
    return code
