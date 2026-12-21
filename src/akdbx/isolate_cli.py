"""`sudo akdbx isolate`: run a desktop user's broker in its own system account (Linux; Windows: isolate_windows).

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
it can before the first change, and it keeps a root-owned record of each
change (written before the change), so that `--undo` can reverse an
interrupted run too.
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
from .restart_handoff import MARKER as RESTART_HANDOFF_MARKER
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
START_TIMEOUT = 90
USER_START_CHECKS = 6  # half-second checks that the user's own broker keeps running after --undo starts it
MIN_PYTHON = (3, 11)
PYTHON_VERSION = 'import sys; print("%d.%d.%d" % sys.version_info[:3])'
PLACES = ('keep', 'move')
ACCESS = ('tailscale', 'relay')
TAILNET_NAME = re.compile(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+')
DEFAULT_TAILNET_PORT = 9443
LOCAL_REFUSAL = (
    'local access cannot be isolated: when the broker is stopped, a program of your user can serve a fake page '
    'on its loopback port, with a certificate from your own mkcert authority. Use --access tailscale (Tailscale '
    'Serve to the broker\'s Unix socket, which only root can reach) or --access relay.')
# The browser extension trusts one broker key; a broker in another account has another key.
EXTENSION_PAIRING = ('The browser extension trusts one broker key. To pair it with {who}: in its popup, click Reset '
                     'broker trust... and then Reset and pair again when the address stays the same, or Forget this '
                     'broker... and then Forget and confirm again when the address changes (see "Reset" and "Forget" '
                     'in docs/private-pages.md).')
DEFAULT_PYTHON = '/usr/bin/python3'
NO_UNIT = {'present': False, 'enabled': False, 'runtime': False, 'active': False}


def add_parser(commands):
    command = commands.add_parser(
        COMMAND, help=('Linux or macOS (as root) or Windows (as an administrator): run a desktop user\'s broker in '
                       'its own account'),
        description=(
            'Linux: run as root (for example sudo "$(command -v akdbx)" isolate). Creates the system account '
            'akdbx-USER, installs akdbx for it in /opt/akdbx/USER/venv from the release wheel (checked against '
            "the release's SHA256SUMS) or --wheel, stops the user's own broker, gives the account the vault, "
            'writes and starts the system unit akdbx-USER.service, and writes /etc/akdbx/client-UID.json so that '
            "the user's CLI and browser extension host use that broker. Run it again to update the install or the "
            'settings. Values come from the flags, then from the last run, then from the answers that akdbx setup '
            'saved for the user. macOS 13 or newer: run as root. Creates the hidden account _akdbx-USER, installs '
            'akdbx for it in /opt/akdbx/USER/venv with a Python whose files only root can change (--python), gives '
            "it a copy of the vault, stops the user's own LaunchAgent, writes and starts the LaunchDaemon "
            "org.akdbx.USER, writes /private/etc/akdbx/client-UID.json and the user's lock watch LaunchAgent "
            '(docs/macos.md). Windows: run as an administrator (elevated). Creates the local account akdbx-USER, '
            'installs akdbx for it in %ProgramFiles%\\akdbx\\akdbx-USER\\lib with a Python for all users '
            '(--python), gives the account the vault in place (access entries) or, with --vault-place move, a copy in '
            'its profile, enables its relay registration (Windows uses only '
            'relay access), stops the user\'s logon task, creates and starts the service akdbx-USER, and writes '
            '%ProgramFiles%\\akdbx\\trust\\client-SID.json (docs/windows.md).'))
    command.add_argument('--user', help=('desktop user to serve (default: the user who ran sudo; Windows: the user at '
                                         'the console, else this user)'))
    command.add_argument('--vault', type=Path, help='the vault (default: the one akdbx setup saved)')
    command.add_argument('--keyfile', type=Path, help='key file of the vault (default: the one akdbx setup saved)')
    command.add_argument('--no-keyfile', action='store_true', help='the vault has no key file')
    command.add_argument('--vault-place', choices=PLACES, default=None,
                         help=('keep (default): the vault stays in your folder, and POSIX ACLs (Windows: access '
                               'entries) give the broker account access, so KeePassXC and sync tools keep working; '
                               'move: the broker account gets its own copy in its home (Windows: its profile), and '
                               'your file is no longer used until --undo copies it back. macOS: move is the default, '
                               'and keep gives the broker account macOS ACL entries'))
    command.add_argument('--access', choices=ACCESS,
                         help=('how the unlock page is reached (default: the one akdbx setup saved; local is refused); '
                               'Windows: relay only, whatever akdbx setup saved'))
    command.add_argument('--tailscale-name', help="this computer's MagicDNS name, for example node.tailnet.ts.net")
    command.add_argument('--tailnet-port', type=int, help='tailnet HTTPS port of the page (default 9443)')
    command.add_argument('--relay-url', help='relay control URL for the relay registration of the broker account')
    command.add_argument('--ssh-agent', action='store_true', default=None, help='the broker also serves its SSH agent')
    command.add_argument('--no-ssh-agent', action='store_false', dest='ssh_agent')
    command.add_argument('--secret-sinks', type=Path, default=None, metavar='FILE',
                         help=('Windows: the sink configuration of your secret sink helper (docs/secret-sinks.md); '
                               'the broker account gets a copy that only administrators can change (default: the '
                               "last run's)"))
    command.add_argument('--no-secret-sinks', action='store_const', const=False, dest='secret_sinks',
                         help='Windows: the broker has no secret sinks')
    command.add_argument('--cdp-profile', type=Path, default=None, metavar='DIR',
                         help=('a private Chrome profile folder of the user for CDP pins: their akdbx CLI connects '
                               'to that Chrome and passes the connection to the broker. Later runs keep it. Default: '
                               'the choice of an earlier run with this option or --no-cdp-profile, else the one akdbx '
                               "setup saved (macOS setup saves none), else the last run's"))
    command.add_argument('--no-cdp-profile', action='store_const', const=False, dest='cdp_profile',
                         help='no CDP profile: pins use the browser extension route; later runs keep this')
    command.add_argument('--wheel', type=Path, help='install this akdbx wheel instead of the release wheel')
    command.add_argument('--python', type=Path,
                         help=('root-owned Python for the install (default: the last run\'s, else /usr/bin/python3; '
                               'macOS: /Library/Frameworks/Python.framework/Versions/Current/bin/python3, whose files '
                               'must all belong to root); '
                               'Windows: a Python for all users that only administrators can change (default: the '
                               'last run\'s, else the Python of this command)'))
    command.add_argument('--undo', action='store_true',
                         help=("stop the broker account's unit (macOS: its LaunchDaemon and the lock watch), put the "
                               "trust file back as it was, give the vault back (its ownership and ACL entries, or the "
                               "moved copy) and start the user's own broker again if it ran before; the account, its "
                               'home and the install stay'))
    command.add_argument('--dry-run', action='store_true', help='show the planned changes; change nothing')
    command.add_argument('--json', action='store_true', help='print a machine-readable summary on stdout')


class Refusal(Exception):
    """A reason to stop before (or between) changes; the message says what to do."""


def choose_routes(args, saved, prior, absolute):
    """``(CDP profile, default route, from the option)`` of the broker account.

    The profile, in order: --cdp-profile DIR or --no-cdp-profile; else the choice of an earlier run that one of
    them made (a later run without the option keeps it); else the setup answers; else the last run's. The user's
    CLI connects to the Chrome of the profile and passes that connection to the broker, which never opens the
    profile itself. The default route: the extension without a profile, and also when setup paired the extension;
    without setup answers to use (none, or a file that is not used), the last run's for the same profile.
    """
    option = getattr(args, 'cdp_profile', None)
    chosen = option is not None or prior.get('cdp_from_flag') is True
    answers = 'cdp_profile' in saved or 'browsers' in saved
    last = prior.get('cdp_profile')
    last = Path(last) if isinstance(last, str) and os.path.isabs(last) else None
    if option is not None:
        cdp = None if option is False else absolute(option)
    elif chosen or not answers:
        cdp = last
    else:
        cdp = saved.get('cdp_profile')  # setup saves None when the user declines a CDP profile
        cdp = absolute(cdp) if isinstance(cdp, str) and cdp else None
    if cdp is None:
        return None, 'extension', chosen
    if answers:
        return cdp, 'extension' if saved.get('browsers') else 'cdp', chosen
    route = prior.get('default_route')
    return cdp, route if cdp == last and route in {'cdp', 'extension'} else 'cdp', chosen


def at_least(version, wanted):
    """An akdbx of ``version`` is ``wanted`` (a tuple) or newer; an unknown version counts as this akdbx."""
    found = re.match(r'(\d+)\.(\d+)\.(\d+)', version or '')
    return not found or tuple(map(int, found.groups())) >= wanted


def wheel_version(path):
    """The version in the METADATA of an akdbx wheel, or None (pip refuses a wheel without one)."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as wheel:
            names = [name for name in wheel.namelist() if re.fullmatch(r'akdbx-[^/]+\.dist-info/METADATA', name)]
            text = wheel.read(names[0])[:65536].decode('utf-8', 'replace') if len(names) == 1 else ''
    except (OSError, ValueError, zipfile.BadZipFile):
        return None
    found = re.search(r'^Version: *(\S+)', text, re.M)
    return found.group(1) if found else None


def no_cdp_note(from_option):
    """The routes note of a broker account with no CDP profile."""
    if from_option:
        return ('Pins use the browser extension route: --no-cdp-profile chose no CDP profile. To use the CDP route, '
                'run this command again with --cdp-profile DIR (a private Chrome profile folder of yours).')
    return ('Pins use the browser extension route: akdbx setup saved no CDP profile for you. To use the CDP route, '
            'run this command again with --cdp-profile DIR (a private Chrome profile folder of yours), or run akdbx '
            'setup with a CDP profile and then this command.')


class Paths:
    """System locations; a test points them into a temporary folder."""

    def __init__(self, root=Path('/')):
        root = Path(root)
        self.etc = root / 'etc' / 'akdbx'
        self.units = root / 'etc' / 'systemd' / 'system'
        self.homes = root / 'var' / 'lib' / 'akdbx'
        self.install = root / 'opt' / 'akdbx'
        self.run = root / 'run'
        self.proc = root / 'proc'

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


def vault_state(fd, info):
    """The group, mode and access ACL entries (None: no ACL) of an open vault file, for :func:`put_vault_state`.

    Linux keeps POSIX ACLs; macOS keeps its extended ACL under 'macos_acl'.
    """
    try:
        acl = posix_acl.read(fd) if sys.platform.startswith('linux') else None
    except posix_acl.AclError:
        acl = None
    state = {'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode),
             'acl': [list(entry) for entry in acl] if acl else None}
    if sys.platform == 'darwin':
        from . import macos_acl
        try:
            state['macos_acl'] = macos_acl.state(fd)
        except OSError as exc:
            if exc.errno not in {errno.ENOTSUP, errno.EOPNOTSUPP}:
                raise
            # A file system without ACLs has none to put back.
    return state


def put_vault_state(fd, state):
    """Give an open vault file the group, mode and access ACL that :func:`vault_state` saw."""
    if state.get('gid') is not None:
        os.fchown(fd, -1, state['gid'])
    if not sys.platform.startswith('linux'):
        if sys.platform == 'darwin' and 'macos_acl' in state:
            from . import macos_acl
            macos_acl.put_state(fd, state['macos_acl'])
        os.fchmod(fd, state['mode'])
        return
    try:
        if state.get('acl'):
            os.setxattr(fd, posix_acl.ACCESS, posix_acl.pack([tuple(entry) for entry in state['acl']]))
        else:
            os.removexattr(fd, posix_acl.ACCESS)
    except OSError as exc:
        if exc.errno not in {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}:
            raise
    # After the ACL: the group bits of the mode are its mask (or the group entry), as they were.
    os.fchmod(fd, state['mode'])


def _exists(name, folder):
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def copy_file(source, folder, name, uid, gid, mode=0o600, *, state=None):
    """Copy the open regular file ``source`` to ``name`` in the open ``folder``: the whole file or nothing.

    The bytes go to a new private file beside the target; a rename then puts
    the complete copy in place (and replaces an earlier file of that name).
    """
    if not stat.S_ISREG(os.fstat(source).st_mode):
        raise Refusal(f'{name}: the source is not a regular file')
    temporary = f'.akdbx-copy-{secrets.token_hex(8)}'  # short: a long vault name must not make it too long
    out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=folder)
    try:
        try:
            os.lseek(source, 0, os.SEEK_SET)
            with os.fdopen(os.dup(out), 'wb') as stream:  # a buffered writer writes every byte or raises
                while chunk := os.read(source, COPY_CHUNK):
                    stream.write(chunk)
            os.fchown(out, uid, gid)
            os.fchmod(out, mode)
            if state is not None:
                put_vault_state(out, state)  # the group, mode and ACL of the file that it replaces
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


def aside_name(vault, stamp):
    """``NAME.before-akdbx-undo-STAMP.kdbx`` for a vault kept aside; a long NAME is cut to fit 255 bytes."""
    tail = f'.before-akdbx-undo-{stamp}{vault.suffix}'
    room = 255 - len(tail.encode())
    return vault.stem.encode()[:room].decode(errors='ignore') + tail


def _stamp():
    """A time and a random part for a new name that no earlier run used."""
    return time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + secrets.token_hex(3)


def recovery_files(vault_name):
    """A test for the names of a vault's merge records and snapshot locator, which go with a copy of the vault."""
    return lambda name: (name.startswith('.' + vault_name + '.akdbx-merge-')
                         or name == '.' + vault_name + '.akdbx-admission.json')


def backup_files(vault_name):
    """A test for the names of the encrypted backups that a save writes beside a vault."""
    return lambda name: name.startswith('.' + vault_name + '.akdbx-backup-')


def systemd_value(text):
    """A value as `systemctl show-environment` prints it: plain, "quoted", or $'quoted with escapes'."""
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return re.sub(r'\\(.)', r'\1', text[1:-1])
    if not (len(text) >= 3 and text.startswith("$'") and text.endswith("'")):
        return text
    simple = {'a': 7, 'b': 8, 'e': 27, 'f': 12, 'n': 10, 'r': 13, 't': 9, 'v': 11, '\\': 92, "'": 39, '"': 34}
    body, out, index = text[2:-1], bytearray(), 0
    while index < len(body):
        char = body[index]
        code = body[index + 1] if char == '\\' and index + 1 < len(body) else None
        if code is None:
            out += char.encode('utf-8', 'surrogateescape')
            index += 1
        elif code in simple:
            out.append(simple[code])
            index += 2
        elif code == 'x' and re.fullmatch(r'[0-9a-fA-F]{2}', body[index + 2:index + 4]):
            out.append(int(body[index + 2:index + 4], 16))
            index += 4
        elif code in '01234567':
            digits = re.match(r'[0-7]{1,3}', body[index + 1:]).group()
            out.append(int(digits, 8) & 0xFF)
            index += 1 + len(digits)
        else:
            out += ('\\' + code).encode('utf-8', 'surrogateescape')
            index += 2
    return out.decode('utf-8', 'surrogateescape')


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
    folder = os.open(path.parent, O_DIR)
    try:
        os.fsync(folder)
    finally:
        os.close(folder)


def _properties(text):
    return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)


# The restart hand-off needs BARRIER=1 (systemd 246), with named stores and FDSTOREREMOVE (older).
HANDOFF_SYSTEMD = 246


def systemd_version(runner=subprocess.run):
    """The version of the running system manager (its Version property), or 0."""
    systemctl = shutil.which('systemctl', path='/usr/sbin:/usr/bin:/sbin:/bin')
    if not systemctl:
        return 0
    try:
        result = runner([systemctl, 'show', '--property=Version', '--value'], capture_output=True, text=True,
                        timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 0
    found = re.match(r'(\d+)', (result.stdout or '').strip()) if result.returncode == 0 else None
    return int(found[1]) if found else 0


def unit_text(account, home, runtime, argv, *, handoff=True):
    """The system unit of the broker account; ``handoff``: name the descriptor store for the restart hand-off."""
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
        # A restart keeps the open vault and the paired browsers: the old broker gives them to the next one
        # through systemd's descriptor store, which only PID 1 and this account reach (restart_handoff).
        # A stop, a failed unit and a reboot drop the store.
        # FDSTORE is set from systemd 254; the marker names the same unit for an older systemd. An older
        # systemd ignores FileDescriptorStorePreserve= (its store already lasts through a restart only).
        *([systemd_environment(RESTART_HANDOFF_MARKER, '1')] if handoff else []),
        'NotifyAccess=main',
        'FileDescriptorStoreMax=1',
        'FileDescriptorStorePreserve=restart',
        # SIGTERM goes to the broker only: its lock watch (gdbus) must outlive the hand-off, and the broker
        # counts a watch that ends as a lock. systemd stops the helpers once the broker has exited.
        'KillMode=mixed',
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
    unit_kind = 'the system unit'
    default_place = 'keep'  # the vault place of a first run without --vault-place
    acl_kind = 'POSIX ACLs'
    CDP_VERSION = '0.77.0'  # the first akdbx whose broker in its own account takes the Chrome connection here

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
        self.installed = self.install_needed = self.moved = self.transition = self.restart_pending = False
        self.fresh = False  # an interrupted --undo gave the last placement back: start a new one
        self.completed = False  # a run of this record reached a working broker
        self.vault_before = None  # the vault's mode and access ACL before the first placement
        self.applied_routes = None  # [CDP profile, default route] of the last run that reached a working broker
        self.broker_version = None  # of the akdbx that this run leaves installed (plan_install)
        self.recorded = False  # a record of this run exists: --undo can reverse it
        self.granted, self.snapshots, self.tailscale_ports = [], [], []
        self.previous = None
        self.unit_state = self.user_unit = dict(NO_UNIT)
        self.unit_pid = 0
        self.trust_before = None
        self.wheel_path = self.workdir = self.base_python = self.base_version = None
        self.rebuild = False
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
            raise Refusal('akdbx isolate is for Linux, macOS and Windows')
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
        # Each broker account has its own install: an update for one user never changes another user's broker.
        self.venv = self.paths.install / self.user.pw_name / 'venv'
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
                base = next((systemd_value(line.split('=', 1)[1]) for line in result.stdout.splitlines()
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

    def windows_options(self):
        """Refuse the options of akdbx isolate on Windows, for a run and for --undo."""
        if getattr(self.args, 'secret_sinks', None) is not None:
            raise Refusal('--secret-sinks and --no-secret-sinks are Windows options: on Linux the broker account takes '
                          'its sinks from serve --secret-sinks and the root helper (docs/secret-sinks.md)')

    def settings(self):
        record = self.previous = self.load_record()
        self.recorded = record is not None
        prior = record or {}
        saved = self.saved_answers()
        asked_key = None if self.args.no_keyfile else (self.absolute(self.args.keyfile) if self.args.keyfile else None)
        if record is not None:
            old_vault = Path(record['vault'])
            old_key = Path(record['keyfile']) if record.get('keyfile') else None
            self.vault = self.absolute(self.args.vault) if self.args.vault is not None else old_vault
            if self.args.no_keyfile or asked_key is not None:
                self.keyfile = asked_key
            elif self.vault == old_vault:
                self.keyfile = old_key
            else:
                saved_key = saved.get('keyfile') if saved.get('vault') and self.absolute(saved['vault']) == self.vault \
                    else None
                self.keyfile = self.absolute(saved_key) if saved_key else None
            self.place = self.args.vault_place or record['vault_place']
            # A new vault, key file or place: the last run's placement is given back first.
            self.transition = (self.vault, self.keyfile, self.place) != (old_vault, old_key, record['vault_place'])
            self.fresh = bool(record.get('given_back'))
        else:
            vault = self.args.vault or saved.get('vault')
            if not vault:
                raise Refusal('name the vault with --vault (akdbx setup saved none for this user)')
            self.vault = self.absolute(vault)
            # The saved key file goes with the saved vault only (as on a later run with a new --vault).
            saved_key = saved.get('keyfile') if saved.get('vault') and self.absolute(saved['vault']) == self.vault \
                else None
            self.keyfile = None if self.args.no_keyfile else asked_key or (self.absolute(saved_key) if saved_key
                                                                            else None)
            self.place = self.args.vault_place or self.default_place
        access = self.args.access or prior.get('access') or saved.get('access') or 'local'
        if access not in ACCESS:
            raise Refusal(LOCAL_REFUSAL if access == 'local' else
                          f'{access} access cannot be isolated; use --access tailscale or --access relay')
        self.access = access
        self.tailscale_name = self.tailnet_port = None
        if access == 'tailscale':
            name = self.args.tailscale_name or prior.get('tailscale_name') or saved.get('tailscale_name')
            port = next((value for value in (self.args.tailnet_port, prior.get('tailnet_port'),
                                             saved.get('tailnet_port')) if value is not None), DEFAULT_TAILNET_PORT)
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
            # Kept for a later change back to Tailscale.
            self.tailscale_name, self.tailnet_port = prior.get('tailscale_name'), prior.get('tailnet_port')
        # The record keeps the last relay URL that worked; a new one is saved after its registration works.
        self.relay_url = prior.get('relay_url')
        self.asked_relay = self.args.relay_url or self.relay_url
        # A later run without --python keeps the Python of the last run (the default one can be too old).
        self.python_choice = Path(self.args.python or prior.get('python') or DEFAULT_PYTHON)
        ssh = self.args.ssh_agent
        self.ssh_agent = bool(ssh if ssh is not None else prior.get('ssh_agent', saved.get('ssh_agent')))
        self.cdp_profile, self.default_route, self.cdp_from_flag = choose_routes(self.args, saved, prior,
                                                                                 self.absolute)
        if self.place == 'keep':
            self.served_vault, self.served_key = self.vault, self.keyfile
        else:
            self.served_vault, self.served_key = self.moved_paths()

    # -- checks before the first change
    def user_unit_state(self):
        """Whether the user's own broker service exists, is enabled and runs, from their service manager."""
        result = self.run(self.user_systemctl(
            'show', USER_UNIT, '--property=LoadState,UnitFileState,ActiveState,MainPID'), timeout=30)
        if result.returncode == 0:
            values = _properties(result.stdout)
            if values.get('LoadState', 'not-found') == 'not-found':
                return dict(NO_UNIT)
            self.unit_pid = int(values.get('MainPID') or 0) if (values.get('MainPID') or '0').isdigit() else 0
            enabled = values.get('UnitFileState')
            return {'present': True, 'enabled': enabled in {'enabled', 'enabled-runtime'},
                    'runtime': enabled == 'enabled-runtime',
                    'active': values.get('ActiveState') in {'active', 'activating', 'reloading'}}
        for path in {self.config_home() / 'systemd' / 'user' / USER_UNIT,
                     Path(self.user.pw_dir) / '.config' / 'systemd' / 'user' / USER_UNIT}:
            if os.path.lexists(path):
                raise Refusal(f"{path} exists, but {self.user.pw_name}'s service manager does not answer, so their "
                              f'own broker cannot be stopped or started: log in as {self.user.pw_name} (or run '
                              f'loginctl enable-linger {self.user.pw_name}) and run this again')
        return dict(NO_UNIT)

    def broker_processes(self):
        """The user's processes that run an akdbx broker (`akdbx serve`), other than their login service's."""
        found = []
        try:
            names = os.listdir(self.paths.proc)
        except OSError:
            return found
        for name in names:
            if not name.isdigit() or int(name) == self.unit_pid:
                continue
            folder = self.paths.proc / name
            try:
                # The real user id: a broker's /proc folder belongs to root (it is not dumpable).
                status = (folder / 'status').read_text(encoding='utf-8', errors='replace')
                uid = next(line.split()[1] for line in status.splitlines() if line.startswith('Uid:'))
                if int(uid) != self.user.pw_uid:
                    continue
                with open(folder / 'cmdline', 'rb') as stream:
                    words = [word.decode('utf-8', 'replace') for word in stream.read(65536).split(b'\0') if word]
            except (OSError, ValueError, StopIteration, IndexError):
                continue
            if 'serve' in words:
                head = words[:words.index('serve')]
                if any(word == 'akdbx.cli' or os.path.basename(word) == 'akdbx' for word in head):
                    found.append(int(name))
        return sorted(found)

    def account_uid(self):
        try:
            return self.users.getpwnam(self.account).pw_uid
        except KeyError:
            return None

    def check_files(self):
        """The vault, key file and snapshot folder must be reachable without links before anything changes."""
        if self.place == 'move' and not (self.transition or self.fresh) and (self.previous or {}).get('moved'):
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
        python = Path(os.path.realpath(self.python_choice))
        for folder in [*reversed(python.parents), python]:
            info = os.stat(folder)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise Refusal(f'{folder} must belong to root and be writable by root only (use --python)')
        return python

    def python_version(self, python):
        result = self.run([python, '-I', '-c', PYTHON_VERSION], timeout=60)
        return result.stdout.strip() if result.returncode == 0 else None

    def built_with(self, python):
        """Whether the install was made with ``python``; here only the version above tells Pythons apart."""
        return True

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
        # Without --wheel the run leaves this akdbx installed: the release wheel, or the install that has it.
        self.broker_version = __version__ if self.args.wheel is None else wheel_version(self.absolute(self.args.wheel))
        self.base_python = self.check_python()
        self.base_version = self.python_version(self.base_python)
        try:
            new_enough = tuple(int(part) for part in self.base_version.split('.')[:2]) >= MIN_PYTHON
        except (AttributeError, ValueError):
            new_enough = False
        if not new_enough:
            raise Refusal(f'{self.base_python} is Python {self.base_version or "of an unknown version"}; akdbx needs '
                          'Python 3.11 or newer: name one with --python')
        # An install made with another Python (an earlier --python) is made again with this one. The
        # environment's Python runs (for its version) only when it comes from the Python checked above.
        self.rebuild = (not self.python.exists() or not self.built_with(self.base_python)
                        or self.python_version(self.python) != self.base_version)
        if self.args.wheel is None and not self.rebuild and self.installed_version() == __version__:
            return
        if self.args.wheel is not None:
            self.wheel_path = self.absolute(self.args.wheel)
            if not self.wheel_path.is_file():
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
        try:
            self.service_text()
        except ValueError as exc:
            raise Refusal(f'the system unit cannot name these paths: {exc}') from None
        others = self.broker_processes()
        if others:
            raise Refusal(f'{self.user.pw_name} runs a broker outside its login service (process '
                          f'{", ".join(map(str, others))}): stop it first (Ctrl-C locks it), then run this again')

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
                'tailscale_name': self.tailscale_name, 'tailnet_port': self.tailnet_port,
                'tailscale_ports': self.tailscale_ports, 'relay_url': self.relay_url, 'ssh_agent': self.ssh_agent,
                'python': str(self.python_choice),
                'cdp_profile': str(self.cdp_profile) if self.cdp_profile else None, 'cdp_from_flag': self.cdp_from_flag,
                'default_route': self.default_route, 'applied_routes': self.applied_routes, 'user_unit': self.user_unit, 'trust_before': self.trust_before,
                'restart_pending': self.restart_pending, 'completed': self.completed, 'granted': self.granted,
                'snapshots': self.snapshots, 'vault_before': self.vault_before}

    def save_record(self):
        if not self.dry:
            write_root_file(self.paths.record(self.user.pw_uid), json.dumps(self.record(), indent=2) + '\n', 0o600)
            self.recorded = True

    def read_trust(self):
        """The trust file that exists before the first run (an administrator's own setup), or None."""
        path = self.paths.trust(self.user.pw_uid)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > STATE_LIMIT:
            raise Refusal(f'{path} is not a small regular file')
        return path.read_text(encoding='utf-8')

    def begin_record(self):
        """Take over what earlier runs changed, and write the record before the first change."""
        previous = self.previous or {}
        # The state of the user's own broker and trust file before the first run is what --undo gives back.
        self.user_unit = previous.get('user_unit') or self.unit_state
        self.trust_before = previous['trust_before'] if 'trust_before' in previous else self.read_trust()
        self.tailscale_ports = list(previous.get('tailscale_ports', []))
        if self.access == 'tailscale' and self.tailnet_port not in self.tailscale_ports:
            self.tailscale_ports.append(self.tailnet_port)
        self.restart_pending = bool(previous.get('restart_pending'))
        self.applied_routes = previous.get('applied_routes')
        # After an interrupted --undo the vault is back with the user: the next placement starts from their file.
        if not self.fresh:
            self.completed = bool(previous.get('completed'))
        if not (self.transition or self.fresh):
            self.granted = [list(item) for item in previous.get('granted', [])]
            self.snapshots = list(dict.fromkeys([*previous.get('snapshots', []), *self.snapshots]))
            self.moved = bool(previous.get('moved')) and self.place == 'move'
            self.vault_before = previous.get('vault_before')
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
        argv = ['disable', '--now', *(['--runtime'] if state.get('runtime') else []), USER_UNIT]
        self.change(f"stop and disable {self.user.pw_name}'s own broker ({USER_UNIT})",
                    lambda: self.checked(self.user_systemctl(*argv), timeout=60))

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
            self.venv.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            # An earlier run that stopped while it made the environment can leave Python there without pip.
            if self.rebuild or self.run([self.python, '-I', '-m', 'pip', '--version'], timeout=60).returncode != 0:
                self.checked([self.base_python, '-m', 'venv', '--clear', self.venv], umask=0o022, timeout=300)
            pip = [self.python, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input']
            self.checked([*pip, '--upgrade', self.wheel_path], umask=0o022, timeout=900)
            # The same version from another build (an explicit --wheel) replaces the installed files.
            self.checked([*pip, '--force-reinstall', '--no-deps', self.wheel_path], umask=0o022, timeout=300)
        self.restart_pending = True
        self.save_record()  # a stop after the install must still restart the broker at the next run
        self.change(f'install akdbx in {self.venv} from {source}', install)
        self.installed = True

    # -- the vault
    def grant(self, path, fd, uid, perms, kind):
        """Give ``uid`` the ``perms`` (``kind``: access, default or default-user); record what it was before.

        The record gets the earlier entry before the change, so that --undo can
        put it back even when this run stops right after the change.
        """
        default = kind != 'access'
        item = None
        if not any(entry[:2] == [str(path), kind] for entry in self.granted):
            existed, before = posix_acl.entry(fd, uid, default=default)
            item = [str(path), kind, before, existed, posix_acl.mask(fd, default=default)]
            self.granted.append(item)
            self.save_record()
        if posix_acl.grant(fd, uid, perms, default=default):
            return True
        if item is not None:
            self.granted.remove(item)
        return False

    def grant_folders(self, items, uid):
        # Only folders of the desktop user get an entry; the broker needs read and search on each.
        for path, fd, info in items:
            if info.st_uid == self.user.pw_uid:
                self.grant(path, fd, uid, posix_acl.READ | posix_acl.EXECUTE, 'access')

    def grant_vault_folder(self, path, fd, uid):
        """The broker account makes, renames and removes files in the vault folder; both users get its new files."""
        rw = posix_acl.READ | posix_acl.WRITE
        self.grant(path, fd, uid, rw | posix_acl.EXECUTE, 'access')
        self.grant(path, fd, uid, rw, 'default')
        self.grant(path, fd, self.user.pw_uid, rw, 'default-user')

    def grant_file(self, path, fd, uid, *, write):
        """Give the broker account read (and write) access to a file; True when its ACL changed."""
        return self.grant(path, fd, uid, posix_acl.READ | (posix_acl.WRITE if write else 0), 'access')

    def keep_vault(self, uid, gid):
        """Give the broker account the vault in place: ACLs, and the vault's akdbx files."""
        changed = []
        with Chain(self.vault) as chain:
            path, fd, info = chain.leaf
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in {self.user.pw_uid, uid}:
                raise Refusal(f'{self.vault} must be a regular file of {self.user.pw_name} with one link')
            if self.vault_before is None and info.st_uid == self.user.pw_uid:
                # --undo puts back the whole ACL: a save by the broker replaces the file and its ACL.
                self.vault_before = vault_state(fd, info)
                self.save_record()
            folder_path, folder, _ = chain.folders[-1]
            self.grant_folders(chain.folders[1:-1], uid)
            self.grant_vault_folder(folder_path, folder, uid)
            # A vault that the broker saved belongs to the account already. An entry would only change the file's
            # ctime, which the running broker reads as a change on disk.
            if info.st_uid != uid and self.grant_file(path, fd, uid, write=True):
                self.restart_pending = True
            prefix = '.' + self.vault.name + '.akdbx'
            for name in os.listdir(folder):
                if name.startswith(prefix):
                    chown_tree(folder, name, uid, gid, changed)
        if self.keyfile is not None:
            with Chain(self.keyfile) as chain:
                self.grant_folders(chain.folders[1:], uid)
                if self.grant_file(chain.leaf[0], chain.leaf[1], uid, write=False):
                    self.restart_pending = True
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
        # The key file has its own folder: no name of the vault's folder can be the same.
        return (self.home / 'vault' / self.vault.name,
                self.home / 'key' / self.keyfile.name if self.keyfile is not None else None)

    def move_vault(self, uid, gid):
        """Copy the vault, its key file and its merge records into the broker account's home.

        The user's files stay as they are. A copy from an earlier run is used
        only when the record says that this run's vault made it; any other
        copy there is kept under a new name.
        """
        target, key_target = self.moved_paths()
        if self.moved:
            return
        names = ('vault', 'key') if self.keyfile is not None else ('vault',)
        with Chain(self.home, directory=True) as home:
            home_fd = home.leaf[1]
            stamp = _stamp()
            for name in ('vault', 'key'):
                if _exists(name, home_fd):
                    aside = f'{name}.previous-{stamp}'
                    os.rename(name, aside, src_dir_fd=home_fd, dst_dir_fd=home_fd)
                    self.note(f'the earlier copy in {self.home / name} is kept as {self.home / aside}')
            folders = {}
            try:
                for name in names:
                    os.mkdir(name, 0o700, dir_fd=home_fd)
                    folders[name] = os.open(name, O_DIR, dir_fd=home_fd)
                    os.fchown(folders[name], uid, gid)
                with Chain(self.vault) as source:
                    source_folder = source.folders[-1][1]
                    for name in sorted(filter(recovery_files(self.vault.name), os.listdir(source_folder))):
                        copy_tree(source_folder, name, folders['vault'], uid, gid)
                    if self.keyfile is not None:
                        with Chain(self.keyfile) as key:
                            copy_file(key.leaf[1], folders['key'], key_target.name, uid, gid)
                    # The vault comes last: its copy marks a complete move.
                    copy_file(source.leaf[1], folders['vault'], target.name, uid, gid)
            finally:
                for fd in folders.values():
                    os.close(fd)
        self.moved = True

    # -- access, unit and trust
    def relay_origin(self):
        argv = [self.python, '-I', '-m', 'akdbx.cli', '--socket', self.socket, 'relay', 'enable']
        if self.asked_relay:
            argv += ['--relay', self.asked_relay]
        result = self.run(self.as_account(*argv), timeout=600)
        try:
            value = json.loads(result.stdout)
        except ValueError:
            value = {}
        if result.returncode != 0 or not value.get('ok') or not str(value.get('origin', '')).startswith('https://'):
            raise Refusal('the broker account could not enable its relay: '
                          + (value.get('error') or (result.stderr or '').strip()[-300:] or 'no answer'))
        if value.get('changed', True):
            self.restart_pending = True
        self.relay_url = self.asked_relay
        return value['origin']

    def follow_relay_origin(self, uid, *, expected=None):
        """Take the relay origin that the broker account saved: a broker moves to the relay's new port at its start."""
        script = ('from akdbx.relay import RelayStore; config = RelayStore().load(); '
                  'print(config.origin if config is not None and config.enabled else "")')
        result = self.run(self.as_account(self.python, '-I', '-c', script), timeout=60)
        origin = result.stdout.strip() if result.returncode == 0 else ''
        if expected is not None and (not origin.startswith('https://') or origin != expected):
            raise Refusal('the running relay origin does not match the saved registration; run isolate again')
        if not origin.startswith('https://') or origin == self.origin:
            return False
        self.origin = origin
        self.write_if_changed(self.paths.trust(self.user.pw_uid), self.trust_text(uid), 'the trust file')
        self.save_record()
        return True

    def serve_argv(self):
        argv = [str(self.python), '-I', '-m', 'akdbx.cli', '--socket', str(self.socket)]
        if self.access == 'tailscale':
            argv += ['--unlock-origin', self.origin]
        # Pending unlock subscriptions must outlive a restart; the runtime folder does not.
        cdp, route = self.routes()
        argv += ['serve', str(self.served_vault), '--client-uid', str(self.user.pw_uid), '--no-print-unlock-link',
                 '--default-fill-route', route, '--notification-state', str(self.home / 'unlock-notifications.json')]
        if cdp is not None:
            # Only a path for the capabilities: the broker account never opens it.
            argv += ['--password-browser-profile', cdp, '--card-browser-profile', cdp]
        if self.access == 'relay':
            argv += ['--relay']
        if self.served_key is not None:
            argv += ['--keyfile', str(self.served_key)]
        if self.ssh_agent:
            argv += ['--ssh-agent']
        return argv

    def service_text(self):
        return unit_text(self.account, self.home, self.runtime, self.serve_argv(),
                         handoff=systemd_version() >= HANDOFF_SYSTEMD)

    def log_hint(self):
        return f'journalctl -u {self.unit_name}'

    def unlock_socket(self):
        return self.socket.with_name('akdbx-unlock.sock')

    def start_service(self, verb):
        systemctl = self.tool('systemctl')

        def start():
            self.checked([systemctl, 'daemon-reload'], timeout=60)
            self.checked([systemctl, 'enable', self.unit_name], timeout=60)
            self.checked([systemctl, verb, self.unit_name], timeout=60)
        self.change(f'enable and {verb} {self.unit_name}', start)

    def session_helpers(self):
        """Helpers that run in the desktop user's session (none on Linux: the broker follows the session itself)."""

    def stop_service(self):
        if os.path.lexists(self.unit_path):
            self.checked([self.tool('systemctl'), 'stop', self.unit_name], timeout=60)

    def remove_service(self):
        systemctl = self.tool('systemctl')
        if os.path.lexists(self.unit_path):
            self.check_unit()

            def stop():
                self.checked([systemctl, 'disable', '--now', self.unit_name], timeout=60)
                self.unit_path.unlink()
                self.checked([systemctl, 'daemon-reload'], timeout=60)
            self.change(f'stop, disable and remove {self.unit_name}', stop)

    def write_unit(self, text):
        self.check_unit()
        current = self.unit_path.read_text(encoding='utf-8') if self.unit_path.is_file() else None
        if current == text:
            return False
        self.restart_pending = True
        self.save_record()
        self.change(f'write {self.unit_kind} {self.unit_path}', lambda: write_root_file(self.unit_path, text))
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

    def wait_and_check(self, uid=None):
        """Ask the broker for its status as the desktop user until it answers (or the start time ends)."""
        deadline = time.monotonic() + START_TIMEOUT
        detail = f'{self.socket} does not exist'
        answered = None
        while True:
            if self.socket.exists():
                result = self.run(self.as_user(self.python, '-I', '-m', 'akdbx.cli', 'status'), timeout=60)
                try:
                    value = json.loads(result.stdout)
                except ValueError:
                    value = None
                if isinstance(value, dict) and value.get('ok'):
                    # A restart hand-off may still be opening the vault (restoring): wait for the final state.
                    if not value.get('restoring'):
                        break
                    answered = value
                else:
                    # Only the latest answer counts: a broker that stopped answering is not running.
                    answered = None
                    detail = (result.stderr or '').strip()[-300:] or result.stdout.strip()[-300:] or 'no answer'
                    if self.access == 'relay' and uid is not None and self.follow_relay_origin(uid):
                        continue
            else:
                answered = None
            if time.monotonic() > deadline:
                if answered is not None:
                    # The broker runs; only its restore takes longer.
                    value = answered
                    self.note("the broker still opens the vault of the last broker; run 'akdbx status' later")
                    break
                raise Refusal(f'{self.user.pw_name} could not reach the isolated broker ({detail}); '
                              f'see {self.log_hint()}')
            self.sleep(0.5)
        # A restored broker can answer without a private URL, so status did not necessarily
        # check the client's trusted origin. Only the broker account's saved registration can change it.
        if self.access == 'relay' and uid is not None:
            relay = value.get('relay')
            active = relay.get('origin') if isinstance(relay, dict) else None
            if active and active != self.origin:
                self.follow_relay_origin(uid, expected=active)
        if self.ssh_agent:
            if value.get('ssh_agent') and value.get('ssh_auth_sock'):
                self.ssh_socket = value['ssh_auth_sock']
            else:
                self.note(f'the broker runs without its SSH agent; see {self.log_hint()}')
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

    def release(self, record):
        """Stop the broker account's unit and give the last run's vault placement back, before a new one."""
        self.stop_service()
        self.release_vault(record)

    def execute(self):
        self.windows_options()
        self.resolve()
        self.own_code_note()
        self.settings()
        self.preflight()
        if self.transition and not self.fresh:
            self.change(f'stop {self.unit_name} and give {self.previous["vault"]} back as it was (the vault, key '
                        'file or vault place changes)', lambda: self.release(self.previous))
        self.begin_record()
        try:
            self.stop_own_broker()
            self.ensure_account()
            uid, gid = self.account_ids()
            self.install()
            if self.place == 'keep':
                self.change(f'give {self.account} access to {self.vault} in place ({self.acl_kind}) and its akdbx '
                            'files',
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
            self.write_unit(self.service_text())
            if not self.dry:
                problem = self.location_problem()
                if problem and problem[0] == 'open':
                    raise Refusal(f'the broker account cannot open the vault or its key file: {problem[1]}')
                if problem:
                    self.note(f'the broker can open the vault but not save it: {problem[1]}')
            self.write_if_changed(self.paths.trust(self.user.pw_uid), self.trust_text(uid), 'the trust file')
        finally:
            self.save_record()
        # A changed unit, install, relay registration or vault file needs a restart (the vault is then locked
        # again); so does one that an earlier run planned but did not finish.
        self.start_service('restart' if self.restart_pending else 'start')
        self.session_helpers()
        status = None
        if not self.dry:
            status = self.wait_and_check(uid)
            self.restart_pending = False
            first = not self.completed
            self.completed = True
            # The route note compares with the routes of the last broker that answered, not with a failed run's.
            routes_changed = self.applied_routes != self.routes()
            self.applied_routes = self.routes()
            self.save_record()
        else:
            first, routes_changed = not self.completed, self.applied_routes != self.routes()
        self.next_steps(first, routes_changed)
        return {'ok': True, 'dry_run': self.dry, 'user': self.user.pw_name, 'account': self.account,
                'unit': self.unit_name, 'socket': str(self.socket), 'vault': str(self.served_vault),
                'vault_place': self.place, 'access': self.access, 'origin': self.origin,
                'status': status, 'changes': self.changes, 'notes': self.notes, 'next': self.next}

    def routes(self):
        """[CDP profile, default route] as the installed broker uses them: an older one (--wheel) takes no Chrome
        connection, so its pins use the extension route."""
        if self.stale_cdp():
            return [None, 'extension']
        return [str(self.cdp_profile) if self.cdp_profile else None, self.default_route]

    def stale_cdp(self):
        return self.cdp_profile is not None and not at_least(self.broker_version, self.cdp_since())

    def next_steps(self, first, routes_changed=False):
        """What the administrator and the user do next; ``first``: no earlier run of this record reached a broker."""
        unlock = self.unlock_socket()
        if self.access == 'tailscale':
            self.next.append(
                f'Point Tailscale Serve at the broker\'s Unix socket: first run sudo tailscale serve status. If port '
                f'{self.tailnet_port} already shows "unix:{unlock}", nothing more is needed. If it serves something '
                f'other than your own broker (another user\'s broker, another service), run this command again with '
                f'another --tailnet-port instead of replacing it. Otherwise run: sudo tailscale serve --bg '
                f'--https={self.tailnet_port} "unix:{unlock}"')
        else:
            if first or (self.previous or {}).get('origin') != self.origin:
                self.next.append(f'The page now opens at {self.origin}. Forget the old address: it is no longer used.')
            # The broker moves to a new relay port at a later start of its own; the trust file names the origin.
            self.next.append("If the unlock link later fails because the relay moved the broker to a new port, run "
                             "this command again: it writes the broker's new address to the trust file.")
        for port in self.tailscale_ports:
            if not (self.access == 'tailscale' and port == self.tailnet_port):
                self.next.append(f'If sudo tailscale serve status still shows port {port} with "unix:{unlock}", remove '
                                 f'that earlier route: sudo tailscale serve --https={port} off')
        # A restart of a broker that already ran in its own account can keep the open vault (restart_handoff).
        self.next.append(f"As {self.user.pw_name}, run 'akdbx status'. If it shows the vault locked (and not "
                         "restoring), open its unlock link and unlock the vault.")
        if first:
            self.next.append(EXTENSION_PAIRING.format(who='the isolated broker'))
            self.next.append(f'If you installed the extension\'s launcher with --socket, run as {self.user.pw_name}: '
                             f'akdbx --socket {self.socket} extension refresh')
        if self.ssh_socket:
            self.next.append(f'Use SSH_AUTH_SOCK={self.ssh_socket} for ssh and Git.')
        if self.place == 'move':
            self.next.append(f'Your vault now lives in {self.served_vault.parent}; your old file is not used until '
                             '--undo copies the vault back. Do not edit it in KeePassXC: changes there do not reach '
                             'the broker.')
        if self.stale_cdp():
            self.next.append(f'The installed broker {self.broker_version} takes no Chrome connection with a broker in its own '
                             f'account, so pins use the browser extension route. Run this command of akdbx '
                             f'{self.CDP_VERSION} or newer without --wheel to install a broker with the CDP route.')
        elif first or routes_changed:
            self.next.append(self.routes_note())
        if first:
            self.next.append('The broker account keeps its own SMS sources (none at its first start), not those of '
                             'your own broker: add them there.')
        for line in self.next:
            self.say('next: ' + line)

    def routes_note(self):
        return self.cdp_note() + (' Window pins (X11), native field pins (AT-SPI) and Android devices over adb are not '
                                  'available with a broker in its own account (the Android credential provider pairs '
                                  'over HTTPS and is not part of this refusal).')

    def cdp_since(self):
        return tuple(int(part) for part in self.CDP_VERSION.split('.'))

    def cdp_note(self):
        """Which route pins use, and the oldest CLI of the user that passes the Chrome connection."""
        cdp = str(self.cdp_profile) if self.cdp_profile else None
        if cdp is None:
            return no_cdp_note(self.cdp_from_flag)
        return ((f'Pins use the CDP route by default, with the Chrome of {cdp}. ' if self.default_route == 'cdp' else
                 f'Pins use the browser extension route by default. With --route cdp they use the Chrome of {cdp}. ')
                + 'Your akdbx CLI connects to that Chrome and passes the connection to the broker, so run akdbx '
                  f'{self.CDP_VERSION} or newer as you.')

    # -- undo
    def undo(self):
        self.windows_options()
        self.resolve()
        path = self.paths.record(self.user.pw_uid)
        record = self.load_record()
        if record is None:
            raise Refusal(f'{self.user.pw_name} has no isolated broker (no {path})')
        self.recorded = True
        self.remove_service()
        trust = self.paths.trust(self.user.pw_uid)
        if record.get('trust_before') is not None:
            self.write_if_changed(trust, record['trust_before'], 'the earlier trust file')
        elif os.path.lexists(trust):
            self.change(f'remove the trust file {trust}', trust.unlink)
        if record.get('vault_place') == 'keep':
            what = f'give {record["vault"]} and its akdbx files back to {self.user.pw_name}'
        elif record.get('moved'):
            what = (f"copy the broker account's vault {record['served_vault']}, its merge records and backups back "
                    f'to {record["vault"]}')
        else:
            what = f'give back what the interrupted run changed for {record["vault"]}'
        if not record.get('given_back'):
            self.change(what + ', and put the ACL entries back as they were', lambda: self.release_vault(record))
            # A retry (after a failed start of your broker) must not copy the broker's vault over your later work.
            record['given_back'] = True
            if not self.dry:
                write_root_file(path, json.dumps(record, indent=2) + '\n', 0o600)
        self.restore_own_broker(record.get('user_unit') or NO_UNIT)
        self.change(f'remove the record {path}', path.unlink)
        self.undo_steps(record)
        return {'ok': True, 'dry_run': self.dry, 'undone': True, 'user': self.user.pw_name, 'changes': self.changes,
                'notes': self.notes, 'next': self.next}

    def restore_own_broker(self, state):
        """Enable and start the user's own broker again as it was before the first run."""
        runtime = ['--runtime'] if state.get('runtime') else []
        if state.get('enabled'):
            self.change(f"enable {self.user.pw_name}'s own broker ({USER_UNIT})",
                        lambda: self.checked(self.user_systemctl('enable', *runtime, USER_UNIT), timeout=60))
        if state.get('active'):
            def start():
                self.checked(self.user_systemctl('start', USER_UNIT), timeout=60)
                if not self.user_broker_runs():
                    raise Refusal(f"{self.user.pw_name}'s own broker did not keep running after its start; as "
                                  f'{self.user.pw_name}, see journalctl --user -u {USER_UNIT}, fix it, and run --undo '
                                  'again')
            self.change(f"start {self.user.pw_name}'s own broker ({USER_UNIT})", start)

    def user_broker_runs(self):
        """The user's own broker service still runs a moment after its start (a simple service can fail late)."""
        for _ in range(USER_START_CHECKS):
            self.sleep(0.5)
            result = self.run(self.user_systemctl('show', USER_UNIT, '--property=ActiveState,SubState'), timeout=30)
            values = _properties(result.stdout) if result.returncode == 0 else {}
            if (values.get('ActiveState'), values.get('SubState')) != ('active', 'running'):
                return False
        return True

    def undo_steps(self, record):
        ports = record.get('tailscale_ports') or []
        saved = self.saved_answers()
        own = None
        if saved.get('access') == 'tailscale' and saved.get('local_port'):
            own = saved.get('tailnet_port') or DEFAULT_TAILNET_PORT
        for port in ports:
            if port == own:
                self.next.append(f'If sudo tailscale serve status shows port {own} with '
                                 f'"unix:{self.unlock_socket()}", or does not show port {own} '
                                 f'at all, point it back at your own broker: sudo tailscale serve --bg --https={own} '
                                 f'https://127.0.0.1:{saved["local_port"]}')
            else:
                self.next.append(f'If sudo tailscale serve status still shows port {port} with '
                                 f'"unix:{self.unlock_socket()}", remove that route of the '
                                 f'broker account: sudo tailscale serve --https={port} off')
        self.next.append(f"As {self.user.pw_name}, run 'akdbx status' to check that your own broker answers.")
        self.next.append(EXTENSION_PAIRING.format(who='your own broker'))
        self.next.append("If you installed the browser extension's launcher with --socket, run akdbx --socket "
                         "YOUR_BROKER_SOCKET extension refresh again.")
        if record.get('vault_place') == 'move' and not record.get('moved'):
            self.next.append(f'The vault was not moved: {record["vault"]} is still your current vault.')
        self.next.append(self.leftovers_note())
        for line in self.next:
            self.say('next: ' + line)

    def leftovers_note(self):
        return (f'The account {self.account}, its home {self.home} and {self.venv.parent} stay. To remove them: '
                f'sudo userdel {self.account} && sudo rm -rf {self.home} {self.venv.parent}')

    def release_vault(self, record):
        """Give back the vault placement of a record: files, ACL entries and the snapshot folder."""
        if record.get('vault_place') == 'keep':
            self.give_back(record)
        elif record.get('moved'):
            self.copy_back(record)
        self.restore_acls(record)
        self.snapshots_back(record)

    def restore_acls(self, record):
        """Put each ACL entry back as it was before the run, the last change first."""
        account = self.account_uid()
        for path_text, kind, before, existed, *rest in reversed(record.get('granted', [])):
            mask = rest[0] if rest else None
            try:
                chain = Chain(Path(path_text), directory=kind != 'access' or os.path.isdir(path_text))
            except (FileNotFoundError, Refusal) as exc:
                self.note(f'the ACL of {path_text} is left as it is ({exc})')
                continue
            with chain:
                who = self.user.pw_uid if kind == 'default-user' else account
                if who is not None:
                    posix_acl.restore(chain.leaf[1], who, before, existed=existed, mask=mask,
                                      default=kind != 'access')

    def give_back(self, record):
        uid, gid = self.user.pw_uid, self.user.pw_gid
        vault = Path(record['vault'])
        changed = []
        self.restored_vault = None  # the identity of the file whose state this puts back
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
            # A save by the broker account replaced the file, its mode and its ACL: put back what was there first.
            before = record.get('vault_before')
            if before is None:
                return changed
            try:
                fd = os.open(vault.name, O_FILE, dir_fd=folder)
            except FileNotFoundError:
                return changed
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    put_vault_state(fd, before)
                    self.restored_vault = os.fstat(fd)
            finally:
                os.close(fd)
        return changed

    def copy_back(self, record):
        """Put the broker account's current vault, merge records and new backups back in the user's place.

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
                mode, same, state = 0o600, False, None
                try:
                    if current is not None:
                        info = os.fstat(current)
                        if not stat.S_ISREG(info.st_mode):
                            raise Refusal(f'{vault} is not a regular file; nothing was copied back')
                        mode = stat.S_IMODE(info.st_mode) & 0o666 or 0o600
                        # The returned vault keeps the group, mode and ACL of your file, as a save does.
                        state = {**vault_state(current, info), 'mode': mode}
                        same = _digest(current) == _digest(source)
                        if not same:
                            backup = aside_name(vault, _stamp())
                            copy_file(current, folder, backup, uid, gid, mode)
                            self.note(f"your earlier {vault.name} differed from the broker's vault; it is kept as "
                                      f'{vault.parent / backup}')
                finally:
                    if current is not None:
                        os.close(current)
                names = os.listdir(source_folder)
                # The merge records of the broker account are the current ones; its backups have unique names.
                for name in sorted(filter(recovery_files(served.name), names)):
                    copy_tree(source_folder, name, folder, uid, gid, replace=True)
                for name in sorted(filter(backup_files(served.name), names)):
                    copy_tree(source_folder, name, folder, uid, gid)
                if not same:
                    copy_file(source, folder, vault.name, uid, gid, mode, state=state)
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
    platform = options.get('platform', sys.platform)
    if platform == 'win32':
        from .isolate_windows import run as run_windows
        return run_windows(args, **{key: value for key, value in options.items() if key != 'platform'})
    if platform == 'darwin':
        from .isolate_macos import MacIsolation as kind
    else:
        kind = Isolation
    isolation = kind(args, **options)
    # Folders that this command makes must be readable by the broker account and the desktop user, whatever the
    # administrator's umask (for example 077). Files get their modes explicitly.
    umask = os.umask(0o022)
    try:
        result = isolation.undo() if args.undo else isolation.execute()
        code = 0
    except (Refusal, OSError, ValueError, subprocess.SubprocessError, posix_acl.AclError) as exc:
        code = 2 if isinstance(exc, Refusal) else 1
        error = str(exc) if code == 2 else f'{type(exc).__name__}: {exc}'
        if isolation.recorded and not isolation.dry:
            error += ('. Run --undo again after the fix.' if args.undo else
                      '. Fix this and run akdbx isolate again, or run it with --undo to give the broker back.')
        result = {'ok': False, 'error': error, 'changes': isolation.changes, 'notes': isolation.notes}
        isolation.say(f'akdbx isolate: {error}')
    finally:
        os.umask(umask)
        isolation.cleanup()
    if args.json:
        print(json.dumps(result), file=isolation.out)
    return code
