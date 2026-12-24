"""`sudo akdbx isolate`: the broker of a desktop user in its own system account (Linux).

Most tests run the command with fake system tools, a fake user table and a
temporary system root. The end-to-end test at the end runs the real command
with sudo on a CI runner (AKDBX_TEST_ISOLATED=1 and AKDBX_TEST_WHEEL).
"""
import argparse
import errno
import hashlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import time
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

if not sys.platform.startswith('linux'):
    pytest.skip('akdbx isolate is a Linux command', allow_module_level=True)

from akdbx import __version__, cli, isolate_cli, posix_acl  # noqa: E402
from akdbx.isolate_cli import Isolation, Paths, Refusal  # noqa: E402

ACCOUNT_UID = os.getuid() + 1000
ACCOUNT_GID = os.getgid() + 1000
# The fields of a real broker's status that the command reads, among many others.
STATUS = {'ok': True, 'version': __version__, 'locked': True, 'lock_timeout_seconds': 900, 'ssh_agent_protocol': 1,
          'ssh_agent': False, 'writes_available': False, 'recovery_required': False}


def _acl_or_skip(path):
    try:
        os.getxattr(path, posix_acl.ACCESS)
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            if os.environ.get('AKDBX_TEST_ISOLATED') == '1':
                pytest.fail('the CI file system must keep POSIX ACLs')
            pytest.skip('this file system keeps no POSIX ACL')


# ----- posix_acl ------------------------------------------------------------


def test_grant_adds_a_named_user_and_the_mask_as_setfacl_does(tmp_path):
    folder = tmp_path / 'folder'
    folder.mkdir(mode=0o700)
    _acl_or_skip(folder)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert posix_acl.grant(fd, ACCOUNT_UID, posix_acl.READ | posix_acl.EXECUTE)
        assert not posix_acl.grant(fd, ACCOUNT_UID, posix_acl.READ)  # already there: no change
        entries = posix_acl.read(fd)
        assert (posix_acl.USER, 5, ACCOUNT_UID) in entries and (posix_acl.MASK, 5, posix_acl.NO_ID) in entries
        assert (posix_acl.GROUP_OBJ, 0, posix_acl.NO_ID) in entries
        # The mode's group bits now show the mask; the owning group still has nothing.
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o750
        assert posix_acl.user_perms(fd, ACCOUNT_UID) == 5
        assert posix_acl.grant(fd, ACCOUNT_UID, posix_acl.WRITE)
        assert posix_acl.user_perms(fd, ACCOUNT_UID) == 7
        assert posix_acl.grant(fd, ACCOUNT_UID, posix_acl.READ | posix_acl.WRITE, default=True)
        default = posix_acl.read(fd, posix_acl.DEFAULT)
        assert (posix_acl.USER, 6, ACCOUNT_UID) in default and (posix_acl.OTHER, 0, posix_acl.NO_ID) in default
        # A new file in the folder gets the entry.
        (folder / 'new').write_bytes(b'')
        new = os.open(folder / 'new', os.O_RDONLY)
        try:
            assert posix_acl.user_perms(new, ACCOUNT_UID) & posix_acl.WRITE
        finally:
            os.close(new)
        # Revoke gives the mode bits back and removes the default ACL.
        assert posix_acl.revoke(fd, ACCOUNT_UID)
        assert posix_acl.revoke(fd, ACCOUNT_UID, default=True)
        assert not posix_acl.revoke(fd, ACCOUNT_UID)
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o700
        assert posix_acl.read(fd, posix_acl.DEFAULT) is None
    finally:
        os.close(fd)


def test_restore_puts_an_earlier_entry_and_default_acl_back(tmp_path):
    folder = tmp_path / 'folder'
    folder.mkdir(mode=0o700)
    _acl_or_skip(folder)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Before: the account may read (a manual setup), and the folder has a default ACL without named entries.
        posix_acl.grant(fd, ACCOUNT_UID, posix_acl.READ)
        os.setxattr(fd, posix_acl.DEFAULT, posix_acl.pack(posix_acl.from_mode(0o700)))
        assert posix_acl.entry(fd, ACCOUNT_UID) == (True, 4)
        assert posix_acl.entry(fd, ACCOUNT_UID, default=True) == (True, None)
        posix_acl.grant(fd, ACCOUNT_UID, 7)
        posix_acl.grant(fd, ACCOUNT_UID, 6, default=True)
        assert posix_acl.restore(fd, ACCOUNT_UID, 4, existed=True)
        assert posix_acl.user_perms(fd, ACCOUNT_UID) == 4
        assert posix_acl.restore(fd, ACCOUNT_UID, None, existed=True, default=True)
        default = posix_acl.read(fd, posix_acl.DEFAULT)
        assert default is not None and not any(tag == posix_acl.USER for tag, _, _ in default)
        assert not posix_acl.restore(fd, ACCOUNT_UID, 4, existed=True)  # nothing left to change
    finally:
        os.close(fd)


def test_undo_puts_each_acl_back_exactly_the_last_grant_first(tmp_path):
    """The folder's ACLs after the grants of a keep run, then after their undo, as the kernel keeps them."""
    folder = tmp_path / 'Sync'
    folder.mkdir(mode=0o770)
    _acl_or_skip(folder)
    other = ACCOUNT_UID + 1
    # Before: an administrator gave another user r-x, with a mask (r--) narrower than the group class (rwx).
    before = [(posix_acl.USER_OBJ, 7, posix_acl.NO_ID), (posix_acl.USER, 5, other),
              (posix_acl.GROUP_OBJ, 7, posix_acl.NO_ID), (posix_acl.MASK, 4, posix_acl.NO_ID),
              (posix_acl.OTHER, 0, posix_acl.NO_ID)]
    os.setxattr(folder, posix_acl.ACCESS, posix_acl.pack(before))
    mode = stat.S_IMODE(folder.stat().st_mode)
    assert mode == 0o740  # the group bits show the mask
    isolation = Isolation(_args(dry_run=True), runner=None, paths=Paths(tmp_path / 'root'), users=None,
                          euid=lambda: 0, platform='linux', out=io.StringIO())
    isolation.user = SimpleNamespace(pw_uid=os.getuid(), pw_name='alice')
    isolation.account_uid = lambda: ACCOUNT_UID
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert isolation.grant(folder, fd, ACCOUNT_UID, 7, 'access')
        assert isolation.grant(folder, fd, ACCOUNT_UID, 6, 'default')
        assert isolation.grant(folder, fd, os.getuid(), 6, 'default-user')
        # A new default ACL starts from the access ACL's own entries, not from the mode bits (which show the mask).
        default = posix_acl.read(fd, posix_acl.DEFAULT)
        assert (posix_acl.GROUP_OBJ, 7, posix_acl.NO_ID) in default
        assert (posix_acl.USER, 5, other) not in default
        isolation.restore_acls({'granted': isolation.granted})
        assert sorted(posix_acl.read(fd)) == sorted(before)  # the mask is r-- again, not the union
        assert posix_acl.read(fd, posix_acl.DEFAULT) is None  # no default ACL with base entries only
        assert stat.S_IMODE(os.fstat(fd).st_mode) == mode
    finally:
        os.close(fd)


def test_restore_keeps_a_mask_without_named_entries(tmp_path):
    folder = tmp_path / 'folder'
    folder.mkdir(mode=0o770)
    _acl_or_skip(folder)
    before = [(posix_acl.USER_OBJ, 7, posix_acl.NO_ID), (posix_acl.GROUP_OBJ, 7, posix_acl.NO_ID),
              (posix_acl.MASK, 4, posix_acl.NO_ID), (posix_acl.OTHER, 0, posix_acl.NO_ID)]
    os.setxattr(folder, posix_acl.ACCESS, posix_acl.pack(before))
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        existed, perms = posix_acl.entry(fd, ACCOUNT_UID)
        mask = posix_acl.mask(fd)
        assert posix_acl.grant(fd, ACCOUNT_UID, 7)
        posix_acl.restore(fd, ACCOUNT_UID, perms, existed=existed, mask=mask)
        assert sorted(posix_acl.read(fd)) == sorted(before)
    finally:
        os.close(fd)


MANUAL_ACL = [(posix_acl.USER_OBJ, 6, posix_acl.NO_ID), (posix_acl.USER, 4, ACCOUNT_UID + 1),
              (posix_acl.GROUP_OBJ, 4, posix_acl.NO_ID), (posix_acl.MASK, 4, posix_acl.NO_ID),
              (posix_acl.OTHER, 0, posix_acl.NO_ID)]


@pytest.mark.parametrize('acl, mode', [(None, 0o600), (MANUAL_ACL, 0o640)])
def test_giving_the_vault_back_puts_its_mode_and_acl_back_after_a_broker_save(tmp_path, acl, mode):
    folder = tmp_path / 'Sync'
    folder.mkdir(mode=0o700)
    _acl_or_skip(folder)
    vault = folder / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(mode)
    if acl:  # an ACL that the user set before (a manual setup of 0.74.0 gives other accounts entries)
        os.setxattr(vault, posix_acl.ACCESS, posix_acl.pack(acl))
    fd = os.open(vault, os.O_RDONLY)
    try:
        before = isolate_cli.vault_state(fd, os.fstat(fd))
    finally:
        os.close(fd)
    assert before == {'gid': os.getgid(), 'mode': mode, 'acl': [list(entry) for entry in acl] if acl else None}
    # A save by the broker account replaces the file: a new ACL with only a named entry for the desktop user.
    saved = folder / '.vault.kdbx.tmp'
    saved.write_bytes(b'the broker saved this')
    os.setxattr(saved, posix_acl.ACCESS, posix_acl.pack([
        (posix_acl.USER_OBJ, 6, posix_acl.NO_ID), (posix_acl.USER, 6, os.getuid()),
        (posix_acl.GROUP_OBJ, 0, posix_acl.NO_ID), (posix_acl.MASK, 6, posix_acl.NO_ID),
        (posix_acl.OTHER, 0, posix_acl.NO_ID)]))
    os.replace(saved, vault)
    assert stat.S_IMODE(vault.stat().st_mode) == 0o660
    isolation = Isolation(_args(), runner=None, paths=Paths(tmp_path / 'root'), users=None, euid=lambda: 0,
                          platform='linux', out=io.StringIO())
    isolation.user = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid(), pw_name='alice')
    isolation.give_back({'vault': str(vault), 'vault_before': json.loads(json.dumps(before))})
    assert stat.S_IMODE(vault.stat().st_mode) == mode
    fd = os.open(vault, os.O_RDONLY)
    try:
        assert sorted(posix_acl.read(fd) or []) == sorted(acl or [])
    finally:
        os.close(fd)


def test_with_user_recomputes_the_mask_from_the_group_class():
    entries = posix_acl.from_mode(0o750) + [(posix_acl.USER, 4, 7), (posix_acl.MASK, 4, posix_acl.NO_ID)]
    result = posix_acl.with_user(entries, 9, posix_acl.WRITE)
    assert (posix_acl.MASK, 7, posix_acl.NO_ID) in result  # group r-x | user r-- | user -w-
    assert (posix_acl.USER, 2, 9) in result and (posix_acl.USER, 4, 7) in result
    assert posix_acl.parse(posix_acl.pack(result)) == sorted(
        result, key=lambda entry: (entry[0], entry[2] if entry[0] in (posix_acl.USER, posix_acl.GROUP) else 0))
    with pytest.raises(posix_acl.AclError):
        posix_acl.parse(b'\x01\x00\x00\x00')


def test_a_vault_with_the_longest_name_is_copied(tmp_path):
    name = 'v' * 250 + '.kdbx'  # 255 bytes, the longest name of a file
    (tmp_path / name).write_bytes(b'synthetic encrypted vault')
    target = tmp_path / 'target'
    target.mkdir()
    source = os.open(tmp_path / name, os.O_RDONLY)
    folder = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
    try:
        isolate_cli.copy_file(source, folder, name, os.getuid(), os.getgid())
    finally:
        os.close(source)
        os.close(folder)
    assert (target / name).read_bytes() == b'synthetic encrypted vault' and os.listdir(target) == [name]


def test_a_copy_is_complete_or_absent(tmp_path, monkeypatch):
    source_path = tmp_path / 'source'
    source_path.write_bytes(b'x' * (3 * isolate_cli.COPY_CHUNK + 5))
    target = tmp_path / 'target'
    target.mkdir()
    source = os.open(source_path, os.O_RDONLY)
    folder = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
    try:
        isolate_cli.copy_file(source, folder, 'copy', os.getuid(), os.getgid())
        assert (target / 'copy').read_bytes() == source_path.read_bytes()
        assert stat.S_IMODE((target / 'copy').stat().st_mode) == 0o600
        monkeypatch.setattr(isolate_cli.os, 'fsync', lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, 'eio')))
        with pytest.raises(OSError):
            isolate_cli.copy_file(source, folder, 'second', os.getuid(), os.getgid())
        assert sorted(os.listdir(target)) == ['copy']  # no partial file, no temporary file
    finally:
        os.close(source)
        os.close(folder)


# ----- the command with fake system tools ---------------------------------


class Users:
    def __init__(self, home, *, account_exists=False, account_uid=ACCOUNT_UID, account_gid=ACCOUNT_GID):
        self.home = home
        self.account = account_exists
        self.account_uid, self.account_gid = account_uid, account_gid

    def getpwnam(self, name):
        if name == 'alice':
            return SimpleNamespace(pw_name='alice', pw_uid=os.getuid(), pw_gid=os.getgid(), pw_dir=str(self.home))
        if name == 'akdbx-alice' and self.account:
            return SimpleNamespace(pw_name=name, pw_uid=self.account_uid, pw_gid=self.account_gid,
                                   pw_dir=str(self.paths.homes / 'alice'))
        if name == 'root':
            return SimpleNamespace(pw_name='root', pw_uid=0, pw_gid=0, pw_dir='/root')
        raise KeyError(name)


class Runner:
    """Fake system tools: records each command and answers the ones the command reads."""

    def __init__(self, users, paths):
        self.users, self.paths, self.calls = users, paths, []
        self.relay = {'ok': True, 'enabled': True, 'changed': True, 'origin': 'https://abcdefghijkl.relay.test'}
        self.user_unit = {'LoadState': 'loaded', 'UnitFileState': 'enabled', 'ActiveState': 'active',
                          'SubState': 'running', 'MainPID': '4242'}
        self.started = ('active', 'running')  # the state of the user's own broker after its start
        self.environment = 'HOME=/home/alice\nLANG=C.UTF-8\n'
        self.manager = True  # the user's service manager answers
        self.fail = set()  # commands that contain one of these texts fail
        self.status = [dict(STATUS)]  # answers in order (None: no answer); the last one repeats
        self.location = (0, '', '')
        self.versions = {}  # Python path -> version (default 3.12.0)
        self.saved_origin = ''  # the relay origin that the broker account saved
        self.expect_origin = None  # the status fails unless the trust file names this origin

    def __call__(self, argv, *, timeout=120, umask=None):
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        line = ' '.join(argv)
        if any(text in line for text in self.fail):
            return subprocess.CompletedProcess(argv, 1, '', 'synthetic failure')
        out = ''
        if argv[:4] == ['/usr/bin/systemctl', '--user', '-M', 'alice@']:
            if not self.manager:
                return subprocess.CompletedProcess(argv, 1, '', 'Failed to connect to bus')
            verb = argv[4:]
            if verb == ['show-environment']:
                out = self.environment
            elif verb[0] == 'show':
                out = '\n'.join(f'{key}={value}' for key, value in self.user_unit.items()) + '\n'
            elif verb[0] == 'disable' and '--now' in verb:
                self.user_unit.update(UnitFileState='disabled', ActiveState='inactive', SubState='dead', MainPID='0')
            elif verb[0] == 'enable':
                self.user_unit['UnitFileState'] = 'enabled-runtime' if '--runtime' in verb else 'enabled'
            elif verb == ['start', 'akdbx.service']:
                self.user_unit.update(ActiveState=self.started[0], SubState=self.started[1], MainPID='4343')
        elif 'useradd' in argv[0]:
            self.users.account = True
        elif argv[-4:-1] == ['-m', 'venv', '--clear']:
            python = Path(argv[-1]) / 'bin' / 'python'
            python.parent.mkdir(parents=True, exist_ok=True)
            python.write_text('')
        elif 'relay' in argv and 'enable' in argv:
            out = json.dumps(self.relay)
        elif argv[-1] == 'status':
            trust = self.paths.etc / f'client-{os.getuid()}.json'
            if self.expect_origin and json.loads(trust.read_text())['unlock_origin'] != self.expect_origin:
                return subprocess.CompletedProcess(argv, 1, '', 'the broker serves another unlock origin')
            answer = self.status.pop(0) if len(self.status) > 1 else self.status[0]
            if answer is None:
                return subprocess.CompletedProcess(argv, 1, '', 'could not connect to the broker')
            out = json.dumps(answer)
        elif '-c' in argv and 'sys.version_info' in argv[argv.index('-c') + 1]:
            out = self.versions.get(argv[0], '3.12.0')
        elif '-c' in argv and 'RelayStore' in argv[argv.index('-c') + 1]:
            out = self.saved_origin
        elif '-c' in argv and 'check_location' in argv[argv.index('-c') + 1]:
            return subprocess.CompletedProcess(argv, *self.location)
        elif '-c' in argv and 'akdbx.__version__' in argv[argv.index('-c') + 1]:
            out = '0.0.1'
        elif argv[:2] == ['/usr/bin/systemctl', 'restart'] or argv[:2] == ['/usr/bin/systemctl', 'start']:
            socket = self.paths.run / 'akdbx-alice' / 'akdbx.sock'
            socket.parent.mkdir(parents=True, exist_ok=True)
            socket.write_text('')
        return subprocess.CompletedProcess(argv, 0, out, '')

    def lines(self):
        return [' '.join(call) for call in self.calls]


def _args(**values):
    defaults = dict(user='alice', vault=None, keyfile=None, no_keyfile=False, vault_place=None, access=None,
                    tailscale_name=None, tailnet_port=None, relay_url=None, ssh_agent=None, wheel=None,
                    python=Path(sys.executable), undo=False, dry_run=False, json=False)
    defaults.update(values)
    return argparse.Namespace(**defaults)


@pytest.fixture
def system(tmp_path, monkeypatch):
    """A desktop user with a vault in ~/Sync, a temporary system root and fake tools."""
    home = tmp_path / 'home'
    sync = home / 'Sync'
    sync.mkdir(parents=True, mode=0o700)
    vault = sync / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    (sync / '.vault.kdbx.akdbx.lock').write_bytes(b'')
    (sync / '.vault.kdbx.akdbx-merge-0123').mkdir()
    (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').write_text('{"state": "saved"}')
    (sync / '.vault.kdbx.akdbx-link').symlink_to('/etc/passwd')
    (sync / 'other.kdbx').write_bytes(b'another vault')
    units = home / '.config' / 'systemd' / 'user'
    units.mkdir(parents=True)
    (units / 'akdbx.service').write_text('# akdbx-setup: written by akdbx setup.\n')
    wheel = tmp_path / f'akdbx-{__version__}-py3-none-any.whl'
    wheel.write_bytes(b'synthetic wheel')
    paths = Paths(tmp_path / 'root')
    users = Users(home)
    users.paths = paths
    runner = Runner(users, paths)
    grants, chowns = [], []
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant',
                        lambda fd, uid, perms, default=False: grants.append(
                            (os.readlink(f'/proc/self/fd/{fd}'), uid, perms, default)) or True)
    monkeypatch.setattr(isolate_cli.posix_acl, 'entry', lambda fd, uid, default=False: (False, None))
    monkeypatch.setattr(isolate_cli.posix_acl, 'mask', lambda fd, default=False: None)
    # Only the changes inside the user's folders (by an open folder) are recorded; nothing changes owner.
    monkeypatch.setattr(isolate_cli.os, 'chown', lambda name, uid, gid, dir_fd=None, follow_symlinks=True: (
        dir_fd is not None and chowns.append((name, uid, gid, follow_symlinks))))
    monkeypatch.setattr(isolate_cli.os, 'fchown', lambda fd, uid, gid: None)
    monkeypatch.setattr(isolate_cli.Isolation, 'check_python', lambda self: Path(sys.executable))

    def make(**values):
        values.setdefault('wheel', wheel)
        out = io.StringIO()
        isolation = Isolation(_args(**values), runner=runner, paths=paths, users=users, euid=lambda: 0,
                              which=lambda name, path=None: '/usr/bin/' + name, sleep=lambda seconds: None,
                              out=out, platform='linux')
        isolation.root_uid = os.getuid()  # the test writes the "root" files as itself
        return isolation
    return SimpleNamespace(home=home, sync=sync, vault=vault, paths=paths, users=users, runner=runner, make=make,
                           grants=grants, chowns=chowns, record=paths.record(os.getuid()),
                           copy=paths.homes / 'alice' / 'vault' / 'vault.kdbx',
                           trust=paths.etc / f'client-{os.getuid()}.json')


UNIT_BEFORE = {'present': True, 'enabled': True, 'runtime': False, 'active': True}


def _tailscale(system, **values):
    values.setdefault('vault', system.vault)
    return system.make(access='tailscale', tailscale_name='node.tailnet.ts.net', **values)


def _undo(system):
    return system.make(undo=True).undo()


@pytest.mark.parametrize('values, needle', [
    (dict(access='local'), 'local access cannot be isolated'),
    (dict(access=None), 'local access cannot be isolated'),
    (dict(user='root', access='relay'), 'must not be root'),
    (dict(user='nobody-here', access='relay'), "no user 'nobody-here'"),
    (dict(access='tailscale'), 'needs --tailscale-name'),
    (dict(access='tailscale', tailscale_name='node.tailnet.ts.net', tailnet_port=0), 'from 1 to 65535'),
    (dict(access='tailscale', tailscale_name='node.tailnet.ts.net', tailnet_port=70000), 'from 1 to 65535'),
    (dict(access='relay', secret_sinks=Path('/home/alice/sinks.json')), 'are Windows options'),
    (dict(access='relay', secret_sinks=False), 'are Windows options'),
])
def test_refusals_change_nothing(system, values, needle):
    isolation = system.make(vault=system.vault, **values)
    with pytest.raises(Refusal, match=needle):
        isolation.execute()
    assert isolation.changes == [] and system.grants == [] and system.chowns == []
    assert not system.paths.etc.exists() and not system.paths.units.exists()


@pytest.mark.parametrize('sinks', [Path('/home/alice/sinks.json'), False])
def test_undo_refuses_the_windows_sink_options(system, sinks):
    isolation = system.make(undo=True, secret_sinks=sinks)
    with pytest.raises(Refusal, match='are Windows options'):
        isolation.undo()
    assert isolation.changes == []


def test_only_root_on_linux_may_run_it(system):
    isolation = _tailscale(system)
    isolation.euid = lambda: 1000
    with pytest.raises(Refusal, match='as root'):
        isolation.execute()
    isolation = _tailscale(system)
    isolation.platform = 'darwin'
    with pytest.raises(Refusal, match='for Linux'):
        isolation.execute()


def test_a_dry_run_shows_every_change_and_makes_none(system):
    isolation = _tailscale(system, dry_run=True)
    result = isolation.execute()
    assert result['dry_run'] and result['origin'] == 'https://node.tailnet.ts.net:9443'
    text = '\n'.join(result['changes'])
    for part in ('stop and disable', 'create the system account akdbx-alice', 'install akdbx',
                 'POSIX ACLs', 'write the system unit', 'trust file', 'enable and restart'):
        assert part in text, part
    assert system.grants == [] and system.chowns == []
    assert not system.paths.etc.exists() and not system.paths.units.exists()
    # Only read-only queries ran: the user's service manager and the Python version.
    for call in system.runner.calls:
        assert call[4] in {'show', 'show-environment'} if call[0].endswith('systemctl') else 'sys.version_info' in call[-1]


def test_a_relay_dry_run_shows_the_planned_registration(system):
    result = system.make(vault=system.vault, access='relay', dry_run=True).execute()
    assert result['origin'] == 'https://NEW-NAME.<relay>'
    assert any('relay registration' in change for change in result['changes'])
    assert not any('relay' in call for call in system.runner.calls)


def test_tailscale_keep_writes_the_unit_and_trust_file_and_gives_the_vault_in_place(system):
    result = _tailscale(system).execute()
    assert result['ok'] and result['status']['ok'] and result['status']['locked']
    unit = (system.paths.units / 'akdbx-alice.service').read_text()
    assert unit.startswith('# akdbx-isolate:')
    for line in ('User=akdbx-alice', 'RuntimeDirectory=akdbx-alice', 'RuntimeDirectoryMode=0711', 'UMask=0077',
                 'NoNewPrivileges=yes', 'Environment="HOME=' + str(system.paths.homes / 'alice') + '"'):
        assert line in unit.splitlines(), line
    execstart = next(line for line in unit.splitlines() if line.startswith('ExecStart='))
    python = str(system.paths.install / 'alice' / 'venv' / 'bin' / 'python')  # each user's own install
    socket = str(system.paths.run / 'akdbx-alice' / 'akdbx.sock')
    state = str(system.paths.homes / 'alice' / 'unlock-notifications.json')
    for word in (python, '-I', '--socket', socket, '--unlock-origin', 'https://node.tailnet.ts.net:9443', 'serve',
                 str(system.vault), '--client-uid', str(os.getuid()), '--no-print-unlock-link', 'extension',
                 '--notification-state', state):
        assert f'"{word}"' in execstart, word
    assert '"--relay"' not in execstart
    trust = json.loads((system.paths.etc / f'client-{os.getuid()}.json').read_text())
    assert trust == {'version': 1, 'broker_uid': ACCOUNT_UID, 'socket': socket,
                     'unlock_origin': 'https://node.tailnet.ts.net:9443'}
    assert stat.S_IMODE((system.paths.etc / f'client-{os.getuid()}.json').stat().st_mode) == 0o644
    # The user's own broker stopped first; the account created; the install from the wheel.
    calls = system.runner.lines()
    stop = next(i for i, call in enumerate(calls) if '--user -M alice@ disable --now akdbx.service' in call)
    assert stop < next(i for i, call in enumerate(calls) if 'useradd' in call)
    assert any('pip install' in call and '.whl' in call and '--force-reinstall' in call for call in calls)
    assert calls[-4:-1] == ['/usr/bin/systemctl daemon-reload', '/usr/bin/systemctl enable akdbx-alice.service',
                            '/usr/bin/systemctl restart akdbx-alice.service']
    assert 'runuser -u alice' in calls[-1] and calls[-1].endswith('-m akdbx.cli status')
    # The ACLs: read and search on the user's folders above, rwx and default entries on the vault folder.
    sync, vault = str(system.sync), str(system.vault)
    assert (sync, ACCOUNT_UID, 7, False) in system.grants
    assert (sync, ACCOUNT_UID, 6, True) in system.grants and (sync, os.getuid(), 6, True) in system.grants
    assert (vault, ACCOUNT_UID, 6, False) in system.grants
    assert (str(system.home), ACCOUNT_UID, 5, False) in system.grants
    # The vault's akdbx files, and the files in a merge record, go to the account; links and other files do not.
    names = {name for name, *_ in system.chowns}
    assert names == {'.vault.kdbx.akdbx.lock', '.vault.kdbx.akdbx-merge-0123', 'receipt.json'}
    assert all(uid == ACCOUNT_UID and gid == ACCOUNT_GID and not follow for _, uid, gid, follow in system.chowns)
    record = json.loads(system.record.read_text())
    assert record['vault_place'] == 'keep' and record['served_vault'] == vault
    assert record['user_unit'] == UNIT_BEFORE and record['restart_pending'] is False
    assert [sync, 'access', None, False, None] in record['granted']
    assert record['vault_before'] == {'gid': os.getgid(), 'mode': 0o600, 'acl': None}
    assert record['completed'] is True and record['python'] == sys.executable
    assert stat.S_IMODE(system.record.stat().st_mode) == 0o600
    route = next(i for i, line in enumerate(result['next'])
                 if 'tailscale serve --bg --https=9443' in line and 'akdbx-unlock.sock' in line)
    assert route < next(i for i, line in enumerate(result['next']) if "run 'akdbx status'" in line)
    assert any(f'akdbx --socket {socket} extension refresh' in line for line in result['next'])
    assert any('Reset broker trust' in line and 'the isolated broker' in line for line in result['next'])


def test_a_second_run_keeps_the_record_and_restarts_nothing(system, monkeypatch):
    _tailscale(system).execute()
    first = json.loads(system.record.read_text())
    # The second run finds every entry in place, and keeps the full list for --undo.
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant', lambda fd, uid, perms, default=False: False)
    system.runner.calls.clear()
    isolation = system.make(wheel=None)  # the record gives the vault and the access
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    text = '\n'.join(result['changes'])
    assert 'write the system unit' not in text and 'trust file' not in text and 'install' not in text
    assert 'stop and disable' not in text and 'enable and start akdbx-alice.service' in text
    assert ['/usr/bin/systemctl', 'start', 'akdbx-alice.service'] in system.runner.calls
    second = json.loads(system.record.read_text())
    assert second['granted'] == first['granted']
    # The account home is the same: no new identity, and SMS sources stay.
    assert not any('Reset broker trust' in line or 'SMS sources' in line for line in result['next'])
    # The state of the user's own broker before the first run stays the one that --undo gives back.
    assert second['user_unit'] == UNIT_BEFORE


def test_a_vault_that_the_broker_saved_gets_no_new_entry_and_no_restart(system):
    _tailscale(system).execute()
    # A save by the broker gives it the vault file: here the file's owner becomes the broker account.
    system.users.account_uid = os.getuid()
    system.grants.clear()
    isolation = system.make(wheel=None)
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    assert not any(path == str(system.vault) for path, *_ in system.grants)
    assert any('enable and start' in change for change in result['changes'])


def test_relay_access_takes_the_new_registration_of_the_broker_account(system):
    result = system.make(vault=system.vault, access='relay', relay_url='https://relay.example.test').execute()
    assert result['origin'] == 'https://abcdefghijkl.relay.test'
    enable = next(call for call in system.runner.calls if 'enable' in call and 'relay' in call)
    assert enable[:4] == ['/usr/bin/runuser', '-u', 'akdbx-alice', '--']
    assert f'HOME={system.paths.homes / "alice"}' in enable
    # The real CLI parser takes the command.
    parsed = cli.parser().parse_args(enable[enable.index('akdbx.cli') + 1:])
    assert parsed.relay_command == 'enable' and parsed.relay_url == 'https://relay.example.test'
    from akdbx.relay import Endpoint
    assert Endpoint.parse(parsed.relay_url).host == 'relay.example.test'  # the relay takes this URL
    unit = (system.paths.units / 'akdbx-alice.service').read_text()
    assert '"--relay"' in unit and '--unlock-origin' not in unit
    trust = json.loads((system.paths.etc / f'client-{os.getuid()}.json').read_text())
    assert trust['unlock_origin'] == 'https://abcdefghijkl.relay.test'
    system.runner.relay = {'ok': False, 'error': 'synthetic relay refusal'}
    with pytest.raises(Refusal, match='synthetic relay refusal'):
        system.make(access='relay').execute()


def test_move_copies_the_vault_and_its_merge_records_and_keeps_that_copy(system):
    key = system.home / 'vault.key'
    key.write_bytes(b'synthetic key file')
    snapshots = system.home / 'snapshots'
    snapshots.mkdir(mode=0o700)
    (system.sync / '.vault.kdbx.akdbx-admission.json').write_text(json.dumps({'snapshot_directory': str(snapshots)}))
    result = _tailscale(system, keyfile=key, vault_place='move').execute()
    copy = system.copy
    assert result['vault'] == str(copy) and copy.read_bytes() == b'synthetic encrypted vault'
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    key_copy = copy.parent.parent / 'key' / 'vault.key'  # its own folder: no name in the vault folder is the same
    assert key_copy.read_bytes() == b'synthetic key file'
    assert (copy.parent / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').read_text() == '{"state": "saved"}'
    assert (copy.parent / '.vault.kdbx.akdbx-admission.json').exists()
    # The bound snapshot folder goes to the account as with keep.
    assert ('snapshots', ACCOUNT_UID, ACCOUNT_GID, False) in system.chowns
    assert json.loads(system.record.read_text())['snapshots'] == [str(snapshots)]
    assert not (copy.parent / '.vault.kdbx.akdbx.lock').exists() and not (copy.parent / 'other.kdbx').exists()
    assert system.vault.read_bytes() == b'synthetic encrypted vault'  # the user's file is not changed
    assert all(path in {str(system.home), str(snapshots)} or not path.startswith(str(system.home))
               for path, *_ in system.grants)  # no ACL on the vault or its folder: only on the snapshot's folders
    execstart = (system.paths.units / 'akdbx-alice.service').read_text()
    assert f'"{copy}"' in execstart and f'"{key_copy}"' in execstart
    # The broker saves its copy; a second run without the flags keeps the move and the copy.
    copy.write_bytes(b'the broker saved this')
    result = system.make().execute()
    assert result['vault_place'] == 'move' and result['vault'] == str(copy)
    assert copy.read_bytes() == b'the broker saved this'
    assert not any(change.startswith('copy ') for change in result['changes'])


def test_a_new_place_gives_the_moved_copy_back_first(system):
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'the broker saved this')
    system.runner.calls.clear()
    result = system.make(vault_place='keep').execute()
    # The broker stopped, its newer copy went back to the user's place, and then the vault was given in place.
    calls = system.runner.lines()
    assert calls.index('/usr/bin/systemctl stop akdbx-alice.service') < calls.index(
        '/usr/bin/systemctl restart akdbx-alice.service')
    assert system.vault.read_bytes() == b'the broker saved this'
    assert len(list(system.sync.glob('vault.before-akdbx-undo-*.kdbx'))) == 1
    assert result['vault'] == str(system.vault) and result['vault_place'] == 'keep'
    assert (str(system.vault), ACCOUNT_UID, 6, False) in system.grants
    record = json.loads(system.record.read_text())
    assert record['vault_place'] == 'keep' and not record['moved']
    assert record['user_unit'] == UNIT_BEFORE  # still the state before the first run


def test_a_new_vault_gives_the_old_one_back_first(system, monkeypatch):
    _tailscale(system).execute()
    restored, given = [], []
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda fd, uid, perms, existed, mask=None, default=False:
                        restored.append((os.readlink(f'/proc/self/fd/{fd}'), uid, default)) or True)
    monkeypatch.setattr(isolate_cli.Isolation, 'give_back', lambda self, record: given.append(record['vault']))
    other = system.home / 'Other'
    other.mkdir(mode=0o700)
    (other / 'new.kdbx').write_bytes(b'another synthetic vault')
    system.grants.clear()
    result = system.make(vault=other / 'new.kdbx').execute()
    assert given == [str(system.vault)] and (str(system.vault), ACCOUNT_UID, False) in restored
    assert (str(other), ACCOUNT_UID, 7, False) in system.grants
    record = json.loads(system.record.read_text())
    assert record['vault'] == str(other / 'new.kdbx') and result['vault'] == str(other / 'new.kdbx')
    # The entries of the old placement were put back; the record holds only the new ones.
    assert not {str(system.sync), str(system.vault)} & {path for path, *_ in record['granted']}
    # A key file change is a new placement as well; the vault's earlier key file goes with the vault.
    key = system.home / 'new.key'
    key.write_bytes(b'synthetic key')
    assert system.make(keyfile=key).execute()['ok']
    assert json.loads(system.record.read_text())['keyfile'] == str(key)


def test_a_new_move_keeps_a_copy_of_an_earlier_isolation_aside(system):
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'an earlier copy')
    system.record.unlink()  # as after --undo
    result = _tailscale(system, vault_place='move').execute()
    assert system.copy.read_bytes() == b'synthetic encrypted vault'
    aside = [path for path in system.copy.parent.parent.iterdir() if path.name.startswith('vault.previous-')]
    assert len(aside) == 1 and (aside[0] / 'vault.kdbx').read_bytes() == b'an earlier copy'
    assert any('kept as' in note for note in result['notes'])


def test_relative_and_home_paths_are_the_desktop_users(system, monkeypatch):
    monkeypatch.chdir(system.home)
    result = _tailscale(system, vault=Path('Sync/vault.kdbx'), dry_run=True).execute()
    assert result['vault'] == str(system.vault)
    isolation = _tailscale(system, vault=Path('~/Sync/vault.kdbx'), dry_run=True)
    assert isolation.execute()['vault'] == str(system.vault)


def test_a_link_in_the_vault_path_is_refused_before_any_change(system):
    link = system.home / 'Linked'
    link.symlink_to(system.sync)
    with pytest.raises(Refusal, match='symbolic link'):
        _tailscale(system, vault=link / 'vault.kdbx').execute()
    assert system.grants == [] and system.chowns == [] and not system.record.exists()
    assert not any('disable' in call for call in system.runner.lines())


def test_a_unit_that_isolate_did_not_write_is_refused_before_any_change(system):
    system.paths.units.mkdir(parents=True)
    (system.paths.units / 'akdbx-alice.service').write_text('[Service]\nExecStart=/bin/true\n')
    with pytest.raises(Refusal, match='not written by akdbx isolate'):
        _tailscale(system).execute()
    assert (system.paths.units / 'akdbx-alice.service').read_text() == '[Service]\nExecStart=/bin/true\n'
    assert not any('disable' in call for call in system.runner.lines()) and not system.record.exists()


def test_a_failure_after_the_stop_leaves_a_record_that_undo_reverses(system):
    system.runner.fail = {'pip install'}
    code = isolate_cli.run(_tailscale(system).args, runner=system.runner, paths=system.paths, users=system.users,
                           euid=lambda: 0, which=lambda name, path=None: '/usr/bin/' + name, out=io.StringIO(),
                           platform='linux')
    assert code == 2
    record = json.loads(system.record.read_text())
    assert record['user_unit'] == UNIT_BEFORE
    system.runner.fail = set()
    system.runner.calls.clear()
    result = _undo(system)
    calls = system.runner.lines()
    assert '/usr/bin/systemctl --user -M alice@ enable akdbx.service' in calls
    assert '/usr/bin/systemctl --user -M alice@ start akdbx.service' in calls
    assert result['undone'] and not system.record.exists()


def test_a_broker_that_cannot_be_stopped_stops_the_run(system):
    system.runner.fail = {'disable --now akdbx.service'}
    with pytest.raises(Refusal, match='disable --now'):
        _tailscale(system).execute()
    assert not system.paths.units.exists() and system.record.exists()


def test_undo_keeps_its_record_until_the_users_broker_runs_again(system, monkeypatch):
    _tailscale(system).execute()
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    system.runner.fail = {'alice@ start'}
    with pytest.raises(Refusal, match='start akdbx.service'):
        _undo(system)
    assert system.record.exists() and not (system.paths.units / 'akdbx-alice.service').exists()
    system.runner.fail = set()
    assert _undo(system)['undone'] and not system.record.exists()


def test_undo_waits_until_the_users_own_broker_keeps_running(system, monkeypatch):
    _tailscale(system).execute()
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    system.runner.started = ('failed', 'failed')  # a simple service starts, then exits
    with pytest.raises(Refusal, match='did not keep running'):
        _undo(system)
    assert system.record.exists()
    system.runner.started = ('active', 'running')
    assert _undo(system)['undone'] and not system.record.exists()


def test_a_runtime_enabled_broker_is_stopped_and_given_back_as_it_was(system, monkeypatch):
    system.runner.user_unit['UnitFileState'] = 'enabled-runtime'
    _tailscale(system).execute()
    assert '/usr/bin/systemctl --user -M alice@ disable --now --runtime akdbx.service' in system.runner.lines()
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    _undo(system)
    assert '/usr/bin/systemctl --user -M alice@ enable --runtime akdbx.service' in system.runner.lines()


def test_undo_gives_back_only_the_states_that_the_users_broker_had(system, monkeypatch):
    system.runner.user_unit = {'LoadState': 'loaded', 'UnitFileState': 'disabled', 'ActiveState': 'active'}
    _tailscale(system).execute()
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    system.runner.calls.clear()
    _undo(system)
    calls = system.runner.lines()
    assert '/usr/bin/systemctl --user -M alice@ start akdbx.service' in calls
    assert not any('alice@ enable' in call for call in calls)


def test_systemd_quoted_values_are_decoded():
    assert isolate_cli.systemd_value('/home/alice/.config') == '/home/alice/.config'
    assert isolate_cli.systemd_value('"/home/alice/my config"') == '/home/alice/my config'
    assert isolate_cli.systemd_value("$'/home/alice/caf\\303\\251 cfg'") == '/home/alice/caf\u00e9 cfg'
    assert isolate_cli.systemd_value("$'/home/al\\x69ce/it\\'s'") == "/home/alice/it's"


def test_the_users_service_manager_finds_the_setup_files(system):
    config = system.home / 'my cfg'
    (config / 'akdbx').mkdir(parents=True, mode=0o700)
    (config / 'akdbx' / 'setup.json').write_text(json.dumps({
        'vault': str(system.vault), 'access': 'tailscale', 'tailscale_name': 'saved.tailnet.ts.net',
        'tailnet_port': 8443}))
    (config / 'akdbx' / 'setup.json').chmod(0o600)
    # systemctl show-environment quotes a value with a space (systemd 248 and later).
    system.runner.environment = f"HOME={system.home}\nXDG_CONFIG_HOME=$'{config}'\n"
    result = system.make().execute()
    assert result['origin'] == 'https://saved.tailnet.ts.net:8443' and result['vault'] == str(system.vault)
    assert any('alice@ disable --now akdbx.service' in call for call in system.runner.lines())


def _saved_setup(system, **answers):
    config = system.home / 'cfg'
    (config / 'akdbx').mkdir(parents=True, mode=0o700, exist_ok=True)
    (config / 'akdbx' / 'setup.json').write_text(json.dumps(answers))
    (config / 'akdbx' / 'setup.json').chmod(0o600)
    system.runner.environment = f"HOME={system.home}\nXDG_CONFIG_HOME={config}\n"


def _execstart(system):
    unit = (system.paths.units / 'akdbx-alice.service').read_text()
    return next(line for line in unit.splitlines() if line.startswith('ExecStart='))


@pytest.mark.parametrize('browsers, route', [([], 'cdp'), (['chrome'], 'extension')])
def test_the_cdp_profile_that_setup_saved_goes_to_the_broker(system, browsers, route):
    profile = system.home / 'chrome-cdp'
    _saved_setup(system, cdp_profile=str(profile), browsers=browsers)
    result = _tailscale(system).execute()
    assert result['ok']
    execstart = _execstart(system)
    for pair in (('--password-browser-profile', str(profile)), ('--card-browser-profile', str(profile)),
                 ('--default-fill-route', route)):
        assert '"{}" "{}"'.format(*pair) in execstart, pair
    assert json.loads(system.record.read_text())['cdp_profile'] == str(profile)
    note = next(line for line in result['next'] if 'Window pins (X11)' in line)
    assert str(profile) in note and 'passes the connection to the broker' in note
    assert ('by default, with the Chrome of' in note) == (route == 'cdp')
    assert any(line.startswith('The broker account keeps its own SMS sources') for line in result['next'])


def test_without_a_saved_cdp_profile_the_broker_names_none(system):
    _saved_setup(system, cdp_profile=None, browsers=['chrome'])
    result = _tailscale(system).execute()
    execstart = _execstart(system)
    assert '"--default-fill-route" "extension"' in execstart and 'browser-profile' not in execstart
    assert json.loads(system.record.read_text())['cdp_profile'] is None
    note = next(line for line in result['next'] if 'Window pins (X11)' in line)
    assert 'saved no CDP profile' in note


def test_the_cdp_profile_option_comes_before_the_setup_answers_and_later_runs_keep_it(system):
    saved, chosen = system.home / 'chrome-cdp', system.home / 'chrome-option'
    _saved_setup(system, cdp_profile=str(saved), browsers=[])
    assert _tailscale(system, cdp_profile=chosen).execute()['ok']
    assert '"--password-browser-profile" "{}"'.format(chosen) in _execstart(system)
    record = json.loads(system.record.read_text())
    assert record['cdp_profile'] == str(chosen) and record['cdp_from_flag'] is True
    assert record['default_route'] == 'cdp'
    # A later run without the option keeps its profile, not the setup answer.
    assert _tailscale(system).execute()['ok']
    assert '"--password-browser-profile" "{}"'.format(chosen) in _execstart(system)
    # --no-cdp-profile removes it, and later runs keep that too.
    result = _tailscale(system, cdp_profile=False).execute()
    execstart = _execstart(system)
    assert 'browser-profile' not in execstart and '"--default-fill-route" "extension"' in execstart
    assert any('--no-cdp-profile chose no CDP profile' in line for line in result['next'])
    assert _tailscale(system).execute()['ok'] and 'browser-profile' not in _execstart(system)


def _old_wheel(tmp_path, version):
    import zipfile
    path = tmp_path / 'old' / f'akdbx-{version}-py3-none-any.whl'
    path.parent.mkdir()
    with zipfile.ZipFile(path, 'w') as wheel:
        wheel.writestr(f'akdbx-{version}.dist-info/METADATA', f'Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n')
    return path


def test_a_broker_without_the_chrome_connection_gets_the_extension_route(system, tmp_path):
    """An older --wheel installs a broker that takes no Chrome connection: its pins use the extension route by
    default, and the note says so, also in a dry run."""
    profile = system.home / 'chrome-cdp'
    _saved_setup(system, cdp_profile=str(profile), browsers=[])
    wheel = _old_wheel(tmp_path, '0.76.0')
    for dry in (True, False):
        result = _tailscale(system, wheel=wheel, dry_run=dry).execute()
        assert any(line.startswith('The installed broker 0.76.0 takes no Chrome connection')
                   and 'akdbx 0.77.0 or newer' in line for line in result['next'])
        assert not any(line.startswith('Pins use') for line in result['next'])
    execstart = _execstart(system)
    assert '"--default-fill-route" "extension"' in execstart and 'browser-profile' not in execstart
    assert json.loads(system.record.read_text())['applied_routes'] == [None, 'extension']
    # A broker that takes it names the routes at the next run.
    result = _tailscale(system).execute()
    assert '"--default-fill-route" "cdp"' in _execstart(system)
    assert any(line.startswith('Pins use the CDP route by default') for line in result['next'])


def test_the_cdp_profile_options_parse():
    from akdbx import cli
    assert cli.parser().parse_args(['isolate']).cdp_profile is None
    assert cli.parser().parse_args(['isolate', '--cdp-profile', '/u/chrome']).cdp_profile == Path('/u/chrome')
    assert cli.parser().parse_args(['isolate', '--no-cdp-profile']).cdp_profile is False


def test_a_setup_file_that_cannot_be_read_keeps_the_last_cdp_route(system):
    profile = system.home / 'chrome-cdp'
    _saved_setup(system, cdp_profile=str(profile), browsers=[])
    assert _tailscale(system).execute()['ok']
    # A repair while the setup file is not used keeps the CDP profile and route of the last run.
    (system.home / 'cfg' / 'akdbx' / 'setup.json').write_text('not json')
    result = _tailscale(system).execute()
    execstart = _execstart(system)
    assert '"--password-browser-profile" "{}"'.format(profile) in execstart
    assert '"--default-fill-route" "cdp"' in execstart
    record = json.loads(system.record.read_text())
    assert record['cdp_profile'] == str(profile) and record['default_route'] == 'cdp'
    assert not any('Window pins (X11)' in line for line in result['next'])  # Nothing changed.
    # A setup that declines the CDP profile removes it.
    _saved_setup(system, cdp_profile=None, browsers=['chrome'])
    result = _tailscale(system).execute()
    assert 'browser-profile' not in _execstart(system)
    assert json.loads(system.record.read_text())['cdp_profile'] is None
    assert any('saved no CDP profile' in line for line in result['next'])


def test_a_new_default_route_is_reported_with_the_same_profile(system):
    profile = system.home / 'chrome-cdp'
    _saved_setup(system, cdp_profile=str(profile), browsers=[])
    _tailscale(system).execute()
    _saved_setup(system, cdp_profile=str(profile), browsers=['chrome'])
    result = _tailscale(system).execute()
    assert '"--default-fill-route" "extension"' in _execstart(system)
    assert json.loads(system.record.read_text())['default_route'] == 'extension'
    note = next(line for line in result['next'] if 'Window pins (X11)' in line)
    assert 'Pins use the browser extension route by default' in note and str(profile) in note


def test_a_route_change_is_reported_after_a_failed_restart(system):
    profile = system.home / 'chrome-cdp'
    _saved_setup(system, cdp_profile=str(profile), browsers=[])
    _tailscale(system).execute()
    _saved_setup(system, cdp_profile=str(profile), browsers=['chrome'])
    system.runner.fail = {'systemctl restart'}
    with pytest.raises(Refusal, match='restart'):
        _tailscale(system).execute()
    assert json.loads(system.record.read_text())['default_route'] == 'extension'
    system.runner.fail = set()
    # The repair reaches the broker with the new route: the note compares with the last working broker.
    result = _tailscale(system).execute()
    note = next(line for line in result['next'] if 'Window pins (X11)' in line)
    assert 'Pins use the browser extension route by default' in note
    assert json.loads(system.record.read_text())['applied_routes'] == [str(profile), 'extension']


def test_a_login_service_without_a_service_manager_is_refused(system, tmp_path):
    system.runner.manager = False
    with pytest.raises(Refusal, match='service manager does not answer'):
        _tailscale(system).execute()
    assert not system.record.exists()
    (system.home / '.config' / 'systemd' / 'user' / 'akdbx.service').unlink()
    assert _tailscale(system).execute()['ok']


def test_the_check_waits_for_a_broker_that_answers(system):
    system.runner.status = [None, None, dict(STATUS)]
    result = _tailscale(system, ssh_agent=True).execute()
    assert result['ok'] and sum(call[-1] == 'status' for call in system.runner.calls) == 3
    assert any('without its SSH agent' in note for note in result['notes'])
    assert not any('SSH_AUTH_SOCK' in line for line in result['next'])


def test_the_location_check_tells_open_from_save_problems(system):
    system.runner.location = (1, '', 'PermissionError: [Errno 13] Permission denied')
    with pytest.raises(Refusal, match='cannot open the vault or its key file: PermissionError'):
        _tailscale(system).execute()
    assert not any(call[:2] == ['/usr/bin/systemctl', 'restart'] for call in system.runner.calls)
    assert system.record.exists()  # --undo can give it back
    system.runner.location = (0, 'the vault folder is not writable\n', '')
    result = system.make().execute()
    assert any('can open the vault but not save it: the vault folder is not writable' in note
               for note in result['notes'])


def test_the_release_wheel_must_match_the_release_sums(system, tmp_path):
    name = f'akdbx-{__version__}-py3-none-any.whl'
    wheel = b'synthetic wheel'
    answers = {}

    def fetch(url, limit):
        return answers[url.rsplit('/', 1)[-1]]
    isolation = _tailscale(system, wheel=None)
    isolation.fetch = fetch
    answers.update({'SHA256SUMS': f'{hashlib.sha256(wheel).hexdigest()}  {name}\n'.encode(), name: wheel})
    assert isolation.release_wheel(tmp_path).read_bytes() == wheel
    answers[name] = b'another wheel'
    with pytest.raises(Refusal, match='does not match'):
        isolation.release_wheel(tmp_path / 'x')
    answers['SHA256SUMS'] = b'0' * 64 + b'  akdbx-0.0.0-py3-none-any.whl\n'
    with pytest.raises(Refusal, match='names no'):
        isolation.release_wheel(tmp_path)


def test_undo_gives_the_broker_back_to_the_user(system, monkeypatch):
    config = system.home / '.config' / 'akdbx'
    config.mkdir(parents=True, mode=0o700)
    (config / 'setup.json').write_text(json.dumps({'access': 'tailscale', 'tailnet_port': 9443, 'local_port': 9444}))
    (config / 'setup.json').chmod(0o600)
    _tailscale(system).execute()
    restored = []
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore',
                        lambda fd, uid, perms, existed, mask=None, default=False: restored.append(
                            (os.readlink(f'/proc/self/fd/{fd}'), uid, perms, existed, default)) or True)
    given = []
    monkeypatch.setattr(isolate_cli, 'chown_tree', lambda directory, name, uid, gid, changed: given.append((name, uid)))
    system.runner.calls.clear()
    result = _undo(system)
    assert result['undone']
    assert not (system.paths.units / 'akdbx-alice.service').exists()
    assert not (system.paths.etc / f'client-{os.getuid()}.json').exists()
    assert not system.record.exists()
    # The ACL entries are put back as they were, and the vault and its akdbx files belong to the user again.
    assert (str(system.sync), ACCOUNT_UID, None, False, False) in restored
    # The last grant first: the user's default entry goes before the account's, which made the default ACL.
    assert restored.index((str(system.sync), os.getuid(), None, False, True)) < restored.index(
        (str(system.sync), ACCOUNT_UID, None, False, True))
    assert {name for name, _ in given} == {'vault.kdbx', '.vault.kdbx.akdbx.lock', '.vault.kdbx.akdbx-merge-0123',
                                           '.vault.kdbx.akdbx-link'}
    assert all(uid == os.getuid() for _, uid in given)
    calls = system.runner.lines()
    assert '/usr/bin/systemctl disable --now akdbx-alice.service' in calls
    assert '/usr/bin/systemctl --user -M alice@ enable akdbx.service' in calls
    assert '/usr/bin/systemctl --user -M alice@ start akdbx.service' in calls
    point_back = next(line for line in result['next'] if 'https://127.0.0.1:9444' in line)
    # Only a port that shows the broker account's socket, or no route, is pointed back (another service may use it).
    assert point_back.startswith('If sudo tailscale serve status shows port 9443 with "unix:')
    assert 'or does not show port 9443 at all' in point_back
    assert 'sudo tailscale serve --bg --https=9443 https://127.0.0.1:9444' in point_back
    assert any('Reset broker trust' in line and 'your own broker' in line for line in result['next'])


def test_undo_puts_back_a_trust_file_that_was_there_before(system, monkeypatch):
    system.paths.etc.mkdir(parents=True)
    system.trust.write_text('{"version": 1, "an": "administrator setup"}\n')
    _tailscale(system).execute()
    assert json.loads(system.trust.read_text())['broker_uid'] == ACCOUNT_UID
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    _undo(system)
    assert system.trust.read_text() == '{"version": 1, "an": "administrator setup"}\n'


def test_undo_copies_the_moved_vault_back_and_keeps_the_users_old_file(system, monkeypatch):
    snapshots = system.home / 'snapshots'
    snapshots.mkdir(mode=0o700)
    (system.sync / '.vault.kdbx.akdbx-admission.json').write_text(json.dumps({'snapshot_directory': str(snapshots)}))
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'the broker saved this')
    (system.copy.parent / '.vault.kdbx.akdbx-backup-20261214T101010Z').write_bytes(b'an encrypted backup')
    restored = []
    real_restore = posix_acl.restore
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda fd, uid, *args, **kwargs: restored.append(
        os.readlink(f'/proc/self/fd/{fd}')) or True)
    bundle = system.copy.parent / '.vault.kdbx.akdbx-merge-4567'
    bundle.mkdir()
    (bundle / 'receipt.json').write_text('{"state": "saved"}')
    (system.copy.parent / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').write_text('{"state": "checked"}')
    system.runner.calls.clear()
    result = _undo(system)
    assert system.vault.read_bytes() == b'the broker saved this'
    backups = list(system.sync.glob('vault.before-akdbx-undo-*.kdbx'))
    assert len(backups) == 1 and backups[0].read_bytes() == b'synthetic encrypted vault'
    assert (system.sync / '.vault.kdbx.akdbx-merge-4567' / 'receipt.json').exists()
    assert (system.sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').read_text() == '{"state": "checked"}'
    # The backups that the broker's saves wrote come back too.
    assert (system.sync / '.vault.kdbx.akdbx-backup-20261214T101010Z').read_bytes() == b'an encrypted backup'
    assert any('kept as' in note for note in result['notes'])
    # The entries on the snapshot folder's parents are put back as with keep.
    assert str(system.home) in restored
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', real_restore)
    assert '/usr/bin/systemctl --user -M alice@ start akdbx.service' in system.runner.lines()
    # A second undo has nothing to do; an unchanged copy makes no backup.
    assert not system.record.exists()
    _tailscale(system, vault_place='move').execute()
    _undo(system)
    assert len(list(system.sync.glob('vault.before-akdbx-undo-*.kdbx'))) == 1


def test_a_new_tailnet_port_or_access_names_the_old_route_to_remove(system, monkeypatch):
    config = system.home / '.config' / 'akdbx'
    config.mkdir(parents=True, mode=0o700)
    (config / 'setup.json').write_text(json.dumps({'access': 'tailscale', 'tailnet_port': 9443, 'local_port': 9444}))
    (config / 'setup.json').chmod(0o600)
    _tailscale(system).execute()
    result = system.make(tailnet_port=8443).execute()
    assert any('tailscale serve --https=9443 off' in line for line in result['next'])
    assert any('--https=8443 "unix:' in line for line in result['next'])
    result = system.make(access='relay').execute()
    assert any('tailscale serve --https=8443 off' in line for line in result['next'])
    assert json.loads(system.record.read_text())['tailscale_ports'] == [9443, 8443]
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    result = _undo(system)
    # The setup's own port points back at the user's broker, also when its route was removed; the other port is
    # removed.
    point_back = next(line for line in result['next'] if 'https://127.0.0.1:9444' in line)
    assert 'or does not show port 9443 at all' in point_back
    assert 'sudo tailscale serve --bg --https=9443 https://127.0.0.1:9444' in point_back
    assert any('tailscale serve --https=8443 off' in line for line in result['next'])


def test_a_later_run_keeps_the_relay_control_url(system):
    system.make(vault=system.vault, access='relay', relay_url='https://relay.example.test').execute()
    system.runner.calls.clear()
    system.make().execute()
    enable = next(call for call in system.runner.calls if 'enable' in call and 'relay' in call)
    assert enable[-2:] == ['--relay', 'https://relay.example.test']


def test_a_broker_outside_the_login_service_is_refused_before_any_change(system):
    def process(pid, uid, *argv):
        folder = system.paths.proc / str(pid)
        folder.mkdir(parents=True)
        (folder / 'status').write_text(f'Name:\tpython3\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n')
        (folder / 'cmdline').write_bytes(b'\0'.join(arg.encode() for arg in argv) + b'\0')
    process(4242, os.getuid(), '/usr/bin/python3', '-m', 'akdbx.cli', 'serve', str(system.vault))  # login service
    process(5000, os.getuid(), '/usr/bin/python3', '-m', 'akdbx.cli', 'status')
    process(5001, os.getuid() + 1, '/home/bob/.local/bin/akdbx', 'serve', '/home/bob/vault.kdbx')
    assert _tailscale(system, dry_run=True).execute()['ok']
    process(5002, os.getuid(), '/home/alice/.local/bin/akdbx', '--socket', '/tmp/a.sock', 'serve', str(system.vault))
    with pytest.raises(Refusal, match=r'outside its login service \(process 5002\)'):
        _tailscale(system).execute()
    assert not system.record.exists() and not any('disable' in call for call in system.runner.lines())


def test_an_install_without_pip_is_made_again(system):
    python = system.paths.install / 'alice' / 'venv' / 'bin' / 'python'
    python.parent.mkdir(parents=True)
    python.write_text('')  # an earlier run stopped while venv made the environment
    system.runner.fail = {'-m pip --version'}
    _tailscale(system).execute()
    assert any(call.endswith(f'-m venv --clear {python.parent.parent}') for call in system.runner.lines())


def test_each_entry_is_in_the_record_before_it_changes(system, monkeypatch):
    seen = []

    def grant(fd, uid, perms, default=False):
        path = os.readlink(f'/proc/self/fd/{fd}')
        kind = 'access' if not default else ('default-user' if uid == os.getuid() else 'default')
        record = json.loads(system.record.read_text())
        seen.append([path, kind] in [item[:2] for item in record['granted']])
        return True
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant', grant)
    _tailscale(system).execute()
    assert seen and all(seen)


def test_a_restart_that_did_not_happen_is_done_by_the_next_run(system, monkeypatch):
    system.runner.fail = {'systemctl restart'}
    with pytest.raises(Refusal, match='restart'):
        _tailscale(system).execute()
    assert json.loads(system.record.read_text())['restart_pending'] is True
    system.runner.fail = set()
    # Nothing changes in the second run: only the restart that the first run planned remains.
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant', lambda fd, uid, perms, default=False: False)
    system.runner.calls.clear()
    isolation = system.make(wheel=None)
    isolation.installed_version = lambda: __version__
    isolation.execute()
    assert ['/usr/bin/systemctl', 'restart', 'akdbx-alice.service'] in system.runner.calls
    assert json.loads(system.record.read_text())['restart_pending'] is False


def test_python_older_than_3_11_is_refused_before_any_change(system):
    system.runner.versions[sys.executable] = '3.10.12'  # Ubuntu 22.04's python3
    with pytest.raises(Refusal, match='needs Python 3.11 or newer'):
        _tailscale(system).execute()
    assert not system.record.exists() and not any('disable' in call for call in system.runner.lines())


def test_an_install_made_with_another_python_is_made_again(system):
    python = system.paths.install / 'alice' / 'venv' / 'bin' / 'python'
    python.parent.mkdir(parents=True)
    python.write_text('')
    system.runner.versions[str(python)] = '3.10.12'  # an earlier run with the default python3
    _tailscale(system).execute()
    assert any(call.endswith(f'-m venv --clear {python.parent.parent}') for call in system.runner.lines())


def test_a_refused_relay_url_is_not_kept_for_the_next_run(system):
    system.make(vault=system.vault, access='relay', relay_url='https://relay.example.test').execute()
    system.runner.relay = {'ok': False, 'error': 'this broker is registered with https://relay.example.test'}
    with pytest.raises(Refusal, match='registered with'):
        system.make(relay_url='https://other.example.test').execute()
    assert json.loads(system.record.read_text())['relay_url'] == 'https://relay.example.test'


@pytest.mark.parametrize('restored', [False, True])
def test_a_relay_broker_that_moves_to_a_new_port_at_its_start_is_followed(system, restored):
    moved = 'https://abcdefghijkl.relay.test:8443'
    system.runner.saved_origin = moved
    if restored:
        # No unlock or pairing link in this reply, so status succeeds even with the old trust file.
        system.runner.status = [dict(STATUS, locked=False, relay={'origin': moved})]
    else:
        system.runner.expect_origin = moved
    result = system.make(vault=system.vault, access='relay').execute()
    assert result['ok'] and result['origin'] == moved
    # A move at a later start (a reboot) needs another run, which writes the new origin.
    assert any('run this command again' in line for line in result['next'])
    assert json.loads(system.trust.read_text())['unlock_origin'] == moved
    assert json.loads(system.record.read_text())['origin'] == moved


def test_an_unconfirmed_relay_origin_does_not_replace_the_trusted_one(system):
    system.runner.saved_origin = system.runner.relay['origin']
    system.runner.status = [dict(STATUS, locked=False, relay={'origin': 'https://other.relay.test'})]
    with pytest.raises(Refusal, match='saved registration'):
        system.make(vault=system.vault, access='relay').execute()
    assert json.loads(system.trust.read_text())['unlock_origin'] == system.runner.saved_origin


def test_a_change_back_to_tailscale_keeps_its_name_and_port(system):
    _tailscale(system, tailnet_port=8443).execute()
    system.make(access='relay').execute()
    assert system.make(access='tailscale').execute()['origin'] == 'https://node.tailnet.ts.net:8443'


def test_a_restrictive_umask_still_makes_readable_folders(system):
    umask = os.umask(0o077)
    try:
        code = isolate_cli.run(_tailscale(system).args, runner=system.runner, paths=system.paths,
                               users=system.users, euid=lambda: 0, which=lambda name, path=None: '/usr/bin/' + name,
                               out=io.StringIO(), platform='linux')
    finally:
        os.umask(umask)
    assert code == 0
    for folder in (system.paths.etc, system.paths.install, system.paths.install / 'alice'):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o755, folder
    assert stat.S_IMODE(system.trust.stat().st_mode) == 0o644


def test_a_path_that_a_unit_cannot_name_is_refused_before_any_change(system):
    vault = system.sync / 'line\nbreak.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    with pytest.raises(Refusal, match='cannot name these paths'):
        _tailscale(system, vault=vault).execute()
    assert not system.record.exists() and not any('disable' in call for call in system.runner.lines())


def test_a_second_undo_does_not_copy_the_vault_back_again(system):
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'the broker saved this')
    system.runner.started = ('failed', 'failed')
    with pytest.raises(Refusal, match='did not keep running'):
        _undo(system)
    assert system.vault.read_bytes() == b'the broker saved this'
    system.vault.write_bytes(b'you changed it after the undo')
    system.runner.started = ('active', 'running')
    assert _undo(system)['undone']
    assert system.vault.read_bytes() == b'you changed it after the undo'
    assert len(list(system.sync.glob('vault.before-akdbx-undo-*.kdbx'))) == 1


@pytest.mark.parametrize('place', ['move', 'keep'])
def test_a_run_after_an_interrupted_undo_starts_from_the_users_vault(system, place):
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'the broker saved this')
    system.runner.started = ('failed', 'failed')
    with pytest.raises(Refusal, match='did not keep running'):
        _undo(system)
    assert json.loads(system.record.read_text())['given_back'] is True
    system.vault.write_bytes(b'you changed it after the undo')
    system.runner.started = ('active', 'running')
    result = system.make(vault_place=place).execute()
    # The placement that the undo gave back is not given back again, and the new one starts from your file.
    assert not any('back as it was' in change for change in result['changes'])
    assert system.vault.read_bytes() == b'you changed it after the undo'
    assert len(list(system.sync.glob('vault.before-akdbx-undo-*.kdbx'))) == 1
    if place == 'move':
        assert system.copy.read_bytes() == b'you changed it after the undo'
    record = json.loads(system.record.read_text())
    assert 'given_back' not in record and record['moved'] is (place == 'move')
    assert any('Reset broker trust' in line for line in result['next'])


def test_a_retry_after_a_failed_first_start_still_shows_the_first_steps(system):
    system.runner.fail = {'systemctl restart'}
    with pytest.raises(Refusal, match='restart'):
        _tailscale(system).execute()
    assert json.loads(system.record.read_text())['completed'] is False
    system.runner.fail = set()
    result = system.make().execute()
    assert any('Reset broker trust' in line for line in result['next'])
    assert any('SMS sources' in line for line in result['next'])
    assert json.loads(system.record.read_text())['completed'] is True


def test_a_planned_restart_is_in_the_record_before_the_install_or_unit_changes(system, monkeypatch):
    seen = []
    call = Runner.__call__

    def runner(self, argv, **kwargs):
        if '--force-reinstall' in map(str, argv):
            seen.append(('install', json.loads(system.record.read_text())['restart_pending']))
        return call(self, argv, **kwargs)
    monkeypatch.setattr(Runner, '__call__', runner)
    write = isolate_cli.write_root_file

    def write_root_file(path, text, *args, **kwargs):
        if path.suffix == '.service':
            seen.append(('unit', json.loads(system.record.read_text())['restart_pending']))
        return write(path, text, *args, **kwargs)
    monkeypatch.setattr(isolate_cli, 'write_root_file', write_root_file)
    _tailscale(system).execute()
    assert ('install', True) in seen
    seen.clear()
    isolation = system.make(wheel=None, ssh_agent=True)  # a new unit, and no install
    isolation.installed_version = lambda: __version__
    isolation.execute()
    assert seen == [('unit', True)]


def test_a_dry_run_checks_that_a_named_wheel_exists(system, tmp_path):
    with pytest.raises(Refusal, match='is not a file'):
        _tailscale(system, dry_run=True, wheel=tmp_path / 'missing.whl').execute()


def test_undo_of_a_move_keeps_the_acl_and_mode_of_your_vault_file(system, monkeypatch):
    _acl_or_skip(system.sync)
    system.vault.chmod(0o640)
    os.setxattr(system.vault, posix_acl.ACCESS, posix_acl.pack(MANUAL_ACL))
    _tailscale(system, vault_place='move').execute()
    system.copy.write_bytes(b'the broker saved this')
    monkeypatch.setattr(isolate_cli.posix_acl, 'restore', lambda *args, **kwargs: True)
    _undo(system)
    assert system.vault.read_bytes() == b'the broker saved this'
    assert stat.S_IMODE(system.vault.stat().st_mode) == 0o640
    fd = os.open(system.vault, os.O_RDONLY)
    try:
        assert sorted(posix_acl.read(fd)) == sorted(MANUAL_ACL)
    finally:
        os.close(fd)


def test_a_long_vault_name_is_cut_to_fit_when_it_is_kept_aside():
    name = isolate_cli.aside_name(Path('/home/alice/' + 'v' * 250 + '.kdbx'), isolate_cli._stamp())
    assert len(name.encode()) == 255 and name.endswith('.kdbx') and '.before-akdbx-undo-' in name
    assert isolate_cli.aside_name(Path('/home/alice/vault.kdbx'), 'STAMP') == 'vault.before-akdbx-undo-STAMP.kdbx'
    wide = isolate_cli.aside_name(Path('/x/' + '\u00fc' * 130 + '.kdbx'), 'S')
    assert len(wide.encode()) <= 255 and wide.startswith('\u00fc')  # cut at a whole character


def test_a_first_run_with_another_vault_does_not_take_the_saved_key_file(system):
    key = system.home / 'vault.key'
    key.write_bytes(b'synthetic key file')
    config = system.home / '.config' / 'akdbx'
    config.mkdir(parents=True, mode=0o700)
    (config / 'setup.json').write_text(json.dumps({'vault': str(system.vault), 'keyfile': str(key)}))
    (config / 'setup.json').chmod(0o600)
    for vault, expected in ((system.sync / 'other.kdbx', None), (system.vault, key)):
        isolation = _tailscale(system, vault=vault)
        isolation.resolve()
        isolation.settings()
        assert isolation.keyfile == expected, vault


def test_a_later_run_keeps_the_python_of_the_last_run(system):
    newer = Path('/opt/python3.12/bin/python3')
    _tailscale(system, python=newer).execute()
    assert json.loads(system.record.read_text())['python'] == str(newer)
    isolation = system.make(python=None)
    isolation.execute()
    assert isolation.python_choice == newer
    assert system.make(python=Path('/usr/local/bin/python3.13')).execute()['ok']
    assert json.loads(system.record.read_text())['python'] == '/usr/local/bin/python3.13'


def test_names_for_copies_aside_are_new_each_time():
    assert isolate_cli._stamp() != isolate_cli._stamp()


def test_the_cli_runs_isolate_before_it_looks_for_a_broker(monkeypatch):
    seen = []
    monkeypatch.setattr(isolate_cli, 'run', lambda args: seen.append(args.user) or 0)
    monkeypatch.setattr(cli, 'default_broker_uid', lambda: pytest.fail('isolate must not look for a broker'))
    assert cli.main(['isolate', '--user', 'alice', '--dry-run']) == 0
    assert seen == ['alice']


# ----- the real command, as root, on a CI runner ---------------------------


def _sudo(*argv, check=True, timeout=900):
    return subprocess.run(['sudo', '-n', *map(str, argv)], capture_output=True, text=True, timeout=timeout, check=check)


def _existing(user, uid):
    """What an isolated broker of ``user`` would change, where it exists already."""
    import pwd
    found = []
    try:
        pwd.getpwnam('akdbx-' + user)
        found.append('the account akdbx-' + user)
    except KeyError:
        pass
    # The command stops the user's own broker: the test never runs where one is set up.
    config = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config')
    for path in (f'/opt/akdbx/{user}', f'/var/lib/akdbx/{user}', f'/etc/systemd/system/akdbx-{user}.service',
                 f'/etc/akdbx/client-{uid}.json', f'/etc/akdbx/isolated-{uid}.json',
                 Path.home() / '.config' / 'systemd' / 'user' / 'akdbx.service',
                 config / 'systemd' / 'user' / 'akdbx.service'):
        if os.path.lexists(path):
            found.append(str(path))
    # As the command does: a service manager that answers can know the unit from another folder than this
    # environment names; without an answer, the unit files above decide.
    result = subprocess.run(['systemctl', '--user', '-M', user + '@', 'show', 'akdbx.service', '--property=LoadState',
                             '--value'], capture_output=True, text=True, timeout=30)
    if result.returncode == 0 and result.stdout.strip() not in {'', 'not-found'}:
        found.append(f"the unit akdbx.service of {user}'s service manager ({result.stdout.strip()})")
    return found


def _acl_state(path):
    """The mode bits and the ACLs (both of a folder, the access ACL of a file), as the kernel keeps them."""
    state = [stat.S_IMODE(os.stat(path).st_mode)]
    for name in (posix_acl.ACCESS, posix_acl.DEFAULT) if os.path.isdir(path) else (posix_acl.ACCESS,):
        try:
            state.append(sorted(posix_acl.parse(os.getxattr(path, name))))
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
            state.append(None)
    return state


# A save by the broker account, as persistence writes it: a new file with an ACL for the desktop user, then a rename.
SAVE = """import os, sys
from pathlib import Path
from akdbx import runtime
runtime.set_client_uid(int(sys.argv[2]))
from akdbx.persistence import VaultStore
vault = Path(sys.argv[1])
folder = os.open(vault.parent, os.O_RDONLY | os.O_DIRECTORY)
assert VaultStore.shared_folder(folder)
VaultStore._write_file(folder, '.akdbx-test-save', vault.read_bytes(), shared=True)
os.replace('.akdbx-test-save', vault.name, src_dir_fd=folder, dst_dir_fd=folder)
os.fsync(folder)
print('OK')
"""


# Root posts the master password to the broker's page socket, which only root (tailscaled) reaches.
UNLOCK = """import socket, sys
from http.client import HTTPConnection
from urllib.parse import urlencode, urlsplit
class Connection(HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.settimeout(60); self.sock.connect(sys.argv[1])
link = urlsplit(sys.stdin.read().strip())
connection = Connection('localhost', timeout=60)
fields = {'password': 'synthetic-master-password'}
headers = {'Content-Type': 'application/x-www-form-urlencoded', 'Tailscale-User-Login': 'ci@example.test'}
if link.path == '/extension/pair':
    fields['confirmed'] = 'yes'
    headers['Origin'] = 'https://' + link.netloc
connection.request('POST', link.path + ('?' + link.query if link.query else ''),
                   body=urlencode(fields), headers=headers)
print(connection.getresponse().status)
"""


def _check_restart_keeps_the_session(src, user, capsys):
    """Only a restart of the open unit keeps the vault and the extension pairing."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from akdbx import extension_route
    from akdbx.protocol import receive_message, send_message

    unit = f'akdbx-{user}.service'
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def attach():
        # Each connection represents a new native host for the same browser session.
        with socket.socket(socket.AF_UNIX) as host:
            host.settimeout(10)
            host.connect(f'/run/akdbx-{user}/akdbx.sock')
            send_message(host, dict(action='extension-attach', extension_protocol=extension_route.PROTOCOL,
                                    extension_id=extension_route.EXTENSION_ID, browser='chrome',
                                    public_key=extension_route.b64url(public)))
            reply = receive_message(host)
            assert reply['type'] == 'attached'
            return reply['paired'], reply.get('pairing', {}).get('url')

    def own(*argv):
        result = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
                                 'from akdbx.cli import main; sys.exit(main(sys.argv[2:]))', src, *argv],
                                capture_output=True, text=True, timeout=120)
        return json.loads(result.stdout or '{}') if argv[0] == 'status' else result

    def wait(condition, seconds=60, message='broker'):
        deadline = time.monotonic() + seconds
        while True:
            value = own('status')
            if value.get('ok') and condition(value):
                return value
            assert time.monotonic() < deadline, (message, {k: value.get(k) for k in ('ok', 'locked', 'lock_event_sources')})
            time.sleep(0.5)

    def stays_locked(message):
        # The broker shows "restoring" until a hand-off has opened the vault or given up; then a locked status
        # is final. Watch a little longer as well.
        wait(lambda v: not v.get('restoring'), 120, 'the restore did not end')
        for _ in range(3):
            assert own('status')['locked'], message
            time.sleep(1)

    def unlock(url):
        result = subprocess.run(['sudo', '-n', sys.executable, '-I', '-c', UNLOCK, f'/run/akdbx-{user}/akdbx-unlock.sock'],
                                input=url, capture_output=True, text=True, timeout=120)
        assert result.stdout.strip() == '200', result.stderr[-2000:]
        return wait(lambda v: not v['locked'])
    unit_text = Path(f'/etc/systemd/system/{unit}').read_text()
    assert 'FileDescriptorStoreMax=1' in unit_text and 'KillMode=mixed' in unit_text
    paired, url = attach()
    assert paired is False and url
    unlocked = unlock(url)
    assert attach()[0] is True
    sources = unlocked['lock_event_sources']
    _sudo('systemctl', 'restart', unit)
    # The new broker starts locked and opens the vault once its own lock watch is ready.
    wait(lambda v: not v['locked'], 30, f'the restart locked the vault; lock event sources before it: {sources}')
    assert attach()[0] is True
    _sudo('systemctl', 'stop', unit)
    _sudo('journalctl', '--sync')
    # On systemd 249, forward mode applies -n before --grep. Search back to the latest match.
    timing = _sudo('journalctl', '-b', '-u', unit, '-o', 'cat', '--no-pager', '--reverse', '-n', '1',
                   '--grep=^akdbx: restart capture to lock watch: [0-9]+ ms$')
    with capsys.disabled():
        print(timing.stdout.strip())
    _sudo('systemctl', 'start', unit)
    stays_locked('a stop and start kept the session')
    assert attach()[0] is False
    unlock(own('status')['unlock_url'])
    assert own('lock').returncode == 0
    _sudo('systemctl', 'restart', unit)
    stays_locked('a restart after akdbx lock kept the session')


def test_isolate_and_undo_on_a_real_system(capsys):
    if os.environ.get('AKDBX_TEST_ISOLATED') != '1' or not os.environ.get('AKDBX_TEST_WHEEL'):
        pytest.skip('needs passwordless sudo and a built wheel (CI: AKDBX_TEST_ISOLATED=1, AKDBX_TEST_WHEEL)')
    import pwd
    from pykeepass import create_database
    uid = os.getuid()
    user = pwd.getpwuid(uid).pw_name
    account = 'akdbx-' + user
    existing = _existing(user, uid)
    if existing:
        message = 'this computer has ' + ', '.join(existing) + ' already; the test changes only what it creates'
        if os.environ.get('AKDBX_REQUIRE_ISOLATED') == '1':
            pytest.fail(message)
        pytest.skip(message)
    install_root = not os.path.lexists('/opt/akdbx')
    python = f'/opt/akdbx/{user}/venv/bin/python'
    src = Path(__file__).resolve().parents[1] / 'src'
    work = Path(tempfile.mkdtemp(prefix='akdbx-isolate-'))
    folder = work / 'Sync'
    folder.mkdir(mode=0o700)
    vault = folder / 'vault.kdbx'
    create_database(str(vault), password='synthetic-master-password')
    vault.chmod(0o600)
    acls = {path: _acl_state(path) for path in (work, folder, vault)}
    isolate = [sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from akdbx.cli import main; '
               'sys.exit(main(sys.argv[2:]))', src, 'isolate', '--user', user, '--json']
    tailscale = ['--access', 'tailscale', '--tailscale-name', 'ci.tailnet.ts.net']

    def isolated(*argv):
        result = _sudo(*isolate, *argv, check=False)
        summary = json.loads(result.stdout or '{}')
        assert result.returncode == 0 and summary['ok'], result.stdout + result.stderr
        return summary
    try:
        # A runner whose /usr/bin/python3 is older than 3.11 names a root-owned newer one (later runs keep it).
        python_choice = ['--python', os.environ['AKDBX_TEST_ISOLATE_PYTHON']] if os.environ.get('AKDBX_TEST_ISOLATE_PYTHON') else []
        summary = isolated('--vault', vault, '--no-keyfile', *tailscale, '--wheel', os.environ['AKDBX_TEST_WHEEL'],
                           *python_choice)
        status = summary['status']
        assert status['ok'] and status['locked'] and status['version'] == __version__
        broker = pwd.getpwnam(account)
        trust = json.loads(Path(f'/etc/akdbx/client-{uid}.json').read_text())
        assert trust['broker_uid'] == broker.pw_uid and trust['socket'] == f'/run/akdbx-{user}/akdbx.sock'
        # The desktop user's own CLI follows the trust file to the broker in its own account.
        own = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
                              'from akdbx.cli import main; sys.exit(main(["status"]))', src],
                             capture_output=True, text=True, timeout=60)
        value = json.loads(own.stdout)
        assert value['ok'] and value['locked'] and value['version'] == __version__, own.stdout + own.stderr
        _check_restart_keeps_the_session(src, user, capsys)
        # The broker account saves the vault in place, as a real save does; the file then belongs to the account.
        check = _sudo('runuser', '-u', account, '--', python, '-I', '-c', SAVE, vault, uid)
        assert check.stdout.strip() == 'OK', check.stdout + check.stderr
        assert os.stat(vault).st_uid == broker.pw_uid and vault.read_bytes()  # the user can still read it
        # A second run (its values from the record) must not change the file: the running broker reads a new
        # ctime as a change on disk.
        before = os.stat(vault).st_ctime_ns
        again = isolated()
        assert again['vault_place'] == 'keep' and again['vault'] == str(vault)
        assert not any('write' in change or 'restart' in change for change in again['changes']), again
        assert os.stat(vault).st_ctime_ns == before
        # A new place without --undo: the vault and both folders are the user's again, as before the first run,
        # and the broker account serves its own copy.
        copy = f'/var/lib/akdbx/{user}/vault/vault.kdbx'
        moved = isolated('--vault-place', 'move')
        assert moved['vault'] == copy and moved['status']['ok']
        assert os.stat(vault).st_uid == uid
        assert {path: _acl_state(path) for path in acls} == acls
        newer = work / 'newer.kdbx'
        create_database(str(newer), password='synthetic-master-password')
        _sudo('install', '-o', account, '-g', account, '-m', '600', newer, copy)
        again = isolated()
        assert again['vault_place'] == 'move' and again['vault'] == copy
        original = vault.read_bytes()
        undo = isolated('--undo')
        assert undo['undone'] and not Path(f'/etc/akdbx/client-{uid}.json').exists()
        assert not Path(f'/etc/systemd/system/akdbx-{user}.service').exists()
        assert vault.read_bytes() == newer.read_bytes() and os.stat(vault).st_uid == uid
        backups = list(folder.glob('vault.before-akdbx-undo-*.kdbx'))
        assert len(backups) == 1 and backups[0].read_bytes() == original
        assert {path: _acl_state(path) for path in acls} == acls
    finally:
        # Nothing of this existed before the test (see _existing).
        _sudo('systemctl', 'disable', '--now', f'akdbx-{user}.service', check=False)
        _sudo('rm', '-f', f'/etc/systemd/system/akdbx-{user}.service', f'/etc/akdbx/client-{uid}.json',
              f'/etc/akdbx/isolated-{uid}.json', check=False)
        _sudo('systemctl', 'daemon-reload', check=False)
        _sudo('userdel', account, check=False)
        _sudo('rm', '-rf', '--one-file-system', f'/var/lib/akdbx/{user}', f'/opt/akdbx/{user}', str(work),
              check=False)
        if install_root:
            _sudo('rmdir', '/opt/akdbx', check=False)
