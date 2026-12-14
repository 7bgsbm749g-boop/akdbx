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
import stat
import subprocess
import sys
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


def test_with_user_recomputes_the_mask_from_the_group_class():
    entries = posix_acl.from_mode(0o750) + [(posix_acl.USER, 4, 7), (posix_acl.MASK, 4, posix_acl.NO_ID)]
    result = posix_acl.with_user(entries, 9, posix_acl.WRITE)
    assert (posix_acl.MASK, 7, posix_acl.NO_ID) in result  # group r-x | user r-- | user -w-
    assert (posix_acl.USER, 2, 9) in result and (posix_acl.USER, 4, 7) in result
    assert posix_acl.parse(posix_acl.pack(result)) == sorted(
        result, key=lambda entry: (entry[0], entry[2] if entry[0] in (posix_acl.USER, posix_acl.GROUP) else 0))
    with pytest.raises(posix_acl.AclError):
        posix_acl.parse(b'\x01\x00\x00\x00')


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
        self.user_unit = 'enabled'

    def __call__(self, argv, *, timeout=120, umask=None):
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        out = ''
        if 'useradd' in argv[0]:
            self.users.account = True
        elif argv[:2] == ['/usr/bin/systemctl', '--user'] and argv[4] in {'is-enabled', 'is-active'}:
            out = self.user_unit if argv[4] == 'is-enabled' else 'active'
        elif argv[-3:-1] == ['-m', 'venv']:
            python = Path(argv[-1]) / 'bin' / 'python'
            python.parent.mkdir(parents=True)
            python.write_text('')
        elif argv[-2:] == ['relay', 'enable'] or 'relay' in argv and 'enable' in argv:
            out = json.dumps(self.relay)
        elif argv[-1] == 'status':
            out = json.dumps({'ok': True, 'locked': True})
        elif argv[1:3] == ['-I', '-c'] and 'akdbx.__version__' in argv[3]:
            out = '0.0.1'
        elif argv[:2] == ['/usr/bin/systemctl', 'restart'] or argv[:2] == ['/usr/bin/systemctl', 'start']:
            socket = self.paths.run / 'akdbx-alice' / 'akdbx.sock'
            socket.parent.mkdir(parents=True, exist_ok=True)
            socket.write_text('')
        return subprocess.CompletedProcess(argv, 0, out, '')


def _args(**values):
    defaults = dict(user='alice', vault=None, keyfile=None, no_keyfile=False, vault_place=None, access=None,
                    tailscale_name=None, tailnet_port=None, relay_url=None, ssh_agent=None, wheel=Path('/w.whl'),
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
    (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').write_text('{}')
    (sync / '.vault.kdbx.akdbx-link').symlink_to('/etc/passwd')
    (sync / 'other.kdbx').write_bytes(b'another vault')
    units = home / '.config' / 'systemd' / 'user'
    units.mkdir(parents=True)
    (units / 'akdbx.service').write_text('# akdbx-setup: written by akdbx setup.\n')
    paths = Paths(tmp_path / 'root')
    users = Users(home)
    users.paths = paths
    runner = Runner(users, paths)
    grants, chowns = [], []
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant',
                        lambda fd, uid, perms, default=False: grants.append(
                            (os.readlink(f'/proc/self/fd/{fd}'), uid, perms, default)) or True)
    # Only the changes inside the user's folders (by an open folder) are recorded; nothing changes owner.
    monkeypatch.setattr(isolate_cli.os, 'chown', lambda name, uid, gid, dir_fd=None, follow_symlinks=True: (
        dir_fd is not None and chowns.append((name, uid, gid, follow_symlinks))))
    monkeypatch.setattr(isolate_cli.os, 'fchown', lambda fd, uid, gid: None)
    monkeypatch.setattr(isolate_cli.Isolation, 'check_python', lambda self: Path(sys.executable))

    def make(**values):
        out = io.StringIO()
        isolation = Isolation(_args(**values), runner=runner, paths=paths, users=users, euid=lambda: 0,
                              which=lambda name, path=None: '/usr/bin/' + name, sleep=lambda seconds: None,
                              out=out, platform='linux')
        isolation.root_uid = os.getuid()  # the test writes the "root" files as itself
        return isolation
    return SimpleNamespace(home=home, sync=sync, vault=vault, paths=paths, users=users, runner=runner, make=make,
                           grants=grants, chowns=chowns)


def _tailscale(system, **values):
    return system.make(vault=system.vault, access='tailscale', tailscale_name='node.tailnet.ts.net', **values)


@pytest.mark.parametrize('values, needle', [
    (dict(access='local'), 'local access cannot be isolated'),
    (dict(access=None), 'local access cannot be isolated'),
    (dict(user='root', access='relay'), 'must not be root'),
    (dict(user='nobody-here', access='relay'), "no user 'nobody-here'"),
    (dict(access='tailscale'), 'needs --tailscale-name'),
])
def test_refusals_change_nothing(system, values, needle):
    isolation = system.make(vault=system.vault, **values)
    with pytest.raises(Refusal, match=needle):
        isolation.execute()
    assert isolation.changes == [] and system.grants == [] and system.chowns == []
    assert not system.paths.etc.exists() and not system.paths.units.exists()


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
    # Only read-only queries ran.
    assert all(call[4] in {'is-enabled', 'is-active'} for call in system.runner.calls)


def test_tailscale_keep_writes_the_unit_and_trust_file_and_gives_the_vault_in_place(system):
    result = _tailscale(system).execute()
    assert result['ok'] and result['status'] == {'ok': True, 'locked': True}
    unit = (system.paths.units / 'akdbx-alice.service').read_text()
    assert unit.startswith('# akdbx-isolate:')
    for line in ('User=akdbx-alice', 'RuntimeDirectory=akdbx-alice', 'RuntimeDirectoryMode=0711', 'UMask=0077',
                 'NoNewPrivileges=yes', 'Environment="HOME=' + str(system.paths.homes / 'alice') + '"'):
        assert line in unit.splitlines(), line
    execstart = next(line for line in unit.splitlines() if line.startswith('ExecStart='))
    python = str(system.paths.install / 'venv' / 'bin' / 'python')
    socket = str(system.paths.run / 'akdbx-alice' / 'akdbx.sock')
    for word in (python, '-I', '--socket', socket, '--unlock-origin', 'https://node.tailnet.ts.net:9443', 'serve',
                 str(system.vault), '--client-uid', str(os.getuid()), '--no-print-unlock-link', 'extension'):
        assert f'"{word}"' in execstart, word
    assert '"--relay"' not in execstart
    trust = json.loads((system.paths.etc / f'client-{os.getuid()}.json').read_text())
    assert trust == {'version': 1, 'broker_uid': ACCOUNT_UID, 'socket': socket,
                     'unlock_origin': 'https://node.tailnet.ts.net:9443'}
    assert stat.S_IMODE((system.paths.etc / f'client-{os.getuid()}.json').stat().st_mode) == 0o644
    # The user's own broker stopped first; the account created; the install from the wheel.
    calls = [' '.join(call) for call in system.runner.calls]
    stop = next(i for i, call in enumerate(calls) if 'disable --now akdbx.service' in call)
    assert stop < next(i for i, call in enumerate(calls) if 'useradd' in call)
    assert any('pip install' in call and '/w.whl' in call and '--force-reinstall' in call for call in calls)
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
    record = json.loads((system.paths.etc / f'isolated-{os.getuid()}.json').read_text())
    assert record['vault_place'] == 'keep' and record['served_vault'] == vault
    assert any('tailscale serve --bg --https=9443' in line and 'akdbx-unlock.sock' in line for line in result['next'])


def test_a_second_run_keeps_the_acl_record_and_restarts_nothing(system, monkeypatch):
    _tailscale(system).execute()
    first = json.loads((system.paths.etc / f'isolated-{os.getuid()}.json').read_text())['granted']
    assert [str(system.sync), 'access'] in first
    # The second run finds every entry in place, and still keeps the full list for --undo.
    monkeypatch.setattr(isolate_cli.posix_acl, 'grant', lambda fd, uid, perms, default=False: False)
    system.runner.calls.clear()
    system.runner.user_unit = 'disabled'
    isolation = _tailscale(system, wheel=None)
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    text = '\n'.join(result['changes'])
    assert 'write the system unit' not in text and 'trust file' not in text and 'install' not in text
    assert 'enable and start akdbx-alice.service' in text and 'the record' not in text
    assert ['/usr/bin/systemctl', 'start', 'akdbx-alice.service'] in system.runner.calls
    assert json.loads((system.paths.etc / f'isolated-{os.getuid()}.json').read_text())['granted'] == first


def test_relay_access_takes_the_new_registration_of_the_broker_account(system):
    result = system.make(vault=system.vault, access='relay', relay_url='https://relay.test').execute()
    assert result['origin'] == 'https://abcdefghijkl.relay.test'
    enable = next(call for call in system.runner.calls if 'enable' in call and 'relay' in call)
    assert enable[:4] == ['/usr/bin/runuser', '-u', 'akdbx-alice', '--'] and '--relay-url' in enable
    assert f'HOME={system.paths.homes / "alice"}' in enable
    unit = (system.paths.units / 'akdbx-alice.service').read_text()
    assert '"--relay"' in unit and '--unlock-origin' not in unit
    trust = json.loads((system.paths.etc / f'client-{os.getuid()}.json').read_text())
    assert trust['unlock_origin'] == 'https://abcdefghijkl.relay.test'
    system.runner.relay = {'ok': False, 'error': 'synthetic relay refusal'}
    with pytest.raises(Refusal, match='synthetic relay refusal'):
        system.make(vault=system.vault, access='relay').execute()


def test_move_copies_the_vault_into_the_account_home_and_keeps_that_copy(system):
    result = _tailscale(system, vault_place='move').execute()
    copy = system.paths.homes / 'alice' / 'vault' / 'vault.kdbx'
    assert result['vault'] == str(copy) and copy.read_bytes() == b'synthetic encrypted vault'
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600
    assert system.vault.read_bytes() == b'synthetic encrypted vault'  # the user's file is not changed
    assert system.grants == []  # no ACL on the user's files
    assert f'"{copy}"' in (system.paths.units / 'akdbx-alice.service').read_text()
    copy.write_bytes(b'the broker saved this')
    result = _tailscale(system, vault_place='move').execute()
    assert copy.read_bytes() == b'the broker saved this'
    assert any('already has its own copy' in note for note in result['notes'])


def test_a_link_in_the_vault_path_is_refused_before_any_change_to_the_vault(system):
    link = system.home / 'Linked'
    link.symlink_to(system.sync)
    isolation = system.make(vault=link / 'vault.kdbx', access='tailscale', tailscale_name='node.tailnet.ts.net')
    with pytest.raises(Refusal, match='symbolic link'):
        isolation.execute()
    assert system.grants == [] and system.chowns == []
    assert not (system.paths.etc / f'client-{os.getuid()}.json').exists()


def test_a_unit_that_isolate_did_not_write_is_never_replaced(system):
    system.paths.units.mkdir(parents=True)
    (system.paths.units / 'akdbx-alice.service').write_text('[Service]\nExecStart=/bin/true\n')
    with pytest.raises(Refusal, match='not written by akdbx isolate'):
        _tailscale(system).execute()
    assert (system.paths.units / 'akdbx-alice.service').read_text() == '[Service]\nExecStart=/bin/true\n'


def test_the_saved_setup_answers_give_the_vault_and_access(system):
    config = system.home / '.config' / 'akdbx'
    config.mkdir(parents=True, mode=0o700)
    (config / 'setup.json').write_text(json.dumps({'vault': str(system.vault), 'access': 'tailscale',
                                                   'tailscale_name': 'saved.tailnet.ts.net', 'tailnet_port': 8443}))
    (config / 'setup.json').chmod(0o600)
    result = system.make().execute()
    assert result['origin'] == 'https://saved.tailnet.ts.net:8443' and result['vault'] == str(system.vault)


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
    _tailscale(system).execute()
    revoked = []
    monkeypatch.setattr(isolate_cli.posix_acl, 'revoke',
                        lambda fd, uid, default=False: revoked.append((os.readlink(f'/proc/self/fd/{fd}'), uid,
                                                                       default)) or True)
    given = []
    monkeypatch.setattr(isolate_cli, 'chown_tree', lambda directory, name, uid, gid, changed: given.append((name, uid)))
    system.runner.calls.clear()
    result = system.make(undo=True).undo()
    assert result['undone']
    assert not (system.paths.units / 'akdbx-alice.service').exists()
    assert not (system.paths.etc / f'client-{os.getuid()}.json').exists()
    assert not (system.paths.etc / f'isolated-{os.getuid()}.json').exists()
    # The ACL entries are removed and the vault and its akdbx files belong to the user again.
    assert (str(system.sync), ACCOUNT_UID, False) in revoked and (str(system.sync), os.getuid(), True) in revoked
    assert {name for name, _ in given} == {'vault.kdbx', '.vault.kdbx.akdbx.lock', '.vault.kdbx.akdbx-merge-0123',
                                           '.vault.kdbx.akdbx-link'}
    assert all(uid == os.getuid() for _, uid in given)
    calls = [' '.join(call) for call in system.runner.calls]
    assert '/usr/bin/systemctl disable --now akdbx-alice.service' in calls
    assert any('--user -M alice@ enable --now akdbx.service' in call for call in calls)


def test_the_cli_runs_isolate_before_it_looks_for_a_broker(monkeypatch):
    seen = []
    monkeypatch.setattr(isolate_cli, 'run', lambda args: seen.append(args.user) or 0)
    monkeypatch.setattr(cli, 'default_broker_uid', lambda: pytest.fail('isolate must not look for a broker'))
    assert cli.main(['isolate', '--user', 'alice', '--dry-run']) == 0
    assert seen == ['alice']


# ----- the real command, as root, on a CI runner ---------------------------


def _sudo(*argv, check=True, timeout=900):
    return subprocess.run(['sudo', '-n', *map(str, argv)], capture_output=True, text=True, timeout=timeout, check=check)


def test_isolate_and_undo_on_a_real_system():
    if os.environ.get('AKDBX_TEST_ISOLATED') != '1' or not os.environ.get('AKDBX_TEST_WHEEL'):
        pytest.skip('needs passwordless sudo and a built wheel (CI: AKDBX_TEST_ISOLATED=1, AKDBX_TEST_WHEEL)')
    import pwd
    from pykeepass import create_database
    user = pwd.getpwuid(os.getuid()).pw_name
    account = 'akdbx-' + user
    src = Path(__file__).resolve().parents[1] / 'src'
    work = Path(tempfile.mkdtemp(prefix='akdbx-isolate-'))
    folder = work / 'Sync'
    folder.mkdir(mode=0o700)
    vault = folder / 'vault.kdbx'
    create_database(str(vault), password='synthetic-master-password')
    vault.chmod(0o600)
    isolate = [sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from akdbx.cli import main; '
               'sys.exit(main(sys.argv[2:]))', src, 'isolate', '--user', user, '--json']
    try:
        result = _sudo(*isolate, '--vault', vault, '--no-keyfile', '--access', 'tailscale',
                       '--tailscale-name', 'ci.tailnet.ts.net', '--wheel', os.environ['AKDBX_TEST_WHEEL'], check=False)
        summary = json.loads(result.stdout or '{}')
        assert result.returncode == 0 and summary['ok'], result.stdout + result.stderr
        assert summary['status'] == {'ok': True, 'locked': True}
        broker = pwd.getpwnam(account)
        trust = json.loads(Path(f'/etc/akdbx/client-{os.getuid()}.json').read_text())
        assert trust['broker_uid'] == broker.pw_uid and trust['socket'] == f'/run/akdbx-{user}/akdbx.sock'
        # The desktop user's own CLI follows the trust file to the broker in its own account.
        status = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
                                 'from akdbx.cli import main; sys.exit(main(["status"]))', src],
                                capture_output=True, text=True, timeout=60)
        assert json.loads(status.stdout) == {'ok': True, 'locked': True}, status.stdout + status.stderr
        # The broker account could save the vault in place.
        check = _sudo('runuser', '-u', account, '--', '/opt/akdbx/venv/bin/python', '-I', '-c',
                      'import sys; from pathlib import Path; from akdbx import runtime; '
                      'runtime.set_client_uid(int(sys.argv[2])); from akdbx.persistence import VaultStore; '
                      'print(VaultStore(Path(sys.argv[1])).check_location() or "OK")', vault, os.getuid())
        assert check.stdout.strip() == 'OK', check.stdout + check.stderr
        # Running it again changes nothing that needs a restart.
        again = json.loads(_sudo(*isolate, '--vault', vault, '--no-keyfile', '--access', 'tailscale',
                                 '--tailscale-name', 'ci.tailnet.ts.net').stdout)
        assert again['ok'] and not any('write' in change for change in again['changes']), again
        undo = json.loads(_sudo(*isolate, '--undo').stdout)
        assert undo['ok'] and undo['undone']
        assert not Path(f'/etc/akdbx/client-{os.getuid()}.json').exists()
        assert not Path(f'/etc/systemd/system/akdbx-{user}.service').exists()
        assert os.stat(vault).st_uid == os.getuid()
        # The user's own broker can save there again: no ACL entry lets another account write the folder.
        assert not stat.S_IMODE(os.stat(folder).st_mode) & 0o020
    finally:
        _sudo('systemctl', 'disable', '--now', f'akdbx-{user}.service', check=False)
        _sudo('rm', '-f', f'/etc/systemd/system/akdbx-{user}.service', f'/etc/akdbx/client-{os.getuid()}.json',
              f'/etc/akdbx/isolated-{os.getuid()}.json', check=False)
        _sudo('systemctl', 'daemon-reload', check=False)
        _sudo('userdel', account, check=False)
        _sudo('rm', '-rf', '--one-file-system', f'/var/lib/akdbx/{user}', '/opt/akdbx', str(work), check=False)
