"""`sudo akdbx isolate` on macOS: the broker of a desktop user in its own hidden account.

Most tests run the command with fake macOS tools (dscl, launchctl, sudo, ps), a
fake user table and a temporary system root; they run on any POSIX system. The
end-to-end test at the end runs the real command with sudo on a macOS CI runner
(AKDBX_TEST_ISOLATED=1 and AKDBX_TEST_WHEEL).
"""
import argparse
import errno
import io
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

if os.name == 'nt':
    pytest.skip('akdbx isolate on macOS uses POSIX files', allow_module_level=True)

from akdbx import __version__, client_trust, isolate_cli, macos_acl  # noqa: E402
from akdbx.isolate_cli import Isolation, Refusal  # noqa: E402
from akdbx.isolate_macos import MARKER, MacIsolation, MacPaths, unsafe_entry  # noqa: E402

UID = os.getuid()
STATUS = {'ok': True, 'version': __version__, 'locked': True, 'lock_timeout_seconds': 900, 'ssh_agent': False}
AGENT = f'gui/{UID}/org.akdbx.broker'
WATCH = f'gui/{UID}/org.akdbx.lock-watch'
DAEMON = 'system/org.akdbx.alice'


class Users:
    def __init__(self, home, paths):
        self.home, self.paths = home, paths
        self.account = None  # (uid, gid) once dscl made it

    def getpwnam(self, name):
        if name == 'alice':
            return SimpleNamespace(pw_name='alice', pw_uid=UID, pw_gid=os.getgid(), pw_dir=str(self.home))
        if name == '_akdbx-alice' and self.account:
            return SimpleNamespace(pw_name=name, pw_uid=self.account[0], pw_gid=self.account[1],
                                   pw_dir=str(self.paths.homes / 'alice' / 'home'))
        if name == 'root':
            return SimpleNamespace(pw_name='root', pw_uid=0, pw_gid=0, pw_dir='/var/root')
        raise KeyError(name)


class FakeAcl:
    """macOS ACL entries in memory, by file, so that these tests run on any POSIX system."""

    def __init__(self):
        self.files = {}

    @staticmethod
    def key(fd):
        info = os.fstat(fd)
        return info.st_dev, info.st_ino

    def of(self, path):
        info = os.stat(path, follow_symlinks=False)
        return self.files.get((info.st_dev, info.st_ino), [])

    def entries(self, fd):
        return list(self.files.get(self.key(fd), []))

    def add(self, fd, uid, permissions, flags=0):
        entry = macos_acl.Entry(macos_acl.ALLOW, uid, permissions, flags)
        listed = self.files.setdefault(self.key(fd), [])
        if entry in listed:
            return False
        listed.append(entry)
        return True

    def remove(self, fd, uid, permissions, flags=0):
        entry = macos_acl.Entry(macos_acl.ALLOW, uid, permissions, flags)
        listed = self.files.get(self.key(fd), [])
        self.files[self.key(fd)] = [item for item in listed if item != entry]
        return entry in listed

    def state(self, fd):
        return json.dumps(self.entries(fd)) if self.entries(fd) else None

    def put_state(self, fd, value):
        self.files[self.key(fd)] = [macos_acl.Entry(*item) for item in json.loads(value)] if value else []


class Groups:
    def __init__(self):
        self.gid = None

    def getgrnam(self, name):
        if name == '_akdbx-alice' and self.gid is not None:
            return SimpleNamespace(gr_name=name, gr_gid=self.gid)
        raise KeyError(name)


class Runner:
    """Fake macOS tools: records each command and answers the ones the command reads."""

    def __init__(self, users, groups, paths):
        self.users, self.groups, self.paths, self.calls = users, groups, paths, []
        self.loaded = {AGENT}  # launchd jobs that are loaded
        self.stopped = set()  # loaded jobs that do not run
        self.exits = set()  # jobs that exit right after their start
        self.certificates = '1'
        self.disabled = set()
        self.session = True  # the user has a GUI login session
        self.user_ids = {'root': 0, 'daemon': 1, '_www': 70}
        self.group_ids = {'wheel': 0, 'staff': 20}
        self.created = {}  # dscl record -> {key: value}
        self.processes = []  # extra `ps` lines
        self.status = [dict(STATUS)]
        self.fail = set()
        self.relay = {'ok': True, 'enabled': True, 'changed': True, 'origin': 'https://abcdefghijkl.relay.test'}

    def __call__(self, argv, *, timeout=120, umask=None):
        argv = [str(part) for part in argv]
        self.calls.append(argv)
        line = ' '.join(argv)
        if any(text in line for text in self.fail):
            return subprocess.CompletedProcess(argv, 1, '', 'synthetic failure')
        out, code = '', 0
        tool = os.path.basename(argv[0])
        if tool == 'launchctl':
            verb, target = argv[1], argv[2] if len(argv) > 2 else ''
            if verb == 'print':
                if target == f'gui/{UID}':
                    code = 0 if self.session else 113
                elif target in self.loaded and target in self.stopped:
                    out = f'{target} = {{\n\tstate = not running\n}}\n'
                elif target in self.loaded:
                    out = f'{target} = {{\n\tstate = running\n\tpid = 4242\n}}\n'
                else:
                    code = 113
            elif verb in {'print-disabled', 'disable'} and not self.session:
                return subprocess.CompletedProcess(argv, 113, '', f'Could not find domain for gui/{UID}')
            elif verb == 'print-disabled':
                out = 'disabled services = {\n' + ''.join(f'\t"{label.rsplit("/", 1)[-1]}" => disabled\n'
                                                          for label in sorted(self.disabled)) + '}\n'
            elif verb == 'bootout':
                code = 0 if target in self.loaded else 3
                self.loaded.discard(target)
            elif verb == 'disable':
                self.disabled.add(target)
            elif verb == 'enable':
                self.disabled.discard(target)
            elif verb == 'bootstrap':
                label = plistlib.loads(Path(argv[3]).read_bytes())['Label']
                job = f'{target}/{label}'
                if job in self.loaded:
                    return subprocess.CompletedProcess(argv, 5, '', 'Bootstrap failed: 5: Input/output error')
                self.loaded.add(job)
                if job in self.exits:
                    self.stopped.add(job)
                if job == DAEMON:
                    self.broker_starts()
            elif verb == 'kickstart':
                if target in self.exits:
                    self.stopped.add(target)
                else:
                    self.stopped.discard(target)
                if target == DAEMON:
                    self.broker_starts()
        elif tool == 'dscl':
            if argv[2] == '-list':
                table = self.user_ids if argv[3] == '/Users' else self.group_ids
                out = ''.join(f'{name} {ident}\n' for name, ident in table.items())
            elif argv[2] == '-create':
                record, key, value = argv[3], argv[4], argv[5]
                self.created.setdefault(record, {})[key] = value
                if record == '/Users/_akdbx-alice' and key == 'UniqueID':
                    self.user_ids['_akdbx-alice'] = int(value)
                if record == '/Groups/_akdbx-alice' and key == 'PrimaryGroupID':
                    self.groups.gid = int(value)
                    self.group_ids['_akdbx-alice'] = int(value)
                user = self.created.get('/Users/_akdbx-alice', {})
                if 'UniqueID' in user and 'PrimaryGroupID' in user and 'NFSHomeDirectory' in user:
                    self.users.account = (int(user['UniqueID']), int(user['PrimaryGroupID']))
        elif tool == 'ps':
            # The broker of akdbx setup's LaunchAgent, while it runs, then the other processes.
            own = f'  4242 {UID} /usr/bin/python3 -m akdbx.cli serve /Users/alice/vault.kdbx\n'
            runs = AGENT in self.loaded and AGENT not in self.stopped
            out = (own if runs else '') + ''.join(line + '\n' for line in self.processes)
        elif argv[-4:-1] == ['-m', 'venv', '--clear']:
            python = Path(argv[-1]) / 'bin' / 'python'
            python.parent.mkdir(parents=True, exist_ok=True)
            python.write_text('')
            (Path(argv[-1]) / 'pyvenv.cfg').write_text(f'home = {os.path.dirname(argv[0])}\nversion = 3.12.10\n')
        elif 'relay' in argv and 'enable' in argv:
            out = json.dumps(self.relay)
        elif argv[-1] == 'status':
            answer = self.status.pop(0) if len(self.status) > 1 else self.status[0]
            if answer is None:
                return subprocess.CompletedProcess(argv, 1, '', 'could not connect to the broker')
            out = json.dumps(answer)
        elif '-c' in argv and 'sys.version_info' in argv[argv.index('-c') + 1]:
            out = '3.12.10'
        elif '-c' in argv and 'get_default_verify_paths' in argv[argv.index('-c') + 1]:
            out = self.certificates
        elif '-c' in argv and 'RelayStore' in argv[argv.index('-c') + 1]:
            out = ''
        elif '-c' in argv and 'akdbx.__version__' in argv[argv.index('-c') + 1]:
            out = '0.0.1'
        return subprocess.CompletedProcess(argv, code, out, '')

    def broker_starts(self):
        socket = self.paths.homes / 'alice' / 'run' / 's'
        socket.parent.mkdir(parents=True, exist_ok=True)
        socket.write_text('')

    def lines(self):
        return [' '.join(call) for call in self.calls]

    def launchctl(self):
        return [' '.join(call[1:]) for call in self.calls if os.path.basename(call[0]) == 'launchctl']


def _args(**values):
    defaults = dict(user='alice', vault=None, keyfile=None, no_keyfile=False, vault_place=None, access='tailscale',
                    tailscale_name='node.tailnet.ts.net', tailnet_port=None, relay_url=None, ssh_agent=None,
                    wheel=None, python=Path(sys.executable), undo=False, dry_run=False, json=False)
    defaults.update(values)
    return argparse.Namespace(**defaults)


def _no_network(url, limit):
    # A run without --wheel and without a recorded install fetches the release: a test names its wheel.
    raise AssertionError(f'a test fetched {url}')


def _agent(path, label, **values):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps({'Label': label, **values}))


@pytest.fixture
def mac(tmp_path, monkeypatch):
    """A desktop user with a vault in ~/Sync and akdbx setup's LaunchAgent, a temporary system root, fake tools."""
    root = Path(os.path.realpath(tmp_path))
    home = root / 'home'
    sync = home / 'Sync'
    sync.mkdir(parents=True, mode=0o700)
    home.chmod(0o755)  # as macOS makes a home folder, whatever the umask of the test run
    vault = sync / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    (sync / '.vault.kdbx.akdbx-merge-0123').mkdir()
    (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').write_text('{"state": "saved"}')
    agents = home / 'Library' / 'LaunchAgents'
    _agent(agents / 'org.akdbx.broker.plist', 'org.akdbx.broker', Comment='Managed by akdbx setup',
           EnvironmentVariables={'HOME': str(home)})
    wheel = root / f'akdbx-{__version__}-py3-none-any.whl'
    wheel.write_bytes(b'synthetic wheel')
    paths = MacPaths(root / 'system')
    users, groups = Users(home, paths), Groups()
    runner = Runner(users, groups, paths)
    monkeypatch.setattr(isolate_cli.os, 'fchown', lambda fd, uid, gid: None)
    monkeypatch.setattr(isolate_cli.os, 'chown', lambda *args, **kwargs: None)
    monkeypatch.setattr(Isolation, 'check_python', lambda self: Path(sys.executable))
    monkeypatch.setattr(MacIsolation, 'check_python', lambda self: Path(sys.executable))
    monkeypatch.setattr(client_trust, '_macos_13_or_newer', lambda: True)
    acl = FakeAcl()
    for name in ('entries', 'add', 'remove', 'state', 'put_state'):
        monkeypatch.setattr(macos_acl, name, getattr(acl, name))
    if sys.platform != 'darwin':
        # The vault's ACL as vault_state and put_vault_state keep it on a Mac.
        state, put = isolate_cli.vault_state, isolate_cli.put_vault_state

        def put_state(fd, value):
            put(fd, value)
            if 'macos_acl' in value:
                acl.put_state(fd, value['macos_acl'])
        monkeypatch.setattr(isolate_cli, 'vault_state',
                            lambda fd, info: {**state(fd, info), 'macos_acl': acl.state(fd)})
        monkeypatch.setattr(isolate_cli, 'put_vault_state', put_state)

    def make(**values):
        values.setdefault('wheel', wheel)
        values.setdefault('vault', vault)
        isolation = MacIsolation(_args(**values), runner=runner, paths=paths, users=users, groups=groups,
                                 euid=lambda: 0, which=lambda name, path=None: '/usr/bin/' + name,
                                 sleep=lambda seconds: None, out=io.StringIO(), platform='darwin',
                                 fetch=_no_network)
        isolation.root_uid = UID  # the test writes the "root" files as itself
        return isolation
    base = paths.homes / 'alice'
    return SimpleNamespace(home=home, sync=sync, vault=vault, agents=agents, paths=paths, users=users, groups=groups,
                           runner=runner, make=make, acl=acl, base=base, copy=base / 'home' / 'vault' / 'vault.kdbx',
                           daemon=paths.units / 'org.akdbx.alice.plist', watch=agents / 'org.akdbx.lock-watch.plist',
                           trust=paths.trust(UID), record=paths.record(UID))


def test_a_first_run_makes_the_hidden_account_the_daemon_the_trust_file_and_the_lock_watch(mac):
    result = mac.make().execute()
    # launchd opens the log as the account: the command makes it, private, in the root-owned folder.
    log = mac.base / 'broker.log'
    assert log.is_file() and stat.S_IMODE(log.stat().st_mode) == 0o600
    assert plistlib.loads(mac.daemon.read_bytes())['StandardOutPath'] == str(log)
    assert result['ok'] and result['unit'] == 'org.akdbx.alice' and result['vault_place'] == 'move'
    assert result['account'] == '_akdbx-alice' and result['socket'] == str(mac.base / 'run' / 's')
    # The hidden account: the highest free ID below 500, the same for its group, no shell and no password.
    account = mac.runner.created['/Users/_akdbx-alice']
    assert account['UniqueID'] == '499' and account['PrimaryGroupID'] == '499'
    assert mac.runner.created['/Groups/_akdbx-alice']['PrimaryGroupID'] == '499'
    assert account['UserShell'] == '/usr/bin/false' and account['IsHidden'] == '1' and account['Password'] == '*'
    assert account['NFSHomeDirectory'] == str(mac.base / 'home')
    assert stat.S_IMODE((mac.base / 'home').stat().st_mode) == 0o700
    assert stat.S_IMODE(mac.base.stat().st_mode) == 0o755
    # The broker account has its own copy of the vault and its merge records; the user's file is not changed.
    assert mac.copy.read_bytes() == b'synthetic encrypted vault' and result['vault'] == str(mac.copy)
    assert (mac.copy.parent / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').exists()
    assert mac.vault.read_bytes() == b'synthetic encrypted vault'
    # The LaunchDaemon runs the broker as that account, for this user, with its log in a root-owned folder.
    daemon = plistlib.loads(mac.daemon.read_bytes())
    assert daemon['Comment'] == MARKER and daemon['Label'] == 'org.akdbx.alice'
    assert daemon['UserName'] == daemon['GroupName'] == '_akdbx-alice'
    argv = daemon['ProgramArguments']
    assert argv[0] == str(mac.paths.install / 'alice' / 'venv' / 'bin' / 'python')
    assert argv[argv.index('serve') + 1] == str(mac.copy) and argv[argv.index('--client-uid') + 1] == str(UID)
    assert argv[argv.index('--default-fill-route') + 1] == 'extension'
    assert '--password-browser-profile' not in argv and '--unlock-origin' in argv
    assert daemon['StandardOutPath'] == daemon['StandardErrorPath'] == str(mac.base / 'broker.log')
    assert daemon['EnvironmentVariables']['HOME'] == str(mac.base / 'home') and daemon['Umask'] == 0o077
    assert daemon['KeepAlive'] == {'SuccessfulExit': False} and daemon['RunAtLoad'] is True
    trust = json.loads(mac.trust.read_text())
    assert trust == {'version': 1, 'broker_uid': 499, 'socket': str(mac.base / 'run' / 's'),
                     'unlock_origin': 'https://node.tailnet.ts.net:9443'}
    # The user's own broker stops and does not start at the next login; the daemon starts; the watch loads.
    calls = mac.runner.launchctl()
    assert f'bootout {AGENT}' in calls and f'disable {AGENT}' in calls
    assert f'enable {DAEMON}' in calls and f'bootstrap system {mac.daemon}' in calls
    watch = plistlib.loads(mac.watch.read_bytes())
    assert watch['Comment'] == MARKER and watch['LimitLoadToSessionType'] == 'Aqua'
    assert watch['ProgramArguments'] == [argv[0], '-I', '-m', 'akdbx.cli', 'lock-watch']
    assert stat.S_IMODE(mac.watch.stat().st_mode) == 0o644
    assert f'bootstrap gui/{UID} {mac.watch}' in calls
    assert calls.index(f'bootstrap system {mac.daemon}') < calls.index(f'bootstrap gui/{UID} {mac.watch}')
    text = ' '.join(result['next'])
    assert 'run this command again with --cdp-profile DIR' in text and f'unix:{mac.base / "run" / "u"}' in text
    record = json.loads(mac.record.read_text())
    assert record['user_unit'] == {'present': True, 'enabled': True, 'runtime': False, 'active': True, 'loaded': True}
    assert record['moved'] and record['completed'] and record['cdp_profile'] is None
    assert record['watch_reload'] is False


def test_a_cdp_profile_goes_to_the_daemon_and_later_runs_keep_it(mac):
    profile = mac.home / 'chrome-cdp'
    result = mac.make(cdp_profile=profile).execute()
    assert result['ok']
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    for option, value in (('--password-browser-profile', str(profile)), ('--card-browser-profile', str(profile)),
                          ('--default-fill-route', 'cdp')):
        assert argv[argv.index(option) + 1] == value, option
    note = next(line for line in result['next'] if line.startswith('Pins use'))
    assert f'with the Chrome of {profile}' in note and 'akdbx 0.93.0 or newer' in note
    assert 'Native field pins and Android devices over adb are not available' in note
    record = json.loads(mac.record.read_text())
    assert record['cdp_profile'] == str(profile) and record['cdp_from_flag'] is True
    # Guided setup on macOS saves no CDP profile; a later run without the option keeps the option's profile.
    config = mac.home / '.config' / 'akdbx'
    config.mkdir(parents=True, exist_ok=True)
    (config / 'setup.json').write_text(json.dumps({'cdp_profile': None, 'browsers': ['chrome']}))
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    assert isolation.execute()['ok']
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    assert argv[argv.index('--password-browser-profile') + 1] == str(profile)
    # Setup paired the extension: it is the default route now, and --route cdp uses the profile.
    assert argv[argv.index('--default-fill-route') + 1] == 'extension'
    # --no-cdp-profile takes it away: pins use the extension.
    isolation = mac.make(wheel=None, vault=None, cdp_profile=False)
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    assert '--password-browser-profile' not in argv and argv[argv.index('--default-fill-route') + 1] == 'extension'
    assert any('--no-cdp-profile chose no CDP profile' in line for line in result['next'])


def test_a_broker_of_an_older_wheel_is_named_instead_of_the_cdp_route(mac, tmp_path):
    import zipfile
    wheel = tmp_path / 'old' / 'akdbx-0.92.0-py3-none-any.whl'
    wheel.parent.mkdir()
    with zipfile.ZipFile(wheel, 'w') as archive:
        archive.writestr('akdbx-0.92.0.dist-info/METADATA', 'Metadata-Version: 2.1\nName: akdbx\nVersion: 0.92.0\n')
    for dry in (True, False):
        result = mac.make(cdp_profile=mac.home / 'chrome-cdp', wheel=wheel, dry_run=dry).execute()
        assert any(line.startswith('The installed broker 0.92.0 takes no Chrome connection')
                   and 'akdbx 0.93.0 or newer' in line for line in result['next'])
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    assert '--password-browser-profile' not in argv and argv[argv.index('--default-fill-route') + 1] == 'extension'
    assert json.loads(mac.record.read_text())['applied_routes'] == [None, 'extension']


def test_a_lock_watch_written_by_hand_is_refused_before_any_change(mac):
    # As the manual setup of 0.87.0 wrote it.
    _agent(mac.watch, 'org.akdbx.lock-watch', ProgramArguments=['/Users/alice/.venv/bin/akdbx', 'lock-watch'],
           RunAtLoad=True, KeepAlive=True)
    before = mac.watch.read_bytes()
    isolation = mac.make()
    with pytest.raises(Refusal, match='was not written by akdbx isolate .* rm '):
        isolation.execute()
    assert isolation.changes == [] and mac.watch.read_bytes() == before and AGENT in mac.runner.loaded
    assert not mac.paths.etc.exists()


def test_the_own_broker_must_stay_off_at_login_or_the_run_stops(mac):
    mac.runner.fail = {'launchctl disable '}
    isolation = mac.make()
    with pytest.raises(Refusal, match="did not keep alice's own broker .* from starting at login"):
        isolation.execute()
    # The disable comes first: the own broker still runs, and --undo gives back what the record names.
    assert AGENT in mac.runner.loaded and not mac.daemon.exists()
    mac.runner.fail = set()
    assert mac.make(undo=True).undo()['undone']


def test_a_stopped_own_broker_is_unloaded_and_undo_does_not_start_it(mac):
    mac.runner.stopped.add(AGENT)  # loaded by launchd, but it exited
    mac.make().execute()
    record = json.loads(mac.record.read_text())
    assert record['user_unit'] == {'present': True, 'enabled': True, 'runtime': False, 'active': False,
                                   'loaded': True}
    assert f'bootout {AGENT}' in mac.runner.launchctl() and AGENT not in mac.runner.loaded
    mac.runner.calls.clear()
    mac.make(undo=True).undo()
    calls = mac.runner.launchctl()
    assert f'enable {AGENT}' in calls and not any(call.startswith('bootstrap gui/') for call in calls)


def test_a_retried_undo_starts_an_own_broker_that_exited_after_its_start(mac):
    mac.make().execute()
    mac.runner.exits.add(AGENT)
    with pytest.raises(Refusal, match='did not keep running'):
        mac.make(undo=True).undo()
    assert mac.record.exists() and AGENT in mac.runner.loaded
    mac.runner.exits.clear()  # the administrator fixed the cause
    mac.runner.calls.clear()
    assert mac.make(undo=True).undo()['undone']
    assert f'kickstart {AGENT}' in mac.runner.launchctl() and AGENT not in mac.runner.stopped


def test_an_interrupted_lock_watch_update_is_loaded_by_the_next_run(mac):
    mac.make().execute()
    record = json.loads(mac.record.read_text())
    record['watch_reload'] = True  # a run that stopped after it wrote the watch and before launchd loaded it
    mac.record.write_text(json.dumps(record))
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    isolation.execute()
    calls = mac.runner.launchctl()
    assert f'bootout {WATCH}' in calls and f'bootstrap gui/{UID} {mac.watch}' in calls
    assert json.loads(mac.record.read_text())['watch_reload'] is False


def test_another_python_of_the_same_version_makes_the_install_again(mac):
    mac.make().execute()
    venv = mac.paths.install / 'alice' / 'venv'
    other = mac.home / 'other-python' / 'bin'
    other.mkdir(parents=True)
    (venv / 'pyvenv.cfg').write_text(f'home = {other}\nversion = 3.12.10\n')
    mac.runner.calls.clear()
    mac.make().execute()
    assert any(call[-4:-1] == ['-m', 'venv', '--clear'] for call in mac.runner.calls)
    # The environment of the other Python is not run (its files were not checked) before it is made again.
    venv_python = str(venv / 'bin' / 'python')
    made = next(i for i, call in enumerate(mac.runner.calls) if call[-4:-1] == ['-m', 'venv', '--clear'])
    assert not any(str(call[0]) == venv_python for call in mac.runner.calls[:made])


def test_relay_access_registers_the_broker_account_and_names_its_origin(mac):
    origin = mac.runner.relay['origin']
    result = mac.make(access='relay', tailscale_name=None).execute()
    assert result['origin'] == origin
    enable = next(call for call in mac.runner.calls if 'relay' in call and 'enable' in call)
    assert enable[:4] == ['/usr/bin/sudo', '-n', '-u', '_akdbx-alice'] and f'HOME={mac.base / "home"}' in enable
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    assert '--relay' in argv and '--unlock-origin' not in argv
    assert json.loads(mac.trust.read_text())['unlock_origin'] == origin
    # A second run with the same registration restarts nothing.
    mac.runner.relay['changed'] = False
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, vault=None, access=None, tailscale_name=None)
    isolation.installed_version = lambda: __version__
    again = isolation.execute()
    assert again['access'] == 'relay' and again['origin'] == origin
    assert not any(call.startswith(('bootout', 'bootstrap')) for call in mac.runner.launchctl())
    assert mac.make(undo=True).undo()['undone'] and not mac.trust.exists()


@pytest.mark.parametrize('found, refused', [('0', True), ('1', False)])
def test_relay_access_needs_a_python_with_root_certificates(tmp_path, monkeypatch, found, refused):
    python = Path(os.path.realpath(tmp_path)) / 'Versions' / '3.12' / 'bin' / 'python3.12'
    python.parent.mkdir(parents=True)
    python.write_text('')
    monkeypatch.setattr(Isolation, 'check_python', lambda self: python)
    monkeypatch.setattr('akdbx.isolate_macos.unsafe_entry', lambda top, owner=0: None)
    calls = []

    def runner(argv, *, timeout=120, umask=None):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, found + '\n', '')
    isolation = MacIsolation(_args(python=python), runner=runner, paths=MacPaths(tmp_path / 'system'), users=None,
                             groups=None, euid=lambda: 0, out=io.StringIO(), platform='darwin')
    isolation.python_choice, isolation.access = python, 'relay'
    if refused:
        with pytest.raises(Refusal, match='no root certificates.*Install Certificates.command'):
            isolation.check_python()
    else:
        assert isolation.check_python() == python
    # It runs in the environment of the broker account, without the administrator's SSL_CERT_FILE.
    assert calls and calls[0][:5] == ['/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', python, '-I']
    isolation.access = 'tailscale'  # Tailscale access makes no HTTPS connection of its own
    calls.clear()
    assert isolation.check_python() == python and calls == []


def test_the_account_and_its_group_take_the_highest_id_that_no_account_or_group_has(mac):
    mac.runner.user_ids.update(a=499, b=498)
    mac.runner.group_ids.update(c=497)
    mac.make().execute()
    assert mac.users.account == (496, 496)


def test_a_group_that_an_earlier_stopped_run_made_is_used(mac):
    mac.groups.gid = 480
    mac.runner.group_ids['_akdbx-alice'] = 480
    mac.make().execute()
    assert '/Groups/_akdbx-alice' not in mac.runner.created
    assert mac.users.account == (499, 480)


def test_a_second_run_changes_and_restarts_nothing(mac):
    mac.make().execute()
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, vault=None)  # the record gives the vault and the access
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    assert result['ok'] and result['vault'] == str(mac.copy)
    assert not any(re.match(r'(write|copy|create|load|stop) ', change) for change in result['changes']), result
    calls = mac.runner.launchctl()
    assert not any(call.startswith(('bootout', 'bootstrap')) for call in calls), calls
    assert f'kickstart {DAEMON}' in calls
    assert not any('dscl' in line and '-create' in line for line in mac.runner.lines())


def test_a_changed_daemon_is_restarted_by_a_new_bootstrap(mac):
    mac.make().execute()
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, ssh_agent=True)
    isolation.installed_version = lambda: __version__
    isolation.execute()
    assert '--ssh-agent' in plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    calls = mac.runner.launchctl()
    # launchd reads the plist again only at a bootstrap, after the old job is gone.
    out = calls.index(f'bootout {DAEMON}')
    assert calls[out + 1] == f'print {DAEMON}' and calls[out + 2] == f'bootstrap system {mac.daemon}'
    assert f'kickstart {DAEMON}' not in calls


def test_without_a_login_session_the_watch_starts_at_the_next_login(mac):
    (mac.agents / 'org.akdbx.broker.plist').unlink()
    mac.runner.session = False
    mac.runner.loaded.clear()
    result = mac.make().execute()
    assert mac.watch.exists()
    assert not any(call.startswith('bootstrap gui/') for call in mac.runner.launchctl())
    assert any('starts at the next login' in note for note in result['notes'])


def test_without_a_login_session_an_own_launch_agent_stops_the_run_before_its_record(mac):
    mac.runner.session = False
    mac.runner.loaded.clear()
    with pytest.raises(Refusal, match='no login session.*log in as alice and run this again'):
        mac.make().execute()
    assert not mac.record.exists() and not mac.paths.homes.exists() and not mac.daemon.exists()
    # After a login (the own broker starts with it), the run records the running broker, and --undo starts it again.
    mac.runner.session = True
    mac.runner.loaded.add(AGENT)
    mac.make().execute()
    assert json.loads(mac.record.read_text())['user_unit']['active'] is True
    mac.runner.calls.clear()
    mac.make(undo=True).undo()
    assert f'bootstrap gui/{UID} {mac.agents / "org.akdbx.broker.plist"}' in mac.runner.launchctl()


def test_without_a_login_session_a_second_run_keeps_the_checked_login_setting(mac):
    mac.make().execute()
    mac.runner.session = False
    mac.runner.loaded.clear()
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    result = isolation.execute()
    assert result['ok'] and not any(call.startswith(('disable ', 'bootout gui/')) for call in mac.runner.launchctl())
    # The record still holds the state from before the first run, for --undo.
    record = json.loads(mac.record.read_text())
    assert record['user_unit']['enabled'] is True
    # After a run that did not complete, nothing shows that the setting is off: the run stops before any change.
    record['completed'] = False
    mac.record.write_text(json.dumps(record))
    before = mac.record.read_bytes()
    mac.runner.calls.clear()
    with pytest.raises(Refusal, match='log in as alice and run this again'):
        mac.make(wheel=None, vault=None).execute()
    assert mac.record.read_bytes() == before
    assert all(call.split()[0] in {'print', 'print-disabled'} for call in mac.runner.launchctl())


def test_without_a_login_session_a_launch_agent_made_after_the_first_run_stops_the_run(mac):
    agent = mac.agents / 'org.akdbx.broker.plist'
    text = agent.read_bytes()
    agent.unlink()
    mac.runner.loaded.discard(AGENT)
    mac.make().execute()
    # The user makes the LaunchAgent again later: no run has checked its login setting.
    agent.write_bytes(text)
    mac.runner.session = False
    mac.runner.loaded.clear()
    before = mac.record.read_bytes()
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    with pytest.raises(Refusal, match='log in as alice and run this again'):
        isolation.execute()
    assert mac.record.read_bytes() == before


def test_a_dry_run_shows_every_change_and_makes_none(mac):
    result = mac.make(dry_run=True).execute()
    text = '\n'.join(result['changes'])
    for part in ("stop alice's own broker", 'create the hidden account _akdbx-alice', 'install akdbx',
                 'copy ', 'write the LaunchDaemon', 'trust file', 'restart the LaunchDaemon',
                 'write the lock watch LaunchAgent'):
        assert part in text, part
    assert not mac.paths.etc.exists() and not mac.paths.units.exists() and not mac.paths.homes.exists()
    assert not mac.watch.exists()
    for call in mac.runner.calls:
        tool = os.path.basename(call[0])
        assert (tool == 'launchctl' and call[1] in {'print', 'print-disabled'} or tool == 'ps'
                or 'sys.version_info' in call[-1]), call


def test_undo_removes_the_watch_and_the_daemon_and_starts_the_users_broker_again(mac):
    mac.make().execute()
    mac.runner.calls.clear()
    result = mac.make(undo=True).undo()
    assert result['undone']
    assert not mac.watch.exists() and not mac.daemon.exists() and not mac.trust.exists() and not mac.record.exists()
    calls = mac.runner.launchctl()
    assert calls.index(f'bootout {WATCH}') < calls.index(f'bootout {DAEMON}')
    assert f'enable {AGENT}' in calls and f'bootstrap gui/{UID} {mac.agents / "org.akdbx.broker.plist"}' in calls
    assert AGENT in mac.runner.loaded and AGENT not in mac.runner.disabled
    assert mac.vault.read_bytes() == b'synthetic encrypted vault'
    assert list(mac.sync.glob('vault.before-akdbx-undo-*')) == []  # the same bytes: nothing kept aside
    leftovers = result['next'][-1]
    assert 'sudo dscl . -delete /Users/_akdbx-alice' in leftovers and str(mac.base) in leftovers


def test_undo_copies_the_brokers_saves_back_and_keeps_your_old_file(mac):
    mac.make().execute()
    mac.copy.write_bytes(b'the broker saved this')
    mac.make(undo=True).undo()
    assert mac.vault.read_bytes() == b'the broker saved this'
    kept = list(mac.sync.glob('vault.before-akdbx-undo-*.kdbx'))
    assert len(kept) == 1 and kept[0].read_bytes() == b'synthetic encrypted vault'


def test_undo_keeps_a_lock_watch_agent_that_isolate_did_not_write(mac):
    mac.make().execute()
    _agent(mac.watch, 'org.akdbx.lock-watch', ProgramArguments=['/Users/alice/.venv/bin/akdbx', 'lock-watch'])
    mac.make(undo=True).undo()
    assert mac.watch.exists() and f'bootout {WATCH}' not in mac.runner.launchctl()


def _set_entries(path, entries):
    fd = os.open(path, os.O_RDONLY)
    try:
        macos_acl.put_state(fd, json.dumps(entries) if entries else None)
    finally:
        os.close(fd)


def test_keep_leaves_the_vault_in_place_and_undo_removes_each_acl_entry(mac):
    allow = macos_acl.ALLOW
    result = mac.make(vault_place='keep').execute()
    assert result['ok'] and result['vault_place'] == 'keep' and result['vault'] == str(mac.vault)
    assert not mac.copy.exists() and 'macOS ACL entries' in ' '.join(result['changes'])
    argv = plistlib.loads(mac.daemon.read_bytes())['ProgramArguments']
    assert argv[argv.index('serve') + 1] == str(mac.vault)
    # The vault folder's files, and the files made there; the vault. Other accounts can list and search the home
    # folder already: it gets no entry.
    account = 499
    assert mac.acl.of(mac.home) == []
    assert mac.acl.of(mac.sync) == [
        macos_acl.Entry(allow, account, macos_acl.FOLDER, 0),
        macos_acl.Entry(allow, account, macos_acl.FILE, macos_acl.FILE_INHERIT | macos_acl.ONLY_INHERIT)]
    assert mac.acl.of(mac.vault) == [macos_acl.Entry(allow, account, macos_acl.FILE, 0)]
    # A program of the user replaced the vault: the new file has the account's inherited entry. A second run adds
    # no entry and restarts nothing.
    _set_entries(mac.vault, [])  # the entries go with the old file
    mac.vault.unlink()
    mac.vault.write_bytes(b'synthetic encrypted vault')
    _set_entries(mac.vault, [macos_acl.Entry(allow, account, macos_acl.FILE, macos_acl.INHERITED)])
    mac.runner.calls.clear()
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    again = isolation.execute()
    assert again['vault_place'] == 'keep' and not any('restart' in change for change in again['changes']), again
    assert not any(call.startswith(('bootout', 'bootstrap')) for call in mac.runner.launchctl())
    assert len(mac.acl.of(mac.sync)) == 2 and len(mac.acl.of(mac.vault)) == 1
    # A file that a program of the user made in the vault folder got the account's inherited entry.
    made = mac.sync / 'notes.txt'
    made.write_text('synthetic')
    fd = os.open(made, os.O_RDONLY)
    try:
        mac.acl.files[FakeAcl.key(fd)] = [macos_acl.Entry(allow, account, macos_acl.FILE, macos_acl.INHERITED)]
    finally:
        os.close(fd)
    mac.make(undo=True).undo()
    assert not any(entry.uid == account for entries in mac.acl.files.values() for entry in entries)
    assert mac.vault.read_bytes() == b'synthetic encrypted vault'


def test_keep_gives_list_and_search_only_where_other_accounts_cannot(mac):
    mac.home.chmod(0o700)  # a home folder that a security baseline closed
    shared = mac.home / 'Shared'
    shared.mkdir()
    shared.chmod(0o755)
    private = shared / 'Private'
    private.mkdir(mode=0o700)
    folder = private / 'Vaults'
    folder.mkdir(mode=0o700)
    vault = folder / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    mac.make(vault_place='keep', vault=vault).execute()
    passing = [macos_acl.Entry(macos_acl.ALLOW, 499, macos_acl.PASS, 0)]
    assert mac.acl.of(mac.home) == passing and mac.acl.of(private) == passing and mac.acl.of(shared) == []
    mac.make(undo=True).undo()
    assert mac.acl.of(mac.home) == [] and mac.acl.of(private) == []


def test_undo_leaves_an_acl_entry_that_was_there_before(mac):
    # An earlier run made the account (it stays after --undo), and the vault already gives it access.
    mac.make().execute()
    mac.make(undo=True).undo()
    entry = macos_acl.Entry(macos_acl.ALLOW, 499, macos_acl.FILE, 0)
    _set_entries(mac.vault, [entry])
    mac.make(vault_place='keep').execute()
    # A program moved in a vault without that entry: the next run gives the new file an entry of its own.
    _set_entries(mac.vault, [])  # the entries go with the old file
    mac.vault.unlink()
    mac.vault.write_bytes(b'synthetic encrypted vault')
    _set_entries(mac.vault, [])
    isolation = mac.make(wheel=None, vault=None)
    isolation.installed_version = lambda: __version__
    isolation.execute()
    assert mac.acl.of(mac.vault) == [entry]
    # --undo removes that entry, then puts back the ACL that the vault had before the first run.
    mac.make(undo=True).undo()
    assert mac.acl.of(mac.vault) == [entry] and mac.acl.of(mac.sync) == []


def test_undo_keeps_its_record_until_it_removes_each_inherited_entry(mac, monkeypatch):
    mac.make(vault_place='keep').execute()
    made = mac.sync / 'notes.txt'
    made.write_text('synthetic')
    inherited = macos_acl.Entry(macos_acl.ALLOW, 499, macos_acl.FILE, macos_acl.INHERITED)
    _set_entries(made, [inherited])
    locked = (made.stat().st_dev, made.stat().st_ino)
    remove = macos_acl.remove

    def refuse(fd, *args):
        if FakeAcl.key(fd) == locked:
            raise PermissionError(errno.EPERM, 'Operation not permitted')
        return remove(fd, *args)
    monkeypatch.setattr(macos_acl, 'remove', refuse)
    with pytest.raises(Refusal, match='keeps its ACL entry on .*notes.txt'):
        mac.make(undo=True).undo()
    assert mac.record.exists() and mac.acl.of(made) == [inherited]
    monkeypatch.setattr(macos_acl, 'remove', remove)
    # A file whose ACL cannot be read is not reported as one that keeps the entry.
    entries = macos_acl.entries

    def unreadable(fd):
        if FakeAcl.key(fd) == locked:
            raise OSError(errno.EIO, 'cannot read the ACL: EIO')
        return entries(fd)
    monkeypatch.setattr(macos_acl, 'entries', unreadable)
    with pytest.raises(Refusal, match='notes.txt .*could not be checked') as refused:
        mac.make(undo=True).undo()
    assert 'keeps its ACL entry' not in str(refused.value) and mac.record.exists()
    monkeypatch.setattr(macos_acl, 'entries', entries)
    assert mac.make(undo=True).undo()['undone']
    assert not mac.record.exists() and mac.acl.of(made) == []


def test_keep_refuses_a_vault_that_the_broker_would_refuse_before_any_change(mac, monkeypatch):
    _set_entries(mac.vault, [macos_acl.Entry(macos_acl.ALLOW, None, macos_acl.READ, 0)])  # a group
    isolation = mac.make(vault_place='keep')
    with pytest.raises(Refusal, match='gives a group or another account access'):
        isolation.execute()
    assert isolation.changes == []

    def unreadable(fd):
        raise OSError(errno.EIO, 'cannot read the ACL: EIO')
    monkeypatch.setattr(macos_acl, 'entries', unreadable)
    isolation = mac.make(vault_place='keep')
    with pytest.raises(Refusal, match='cannot read the ACL of'):
        isolation.execute()
    assert isolation.changes == []


def test_keep_refuses_a_vault_directly_in_the_home_folder(mac):
    vault = mac.home / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    isolation = mac.make(vault_place='keep', vault=vault)
    with pytest.raises(Refusal, match='directly in your home folder'):
        isolation.execute()
    assert isolation.changes == [] and mac.acl.files == {}


@pytest.mark.parametrize('folder', ['Documents', 'Desktop', 'Library/Mobile Documents/com~apple~CloudDocs'])
def test_keep_refuses_a_folder_that_macos_privacy_protection_closes(mac, folder):
    place = mac.home / folder
    place.mkdir(parents=True)
    vault = place / 'vault.kdbx'
    vault.write_bytes(b'synthetic encrypted vault')
    vault.chmod(0o600)
    isolation = mac.make(vault_place='keep', vault=vault)
    with pytest.raises(Refusal, match='privacy protection'):
        isolation.execute()
    assert isolation.changes == [] and mac.acl.files == {}
    # The default place copies the vault, so the folder does not matter.
    assert mac.make(vault=vault).execute()['vault_place'] == 'move'


def test_a_bound_snapshot_folder_is_refused_before_any_change(mac):
    snapshots = mac.home / 'snapshots'
    snapshots.mkdir()
    (mac.sync / '.vault.kdbx.akdbx-admission.json').write_text(json.dumps({'snapshot_directory': str(snapshots)}))
    isolation = mac.make()
    with pytest.raises(Refusal, match='bound snapshot folder'):
        isolation.execute()
    assert isolation.changes == [] and AGENT in mac.runner.loaded


def test_a_daemon_that_isolate_did_not_write_is_refused_before_any_change(mac):
    mac.daemon.parent.mkdir(parents=True)
    mac.daemon.write_bytes(plistlib.dumps({'Label': 'org.akdbx.alice', 'Comment': 'written by hand'}))
    isolation = mac.make()
    with pytest.raises(Refusal, match='was not written by akdbx isolate'):
        isolation.execute()
    assert isolation.changes == []


def test_a_broker_outside_the_launch_agent_is_refused_before_any_change(mac):
    mac.runner.processes = [f'  5150 {UID} /Users/alice/.venv/bin/python -m akdbx.cli --socket /tmp/s serve v.kdbx',
                            f'  5151 {UID + 1} /usr/bin/python3 -m akdbx.cli serve other.kdbx',
                            f'  5152 {UID} /usr/bin/vim serve']
    isolation = mac.make()
    with pytest.raises(Refusal, match=r'outside its LaunchAgent \(process 5150\)'):
        isolation.execute()
    assert isolation.changes == []


def test_macos_before_13_is_refused(mac, monkeypatch):
    monkeypatch.setattr(client_trust, '_macos_13_or_newer', lambda: False)
    with pytest.raises(Refusal, match='macOS 13 or newer'):
        mac.make().execute()


def test_the_setup_answers_come_from_the_config_folder_of_the_launch_agent(mac):
    config = mac.home / 'cfg'
    (config / 'akdbx').mkdir(parents=True)
    (config / 'akdbx' / 'setup.json').write_text(json.dumps({'vault': str(mac.vault), 'access': 'tailscale',
                                                             'tailscale_name': 'saved.tailnet.ts.net'}))
    _agent(mac.agents / 'org.akdbx.broker.plist', 'org.akdbx.broker', Comment='Managed by akdbx setup',
           EnvironmentVariables={'XDG_CONFIG_HOME': str(config)})
    result = mac.make(vault=None, access=None, tailscale_name=None).execute()
    assert result['origin'] == 'https://saved.tailnet.ts.net:9443' and result['vault'] == str(mac.copy)


def test_the_cli_runs_the_macos_command_on_macos(monkeypatch):
    seen = []
    monkeypatch.setattr(MacIsolation, 'execute', lambda self: seen.append(type(self)) or {'ok': True})
    assert isolate_cli.run(_args(json=True), platform='darwin', out=io.StringIO()) == 0
    assert seen == [MacIsolation]


def test_unsafe_entry_finds_a_file_that_others_can_change(tmp_path):
    prefix = tmp_path / 'Python.framework'
    (prefix / 'lib' / 'python3.12').mkdir(parents=True)
    module = prefix / 'lib' / 'python3.12' / 'os.py'
    module.write_text('')
    for path in (prefix, prefix / 'lib', prefix / 'lib' / 'python3.12'):
        path.chmod(0o755)
    module.chmod(0o644)
    (prefix / 'lib' / 'link').symlink_to('/tmp')  # a link is not followed or checked
    assert unsafe_entry(prefix, owner=UID) is None
    assert unsafe_entry(prefix) == str(prefix)  # another owner than root
    module.chmod(0o664)
    assert unsafe_entry(prefix, owner=UID) == str(module)


def test_a_python_with_files_that_another_user_can_change_is_refused(tmp_path, monkeypatch):
    python = Path(os.path.realpath(tmp_path)) / 'Versions' / '3.12' / 'bin' / 'python3.12'
    python.parent.mkdir(parents=True)
    python.write_text('')
    monkeypatch.setattr(Isolation, 'check_python', lambda self: python)
    isolation = MacIsolation(_args(python=python), runner=None, paths=MacPaths(tmp_path / 'system'),
                             users=None, groups=None, euid=lambda: 0, out=io.StringIO(), platform='darwin')
    isolation.python_choice = python
    with pytest.raises(Refusal, match=r'must belong to root .* sudo chown -R root:wheel .*3\.12 && sudo chmod -R go-w'):
        isolation.check_python()


def test_the_python_of_macos_itself_is_refused_before_it_runs(monkeypatch):
    python = Path('/usr/bin/python3')
    if not python.exists() or os.stat(os.path.realpath(python)).st_uid != 0:
        pytest.skip('this system has no root-owned /usr/bin/python3')
    isolation = MacIsolation(_args(python=python), runner=lambda *args, **kwargs: pytest.fail('it ran'),
                             paths=MacPaths(Path(tempfile.gettempdir()) / 'unused'), users=None, groups=None,
                             euid=lambda: 0, out=io.StringIO(), platform='darwin')
    isolation.python_choice = python
    with pytest.raises(Refusal, match='not a Python that akdbx isolate can check'):
        isolation.check_python()


# ----- the real command on a macOS runner -------------------------------------------------------------------------


def _sudo(*argv, check=True, timeout=900):
    return subprocess.run(['sudo', '-n', *map(str, argv)], capture_output=True, text=True, timeout=timeout, check=check)


def _existing(user, uid):
    """What an isolated broker of ``user`` would change, where it exists already."""
    import pwd
    found = []
    import grp
    try:
        pwd.getpwnam('_akdbx-' + user)
        found.append('the account _akdbx-' + user)
    except KeyError:
        pass
    try:
        grp.getgrnam('_akdbx-' + user)
        found.append('the group _akdbx-' + user)
    except KeyError:
        pass
    for target in (f'gui/{uid}/org.akdbx.broker', f'gui/{uid}/org.akdbx.lock-watch', f'system/org.akdbx.{user}'):
        if subprocess.run(['launchctl', 'print', target], capture_output=True, timeout=30).returncode == 0:
            found.append('the launchd job ' + target)
    overrides = subprocess.run(['launchctl', 'print-disabled', f'gui/{uid}'], capture_output=True, text=True,
                               timeout=30).stdout
    if re.search(r'"org[.]akdbx[.](broker|lock-watch)"\s*=>', overrides):
        found.append('a launchd login setting of org.akdbx.broker or org.akdbx.lock-watch')
    system = subprocess.run(['launchctl', 'print-disabled', 'system'], capture_output=True, text=True, timeout=30)
    if system.returncode != 0:
        found.append('an unknown launchd setting of system/org.akdbx.' + user + ' (print-disabled system failed)')
    elif re.search(rf'"org[.]akdbx[.]{re.escape(user)}"\s*=>', system.stdout):
        found.append(f'a launchd setting of system/org.akdbx.{user}')
    agents = Path.home() / 'Library' / 'LaunchAgents'
    for path in (f'/opt/akdbx/{user}', f'/private/var/akdbx/{user}', f'/Library/LaunchDaemons/org.akdbx.{user}.plist',
                 f'/private/etc/akdbx/client-{uid}.json', f'/private/etc/akdbx/isolated-{uid}.json',
                 agents / 'org.akdbx.broker.plist', agents / 'org.akdbx.lock-watch.plist'):
        if os.path.lexists(path):
            found.append(str(path))
    return found


def _job(target):
    """(loaded, running) of a launchd job, as the user sees it."""
    result = subprocess.run(['launchctl', 'print', target], capture_output=True, text=True, timeout=30)
    return result.returncode == 0, re.search(r'^\s*state = running\s*$', result.stdout, re.M) is not None


def _wait_job(target, expected, seconds=30):
    deadline = time.monotonic() + seconds
    while _job(target) != expected:
        assert time.monotonic() < deadline, f'{target}: {_job(target)}, not {expected}'
        time.sleep(0.5)


def _disabled(uid, label):
    result = subprocess.run(['launchctl', 'print-disabled', f'gui/{uid}'], capture_output=True, text=True, timeout=30)
    return re.search(rf'"{re.escape(label)}"\s*=>\s*(true|disabled)', result.stdout) is not None


# The broker account saves the vault in the desktop user's folder, as the broker does.
SAVE = '''
import sys
from pathlib import Path
from akdbx import runtime
from akdbx.persistence import VaultStore
runtime.set_client_uid(int(sys.argv[2]))
store = VaultStore(Path(sys.argv[1]))
store.commit(store.open('synthetic-master-password'),
             lambda c: c.add_entry(c.root_group, sys.argv[3], 'synthetic', 'synthetic-value'))
print('SAVED')
'''


def _account_entries(path, uid):
    """The ACL entries of ``path`` that name ``uid``."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        return [entry for entry in macos_acl.entries(fd) if entry.uid == uid]
    finally:
        os.close(fd)


def test_isolate_and_undo_on_a_real_mac():
    if (sys.platform != 'darwin' or os.environ.get('AKDBX_TEST_ISOLATED') != '1'
            or not os.environ.get('AKDBX_TEST_WHEEL') or not os.environ.get('AKDBX_TEST_PYTHON')):
        pytest.skip('needs macOS, passwordless sudo, a built wheel and a root-owned Python (CI: AKDBX_TEST_ISOLATED=1, '
                    'AKDBX_TEST_WHEEL, AKDBX_TEST_PYTHON)')
    import pwd
    from pykeepass import PyKeePass, create_database
    uid = os.getuid()
    user = pwd.getpwuid(uid).pw_name
    account = '_akdbx-' + user
    existing = _existing(user, uid)
    if existing:
        pytest.fail('this computer has ' + ', '.join(existing) + ' already; the test changes only what it creates')
    made = [path for path in ('/opt/akdbx', '/private/var/akdbx', '/private/etc/akdbx') if not os.path.lexists(path)]
    src = Path(__file__).resolve().parents[1] / 'src'
    # /var is a link to /private/var: the command opens every folder of the vault path without following links.
    work = Path(os.path.realpath(tempfile.mkdtemp(prefix='akdbx-isolate-')))
    folder = work / 'Sync'
    folder.mkdir(mode=0o700)
    vault = folder / 'vault.kdbx'
    create_database(str(vault), password='synthetic-master-password')
    vault.chmod(0o600)
    original = vault.read_bytes()
    watch = Path.home() / 'Library' / 'LaunchAgents' / 'org.akdbx.lock-watch.plist'
    own_agent = Path.home() / 'Library' / 'LaunchAgents' / 'org.akdbx.broker.plist'
    own = f'gui/{uid}/org.akdbx.broker'
    session = subprocess.run(['launchctl', 'print', f'gui/{uid}'], capture_output=True, timeout=30).returncode == 0
    isolate = [sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); from akdbx.cli import main; '
               'sys.exit(main(sys.argv[2:]))', src, 'isolate', '--user', user, '--json']

    def isolated(*argv):
        result = _sudo(*isolate, *argv, check=False)
        summary = json.loads(result.stdout or '{}')
        if result.returncode != 0 or not summary.get('ok'):
            # The broker's log and launchd's view of its job say why it did not start.
            log = _sudo('tail', '-n', '60', f'/private/var/akdbx/{user}/broker.log', check=False)
            job = _sudo('launchctl', 'print', f'system/org.akdbx.{user}', check=False)
            pytest.fail(f'{result.stdout}{result.stderr}\n--- broker.log\n{log.stdout}{log.stderr}\n'
                        f'--- launchctl print\n{job.stdout[-3000:]}{job.stderr}')
        return summary

    def own_status():
        own = subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
                              'from akdbx.cli import main; sys.exit(main(["status"]))', src],
                             capture_output=True, text=True, timeout=60)
        value = json.loads(own.stdout)
        assert value['ok'], own.stdout + own.stderr
        return value
    made_own = False
    try:
        if session:
            # A disposable own broker in the format of akdbx setup's LaunchAgent, with a program that only waits:
            # the command must stop it, keep it off at login, and start it again at --undo.
            from akdbx import launch_agent
            own_agent.parent.mkdir(parents=True, exist_ok=True)
            own_agent.write_bytes(launch_agent.configuration(['/bin/sleep', '86400'], {}))
            made_own = True
            subprocess.run(['launchctl', 'bootstrap', f'gui/{uid}', str(own_agent)], check=True, timeout=60)
            _wait_job(own, (True, True))
        summary = isolated('--vault', vault, '--no-keyfile', '--access', 'tailscale', '--tailscale-name',
                           'ci.tailnet.ts.net', '--wheel', os.environ['AKDBX_TEST_WHEEL'], '--python',
                           os.environ['AKDBX_TEST_PYTHON'])
        status = summary['status']
        assert status['ok'] and status['locked'] and status['version'] == __version__
        assert summary['vault_place'] == 'move' and summary['vault'] == f'/private/var/akdbx/{user}/home/vault/vault.kdbx'
        broker = pwd.getpwnam(account)
        assert 400 < broker.pw_uid < 500
        if session:
            assert _job(own) == (False, False) and _disabled(uid, 'org.akdbx.broker')
        trust = json.loads(Path(f'/private/etc/akdbx/client-{uid}.json').read_text())
        assert trust['broker_uid'] == broker.pw_uid and trust['socket'] == f'/private/var/akdbx/{user}/run/s'
        # The desktop user's own CLI follows the trust file to the broker in its own account.
        value = own_status()
        assert value['locked'] and value['version'] == __version__ and value['broker_own_account']
        # A second run (its values from the record) changes nothing and restarts nothing.
        again = isolated()
        assert not any(change.startswith(('write', 'copy', 'create', 'load')) or 'restart' in change
                       for change in again['changes']), again
        assert plistlib.loads(watch.read_bytes())['Comment'] == MARKER
        if session:
            # The lock watch runs in the runner's login session and attaches to the broker.
            deadline = time.monotonic() + 60
            while own_status().get('lock_event_sources', {}).get('macos') != 'listening':
                assert time.monotonic() < deadline, 'the lock watch did not attach'
                time.sleep(1)
        # The vault in place: the broker's copy equals the runner's file, so nothing is copied back over it.
        kept = isolated('--vault-place', 'keep')
        assert kept['vault_place'] == 'keep' and kept['vault'] == str(vault) and kept['status']['locked']
        assert vault.read_bytes() == original and not any('not save' in note for note in kept['notes']), kept
        assert macos_acl.Entry(macos_acl.ALLOW, broker.pw_uid, macos_acl.FOLDER, 0) in _account_entries(
            folder, broker.pw_uid)
        # The broker account saves the vault through its ACL entries; the runner opens the saved vault.
        saved = _sudo('-u', account, '--', '/usr/bin/env', '-i', f'HOME=/private/var/akdbx/{user}/home',
                      'PATH=/usr/bin:/bin', f'/opt/akdbx/{user}/venv/bin/python', '-I', '-c', SAVE, vault, uid,
                      'Saved by the broker account', check=False)
        assert saved.returncode == 0 and saved.stdout.strip() == 'SAVED', saved.stdout + saved.stderr
        assert os.stat(vault).st_uid == broker.pw_uid
        assert PyKeePass(str(vault), password='synthetic-master-password').find_entries(
            title='Saved by the broker account', first=True) is not None
        undo = isolated('--undo')
        assert undo['undone'] and not Path(f'/private/etc/akdbx/client-{uid}.json').exists()
        assert not Path(f'/Library/LaunchDaemons/org.akdbx.{user}.plist').exists() and not watch.exists()
        assert os.stat(vault).st_uid == uid and PyKeePass(str(vault), password='synthetic-master-password').find_entries(
            title='Saved by the broker account', first=True) is not None
        # No ACL entry names the account any more: not on the vault, its folder, or a folder above it.
        for path in (vault, *vault.parents):
            assert _account_entries(path, broker.pw_uid) == [], path
        if session:
            _wait_job(own, (True, True))
            assert not _disabled(uid, 'org.akdbx.broker')
        assert subprocess.run(['launchctl', 'print', f'system/org.akdbx.{user}'], capture_output=True,
                              timeout=30).returncode != 0
    finally:
        # Nothing of this existed before the test (see _existing).
        _sudo('launchctl', 'bootout', f'gui/{uid}/org.akdbx.lock-watch', check=False)
        if made_own:
            _sudo('launchctl', 'bootout', own, check=False)
            _sudo('launchctl', 'enable', own, check=False)
            _sudo('rm', '-f', own_agent, check=False)
        _sudo('launchctl', 'bootout', f'system/org.akdbx.{user}', check=False)
        _sudo('rm', '-f', f'/Library/LaunchDaemons/org.akdbx.{user}.plist', f'/private/etc/akdbx/client-{uid}.json',
              f'/private/etc/akdbx/isolated-{uid}.json', watch, check=False)
        _sudo('dscl', '.', '-delete', f'/Users/{account}', check=False)
        _sudo('dscl', '.', '-delete', f'/Groups/{account}', check=False)
        _sudo('rm', '-rf', f'/private/var/akdbx/{user}', f'/opt/akdbx/{user}', str(work), check=False)
        for path in made:
            _sudo('rmdir', path, check=False)
