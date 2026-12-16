"""`akdbx isolate` on Windows, with a fake host: no account, service, task or access entry of this computer changes.

The real command runs in CI (tests/test_windows_isolated_broker.py, windows-isolated job).
"""
import io
import json
import os
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

if os.name != 'nt':
    pytest.skip('Windows paths', allow_module_level=True)

from akdbx import __version__, isolate_cli  # noqa: E402
from akdbx.isolate_cli import Refusal  # noqa: E402
from akdbx import isolate_windows as iso  # noqa: E402

USER_SID = 'S-1-5-21-1-2-3-1001'
ACCOUNT_SID = 'S-1-5-21-1-2-3-1002'
OTHER_SID = 'S-1-5-21-1-2-3-1003'
ORIGIN = 'https://abcdefghijkl.relay.test:8443'
RUNNING, STOPPED = 4, 1
SETUP_TASK = 'akdbx-setup: akdbx broker at logon (starts locked; unlock on its private page).'


class Handle:
    def __init__(self, path):
        self.path = Path(path)


class FakeHost:
    def __init__(self, root):
        self.root = root
        self.profile_dir = root / 'Users' / 'alice'
        self.program = root / 'Program Files'
        self.python = self.program / 'Python313' / 'python.exe'
        for folder in (self.profile_dir / 'Sync', self.program / 'Python313' / 'Lib'):
            folder.mkdir(parents=True)
        self.python.write_text('')
        self.elevated_token = True
        self.users = {'PC\\alice': (USER_SID, 1)}
        self.sid_names = {USER_SID: 'PC\\alice'}
        self.profiles = {USER_SID: self.profile_dir}
        self.accounts = {}
        self.services = {}
        self.task_info = {'enabled': True, 'running': True, 'user': 'PC\\alice', 'description': SETUP_TASK}
        self.pipe_names = [f'akdbx-{USER_SID}-1']
        self.private = {}
        self.links = set()
        self.owners = {}
        self.entries = {}  # path -> {sid: (mask, inherit)}
        self.sddl = {}
        self.calls = []
        self.machine_problems = {}
        self.admin = False
        self.always_notify = False
        self.relay = {'ok': True, 'enabled': True, 'changed': True, 'origin': ORIGIN}
        self.saved_origin = ORIGIN
        self.location = ''
        self.version = '3.13.1'
        self.installed = None
        self.start_state = RUNNING
        self.log = b''
        self.pipe = '\\\\.\\pipe\\akdbx-alice'
        self.reset_code = 0
        self.fail_copy = None
        self.fail_named = None  # a copy to this path takes its name, then stops before its own access list

    # who
    def elevated(self):
        return self.elevated_token

    def current_user(self):
        return 'PC\\alice'

    def console_user(self):
        return 'PC\\alice'

    def lookup(self, name):
        if name in self.users:
            return self.users[name]
        if name in self.accounts:
            return self.accounts[name]['sid'], 1
        return None

    def user_name(self, sid):
        return self.sid_names[sid]

    def profile(self, sid):
        return self.profiles.get(sid)

    def is_administrator(self, user):
        return self.admin

    def uac_always_notify(self):
        return self.always_notify

    def program_files(self):
        return self.program

    # account
    def account(self, name):
        found = self.accounts.get(name)
        return None if found is None else {'comment': found['comment'], 'sid': found['sid']}

    def create_account(self, name, password, comment):
        self.calls.append(('create_account', name))
        self.accounts[name] = {'comment': comment, 'sid': ACCOUNT_SID, 'password': password}
        self.sid_names[ACCOUNT_SID] = 'PC\\' + name
        self.profiles[ACCOUNT_SID] = self.root / 'Users' / name

    def set_password(self, name, password):
        self.calls.append(('set_password', name))
        self.accounts[name]['password'] = password

    def grant_service_logon(self, sid):
        self.calls.append(('logon_right', sid))

    def hide_account(self, name):
        self.calls.append(('hide', name))

    # service
    def service(self, name):
        found = self.services.get(name)
        return None if found is None else dict(found)

    def write_service(self, name, *, display, description, command, account, password):
        self.calls.append(('write_service', name))
        assert password == self.accounts[account[2:]]['password']
        state = self.services.get(name, {}).get('state', STOPPED)
        self.services[name] = {'command': command, 'account': account, 'description': description, 'state': state,
                               'password': password}

    def set_service_password(self, name, account, password):
        self.calls.append(('set_service_password', name))
        self.services[name]['password'] = password

    def service_state(self, name):
        return self.services[name]['state']

    def start_service(self, name):
        self.calls.append(('start_service', name))
        assert self.services[name]['password'] == self.accounts[name]['password']
        self.services[name]['state'] = self.start_state

    def stop_service(self, name, timeout=60):
        self.calls.append(('stop_service', name))
        self.services[name]['state'] = STOPPED

    def delete_service(self, name):
        self.calls.append(('delete_service', name))
        del self.services[name]

    # task
    def task(self, name):
        return None if self.task_info is None else dict(self.task_info)

    def stop_task(self, name):
        self.calls.append(('stop_task',))
        self.task_info['running'] = False
        self.pipe_names = [name for name in self.pipe_names if not name.startswith(f'akdbx-{USER_SID}-')]

    def enable_task(self, name, enabled):
        self.calls.append(('enable_task', enabled))
        self.task_info['enabled'] = enabled

    def run_task(self, name):
        self.calls.append(('run_task',))
        self.task_info['running'] = True

    def pipes(self):
        return list(self.pipe_names)

    # commands
    def run(self, argv, *, timeout=120):
        argv = [str(part) for part in argv]
        self.calls.append(('run', argv))
        if argv[1:3] == ['-I', '-c']:
            return iso.Completed(0, self.version + '\n')
        if argv[1:5] == ['-I', '-m', 'pip', '--version']:
            return iso.Completed(0, 'pip 25\n')
        if argv[0] == str(iso.ICACLS):
            assert argv[2:] == ['/reset', '/T', '/Q']  # without /C: a file that fails is an error exit
            return iso.Completed(self.reset_code, '', 'Access is denied.' if self.reset_code else '')
        if 'install' in argv:
            target = Path(argv[argv.index('--target') + 1])
            target.mkdir(parents=True)
            self.installed = __version__
            return iso.Completed(0)
        if 'import akdbx; print(akdbx.__version__)' in argv[4]:
            return iso.Completed(0 if self.installed else 1, (self.installed or '') + '\n')
        raise AssertionError(argv)

    def run_as(self, account, password, argv, *, timeout=120):
        argv = [str(part) for part in argv]
        assert password == self.accounts[account]['password']
        self.calls.append(('run_as', argv[4:]))
        if 'akdbx.cli' in argv[4]:
            assert argv[6:10] == ['--socket', self.pipe, 'relay', 'enable']
            return iso.Completed(0 if self.relay.get('ok') else 1, json.dumps(self.relay))
        if 'RelayStore' in argv[4]:
            return iso.Completed(0, self.saved_origin + '\n')
        if 'check_location' in argv[4]:
            if self.location is None:
                return iso.Completed(1, '', 'Traceback\nPermissionError: no access\n')
            return iso.Completed(0, self.location + '\n')
        raise AssertionError(argv)

    # files
    def read_private(self, path, limit=65536):
        if Path(path) in self.private:
            return self.private[Path(path)]
        raise FileNotFoundError(path)

    def read_machine(self, path, limit=65536):
        return Path(path).read_bytes()

    def write_machine(self, path, data):
        iso.write_file(path, data)

    def remove_machine(self, path):
        Path(path).unlink()
        self.private.pop(Path(path), None)

    def make_folder(self, path, sddl):
        self.calls.append(('make_folder', Path(path)))
        Path(path).mkdir(parents=True)  # a real profile folder exists after the account's first command
        self.sddl[Path(path)] = sddl
        self.owners[Path(path)] = sddl[2:sddl.index('D:')]

    def copy_file(self, source, target, sddl):
        self.calls.append(('copy_file', Path(source), Path(target)))
        if self.fail_copy is not None and Path(source) == self.fail_copy:
            raise OSError('the disk is full')
        Path(target).write_bytes(Path(source).read_bytes())
        if self.fail_named is not None and Path(target) == self.fail_named:
            owner = sddl[2:sddl.index('D:')]
            self.sddl[Path(target)] = f'O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;BA)(A;;FA;;;SY)'
            raise OSError('the computer stopped')
        self.sddl[Path(target)] = sddl
        self.owners[Path(target)] = sddl[2:sddl.index('D:')]

    def digest(self, path):
        import hashlib
        return hashlib.sha256(Path(path).read_bytes()).digest()

    def rename(self, path, new):
        self.calls.append(('rename', Path(path), Path(new)))
        os.rename(path, new)

    def write_account_file(self, path, data, sid):
        self.calls.append(('write_account_file', Path(path), sid))
        iso.write_file(path, data)
        self.private[Path(path)] = data
        self.sddl[Path(path)] = f'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})'

    def machine_problem(self, path, *, folders=()):
        return self.machine_problems.get(Path(path))

    @contextmanager
    def exact(self, path, *, write=False, read=False):
        path = Path(path)
        yield None if path in self.links or not path.exists() else Handle(path)

    def read_handle(self, handle, limit):
        data = handle.path.read_bytes()
        if len(data) > limit:
            raise ValueError('the file is too large')
        return data

    def is_directory(self, handle):
        return handle.path.is_dir()

    def owner(self, handle):
        return self.owners.get(handle.path, USER_SID)

    def security(self, handle):
        return self.sddl.get(handle.path, f'O:{USER_SID}D:(A;ID;FA;;;{USER_SID})')

    def set_security(self, handle, sddl):
        self.calls.append(('set_security', handle.path, sddl))
        self.sddl[handle.path] = sddl
        self.owners[handle.path] = sddl[2:sddl.index('D:')]
        self.entries.pop(handle.path, None)

    def change_entries(self, handle, sid, mask, inherit, *, grant=True):
        self.calls.append(('grant' if grant else 'revoke', handle.path, mask, inherit))
        entries = self.entries.setdefault(handle.path, {})
        if grant:
            entries[sid] = (mask, inherit)
        else:
            entries.pop(sid, None)
        return True

    def has_entry(self, handle, sid, mask, inherit):
        found = self.entries.get(handle.path, {}).get(sid)
        return found is not None and found[0] & mask == mask and found[1] == inherit

    def names(self, folder):
        return os.listdir(folder)

    def same_file(self, first, second):
        # The file system of the test folder decides, as for the real host.
        paths = [Path(first), Path(second)]
        if any(path in self.links or not path.exists() for path in paths):
            return False
        one, two = (os.stat(path) for path in paths)
        return (one.st_dev, one.st_ino) == (two.st_dev, two.st_ino)


@pytest.fixture
def host(tmp_path):
    host = FakeHost(tmp_path)
    vault = host.profile_dir / 'Sync' / 'vault.kdbx'
    vault.write_bytes(b'kdbx')
    (host.profile_dir / 'Sync' / '.vault.kdbx.akdbx.lock').write_text('')
    backups = host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-backups'
    backups.mkdir()
    (backups / 'one.kdbx').write_bytes(b'old')
    (host.profile_dir / 'Sync' / 'notes.txt').write_text('')
    host.vault = vault
    return host


def args(**values):
    base = dict(user=None, vault=None, keyfile=None, no_keyfile=False, vault_place=None, access=None,
                tailscale_name=None, tailnet_port=None, relay_url=None, ssh_agent=None, wheel=None, python=None,
                undo=False, dry_run=False, json=False, secret_sinks=None)
    base.update(values)
    return SimpleNamespace(**base)


def make(host, tmp_path, **values):
    wheel = tmp_path / f'akdbx-{__version__}-py3-none-any.whl'
    wheel.write_bytes(b'wheel')
    values.setdefault('vault', host.vault)
    values.setdefault('python', host.python)
    values.setdefault('wheel', wheel)
    return iso.WindowsIsolation(args(**values), host=host, sleep=lambda seconds: None, out=open(os.devnull, 'w'),
                                fetch=_no_network)


def _no_network(url, limit):
    # A run without --wheel and without a recorded install fetches the release: a test names its wheel.
    raise AssertionError(f'a test fetched {url}')


def record(host):
    return json.loads((host.program / 'akdbx' / 'isolated' / f'{USER_SID}.json').read_text(encoding='utf-8'))


def trust(host):
    return json.loads((host.program / 'akdbx' / 'trust' / f'client-{USER_SID}.json').read_text(encoding='utf-8'))


def test_a_run_creates_the_account_service_access_and_trust_file(host, tmp_path):
    result = make(host, tmp_path, relay_url='https://relay.example.test').execute()
    assert result['ok'] and result['origin'] == ORIGIN and result['account'] == 'akdbx-alice'
    names = [call[0] for call in host.calls]
    # The user's broker stops first; the account, the install, the access entries, the relay, the service.
    assert names.index('enable_task') < names.index('stop_task') < names.index('create_account')
    assert host.task_info == {'enabled': False, 'running': False, 'user': 'PC\\alice', 'description': SETUP_TASK}
    assert ('logon_right', ACCOUNT_SID) in host.calls and ('hide', 'akdbx-alice') in host.calls
    pip = next(call[1] for call in host.calls if call[0] == 'run' and 'install' in call[1])
    assert pip[:3] == [str(host.python), '-I', '-m'] and pip[pip.index('--target') + 1].endswith('lib.new')
    lib = host.program / 'akdbx' / 'akdbx-alice' / 'lib'
    assert lib.is_dir() and not (lib.parent / 'lib.new').exists()
    # pip's files keep the access list of the administrator's temporary folder: they take the install folder's.
    runs = [call[1] for call in host.calls if call[0] == 'run']
    reset = [str(iso.ICACLS), str(lib.parent / 'lib.new'), '/reset', '/T', '/Q']
    assert reset in runs and runs.index(pip) < runs.index(reset)
    sync = host.profile_dir / 'Sync'
    assert host.entries[host.profile_dir][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)
    assert host.entries[sync][ACCOUNT_SID] == (iso.MODIFY, iso.INHERIT)
    assert host.entries[host.vault][ACCOUNT_SID] == (iso.MODIFY, 0)
    for name in ('.vault.kdbx.akdbx.lock', '.vault.kdbx.akdbx-backups', '.vault.kdbx.akdbx-backups/one.kdbx'):
        assert host.entries[sync / name][ACCOUNT_SID] == (iso.FULL, 0)
    assert sync / 'notes.txt' not in host.entries  # only the folder's inherited entry reaches it
    enable = next(call[1] for call in host.calls if call[0] == 'run_as' and 'enable' in call[1])
    assert enable[-2:] == ['--relay', 'https://relay.example.test']
    service = host.services['akdbx-alice']
    assert service['account'] == '.\\akdbx-alice' and iso.SERVICE_MARKER in service['description']
    assert service['command'] == iso.command_line(iso.service_argv(
        host.python, lib, '\\\\.\\pipe\\akdbx-alice', host.vault, USER_SID))
    assert service['state'] == RUNNING
    assert trust(host) == {'version': 1, 'broker_sid': ACCOUNT_SID, 'pipe': '\\\\.\\pipe\\akdbx-alice',
                           'unlock_origin': ORIGIN}
    saved = record(host)
    assert saved['completed'] and not saved['restart_pending'] and saved['task_before']['running']
    assert saved['vault_sddl'] == f'O:{USER_SID}D:(A;ID;FA;;;{USER_SID})'
    assert saved['relay_url'] == 'https://relay.example.test'
    # The password is never written down.
    assert host.accounts['akdbx-alice']['password'] not in json.dumps(saved) + json.dumps(result)
    assert any('akdbx status' in line for line in result['next'])


def test_the_service_runs_the_installed_akdbx_only():
    argv = iso.service_argv(Path('C:/P/python.exe'), Path('C:/P/akdbx/akdbx-alice/lib'), '\\\\.\\pipe\\akdbx-alice',
                            Path('C:/Users/alice/Sync/vault.kdbx'), USER_SID, Path('C:/Users/alice/key.keyx'))
    assert argv[1:4] == ['-I', '-S', '-c'] and 'from akdbx.windows_service import main' in argv[4]
    assert argv[5] == str(Path('C:/P/akdbx/akdbx-alice/lib'))
    assert argv[6:] == ['--socket', '\\\\.\\pipe\\akdbx-alice', 'serve', str(Path('C:/Users/alice/Sync/vault.kdbx')),
                        '--client-sid', USER_SID, '--relay', '--default-fill-route', 'extension',
                        '--keyfile', str(Path('C:/Users/alice/key.keyx'))]
    profile = Path('C:/Users/alice/chrome-cdp')
    argv = iso.service_argv(Path('C:/P/python.exe'), Path('C:/P/akdbx/akdbx-alice/lib'), '\\\\.\\pipe\\akdbx-alice',
                            Path('C:/Users/alice/Sync/vault.kdbx'), USER_SID, cdp_profile=profile, default_route='cdp')
    assert argv[12:] == ['--relay', '--default-fill-route', 'cdp', '--password-browser-profile', str(profile),
                         '--card-browser-profile', str(profile)]


def test_a_second_run_changes_and_restarts_nothing(host, tmp_path):
    make(host, tmp_path).execute()
    host.calls.clear()
    host.relay['changed'] = False
    result = make(host, tmp_path, wheel=None).execute()
    assert result['ok']
    names = [call[0] for call in host.calls]
    assert 'stop_service' not in names and 'start_service' not in names and 'write_service' not in names
    assert not any(call[0] == 'run' and 'install' in call[1] for call in host.calls)
    assert not any(call[0] == 'grant' for call in host.calls)
    assert result['changes'] == []
    assert b'\r' not in (host.program / 'akdbx' / 'trust' / f'client-{USER_SID}.json').read_bytes()
    # The new password reaches the service at once.
    assert names.index('set_password') < names.index('set_service_password')


def test_a_dry_run_shows_every_change_and_makes_none(host, tmp_path):
    result = make(host, tmp_path, dry_run=True).execute()
    assert result['ok'] and result['dry_run'] and result['origin'] == 'https://NEW-NAME.<relay>'
    text = ' '.join(result['changes'])
    for part in ('stop and disable', 'create the local account', 'install akdbx', 'access to', 'relay registration',
                 'create the Windows service', 'write the trust file', 'start the service'):
        assert part in text, part
    assert not host.accounts and not host.services and not host.entries
    assert host.task_info['enabled'] and not (host.program / 'akdbx').exists()


@pytest.mark.parametrize('values, needle', [
    (dict(access='tailscale'), 'Tailscale access cannot be isolated'),
    (dict(user='PC\\nobody'), 'no user "PC\\\\nobody"'),
])
def test_unsupported_choices_are_refused_before_any_change(host, tmp_path, values, needle):
    with pytest.raises(Refusal, match=needle):
        make(host, tmp_path, **values).execute()
    assert not host.accounts and not (host.program / 'akdbx').exists()
    assert host.task_info['running']


def test_the_ssh_agent_is_added_kept_and_removed(host, tmp_path):
    agent = '\\\\.\\pipe\\akdbx-alice-ssh'
    result = make(host, tmp_path, ssh_agent=True).execute()
    command = host.services['akdbx-alice']['command']
    assert command.endswith(' --relay --default-fill-route extension --ssh-agent') and record(host)['ssh_agent'] is True
    assert result['ssh_auth_sock'] == agent
    assert any(f'SSH_AUTH_SOCK={agent} ' in step for step in result['next']), result['next']
    # A later run without the flag keeps the agent and changes nothing.
    host.relay['changed'] = False
    host.calls.clear()
    again = make(host, tmp_path, wheel=None).execute()
    assert again['changes'] == [] and again['ssh_auth_sock'] == agent
    assert host.services['akdbx-alice']['command'] == command
    assert ('stop_service', 'akdbx-alice') not in host.calls
    # --no-ssh-agent takes it away: the service command changes and the broker restarts.
    result = make(host, tmp_path, ssh_agent=False, wheel=None).execute()
    assert host.services['akdbx-alice']['command'] == command[:-len(' --ssh-agent')]
    assert record(host)['ssh_agent'] is False and result['ssh_auth_sock'] is None
    assert any(change.startswith('change the Windows service') for change in result['changes']), result['changes']
    assert any(change.startswith('restart the service') for change in result['changes']), result['changes']
    assert not any('SSH_AUTH_SOCK' in step for step in result['next'])


def test_an_agent_pipe_name_that_an_older_broker_holds_is_not_used(host, tmp_path):
    # akdbx 0.82.0 named the broker of a user alice-ssh akdbx-alice-ssh: its pipe is alice's default agent pipe.
    host.services['akdbx-alice-ssh'] = {'state': RUNNING, 'command': 'older', 'description': iso.SERVICE_MARKER}
    result = make(host, tmp_path, ssh_agent=True).execute()
    moved = '\\\\.\\pipe\\' + iso.digest_name(USER_SID) + '-ssh'
    assert result['ssh_auth_sock'] == moved and any(moved in step for step in result['next'])
    assert host.services['akdbx-alice']['command'].endswith(f' --ssh-agent --ssh-agent-socket {moved}')
    assert host.services['akdbx-alice-ssh']['command'] == 'older'


def test_an_ssh_agent_that_did_not_start_is_not_recommended(host, tmp_path, monkeypatch):
    isolation = make(host, tmp_path, ssh_agent=True)
    monkeypatch.setattr(isolation, 'check_from_user', lambda: {'ok': True, 'ssh_agent': False})
    result = isolation.execute()
    assert result['ssh_auth_sock'] is None and not any('SSH_AUTH_SOCK' in step for step in result['next'])
    assert any('Restart-Service -Name akdbx-alice' in note for note in result['notes']), result['notes']


def test_the_service_command_alone_decides_the_ssh_agent_and_the_cdp_profiles(tmp_path):
    # A machine-wide AKDBX_SSH_AGENT, AKDBX_SSH_AGENT_SOCKET or browser profile variable does not reach the service's
    # akdbx serve (a slot root beside the profile of the command would stop the broker).
    import subprocess
    import sys
    lib = tmp_path / 'lib'
    (lib / 'akdbx').mkdir(parents=True)
    (lib / 'akdbx' / '__init__.py').write_text('')
    (lib / 'akdbx' / 'windows_service.py').write_text(
        'import os, sys\n'
        'def main():\n'
        '    print([os.environ.get(name) for name in ("AKDBX_SSH_AGENT", "AKDBX_SSH_AGENT_SOCKET", '
        '"AKDBX_BROWSER_PROFILE_ROOT", "AKDBX_PASSWORD_BROWSER_PROFILE", "AKDBX_CARD_BROWSER_PROFILE", '
        '"AKDBX_SECRET_SINKS")], sys.argv[1:])\n'
        '    return 0\n')
    for agent, sinks in ((False, None), (True, 'C:\\Program Files\\akdbx\\akdbx-alice\\sinks.json')):
        argv = iso.service_argv(sys.executable, lib, '\\\\.\\pipe\\akdbx-alice', 'C:\\v.kdbx', USER_SID,
                                ssh_agent=agent, sinks=sinks)
        env = dict(os.environ, AKDBX_SSH_AGENT='1', AKDBX_SSH_AGENT_SOCKET='\\\\.\\pipe\\akdbx-elsewhere',
                   AKDBX_BROWSER_PROFILE_ROOT='C:\\slots', AKDBX_PASSWORD_BROWSER_PROFILE='C:\\other',
                   AKDBX_CARD_BROWSER_PROFILE='C:\\other', AKDBX_SECRET_SINKS='C:\\other\\sinks.json')
        # The command line as the Service Control Manager starts it.
        result = subprocess.run(iso.command_line(argv), capture_output=True, text=True, env=env, timeout=60)
        expected = (['--socket', '\\\\.\\pipe\\akdbx-alice', 'serve', 'C:\\v.kdbx', '--client-sid', USER_SID,
                     '--relay', '--default-fill-route', 'extension'] + (['--ssh-agent'] if agent else [])
                    + (['--secret-sinks', sinks] if sinks else []))
        assert result.stdout.strip() == f'{[None] * 6} {expected}', (result.stdout, result.stderr)


def test_the_ssh_agent_answer_of_akdbx_setup_is_used(host, tmp_path):
    host.private[host.profile_dir / 'AppData' / 'Local' / 'akdbx' / 'setup.json'] = json.dumps(
        {'vault': str(host.vault), 'ssh_agent': True}).encode()
    assert make(host, tmp_path).execute()['ssh_auth_sock'] == '\\\\.\\pipe\\akdbx-alice-ssh'
    assert host.services['akdbx-alice']['command'].endswith(' --ssh-agent')


def test_only_an_administrator_may_run_it(host, tmp_path):
    host.elevated_token = False
    with pytest.raises(Refusal, match='as an administrator'):
        make(host, tmp_path).execute()


def test_a_vault_behind_a_link_is_refused_before_any_change(host, tmp_path):
    host.links.add(host.vault)
    with pytest.raises(Refusal, match='no link'):
        make(host, tmp_path).execute()
    assert not host.accounts


def test_a_vault_in_the_user_folder_itself_is_refused(host, tmp_path):
    vault = host.profile_dir / 'vault.kdbx'
    vault.write_bytes(b'kdbx')
    with pytest.raises(Refusal, match='folder of its own'):
        make(host, tmp_path, vault=vault).execute()


def test_a_python_that_others_can_change_is_refused(host, tmp_path):
    host.machine_problems[host.python] = f'{host.python.parent} can be changed by an account other than the system'
    with pytest.raises(Refusal, match='Python for all users'):
        make(host, tmp_path).execute()
    host.machine_problems.clear()
    host.version = '3.10.4'
    with pytest.raises(Refusal, match='needs Python 3.11'):
        make(host, tmp_path).execute()


@pytest.mark.parametrize('kind', ['account', 'service'])
def test_an_account_or_service_that_isolate_did_not_make_is_refused(host, tmp_path, kind):
    if kind == 'account':
        host.accounts['akdbx-alice'] = {'comment': 'my own', 'sid': ACCOUNT_SID, 'password': 'x'}
    else:
        host.services['akdbx-alice'] = {'command': 'x', 'account': 'LocalSystem', 'description': 'mine',
                                        'state': STOPPED}
    with pytest.raises(Refusal, match='was not made by akdbx isolate'):
        make(host, tmp_path).execute()
    assert host.task_info['running']


def test_a_broker_outside_the_logon_task_is_refused_before_any_change(host, tmp_path):
    host.task_info['running'] = False
    with pytest.raises(Refusal, match='outside its logon task'):
        make(host, tmp_path).execute()
    assert host.task_info['enabled'] and not host.accounts


def test_another_users_logon_task_is_left_alone(host, tmp_path):
    host.task_info = {'enabled': True, 'running': True, 'user': 'PC\\bob', 'description': SETUP_TASK}
    host.pipe_names = []
    result = make(host, tmp_path).execute()
    assert result['ok'] and host.task_info['running'] and host.task_info['enabled']
    assert any('belongs to PC\\bob' in note for note in result['notes'])


def test_an_administrator_desktop_user_gets_the_uac_advice(host, tmp_path):
    host.admin = True
    notes = make(host, tmp_path).execute()['notes']
    assert any('Always notify' in note for note in notes)
    host.always_notify = True
    notes = make(host, tmp_path).execute()['notes']
    assert any('is an administrator' in note and 'Always notify' not in note for note in notes)


def test_a_link_among_the_akdbx_files_stops_the_run_and_is_not_changed(host, tmp_path):
    link = host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-backups'
    host.links.add(link)
    with pytest.raises(Refusal, match='is a link'):
        make(host, tmp_path).execute()
    assert link not in host.entries and record(host)['granted']


def test_a_relay_refusal_stops_the_run_with_a_record_that_undo_reverses(host, tmp_path):
    host.relay = {'ok': False, 'error': 'synthetic relay refusal'}
    isolation = make(host, tmp_path, json=True)
    output = []
    isolation.out = SimpleNamespace(write=output.append, flush=lambda: None)
    assert iso.run(isolation.args, host=host, sleep=lambda seconds: None, out=isolation.out) == 2
    result = json.loads(''.join(output))
    assert 'synthetic relay refusal' in result['error'] and 'with --undo' in result['error']
    assert 'akdbx-alice' not in host.services
    assert make(host, tmp_path, undo=True).undo()['ok']
    assert host.task_info == {'enabled': True, 'running': True, 'user': 'PC\\alice', 'description': SETUP_TASK}
    assert all(not entries for entries in host.entries.values())


def test_a_service_that_stops_at_its_start_shows_its_log(host, tmp_path):
    host.start_state = STOPPED
    host.private[host.root / 'Users' / 'akdbx-alice' / 'AppData' / 'Local' / 'akdbx' / 'service.log'] = \
        b'akdbx service: the broker is starting\nrefusing to start: synthetic\n'
    with pytest.raises(Refusal, match='stopped: akdbx service: the broker is starting | refusing to start: synthetic'):
        make(host, tmp_path).execute()
    assert record(host)['restart_pending']


def test_the_broker_cannot_open_the_vault_stops_before_the_service(host, tmp_path):
    host.location = None
    with pytest.raises(Refusal, match='cannot open the vault or its key file: PermissionError: no access'):
        make(host, tmp_path).execute()
    assert 'akdbx-alice' not in host.services


def test_a_relay_port_move_at_the_start_is_written_to_the_trust_file(host, tmp_path):
    host.saved_origin = 'https://abcdefghijkl.relay.test:9443'
    result = make(host, tmp_path).execute()
    assert result['origin'] == host.saved_origin and trust(host)['unlock_origin'] == host.saved_origin


def test_undo_gives_the_broker_back_to_the_user(host, tmp_path):
    make(host, tmp_path).execute()
    sync = host.profile_dir / 'Sync'
    # The broker saved the vault and made a save record: both belong to its account.
    host.owners[host.vault] = ACCOUNT_SID
    record_file = sync / '.vault.kdbx.akdbx-commit-1.json'
    record_file.write_text('{}')
    host.owners[record_file] = ACCOUNT_SID
    host.calls.clear()
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and 'akdbx-alice' not in host.services
    assert not (host.program / 'akdbx' / 'trust' / f'client-{USER_SID}.json').exists()
    assert not (host.program / 'akdbx' / 'isolated' / f'{USER_SID}.json').exists()
    assert host.sddl[host.vault] == f'O:{USER_SID}D:(A;ID;FA;;;{USER_SID})'
    assert host.sddl[record_file] == f'O:{USER_SID}D:P(A;;FA;;;{USER_SID})(A;;FA;;;S-1-5-18)'
    assert all(ACCOUNT_SID not in entries for entries in host.entries.values())
    assert host.task_info == {'enabled': True, 'running': True, 'user': 'PC\\alice', 'description': SETUP_TASK}
    names = [call[0] for call in host.calls]
    assert names.index('delete_service') < names.index('enable_task') < names.index('run_task')
    assert any('net user akdbx-alice /delete' in line for line in result['next'])


def test_undo_puts_back_a_trust_file_that_was_there_before(host, tmp_path):
    path = host.program / 'akdbx' / 'trust' / f'client-{USER_SID}.json'
    host.write_machine(path, '{"version": 1, "broker_sid": "S-1-5-21-9-9-9-1000", "pipe": "\\\\\\\\.\\\\pipe\\\\akdbx-x"}')
    before = path.read_text(encoding='utf-8')
    make(host, tmp_path).execute()
    assert path.read_text(encoding='utf-8') != before
    make(host, tmp_path, undo=True).undo()
    assert path.read_text(encoding='utf-8') == before


def test_undo_leaves_a_link_alone(host, tmp_path):
    make(host, tmp_path).execute()
    backups = host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-backups'
    host.links.add(backups)
    host.owners[backups] = ACCOUNT_SID
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and backups not in host.sddl
    assert any(str(backups) in note and 'left as it is' in note for note in result['notes'])


def test_a_new_vault_gives_the_old_one_back_first(host, tmp_path):
    make(host, tmp_path).execute()
    other = host.profile_dir / 'Other'
    other.mkdir()
    (other / 'second.kdbx').write_bytes(b'kdbx')
    make(host, tmp_path, vault=other / 'second.kdbx').execute()
    assert ACCOUNT_SID not in host.entries[host.vault] and ACCOUNT_SID not in host.entries[host.profile_dir / 'Sync']
    assert host.entries[other][ACCOUNT_SID] == (iso.MODIFY, iso.INHERIT)
    assert record(host)['vault'] == str(other / 'second.kdbx')


def test_names_that_do_not_fit_get_a_digest():
    assert iso.account_name('Alice', USER_SID) == 'akdbx-alice'
    # dev-capture would give the pipe akdbx-dev-capture, which ends like a capture pipe; alice-ssh would give
    # akdbx-alice-ssh, the SSH agent pipe of alice's broker.
    for name in ('Alice Smith', 'a.b', 'averyveryverylongname', 'dev-capture', 'Dev-Capture', 'capture', 'Capture',
                 'alice-ssh', 'Alice-SSH'):
        assert iso.account_name(name, USER_SID) == 'akdbx-' + iso.hashlib.sha256(USER_SID.encode()).hexdigest()[:12]


def test_the_command_runs_the_windows_isolation_on_windows(monkeypatch):
    seen = []
    monkeypatch.setattr(iso, 'run', lambda parsed, **options: seen.append((parsed, options)) or 0)
    parsed = args()
    assert isolate_cli.run(parsed, platform='win32') == 0
    assert seen == [(parsed, {})]


def test_a_missing_logon_task_is_no_task(monkeypatch):
    import pywintypes
    import win32com.client

    class Folder:
        def GetTask(self, name):
            # As Windows reports it through IDispatch (seen on a GitHub Actions runner): DISP_E_EXCEPTION with
            # 0x80070002 in the exception information.
            raise pywintypes.com_error(-2147352567, 'Exception occurred.', (0, None, None, None, 0, -2147024894),
                                       None)

    class Scheduler:
        def Connect(self):
            pass

        def GetFolder(self, path):
            return Folder()
    monkeypatch.setattr(win32com.client, 'Dispatch', lambda name: Scheduler())
    assert iso.Host().task('akdbx-broker') is None


# A folder of the user's own, as Windows makes a profile folder: inheritance off, entries for the folders below.
PROFILE_SDDL = f'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{USER_SID})'
# A folder that takes its entries from the folder above.
INHERITED_SDDL = f'D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{USER_SID})'


def _descriptor(sddl):
    import win32security
    return win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)


def _sddl(descriptor):
    import win32security
    return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        descriptor, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION)


def test_an_entry_on_the_profile_folder_writes_its_whole_list_and_reaches_no_file_below(monkeypatch):
    # Seen on a GitHub Actions runner: pywin32 changes the list in place and returns None, and a write of that None
    # gave the profile folder no access list, which Windows then carried to every file below it.
    import win32security
    current = {'sddl': PROFILE_SDDL}
    calls = []

    def get_security_info(handle, kind, what):
        return _descriptor(current['sddl'])

    def set_security_info(handle, kind, what, owner, group, dacl, sacl):
        calls.append('tree')
        assert dacl is not None, 'no access list'

    def set_kernel_object_security(handle, what, descriptor):
        calls.append('item')
        current['sddl'] = _sddl(descriptor)
    monkeypatch.setattr(win32security, 'GetSecurityInfo', get_security_info)
    monkeypatch.setattr(win32security, 'SetSecurityInfo', set_security_info)
    monkeypatch.setattr(win32security, 'SetKernelObjectSecurity', set_kernel_object_security)
    host = iso.Host()
    assert host.change_entries(object(), ACCOUNT_SID, iso.READ_EXECUTE, 0) is True
    assert calls == ['item']
    assert current['sddl'] == PROFILE_SDDL.replace('D:PAI', f'D:PAI(A;;0x1200a9;;;{ACCOUNT_SID})')
    assert host.change_entries(object(), ACCOUNT_SID, 0, 0, grant=False) is True
    assert calls == ['item', 'item'] and current['sddl'] == PROFILE_SDDL


@pytest.mark.parametrize('sddl', [PROFILE_SDDL, INHERITED_SDDL])
def test_entries_after_keeps_every_other_entry_and_the_inheritance(sddl):
    written, below = iso.entries_after(_descriptor(sddl), ACCOUNT_SID, iso.READ_EXECUTE, 0)
    assert below is False
    head = sddl.split('(')[0]
    assert _sddl(written) == sddl.replace(head, f'{head}(A;;0x1200a9;;;{ACCOUNT_SID})', 1)
    taken, below = iso.entries_after(written, ACCOUNT_SID, 0, 0, grant=False)
    assert below is False and _sddl(taken) == sddl


def test_an_inheritable_entry_goes_to_the_files_below_both_ways():
    written, below = iso.entries_after(_descriptor(INHERITED_SDDL), ACCOUNT_SID, iso.MODIFY, iso.INHERIT)
    assert below is True and f'(A;OICI;0x1301bf;;;{ACCOUNT_SID})' in _sddl(written)
    taken, below = iso.entries_after(written, ACCOUNT_SID, 0, 0, grant=False)
    assert below is True and _sddl(taken) == INHERITED_SDDL


def test_nothing_to_take_away_and_no_list_change_nothing():
    assert iso.entries_after(_descriptor(PROFILE_SDDL), ACCOUNT_SID, 0, 0, grant=False) is None
    # An entry that comes from the folder above is not this item's to take away.
    inherited = INHERITED_SDDL.replace('D:AI', f'D:AI(A;ID;FA;;;{ACCOUNT_SID})')
    assert iso.entries_after(_descriptor(inherited), ACCOUNT_SID, 0, 0, grant=False) is None
    assert iso.entries_after(_descriptor('D:NO_ACCESS_CONTROL'), ACCOUNT_SID, iso.READ, 0) is None


def test_undo_deletes_the_service_with_the_delete_right(monkeypatch):
    # pywin32 has no win32service.DELETE: the right is win32con.DELETE.
    import win32con
    import win32service
    seen = []
    monkeypatch.setattr(win32service, 'OpenSCManager', lambda *argv: 'manager')
    monkeypatch.setattr(win32service, 'OpenService', lambda manager, name, access: seen.append((name, access)) or 'x')
    monkeypatch.setattr(win32service, 'DeleteService', lambda handle: seen.append('deleted'))
    monkeypatch.setattr(win32service, 'CloseServiceHandle', lambda handle: None)
    iso.Host().delete_service('akdbx-alice')
    assert seen == [('akdbx-alice', win32con.DELETE), 'deleted']


def test_thousands_of_backups_keep_the_record_small_and_undo_gives_all_back(host, tmp_path):
    sync = host.profile_dir / 'Sync'
    names = [f'.vault.kdbx.akdbx-backup-{index:032x}' for index in range(1000)]
    names += [f'.vault.kdbx.akdbx-commit-{index:032x}.json' for index in range(1000)]
    for name in names:
        (sync / name).write_bytes(b'')
    make(host, tmp_path).execute()
    assert all(host.entries[sync / name][ACCOUNT_SID] == (iso.FULL, 0) for name in names)
    path = host.program / 'akdbx' / 'isolated' / f'{USER_SID}.json'
    assert path.stat().st_size < 8192
    make(host, tmp_path, undo=True).undo()
    assert all(ACCOUNT_SID not in entries for entries in host.entries.values())


def test_the_broker_of_another_user_with_the_same_short_name_is_left_alone(host, tmp_path):
    # A local alice and a domain alice: the second one gets a name from its SID.
    theirs = f'akdbx broker of CORP\\alice (S-1-5-21-7-7-7-1001, {iso.ACCOUNT_MARKER})'
    host.accounts['akdbx-alice'] = {'comment': theirs, 'sid': OTHER_SID, 'password': 'x'}
    host.services['akdbx-alice'] = {'command': 'theirs', 'account': '.\\akdbx-alice', 'state': RUNNING,
                                    'description': 'akdbx broker of CORP\\alice, ' + iso.SERVICE_MARKER}
    name = iso.digest_name(USER_SID)
    host.pipe = '\\\\.\\pipe\\' + name
    result = make(host, tmp_path).execute()
    assert result['ok'] and result['account'] == name and trust(host)['pipe'] == host.pipe
    assert host.services['akdbx-alice']['command'] == 'theirs' and host.accounts['akdbx-alice']['password'] == 'x'
    assert USER_SID in host.accounts[name]['comment']
    assert make(host, tmp_path).execute()['account'] == name


def test_undo_gives_back_the_admission_snapshots_in_the_bound_folder(host, tmp_path):
    sync, snapshots = host.profile_dir / 'Sync', host.profile_dir / 'Snapshots'
    snapshots.mkdir()
    make(host, tmp_path).execute()
    # The account got access to the folder by hand (docs/windows.md); the broker bound it and admitted a snapshot.
    host.entries[snapshots] = {ACCOUNT_SID: (iso.FULL, iso.INHERIT)}
    (sync / '.vault.kdbx.akdbx-admission.json').write_text(
        json.dumps({'snapshot_directory': str(snapshots), 'policy': 'snapshot-admission-v1'}))
    bundle = snapshots / '.vault.kdbx.akdbx-merge-1'
    bundle.mkdir()
    (bundle / 'target.kdbx').write_bytes(b'kdbx')
    host.owners[bundle] = host.owners[bundle / 'target.kdbx'] = ACCOUNT_SID
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok']
    assert host.sddl[bundle] == f'O:{USER_SID}D:P(A;OICI;FA;;;{USER_SID})(A;OICI;FA;;;S-1-5-18)'
    assert host.owners[bundle / 'target.kdbx'] == USER_SID
    # The folder itself keeps its owner and access list; only the account's entry goes.
    assert ACCOUNT_SID not in host.entries[snapshots] and snapshots not in host.sddl


def test_undo_puts_back_an_administrator_owned_vault_as_it_was(host, tmp_path):
    before = f'O:BAD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;{USER_SID})'
    host.owners[host.vault], host.sddl[host.vault] = 'S-1-5-32-544', before
    make(host, tmp_path).execute()
    host.owners[host.vault] = ACCOUNT_SID  # the broker saved the vault
    make(host, tmp_path, undo=True).undo()
    assert host.sddl[host.vault] == before


def test_undo_puts_back_a_utf16_trust_file_byte_for_byte(host, tmp_path):
    # Windows PowerShell 5.1 redirection (>) writes UTF-16 with a byte order mark (docs/windows.md).
    path = host.program / 'akdbx' / 'trust' / f'client-{USER_SID}.json'
    data = ('\ufeff{"version": 1, "broker_sid": "S-1-5-21-9-9-9-1000", "pipe": "\\\\.\\pipe\\akdbx-x"}\r\n'
            .encode('utf-16-le'))
    iso.write_file(path, data)
    make(host, tmp_path).execute()
    assert trust(host)['pipe'] == '\\\\.\\pipe\\akdbx-alice'
    make(host, tmp_path, undo=True).undo()
    assert path.read_bytes() == data


def test_undo_gives_back_a_saved_vault_also_when_the_account_had_an_entry_on_it(host, tmp_path):
    # An entry from before the run is not left behind for the account: undo takes its entries away.
    host.entries[host.vault] = {ACCOUNT_SID: (iso.MODIFY, 0)}
    make(host, tmp_path).execute()
    assert [str(host.vault), 'vault'] in record(host)['granted']
    host.owners[host.vault] = ACCOUNT_SID  # the broker saved the vault
    make(host, tmp_path, undo=True).undo()
    assert host.sddl[host.vault] == f'O:{USER_SID}D:(A;ID;FA;;;{USER_SID})'


def test_undo_leaves_a_logon_task_that_now_belongs_to_another_user(host, tmp_path):
    make(host, tmp_path).execute()
    bob = {'enabled': True, 'running': False, 'user': 'PC\\bob', 'description': SETUP_TASK}
    host.task_info = dict(bob)  # bob ran akdbx setup since
    host.calls.clear()
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and not any(call[0] in ('enable_task', 'run_task') for call in host.calls)
    assert host.task_info == bob
    assert any('now belongs to another user' in note for note in result['notes'])


def test_a_service_made_before_its_mark_is_finished_by_the_next_run_and_undo(host, tmp_path):
    make(host, tmp_path).execute()
    host.services['akdbx-alice']['description'] = ''  # the run stopped after CreateService, before the mark
    assert make(host, tmp_path).execute()['ok']
    assert iso.SERVICE_MARKER in host.services['akdbx-alice']['description']
    host.services['akdbx-alice']['description'] = ''
    assert make(host, tmp_path, undo=True).undo()['ok'] and 'akdbx-alice' not in host.services


def test_a_relative_python_is_saved_as_its_full_path(host, tmp_path, monkeypatch):
    monkeypatch.chdir(host.python.parent)
    make(host, tmp_path, python=Path('python.exe')).execute()
    assert record(host)['python'] == str(host.python)


def test_undo_keeps_its_record_when_it_cannot_list_the_vault_folder(host, tmp_path):
    make(host, tmp_path).execute()
    sync, names = host.profile_dir / 'Sync', host.names

    def refuse(folder):
        if Path(folder) == sync:
            raise PermissionError(5, 'Access is denied', str(folder))
        return names(folder)
    host.names = refuse
    with pytest.raises(PermissionError):
        make(host, tmp_path, undo=True).undo()
    assert (host.program / 'akdbx' / 'isolated' / f'{USER_SID}.json').exists()


def test_a_logon_task_that_akdbx_setup_did_not_make_is_left_alone(host, tmp_path):
    host.task_info['description'] = 'my own backup job'
    host.pipe_names = []
    result = make(host, tmp_path).execute()
    assert result['ok'] and host.task_info['running'] and host.task_info['enabled']
    assert any('was not made by akdbx setup' in note for note in result['notes'])
    host.calls.clear()
    make(host, tmp_path, undo=True).undo()
    assert not any(call[0] in ('enable_task', 'run_task', 'stop_task') for call in host.calls)


def test_a_rerun_keeps_the_broker_of_the_record_after_a_rename(host, tmp_path):
    make(host, tmp_path).execute()
    host.sid_names[USER_SID] = 'PC\\alicia'
    result = make(host, tmp_path).execute()
    assert result['account'] == 'akdbx-alice' and record(host)['account'] == 'akdbx-alice'


def test_an_account_comment_names_the_whole_sid(host, tmp_path):
    # S-1-5-21-1-2-3-1001 is not S-1-5-21-1-2-3-10010.
    theirs = f'akdbx broker of PC\\alice (S-1-5-21-1-2-3-10010, {iso.ACCOUNT_MARKER})'
    host.accounts['akdbx-alice'] = {'comment': theirs, 'sid': OTHER_SID, 'password': 'x'}
    host.pipe = '\\\\.\\pipe\\' + iso.digest_name(USER_SID)
    assert make(host, tmp_path).execute()['account'] == iso.digest_name(USER_SID)


def _bind_snapshots(host, policy='snapshot-admission-v1', folder=None):
    sync = host.profile_dir / 'Sync'
    snapshots = folder or host.profile_dir / 'Snapshots'
    snapshots.mkdir(exist_ok=True)
    host.entries[snapshots] = {ACCOUNT_SID: (iso.FULL, iso.INHERIT)}
    (sync / '.vault.kdbx.akdbx-admission.json').write_text(
        json.dumps({'snapshot_directory': str(snapshots), 'policy': policy}))
    bundle = snapshots / '.vault.kdbx.akdbx-merge-1'
    bundle.mkdir()
    host.owners[bundle] = ACCOUNT_SID
    return snapshots, bundle


def test_a_new_key_file_alone_keeps_the_vault_and_its_akdbx_files_with_the_broker(host, tmp_path):
    make(host, tmp_path).execute()
    sync = host.profile_dir / 'Sync'
    snapshots, bundle = _bind_snapshots(host)
    # A merge of this broker in the vault folder: merge-status reads it only while the broker owns it.
    local = sync / '.vault.kdbx.akdbx-merge-2'
    local.mkdir()
    host.owners[local] = host.owners[host.vault] = ACCOUNT_SID  # the broker merged and saved the vault
    sddl = record(host)['vault_sddl']
    keys = host.profile_dir / 'Keys'
    keys.mkdir()
    first, second = keys / 'one.keyx', keys / 'two.keyx'
    first.write_bytes(b'key')
    second.write_bytes(b'key')
    host.calls.clear()
    result = make(host, tmp_path, keyfile=first, wheel=None).execute()
    assert result['ok'] and not any(call[0] == 'set_security' for call in host.calls)
    assert host.owners[bundle] == host.owners[local] == host.owners[host.vault] == ACCOUNT_SID
    assert host.entries[snapshots][ACCOUNT_SID] == (iso.FULL, iso.INHERIT)
    assert host.entries[first][ACCOUNT_SID] == (iso.READ, 0) and record(host)['vault_sddl'] == sddl
    assert host.services['akdbx-alice']['command'].endswith(f'--keyfile {first}')
    # Another key file: the account's entry on the first one goes, the restart reads the second one.
    result = make(host, tmp_path, keyfile=second, wheel=None).execute()
    assert any('no longer need' in change and str(first) in change for change in result['changes'])
    assert ACCOUNT_SID not in host.entries[first] and host.entries[second][ACCOUNT_SID] == (iso.READ, 0)
    assert [str(first), 'key'] not in record(host)['granted']
    assert host.services['akdbx-alice']['command'].endswith(f'--keyfile {second}')
    # Undo still puts back the vault as it was before the first run.
    make(host, tmp_path, undo=True).undo()
    assert host.sddl[host.vault] == sddl and ACCOUNT_SID not in host.entries[second]


@pytest.mark.parametrize('case', ['policy', 'inside'])
def test_undo_leaves_a_snapshot_folder_that_the_vault_store_refuses(host, tmp_path, case):
    make(host, tmp_path).execute()
    if case == 'policy':
        snapshots, bundle = _bind_snapshots(host, policy='windows-admission-v1')
    else:
        snapshots, bundle = _bind_snapshots(host, folder=host.profile_dir / 'Sync' / 'inner')
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and bundle not in host.sddl and snapshots not in host.sddl
    if case == 'policy':
        assert host.entries[snapshots][ACCOUNT_SID] == (iso.FULL, iso.INHERIT)
        assert any('not a snapshot locator that akdbx accepts' in note for note in result['notes'])


def test_undo_keeps_its_record_when_it_cannot_read_the_snapshot_locator(host, tmp_path):
    make(host, tmp_path).execute()
    _bind_snapshots(host)

    def refuse(handle, limit):
        raise PermissionError(32, 'The file is in use', str(handle.path))
    host.read_handle = refuse
    with pytest.raises(PermissionError):
        make(host, tmp_path, undo=True).undo()
    assert not record(host).get('given_back')


def test_a_folder_only_entry_gets_the_inheritable_entry_too(host, tmp_path):
    sync = host.profile_dir / 'Sync'
    host.entries[sync] = {ACCOUNT_SID: (iso.MODIFY, 0)}
    make(host, tmp_path).execute()
    assert host.entries[sync][ACCOUNT_SID] == (iso.MODIFY, iso.INHERIT)


def test_a_stop_during_the_start_is_asked_again(monkeypatch):
    import pywintypes
    import win32service
    states = iter([win32service.SERVICE_START_PENDING, win32service.SERVICE_RUNNING,
                   win32service.SERVICE_STOP_PENDING, win32service.SERVICE_STOPPED])
    asked = []

    def control(handle, code):
        asked.append(code)
        if len(asked) == 1:
            raise pywintypes.error(1061, 'ControlService', 'The service cannot accept control messages now.')
    monkeypatch.setattr(win32service, 'OpenSCManager', lambda *argv: 'manager')
    monkeypatch.setattr(win32service, 'OpenService', lambda *argv: 'service')
    monkeypatch.setattr(win32service, 'CloseServiceHandle', lambda handle: None)
    monkeypatch.setattr(win32service, 'QueryServiceStatus', lambda handle: (0, next(states)))
    monkeypatch.setattr(win32service, 'ControlService', control)
    monkeypatch.setattr(iso.time, 'sleep', lambda seconds: None)
    iso.Host().stop_service('akdbx-alice')
    assert asked == [win32service.SERVICE_CONTROL_STOP] * 2


def test_a_dry_run_after_a_run_lists_no_change(host, tmp_path):
    make(host, tmp_path).execute()
    host.relay['changed'] = False
    host.calls.clear()
    result = make(host, tmp_path, wheel=None, dry_run=True).execute()
    assert result['ok'] and result['changes'] == [] and not any(call[0] == 'grant' for call in host.calls)


def test_a_dry_run_lists_an_access_entry_that_is_missing(host, tmp_path):
    make(host, tmp_path).execute()
    host.relay['changed'] = False
    del host.entries[host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-backups' / 'one.kdbx'][ACCOUNT_SID]
    result = make(host, tmp_path, wheel=None, dry_run=True).execute()
    assert [change for change in result['changes'] if 'access' in change]
    assert ACCOUNT_SID not in host.entries[host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-backups' / 'one.kdbx']


@pytest.mark.parametrize('then', ['run', 'undo', 'new vault'])
def test_a_run_that_stopped_before_its_account_leaves_the_broker_of_another_user_alone(host, tmp_path, then):
    def stop(*args, **kwargs):
        raise Refusal('the computer went down')
    host.create_account = stop
    with pytest.raises(Refusal):
        make(host, tmp_path).execute()
    del host.create_account
    assert record(host)['account'] == 'akdbx-alice' and not record(host)['account_sid']
    # The other user's broker has secret sinks: their copy stays.
    theirs_copy = host.program / 'akdbx' / 'akdbx-alice' / 'sinks.json'
    theirs_copy.parent.mkdir(parents=True, exist_ok=True)
    theirs_copy.write_bytes(b'{"theirs": true}')
    # The domain alice gets the name meanwhile.
    theirs = f'akdbx broker of CORP\\alice (S-1-5-21-7-7-7-1001, {iso.ACCOUNT_MARKER})'
    host.accounts['akdbx-alice'] = {'comment': theirs, 'sid': OTHER_SID, 'password': 'x'}
    host.services['akdbx-alice'] = {'command': 'theirs', 'account': '.\\akdbx-alice', 'state': RUNNING,
                                    'description': 'akdbx broker of CORP\\alice, ' + iso.SERVICE_MARKER}
    if then == 'undo':
        result = make(host, tmp_path, undo=True).undo()
        assert any('another user' in note for note in result['notes'])
        assert not any('akdbx-alice' in line for line in result['next'])  # no advice to remove their account
    else:
        host.pipe = '\\\\.\\pipe\\' + iso.digest_name(USER_SID)
        vault = host.vault
        if then == 'new vault':
            vault = host.profile_dir / 'Other' / 'second.kdbx'
            vault.parent.mkdir()
            vault.write_bytes(b'kdbx')
        result = make(host, tmp_path, vault=vault).execute()
        assert result['account'] == iso.digest_name(USER_SID) and record(host)['account'] == result['account']
    assert result['ok'] and host.services['akdbx-alice']['command'] == 'theirs'
    assert host.services['akdbx-alice']['state'] == RUNNING and ('stop_service', 'akdbx-alice') not in host.calls
    assert host.accounts['akdbx-alice']['password'] == 'x'
    assert theirs_copy.read_bytes() == b'{"theirs": true}'


def test_a_run_leaves_room_in_its_record_for_undo(host, tmp_path):
    isolation = make(host, tmp_path)
    isolation.resolve()
    big = {'pad': 'x' * (iso.STATE_LIMIT - 100)}
    with pytest.raises(Refusal, match='larger than'):
        isolation.write_record(big)
    isolation.write_record(big, room=0)  # undo's last mark fits


def test_akdbx_files_match_the_vault_name_as_the_vault_store_does(host, tmp_path):
    # Greek final sigma and sigma have the same upper case (as NTFS compares names), not the same lower case.
    folder = host.profile_dir / 'Greek'
    folder.mkdir()
    (folder / '\u03c3.kdbx').write_bytes(b'kdbx')
    (folder / '.\u03c2.kdbx.akdbx.lock').write_text('')
    (folder / 'notes.txt').write_text('')
    isolation = make(host, tmp_path)
    assert isolation.akdbx_items(folder, '\u03c3.kdbx') == [folder / '.\u03c2.kdbx.akdbx.lock']


def test_undo_names_the_profile_folder_of_the_account_that_windows_chose(host, tmp_path):
    make(host, tmp_path).execute()
    host.profiles[ACCOUNT_SID] = Path('D:/Profiles/akdbx-alice.PC')
    line = next(line for line in make(host, tmp_path, undo=True).undo()['next'] if 'net user' in line)
    assert str(Path('D:/Profiles/akdbx-alice.PC')) in line and 'Users\\akdbx-alice' not in line


def test_an_install_whose_access_lists_cannot_be_reset_is_not_used(host, tmp_path):
    host.reset_code = 1
    with pytest.raises(Refusal, match="install folder's entries: Access is denied"):
        make(host, tmp_path).execute()
    assert not (host.program / 'akdbx' / 'akdbx-alice' / 'lib').exists() and 'akdbx-alice' not in host.services


def test_a_key_file_change_that_stopped_takes_the_old_entries_away_on_the_next_run(host, tmp_path):
    keys, other = host.profile_dir / 'Keys', host.profile_dir / 'Other Keys'
    keys.mkdir()
    other.mkdir()
    (keys / 'one.keyx').write_bytes(b'key')
    (other / 'two.keyx').write_bytes(b'key')
    make(host, tmp_path, keyfile=keys / 'one.keyx').execute()
    assert host.entries[keys][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)

    def stop(name, password):
        raise Refusal('the computer went down')
    host.set_password = stop
    with pytest.raises(Refusal):
        make(host, tmp_path, keyfile=other / 'two.keyx', wheel=None).execute()
    del host.set_password
    assert record(host)['keyfile'] == str(other / 'two.keyx')  # the record already names the new key file
    result = make(host, tmp_path, keyfile=other / 'two.keyx', wheel=None).execute()
    assert any('no longer need' in change for change in result['changes'])
    assert ACCOUNT_SID not in host.entries[keys / 'one.keyx'] and ACCOUNT_SID not in host.entries[keys]
    assert host.entries[other][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)
    assert host.entries[other / 'two.keyx'][ACCOUNT_SID] == (iso.READ, 0)
    # No key file: the second key and its folder go too; the folders that the vault needs stay.
    make(host, tmp_path, no_keyfile=True, wheel=None).execute()
    assert ACCOUNT_SID not in host.entries[other / 'two.keyx'] and ACCOUNT_SID not in host.entries[other]
    assert host.entries[host.profile_dir][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)
    assert host.entries[host.profile_dir / 'Sync'][ACCOUNT_SID] == (iso.MODIFY, iso.INHERIT)
    assert not [item for item in record(host)['granted'] if item[1] == 'key']


def test_a_rerun_with_a_relay_url_keeps_the_broker_running(host, tmp_path):
    # The relay moved the broker from 8443 to 443; the user runs the same command again.
    host.relay['relay'] = 'https://relay.example.test'
    make(host, tmp_path, relay_url='https://relay.example.test:8443').execute()
    host.calls.clear()
    host.relay['changed'] = False
    make(host, tmp_path, relay_url='https://relay.example.test:8443', wheel=None).execute()
    assert ('stop_service', 'akdbx-alice') not in host.calls
    # Another relay host: the account's registration refuses it, and the broker keeps running.
    host.relay.update(ok=False, error='this broker is registered with https://relay.example.test')
    with pytest.raises(Refusal, match='registered with'):
        make(host, tmp_path, relay_url='https://other.example.test', wheel=None).execute()
    assert ('stop_service', 'akdbx-alice') not in host.calls and host.services['akdbx-alice']['state'] == RUNNING


def test_a_key_file_in_other_capitals_keeps_its_entries(host, tmp_path):
    keys = host.profile_dir / 'Keys'
    keys.mkdir()
    (keys / 'one.keyx').write_bytes(b'key')
    make(host, tmp_path, keyfile=keys / 'one.keyx').execute()
    granted, service = record(host)['granted'], dict(host.services['akdbx-alice'])
    # The same files to Windows: the vault, the key file and the Python in capitals.
    other = Path(str(host.profile_dir).upper()) / 'KEYS' / 'ONE.KEYX'
    host.relay['changed'] = False
    host.calls.clear()
    result = make(host, tmp_path, keyfile=other, vault=Path(str(host.vault).upper()),
                  python=Path(str(host.python).upper()), wheel=None).execute()
    assert result['changes'] == [], result['changes']
    names = [call[0] for call in host.calls]
    assert not {'write_service', 'stop_service', 'start_service'} & set(names), names
    assert not any(call[0] == 'run' and 'install' in call[1] for call in host.calls)
    assert host.services['akdbx-alice']['command'] == service['command']
    assert host.entries[keys / 'one.keyx'][ACCOUNT_SID] == (iso.READ, 0)
    assert host.entries[keys][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)
    assert host.entries[host.profile_dir][ACCOUNT_SID] == (iso.READ_EXECUTE, 0)
    assert record(host)['granted'] == granted


def test_a_vault_whose_name_only_looks_like_the_recorded_one_is_a_new_vault(host, tmp_path):
    # NTFS keeps the final sigma apart from the sigma (two files), though Python's upper() makes them equal.
    sync = host.profile_dir / 'Sync'
    one, two = sync / '\u03bc\u03b1\u03c3.kdbx', sync / '\u03bc\u03b1\u03c2.kdbx'
    one.write_bytes(b'one')
    two.write_bytes(b'two')
    assert (sync / '\u039c\u0391\u03a3.kdbx').read_bytes() == b'one'  # the same file in capitals
    make(host, tmp_path, vault=sync / '\u039c\u0391\u03a3.kdbx').execute()
    assert record(host)['vault'] == str(sync / '\u039c\u0391\u03a3.kdbx')
    make(host, tmp_path, vault=one, wheel=None).execute()  # the same file: the recorded spelling stays
    assert record(host)['vault'] == str(sync / '\u039c\u0391\u03a3.kdbx')
    make(host, tmp_path, vault=two, wheel=None).execute()  # another file: the broker moves to it
    assert record(host)['vault'] == str(two) and str(two) in host.services['akdbx-alice']['command']


def test_a_saved_key_file_goes_only_with_its_own_vault(host, tmp_path):
    # NTFS keeps the Kelvin sign apart from k (two files), though Python's Path equality makes them equal.
    sync = host.profile_dir / 'Sync'
    saved, other, key = sync / '\u212a.kdbx', sync / 'k.kdbx', sync / 'one.keyx'
    for path, data in ((saved, b'one'), (other, b'two'), (key, b'key')):
        path.write_bytes(data)
    assert saved.read_bytes() == b'one'
    host.private[host.profile_dir / 'AppData' / 'Local' / 'akdbx' / 'setup.json'] = json.dumps(
        {'vault': str(saved), 'keyfile': str(key)}).encode()
    make(host, tmp_path, vault=other).execute()  # the other vault: akdbx setup saved no key file for it
    assert record(host).get('keyfile') is None
    make(host, tmp_path, vault=saved, wheel=None).execute()  # the saved vault takes its saved key file
    assert record(host)['keyfile'] == str(key)


def test_progress_to_a_file_in_the_system_code_page_names_any_path(host, tmp_path):
    isolation = make(host, tmp_path)
    isolation.out = io.TextIOWrapper(io.BytesIO(), encoding='cp1252')  # Python's stdout in a file or a pipe
    isolation.say('give \u03bc\u03b1\u03c2.kdbx')
    isolation.out.flush()
    assert b'give \\u03bc\\u03b1\\u03c2.kdbx' in isolation.out.buffer.getvalue()


def test_a_refused_relay_host_change_keeps_the_default_relay(host, tmp_path):
    make(host, tmp_path).execute()  # the default relay: the record names no relay URL
    host.relay.update(ok=False, error='this broker is registered with https://relay.example.test')
    with pytest.raises(Refusal, match='registered with'):
        make(host, tmp_path, relay_url='https://other.example.test', wheel=None).execute()
    assert record(host)['relay_url'] is None
    host.relay.update(ok=True, error=None)
    host.calls.clear()
    assert make(host, tmp_path, wheel=None).execute()['ok']  # no --relay-url: the default relay again
    enable = next(call[1] for call in host.calls if call[0] == 'run_as' and 'enable' in call[1])
    assert '--relay' not in enable


def test_a_dry_run_says_that_it_cannot_see_a_relay_port_move(host, tmp_path):
    make(host, tmp_path).execute()
    result = make(host, tmp_path, wheel=None, dry_run=True).execute()
    assert any('dry run cannot ask' in note for note in result['notes'])


def test_an_install_folder_left_from_an_earlier_run_must_be_empty(host, tmp_path, monkeypatch):
    left = host.program / 'akdbx' / 'akdbx-alice' / 'lib.new' / 'akdbx'
    left.mkdir(parents=True)
    monkeypatch.setattr(iso.shutil, 'rmtree', lambda path, ignore_errors=False: None)
    with pytest.raises(Refusal, match='left from an earlier run'):
        make(host, tmp_path).execute()
    assert not any(call[0] == 'run' and 'install' in call[1] for call in host.calls)


def test_a_logon_task_made_after_the_first_run_is_given_back_by_undo(host, tmp_path):
    host.task_info, host.pipe_names = None, []
    make(host, tmp_path).execute()
    # akdbx setup makes the user's logon task later; the next run stops and disables it.
    host.task_info = {'enabled': True, 'running': True, 'user': 'PC\\alice', 'description': SETUP_TASK}
    host.pipe_names = [f'akdbx-{USER_SID}-2']
    make(host, tmp_path, wheel=None).execute()
    assert not host.task_info['enabled']
    make(host, tmp_path, undo=True).undo()
    assert host.task_info['enabled'] and host.task_info['running']


def test_a_first_relay_registration_that_stopped_is_resumed_at_the_same_relay(host, tmp_path):
    host.relay.update(ok=False, error='the certificate request failed')
    with pytest.raises(Refusal, match='certificate request failed'):
        make(host, tmp_path, relay_url='https://relay.example.test').execute()
    assert record(host)['relay_url'] == 'https://relay.example.test'
    host.relay.update(ok=True, error=None)
    host.calls.clear()
    assert make(host, tmp_path, wheel=None).execute()['ok']  # no --relay-url this time
    enable = next(call[1] for call in host.calls if call[0] == 'run_as' and 'enable' in call[1])
    assert enable[-2:] == ['--relay', 'https://relay.example.test']


# ----- CDP route (0.84.0) ----------------------------------------------------------------------------


def _setup_answers(host, **values):
    host.private[host.profile_dir / 'AppData' / 'Local' / 'akdbx' / 'setup.json'] = json.dumps(
        {'vault': str(host.vault), **values}).encode()


def test_the_cdp_profile_of_akdbx_setup_reaches_the_service_and_the_next_steps(host, tmp_path):
    profile = host.profile_dir / 'Chrome CDP'
    _setup_answers(host, cdp_profile=str(profile), browsers=[])
    result = make(host, tmp_path).execute()
    command = host.services['akdbx-alice']['command']
    assert (f' --relay --default-fill-route cdp --password-browser-profile "{profile}" '
            f'--card-browser-profile "{profile}"') in command, command
    assert record(host)['cdp_profile'] == str(profile) and record(host)['default_route'] == 'cdp'
    routes = [step for step in result['next'] if step.startswith('Pins use')]
    assert len(routes) == 1 and routes[0].startswith(f'Pins use the CDP route by default, with the Chrome of {profile}.')
    assert 'lends the connection to the broker, so run akdbx 0.84.0 or newer as you.' in routes[0]
    # 0.85.0: the broker account delivers to the secret sinks too, so the route step no longer names them.
    assert 'secret sinks' not in routes[0] and 'CDP pins' not in routes[0]
    # The same answers again: nothing changes, and the routes are not repeated.
    host.relay['changed'] = False
    again = make(host, tmp_path, wheel=None).execute()
    assert again['changes'] == [] and host.services['akdbx-alice']['command'] == command
    assert not any(step.startswith('Pins use') for step in again['next'])


def test_a_paired_extension_stays_the_default_route_beside_the_cdp_profile(host, tmp_path):
    profile = host.profile_dir / 'cdp'
    _setup_answers(host, cdp_profile=str(profile), browsers=['chrome'])
    result = make(host, tmp_path).execute()
    assert ' --default-fill-route extension --password-browser-profile ' in host.services['akdbx-alice']['command']
    assert any(step.startswith(f'Pins use the browser extension route by default. With --route cdp they use the '
                               f'Chrome of {profile}.') for step in result['next']), result['next']


def test_without_a_cdp_profile_pins_use_the_extension(host, tmp_path):
    _setup_answers(host, cdp_profile=None, browsers=['chrome'])
    result = make(host, tmp_path).execute()
    command = host.services['akdbx-alice']['command']
    assert ' --default-fill-route extension' in command and '--password-browser-profile' not in command
    assert any(step.startswith('Pins use the browser extension route: akdbx setup saved no CDP profile for you.')
               for step in result['next']), result['next']


def test_a_run_without_setup_answers_keeps_the_routes_of_the_last_run(host, tmp_path):
    profile = host.profile_dir / 'cdp'
    _setup_answers(host, cdp_profile=str(profile), browsers=[])
    make(host, tmp_path).execute()
    command = host.services['akdbx-alice']['command']
    del host.private[host.profile_dir / 'AppData' / 'Local' / 'akdbx' / 'setup.json']
    host.relay['changed'] = False
    again = make(host, tmp_path, wheel=None).execute()
    assert again['changes'] == [] and host.services['akdbx-alice']['command'] == command
    assert record(host)['cdp_profile'] == str(profile) and record(host)['default_route'] == 'cdp'


def test_a_route_change_whose_service_stopped_is_named_by_the_next_run(host, tmp_path):
    make(host, tmp_path).execute()  # the extension route
    _setup_answers(host, cdp_profile=str(host.profile_dir / 'cdp'), browsers=[])
    host.start_state = STOPPED
    with pytest.raises(Refusal, match='stopped'):
        make(host, tmp_path, wheel=None).execute()
    assert record(host)['default_route'] == 'cdp' and record(host)['applied_routes'] == [None, 'extension']
    host.start_state = RUNNING
    host.relay['changed'] = False
    result = make(host, tmp_path, wheel=None).execute()
    assert any(step.startswith('Pins use the CDP route by default') for step in result['next']), result['next']
    assert record(host)['applied_routes'] == [str(host.profile_dir / 'cdp'), 'cdp']


def _old_wheel(tmp_path, version='0.83.0'):
    import zipfile
    path = tmp_path / 'old' / f'akdbx-{version}-py3-none-any.whl'
    path.parent.mkdir()
    with zipfile.ZipFile(path, 'w') as wheel:
        wheel.writestr(f'akdbx-{version}.dist-info/METADATA', f'Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n')
    return path


def test_an_older_wheel_keeps_pins_on_the_extension_and_says_so(host, tmp_path):
    profile = host.profile_dir / 'cdp'
    _setup_answers(host, cdp_profile=str(profile), browsers=[])
    old = _old_wheel(tmp_path)
    # A dry run already knows the wheel's version.
    planned = make(host, tmp_path, wheel=old, dry_run=True).execute()
    assert any(step.startswith('The installed broker 0.83.0 has no CDP route') for step in planned['next'])
    result = make(host, tmp_path, wheel=old).execute()
    assert any(step.startswith('The installed broker 0.83.0 has no CDP route') for step in result['next'])
    assert not any(step.startswith('Pins use') for step in result['next']), result['next']
    assert record(host)['applied_routes'] == [None, 'extension']  # what that broker does
    # The next run of this akdbx without --wheel installs the CDP route and says so.
    host.relay['changed'] = False
    upgraded = make(host, tmp_path, wheel=None).execute()
    assert any(step.startswith(f'Pins use the CDP route by default, with the Chrome of {profile}.')
               for step in upgraded['next']), upgraded['next']
    assert record(host)['applied_routes'] == [str(profile), 'cdp']


def test_an_earlier_broker_without_routes_gets_the_cdp_route_and_says_so(host, tmp_path):
    make(host, tmp_path).execute()  # no setup answers: the extension route, as 0.83.0 had it
    saved = record(host)
    del saved['cdp_profile'], saved['default_route']  # a record of 0.83.0
    (host.program / 'akdbx' / 'isolated' / f'{USER_SID}.json').write_text(json.dumps(saved), encoding='utf-8')
    profile = host.profile_dir / 'cdp'
    _setup_answers(host, cdp_profile=str(profile), browsers=[])
    host.relay['changed'] = False
    result = make(host, tmp_path, wheel=None).execute()
    assert any(change.startswith('change the Windows service') for change in result['changes']), result['changes']
    assert any(step.startswith('Pins use the CDP route by default') for step in result['next']), result['next']


# ----- secret sinks (0.85.0) ----------------------------------------------------------------------------


def _sinks(host):
    path = host.profile_dir / 'AppData' / 'Local' / 'akdbx' / 'sinks.json'
    data = json.dumps({'version': 1, 'helper_pipe': '\\\\.\\pipe\\akdbx-alice-sinks', 'sinks': {'app-env': {
        'entry_origin': 'https://example.test', 'field': 'client_secret',
        'path': str(host.profile_dir / 'service' / 'app.env'), 'key': 'CLIENT_SECRET'}}}).encode()
    host.private[path] = data
    return path, data


def test_the_sink_configuration_of_the_helper_reaches_the_broker_account(host, tmp_path):
    source, data = _sinks(host)
    result = make(host, tmp_path, secret_sinks=source).execute()
    copy = host.program / 'akdbx' / 'akdbx-alice' / 'sinks.json'
    # A copy that administrators change and the broker account only reads; the service command names it.
    assert copy.read_bytes() == data and ('write_account_file', copy, ACCOUNT_SID) in host.calls
    # The run names what the copy delivers where, for the administrator who runs it.
    service_file = host.profile_dir / 'service' / 'app.env'
    assert any(change.startswith('copy ') and change.endswith(f'its sinks: app-env (client_secret to {service_file})')
               for change in result['changes']), result['changes']
    assert host.sddl[copy] == f'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{ACCOUNT_SID})'
    command = host.services['akdbx-alice']['command']
    assert command.endswith(' --secret-sinks ' + iso.command_line([copy])), command
    assert record(host)['secret_sinks'] == str(source)
    helper = [step for step in result['next'] if 'akdbx.windows_sinks' in step]
    assert len(helper) == 1 and f'python -m akdbx.windows_sinks "{source}"' in helper[0]
    # A rerun names the helper too: start it only if it is not running.
    assert 'Start it if it is not running' in helper[0]
    assert not any('secret sinks yet' in step for step in result['next'])
    # A run with nothing new keeps them and changes nothing; it names the helper again (an earlier run may have
    # stopped after the copy, before the broker started).
    host.relay['changed'] = False
    again = make(host, tmp_path, wheel=None).execute()
    assert again['changes'] == [] and helper == [step for step in again['next'] if 'akdbx.windows_sinks' in step]
    # A changed file: a new copy, and the broker restarts to read it.
    changed = data.replace(b'CLIENT_SECRET', b'APP_SECRET')
    host.private[source] = changed
    third = make(host, tmp_path, wheel=None).execute()
    assert copy.read_bytes() == changed
    assert [change.split(' ')[0] for change in third['changes']] == ['copy', 'restart'], third['changes']
    # --no-secret-sinks takes them away.
    off = make(host, tmp_path, wheel=None, secret_sinks=False).execute()
    assert not copy.exists() and '--secret-sinks' not in host.services['akdbx-alice']['command']
    assert any(change.startswith("remove the broker's sink configuration") for change in off['changes'])
    assert record(host)['secret_sinks'] is None


def test_undo_removes_the_brokers_copy_of_the_sink_configuration(host, tmp_path):
    source, _ = _sinks(host)
    make(host, tmp_path, secret_sinks=source).execute()
    copy = host.program / 'akdbx' / 'akdbx-alice' / 'sinks.json'
    assert copy.exists()
    undone = make(host, tmp_path, undo=True).undo()
    assert undone['ok'] and not copy.exists()
    assert any(change.startswith("remove the broker's sink configuration") for change in undone['changes'])


@pytest.mark.parametrize('content, needle', [
    (None, 'does not exist'),
    (b'{"version": 2}', 'invalid or unreadable private Windows sink configuration'),
    (b'not json', 'invalid or unreadable private Windows sink configuration'),
])
def test_a_sink_configuration_that_fails_its_checks_changes_nothing(host, tmp_path, content, needle):
    source, _ = _sinks(host)
    if content is None:
        del host.private[source]
    else:
        host.private[source] = content
    with pytest.raises(Refusal, match=needle):
        make(host, tmp_path, secret_sinks=source).execute()
    assert 'akdbx-alice' not in host.services and not (host.program / 'akdbx' / 'akdbx-alice' / 'sinks.json').exists()


def test_an_older_wheel_with_secret_sinks_changes_nothing_and_says_why(host, tmp_path):
    source, _ = _sinks(host)
    old = _old_wheel(tmp_path, '0.84.0')
    with pytest.raises(Refusal, match=r'installs \(0\.84\.0\) has no secret sinks .* --no-secret-sinks'):
        make(host, tmp_path, wheel=old, secret_sinks=source).execute()
    assert 'akdbx-alice' not in host.services and not (host.program / 'akdbx' / 'akdbx-alice' / 'sinks.json').exists()
    # Kept from an earlier run: the same refusal before the old wheel stops the broker; without sinks it installs.
    make(host, tmp_path, secret_sinks=source).execute()
    command = host.services['akdbx-alice']['command']
    with pytest.raises(Refusal, match='has no secret sinks'):
        make(host, tmp_path, wheel=old).execute()
    assert host.services['akdbx-alice']['command'] == command
    result = make(host, tmp_path, wheel=old, secret_sinks=False).execute()
    assert result['ok'] and '--secret-sinks' not in host.services['akdbx-alice']['command']


# ----- --vault-place move (0.86.0) ---------------------------------------------------------------------------


def _moved(host):
    return host.root / 'Users' / 'akdbx-alice' / 'vault' / 'vault.kdbx'


def _merge_record(host):
    bundle = host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-merge-0123'
    bundle.mkdir()
    (bundle / 'receipt.json').write_text('{"state": "saved"}')
    (host.profile_dir / 'Sync' / '.vault.kdbx.akdbx-admission.json').write_text('{}')


def test_move_copies_the_vault_key_and_merge_records_into_the_accounts_profile(host, tmp_path):
    key = host.profile_dir / 'vault.key'
    key.write_bytes(b'synthetic key file')
    _merge_record(host)
    result = make(host, tmp_path, keyfile=key, vault_place='move').execute()
    copy = _moved(host)
    key_copy = copy.parent.parent / 'key' / 'vault.key'  # its own folder: no name in the vault folder is the same
    assert result['served_vault'] == str(copy) and copy.read_bytes() == b'kdbx'
    assert key_copy.read_bytes() == b'synthetic key file'
    assert (copy.parent / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').read_text() == '{"state": "saved"}'
    assert (copy.parent / '.vault.kdbx.akdbx-admission.json').exists()
    # Not the lock, the backups or other files of the user's folder.
    assert sorted(os.listdir(copy.parent)) == ['.vault.kdbx.akdbx-admission.json', '.vault.kdbx.akdbx-merge-0123',
                                                'vault.kdbx']
    # The account owns its copy; SYSTEM and administrators keep access, the user has none.
    assert host.sddl[copy] == f'O:{ACCOUNT_SID}D:P(A;;FA;;;{ACCOUNT_SID})(A;;FA;;;SY)(A;;FA;;;BA)'
    assert host.sddl[copy.parent] == f'O:{ACCOUNT_SID}D:P(A;OICI;FA;;;{ACCOUNT_SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    # No access entry in the user's folders, and the user's files stay as they were.
    assert host.entries == {} and host.vault.read_bytes() == b'kdbx'
    command = host.services['akdbx-alice']['command']
    assert f' serve {iso.command_line([copy])} ' in command and f' --keyfile {iso.command_line([key_copy])}' in command
    assert record(host)['moved'] is True and record(host)['served_vault'] == str(copy)
    assert any(change.startswith(f'copy {host.vault} and {key} and its merge records into ') for change in
               result['changes'])
    # The broker saves its copy, the user's file changes too: a second run keeps the copy and changes nothing.
    copy.write_bytes(b'the broker saved this')
    host.vault.write_bytes(b'the user edited this')
    host.relay['changed'] = False
    again = make(host, tmp_path, keyfile=key, wheel=None).execute()
    assert again['changes'] == [] and again['vault_place'] == 'move' and copy.read_bytes() == b'the broker saved this'


def test_undo_copies_the_brokers_vault_back_and_keeps_a_differing_file_aside(host, tmp_path):
    _merge_record(host)
    sync = host.profile_dir / 'Sync'
    host.sddl[host.vault] = f'O:{USER_SID}D:(A;;FA;;;{USER_SID})(A;;FA;;;SY)'
    make(host, tmp_path, vault_place='move').execute()
    copy = _moved(host)
    copy.write_bytes(b'the broker saved this')
    (copy.parent / '.vault.kdbx.akdbx-backup-77').write_bytes(b'kdbx')
    (copy.parent / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').write_text('{"state": "merged"}')
    (copy.parent / '.vault.kdbx.akdbx-merge-4567').mkdir()  # a merge of the broker account
    (copy.parent / '.vault.kdbx.akdbx-merge-4567' / 'receipt.json').write_text('{"state": "saved"}')
    host.vault.write_bytes(b'the user edited this')
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'the broker saved this'
    # The returned vault keeps the owner and access list of the user's file; the user's file is kept aside.
    assert host.sddl[host.vault] == f'O:{USER_SID}D:(A;;FA;;;{USER_SID})(A;;FA;;;SY)'
    aside = [name for name in os.listdir(sync) if '.before-akdbx-undo-' in name]
    assert len(aside) == 1 and aside[0].startswith('vault.before-akdbx-undo-') and aside[0].endswith('.kdbx')
    assert (sync / aside[0]).read_bytes() == b'the user edited this'
    assert any('differed' in note for note in result['notes'])
    # Its merge records replace the user's; its new backups are added; they belong to the user.
    assert (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').read_text() == '{"state": "merged"}'
    assert (sync / '.vault.kdbx.akdbx-merge-4567' / 'receipt.json').read_text() == '{"state": "saved"}'
    assert (sync / '.vault.kdbx.akdbx-backup-77').read_bytes() == b'kdbx'
    # An administrator who is not the user can fill them: the user's private merge folder gets an administrators'
    # entry (for it alone), and a new one is made with administrators' access (#185 A1).
    assert host.entries[sync / '.vault.kdbx.akdbx-merge-0123'] == {iso.ADMINISTRATORS: (iso.FULL, 0)}
    assert host.sddl[sync / '.vault.kdbx.akdbx-merge-4567'] == (
        f'O:{USER_SID}D:P(A;OICI;FA;;;{USER_SID})(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;BA)')
    assert host.sddl[sync / '.vault.kdbx.akdbx-merge-4567' / 'receipt.json'] == (
        f'O:{USER_SID}D:P(A;;FA;;;{USER_SID})(A;;FA;;;S-1-5-18)')
    assert host.owners[sync / '.vault.kdbx.akdbx-backup-77'] == USER_SID
    assert any(change.startswith("copy the broker's vault ") for change in result['changes'])


def test_an_undo_that_stopped_after_the_copy_took_the_vaults_name_gives_its_access_list_back(host, tmp_path):
    original = f'O:{USER_SID}D:(A;;FA;;;{USER_SID})(A;;FA;;;SY)'
    host.sddl[host.vault] = original
    make(host, tmp_path, vault_place='move').execute()
    _moved(host).write_bytes(b'the broker saved this')
    host.fail_named = host.vault
    with pytest.raises(OSError):
        make(host, tmp_path, undo=True).undo()
    assert record(host)['return_sddl'] == original and not record(host).get('given_back')
    host.fail_named = None
    # The vault has the broker's bytes already; the new undo gives it the access list of the first try (#185 A12).
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'the broker saved this' and host.sddl[host.vault] == original


def test_an_undo_that_stopped_after_the_copy_took_the_name_of_a_missing_vault_makes_it_private(host, tmp_path):
    make(host, tmp_path, vault_place='move').execute()
    host.vault.unlink()  # the user's old file is gone
    host.fail_named = host.vault
    with pytest.raises(OSError):
        make(host, tmp_path, undo=True).undo()
    private = f'O:{USER_SID}D:P(A;;FA;;;{USER_SID})(A;;FA;;;S-1-5-18)'
    assert record(host)['return_sddl'] == private
    host.fail_named = None
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'kdbx' and host.sddl[host.vault] == private


def test_undo_of_an_unchanged_move_leaves_the_users_file_as_it_is(host, tmp_path):
    make(host, tmp_path, vault_place='move').execute()
    host.calls.clear()
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'kdbx'
    assert not [call for call in host.calls if call[0] == 'copy_file']
    assert not any('.before-akdbx-undo-' in name for name in os.listdir(host.vault.parent))


def test_a_move_that_stopped_before_the_vault_copy_gives_nothing_back(host, tmp_path):
    host.fail_copy = host.vault
    with pytest.raises(OSError):
        make(host, tmp_path, vault_place='move').execute()
    assert record(host)['moved'] is False
    host.fail_copy = None
    host.vault.write_bytes(b'the user edited this')
    snapshots, bundle = _bind_snapshots(host)  # the user gave the account access to a snapshot folder
    host.calls.clear()
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'the user edited this'
    assert any(step.startswith('The vault was not moved: ') for step in result['next'])
    # Nothing of the user's changes (#185 A4).
    assert host.entries[snapshots][ACCOUNT_SID] == (iso.FULL, iso.INHERIT) and host.owners[bundle] == ACCOUNT_SID
    assert not [call for call in host.calls if call[0] in {'set_security', 'revoke', 'copy_file', 'rename'}]


def test_keep_and_move_give_the_earlier_placement_back_first(host, tmp_path):
    make(host, tmp_path).execute()  # in place: access entries
    assert host.entries
    host.relay['changed'] = False
    moved = make(host, tmp_path, vault_place='move', wheel=None).execute()
    assert moved['changes'][0].startswith('stop akdbx-alice and give ')
    # The change took the account's access to snapshot folders away: the reminder comes again (#185 A5).
    assert any(step.startswith('Merge and admission sources and snapshot folders') for step in moved['next'])
    # The account's entries in the user's folders are gone; the broker opens its copy.
    assert all(ACCOUNT_SID not in entries for entries in host.entries.values())
    assert _moved(host).read_bytes() == b'kdbx' and record(host)['granted'] == []
    # Back in place: the broker's vault is copied back first, then the entries come again.
    _moved(host).write_bytes(b'the broker saved this')
    kept = make(host, tmp_path, vault_place='keep', wheel=None).execute()
    assert host.vault.read_bytes() == b'the broker saved this' and record(host)['moved'] is False
    assert any(ACCOUNT_SID in entries for entries in host.entries.values())
    assert f' serve {iso.command_line([host.vault])} ' in host.services['akdbx-alice']['command']
    assert kept['vault_place'] == 'keep'


def test_the_access_reminder_of_a_changed_placement_outlives_a_run_that_stops(host, tmp_path):
    make(host, tmp_path).execute()
    host.relay['changed'] = False
    host.fail_copy = host.vault
    with pytest.raises(OSError):
        make(host, tmp_path, vault_place='move', wheel=None).execute()
    host.fail_copy = None
    reminder = 'Merge and admission sources and snapshot folders'
    retried = make(host, tmp_path, wheel=None).execute()  # the record keeps move
    assert retried['vault_place'] == 'move' and any(step.startswith(reminder) for step in retried['next'])
    # Said once the broker started with the new placement (#185 A5).
    again = make(host, tmp_path, wheel=None).execute()
    assert not any(step.startswith(reminder) for step in again['next'])


def test_undo_stops_when_a_file_is_in_the_place_of_a_merge_record(host, tmp_path):
    _merge_record(host)
    make(host, tmp_path, vault_place='move').execute()
    copy = _moved(host)
    copy.write_bytes(b'the broker saved this')
    sync = host.profile_dir / 'Sync'
    (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').unlink()
    (sync / '.vault.kdbx.akdbx-merge-0123').rmdir()
    (sync / '.vault.kdbx.akdbx-merge-0123').write_text('in the way')
    with pytest.raises(Refusal, match='in the place of the merge record'):
        make(host, tmp_path, undo=True).undo()
    # No success: the record stays for a new undo (#185 A8).
    assert not record(host).get('given_back')
    (sync / '.vault.kdbx.akdbx-merge-0123').unlink()
    result = make(host, tmp_path, undo=True).undo()
    assert result['ok'] and host.vault.read_bytes() == b'the broker saved this'
    assert (sync / '.vault.kdbx.akdbx-merge-0123' / 'receipt.json').read_text() == '{"state": "saved"}'


def test_a_new_move_keeps_an_earlier_copy_aside(host, tmp_path):
    make(host, tmp_path, vault_place='move').execute()
    make(host, tmp_path, undo=True).undo()
    result = make(host, tmp_path, vault_place='move').execute()  # the test wheel: no record names an install
    folders = os.listdir(host.root / 'Users' / 'akdbx-alice')
    aside = [name for name in folders if name.startswith('vault.previous-')]
    assert len(aside) == 1 and 'vault' in folders and _moved(host).read_bytes() == b'kdbx'
    assert any('the earlier copy in' in note for note in result['notes'])


def test_a_new_move_without_a_key_file_keeps_the_earlier_key_folder_aside_too(host, tmp_path):
    key = host.profile_dir / 'vault.key'
    key.write_bytes(b'synthetic key file')
    make(host, tmp_path, keyfile=key, vault_place='move').execute()
    other = host.profile_dir / 'Other' / 'other.kdbx'
    other.parent.mkdir()
    other.write_bytes(b'other kdbx')
    host.relay['changed'] = False
    # A dry run names the folders that a run would keep aside (#185 A6).
    planned = make(host, tmp_path, vault=other, no_keyfile=True, wheel=None, dry_run=True).execute()
    assert any('; keep the earlier copy ' in change and '\\key as key.previous-' in change
               for change in planned['changes'])
    make(host, tmp_path, vault=other, no_keyfile=True, wheel=None).execute()
    folders = sorted(os.listdir(host.root / 'Users' / 'akdbx-alice'))
    # Both earlier folders, with the same time; no key folder for a vault without a key file (#185 A2).
    stamps = {name.split('.previous-')[1] for name in folders if '.previous-' in name}
    assert [name.split('.previous-')[0] for name in folders if '.previous-' in name] == ['key', 'vault']
    assert len(stamps) == 1 and 'key' not in folders and 'vault' in folders
    assert (host.root / 'Users' / 'akdbx-alice' / 'vault' / 'other.kdbx').read_bytes() == b'other kdbx'
    assert '--keyfile' not in host.services['akdbx-alice']['command']


def test_a_copy_keeps_the_read_only_attribute(tmp_path):
    # The real copy, of this user's own files: a read-only vault stays read-only, so the broker does not save it,
    # as in place, and undo has no read-only file to replace (#185 A3).
    import win32api
    import win32con
    import win32file
    import win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    me = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(token, win32security.TokenUser)[0])
    source = tmp_path / 'vault.kdbx'
    source.write_bytes(b'kdbx')
    win32file.SetFileAttributes(str(source), win32con.FILE_ATTRIBUTE_READONLY)
    host, sddl = iso.Host(), f'O:{me}D:P(A;;FA;;;{me})(A;;FA;;;SY)'
    try:
        host.copy_file(source, tmp_path / 'copy.kdbx', sddl)
        os.chmod(source, 0o600)
        host.copy_file(source, tmp_path / 'writable.kdbx', sddl)
        attributes = [win32file.GetFileAttributes(str(tmp_path / name)) & win32con.FILE_ATTRIBUTE_READONLY
                      for name in ('copy.kdbx', 'writable.kdbx')]
        assert (tmp_path / 'copy.kdbx').read_bytes() == b'kdbx' and attributes == [win32con.FILE_ATTRIBUTE_READONLY, 0]
        assert sorted(os.listdir(tmp_path)) == ['copy.kdbx', 'vault.kdbx', 'writable.kdbx']
        # A copy replaces an earlier file, and takes its own access list once it has its name (until then
        # administrators have access to both, which the rename needs in another user's private folder).
        source.write_bytes(b'kdbx 2')
        host.copy_file(source, tmp_path / 'writable.kdbx', sddl)
        with host.exact(tmp_path / 'writable.kdbx') as handle:
            final = host.security(handle)
        assert (tmp_path / 'writable.kdbx').read_bytes() == b'kdbx 2'
        assert 'BA)' not in final and 'S-1-5-32-544' not in final
        # A copy that cannot take its name leaves no temporary file, also a read-only one (#185 A9), and the file
        # in its place keeps its own access list (#185 A11).
        (tmp_path / 'folder').mkdir()
        with host.exact(tmp_path / 'folder') as handle:
            before = host.security(handle)
        win32file.SetFileAttributes(str(source), win32con.FILE_ATTRIBUTE_READONLY)
        with pytest.raises(OSError):
            host.copy_file(source, tmp_path / 'folder', sddl)
        assert not [name for name in os.listdir(tmp_path) if name.startswith('.akdbx-copy-')]
        with host.exact(tmp_path / 'folder') as handle:
            # The same entries; Windows may add the auto-inherited mark (AI) when the list is written again.
            assert host.security(handle).replace('D:AI(', 'D:(') == before.replace('D:AI(', 'D:(')
    finally:
        for path in tmp_path.iterdir():
            os.chmod(path, 0o600)


def test_a_dry_run_of_a_move_changes_nothing(host, tmp_path):
    result = make(host, tmp_path, vault_place='move', dry_run=True).execute()
    assert any(change.startswith(f'copy {host.vault} and its merge records into ') for change in result['changes'])
    assert not (host.root / 'Users' / 'akdbx-alice').exists() and not host.accounts


def test_a_moved_vault_may_be_in_the_users_folder(host, tmp_path):
    vault = host.profile_dir / 'top.kdbx'
    vault.write_bytes(b'kdbx')
    with pytest.raises(Refusal, match='or use --vault-place move'):
        make(host, tmp_path, vault=vault).execute()
    result = make(host, tmp_path, vault=vault, vault_place='move').execute()
    assert result['ok'] and (host.root / 'Users' / 'akdbx-alice' / 'vault' / 'top.kdbx').read_bytes() == b'kdbx'
