"""`akdbx isolate` and `--undo` on a real Windows computer (GitHub Actions only).

The command creates a local account and a service, installs this build's wheel for it with a Python for all
users, changes access entries in the runner's folder and writes the trust file under Program Files, so it runs
only on a disposable runner with AKDBX_TEST_WINDOWS_ISOLATED=1, AKDBX_TEST_WHEEL and AKDBX_TEST_PYTHON. The relay is
the in-process fake of tests/relay_fakes.py on 127.0.0.1: the runner's hosts file names its control host, and the
machine trusts its control CA, for the length of the test.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import uuid
from urllib.parse import urlencode, urlsplit

import pytest

if (sys.platform != 'win32' or os.environ.get('AKDBX_TEST_WINDOWS_ISOLATED') != '1'
        or os.environ.get('GITHUB_ACTIONS') != 'true' or not os.environ.get('AKDBX_TEST_WHEEL')
        or not os.environ.get('AKDBX_TEST_PYTHON')):
    pytest.skip('creates a Windows account and service: GitHub Actions with AKDBX_TEST_WINDOWS_ISOLATED=1, '
                'AKDBX_TEST_WHEEL and AKDBX_TEST_PYTHON only', allow_module_level=True)

import win32net  # noqa: E402
import win32security  # noqa: E402
import win32service  # noqa: E402

from akdbx import windows_security as security  # noqa: E402
from relay_fakes import FakeRelay, phone_request  # noqa: E402

PASSWORD = 'synthetic isolate master'
DOMAIN = 'akdbx-ci.test'
HOSTS = Path(os.environ['SystemRoot']) / 'System32' / 'drivers' / 'etc' / 'hosts'
OPENSSH = Path(os.environ['SystemRoot']) / 'System32' / 'OpenSSH'


def _vault_bytes():
    """A synthetic vault with a synthetic SSH key (KeeAgent format), and that key's public line."""
    import io
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from pykeepass import create_database
    from akdbx.ssh_keys import settings_xml
    vault = create_database(io.BytesIO(), password=PASSWORD)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'isolate', 'synthetic', 'synthetic-isolate')
    key = ed25519.Ed25519PrivateKey.generate()
    entry = vault.add_entry(vault.root_group, 'isolate ssh', 'synthetic', 'synthetic-isolate-ssh')
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
    entry.add_attachment(vault.add_binary(private), 'id_ed25519')
    entry.add_attachment(vault.add_binary(settings_xml('id_ed25519')), 'KeeAgent.settings')
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    buffer = io.BytesIO()
    vault.save(buffer)
    return buffer.getvalue(), public.decode('ascii')


def _openssh(program, *argv, agent, stdin=None):
    """The Windows OpenSSH client, which opens the agent pipe as ssh and Git signing do."""
    return subprocess.run([str(OPENSSH / program), *map(str, argv)], input=stdin, capture_output=True, timeout=60,
                          env=dict(os.environ, SSH_AUTH_SOCK=agent))


def _akdbx(*argv, timeout=300):
    result = subprocess.run([sys.executable, '-m', 'akdbx.cli', *map(str, argv)], capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=timeout)
    return result


def _isolate(*argv, timeout=1500):
    result = _akdbx('isolate', *argv, '--json', timeout=timeout)
    try:
        value = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        value = None
    if not (isinstance(value, dict) and value.get('ok')):
        # The whole answer: an assertion message is cut short.
        print(f'akdbx isolate {argv} exited {result.returncode}\nstdout: {result.stdout}\nstderr: {result.stderr}',
              flush=True)
    assert isinstance(value, dict) and value.get('ok'), (result.returncode, result.stdout[-3000:],
                                                          result.stderr[-3000:])
    return value


@contextmanager
def _progress(record, started):
    """Print which steps the record shows (it is written before each change), and the Python processes."""
    stop = threading.Event()

    def watch():
        seen = None
        while not stop.wait(15):
            try:
                value = json.loads(record.read_text(encoding='utf-8'))
                steps = [key for key in ('account_sid', 'installed_with', 'granted', 'origin', 'service_command',
                                         'completed') if value.get(key)]
            except (OSError, ValueError):
                steps = None
            processes = subprocess.run(['tasklist', '/v', '/fo', 'csv', '/nh', '/fi', 'imagename eq python.exe'],
                                       capture_output=True, text=True, errors='replace').stdout
            users = sorted(line.split('","')[6] for line in processes.splitlines() if line.count('","') > 6)
            now = (steps, users)
            if now != seen:
                _mark(started, f'record steps {steps}; python processes of {users}')
                seen = now
    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(5)


def _entries(path):
    descriptor = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    dacl = descriptor.GetSecurityDescriptorDacl()
    owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    return owner, {win32security.ConvertSidToStringSid(dacl.GetAce(index)[2]) for index in range(dacl.GetAceCount())}


def _sddl(path):
    what = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
    return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        win32security.GetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT, what),
        win32security.SDDL_REVISION_1, what)


def _acl(text):
    """An SDDL without the auto-inherited mark (AI): Windows sets it on a folder when it passes an inheritable entry
    to the files below (and takes it away again); it is not an entry, and the entries must be the same."""
    head, _, dacl = text.partition('D:')
    flags, paren, entries = dacl.partition('(')
    return head + 'D:' + flags.replace('AI', '') + paren + entries


def _delete_profile(account):
    """Remove the account's profile as Windows does (its folder and its registry entry); a folder walk is slow."""
    import ctypes
    try:
        sid = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, account)[0])
    except Exception:
        return
    ctypes.WinDLL('userenv').DeleteProfileW(sid, None, None)


def _mark(started, text):
    print(f'[{time.monotonic() - started:7.1f} s] {text}', flush=True)


def _service(name):
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        try:
            handle = win32service.OpenService(manager, name, win32service.SERVICE_QUERY_STATUS)
        except win32service.error as exc:
            if exc.winerror == 1060:
                return None
            raise
        try:
            return win32service.QueryServiceStatus(handle)[1]
        finally:
            win32service.CloseServiceHandle(handle)
    finally:
        win32service.CloseServiceHandle(manager)


def _status():
    result = _akdbx('status', timeout=60)
    assert result.returncode == 0, (result.stdout[-2000:], result.stderr[-2000:])
    return json.loads(result.stdout)


def test_isolate_and_undo_on_a_real_windows_computer(tmp_path):
    own = security.current_identity()[0]
    account = 'akdbx-' + os.environ['USERNAME'].lower()
    program = security.program_files() / 'akdbx'
    trust, record = program / 'trust' / f'client-{own}.json', program / 'isolated' / f'{own}.json'
    for path in (trust, record):
        assert not path.exists(), f'{path} is left from an earlier test'
    folder = Path(os.environ['USERPROFILE']) / ('akdbx-isolate-' + uuid.uuid4().hex[:6])
    folder.mkdir()
    vault = folder / 'vault.kdbx'
    data, public = _vault_bytes()
    vault.write_bytes(data)
    # Files of the user's own earlier broker: private to the user, as that broker made them.
    backups = folder / '.vault.kdbx.akdbx-backups'
    security.ensure_private_directory(backups)
    (backups / 'old.kdbx').write_bytes(b'synthetic backup')
    relay = FakeRelay(tmp_path, domain=DOMAIN)
    ca = tmp_path / 'relay-ca.pem'
    ca.write_bytes(relay.control_ca.pem)
    hosts_before = HOSTS.read_bytes()
    HOSTS.write_bytes(hosts_before.rstrip(b'\r\n') + f'\r\n127.0.0.1 relay.{DOMAIN}\r\n'.encode())
    subprocess.run(['certutil', '-addstore', 'Root', str(ca)], check=True, capture_output=True)
    paths = (folder, vault, backups, backups / 'old.kdbx')
    # An elevated administrator's new files can belong to the Administrators group: undo keeps each owner.
    owners = {path: _entries(path)[0] for path in paths}
    lists = {path: _acl(_sddl(path)) for path in paths}
    # The user's own folders above the vault: the read entry on the profile folder reaches no file below it, and
    # undo leaves both access lists as they were.
    profile, local = Path(os.environ['USERPROFILE']), Path(os.environ['LOCALAPPDATA'])
    above = {path: _sddl(path) for path in (profile, local)}
    started = time.monotonic()
    try:
        with _progress(record, started):
            result = _isolate('--vault', vault, '--no-keyfile', '--wheel', os.environ['AKDBX_TEST_WHEEL'],
                              '--python', os.environ['AKDBX_TEST_PYTHON'], '--relay-url', relay.url, '--ssh-agent')
        _mark(started, 'isolate done')
        origin, agent = result['origin'], result['ssh_auth_sock']
        assert agent == '\\\\.\\pipe\\' + account + '-ssh'
        assert result['account'] == account and origin.startswith('https://') and origin.endswith(f'.{DOMAIN}:8443')
        assert _service(account) == win32service.SERVICE_RUNNING
        saved = json.loads(trust.read_text(encoding='utf-8'))
        account_sid = saved['broker_sid']
        assert saved == {'version': 1, 'broker_sid': account_sid, 'pipe': '\\\\.\\pipe\\' + account,
                         'unlock_origin': origin}
        assert result['status']['broker_own_account'] is True and result['status']['locked'] is True
        # The access entries of the broker account; the user's earlier backup too.
        for path in paths:
            assert account_sid in _entries(path)[1], path
        assert account_sid in _sddl(profile) and _sddl(local) == above[local]
        # The desktop user's CLI follows the trust file; the page opens through the relay.
        status = _status()
        assert status['broker_own_account'] is True and status['locked'] is True
        url = urlsplit(status['unlock_url'])
        assert f'{url.scheme}://{url.netloc}' == origin
        deadline = time.monotonic() + 60
        while not _status().get('relay', {}).get('connected'):
            assert time.monotonic() < deadline, 'the broker did not connect to the relay'
            time.sleep(0.5)
        name, path = url.hostname, url.path + '?' + url.query
        phone = relay.acme_ca.client_context()
        assert phone_request(relay.public_port, name, phone, path=path)[0] == 200
        form = urlencode({'password': PASSWORD}).encode()
        headers = (('Origin', origin), ('Content-Type', 'application/x-www-form-urlencoded'))
        assert phone_request(relay.public_port, name, phone, 'POST', path, headers, form)[0] == 200
        assert _status()['locked'] is False
        _mark(started, 'unlocked through the relay')
        # The desktop user's Windows OpenSSH lists the vault's key and signs with it through the broker's agent.
        listed = _openssh('ssh-add.exe', '-L', agent=agent)
        assert listed.returncode == 0, (listed.stdout[-2000:], listed.stderr[-2000:])
        assert public.split()[:2] == listed.stdout.decode().split()[:2]
        (tmp_path / 'id.pub').write_text(public + '\n', encoding='ascii')
        (tmp_path / 'message').write_bytes(b'synthetic commit')
        signed = _openssh('ssh-keygen.exe', '-Y', 'sign', '-f', tmp_path / 'id.pub', '-n', 'git',
                          tmp_path / 'message', agent=agent)
        assert signed.returncode == 0, (signed.stdout[-2000:], signed.stderr[-2000:])
        (tmp_path / 'allowed').write_text('ci@akdbx ' + public + '\n', encoding='ascii')
        checked = _openssh('ssh-keygen.exe', '-Y', 'verify', '-f', tmp_path / 'allowed', '-I', 'ci@akdbx', '-n',
                           'git', '-s', tmp_path / 'message.sig', agent=agent, stdin=b'synthetic commit')
        assert checked.returncode == 0, (checked.stdout[-2000:], checked.stderr[-2000:])
        _mark(started, 'signed with the SSH agent')
        # The broker saves the vault: the file is now the broker account's, and undo gives it back as it was.
        saved_group = _akdbx('create-group', '--name', 'isolate saved', timeout=120)
        assert saved_group.returncode == 0, (saved_group.stdout[-2000:], saved_group.stderr[-2000:])
        assert json.loads(saved_group.stdout)['group'] == 'isolate saved'
        assert _entries(vault)[0] == account_sid
        # A second run with nothing new: the broker keeps running and stays unlocked, and nothing is installed,
        # created, started or written.
        trust_bytes = trust.read_bytes()
        rerun = _isolate()
        words = ('install', 'create', 'start', 'trust file')
        assert not any(word in change for change in rerun['changes'] for word in words), rerun['changes']
        assert _service(account) == win32service.SERVICE_RUNNING and _status()['locked'] is False
        assert trust.read_bytes() == trust_bytes
        _mark(started, 'second run checked')
        # A dry run shows the same.
        again = _isolate('--dry-run')
        assert not any(word in change for change in again['changes'] for word in words), again['changes']
        undone = _isolate('--undo')
        _mark(started, 'undo done')
        assert undone['undone'] and _service(account) is None
        assert not trust.exists() and not record.exists()
        for path in paths:
            owner, sids = _entries(path)
            assert owner == owners[path] and account_sid not in sids, (path, owner, sids)
            assert _acl(_sddl(path)) == lists[path], path
        from pykeepass import PyKeePass
        assert PyKeePass(str(vault), password=PASSWORD).find_groups(name='isolate saved', first=True) is not None
        for path, sddl in above.items():
            assert _acl(_sddl(path)) == _acl(sddl), path
    finally:
        _mark(started, 'clean-up')
        subprocess.run(['certutil', '-delstore', 'Root', 'fake relay control CA'], capture_output=True)
        HOSTS.write_bytes(hosts_before)
        relay.stop()
        _mark(started, 'relay stopped')
        if record.exists() or _service(account) is not None:
            subprocess.run([sys.executable, '-m', 'akdbx.cli', 'isolate', '--undo'], capture_output=True, timeout=300)
            _mark(started, 'undo of the clean-up done')
        _delete_profile(account)
        try:
            win32net.NetUserDel(None, account)
        except Exception:
            pass
        for path in (program / account, Path(os.environ['SystemDrive'] + '\\') / 'Users' / account, folder):
            if not path.exists():
                continue
            subprocess.run(['takeown', '/F', str(path), '/R', '/D', 'Y'], capture_output=True)
            subprocess.run(['icacls', str(path), '/grant', '*S-1-5-32-544:F', '/T', '/C', '/Q'], capture_output=True)
            shutil.rmtree(path, ignore_errors=True)
            _mark(started, f'{path} removed')
