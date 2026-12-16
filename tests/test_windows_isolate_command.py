"""`akdbx isolate` and `--undo` on a real Windows computer (GitHub Actions only).

The command creates a local account and a service, installs this build's wheel for it with a Python for all
users, changes access entries in the runner's folder and writes the trust file under Program Files, so it runs
only on a disposable runner with AKDBX_TEST_WINDOWS_ISOLATED=1, AKDBX_TEST_WHEEL and AKDBX_TEST_PYTHON. The relay is
the in-process fake of tests/relay_fakes.py on 127.0.0.1: the runner's hosts file names its control host, and the
machine trusts its control CA, for the length of the test.
"""
from contextlib import contextmanager
import hashlib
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
from windows_chromium_lab import ORIGIN, chromium_lab  # noqa: E402

PASSWORD = 'synthetic isolate master'
DOMAIN = 'akdbx-ci.test'
HOSTS = Path(os.environ['SystemRoot']) / 'System32' / 'drivers' / 'etc' / 'hosts'
OPENSSH = Path(os.environ['SystemRoot']) / 'System32' / 'OpenSSH'
CDP_PASSWORD = 'synthetic isolated CDP fill'
SINK_ORIGIN, SINK_SECRET = 'https://sink.example.test', 'synthetic-isolated-sink-secret'


def _vault_bytes():
    """A synthetic vault with a synthetic SSH key (KeeAgent format), and that key's public line."""
    import io
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from pykeepass import create_database
    from akdbx.secrets_capture import CAPTURED_FIELDS
    from akdbx.ssh_keys import settings_xml
    vault = create_database(io.BytesIO(), password=PASSWORD)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'isolate', 'synthetic', 'synthetic-isolate')
    vault.add_entry(vault.root_group, 'isolate cdp', 'synthetic-cdp', CDP_PASSWORD, url=ORIGIN + '/login')
    # A captured protected field, as capture-secret saves it, for the secret sink.
    sink = vault.add_entry(vault.root_group, 'isolate sink', 'synthetic-sink', 'synthetic-sink-password',
                           url=SINK_ORIGIN + '/')
    sink.set_custom_property(CAPTURED_FIELDS, 'client_secret')
    sink.set_custom_property('client_secret', SINK_SECRET, protect=True)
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


def _certificate(folder):
    """A synthetic TLS key pair for the lab's loopback page server (the lab's Chromium ignores its errors)."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'signup.example.com')])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256()))
    paths = folder / 'lab-cert.pem', folder / 'lab-key.pem'
    paths[0].write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    paths[1].write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return paths


def _cli(*argv, timeout=120):
    """One akdbx command of the desktop user that must succeed; its JSON answer."""
    result = _akdbx(*argv, timeout=timeout)
    assert result.returncode == 0, (argv, result.stdout[-2000:], result.stderr[-2000:])
    return json.loads(result.stdout)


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


def _wait_for_pipe(pipe, helper, seconds=60):
    """Until the sink helper serves its pipe (WaitNamedPipe answers 2 while no pipe of the name exists)."""
    import pywintypes
    import win32pipe
    deadline = time.monotonic() + seconds
    while True:
        assert helper.poll() is None, 'the sink helper stopped'
        try:
            win32pipe.WaitNamedPipe(pipe, 1000)
            return
        except pywintypes.error as exc:
            if exc.winerror not in (2, 121) or time.monotonic() > deadline:
                raise
        time.sleep(0.2)


def _status():
    result = _akdbx('status', timeout=60)
    assert result.returncode == 0, (result.stdout[-2000:], result.stderr[-2000:])
    return json.loads(result.stdout)


def test_undo_fills_the_private_merge_folders_of_a_user_who_is_not_this_administrator(tmp_path):
    """--undo of a moved vault, as an administrator with no entry in the desktop user's private merge folders (#185
    A1). LocalService stands in for that user and NetworkService for the broker account: neither is this runner."""
    import io
    from types import SimpleNamespace
    from akdbx import isolate_windows as iso
    user, broker = 'S-1-5-19', 'S-1-5-20'

    def private(sid, folder=False):
        inherit = 'OICI' if folder else ''
        return f'O:{sid}D:P(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)'

    def seal(path, sddl):
        with host.exact(path, write=True) as handle:
            host.set_security(handle, sddl)

    def read(path):
        with host.exact(path, read=True) as handle:
            return host.read_handle(handle, 4096)

    def owner(path):
        with host.exact(path) as handle:
            return host.owner(handle)
    host = iso.Host()
    served, place = tmp_path / 'served', tmp_path / 'place'
    served.mkdir()
    place.mkdir()
    try:
        (served / 'v.kdbx').write_bytes(b'the broker saved this')
        (place / 'v.kdbx').write_bytes(b'the user file')
        for name in ('1', '2'):
            (served / f'.v.kdbx.akdbx-merge-{name}').mkdir()
            (served / f'.v.kdbx.akdbx-merge-{name}' / 'receipt.json').write_text('{"state": "saved"}')
        mine = place / '.v.kdbx.akdbx-merge-1'
        mine.mkdir()
        (mine / 'receipt.json').write_text('{"state": "merging"}')
        # Private to their owners, as each broker makes its merge folders.
        for bundle, sid in ((served / '.v.kdbx.akdbx-merge-1', broker), (served / '.v.kdbx.akdbx-merge-2', broker),
                            (mine, user)):
            seal(bundle / 'receipt.json', private(sid))
            seal(bundle, private(sid, folder=True))
        # This administrator cannot add a file there as an ordinary program does (what undo did before the fix).
        with pytest.raises(PermissionError):
            open(mine / 'probe', 'xb').close()
        isolation = iso.WindowsIsolation(SimpleNamespace(dry_run=False, json=True), host=host, out=io.StringIO())
        written = []  # the record keeps the vault's access list before the copy takes its name
        isolation.write_record = lambda record, **options: written.append(dict(record))
        with host.exact(place / 'v.kdbx') as handle:
            before = host.security(handle)
        isolation.copy_back({'served_vault': str(served / 'v.kdbx'), 'vault': str(place / 'v.kdbx'),
                             'user_sid': user})
        assert (place / 'v.kdbx').read_bytes() == b'the broker saved this'
        assert written and written[-1]['return_sddl'] == before
        aside = [name for name in os.listdir(place) if name.startswith('v.before-akdbx-undo-')]
        assert len(aside) == 1 and (place / aside[0]).read_bytes() == b'the user file'
        new = place / '.v.kdbx.akdbx-merge-2'
        assert read(mine / 'receipt.json') == read(new / 'receipt.json') == b'{"state": "saved"}'
        assert owner(mine) == owner(mine / 'receipt.json') == owner(new) == owner(new / 'receipt.json') == user
        assert sorted(name for name in os.listdir(place) if not name.startswith('v.before-')) == [
            '.v.kdbx.akdbx-merge-1', '.v.kdbx.akdbx-merge-2', 'v.kdbx']
    finally:
        subprocess.run(['takeown', '/F', str(tmp_path), '/R', '/D', 'Y'], capture_output=True)
        subprocess.run(['icacls', str(tmp_path), '/grant', '*S-1-5-32-544:F', '/T', '/C', '/Q'], capture_output=True)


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
    lab, answers = local / ('akdbx-isolate-cdp-' + uuid.uuid4().hex[:6]), local / 'akdbx' / 'setup.json'
    answers_saved = False
    helper = None
    started = time.monotonic()
    try:
        answers_before = answers.read_bytes() if answers.exists() else None
        answers_saved = True
        # akdbx setup's answers name the desktop user's Chrome profile for the CDP route; the broker never opens it.
        chrome_profile = security.ensure_private_directory(lab) / 'synthetic-profile'
        security.ensure_private_directory(answers.parent)
        security.replace_private(answers, json.dumps({'cdp_profile': str(chrome_profile), 'browsers': []}).encode())
        # The desktop user's secret sink configuration and the service file that it writes.
        service = security.ensure_private_directory(lab / 'service')
        sink_pipe = '\\\\.\\pipe\\akdbx-ci-' + uuid.uuid4().hex[:6] + '-sinks'
        sinks = lab / 'sinks.json'
        security.replace_private(sinks, json.dumps({'version': 1, 'helper_pipe': sink_pipe, 'sinks': {'ci-env': {
            'entry_origin': SINK_ORIGIN, 'field': 'client_secret', 'path': str(service / 'app.env'),
            'key': 'CLIENT_SECRET'}}}).encode(), replace_existing=False)
        with _progress(record, started):
            result = _isolate('--vault', vault, '--no-keyfile', '--wheel', os.environ['AKDBX_TEST_WHEEL'],
                              '--python', os.environ['AKDBX_TEST_PYTHON'], '--relay-url', relay.url, '--ssh-agent',
                              '--secret-sinks', sinks)
        _mark(started, 'isolate done')
        copy = program / account / 'sinks.json'
        assert copy.read_bytes() == sinks.read_bytes()
        assert any(f'python -m akdbx.windows_sinks "{sinks}"' in step for step in result['next']), result['next']
        origin, agent = result['origin'], result['ssh_auth_sock']
        assert agent == '\\\\.\\pipe\\' + account + '-ssh'
        assert result['account'] == account and origin.startswith('https://') and origin.endswith(f'.{DOMAIN}:8443')
        assert any(step.startswith(f'Pins use the CDP route by default, with the Chrome of {chrome_profile}.')
                   for step in result['next']), result['next']
        assert _service(account) == win32service.SERVICE_RUNNING
        saved = json.loads(trust.read_text(encoding='utf-8'))
        account_sid = saved['broker_sid']
        assert saved == {'version': 1, 'broker_sid': account_sid, 'pipe': '\\\\.\\pipe\\' + account,
                         'unlock_origin': origin}
        assert result['status']['broker_own_account'] is True and result['status']['locked'] is True
        # The broker account reads the sink configuration that administrators change.
        assert _entries(copy) == ('S-1-5-32-544', {'S-1-5-18', 'S-1-5-32-544', account_sid}), _sddl(copy)
        # The access entries of the broker account; the user's earlier backup too.
        for path in paths:
            assert account_sid in _entries(path)[1], path
        assert account_sid in _sddl(profile) and _sddl(local) == above[local]
        # The desktop user's CLI follows the trust file; the page opens through the relay.
        def unlock():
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
        unlock()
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
        # The desktop user's sink helper lets the broker account in (trust file); the broker delivers through it.
        caps = _status()
        assert caps['windows_secret_sink_pipe'] is True and caps['secret_sinks'] == ['ci-env'], caps.get('secret_sinks')
        helper = subprocess.Popen([sys.executable, '-m', 'akdbx.windows_sinks', str(sinks)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        _wait_for_pipe(sink_pipe, helper)
        found = _cli('search', 'sink.example.test')['entries']
        assert [item['username'] for item in found] == ['synthetic-sink']
        delivered = _cli('deliver-secret', '--sink', 'ci-env', '--field', 'client_secret', found[0]['handle'])
        assert delivered == {'ok': True, 'state': 'delivered', 'sink': 'ci-env', 'field': 'client_secret',
                             'restarted': None}, delivered
        assert security.read_private(service / 'app.env')[0] == f'CLIENT_SECRET={SINK_SECRET}\n'.encode()
        helper.terminate()
        helper.wait(30)
        helper = None
        _mark(started, 'delivered to the secret sink')
        # The desktop user's CLI connects to its Chrome, checks it, and lends the connection to the broker account,
        # which pins and fills over it.
        with chromium_lab(lab, *_certificate(tmp_path)) as chrome:
            caps = _status()
            assert caps['cdp_handoff_protocol'] == 1 and caps['default_fill_route'] == 'cdp'
            assert caps['password_browser_configured'] is True and 'cdp' in caps['fill_routes']
            url = ORIGIN + '/login'
            listing = _cli('list-password-frames', '--top-url', url)
            assert listing['page_id'] == chrome.page_id and listing['main_frame_id'] == chrome.main_frame
            chrome.evaluate("document.getElementById('password').focus()")
            chrome.wait("document.hasFocus() && document.activeElement.id === 'password'")
            pin = _cli('pin-password-target', '--page-id', listing['page_id'], '--frame-id', listing['main_frame_id'],
                       '--top-url', url, '--selector', '#password', '--mode', 'password')
            found = _cli('search', 'signup.example.com')['entries']
            assert [item['username'] for item in found] == ['synthetic-cdp']
            filled = _cli('fill', found[0]['handle'], '--mode', 'password', '--target', pin['target'])
            assert filled == {'ok': True, 'filled': 'password', 'target_delivery': 'chromium-password-dom-v1'}
            assert chrome.digest('password') == hashlib.sha256(CDP_PASSWORD.encode()).hexdigest()
        _mark(started, 'filled over the lent Chrome connection')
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
        # --vault-place move: the vault in place goes back first; the broker account gets its own copy in its
        # profile, and undo copies the broker's vault back.
        moved = _isolate('--vault-place', 'move')
        served = Path(moved['served_vault'])
        assert moved['vault_place'] == 'move' and served.name == vault.name and served.parent.name == 'vault'
        owner, sids = _entries(vault)
        assert owner == owners[vault] and account_sid not in sids and _acl(_sddl(vault)) == lists[vault]
        assert _entries(served) == (account_sid, {account_sid, 'S-1-5-18', 'S-1-5-32-544'}), _sddl(served)
        assert _service(account) == win32service.SERVICE_RUNNING
        unlock()
        saved_moved = _akdbx('create-group', '--name', 'isolate moved', timeout=120)
        assert saved_moved.returncode == 0, (saved_moved.stdout[-2000:], saved_moved.stderr[-2000:])
        from pykeepass import PyKeePass
        assert PyKeePass(str(vault), password=PASSWORD).find_groups(name='isolate moved', first=True) is None
        _mark(started, 'moved and saved in the copy')
        undone = _isolate('--undo')
        _mark(started, 'undo done')
        assert undone['undone'] and _service(account) is None
        assert not trust.exists() and not record.exists() and not copy.exists()
        for path in paths:
            owner, sids = _entries(path)
            assert owner == owners[path] and account_sid not in sids, (path, owner, sids)
            assert _acl(_sddl(path)) == lists[path], path
        # The broker's vault is back, with both saves; the user's earlier file is kept aside.
        returned = PyKeePass(str(vault), password=PASSWORD)
        assert returned.find_groups(name='isolate saved', first=True) is not None
        assert returned.find_groups(name='isolate moved', first=True) is not None
        assert [name for name in os.listdir(folder) if name.startswith('vault.before-akdbx-undo-')]
        for path, sddl in above.items():
            assert _acl(_sddl(path)) == _acl(sddl), path
    finally:
        _mark(started, 'clean-up')
        if helper is not None:
            helper.kill()
            out, err = helper.communicate(timeout=30)
            print(f'sink helper: {out[-2000:]!r} {err[-2000:]!r}', file=sys.stderr)
        try:
            if not answers_saved:
                pass  # nothing was read, so nothing was changed
            elif answers_before is None:
                answers.unlink(missing_ok=True)
            else:
                security.replace_private(answers, answers_before)
        except Exception as exc:  # the other clean-up steps still run
            print(f'could not put back {answers}: {exc!r}', file=sys.stderr)
        shutil.rmtree(lab, ignore_errors=True)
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
