"""A real broker in its own Windows account (serve --client-sid), with a third account.

This test creates local accounts and writes this machine's trust file under
Program Files, so it runs only in GitHub Actions with AKDBX_TEST_WINDOWS_ISOLATED=1.
The runner's account is the desktop user. The broker account makes its own vault
and TLS files, then serves that user; the third account gets nothing. Another
broker account saves a vault that stays in the desktop user's folder.
"""
import contextlib
import ctypes
from ctypes import wintypes as W
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import uuid
from urllib.parse import urlencode, urlsplit

import pytest

if (sys.platform != 'win32' or os.environ.get('AKDBX_TEST_WINDOWS_ISOLATED') != '1'
        or os.environ.get('GITHUB_ACTIONS') != 'true'):
    pytest.skip('creates Windows accounts: GitHub Actions with AKDBX_TEST_WINDOWS_ISOLATED=1 only',
                allow_module_level=True)

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32net
import win32netcon
import win32pipe
import win32process
import win32security
import win32service
import win32ts

import akdbx
from akdbx import cli, client_trust, extension_host, windows_rpc as rpc, windows_security as security
from akdbx.protocol import receive_message, send_message

CLI = [sys.executable, '-m', 'akdbx.cli']
ADMINISTRATORS = win32security.ConvertStringSidToSid('S-1-5-32-544')
# Run as the broker account: make a vault and TLS files that only it can read, then serve.
LAUNCH = r'''
import io, ipaddress, json, os, sys, traceback, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

shared, pipe, origin, client = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
log = open(shared / 'broker.log', 'w', buffering=1, encoding='utf-8')
sys.stdout = sys.stderr = log
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from pykeepass import create_database
    from akdbx import cli, windows_security as security

    base = Path(os.environ['LOCALAPPDATA']) / ('akdbx-isolated-' + uuid.uuid4().hex)
    security.ensure_private_directory(base)
    vault = create_database(io.BytesIO(), password='synthetic master')
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Synthetic', 'synthetic-user', 'synthetic password', url='https://example.test')
    buffer = io.BytesIO()
    vault.save(buffer)
    security.write_new(base / 'vault.kdbx', buffer.getvalue())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
                           critical=False).sign(key, hashes.SHA256()))
    security.write_new(base / 'cert.pem', cert.public_bytes(serialization.Encoding.PEM))
    security.write_new(base / 'key.pem', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
    print('broker account', security.current_identity()[0])
    print('vault', base / 'vault.kdbx')
    if pipe == 'prepare':
        # A Windows service runs the broker with these files (test_a_windows_service_runs_the_broker...).
        (shared / 'prepared.json').write_text(json.dumps({'base': str(base)}), encoding='utf-8')
    else:
        print('exit', cli.main(['--socket', pipe, '--unlock-origin', origin, 'serve', str(base / 'vault.kdbx'),
                                '--tls-cert', str(base / 'cert.pem'), '--tls-key', str(base / 'key.pem'),
                                '--client-sid', client]))
except BaseException:
    traceback.print_exc()
    raise
'''
# Run as a broker account: open the vault in the desktop user's folder and save it once, or (status:ID)
# read the record of a merge as merge-status does.
SAVE = r'''
import sys, traceback
from pathlib import Path
from types import SimpleNamespace
result, vault, client, title = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
try:
    from akdbx import runtime
    from akdbx.windows_merge import WindowsMergeManager
    from akdbx.windows_store import WindowsVaultStore
    if client != 'none':
        runtime.set_client_sid(client)
    store = WindowsVaultStore(vault)
    stage = 'status' if title.startswith('status:') else 'open'
    try:
        if stage == 'status':
            merges = WindowsMergeManager(SimpleNamespace(vault=None))
            merges.database = vault
            state = merges.status(title[len('status:'):])['state']
        else:
            opened = store.open('synthetic master')
            stage = 'commit'
            store.commit(opened, lambda c: c.add_entry(c.root_group, title, 'synthetic', 'synthetic-value'))
    except Exception as exc:
        outcome = 'REFUSED %s %s: %s' % (stage, type(exc).__name__, exc)
    else:
        outcome = 'STATUS ' + state if stage == 'status' else 'SAVED'
except BaseException:
    outcome = 'ERROR ' + traceback.format_exc()
result.write_text(outcome, encoding='utf-8')
'''
# Run as the third account: open each broker pipe as a client would.
PROBE = r'''
import sys, pywintypes, win32con, win32file
result, pipes = sys.argv[1], sys.argv[2:]
outcomes = []
for pipe in pipes:
    try:
        win32file.CreateFile(pipe, win32con.GENERIC_READ | 0x2, 0, None, win32con.OPEN_EXISTING, 0, None).Close()
        outcomes.append('opened')
    except pywintypes.error as exc:
        outcomes.append('denied %d' % exc.winerror)
with open(result, 'w') as stream:
    stream.write(','.join(outcomes))
'''


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [('cb', W.DWORD), ('lpReserved', W.LPWSTR), ('lpDesktop', W.LPWSTR), ('lpTitle', W.LPWSTR),
                ('dwX', W.DWORD), ('dwY', W.DWORD), ('dwXSize', W.DWORD), ('dwYSize', W.DWORD),
                ('dwXCountChars', W.DWORD), ('dwYCountChars', W.DWORD), ('dwFillAttribute', W.DWORD),
                ('dwFlags', W.DWORD), ('wShowWindow', W.WORD), ('cbReserved2', W.WORD),
                ('lpReserved2', ctypes.c_void_p), ('hStdInput', W.HANDLE), ('hStdOutput', W.HANDLE),
                ('hStdError', W.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', W.HANDLE), ('hThread', W.HANDLE), ('dwProcessId', W.DWORD), ('dwThreadId', W.DWORD)]


def _attributes(sddl):
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
    attributes.bInheritHandle = False
    return attributes


def _add_user(name):
    password = 'Aa1!' + secrets.token_urlsafe(24)
    win32net.NetUserAdd(None, 1, {'name': name, 'password': password, 'priv': win32netcon.USER_PRIV_USER,
                                  'home_dir': None, 'comment': None, 'script_path': None,
                                  'flags': win32netcon.UF_SCRIPT | win32netcon.UF_DONT_EXPIRE_PASSWD})
    users = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid('S-1-5-32-545'))[0]
    try:
        win32net.NetLocalGroupAddMembers(None, users, 3, [{'domainandname': name}])
    except pywintypes.error as exc:
        if exc.winerror != 1378:  # ERROR_MEMBER_IN_ALIAS
            raise
    sid = win32security.ConvertSidToStringSid(win32security.LookupAccountName(None, name)[0])
    return SimpleNamespace(name=name, password=password, sid=sid)


def _run_as(account, arguments, folder):
    """Start a process as ``account`` (CreateProcessWithLogonW with its profile); return its handle."""
    function = ctypes.WinDLL('advapi32', use_last_error=True).CreateProcessWithLogonW
    function.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.DWORD, W.LPCWSTR, W.LPWSTR, W.DWORD, ctypes.c_void_p,
                         W.LPCWSTR, ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
    function.restype = W.BOOL
    startup = STARTUPINFOW(cb=ctypes.sizeof(STARTUPINFOW), dwFlags=1, wShowWindow=0)  # hidden
    info = PROCESS_INFORMATION()
    command = ctypes.create_unicode_buffer(subprocess.list2cmdline(arguments))
    if not function(account.name, '.', account.password, 1, None, command, 0x10, None, str(folder),
                    ctypes.byref(startup), ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    win32api.CloseHandle(info.hThread)
    return pywintypes.HANDLE(info.hProcess)


@contextlib.contextmanager
def _without_administrator_rights():
    """Act, on this thread, with the token that User Account Control gives a program of this user: the
    Administrators group only denies, no privilege but traverse checking, medium integrity."""
    own = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_DUPLICATE | win32con.TOKEN_QUERY
                                         | win32con.TOKEN_ADJUST_DEFAULT | win32con.TOKEN_IMPERSONATE)
    try:
        # The new token has the access rights of this handle.
        token = win32security.CreateRestrictedToken(own, win32security.DISABLE_MAX_PRIVILEGE, [(ADMINISTRATORS, 0)],
                                                    None, None)
    finally:
        own.Close()
    try:
        medium = win32security.ConvertStringSidToSid('S-1-16-8192')
        win32security.SetTokenInformation(token, win32security.TokenIntegrityLevel, (medium, 0x20))  # SE_GROUP_INTEGRITY
        win32security.ImpersonateLoggedOnUser(token)
        try:
            yield
        finally:
            win32security.RevertToSelf()
    finally:
        token.Close()


def _write_machine_file(path, data):
    """Write ``path`` as an administrator would: Administrators own it and the folders it needs."""
    sddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
    created = []
    for folder in reversed(path.parents):
        if not folder.exists():
            win32file.CreateDirectory(str(folder), _attributes(sddl))
            created.append(folder)
    handle = win32file.CreateFile(str(path), win32con.GENERIC_WRITE, 0, _attributes(sddl), win32con.CREATE_NEW, 0, None)
    try:
        win32file.WriteFile(handle, data)
    finally:
        handle.Close()
    return created


def _status():
    return subprocess.run([*CLI, 'status'], capture_output=True, text=True, timeout=30)


def _stop(process):
    if win32event.WaitForSingleObject(process, 0) != win32event.WAIT_OBJECT_0:
        win32api.TerminateProcess(process, 1)
        win32event.WaitForSingleObject(process, 10000)


@pytest.fixture(scope='module')
def isolated():
    tag = uuid.uuid4().hex[:6]
    shared = Path(os.environ['SystemDrive'] + '\\') / ('akdbx-isolation-' + tag)
    # The broker and the third account write their logs and results here.
    win32file.CreateDirectory(str(shared), _attributes('D:P(A;OICI;FA;;;WD)'))
    # Both accounts run this checkout's akdbx.
    subprocess.run(['icacls', str(Path(akdbx.__file__).parents[1]), '/grant', '*S-1-5-32-545:(OI)(CI)RX', '/T', '/Q'],
                   check=True, capture_output=True)
    broker, other = _add_user('akdbxb' + tag), _add_user('akdbxo' + tag)
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    origin, pipe = f'https://127.0.0.1:{port}', rpc.PREFIX + 'akdbx-isolated-' + tag
    trust = client_trust.windows_path()
    created = _write_machine_file(trust, json.dumps({'version': 1, 'broker_sid': broker.sid, 'pipe': pipe,
                                                     'unlock_origin': origin}).encode())
    (shared / 'launch.py').write_text(LAUNCH, encoding='utf-8')
    (shared / 'probe.py').write_text(PROBE, encoding='utf-8')
    process = _run_as(broker, [sys.executable, str(shared / 'launch.py'), str(shared), pipe, origin,
                               security.current_identity()[0]], shared)

    def log():
        try:
            return (shared / 'broker.log').read_text(encoding='utf-8', errors='replace')
        except OSError:
            return '(no broker log)'
    try:
        deadline = time.monotonic() + 90
        while True:
            status = _status()
            if status.returncode == 0:
                break
            assert win32event.WaitForSingleObject(process, 0) != win32event.WAIT_OBJECT_0, \
                'the broker exited:\n' + log()
            assert time.monotonic() < deadline, f'the broker did not answer: {status.stderr}\n{log()}'
            time.sleep(0.5)
        yield SimpleNamespace(broker=broker, other=other, pipe=pipe, shared=shared, process=process, log=log,
                              status=json.loads(status.stdout))
    finally:
        _stop(process)
        trust.unlink(missing_ok=True)
        for folder in reversed(created):
            folder.rmdir()
        for account in (broker, other):
            win32net.NetUserDel(None, account.name)


def test_the_desktop_user_reaches_its_broker_in_the_broker_account(isolated):
    status = isolated.status
    assert status['ok'] is True and status['locked'] is True and status['version'] == akdbx.__version__
    assert status['broker_own_account'] is True and 'cdp_handoff_protocol' not in status
    assert status['target_fill_modes'] == [] and status['native_field_supported'] is False
    with rpc.connect(isolated.pipe, broker_sid=isolated.broker.sid) as connection:
        assert connection.peer is None
    # The broker account owns the pipe, so a check for any other owner refuses it.
    win32pipe.WaitNamedPipe(isolated.pipe, 10000)
    with pytest.raises(PermissionError):
        rpc.connect(isolated.pipe, broker_sid=isolated.other.sid)


@pytest.fixture(scope='module')
def unlocked(isolated):
    """The desktop user unlocks the broker once on its unlock page, for every case that needs it."""
    url = urlsplit(isolated.status['unlock_url'])
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # The broker's certificate is its own.
    connection = HTTPSConnection(url.hostname, url.port, context=context, timeout=10)
    try:
        connection.request('POST', url.path + '?' + url.query, urlencode({'password': 'synthetic master'}),
                           {'Content-Type': 'application/x-www-form-urlencoded',
                            'Origin': f'{url.scheme}://{url.netloc}'})
        assert connection.getresponse().status == 200
    finally:
        connection.close()
    return isolated


def test_the_desktop_user_unlocks_and_searches_without_reading_the_vault(unlocked):
    isolated = unlocked
    search = subprocess.run([*CLI, 'search', 'example.test'], capture_output=True, text=True, timeout=30)
    assert search.returncode == 0, search.stderr + isolated.log()
    assert [entry['username'] for entry in json.loads(search.stdout)['entries']] == ['synthetic-user']
    assert 'synthetic password' not in search.stdout


def test_the_desktop_user_cannot_add_a_pipe_instance_or_ask_for_generic_write(isolated):
    with pytest.raises(pywintypes.error) as refused:
        # The broker's own pipe settings (windows_rpc.new_pipe), so only the access check can refuse.
        win32pipe.CreateNamedPipe(isolated.pipe, win32pipe.PIPE_ACCESS_DUPLEX | win32con.FILE_FLAG_OVERLAPPED,
                                  win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8,
                                  18, 65540, 65540, 1000, security.private_attributes())
    assert refused.value.winerror == 5
    with pytest.raises(pywintypes.error) as denied:
        win32file.CreateFile(isolated.pipe, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                             win32con.OPEN_EXISTING, 0, None)
    assert denied.value.winerror == 5


def test_a_third_account_cannot_open_the_broker_pipes(isolated):
    result = isolated.shared / 'probe.txt'
    process = _run_as(isolated.other, [sys.executable, str(isolated.shared / 'probe.py'), str(result), isolated.pipe,
                                       isolated.pipe + rpc.CAPTURE_SUFFIX], isolated.shared)
    try:
        assert win32event.WaitForSingleObject(process, 60000) == win32event.WAIT_OBJECT_0
    finally:
        _stop(process)
        process.Close()
    assert result.read_text() == 'denied 5,denied 5'


def test_the_browser_hosts_reach_the_broker_through_the_trust_file(isolated):
    # The extension host (no --socket) and the capture host's pipe, as the desktop user.
    with extension_host.connect_broker() as connection:
        send_message(connection, {'action': 'ping'})
        assert receive_message(connection, deadline=time.monotonic() + 10)['broker_own_account'] is True
    capture = client_trust.load()['capture_socket']
    assert str(capture) == isolated.pipe + rpc.CAPTURE_SUFFIX
    with rpc.connect(capture, capture=True, broker_sid=isolated.broker.sid) as connection:
        assert connection.peer is None
    # The broker makes the next instance after it accepts a client: wait for it.
    win32pipe.WaitNamedPipe(str(capture), 10000)
    with pytest.raises(PermissionError):
        rpc.connect(capture, capture=True, broker_sid=isolated.other.sid)


def _vault(isolated):
    return next(line.split(' ', 1)[1] for line in isolated.log().splitlines() if line.startswith('vault '))


def test_a_desktop_user_without_administrator_rights_uses_the_broker(unlocked, capsys):
    isolated = unlocked
    # The runner is an administrator; a standard desktop account has a token like this one. Every access check
    # on this thread (trust file, pipes, broker process, vault) uses it.
    vault, broker = _vault(isolated), win32process.GetProcessId(isolated.process)
    with _without_administrator_rights():
        token = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32con.TOKEN_QUERY, True)
        try:
            privileges = [win32security.LookupPrivilegeName(None, luid)
                          for luid, _ in win32security.GetTokenInformation(token, win32security.TokenPrivileges)]
        finally:
            token.Close()
        administrator = win32security.CheckTokenMembership(None, ADMINISTRATORS)
        status_code, status = cli.main(['status']), capsys.readouterr()
        search_code, search = cli.main(['search', 'example.test']), capsys.readouterr()
        with extension_host.connect_broker() as connection:
            send_message(connection, {'action': 'ping'})
            host = receive_message(connection, deadline=time.monotonic() + 10)
        capture = client_trust.load()['capture_socket']
        win32pipe.WaitNamedPipe(str(capture), 10000)
        with rpc.connect(capture, capture=True, broker_sid=client_trust.windows_broker_sid()) as connection:
            assert connection.peer is None
        with pytest.raises(pywintypes.error) as memory:
            win32api.OpenProcess(0x0010, False, broker)  # PROCESS_VM_READ
        with pytest.raises(pywintypes.error) as read:
            win32file.CreateFile(vault, win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                 win32con.OPEN_EXISTING, 0, None)
    assert administrator is False and privileges == ['SeChangeNotifyPrivilege']
    assert status_code == 0 and json.loads(status.out)['broker_own_account'] is True, status.err
    assert search_code == 0, search.err
    assert [entry['username'] for entry in json.loads(search.out)['entries']] == ['synthetic-user']
    assert host['broker_own_account'] is True
    assert memory.value.winerror == 5 and read.value.winerror == 5


def _drop_privileges():
    """Act as a desktop user without administrator privileges: disable the ones that pass access checks."""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                           win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
    try:
        changes = []
        for name in ('SeDebugPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege'):
            changes.append((win32security.LookupPrivilegeValue(None, name), 0))
        win32security.AdjustTokenPrivileges(token, False, changes)
    finally:
        token.Close()


def test_the_desktop_user_cannot_read_the_broker_memory_or_vault(isolated):
    _drop_privileges()
    with pytest.raises(pywintypes.error) as denied:
        win32api.OpenProcess(0x0010, False, win32process.GetProcessId(isolated.process))  # PROCESS_VM_READ
    assert denied.value.winerror == 5
    with pytest.raises(pywintypes.error) as denied:
        win32file.CreateFile(_vault(isolated), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                             win32con.OPEN_EXISTING, 0, None)
    assert denied.value.winerror == 5


def test_a_pipe_left_by_a_program_of_the_desktop_user_is_refused(isolated):
    # Last: it stops the broker. A program of the desktop user then takes the free pipe name.
    _stop(isolated.process)
    squatter = win32pipe.CreateNamedPipe(isolated.pipe, win32pipe.PIPE_ACCESS_DUPLEX,
                                         win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_WAIT, 1, 65536, 65536, 1000,
                                         security.private_attributes())
    events = []

    def listen():
        try:
            win32pipe.ConnectNamedPipe(squatter, None)
        except pywintypes.error as exc:
            if exc.winerror == 232:  # ERROR_NO_DATA: the client came and closed before this call.
                events.append('connected and closed')
                return
            if exc.winerror != 535:  # ERROR_PIPE_CONNECTED: the client came before this call.
                events.append(f'connect error {exc.winerror}')
                return
        events.append('connected')
        try:
            events.append(win32file.ReadFile(squatter, 4096)[1])
        except pywintypes.error as exc:
            events.append(f'read error {exc.winerror}')
    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    try:
        status = _status()
        thread.join(10)
        assert not thread.is_alive()
        # The CLI opened the fake pipe, refused its owner, and closed it without a byte.
        assert 'the broker pipe does not belong to the broker account' in status.stderr, status.stderr
        assert status.returncode == 2 and status.stdout == ''
        assert events in (['connected', 'read error 109'], ['connected', b''], ['connected and closed']), events
    finally:
        squatter.Close()


# A vault that stays in the desktop user's folder (0.80.0) ------------------------------------------


def _quick_vault_bytes(title, password):
    from pykeepass import create_database
    import io
    vault = create_database(io.BytesIO(), password=password)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, title, 'synthetic', 'synthetic-editor')
    buffer = io.BytesIO()
    vault.save(buffer)
    return buffer.getvalue()


def _dacl(path):
    descriptor = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    dacl = descriptor.GetSecurityDescriptorDacl()
    entries = {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1]
               for i in range(dacl.GetAceCount())}
    return entries, win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())


def _remove_tree(path):
    """Remove a folder that holds files of a deleted broker account: take them back first."""
    subprocess.run(['takeown', '/F', str(path), '/R', '/D', 'Y'], capture_output=True)
    subprocess.run(['icacls', str(path), '/grant', '*S-1-5-32-544:F', '/T', '/C', '/Q'], capture_output=True)
    shutil.rmtree(path, ignore_errors=True)


def test_a_broker_account_saves_the_vault_in_the_desktop_users_folder():
    from pykeepass import PyKeePass
    from akdbx.windows_store import WindowsVaultStore
    tag, own = uuid.uuid4().hex[:6], security.current_identity()[0]
    drive = Path(os.environ['SystemDrive'] + '\\')
    shared, home = drive / ('akdbx-keep-run-' + tag), drive / ('akdbx-keep-' + tag)
    snapshots = drive / ('akdbx-keep-snapshots-' + tag)
    folder = home / 'Sync'
    vault = folder / 'vault.kdbx'
    win32file.CreateDirectory(str(shared), _attributes('D:P(A;OICI;FA;;;WD)'))
    (shared / 'save.py').write_text(SAVE, encoding='utf-8')
    subprocess.run(['icacls', str(Path(akdbx.__file__).parents[1]), '/grant', '*S-1-5-32-545:(OI)(CI)RX', '/T', '/Q'],
                   check=True, capture_output=True)
    broker = _add_user('akdbxk' + tag)
    try:
        # The desktop user's folders, owned by that user, with the entries of a profile folder.
        win32file.CreateDirectory(str(home), _attributes(f'O:{own}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{own})'))
        win32file.CreateDirectory(str(folder), _attributes(f'O:{own}'))
        handle = win32file.CreateFile(str(vault), win32con.GENERIC_WRITE, 0, _attributes(f'O:{own}'),
                                      win32con.CREATE_NEW, 0, None)
        try:
            win32file.WriteFile(handle, _quick_vault_bytes('Saved by the editor', 'synthetic master'))
        finally:
            handle.Close()
        # The desktop user's own broker saved this vault before: its lock, backup and save record exist,
        # private to that user. It also bound a snapshot folder for admission recovery.
        store = WindowsVaultStore(vault)
        store.commit(store.open('synthetic master'),
                     lambda c: c.add_entry(c.root_group, 'Saved by the desktop user', 'synthetic', 'synthetic-old'))
        security.ensure_private_directory(snapshots)
        store.snapshot_directory(str(snapshots))
        assert (folder / '.vault.kdbx.akdbx-admission.json').exists() and (folder / '.vault.kdbx.akdbx.lock').exists()
        # The docs steps (docs/windows.md, "The vault can stay in your folder"), for this home folder.
        name = broker.name
        for arguments in ([home, '/grant', f'{name}:(RX)'], [folder, '/grant', f'{name}:(OI)(CI)M'],
                          [vault, '/grant', f'{name}:M']):
            subprocess.run(['icacls', *map(str, arguments)], check=True, capture_output=True)
        subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command',
                        f"Get-ChildItem -Force '{folder}' -Filter '.vault.kdbx.akdbx*' | "
                        f"ForEach-Object {{ icacls $_.FullName /grant '{name}:F' /T; if ($LASTEXITCODE) {{ exit 1 }} }}"],
                       check=True, capture_output=True)

        def save(client, title='Saved by the broker'):
            result = shared / ('save-' + uuid.uuid4().hex[:6] + '.txt')
            process = _run_as(broker, [sys.executable, str(shared / 'save.py'), str(result), str(vault), client, title],
                              shared)
            try:
                assert win32event.WaitForSingleObject(process, 300000) == win32event.WAIT_OBJECT_0, 'no save result'
            finally:
                _stop(process)
                process.Close()
            return result.read_text(encoding='utf-8') if result.exists() else '(no result)'

        # Without --client-sid the broker account refuses a vault in a folder of another user, as before.
        outcome = save('none')
        assert outcome.startswith('REFUSED open PermissionError'), outcome
        # The bound snapshot folder is still closed to the broker account: it opens the vault and refuses saves.
        outcome = save(own)
        assert outcome.startswith('REFUSED commit SaveError'), outcome
        subprocess.run(['icacls', str(snapshots), '/grant', f'{name}:F', '/T'], check=True, capture_output=True)
        outcome = save(own)
        assert outcome == 'SAVED', outcome
        # The broker account owns the saved vault, and the desktop user has full control of it.
        entries, owner = _dacl(vault)
        assert owner == broker.sid and entries.get(own) == 0x1F01FF, (owner, entries)
        with _without_administrator_rights():
            win32file.CreateFile(str(vault), win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                 win32con.OPEN_EXISTING, 0, None).Close()
            reopened = PyKeePass(str(vault), password='synthetic master')
        assert reopened.find_entries(title='Saved by the broker', first=True).password == 'synthetic-value'
        assert reopened.find_entries(title='Saved by the desktop user', first=True).password == 'synthetic-old'
        # An editor saves a new file in the vault folder and renames it over the vault. The folder's inherited
        # entry gives the broker account access to that file, so the broker saves the vault again.
        reopened.add_entry(reopened.root_group, 'Saved by a second editor', 'synthetic', 'synthetic-second')
        staged = folder / 'vault.kdbx.editor-tmp'
        reopened.save(str(staged))
        os.replace(staged, vault)
        assert broker.sid in _dacl(vault)[0]
        outcome = save(own, 'Saved by the broker again')
        assert outcome == 'SAVED', outcome
        final = PyKeePass(str(vault), password='synthetic master')
        assert final.find_entries(title='Saved by a second editor', first=True).password == 'synthetic-second'
        assert final.find_entries(title='Saved by the broker again', first=True) is not None
        # A program of the desktop user writes a merge record that claims success: merge-status refuses it.
        operation = uuid.uuid4().hex
        planted = folder / f'.vault.kdbx.akdbx-merge-{operation}'
        planted.mkdir()
        (planted / 'receipt.json').write_text(json.dumps({'operation_id': operation, 'state': 'saved', 'ok': True}))
        outcome = save(own, 'status:' + operation)
        assert outcome == ('REFUSED status ForeignReceipt: merge receipt not written by this broker account; '
                           'do not infer success'), outcome
    finally:
        win32net.NetUserDel(None, broker.name)
        for path in (home, snapshots, shared):
            _remove_tree(path)


# A broker in a Windows service (0.81.0) -------------------------------------------------------------
# Last in this file: it locks the runner's desktop session.


def _service_logon_right(sid, grant):
    policy = win32security.LsaOpenPolicy(None, win32security.POLICY_ALL_ACCESS)
    try:
        if grant:
            win32security.LsaAddAccountRights(policy, win32security.ConvertStringSidToSid(sid), ['SeServiceLogonRight'])
        else:
            win32security.LsaRemoveAccountRights(policy, win32security.ConvertStringSidToSid(sid), True, [])
    finally:
        win32security.LsaClose(policy)


def _ping(pipe, broker_sid):
    win32pipe.WaitNamedPipe(pipe, 10000)
    with rpc.connect(pipe, broker_sid=broker_sid) as connection:
        send_message(connection, {'action': 'ping'})
        return receive_message(connection, deadline=time.monotonic() + 10)


def _service_state(service):
    return win32service.QueryServiceStatus(service)[1]


def _read_with_backup_privilege(path):
    """Read a file private to another account, as an administrator can with the backup privilege."""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                           win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
    try:
        backup = win32security.LookupPrivilegeValue(None, win32security.SE_BACKUP_NAME)
        previous = win32security.AdjustTokenPrivileges(token, False, [(backup, win32security.SE_PRIVILEGE_ENABLED)])
        try:
            handle = win32file.CreateFile(str(path), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                          win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
        finally:
            # The rest of this test process keeps the privileges it had (previous lists only changed ones).
            if previous:
                win32security.AdjustTokenPrivileges(token, False, previous)
    finally:
        token.Close()
    try:
        return win32file.ReadFile(handle, 1 << 20)[1].decode('utf-8', 'replace')
    finally:
        handle.Close()


def test_a_windows_service_runs_the_broker_and_locks_with_the_desktop_session():
    tag, own = uuid.uuid4().hex[:6], security.current_identity()[0]
    shared = Path(os.environ['SystemDrive'] + '\\') / ('akdbx-service-' + tag)
    win32file.CreateDirectory(str(shared), _attributes('D:P(A;OICI;FA;;;WD)'))
    (shared / 'launch.py').write_text(LAUNCH, encoding='utf-8')
    subprocess.run(['icacls', str(Path(akdbx.__file__).parents[1]), '/grant', '*S-1-5-32-545:(OI)(CI)RX', '/T', '/Q'],
                   check=True, capture_output=True)
    broker = _add_user('akdbxs' + tag)
    name, pipe = 'akdbx-test-' + tag, rpc.PREFIX + 'akdbx-service-' + tag
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        origin = f'https://127.0.0.1:{reservation.getsockname()[1]}'
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
    service = None
    try:
        # The broker account makes its vault and TLS files in its own folder.
        process = _run_as(broker, [sys.executable, str(shared / 'launch.py'), str(shared), 'prepare', origin, own],
                          shared)
        try:
            assert win32event.WaitForSingleObject(process, 120000) == win32event.WAIT_OBJECT_0, 'no prepared files'
        finally:
            _stop(process)
            process.Close()
        base = Path(json.loads((shared / 'prepared.json').read_text(encoding='utf-8'))['base'])
        _service_logon_right(broker.sid, True)
        command = subprocess.list2cmdline([
            sys.executable, '-E', '-P', '-m', 'akdbx.windows_service', '--socket', pipe, '--unlock-origin', origin,
            'serve', str(base / 'vault.kdbx'), '--tls-cert', str(base / 'cert.pem'), '--tls-key', str(base / 'key.pem'),
            '--client-sid', own])
        service = win32service.CreateService(
            manager, name, name, win32service.SERVICE_ALL_ACCESS, win32service.SERVICE_WIN32_OWN_PROCESS,
            win32service.SERVICE_DEMAND_START, win32service.SERVICE_ERROR_NORMAL, command, None, 0, None,
            '.\\' + broker.name, broker.password)
        win32service.StartService(service, None)
        deadline = time.monotonic() + 90
        while True:
            state = _service_state(service)
            assert state != win32service.SERVICE_STOPPED, f'the service stopped: {win32service.QueryServiceStatus(service)}'
            if state == win32service.SERVICE_RUNNING:
                try:
                    status = _ping(pipe, broker.sid)
                    # The lock watch starts beside the pipe: wait until it listens.
                    if status['lock_event_sources'].get('windows_service') != 'starting':
                        break
                except (OSError, pywintypes.error):
                    pass
            assert time.monotonic() < deadline, 'the service did not answer'
            time.sleep(0.5)
        # The pipe belongs to the broker account; the service has no window helper.
        assert status['broker_own_account'] is True and status['locked'] is True
        assert status['lock_event_sources'] == {'windows_service': 'listening'}, status['lock_event_sources']
        url = urlsplit(status['unlock_url'])
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # The broker's certificate is its own.
        connection = HTTPSConnection(url.hostname, url.port, context=context, timeout=10)
        try:
            connection.request('POST', url.path + '?' + url.query, urlencode({'password': 'synthetic master'}),
                               {'Content-Type': 'application/x-www-form-urlencoded',
                                'Origin': f'{url.scheme}://{url.netloc}'})
            assert connection.getresponse().status == 200
        finally:
            connection.close()
        assert _ping(pipe, broker.sid)['locked'] is False
        # The runner's session is the desktop user's: when it locks, Windows tells the service, and the
        # broker locks the vault.
        session = win32ts.ProcessIdToSessionId(os.getpid())
        assert session != 0, 'the runner has no desktop session to lock'
        assert ctypes.windll.user32.LockWorkStation(), ctypes.WinError()
        deadline = time.monotonic() + 30
        while _ping(pipe, broker.sid)['locked'] is not True:
            assert time.monotonic() < deadline, 'the broker did not lock with the session'
            time.sleep(0.5)
        # A stop of the service ends the broker and its pipes.
        pipes = (pipe, pipe + rpc.CAPTURE_SUFFIX)
        for name in pipes:
            win32pipe.WaitNamedPipe(name, 10000)
        win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
        deadline = time.monotonic() + 60
        while _service_state(service) != win32service.SERVICE_STOPPED:
            assert time.monotonic() < deadline, 'the service did not stop'
            time.sleep(0.5)
        assert win32service.QueryServiceStatus(service)[3] == 0  # dwWin32ExitCode
        for name in pipes:
            with pytest.raises(pywintypes.error) as gone:
                win32pipe.WaitNamedPipe(name, 1000)
            assert gone.value.winerror == 2, (name, gone.value)  # ERROR_FILE_NOT_FOUND, not a busy pipe
        # The service log tells how to get the link and never holds it. (Its text stays out of the report.)
        log = _read_with_backup_privilege(base.parent / 'akdbx' / 'service.log')
        names_status = ("Vault locked. Run 'akdbx status' to get the private unlock link." in log
                        and 'akdbx service: the broker is ready; Stop-Service ends it.' in log
                        and 'Ctrl-C' not in log)
        holds_link = url.query in log or status['unlock_url'] in log
        assert names_status, 'the service log does not name akdbx status'
        assert not holds_link, 'the service log holds the unlock link'
    finally:
        if service is not None:
            if _service_state(service) != win32service.SERVICE_STOPPED:
                with contextlib.suppress(pywintypes.error):
                    win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
            win32service.DeleteService(service)
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)
        with contextlib.suppress(pywintypes.error):
            _service_logon_right(broker.sid, False)
        win32net.NetUserDel(None, broker.name)
        _remove_tree(shared)
