"""A real broker in its own Windows account (serve --client-sid), with a third account.

This test creates two local accounts and writes this machine's trust file under
Program Files, so it runs only in GitHub Actions with AKDBX_TEST_WINDOWS_ISOLATED=1.
The runner's account is the desktop user. The broker account makes its own vault
and TLS files, then serves that user; the third account gets nothing.
"""
import ctypes
from ctypes import wintypes as W
from http.client import HTTPSConnection
import json
import os
from pathlib import Path
import secrets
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

import akdbx
from akdbx import client_trust, extension_host, windows_rpc as rpc, windows_security as security
from akdbx.protocol import receive_message, send_message

CLI = [sys.executable, '-m', 'akdbx.cli']
# Run as the broker account: make a vault and TLS files that only it can read, then serve.
LAUNCH = r'''
import io, ipaddress, os, sys, traceback, uuid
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
    print('exit', cli.main(['--socket', pipe, '--unlock-origin', origin, 'serve', str(base / 'vault.kdbx'),
                            '--tls-cert', str(base / 'cert.pem'), '--tls-key', str(base / 'key.pem'),
                            '--client-sid', client]))
except BaseException:
    traceback.print_exc()
    raise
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
# Run as the desktop user without administrator rights: the client checks of a standard account.
CLIENT = r'''
import ctypes, json, subprocess, sys, time, traceback
result, broker_pid, vault = sys.argv[1], int(sys.argv[2]), sys.argv[3]
outcome = {}
try:
    import pywintypes, win32api, win32con, win32file, win32pipe, win32security
    from akdbx import client_trust, extension_host, windows_rpc as rpc
    from akdbx.protocol import receive_message, send_message
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    outcome['admin'] = bool(ctypes.windll.shell32.IsUserAnAdmin())
    outcome['privileges'] = [win32security.LookupPrivilegeName(None, luid)
                             for luid, _ in win32security.GetTokenInformation(token, win32security.TokenPrivileges)]
    for name, arguments in (('status', ['status']), ('search', ['search', 'example.test'])):
        done = subprocess.run([sys.executable, '-m', 'akdbx.cli', *arguments], capture_output=True, text=True,
                              timeout=30)
        outcome[name] = [done.returncode, done.stdout, done.stderr]
    with extension_host.connect_broker() as connection:
        send_message(connection, {'action': 'ping'})
        outcome['host'] = receive_message(connection, deadline=time.monotonic() + 10)['broker_own_account']
    capture = client_trust.load()['capture_socket']
    win32pipe.WaitNamedPipe(str(capture), 10000)
    with rpc.connect(capture, capture=True, broker_sid=client_trust.windows_broker_sid()):
        outcome['capture'] = 'owner checked'
    try:
        win32api.OpenProcess(0x0010, False, broker_pid).Close()  # PROCESS_VM_READ
        outcome['memory'] = 'opened'
    except pywintypes.error as exc:
        outcome['memory'] = 'denied %d' % exc.winerror
    try:
        win32file.CreateFile(vault, win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None, win32con.OPEN_EXISTING, 0,
                             None).Close()
        outcome['vault'] = 'opened'
    except pywintypes.error as exc:
        outcome['vault'] = 'denied %d' % exc.winerror
except BaseException:
    outcome['error'] = traceback.format_exc()
with open(result, 'w', encoding='utf-8') as stream:
    json.dump(outcome, stream)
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


def _run_restricted(arguments, folder):
    """Start a process as this user with the token that User Account Control gives a program: the
    Administrators group only denies, no privilege but traverse checking, medium integrity."""
    own = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_DUPLICATE | win32con.TOKEN_QUERY
                                         | win32con.TOKEN_ASSIGN_PRIMARY | win32con.TOKEN_ADJUST_DEFAULT)
    try:
        administrators = win32security.ConvertStringSidToSid('S-1-5-32-544')
        token = win32security.CreateRestrictedToken(own, win32security.DISABLE_MAX_PRIVILEGE, [(administrators, 0)],
                                                    None, None)
    finally:
        own.Close()
    try:
        medium = win32security.ConvertStringSidToSid('S-1-16-8192')
        win32security.SetTokenInformation(token, win32security.TokenIntegrityLevel, (medium, 0x20))  # SE_GROUP_INTEGRITY
        process, thread, _, _ = win32process.CreateProcessAsUser(
            token, None, subprocess.list2cmdline(arguments), None, None, False, win32con.CREATE_NO_WINDOW, None,
            str(folder), win32process.STARTUPINFO())
    finally:
        token.Close()
    thread.Close()
    return process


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


def test_the_desktop_user_unlocks_and_searches_without_reading_the_vault(isolated):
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


def test_a_desktop_user_without_administrator_rights_uses_the_broker(isolated):
    # The runner is an administrator; a standard desktop account has a token like this one.
    result = isolated.shared / 'client.json'
    (isolated.shared / 'client.py').write_text(CLIENT, encoding='utf-8')
    process = _run_restricted([sys.executable, str(isolated.shared / 'client.py'), str(result),
                               str(win32process.GetProcessId(isolated.process)), _vault(isolated)], isolated.shared)
    try:
        assert win32event.WaitForSingleObject(process, 120000) == win32event.WAIT_OBJECT_0
    finally:
        _stop(process)
        process.Close()
    outcome = json.loads(result.read_text(encoding='utf-8'))
    assert 'error' not in outcome, outcome['error'] + isolated.log()
    assert outcome['admin'] is False and outcome['privileges'] == ['SeChangeNotifyPrivilege']
    assert outcome['status'][0] == 0 and json.loads(outcome['status'][1])['broker_own_account'] is True, outcome
    assert outcome['search'][0] == 0, outcome['search']
    assert [entry['username'] for entry in json.loads(outcome['search'][1])['entries']] == ['synthetic-user']
    assert outcome['host'] is True and outcome['capture'] == 'owner checked'
    assert outcome['memory'] == 'denied 5' and outcome['vault'] == 'denied 5'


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
        win32file.CreateFile(_vault(isolated), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None, win32con.OPEN_EXISTING, 0,
                             None)
    assert denied.value.winerror == 5


def test_a_pipe_left_by_a_program_of_the_desktop_user_is_refused(isolated):
    # Last: it stops the broker. A program of the desktop user then takes the free pipe name.
    _stop(isolated.process)
    squatter = win32pipe.CreateNamedPipe(isolated.pipe, win32pipe.PIPE_ACCESS_DUPLEX,
                                         win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_WAIT, 1, 65536, 65536, 1000,
                                         security.private_attributes())
    received = []

    def listen():
        try:
            win32pipe.ConnectNamedPipe(squatter, None)
            received.append(win32file.ReadFile(squatter, 4096)[1])
        except pywintypes.error:
            pass
    thread = threading.Thread(target=listen, daemon=True)
    thread.start()
    try:
        status = _status()
        assert status.returncode != 0 and '"ok": true' not in status.stdout
        thread.join(10)
        assert received in ([], [b''])  # The CLI sent no request to it.
    finally:
        squatter.Close()
