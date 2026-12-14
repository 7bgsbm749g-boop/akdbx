"""Linux: a broker in its own account serves one desktop user (serve --client-uid, /etc/akdbx trust file).

The end-to-end test runs a real broker as a second system account and needs
passwordless sudo (CI sets AKDBX_TEST_ISOLATED=1). The other tests run as one
user and fake the second account.
"""
import json
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

if not sys.platform.startswith('linux'):
    pytest.skip('broker in its own account is a Linux setup', allow_module_level=True)

from akdbx import broker as broker_module, cli, client_trust, runtime  # noqa: E402
from akdbx.broker import Broker, serve  # noqa: E402
from akdbx.protocol import ProtocolError, receive_message, send_message  # noqa: E402
from test_broker import RecordingTyper  # noqa: E402

OTHER = os.getuid() + 1000


@pytest.fixture
def serving_other(monkeypatch):
    """This process acts as a broker in its own account that serves OTHER."""
    monkeypatch.setattr(runtime, '_client_uid', None)
    runtime.set_client_uid(OTHER)
    yield
    runtime.set_client_uid(None)


@pytest.mark.parametrize('uid', [0, -1, os.getuid(), '1000', True])
def test_the_client_uid_must_be_another_non_root_user(uid):
    with pytest.raises(ValueError):
        runtime.set_client_uid(uid)
    assert runtime.client_uid() == os.getuid() and not runtime.serves_another_user()


def test_the_socket_folder_of_a_broker_in_its_own_account_opens_only_to_pass_through(tmp_path, serving_other):
    folder = tmp_path / 'run'
    path, fd = runtime.prepare_private_runtime_directory(folder, listeners=True)
    os.close(fd)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o711 and runtime.listener_mode() == 0o666
    # Other private folders stay private.
    path, fd = runtime.prepare_private_runtime_directory(tmp_path / 'state')
    os.close(fd)
    assert stat.S_IMODE((tmp_path / 'state').stat().st_mode) == 0o700
    # A CLI of the same account still requires 0700; only a broker in another account may use 0711.
    with pytest.raises(RuntimeError, match='0700'):
        runtime.open_private_runtime_directory(folder, owner_uid=os.getuid())


def test_without_a_client_uid_nothing_changes(tmp_path):
    folder = tmp_path / 'run'
    _, fd = runtime.prepare_private_runtime_directory(folder, listeners=True)
    os.close(fd)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700 and runtime.listener_mode() == 0o600
    assert runtime.peer_allowed(os.getuid()) and not runtime.peer_allowed(OTHER)


def _running(socket_path, broker):
    import threading
    stop = threading.Event()
    thread = threading.Thread(target=serve, args=(socket_path, broker, stop), daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while not socket_path.exists():
        assert thread.is_alive() and time.monotonic() < deadline
        time.sleep(0.01)
    return stop, thread


@pytest.mark.parametrize('peer, answered', [(OTHER, True), ('self', True), (OTHER + 1, False), (0, False)])
def test_the_socket_reads_nothing_from_a_peer_that_is_not_the_served_user(tmp_path, monkeypatch, serving_other,
                                                                        peer, answered):
    peer = os.getuid() if peer == 'self' else peer
    monkeypatch.setattr(broker_module, '_linux_peer_uid', lambda connection: peer)
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    stop, thread = _running(socket_path, Broker(SimpleNamespace(entries=[]), RecordingTyper()))
    try:
        assert stat.S_IMODE(socket_path.stat().st_mode) == 0o666
        assert stat.S_IMODE(socket_path.parent.stat().st_mode) == 0o711
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(socket_path))
            send_message(client, {'action': 'ping'})
            if answered:
                assert receive_message(client)['ok'] is True
            else:
                with pytest.raises((ProtocolError, ConnectionError, OSError)):
                    receive_message(client)
    finally:
        stop.set()
        thread.join(5)


def test_the_session_lock_follows_the_served_user(monkeypatch, serving_other):
    from akdbx import desktop_lock
    line = "/org/freedesktop/login1/session/_31: org.freedesktop.login1.Session.Lock ()"
    for owner, locks in ((OTHER, True), (os.getuid(), False)):
        monkeypatch.setattr(desktop_lock.subprocess, 'run', lambda *a, owner=owner, **k: SimpleNamespace(
            stdout=f'(<uint32 {owner}>,)'.encode()))
        assert desktop_lock._logind_lock(line) is locks


TRUST = {'broker_uid': OTHER, 'socket': Path('/run/akdbx-alice/akdbx.sock'),
         'unlock_origin': 'https://box.example.test'}


def test_the_trust_file_decides_socket_uid_and_origin_before_variables(monkeypatch):
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    monkeypatch.setenv('AKDBX_BROKER_UID', '4242')
    monkeypatch.setenv('AKDBX_UNLOCK_ORIGIN', 'https://other.example.test')
    assert cli.default_socket() == TRUST['socket'] and cli.default_broker_uid() == OTHER
    args = SimpleNamespace(command='status', unlock_origin=None)
    cli.resolve_unlock_origin(args)
    assert args.unlock_origin == 'https://box.example.test'
    # An explicit option still wins.
    args = SimpleNamespace(command='status', unlock_origin='https://explicit.example.test')
    cli.resolve_unlock_origin(args)
    assert args.unlock_origin == 'https://explicit.example.test'


def test_an_unsafe_trust_file_stops_the_cli_with_its_reason(monkeypatch, capsys):
    def refuse(uid=None):
        raise client_trust.TrustError('/etc/akdbx/client-1000.json must be a regular file of root')
    monkeypatch.setattr(client_trust, 'load', refuse)
    assert cli.main(['status']) == 2
    assert 'isolated setup: /etc/akdbx/client-1000.json' in capsys.readouterr().err


def test_a_trust_file_must_belong_to_root(tmp_path, monkeypatch):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock'}))
    with pytest.raises(client_trust.TrustError, match='root'):
        client_trust._open_root_owned(path)
    # A real root file in root's folders opens.
    os.close(client_trust._open_root_owned(Path('/etc/passwd')))


@pytest.mark.parametrize('content, error', [
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'https://b.example.test'}, None),
    ({'version': 2, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock'}, 'version'),
    ({'version': 1, 'broker_uid': 0, 'socket': '/run/a/akdbx.sock'}, 'broker_uid'),
    ({'version': 1, 'broker_uid': os.getuid(), 'socket': '/run/a/akdbx.sock'}, 'broker_uid'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': 'relative.sock'}, 'absolute'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'http://b.example'}, 'https'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'extra': 1}, 'only'),
])
def test_trust_file_contents(tmp_path, monkeypatch, content, error):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps(content))
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: path)
    monkeypatch.setattr(client_trust, '_open_root_owned', lambda p: os.open(p, os.O_RDONLY))
    if error is None:
        assert client_trust.load()['broker_uid'] == OTHER
    else:
        with pytest.raises(client_trust.TrustError, match=error):
            client_trust.load()


def test_no_trust_file_keeps_the_old_defaults(monkeypatch):
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: Path('/etc/akdbx-test-absent/client.json'))
    monkeypatch.delenv('AKDBX_BROKER_UID', raising=False)
    assert client_trust.load() is None and cli.default_broker_uid() == os.getuid()


# A real broker in a second account -------------------------------------------------------------

ACCOUNT = 'akdbx-ci'
RUN = Path('/run') / ACCOUNT


def _sudo(*argv, **kwargs):
    return subprocess.run(['sudo', '-n', *argv], check=True, capture_output=True, text=True, timeout=60, **kwargs)


@pytest.fixture
def second_account(tmp_path):
    if os.environ.get('AKDBX_TEST_ISOLATED') != '1':
        pytest.skip('needs passwordless sudo to add a system account (CI: AKDBX_TEST_ISOLATED=1)')
    try:
        pwd.getpwnam(ACCOUNT)
    except KeyError:
        _sudo('useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', ACCOUNT)
    uid = pwd.getpwnam(ACCOUNT).pw_uid
    # The account reads a copy of the source and a synthetic vault; it cannot read the runner's home.
    source = Path('/tmp/akdbx-isolated-src')
    _sudo('rm', '-rf', str(source), '/tmp/akdbx-isolated-vault', str(RUN))
    shutil.copytree(Path(__file__).resolve().parents[1] / 'src', source)
    subprocess.run(['chmod', '-R', 'a+rX', str(source)], check=True)
    from pykeepass import create_database
    vault = tmp_path / 'vault.kdbx'
    create_database(str(vault), password='synthetic-master-password')
    _sudo('install', '-d', '-o', ACCOUNT, '-m', '0700', '/tmp/akdbx-isolated-vault')
    _sudo('install', '-o', ACCOUNT, '-m', '0600', str(vault), '/tmp/akdbx-isolated-vault/vault.kdbx')
    _sudo('install', '-d', '-o', ACCOUNT, '-m', '0700', str(RUN))
    process = subprocess.Popen(
        ['sudo', '-n', '-u', ACCOUNT, 'env', '-i', f'PYTHONPATH={source}', 'HOME=/tmp/akdbx-isolated-vault',
         'LC_ALL=C.UTF-8',
         sys.executable, '-m', 'akdbx.cli', '--socket', str(RUN / 'akdbx.sock'),
         '--unlock-origin', 'https://box.example.test', 'serve', '/tmp/akdbx-isolated-vault/vault.kdbx',
         '--client-uid', str(os.getuid()), '--no-print-unlock-link',
         '--notification-state', str(RUN / 'notifications.json')],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.monotonic() + 30
        while not (RUN / 'akdbx.sock').exists():
            if process.poll() is not None or time.monotonic() > deadline:
                process.kill()
                pytest.fail('broker did not start: ' + (process.stdout.read() or '')[-2000:])
            time.sleep(0.1)
        yield uid
    finally:
        subprocess.run(['sudo', '-n', 'pkill', '-u', ACCOUNT, '-f', 'akdbx.cli'], capture_output=True)
        process.wait(15)
        subprocess.run(['sudo', '-n', 'rm', '-f', str(client_trust.path_for(os.getuid()))], capture_output=True)


def _ping_as(user, socket_path):
    """Send one ping as another OS user; the result line says what that user got back."""
    code = ('import socket,struct,json,sys\n'
            's=socket.socket(socket.AF_UNIX); s.settimeout(5)\n'
            'try:\n'
            f'    s.connect({str(socket_path)!r})\n'
            '    body=json.dumps({"action":"ping"}).encode(); s.sendall(struct.pack(">I",len(body))+body)\n'
            '    print("REPLY" if s.recv(4) else "CLOSED")\n'
            'except OSError as e: print("REFUSED", e.errno)\n')
    return subprocess.run(['sudo', '-n', '-u', user, sys.executable, '-c', code], capture_output=True, text=True,
                          timeout=30).stdout.strip()


def test_a_broker_in_its_own_account_serves_only_the_desktop_user(second_account, capsys):
    uid = second_account
    socket_path = RUN / 'akdbx.sock'
    assert socket_path.stat().st_uid == uid and stat.S_IMODE(socket_path.stat().st_mode) == 0o666
    assert stat.S_IMODE(RUN.stat().st_mode) == 0o711
    # The desktop user: the CLI checks that the peer is the broker account.
    options = ['--socket', str(socket_path), '--unlock-origin', 'https://box.example.test']
    assert cli.main([*options, '--broker-uid', str(uid), 'status']) == 0
    assert json.loads(capsys.readouterr().out)['ok'] is True
    # Without the broker UID the CLI refuses the socket of another account.
    assert cli.main([*options, '--broker-uid', str(os.getuid()), 'status']) != 0
    capsys.readouterr()
    # Another user can reach the socket file, but the broker reads nothing from it.
    result = _ping_as('nobody', socket_path)
    assert result.startswith(('CLOSED', 'REFUSED')), result
    # The administrator's trust file: no option is needed.
    trust = json.dumps({'version': 1, 'broker_uid': uid, 'socket': str(socket_path),
                        'unlock_origin': 'https://box.example.test'})
    _sudo('install', '-d', '-o', 'root', '-m', '0755', str(client_trust.TRUST_DIR))
    _sudo('tee', str(client_trust.path_for(os.getuid())), input=trust)
    _sudo('chmod', '0644', str(client_trust.path_for(os.getuid())))
    assert cli.main(['status']) == 0
    assert json.loads(capsys.readouterr().out)['ok'] is True
