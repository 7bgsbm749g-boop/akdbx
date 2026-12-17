"""macOS: a broker in its own account serves one desktop user (serve --client-uid, /private/etc/akdbx trust file).

The end-to-end test runs a real broker as a hidden second account and needs
passwordless sudo (CI sets AKDBX_TEST_ISOLATED=1 on a macOS runner). The lock
watch tests and the macOS refusals run as one user; the lock watch's broker side
also runs on Linux.
"""
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

if os.name == 'nt':
    pytest.skip('a broker in its own account on Windows has its own tests', allow_module_level=True)

from akdbx import broker as broker_module, browser_slots, cli, client_trust, desktop_lock  # noqa: E402
from akdbx import devtools_handoff, lock_watch, runtime  # noqa: E402
from akdbx.broker import Broker  # noqa: E402
from akdbx.protocol import receive_message, send_message  # noqa: E402

macos = pytest.mark.skipif(sys.platform != 'darwin', reason='macOS only')
OTHER = os.getuid() + 1000


@pytest.fixture
def serving_other(monkeypatch):
    monkeypatch.setattr(runtime, '_client_uid', None)
    yield
    monkeypatch.setattr(runtime, '_client_uid', None)


class Locks:
    """A broker stand-in for the lock watch: it counts its locks."""

    def __init__(self):
        self.lock_events, self.lock_watches, self.locks = {}, 0, 0

    def lock(self):
        self.locks += 1


def _watch(broker, request=None):
    client, server = socket.socketpair()
    thread = threading.Thread(target=lock_watch.serve, daemon=True,
                              args=(server, request or {'action': 'lock-watch', 'lock_watch_protocol': 1}, broker))
    thread.start()
    client.settimeout(5)
    return client, server, thread


def _until(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_a_lock_watch_locks_the_broker_at_each_event_and_at_its_end(monkeypatch):
    monkeypatch.setattr(lock_watch, 'applies', lambda: True)
    broker = Locks()
    client, server, thread = _watch(broker)
    with client, server:
        assert receive_message(client) == {'ok': True, 'lock_watch_protocol': 1}
        assert broker.lock_events == {'macos': 'listening'} and broker.lock_watches == 1
        client.sendall(b'L')
        _until(lambda: broker.locks == 1)
        # One lock for each event, also when one read holds two.
        client.sendall(b'LL')
        _until(lambda: broker.locks == 3)
        client.shutdown(socket.SHUT_WR)
        thread.join(5)
    # Its end locks too, and the source is unavailable until another watch attaches.
    assert not thread.is_alive() and broker.locks == 4
    assert broker.lock_events == {'macos': 'unavailable'} and broker.lock_watches == 0


def test_another_byte_ends_the_watch_and_locks(monkeypatch):
    monkeypatch.setattr(lock_watch, 'applies', lambda: True)
    broker = Locks()
    client, server, thread = _watch(broker)
    with client, server:
        receive_message(client)
        client.sendall(b'x')
        thread.join(5)
    assert not thread.is_alive() and broker.locks == 1 and broker.lock_events == {'macos': 'unavailable'}


def test_a_third_watch_and_other_brokers_are_refused(monkeypatch):
    monkeypatch.setattr(lock_watch, 'applies', lambda: True)
    broker = Locks()
    watches = [_watch(broker) for _ in range(2)]
    try:
        for client, _, _ in watches:
            assert receive_message(client)['ok'] is True
        client, server, thread = _watch(broker)
        with client, server:
            assert receive_message(client) == {'ok': False, 'error': lock_watch.BUSY}
            thread.join(5)
        assert broker.lock_watches == 2 and broker.locks == 0
    finally:
        for client, server, thread in watches:
            client.close()
            thread.join(5)
            server.close()
    assert broker.lock_events == {'macos': 'unavailable'}
    # A broker of the desktop user (or on Linux) listens itself: it refuses a watch, and a bad request.
    for applies, request in ((False, None), (True, {'action': 'lock-watch', 'lock_watch_protocol': 2}),
                             (True, {'action': 'lock-watch', 'lock_watch_protocol': 1, 'extra': 1})):
        monkeypatch.setattr(lock_watch, 'applies', lambda applies=applies: applies)
        broker = Locks()
        client, server, thread = _watch(broker, request)
        with client, server:
            assert receive_message(client) == {'ok': False, 'error': lock_watch.REFUSAL}
            thread.join(5)
        assert broker.lock_events == {} and broker.locks == 0


def test_the_broker_hands_a_lock_watch_request_to_the_watch(monkeypatch):
    monkeypatch.setattr(lock_watch, 'applies', lambda: True)
    monkeypatch.setattr(broker_module, '_peer_uid', lambda connection: os.getuid())
    broker = Broker(None, object())
    locks = []
    monkeypatch.setattr(broker, 'lock', lambda: locks.append(1))
    client, server = socket.socketpair()
    worker = threading.Thread(target=broker_module._serve_connection, args=(server, broker), daemon=True)
    worker.start()
    with client:
        client.settimeout(5)
        send_message(client, {'action': 'lock-watch', 'lock_watch_protocol': 1})
        assert receive_message(client)['ok'] is True
        # The watch outlives the one-second request timeout of other connections.
        time.sleep(1.5)
        assert broker.lock_events == {'macos': 'listening'}
        client.sendall(b'L')
        _until(lambda: locks)
    worker.join(5)
    assert not worker.is_alive() and broker.lock_events == {'macos': 'unavailable'} and len(locks) == 2


def test_a_macos_broker_in_its_own_account_starts_no_session_listener(monkeypatch):
    monkeypatch.setattr(lock_watch, 'applies', lambda: True)

    def no_session(*args):
        raise AssertionError('the broker account has no login session')
    monkeypatch.setattr(desktop_lock, '_macos', no_session)
    monkeypatch.setattr(desktop_lock, '_logind', no_session)
    broker = Broker(None, object())
    with desktop_lock.watch_locks(broker):
        assert broker.lock_events == {'macos': 'unavailable'}


def test_lock_watch_is_only_for_a_macos_broker_in_another_account(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'platform', 'linux')
    assert lock_watch.run(Path('/x/s'), OTHER) == 2
    assert 'macOS broker in its own account' in capsys.readouterr().err
    monkeypatch.setattr(sys, 'platform', 'darwin')
    assert lock_watch.run(Path('/x/s'), os.getuid()) == 2
    assert 'trust file' in capsys.readouterr().err


def test_lock_watch_forwards_each_session_lock_and_retries(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'platform', 'darwin')
    connections, connects = [], []

    class Connection:
        def __init__(self):
            self.reader, self.writer = socket.socketpair()
            self.sent = b''
            connections.append(self)

        def fileno(self):
            return self.reader.fileno()

        def sendall(self, data):
            self.sent += data

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.reader.close()
            self.writer.close()

    def connect(path, uid):
        connects.append((path, uid))
        if len(connects) == 1:
            raise PermissionError('broker peer UID does not match the configured broker UID')
        return Connection()
    monkeypatch.setattr(lock_watch, '_connect', connect)
    monkeypatch.setattr(lock_watch, 'RETRY_SECONDS', 0.05)
    stop = threading.Event()
    # The session helper: ready, two locks (one read may hold both), then its end.
    helper = [sys.executable, '-c', 'import os, time; os.write(1, b"R"); time.sleep(0.2); os.write(1, b"L");'
                                    'time.sleep(0.2); os.write(1, b"L"); time.sleep(0.2)']
    thread = threading.Thread(target=lock_watch.run, args=(Path('/x/s'), OTHER),
                              kwargs={'helper_command': helper, 'stop': stop}, daemon=True)
    thread.start()
    _until(lambda: len(connects) >= 3)
    stop.set()
    thread.join(10)
    assert not thread.is_alive() and connects[0] == (Path('/x/s'), OTHER)
    # The first watch that attached got both events of its helper, one byte each.
    assert connections[0].sent == b'LL'
    err = capsys.readouterr().err
    assert 'broker peer UID does not match' in err and 'lock watch attached to /x/s' in err
    assert 'the session notifications ended' in err


def test_lock_watch_forwards_events_that_share_a_read_with_the_ready_byte():
    read, write = os.pipe()
    helper = SimpleNamespace(stdout=os.fdopen(read, 'rb', buffering=0))
    client, broker_end = socket.socketpair()
    try:
        # One read holds the ready byte and two events, the next read two more events.
        os.write(write, b'RLL')
        pending = lock_watch._ready(helper, threading.Event())
        assert pending == b'LL'
        os.write(write, b'LL')
        os.close(write)
        write = None
        assert lock_watch._forward(helper, client, threading.Event(), pending) == 'the session notifications ended'
        client.close()
        broker_end.settimeout(5)
        received = b''
        while chunk := broker_end.recv(16):
            received += chunk
        assert received == b'LLLL'  # One byte, and so one lock, per event.
    finally:
        if write is not None:
            os.close(write)
        helper.stdout.close()
        client.close()
        broker_end.close()


def test_lock_watch_attaches_only_after_the_session_notifications_are_ready(monkeypatch, capsys):
    monkeypatch.setattr(sys, 'platform', 'darwin')
    connects = []
    monkeypatch.setattr(lock_watch, '_connect', lambda path, uid: connects.append(path))
    monkeypatch.setattr(lock_watch, 'RETRY_SECONDS', 0.05)
    stop = threading.Event()
    # A helper that ends before its observers are ready: the watch never attaches.
    helper = [sys.executable, '-c', 'import os; os.write(1, b"x")']
    thread = threading.Thread(target=lock_watch.run, args=(Path('/x/s'), OTHER),
                              kwargs={'helper_command': helper, 'stop': stop}, daemon=True)
    thread.start()
    time.sleep(1)
    stop.set()
    thread.join(10)
    assert not thread.is_alive() and connects == []
    assert 'the session notifications ended' in capsys.readouterr().err


def test_only_an_old_windows_broker_in_its_own_account_refuses_secret_sinks():
    # A macOS broker in its own account says broker_own_account and has no Windows sink pipe.
    assert devtools_handoff.broker_refuses_sinks({'broker_own_account': True}) is (os.name == 'nt')
    assert not devtools_handoff.broker_refuses_sinks({})


@macos
def test_a_macos_broker_in_its_own_account_offers_no_cdp_route_and_refuses_a_cdp_pin_before_the_session(
        serving_other):
    caps = {'fill_routes': ['cdp', 'extension'], 'sms_fill_routes': ['cdp', 'extension', 'native'],
            'password_browser_configured': True, 'card_browser_configured': True,
            'identity_browser_configured': True, 'code_browser_configured': True,
            'browser_profile_root': '/Users/alice/slots', 'browser_slots': ['slot1'], 'browser_slots_live': {}}
    # A broker of the desktop user keeps them.
    assert devtools_handoff.restrict(dict(caps)) == caps
    runtime.set_client_uid(OTHER)
    status = devtools_handoff.restrict(dict(caps))
    assert status['fill_routes'] == ['extension'] and status['sms_fill_routes'] == ['extension']
    assert not any(status[key] for key in ('password_browser_configured', 'card_browser_configured',
                                           'identity_browser_configured', 'code_browser_configured'))
    assert not {'browser_profile_root', 'browser_slots', 'browser_slots_live'} & set(status)
    refused = {'ok': False, 'error': devtools_handoff.MACOS_MISSING}
    for request, default in (({'action': 'pin-password-target', 'route': 'cdp'}, 'extension'),
                             ({'action': 'pin-card-target'}, 'cdp')):
        assert devtools_handoff.macos_refusal(request, default) == refused, request
    # The extension route cannot serve these two: their refusal does not send the user there.
    cdp_only = {'ok': False, 'error': devtools_handoff.MACOS_CDP_ONLY}
    for request in ({'action': 'capture-page-shape'},
                    {'action': 'pin-password-target', 'mode': 'read', 'frame_origin': 'https://a.test'},
                    {'action': 'pin-password-target', 'mode': 'read', 'frame_origin': 'https://a.test',
                     'route': 'cdp'}):
        assert devtools_handoff.macos_refusal(request, 'extension') == cdp_only, request
    assert browser_slots.MESSAGES.fullmatch(devtools_handoff.MACOS_CDP_ONLY)
    for request in ({'action': 'pin-password-target'}, {'action': 'search', 'route': 'cdp'}):
        assert devtools_handoff.macos_refusal(request, 'extension') is None
    # A locked broker refuses at once: no unlock first.
    broker = Broker(None, object())
    assert broker.locked
    assert broker.dispatch({'action': 'pin-password-target', 'route': 'cdp', 'url': 'https://a.test/'}) == refused


@macos
def test_a_trust_file_on_macos_before_13_is_refused_with_its_reason(tmp_path, monkeypatch):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps({'version': 1, 'broker_uid': OTHER, 'socket': '/private/var/akdbx/alice/run/s'}))
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: path)
    monkeypatch.setattr(client_trust, '_open_root_owned', lambda p: os.open(p, os.O_RDONLY))
    monkeypatch.setattr(client_trust, '_macos_13_or_newer', lambda: False)
    with pytest.raises(client_trust.TrustError, match='needs macOS 13 or newer'):
        client_trust.load()


@macos
def test_a_macos_broker_in_its_own_account_refuses_cdp_pins_and_fills_over_the_extension(serving_other):
    runtime.set_client_uid(OTHER)
    assert devtools_handoff.windows_default_route('cdp') == 'extension'
    assert devtools_handoff.windows_default_route('extension') == 'extension'
    broker = SimpleNamespace(passwords=SimpleNamespace(profile=Path('/p')))
    assert devtools_handoff.capabilities(broker) == {'broker_own_account': True}
    with pytest.raises(browser_slots.SlotError) as refused:
        browser_slots.select({'action': 'pin-password-target'}, Path('/Users/alice/chrome'), None)
    assert str(refused.value) == devtools_handoff.MACOS_MISSING
    assert browser_slots.MESSAGES.fullmatch(devtools_handoff.MACOS_MISSING)
    # Its desktop user has no browser connection to pass yet.
    assert not devtools_handoff.other_account(OTHER) and not devtools_handoff.accepts_from(OTHER)


@macos
@pytest.mark.parametrize('uid', [0, -1, os.getuid(), True])
def test_the_client_uid_on_macos_must_be_another_non_root_user(serving_other, uid):
    with pytest.raises(ValueError):
        runtime.set_client_uid(uid)
    runtime.set_client_uid(OTHER)
    assert runtime.serves_another_user() and runtime.peer_allowed(OTHER) and runtime.peer_allowed(os.getuid())
    assert not runtime.peer_allowed(OTHER + 1) and runtime.listener_mode() == 0o666


@macos
def test_the_macos_trust_file_is_below_private_etc_and_an_acl_grant_refuses_it(monkeypatch):
    assert client_trust.TRUST_DIR == Path('/private/etc/akdbx')
    # A real root file in root's folders opens (/private/etc/shells is root's, mode 0644).
    os.close(client_trust._open_root_owned(Path('/private/etc/shells')))
    monkeypatch.setattr(client_trust, '_acl_grant',
                        lambda fd, path: f'{path} must have no ACL entry that allows access'
                        if path == Path('/private') else None)
    with pytest.raises(client_trust.TrustError, match='^/private must have no ACL entry'):
        client_trust._open_root_owned(Path('/private/etc/shells'))
    # Without the file, a folder's ACL does not stop the CLI.
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: Path('/private/etc/akdbx-test-absent/client.json'))
    assert client_trust.load() is None


@macos
def test_the_default_capture_socket_on_macos_is_the_page_socket(tmp_path, monkeypatch):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps({'version': 1, 'broker_uid': OTHER, 'socket': '/private/var/akdbx/alice/run/s'}))
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: path)
    monkeypatch.setattr(client_trust, '_open_root_owned', lambda p: os.open(p, os.O_RDONLY))
    loaded = client_trust.load()
    assert loaded['socket'] == Path('/private/var/akdbx/alice/run/s')
    assert loaded['capture_socket'] == Path('/private/var/akdbx/alice/run/u')
    assert cli.default_socket() == Path('/private/var/akdbx/alice/run/s') and cli.default_broker_uid() == OTHER


# A real broker in a hidden second account -------------------------------------------------------------


def _sudo(*argv, **kwargs):
    return subprocess.run(['sudo', '-n', *argv], check=True, capture_output=True, text=True, timeout=60, **kwargs)


def _free_id(kind, key):
    used = set()
    for line in _sudo('dscl', '.', '-list', f'/{kind}', key).stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip('-').isdigit():
            used.add(int(parts[1]))
    return next(number for number in range(480, 400, -1) if number not in used)


def _answers(socket_path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(socket_path))
            send_message(client, {'action': 'ping'})
            return receive_message(client).get('ok') is True
    except OSError:
        return False
    except Exception:
        return False


def _start_broker(state):
    socket_path = state.run / 's'
    process = subprocess.Popen(
        ['sudo', '-n', '-u', state.account, 'env', '-i', f'PYTHONPATH={state.work / "src"}', f'HOME={state.home}',
         'LC_ALL=en_US.UTF-8', state.python, '-m', 'akdbx.cli', '--socket', str(socket_path),
         '--unlock-origin', 'https://box.example.test', 'serve', str(state.home / 'vault.kdbx'),
         '--client-uid', str(os.getuid()), '--no-print-unlock-link'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd='/')
    deadline = time.monotonic() + 60
    # The runner's own CLI cannot connect without the broker UID: _answers (a plain connect) does.
    while not _answers(socket_path):
        if process.poll() is not None or time.monotonic() > deadline:
            pytest.fail('broker did not start: ' + _stop_broker(state.account, process)[-3000:])
        time.sleep(0.2)
    return process


def _stop_broker(account, process):
    subprocess.run(['sudo', '-n', 'pkill', '-u', account, '-f', 'akdbx.cli'], capture_output=True)
    try:
        return process.communicate(timeout=15)[0] or ''
    except subprocess.TimeoutExpired:
        subprocess.run(['sudo', '-n', 'pkill', '-KILL', '-u', account], capture_output=True)
        process.kill()
        try:
            return process.communicate(timeout=15)[0] or ''
        except subprocess.TimeoutExpired:
            return ''


@pytest.fixture
def hidden_account(tmp_path):
    """A hidden account, used only by this test run, runs the broker; only what this run made is removed."""
    if sys.platform != 'darwin' or os.environ.get('AKDBX_TEST_ISOLATED') != '1':
        pytest.skip('needs macOS and passwordless sudo to add an account (CI: AKDBX_TEST_ISOLATED=1)')
    python = os.environ.get('AKDBX_TEST_BROKER_PYTHON')
    if not python:
        pytest.fail('AKDBX_TEST_BROKER_PYTHON names a Python with the dependencies that the broker account can run')
    trust = client_trust.path_for(os.getuid())
    if os.path.lexists(trust):
        pytest.skip(f'{trust} exists: this test does not change a real isolated setup')
    account = '_akdbx-t-' + os.urandom(4).hex()
    uid, gid = _free_id('Users', 'UniqueID'), _free_id('Groups', 'PrimaryGroupID')
    base = Path('/private/var') / account[1:]
    work = Path(tempfile.mkdtemp(prefix='akdbx-isolated-', dir='/private/tmp'))
    state = SimpleNamespace(account=account, uid=uid, base=base, home=base / 'home', run=base / 'run', work=work,
                            python=python, trust=trust, made_trust_dir=not client_trust.TRUST_DIR.exists(),
                            wrote_trust=False, process=None)
    try:
        _sudo('dscl', '.', '-create', f'/Groups/{account}', 'PrimaryGroupID', str(gid))
        for key, value in (('UniqueID', uid), ('PrimaryGroupID', gid), ('UserShell', '/usr/bin/false'),
                           ('NFSHomeDirectory', state.home), ('IsHidden', 1)):
            _sudo('dscl', '.', '-create', f'/Users/{account}', key, str(value))
        # The account reads a copy of the source and a synthetic vault; it cannot read the runner's home.
        os.chmod(work, 0o755)
        shutil.copytree(Path(__file__).resolve().parents[1] / 'src', work / 'src')
        subprocess.run(['chmod', '-R', 'a+rX', str(work / 'src')], check=True)
        from pykeepass import create_database
        vault = tmp_path / 'vault.kdbx'
        create_database(str(vault), password='synthetic-master-password')
        _sudo('install', '-d', '-o', 'root', '-g', 'wheel', '-m', '0755', str(base))
        _sudo('install', '-d', '-o', account, '-g', account, '-m', '0700', str(state.home), str(state.run))
        _sudo('install', '-o', account, '-g', account, '-m', '0600', str(vault), str(state.home / 'vault.kdbx'))
        state.process = _start_broker(state)
        yield state
    finally:
        if state.process is not None:
            _stop_broker(account, state.process)
        subprocess.run(['sudo', '-n', 'pkill', '-KILL', '-u', account], capture_output=True)
        if state.wrote_trust:
            subprocess.run(['sudo', '-n', 'rm', '-f', str(trust)], capture_output=True)
            if state.made_trust_dir:
                subprocess.run(['sudo', '-n', 'rmdir', str(client_trust.TRUST_DIR)], capture_output=True)
        subprocess.run(['sudo', '-n', 'rm', '-rf', str(base), str(work)], capture_output=True)
        subprocess.run(['sudo', '-n', 'dscl', '.', '-delete', f'/Users/{account}'], capture_output=True)
        subprocess.run(['sudo', '-n', 'dscl', '.', '-delete', f'/Groups/{account}'], capture_output=True)


def _ping_as(user, socket_path):
    """Send one ping as another account; the result line says what that account got back."""
    code = ('import socket,struct,json\n'
            's=socket.socket(socket.AF_UNIX); s.settimeout(5)\n'
            'try:\n'
            f'    s.connect({str(socket_path)!r})\n'
            '    body=json.dumps({"action":"ping"}).encode(); s.sendall(struct.pack(">I",len(body))+body)\n'
            '    print("REPLY" if s.recv(4) else "CLOSED")\n'
            'except OSError as e: print("REFUSED", e.errno)\n')
    return subprocess.run(['sudo', '-n', '-u', user, '/usr/bin/python3', '-c', code], capture_output=True, text=True,
                          timeout=60, cwd='/').stdout.strip()


def _unlock(page_socket, path, password):
    """POST the master password to the broker's private page over its Unix socket; return the HTTP status."""
    from http.client import HTTPConnection
    from urllib.parse import urlencode

    class Connection(HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(60)
            self.sock.connect(str(page_socket))

    connection = Connection('localhost', timeout=60)
    try:
        connection.request('POST', path, body=urlencode({'password': password}),
                           headers={'Content-Type': 'application/x-www-form-urlencoded',
                                    'Tailscale-User-Login': 'owner@example.test'})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def _wait_status(capsys, condition, watch=None):
    deadline = time.monotonic() + 30
    while True:
        code, status = _status(capsys)
        if code == 0 and condition(status):
            return status
        assert (watch is None or watch.is_alive()) and time.monotonic() < deadline, status
        time.sleep(0.2)


def _status(capsys, *options):
    code = cli.main([*options, 'status'])
    captured = capsys.readouterr()
    return code, (json.loads(captured.out) if code == 0 else captured.err)


def test_a_macos_broker_in_its_own_account_serves_only_the_desktop_user(hidden_account, capsys, tmp_path):
    state = hidden_account
    socket_path = state.run / 's'
    assert socket_path.stat().st_uid == state.uid and stat.S_IMODE(socket_path.stat().st_mode) == 0o666
    assert stat.S_IMODE(state.run.stat().st_mode) == 0o711
    # The runner's CLI opens the 0711 folder for search only and checks that the peer is the broker account.
    options = ['--socket', str(socket_path), '--unlock-origin', 'https://box.example.test']
    code, status = _status(capsys, *options, '--broker-uid', str(state.uid))
    assert code == 0, status
    assert status['ok'] is True and status['broker_own_account'] is True and 'cdp_handoff_protocol' not in status
    assert status['default_fill_route'] == 'extension' and status['lock_event_sources'] == {'macos': 'unavailable'}
    assert status['native_field_supported'] is False
    # Without the broker UID the CLI refuses the socket of another account.
    assert _status(capsys, *options, '--broker-uid', str(os.getuid()))[0] != 0
    # Another account can reach the socket file, but the broker reads nothing from it.
    result = _ping_as('nobody', socket_path)
    assert result.startswith(('CLOSED', 'REFUSED')), result

    # The administrator's trust file: no option is needed.
    trust = json.dumps({'version': 1, 'broker_uid': state.uid, 'socket': str(socket_path),
                        'unlock_origin': 'https://box.example.test'})
    if state.made_trust_dir:
        _sudo('install', '-d', '-o', 'root', '-g', 'wheel', '-m', '0755', str(client_trust.TRUST_DIR))
    # noclobber: never replace a trust file that this run did not write.
    _sudo('sh', '-c', 'set -C && umask 022 && cat > "$1"', 'sh', str(state.trust), input=trust)
    state.wrote_trust = True
    code, status = _status(capsys)
    assert code == 0 and status['ok'] is True, status
    # An ACL entry that allows access refuses the trust file; without it the file works again.
    _sudo('chmod', '+a', 'user:nobody allow write', str(state.trust))
    code, error = _status(capsys)
    assert code == 2 and 'must have no ACL entry that allows access' in error, error
    _sudo('chmod', '-N', str(state.trust))
    assert _status(capsys)[0] == 0

    # Unlock the real broker on its page socket, as Tailscale Serve passes the request.
    code, status = _status(capsys)
    assert code == 0 and status['locked'] is True, status
    url = urlsplit(status['unlock_url'])
    assert _unlock(state.run / 'u', f'{url.path}?{url.query}', 'synthetic-master-password') == 200
    assert _status(capsys)[1]['locked'] is False

    # The lock watch of the desktop user. A stand-in for the session helper is ready at once and
    # reports one screen lock when the test makes the trigger file.
    trigger = tmp_path / 'lock-now'
    helper = [sys.executable, '-c', 'import os, sys, time\nos.write(1, b"R")\n'
              'while not os.path.exists(sys.argv[1]): time.sleep(0.05)\nos.write(1, b"L")\ntime.sleep(120)',
              str(trigger)]
    stop = threading.Event()
    watch = threading.Thread(target=lock_watch.run, args=(socket_path, state.uid),
                             kwargs={'helper_command': helper, 'stop': stop}, daemon=True)
    watch.start()
    try:
        _wait_status(capsys, lambda status: status['lock_event_sources'] == {'macos': 'listening'}, watch)
        # Attaching does not lock; the event does, while the watch stays attached.
        assert _status(capsys)[1]['locked'] is False
        trigger.touch()
        status = _wait_status(capsys, lambda status: status['locked'] is True, watch)
        assert status['lock_event_sources'] == {'macos': 'listening'} and watch.is_alive()
    finally:
        stop.set()
        watch.join(10)
    assert not watch.is_alive()
    # Its end leaves the source unavailable (and locks).
    _wait_status(capsys, lambda status: status['lock_event_sources'] == {'macos': 'unavailable'})
    # The broker could keep its state in its home.
    output = _stop_broker(state.account, state.process)
    state.process = None
    assert 'cannot save' not in output, output
