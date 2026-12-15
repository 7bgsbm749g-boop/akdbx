"""Linux: a broker in its own account serves one desktop user (serve --client-uid, /etc/akdbx trust file).

The end-to-end test runs a real broker as a second system account and needs
passwordless sudo (CI sets AKDBX_TEST_ISOLATED=1). The other tests run as one
user and fake the second account.
"""
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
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
    # The broker's state files beside its sockets: the 0711 folder stays as it is.
    for opener in (runtime.prepare_private_runtime_directory, runtime.open_private_runtime_directory):
        os.close(opener(folder)[1])
    assert stat.S_IMODE(folder.stat().st_mode) == 0o711
    # A CLI of the same account still requires 0700; only a broker in another account may use 0711.
    runtime.set_client_uid(None)
    with pytest.raises(RuntimeError, match='0700'):
        runtime.open_private_runtime_directory(folder, owner_uid=os.getuid())


def test_a_broker_in_its_own_account_restarts_with_its_notification_state_beside_the_socket(tmp_path,
                                                                                         serving_other):
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    state = socket_path.with_name('notifications.json')
    key = None
    for _ in range(2):
        # A locked broker: the unlock subscription waits and is never sent.
        broker = Broker(None, RecordingTyper(), notification_state_path=state)
        if key is None:
            key = broker.unlock_notifications.subscribe(
                {'notification_protocol': 1, 'webhook_url': 'https://callback.example/private-test-token'},
                unlocked=False)['subscription_id']
        else:
            # The restarted broker restored the subscription from the 0711 folder.
            assert broker.unlock_notifications.status(key)['state'] == 'subscribed'
        stop, thread = _running(socket_path, broker)
        stop.set()
        thread.join(5)
        assert not thread.is_alive()
        # The broker saved its subscription on the way out.
        assert [row['id'] for row in json.loads(state.read_text())] == [key]
    assert stat.S_IMODE(socket_path.parent.stat().st_mode) == 0o711


def test_a_peer_uid_above_the_signed_range_is_read_unsigned():
    high = 2**32 - 2
    packed = struct.pack('iII', 4321, high, high)
    connection = SimpleNamespace(getsockopt=lambda *args: packed)
    assert runtime.linux_peer_uid(connection) == high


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
    # bind creates the socket file before listen and chmod: wait for its final mode.
    while not (socket_path.exists() and stat.S_IMODE(socket_path.stat().st_mode) == runtime.listener_mode()):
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
            if answered:
                send_message(client, {'action': 'ping'})
                assert receive_message(client)['ok'] is True
            else:
                # The broker may close before the request is sent.
                with pytest.raises((ProtocolError, ConnectionError, OSError)):
                    send_message(client, {'action': 'ping'})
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


@pytest.mark.parametrize('admit_root', [True, False])
def test_only_the_tailscale_serve_socket_admits_root(tmp_path, monkeypatch, serving_other, admit_root):
    from http.server import BaseHTTPRequestHandler
    from akdbx import web_unlock
    monkeypatch.setattr(web_unlock, 'linux_peer_uid', lambda request: 0)
    path = tmp_path / 'run' / 'akdbx-unlock.sock'
    server = web_unlock.ThreadingUnixHTTPServer(str(path), BaseHTTPRequestHandler, admit_root=admit_root)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(path))
            if admit_root:
                request, _ = server.get_request()
                request.close()
                server._connection_slots.release()
            else:
                with pytest.raises(OSError, match='another user'):
                    server.get_request()
    finally:
        server.server_close()


TRUST = {'broker_uid': OTHER, 'socket': Path('/run/akdbx-alice/akdbx.sock'),
         'unlock_origin': 'https://box.example.test', 'capture_socket': Path('/run/akdbx-alice/akdbx-unlock.sock')}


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


def test_the_capture_host_uses_the_trusted_origin_and_capture_socket(monkeypatch):
    from akdbx import browser_import
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    # A registration made for the user's own broker before the isolated setup.
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': '/tmp/akdbx-1000/akdbx-unlock.sock'}
    assert browser_import._endpoint(old) == ('https://box.example.test', Path('/run/akdbx-alice/akdbx-unlock.sock'))
    # A broker with --unlock-socket elsewhere: the administrator names it in capture_socket.
    custom = dict(TRUST, capture_socket=Path('/run/akdbx-capture/alice.sock'))
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(custom))
    assert browser_import._endpoint(old)[1] == Path('/run/akdbx-capture/alice.sock')
    # Without a trust file, the registration decides.
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: None)
    assert browser_import._endpoint(old) == ('https://old.example.test', Path(old['socket']))


def test_a_second_browser_reuses_a_registration_made_before_the_isolated_setup(monkeypatch):
    from akdbx import browser_import
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': '/tmp/akdbx-1000/akdbx-unlock.sock'}
    new = {'extension_id': 'a' * 32, 'origin': 'https://box.example.test',
           'socket': '/run/akdbx-alice/akdbx-unlock.sock'}
    # Without a trust file, a different registration is refused as before.
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: None)
    assert not browser_import._same_registration(old, new)
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    assert browser_import._same_registration(old, new)
    # Another extension is still another registration.
    assert not browser_import._same_registration(old, dict(new, extension_id='b' * 32))


def test_install_host_takes_the_trusted_endpoint_and_refuses_another_before_any_file(monkeypatch, tmp_path):
    from akdbx import browser_import
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    monkeypatch.setattr(browser_import, 'config_path', lambda browser='chrome': tmp_path / 'config' / 'c.json')
    args = SimpleNamespace(extension_id='a' * 32, browser='chrome', origin=None, socket=Path('/run/other/akdbx-unlock.sock'),
                           manifest_dir=tmp_path / 'manifests')
    with pytest.raises(browser_import.InstallError, match='omit --socket'):
        browser_import.install_host(args)
    args = SimpleNamespace(extension_id='a' * 32, browser='chrome', origin='https://other.example.test', socket=None,
                           manifest_dir=tmp_path / 'manifests')
    with pytest.raises(ValueError, match='omit --origin'):
        browser_import.install_host(args)
    assert not (tmp_path / 'config').exists() and not (tmp_path / 'manifests').exists()


def test_the_native_hosts_take_the_broker_uid_only_from_the_trust_file(monkeypatch):
    monkeypatch.setenv('AKDBX_BROKER_UID', 'not-a-number')
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: None)
    assert client_trust.native_host_broker_uid() == os.getuid()
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    assert client_trust.native_host_broker_uid() == OTHER


def test_relay_commands_of_the_desktop_user_show_the_isolated_brokers_state(monkeypatch, capsys):
    from akdbx import relay_cli
    monkeypatch.setattr(client_trust, 'load', lambda uid=None: dict(TRUST))
    status = lambda: {'ok': True, 'relay': {'connected': True}, 'active_origin': 'https://name.relay.example'}
    assert relay_cli.run(SimpleNamespace(relay_command='status'), status) == 0
    result = json.loads(capsys.readouterr().out)
    assert result['isolated'] is True and result['broker']['uses_relay'] is True
    assert 'registered' not in result
    assert relay_cli.run(SimpleNamespace(relay_command='enable'), status) == 2
    assert 'its own account' in json.loads(capsys.readouterr().out)['error']


def test_an_unsafe_trust_file_stops_the_cli_with_its_reason(monkeypatch, capsys):
    def refuse(uid=None):
        raise client_trust.TrustError('/etc/akdbx/client-1000.json must be a regular file of root')
    monkeypatch.setattr(client_trust, 'load', refuse)
    assert cli.main(['status']) == 2
    assert 'isolated setup: /etc/akdbx/client-1000.json' in capsys.readouterr().err


def _small_root_file():
    for name in ('/etc/hostname', '/etc/shells', '/etc/host.conf', '/etc/issue', '/etc/passwd'):
        try:
            info = os.lstat(name)
        except OSError:
            continue
        if (stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
                and info.st_size <= client_trust.MAX_SIZE):
            return Path(name)
    pytest.skip('no small root-owned file in /etc')


def test_a_trust_file_must_belong_to_root(tmp_path, monkeypatch):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock'}))
    with pytest.raises(client_trust.TrustError, match='root'):
        client_trust._open_root_owned(path)
    # A real root file in root's folders opens.
    os.close(client_trust._open_root_owned(_small_root_file()))


@pytest.mark.parametrize('content, error', [
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'https://b.example.test'}, None),
    ({'version': 2, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock'}, 'version'),
    ({'version': 1, 'broker_uid': 0, 'socket': '/run/a/akdbx.sock'}, 'broker_uid'),
    ({'version': 1, 'broker_uid': os.getuid(), 'socket': '/run/a/akdbx.sock'}, 'broker_uid'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': 'relative.sock'}, 'absolute'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'http://b.example'}, 'https'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'https://b.example/private'},
     'path'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'unlock_origin': 'https://u@b.example'},
     'credentials'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'extra': 1}, 'only'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'capture_socket': 'c.sock'}, 'capture_socket'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/'}, 'socket'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/akdbx/'}, 'socket'),
    ({'version': 1, 'broker_uid': OTHER, 'socket': '/run/a/akdbx.sock', 'capture_socket': '/run/akdbx/.'},
     'capture_socket'),
])
def test_trust_file_contents(tmp_path, monkeypatch, content, error):
    path = tmp_path / 'client.json'
    path.write_text(json.dumps(content))
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: path)
    monkeypatch.setattr(client_trust, '_open_root_owned', lambda p: os.open(p, os.O_RDONLY))
    if error is None:
        loaded = client_trust.load()
        assert loaded['broker_uid'] == OTHER and loaded['capture_socket'] == Path('/run/a/akdbx-unlock.sock')
    else:
        with pytest.raises(client_trust.TrustError, match=error):
            client_trust.load()


def test_no_trust_file_keeps_the_old_defaults(monkeypatch):
    monkeypatch.setattr(client_trust, 'path_for', lambda uid: Path('/etc/akdbx-test-absent/client.json'))
    monkeypatch.delenv('AKDBX_BROKER_UID', raising=False)
    assert client_trust.load() is None and cli.default_broker_uid() == os.getuid()


# A real broker in a second account -------------------------------------------------------------


def _sudo(*argv, **kwargs):
    return subprocess.run(['sudo', '-n', *argv], check=True, capture_output=True, text=True, timeout=60, **kwargs)


def _start_broker(account, work, run, home, *options):
    """Start the broker as ``account``, with its notification state at the default place beside the socket."""
    process = subprocess.Popen(
        ['sudo', '-n', '-u', account, 'env', '-i', f'PYTHONPATH={work / "src"}', f'HOME={home}',
         'LC_ALL=C.UTF-8',
         sys.executable, '-m', 'akdbx.cli', '--socket', str(run / 'akdbx.sock'),
         '--unlock-origin', 'https://box.example.test', 'serve', str(home / 'vault.kdbx'),
         '--client-uid', str(os.getuid()), '--no-print-unlock-link', *options],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    socket_path = run / 'akdbx.sock'
    deadline = time.monotonic() + 30
    # The folder is 0700 until the broker opens it, and an old broker's socket may remain:
    # wait until this broker answers a ping.
    while not _answers(socket_path):
        if process.poll() is not None or time.monotonic() > deadline:
            pytest.fail('broker did not start: ' + _stop_broker(account, process)[-2000:])
        time.sleep(0.1)
    return process


def _answers(socket_path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(str(socket_path))
            send_message(client, {'action': 'ping'})
            return receive_message(client).get('ok') is True
    except (OSError, ProtocolError):
        return False


def _stop_broker(account, process):
    """Stop the broker and return what it printed (bounded: a stuck broker is killed)."""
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
def second_account(tmp_path):
    """A new system account, used only by this test run, runs the broker; only what this run made is removed."""
    if os.environ.get('AKDBX_TEST_ISOLATED') != '1':
        pytest.skip('needs passwordless sudo to add a system account (CI: AKDBX_TEST_ISOLATED=1)')
    import pwd
    trust = client_trust.path_for(os.getuid())
    if os.path.lexists(trust):
        pytest.skip(f'{trust} exists: this test does not change a real isolated setup')
    account = 'akdbx-t-' + os.urandom(4).hex()
    run = Path('/run') / account
    # The broker's home (its state and the vault) below root-owned folders, as its state checks require.
    home = Path('/tmp') / (account + '-home')
    work = Path(tempfile.mkdtemp(prefix='akdbx-isolated-'))
    made_trust_dir = not client_trust.TRUST_DIR.exists()
    _sudo('useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', account)
    state = SimpleNamespace(uid=pwd.getpwnam(account).pw_uid, account=account, run=run, work=work, home=home,
                            trust=trust, made_trust_dir=made_trust_dir, wrote_trust=False, process=None)
    try:
        # The account reads a copy of the source and a synthetic vault; it cannot read the runner's home.
        os.chmod(work, 0o755)
        shutil.copytree(Path(__file__).resolve().parents[1] / 'src', work / 'src')
        subprocess.run(['chmod', '-R', 'a+rX', str(work / 'src')], check=True)
        from pykeepass import create_database
        vault = tmp_path / 'vault.kdbx'
        create_database(str(vault), password='synthetic-master-password')
        _sudo('install', '-d', '-o', account, '-m', '0700', str(home))
        _sudo('install', '-o', account, '-m', '0600', str(vault), str(home / 'vault.kdbx'))
        _sudo('install', '-d', '-o', account, '-m', '0700', str(run))
        state.process = _start_broker(account, work, run, home)
        yield state
    finally:
        if state.process is not None:
            _stop_broker(account, state.process)
        subprocess.run(['sudo', '-n', 'pkill', '-KILL', '-u', account], capture_output=True)
        if state.wrote_trust:
            subprocess.run(['sudo', '-n', 'rm', '-f', str(trust)], capture_output=True)
            if made_trust_dir:
                subprocess.run(['sudo', '-n', 'rmdir', str(client_trust.TRUST_DIR)], capture_output=True)
        subprocess.run(['sudo', '-n', 'rm', '-rf', '--one-file-system', str(run), str(home), str(work)],
                       capture_output=True)
        subprocess.run(['sudo', '-n', 'userdel', account], capture_output=True)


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
    uid, run = second_account.uid, second_account.run
    socket_path = run / 'akdbx.sock'
    assert socket_path.stat().st_uid == uid and stat.S_IMODE(socket_path.stat().st_mode) == 0o666
    assert stat.S_IMODE(run.stat().st_mode) == 0o711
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
    # A restart in the same (now 0711) folder restores the notification state beside the socket.
    output = _stop_broker(second_account.account, second_account.process)
    second_account.process = None
    # The broker could keep its state (unlock block, broker identity) in its home.
    assert 'cannot save' not in output and 'cannot follow an origin change' not in output, output
    second_account.process = _start_broker(second_account.account, second_account.work, run, second_account.home)
    # The administrator's trust file: no option is needed.
    trust = json.dumps({'version': 1, 'broker_uid': uid, 'socket': str(socket_path),
                        'unlock_origin': 'https://box.example.test'})
    if second_account.made_trust_dir:
        _sudo('install', '-d', '-o', 'root', '-m', '0755', str(client_trust.TRUST_DIR))
    # noclobber: never replace a trust file that this run did not write.
    _sudo('sh', '-c', 'set -C && umask 022 && cat > "$1"', 'sh', str(second_account.trust), input=trust)
    second_account.wrote_trust = True
    assert cli.main(['status']) == 0
    assert json.loads(capsys.readouterr().out)['ok'] is True


def _restart_with_profile(second_account, profile):
    """The broker again, now naming the desktop user's Chrome profile (which its account cannot open)."""
    _stop_broker(second_account.account, second_account.process)
    second_account.process = None
    second_account.process = _start_broker(second_account.account, second_account.work, second_account.run,
                                            second_account.home, '--password-browser-profile', str(profile),
                                            '--card-browser-profile', str(profile))


def test_a_broker_in_its_own_account_lists_frames_over_the_connection_that_the_cli_passes(
        second_account, tmp_path, capsys):
    from fake_devtools import PAGE, DevTools
    for path in [tmp_path, tmp_path.parent]:
        if path.stat().st_uid == os.getuid():
            path.chmod(0o700)
    profile = tmp_path / 'chrome'
    profile.mkdir(mode=0o700)
    chrome = DevTools()
    try:
        chrome.publish(profile)
        _restart_with_profile(second_account, profile)
        socket_path = second_account.run / 'akdbx.sock'
        options = ['--socket', str(socket_path), '--unlock-origin', 'https://box.example.test',
                   '--broker-uid', str(second_account.uid)]
        assert cli.main([*options, 'status']) == 0
        status = json.loads(capsys.readouterr().out)
        assert status['cdp_handoff_protocol'] == 1
        assert status['cdp_handoff_profiles']['list-password-frames'] == str(profile)
        assert cli.main([*options, 'list-password-frames', '--top-url', 'https://example.com/login']) == 0
        listing = json.loads(capsys.readouterr().out)
        assert listing['ok'] and listing['page_id'] == PAGE, listing
        # The CLI's one connection, and the broker's handshake on it.
        assert chrome.accepted == 1 and chrome.before_handshake[0].startswith(b'GET /devtools/browser/')
    finally:
        chrome.close()


_FOREIGN_LISTENER = '''import socket
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(20)
    print(listener.getsockname()[1], flush=True)
    connection, _ = listener.accept()
    data = b''
    with connection:
        connection.settimeout(10)
        try:
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
    print(len(data), flush=True)
'''


def test_a_broker_in_its_own_account_sends_no_byte_to_a_port_of_another_user(second_account, tmp_path):
    """A raw request passes a connection to a listener of `nobody`: the broker's own check refuses it."""
    _restart_with_profile(second_account, tmp_path / 'chrome')
    listener = subprocess.Popen(['sudo', '-n', '-u', 'nobody', '/usr/bin/python3', '-c', _FOREIGN_LISTENER],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        port = int(listener.stdout.readline().strip())
        connection = socket.create_connection(('127.0.0.1', port), timeout=5)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(15)
            client.connect(str(second_account.run / 'akdbx.sock'))
            send_message(client, {'action': 'list-password-frames', 'password_protocol': 1, 'frame_protocol': 1,
                                  'top_url': 'https://example.com/login', 'route': 'cdp',
                                  'devtools_path': '/devtools/browser/synthetic-foreign'},
                         fds=(connection.fileno(),))
            connection.close()
            reply = receive_message(client)
        assert reply == {'ok': False,
                         'error': 'frame list unavailable: page missing, ambiguous, changed or unsupported'}
        assert listener.stdout.readline().strip() == '0'
    finally:
        listener.wait(timeout=30)
