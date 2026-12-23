"""Linux and macOS: CDP pins of a broker in its own account (Linux 0.77.0, macOS 0.93.0).

The desktop user's CLI connects to Chrome and passes the connected socket with
the pin request (SCM_RIGHTS); the broker checks it and does the handshake. One
test user plays both sides here: the `isolated` fixture makes this process a
broker in its own account that serves this same user (set_client_uid refuses
the own UID). The runs with a real second account are in test_isolated_broker.py
and test_isolated_broker_macos.py.
"""
import array
import json
import os
import socket
import stat
import struct
import sys
import threading
import time

import pytest

if not (sys.platform.startswith('linux') or sys.platform == 'darwin'):
    pytest.skip('a passed socket (SCM_RIGHTS) is a Linux and macOS setup', allow_module_level=True)

from akdbx import browser_slots, cli, devtools_handoff, native_cli, runtime  # noqa: E402
from akdbx.broker import CONNECTION_ERROR, Broker, serve  # noqa: E402
from akdbx.protocol import (RECEIVE_FLAGS, ProtocolError, receive_message, receive_message_with_fds,  # noqa: E402
                            send_message)
from akdbx import target  # noqa: E402
from akdbx.target import TargetError  # noqa: E402
from fake_devtools import FRAME, PAGE, PATH, TOP, CardPage, DevTools  # noqa: E402
from test_broker import Entry, RecordingTyper, Vault  # noqa: E402

OTHER = os.getuid() + 1000
MACOS = sys.platform == 'darwin'
# The refusals of this platform's broker and CLI.
MISSING = devtools_handoff.MACOS_MISSING if MACOS else devtools_handoff.MISSING
OLD_BROKER = devtools_handoff.MACOS_OLD_BROKER if MACOS else devtools_handoff.OLD_BROKER


def _running(socket_path, broker):
    stop = threading.Event()
    thread = threading.Thread(target=serve, args=(socket_path, broker, stop), daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    # bind creates the socket file before listen and chmod: wait for its final mode.
    while not (socket_path.exists() and stat.S_IMODE(socket_path.stat().st_mode) == runtime.listener_mode()):
        assert thread.is_alive() and time.monotonic() < deadline
        time.sleep(0.01)
    return stop, thread


@pytest.fixture
def isolated(monkeypatch):
    """This process is a broker in its own account that serves this same user."""
    monkeypatch.setattr(runtime, '_client_uid', os.getuid())


@pytest.fixture
def serving_other(monkeypatch):
    """This process is a broker in its own account that serves another user (OTHER)."""
    monkeypatch.setattr(runtime, '_client_uid', OTHER)


@pytest.fixture
def chrome():
    server = DevTools()
    yield server
    server.close()


@pytest.fixture
def private_tmp(tmp_path):
    for path in [tmp_path, tmp_path.parent]:
        if path.stat().st_uid == os.getuid():
            path.chmod(0o700)
    return tmp_path


def open_count():
    return len(os.listdir('/dev/fd' if MACOS else '/proc/self/fd'))


def closed(witness):
    """True when every copy of the other end is closed: the witness reads end of file."""
    witness.settimeout(3)
    try:
        return witness.recv(1) == b''
    except socket.timeout:
        return False


def tcp_pair():
    """A connected loopback TCP pair of this user: (client end, server end)."""
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=5)
        server, _ = listener.accept()
    return client, server


def call(socket_path, payload, fds=()):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(socket_path))
        send_message(client, payload, fds=fds)
        return receive_message(client)


def password_pin(**changes):
    request = dict(action='pin-password-target', password_protocol=1, page_id=PAGE, frame_id=FRAME, top_url=TOP,
                   selector='#password', mode='password', route='cdp', devtools_path=PATH)
    request.update(changes)
    return {k: v for k, v in request.items() if v is not None}


def frames_request(**changes):
    request = dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url=TOP, route='cdp',
                   devtools_path=PATH)
    request.update(changes)
    return {k: v for k, v in request.items() if v is not None}


def fill_password(broker, target):
    handle = broker.dispatch(dict(action='search'))['entries'][0]['handle']
    return broker.dispatch(dict(action='fill', handle=handle, mode='password', target=target, target_protocol=1))


def isolated_broker(tmp_path, entries=(), **options):
    # The broker account cannot open this path: the broker only names it to the CLI.
    unread = tmp_path / 'profile-of-the-desktop-user'
    options = options or dict(password_browser_profile=unread, card_browser_profile=unread)
    # The CDP default that isolate gives a broker with a CDP profile (serve defaults to the extension on macOS).
    options.setdefault('default_fill_route', 'cdp')
    return Broker(Vault(list(entries)), RecordingTyper(), **options)


# ----- the wire: one descriptor with one message ----------------------------------------------------


def test_one_descriptor_goes_with_a_message_and_is_close_on_exec():
    a, b = socket.socketpair()
    kept, witness = socket.socketpair()
    with a, b, witness:
        send_message(a, {'action': 'ping'}, fds=(kept.fileno(),))
        kept.close()
        value, fds = receive_message_with_fds(b)
        assert value == {'action': 'ping'} and len(fds) == 1
        assert os.get_inheritable(fds[0]) is False  # Close-on-exec: no helper process inherits it.
        copy = socket.socket(fileno=fds[0])
        copy.sendall(b'x')
        assert witness.recv(1) == b'x'
        copy.close()
        assert closed(witness)


@pytest.mark.parametrize('count', [2, 3])
def test_more_than_one_descriptor_is_refused_and_every_copy_closed(count):
    a, b = socket.socketpair()
    pairs = [socket.socketpair() for _ in range(count)]
    with a, b:
        send_message(a, {'action': 'ping'}, fds=[kept.fileno() for kept, _ in pairs])
        for kept, _ in pairs:
            kept.close()
        before = open_count()
        with pytest.raises(ProtocolError):
            receive_message_with_fds(b)
        assert open_count() == before
    for _, witness in pairs:
        assert closed(witness)
        witness.close()


class Recorded:
    """A socket whose first read returns the given control messages and flags."""

    def __init__(self, data, ancillary, flags):
        self.data, self.ancillary, self.flags = data, ancillary, flags

    def settimeout(self, value):
        pass

    def recvmsg(self, size, space, flags):
        assert flags == RECEIVE_FLAGS
        chunk, self.data = self.data[:size], self.data[size:]
        ancillary, self.ancillary = self.ancillary, []
        flags, self.flags = self.flags, 0
        return chunk, ancillary, flags, None


@pytest.mark.parametrize('kind', ['truncated', 'other control message'])
def test_truncated_or_other_control_data_is_refused_and_the_descriptor_closed(kind):
    kept, witness = socket.socketpair()
    fd = kept.detach()
    body = json.dumps({'action': 'ping'}).encode()
    rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]).tobytes())
    if kind == 'truncated':
        source = Recorded(struct.pack('!I', len(body)) + body, [rights], socket.MSG_CTRUNC)
    else:
        # Any control message but SCM_RIGHTS (Linux SCM_CREDENTIALS; on macOS the same number is SCM_TIMESTAMP).
        credentials = (socket.SOL_SOCKET, getattr(socket, 'SCM_CREDENTIALS', 2), struct.pack('iII', 1, 0, 0))
        source = Recorded(struct.pack('!I', len(body)) + body, [rights, credentials], 0)
    with pytest.raises(ProtocolError):
        receive_message_with_fds(source)
    assert closed(witness)
    witness.close()


def test_a_plain_read_drops_a_passed_descriptor():
    """A plain read closes a descriptor passed with the message (the kernel on Linux, the reader on macOS)."""
    a, b = socket.socketpair()
    kept, witness = socket.socketpair()
    with a, b, witness:
        send_message(a, {'action': 'ping'}, fds=(kept.fileno(),))
        kept.close()
        before = open_count()
        assert receive_message(b) == {'action': 'ping'}
        assert open_count() == before and closed(witness)


# ----- a broker of the desktop user: no socket, no DevTools path ----------------------------------------


def test_a_broker_of_the_desktop_user_takes_no_socket_and_no_devtools_path(tmp_path):
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    broker = Broker(Vault([Entry(url=TOP)]), RecordingTyper(), password_browser_profile=tmp_path / 'profile')
    stop, thread = _running(socket_path, broker)
    try:
        kept, witness = socket.socketpair()
        reply = call(socket_path, {'action': 'ping'}, fds=(kept.fileno(),))
        kept.close()
        assert reply['ok'] is True and 'cdp_handoff_protocol' not in reply and 'cdp_handoff_profiles' not in reply
        assert closed(witness)
        # A request may not name a DevTools endpoint, with or without a socket.
        assert call(socket_path, frames_request()) == CONNECTION_ERROR
        client, server = tcp_pair()
        assert call(socket_path, frames_request(), fds=(client.fileno(),)) == CONNECTION_ERROR
        client.close()
        assert closed(server)
        assert broker.dispatch(frames_request()) == CONNECTION_ERROR
    finally:
        stop.set()
        thread.join(5)


# ----- a broker in its own account --------------------------------------------------------------------


def test_an_isolated_broker_pins_over_the_passed_socket_and_fills_over_the_same_connection(
        tmp_path, isolated, chrome):
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    broker = isolated_broker(tmp_path, [Entry(url=TOP)])
    stop, thread = _running(socket_path, broker)
    try:
        connection = chrome.connect()
        pin = call(socket_path, password_pin(), fds=(connection.fileno(),))
        connection.close()
        assert pin['ok'] and pin['target_delivery'] == 'chromium-password-dom-v1', pin
        assert fill_password(broker, pin['target']) == dict(ok=True, filled='password',
                                                           target_delivery='chromium-password-dom-v1')
        # One connection, made by the CLI: the broker opened none itself.
        assert chrome.accepted == 1 and [value[2] for value in chrome.page.delivered] == [Entry.password]
        assert chrome.before_handshake[0].startswith(b'GET ' + PATH.encode() + b' HTTP/1.1\r\n')
        assert not (tmp_path / 'profile-of-the-desktop-user').exists()
    finally:
        stop.set()
        thread.join(5)


def test_an_isolated_broker_lists_frames_over_the_passed_socket(tmp_path, isolated, chrome):
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    stop, thread = _running(socket_path, isolated_broker(tmp_path))
    try:
        connection = chrome.connect()
        listing = call(socket_path, frames_request(), fds=(connection.fileno(),))
        connection.close()
        assert listing['ok'] and listing['page_id'] == PAGE and listing['main_frame_id'] == FRAME, listing
        assert chrome.accepted == 1 and 'Target.getTargets' in chrome.methods
    finally:
        stop.set()
        thread.join(5)


@pytest.mark.parametrize('payload, count', [
    (dict(action='search', devtools_path=PATH), 1),  # not a pin request
    (password_pin(route='extension'), 1),  # the extension route needs no connection
    (password_pin(devtools_path=None), 1),  # no DevTools path
    (password_pin(devtools_path='/devtools/page/synthetic'), 1),  # not a browser endpoint
    (password_pin(devtools_path=PATH + '/../json'), 1),
    (password_pin(), 2),  # more than one socket
    (password_pin(), 0),  # a DevTools path without a socket
])
def test_an_isolated_broker_refuses_a_socket_it_does_not_take_and_closes_it(tmp_path, isolated, chrome, payload,
                                                                           count):
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    stop, thread = _running(socket_path, isolated_broker(tmp_path, [Entry(url=TOP)]))
    try:
        pairs = [tcp_pair() for _ in range(count)]
        assert call(socket_path, payload, fds=[client.fileno() for client, _ in pairs]) == CONNECTION_ERROR
        for client, server in pairs:
            client.close()
            assert closed(server)  # Closed, and not one byte written to it.
        assert chrome.accepted == 0
    finally:
        stop.set()
        thread.join(5)


@pytest.mark.parametrize('count', [0, 2])
def test_a_pin_request_takes_exactly_one_socket(isolated, count):
    pairs = [tcp_pair() for _ in range(count)]
    fds = [client.detach() for client, _ in pairs]
    with pytest.raises(devtools_handoff.HandoffRefused):
        devtools_handoff.accept(password_pin(), fds, 'cdp')
    assert len(fds) == count  # The caller closes them all.
    for fd in fds:
        os.close(fd)
    for _, server in pairs:
        assert closed(server)


def test_a_request_without_socket_or_path_passes_unchanged(isolated):
    request = {'action': 'pin-password-target', 'route': 'cdp'}
    assert devtools_handoff.accept(request, [], 'cdp') == (request, None)


def test_only_the_served_user_may_pass_a_socket(tmp_path, serving_other):
    """The broker account itself (this test's peer) is allowed on the socket, but passes no socket."""
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    stop, thread = _running(socket_path, isolated_broker(tmp_path))
    try:
        client, server = tcp_pair()
        assert call(socket_path, frames_request(), fds=(client.fileno(),)) == CONNECTION_ERROR
        client.close()
        assert closed(server)
        kept, witness = socket.socketpair()
        assert call(socket_path, {'action': 'ping'}, fds=(kept.fileno(),))['ok'] is True
        kept.close()
        assert closed(witness)
    finally:
        stop.set()
        thread.join(5)


def checked(fd):
    try:
        connection = devtools_handoff.checked_socket(fd)
    except TargetError:
        return None
    return connection


def test_the_passed_socket_must_be_a_connected_loopback_tcp_socket_of_the_served_user(isolated):
    client, server = tcp_pair()
    connection = checked(client.detach())
    assert connection is not None and connection.getpeername() == server.getsockname()
    connection.close()
    assert closed(server)


def udp_twin():
    """A UDP socket with the two ports of a TCP connection of this user, and that connection's server end."""
    client, server = tcp_pair()
    twin = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    twin.bind(client.getsockname())
    twin.connect(client.getpeername())
    return twin, server, client


@pytest.mark.parametrize('kind', ['pipe', 'unix', 'udp', 'unconnected', 'listening', 'ipv6', 'not loopback'])
def test_the_broker_refuses_and_closes_every_other_descriptor(isolated, kind):
    keep = []
    if kind == 'pipe':
        fd, other = os.pipe()
        keep.append(other)
    elif kind == 'unix':
        one, two = socket.socketpair()
        fd = one.detach()
        keep.append(two)
    elif kind == 'udp':
        # The kernel's TCP table has a row with these ports: only the protocol check refuses it.
        twin, server, client = udp_twin()
        fd = twin.detach()
        keep += [server, client]
    elif kind == 'unconnected':
        fd = socket.socket().detach()
    elif kind == 'listening':
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        fd = listener.detach()
    elif kind == 'ipv6':
        try:
            listener = socket.socket(socket.AF_INET6)
            listener.bind(('::1', 0))
        except OSError:
            pytest.skip('no IPv6 loopback')
        listener.listen(1)
        keep.append(listener)
        fd = socket.create_connection(listener.getsockname()[:2], timeout=5).detach()
    else:
        with socket.socket() as listener:
            try:
                listener.bind(('127.0.0.2', 0))
            except OSError:
                pytest.skip('127.0.0.2 is not a local address here (macOS has only 127.0.0.1)')
            listener.listen(1)
            client = socket.create_connection(listener.getsockname(), timeout=5)
            server, _ = listener.accept()
        fd = client.detach()
        keep.append(server)
    assert checked(fd) is None
    with pytest.raises(OSError):
        os.fstat(fd)  # Closed.
    for item in keep:
        os.close(item) if isinstance(item, int) else item.close()


def test_a_server_side_of_another_user_gets_no_byte(serving_other):
    """The served user is OTHER; this test's own listener does not belong to them."""
    client, server = tcp_pair()
    passed = devtools_handoff.PassedDevTools(client.detach(), PATH)
    with pytest.raises(TargetError):
        passed.devtools_endpoint()
    passed.close()
    assert closed(server)


def test_a_passed_connection_serves_one_pin_only(isolated):
    client, server = tcp_pair()
    port = server.getsockname()[1]
    passed = devtools_handoff.PassedDevTools(client.detach(), PATH)
    assert passed.devtools_endpoint() == f'ws://127.0.0.1:{port}{PATH}'
    with pytest.raises(TargetError):
        passed.devtools_endpoint()
    taken = passed.open_verified_socket()
    with pytest.raises(TargetError):
        passed.open_verified_socket()
    passed.close()
    taken.sendall(b'x')  # The CDP client owns the socket now; close() did not take it.
    assert server.recv(1) == b'x'
    taken.close()
    assert closed(server)


def test_an_unused_passed_connection_is_closed_at_the_end_of_the_request(isolated):
    client, server = tcp_pair()
    passed = devtools_handoff.PassedDevTools(client.detach(), PATH)
    with devtools_handoff.offered(passed):
        assert devtools_handoff.current() is passed
    assert devtools_handoff.current() is None and closed(server)


def test_an_isolated_slot_pin_checks_only_the_slot_name(tmp_path, isolated, chrome):
    # The broker account cannot read the slots: this root does not even exist.
    broker = isolated_broker(tmp_path, [Entry(url=TOP)], browser_profile_root=tmp_path / 'missing-root')
    request = {k: v for k, v in password_pin(browser_slot='slot3').items() if k != 'devtools_path'}
    passed = devtools_handoff.PassedDevTools(chrome.connect().detach(), PATH)
    with devtools_handoff.offered(passed):
        pin = broker.dispatch(request)
    assert pin['ok'], pin
    assert fill_password(broker, pin['target'])['ok'] and chrome.accepted == 1
    # Without a socket, the refusal names the missing connection; a bad name is still refused.
    assert broker.dispatch(request) == {'ok': False, 'error': MISSING}
    assert broker.dispatch({**request, 'browser_slot': '../slot3'})['error'] == (
        'browser slot invalid: use a slot name such as slot1')
    status = broker.dispatch({'action': 'ping'})
    assert status['browser_profile_root'] == str(tmp_path / 'missing-root') and 'browser_slots_live' not in status


CARD_PIN = dict(action='pin-card-target', card_protocol=1, page_id=PAGE, frame_id=FRAME, top_url=TOP, frame_url=TOP,
                selector='#field', field='cc-number')


@pytest.mark.parametrize('request_', [
    {k: v for k, v in password_pin().items() if k != 'devtools_path'},
    {k: v for k, v in frames_request().items() if k != 'devtools_path'},
    CARD_PIN,
    {**CARD_PIN, 'action': 'pin-identity-target', 'identity_protocol': 1, 'field': 'tel'},
    {**CARD_PIN, 'action': 'pin-code-target', 'sms_protocol': 1, 'field': 'one-time-code'},
    dict(action='capture-page-shape', shape_protocol=1, page_id=PAGE, frame_id=FRAME, top_url=TOP, frame_url=TOP,
         selector='#field', kind='card', field='cc-number'),
], ids=lambda request: request['action'])
def test_an_isolated_cdp_pin_without_a_socket_names_the_missing_connection(tmp_path, isolated, request_):
    broker = isolated_broker(tmp_path, [Entry(url=TOP)])
    request = {k: v for k, v in request_.items() if k != 'card_protocol' or request_['action'] == 'pin-card-target'}
    assert broker.dispatch(request) == {'ok': False, 'error': MISSING}
    assert browser_slots.valid_message(MISSING)  # The card, identity and code CLIs print it.


SHAPE = dict(action='capture-page-shape', shape_protocol=1, page_id=PAGE, frame_id=FRAME, top_url=TOP, frame_url=TOP,
             selector='#field', kind='card', field='cc-number')
CARD_TRANSPORT = [CARD_PIN, {k: v for k, v in CARD_PIN.items() if k != 'card_protocol'} | {
    'action': 'pin-identity-target', 'identity_protocol': 1, 'field': 'tel'},
    {k: v for k, v in CARD_PIN.items() if k != 'card_protocol'} | {
    'action': 'pin-code-target', 'sms_protocol': 1, 'field': 'one-time-code'}, SHAPE]


@pytest.mark.parametrize('setup', ['profile', 'slot', 'cdp over the extension default'])
@pytest.mark.parametrize('request_', CARD_TRANSPORT, ids=lambda request: request['action'])
def test_an_isolated_broker_serves_each_card_transport_request_over_the_passed_socket(tmp_path, isolated, request_,
                                                                                         setup):
    """Card, identity and code pins and a page shape use the passed connection (browser_card.CDP)."""
    chrome = DevTools(CardPage())
    request = dict(request_)
    if setup == 'slot':
        broker = isolated_broker(tmp_path, browser_profile_root=tmp_path / 'missing-root')
        request['browser_slot'] = 'slot2'
    else:
        unread = tmp_path / 'profile-of-the-desktop-user'
        broker = isolated_broker(tmp_path, password_browser_profile=unread, card_browser_profile=unread,
                                 **({'default_fill_route': 'extension'} if setup != 'profile' else {}))
    if request['action'] != 'capture-page-shape':
        request['route'] = 'cdp'  # As the CLI sends it with a passed socket.
    socket_path = tmp_path / 'run' / 'akdbx.sock'
    stop, thread = _running(socket_path, broker)
    try:
        connection = chrome.connect()
        reply = call(socket_path, {**request, 'devtools_path': PATH}, fds=(connection.fileno(),))
        connection.close()
        if request['action'] == 'capture-page-shape':
            assert reply['ok'] and reply['shape'] == CardPage.SHAPE and reply['reasons'] == [], reply
        else:
            assert reply['ok'] and reply['field'] == request['field'] and len(reply['target']) == 64, reply
        # One connection, made by the CLI: the broker opened none and made the handshake on it.
        assert chrome.accepted == 1
        assert chrome.before_handshake[0].startswith(b'GET ' + PATH.encode() + b' HTTP/1.1\r\n')
        assert 'Target.getTargetInfo' in chrome.methods
    finally:
        stop.set()
        thread.join(5)
        chrome.close()


@pytest.mark.parametrize('locked', [False, True], ids=['unlocked', 'locked'])
def test_an_isolated_broker_refuses_the_routes_that_reach_the_desktop(tmp_path, isolated, locked):
    typer = RecordingTyper()
    # A locked broker gives the same fixed refusal: no unlock for a route that it cannot serve.
    broker = Broker(None if locked else Vault([Entry(url=TOP)]), typer)
    assert broker.locked is locked
    not_started = {'ok': False, 'delivery': 'not-started'}
    assert broker.dispatch(dict(action='pin-target', target_protocol=1, pid=1, window=1)) == {
        **not_started, 'error': devtools_handoff.WINDOW_REFUSAL}
    for action in ('list-native-fields', 'pin-native-target'):
        assert broker.dispatch(dict(action=action)) == {**not_started, 'error': devtools_handoff.NATIVE_REFUSAL}
    for action in ('android-devices', 'android-inspect', 'android-pin', 'android-request-app-approval'):
        assert broker.dispatch(dict(action=action)) == {'ok': False, 'error': devtools_handoff.ANDROID_REFUSAL}
    assert broker.dispatch(dict(action='android-google-sign-in')) == {
        **not_started, 'error': devtools_handoff.ANDROID_REFUSAL}
    assert typer.events == []
    # The CLIs accept these fixed refusals.
    assert native_cli.valid({**not_started, 'error': devtools_handoff.NATIVE_REFUSAL}, 'pin-native-target', None)
    from akdbx import android_cli
    assert android_cli.valid('pin', {'ok': False, 'error': devtools_handoff.ANDROID_REFUSAL})
    assert android_cli.valid('google-sign-in', {**not_started, 'error': devtools_handoff.ANDROID_REFUSAL})


def test_an_isolated_broker_does_not_offer_the_routes_that_it_refuses(tmp_path, isolated, monkeypatch):
    status = Broker(Vault([Entry(url=TOP)]), RecordingTyper()).dispatch({'action': 'ping'})
    assert status['native_field_supported'] is False and status['native_field_modes'] == []
    assert status['target_fill_modes'] == [] and 'target_slot_protocol' not in status
    assert status['android_devices_configured'] is False and status['android_fill_modes'] == []
    assert not (status['android_managed_emulators'] or status['android_generated_password']
                or status['android_pending_totp'])
    # The Android credential provider pairs over HTTPS, not adb: it is not refused.
    assert devtools_handoff.refusal('android-pair') is None and devtools_handoff.refusal('android-unpair') is None
    assert not {'native', 'window'} & set(status['sms_fill_routes'])
    # A broker of the desktop user itself is unchanged.
    monkeypatch.setattr(runtime, '_client_uid', None)
    own = Broker(Vault([Entry(url=TOP)]), RecordingTyper()).dispatch({'action': 'ping'})
    assert target.capabilities().items() <= own.items()
    assert ('target_slot_protocol' in own) == ('target_slot_protocol' in target.capabilities())


def test_the_cli_names_the_isolation_for_a_native_or_slot_window_pin(monkeypatch, capsys):
    """Not "upgrade the broker": the routes are not available with a broker in its own account."""
    caps = dict(ok=True, cdp_handoff_protocol=1, native_field_protocol=1, native_field_supported=False,
                native_field_delivery='x', target_fill_required=True, target_fill_protocol=1, browser_slot_protocol=1)
    sent = []

    def request(path, payload, **options):
        sent.append(payload['action'])
        return caps
    monkeypatch.setattr(cli, 'request', request)
    cli.main(['list-native-fields', '--pid', '1'])
    assert json.loads(capsys.readouterr().out) == {'ok': False, 'error': devtools_handoff.NATIVE_REFUSAL,
                                                   'delivery': 'not-started'}
    cli.main(['pin-target', '--pid', '1', '--window', '2', '--browser-slot', 'slot1'])
    assert json.loads(capsys.readouterr().out) == {'ok': False, 'error': devtools_handoff.WINDOW_REFUSAL}
    assert sent == ['ping', 'ping']  # Nothing but the status was sent.


def test_the_cli_lists_the_slots_that_an_isolated_broker_cannot_read(private_tmp, chrome, monkeypatch, capsys):
    root = private_tmp / 'slots'
    root.mkdir(mode=0o700)
    for name in ('slot1', 'slot2'):
        (root / name).mkdir(mode=0o700)
    chrome.publish(root / 'slot2')
    monkeypatch.setattr(cli, 'request', lambda path, payload, **options: dict(
        ok=True, cdp_handoff_protocol=1, browser_profile_root=str(root), browser_slots=[]))
    cli.main(['status'])
    status = json.loads(capsys.readouterr().out)
    assert status['browser_slots'] == ['slot1', 'slot2'] and status['browser_slots_live'] == ['slot2']
    # The broker's own refusals send the user to that status, and the card and identity CLIs accept them.
    monkeypatch.setattr(runtime, '_client_uid', os.getuid())
    from akdbx import card_cli, identity_cli
    unread = browser_slots.BrowserSlots(private_tmp / 'unread')
    with pytest.raises(browser_slots.SlotError) as unknown:
        unread.profile('slot3')
    for refusal in (str(unread.required()), str(unknown.value)):
        assert refusal.endswith('(slots: run akdbx status to list them)'), refusal
        response = {'ok': False, 'error': refusal}
        assert card_cli.valid_receipt('pin-card-target', response, None)
        assert identity_cli.valid_receipt(type('Args', (), {'command': 'pin-identity-target'})(), response)
    # A broker of this user lists its slots itself.
    monkeypatch.setattr(cli, 'request', lambda path, payload, **options: dict(
        ok=True, browser_profile_root=str(root), browser_slots=['slot1']))
    cli.main(['status'])
    assert json.loads(capsys.readouterr().out)['browser_slots'] == ['slot1']


def test_an_isolated_broker_publishes_absolute_profiles(tmp_path, isolated, monkeypatch):
    monkeypatch.chdir(tmp_path)
    status = Broker(None, RecordingTyper(), password_browser_profile='relative',
                    card_browser_profile='relative').dispatch({'action': 'ping'})
    assert set(status['cdp_handoff_profiles'].values()) == {str(tmp_path / 'relative')}


def test_an_isolated_broker_names_the_profile_of_each_pin_request(tmp_path, isolated):
    password, card = tmp_path / 'password-profile', tmp_path / 'card-profile'
    status = Broker(None, RecordingTyper(), password_browser_profile=password,
                    card_browser_profile=card).dispatch({'action': 'ping'})
    assert status['cdp_handoff_protocol'] == 1
    assert status['cdp_handoff_profiles'] == {
        'pin-password-target': str(password), 'list-password-frames': str(password),
        'pin-card-target': str(card), 'capture-page-shape': str(card),
        'pin-identity-target': str(password), 'pin-code-target': str(password)}


# ----- the CLI of the desktop user --------------------------------------------------------------------


def test_the_cli_connects_to_the_named_profile_and_passes_the_socket(private_tmp, chrome, monkeypatch, capsys):
    profile = private_tmp / 'chrome'
    profile.mkdir(mode=0o700)
    chrome.publish(profile)
    monkeypatch.delenv('AGENT_DESKTOP_SLOT', raising=False)
    monkeypatch.setattr(devtools_handoff, 'other_account', lambda uid: True)
    sent = []

    def request(path, payload, **options):
        if payload['action'] == 'ping':
            return dict(ok=True, password_frame_protocol=1, password_frame_policy='same-site-chain-v1',
                        default_fill_route='cdp', cdp_handoff_protocol=1,
                        cdp_handoff_profiles={'list-password-frames': str(profile)})
        handoff = options.pop('handoff')
        sent.append((payload, handoff.getpeername()[1]))
        handoff.close()
        return {'ok': False, 'error': 'frame list unavailable: page missing, ambiguous, changed or unsupported'}

    monkeypatch.setattr(cli, 'request', request)
    cli.main(['list-password-frames', '--top-url', TOP])
    capsys.readouterr()
    assert sent == [({'action': 'list-password-frames', 'password_protocol': 1, 'frame_protocol': 1, 'top_url': TOP,
                      'route': 'cdp', 'devtools_path': PATH}, chrome.port)]
    # The CLI can close its socket before the listener thread runs. Wait
    # for the listener to record the connection and the bytes it received.
    for _ in range(100):
        if chrome.before_handshake:
            break
        threading.Event().wait(0.02)
    assert chrome.accepted == 1
    assert chrome.before_handshake == [b'']


def test_a_broker_of_the_same_user_gets_no_socket_from_the_cli(private_tmp, chrome, monkeypatch, capsys):
    """Without a broker in another account, the request is as before."""
    monkeypatch.delenv('AGENT_DESKTOP_SLOT', raising=False)
    sent = []

    def request(path, payload, **options):
        if payload['action'] == 'ping':
            return dict(ok=True, password_frame_protocol=1, password_frame_policy='same-site-chain-v1')
        sent.append((payload, options))
        return {'ok': False, 'error': 'frame list unavailable: page missing, ambiguous, changed or unsupported'}

    monkeypatch.setattr(cli, 'request', request)
    cli.main(['list-password-frames', '--top-url', TOP])
    capsys.readouterr()
    assert [payload for payload, _ in sent] == [{'action': 'list-password-frames', 'password_protocol': 1,
                                                 'frame_protocol': 1, 'top_url': TOP}]
    assert 'handoff' not in sent[0][1] and chrome.accepted == 0


@pytest.mark.parametrize('case', ['writable file', 'no file', 'foreign port', 'old broker'])
def test_the_cli_sends_nothing_when_it_cannot_pass_a_checked_connection(private_tmp, chrome, monkeypatch, case):
    profile = private_tmp / 'chrome'
    profile.mkdir(mode=0o700)
    chrome.publish(profile)
    caps = dict(cdp_handoff_protocol=1, cdp_handoff_profiles={'pin-password-target': str(profile)})
    if case == 'writable file':
        (profile / 'DevToolsActivePort').chmod(0o622)
    elif case == 'no file':
        (profile / 'DevToolsActivePort').unlink()
    elif case == 'foreign port':
        from akdbx import cdp_peer

        def foreign(connection, uid=None):
            raise cdp_peer.PeerError()
        monkeypatch.setattr(devtools_handoff.cdp_peer, 'verify_peer', foreign)
    else:
        caps = {}
    payload = {'action': 'pin-password-target'}
    with pytest.raises(devtools_handoff.Unavailable) as refused:
        devtools_handoff.client_handoff(OTHER, caps, payload, 'cdp')
    expected = {'writable file': devtools_handoff.PROFILE_REFUSAL, 'no file': devtools_handoff.PROFILE_REFUSAL,
                'foreign port': devtools_handoff.PORT_REFUSAL, 'old broker': OLD_BROKER}[case]
    assert str(refused.value) == expected and payload == {'action': 'pin-password-target'}
    threading.Event().wait(0.1)
    # A refused port saw its connection closed without one byte.
    assert chrome.accepted == (1 if case == 'foreign port' else 0)
    assert all(data == b'' for data in chrome.before_handshake)


def test_the_cli_passes_nothing_for_the_extension_route_or_a_broker_of_its_own_user(chrome):
    caps = dict(cdp_handoff_protocol=1, cdp_handoff_profiles={'pin-password-target': '/nonexistent'})
    assert devtools_handoff.client_handoff(OTHER, caps, {'action': 'pin-password-target'}, 'extension') == {}
    assert devtools_handoff.client_handoff(os.getuid(), caps, {'action': 'pin-password-target'}, 'cdp') == {}
    assert devtools_handoff.client_handoff(OTHER, caps, {'action': 'search'}, 'cdp') == {}
    assert chrome.accepted == 0


def test_the_cli_closes_its_copy_before_the_reply(tmp_path, chrome, monkeypatch):
    """The broker gets the only copy: Chrome's side reads end of file as soon as the broker closes it."""
    folder = tmp_path / 'run'
    folder.mkdir(mode=0o700)
    socket_path = folder / 'akdbx.sock'
    monkeypatch.setattr(cli, '_validate_socket_path',
                        lambda path, uid: (path, os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)))
    monkeypatch.setattr(cli, '_peer_credentials', lambda client: (1, OTHER, 1))
    seen = {}
    accepted = threading.Event()
    server_side = []

    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        handoff = socket.create_connection(listener.getsockname(), timeout=5)
        chrome_side, _ = listener.accept()

    def broker():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(socket_path))
            server.listen(1)
            accepted.set()
            connection, _ = server.accept()
            with connection:
                request, fds = receive_message_with_fds(connection)
                seen['request'], seen['fds'] = request, len(fds)
                os.close(fds[0])
                # Before the reply: the CLI's copy must already be closed.
                seen['closed_before_reply'] = closed(chrome_side)
                send_message(connection, {'ok': True})
        server_side.append(True)

    thread = threading.Thread(target=broker, daemon=True)
    thread.start()
    assert accepted.wait(5)
    assert cli.request(socket_path, {'action': 'list-password-frames'}, broker_uid=OTHER, handoff=handoff) == {
        'ok': True}
    thread.join(5)
    assert seen == {'request': {'action': 'list-password-frames'}, 'fds': 1, 'closed_before_reply': True}
    assert handoff.fileno() == -1
    chrome_side.close()


def test_the_cli_never_passes_a_socket_to_a_broker_of_its_own_user(tmp_path):
    client, server = tcp_pair()
    with pytest.raises(ValueError):
        cli.request(tmp_path / 'akdbx.sock', {'action': 'list-password-frames'}, broker_uid=os.getuid(),
                    handoff=client)
    assert client.fileno() == -1 and closed(server)


def test_the_card_cli_passes_the_socket_for_a_cdp_card_pin(private_tmp, chrome, monkeypatch, capsys):
    """The card CLI passes the socket for a CDP card pin of a broker in another account."""
    profile = private_tmp / 'chrome'
    profile.mkdir(mode=0o700)
    chrome.publish(profile)
    monkeypatch.delenv('AGENT_DESKTOP_SLOT', raising=False)
    monkeypatch.setattr(devtools_handoff, 'other_account', lambda uid: True)
    sent = []

    def request(path, payload, **options):
        if payload['action'] == 'ping':
            return dict(ok=True, locked=False, cards_supported=True, card_protocol=1, card_browser_configured=True,
                        card_delivery='cdp-card-element-v1', card_frame_protocol=1, card_field_purpose_protocol=1,
                        default_fill_route='cdp',
                        cdp_handoff_protocol=1, cdp_handoff_profiles={'pin-card-target': str(profile)})
        handoff = options.pop('handoff', None)
        sent.append((payload.get('devtools_path'), payload.get('route'), handoff is not None))
        if handoff is not None:
            handoff.close()
        return {'ok': False, 'error': devtools_handoff.MISSING}

    monkeypatch.setattr(cli, 'request', request)
    cli.main(['pin-card-target', '--page-id', PAGE, '--frame-id', FRAME, '--top-url', TOP, '--frame-url', TOP,
              '--selector', '#number', '--field', 'cc-number'])
    output = capsys.readouterr().out
    assert sent == [(PATH, 'cdp', True)], output
    assert json.loads(output) == {'ok': False, 'error': devtools_handoff.MISSING}


@pytest.mark.parametrize('action', sorted(devtools_handoff.ACTIONS))
def test_the_cli_keeps_the_card_transport_checks(private_tmp, chrome, action):
    """A hard-linked DevToolsActivePort fails the card transport's checks, as without isolation (on macOS, every
    transport's)."""
    profile = private_tmp / 'chrome'
    profile.mkdir(mode=0o700)
    chrome.publish(profile)
    os.link(profile / 'DevToolsActivePort', private_tmp / 'second-name')
    caps = dict(cdp_handoff_protocol=1, cdp_handoff_profiles={action: str(profile)})
    payload = {'action': action}
    if action in devtools_handoff.CARD_ACTIONS or MACOS:
        with pytest.raises(devtools_handoff.Unavailable) as refused:
            devtools_handoff.client_handoff(OTHER, caps, payload, 'cdp')
        assert str(refused.value) == devtools_handoff.PROFILE_REFUSAL and chrome.accepted == 0
    else:
        # The password transport takes it, as a broker of the desktop user does.
        devtools_handoff.client_handoff(OTHER, caps, payload, 'cdp')['handoff'].close()
        assert payload[devtools_handoff.FIELD] == PATH


@pytest.mark.skipif(MACOS, reason='POSIX ACLs; macOS ACL entries above a profile: test_macos_native.py')
@pytest.mark.parametrize('action', ['pin-password-target', 'pin-card-target'])
@pytest.mark.parametrize('writer', ['broker account', 'inherited from isolate', 'another user', 'group'])
def test_the_broker_accounts_acl_entry_above_the_profile_is_allowed(private_tmp, chrome, action, writer):
    """isolate gives the broker account write access to the vault folder: a profile below it still works."""
    from akdbx import posix_acl
    vault_folder = private_tmp / 'vault-folder'
    vault_folder.mkdir(mode=0o700)
    profile = vault_folder / 'chrome'
    profile.mkdir(mode=0o700)
    chrome.publish(profile)
    fd = os.open(vault_folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if writer == 'group':
            os.fchmod(fd, 0o770)
        elif writer == 'inherited from isolate':
            # What isolate gives the vault folder; a folder made later below it inherits both default entries.
            try:
                posix_acl.grant(fd, OTHER, 7)
                posix_acl.grant(fd, OTHER, 6, default=True)
                posix_acl.grant(fd, os.getuid(), 6, default=True)
            except posix_acl.AclError:
                pytest.skip('this file system keeps no POSIX ACL')
        else:
            try:
                posix_acl.grant(fd, OTHER if writer == 'broker account' else OTHER + 1, 7)
            except posix_acl.AclError:
                pytest.skip('this file system keeps no POSIX ACL')
    finally:
        os.close(fd)
    assert vault_folder.stat().st_mode & 0o070 == 0o070  # The mask makes it look group-writable.
    if writer == 'inherited from isolate':
        profiles = vault_folder / 'profiles'
        os.mkdir(profiles, 0o777)  # as mkdir makes it
        profile = profiles / 'chrome'
        profile.mkdir(mode=0o700)
        chrome.publish(profile)
        fd = os.open(profiles, os.O_RDONLY | os.O_DIRECTORY)
        try:
            entries = posix_acl.read(fd)
        finally:
            os.close(fd)
        assert {(posix_acl.USER, OTHER), (posix_acl.USER, os.getuid())} <= {
            (tag, ident) for tag, perm, ident in entries if perm & posix_acl.WRITE}
        assert profiles.stat().st_mode & 0o020
    caps = dict(cdp_handoff_protocol=1, cdp_handoff_profiles={action: str(profile)})
    payload = {'action': action}
    if writer in {'broker account', 'inherited from isolate'}:
        devtools_handoff.client_handoff(OTHER, caps, payload, 'cdp')['handoff'].close()
        assert payload[devtools_handoff.FIELD] == PATH and chrome.accepted == 1
    else:
        with pytest.raises(devtools_handoff.Unavailable) as refused:
            devtools_handoff.client_handoff(OTHER, caps, payload, 'cdp')
        assert str(refused.value) == devtools_handoff.PROFILE_REFUSAL and chrome.accepted == 0
