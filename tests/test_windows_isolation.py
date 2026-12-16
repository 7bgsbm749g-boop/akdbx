"""Windows broker in its own account (serve --client-sid): pipe access, owner check and trust file.

These run as one account. tests/test_windows_isolated_broker.py starts a real broker
as a second account (GitHub Actions only).
"""
import json
import socket
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

if sys.platform != 'win32':
    pytest.skip('native Windows APIs required', allow_module_level=True)

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32security

from akdbx import (browser_slots, broker as broker_module, cli, client_trust, devtools_handoff, runtime,
                   windows_rpc as rpc, windows_security as security)
from akdbx.broker import Broker
from akdbx.protocol import receive_message, send_message
from akdbx.secrets_capture import SecretCaptures
from akdbx.sink_helper import SinkError

OWN = security.current_identity()[0]
# A user account that exists on every Windows computer and is not this one: the built-in Administrator (RID 500),
# or Guest (RID 501) where this user is RID 500, as on GitHub's Windows runners. A local account's SID is the
# machine's prefix and a RID.
MACHINE = OWN.rsplit('-', 1)[0]
OTHER_USER = next(MACHINE + rid for rid in ('-500', '-501') if MACHINE + rid != OWN)


def _sddl_attributes(sddl):
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
    attributes.bInheritHandle = False
    return attributes


def _pipe(sddl):
    name = rpc.PREFIX + 'akdbx-test-' + uuid.uuid4().hex
    handle = win32pipe.CreateNamedPipe(
        name, win32pipe.PIPE_ACCESS_DUPLEX | 0x00080000,
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8,
        4, 65536, 65536, 1000, _sddl_attributes(sddl))
    return name, handle


def _echo(handle, received):
    """Serve one client: read one framed request and answer it."""
    try:
        win32pipe.ConnectNamedPipe(handle, None)
    except pywintypes.error as exc:
        if exc.winerror != 535:
            return
    try:
        _, header = win32file.ReadFile(handle, 4)
        _, body = win32file.ReadFile(handle, int.from_bytes(header, 'big'))
        received.append(json.loads(body))
        answer = json.dumps({'ok': True}).encode()
        win32file.WriteFile(handle, len(answer).to_bytes(4, 'big') + answer)
    except pywintypes.error:
        pass


@pytest.fixture
def as_isolated(monkeypatch):
    """This process acts as a broker in its own account that serves another user."""
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
    return OTHER_USER


# ----- pipe access ------------------------------------------------------------------------------------


def test_the_desktop_user_gets_read_and_write_but_not_a_new_instance():
    descriptor = security.pipe_attributes(OTHER_USER).SECURITY_DESCRIPTOR
    assert win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) == OWN
    dacl = descriptor.GetSecurityDescriptorDacl()
    aces = {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1] for i in range(dacl.GetAceCount())}
    assert aces == {OWN: 0x1F01FF, 'S-1-5-18': 0x1F01FF, OTHER_USER: security.PIPE_CLIENT_ACCESS}
    assert not security.PIPE_CLIENT_ACCESS & 0x4  # FILE_APPEND_DATA is FILE_CREATE_PIPE_INSTANCE on a pipe
    control, _ = descriptor.GetSecurityDescriptorControl()
    assert control & win32security.SE_DACL_PROTECTED
    # A broker of the desktop user keeps its private pipe.
    plain = security.pipe_attributes(None).SECURITY_DESCRIPTOR.GetSecurityDescriptorDacl()
    assert {win32security.ConvertSidToStringSid(plain.GetAce(i)[2]) for i in range(plain.GetAceCount())} == {
        OWN, 'S-1-5-18'}


def test_the_agent_pipe_lets_the_desktop_user_open_it_as_windows_openssh_does():
    descriptor = security.pipe_attributes(OTHER_USER, security.AGENT_CLIENT_ACCESS).SECURITY_DESCRIPTOR
    dacl = descriptor.GetSecurityDescriptorDacl()
    aces = {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1] for i in range(dacl.GetAceCount())}
    assert aces == {OWN: 0x1F01FF, 'S-1-5-18': 0x1F01FF, OTHER_USER: security.AGENT_CLIENT_ACCESS}
    # FILE_GENERIC_READ | FILE_GENERIC_WRITE: no DELETE, WRITE_DAC or WRITE_OWNER.
    assert security.AGENT_CLIENT_ACCESS == 0x120089 | 0x120116
    assert not security.AGENT_CLIENT_ACCESS & (0x10000 | 0x40000 | 0x80000)
    # This account plays the desktop user: GENERIC_READ | GENERIC_WRITE, as Windows OpenSSH opens the agent pipe.
    name, handle = _pipe(f'O:{OWN}D:P(A;;FA;;;SY)(A;;0x{security.AGENT_CLIENT_ACCESS:x};;;{OWN})')
    try:
        client = win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                      win32con.OPEN_EXISTING, 0, None)
        client.Close()
    finally:
        handle.Close()


def test_the_agent_server_gives_only_its_pipe_the_agent_access(monkeypatch):
    import inspect
    from akdbx import ssh_agent
    # The RPC and capture pipes take the defaults: the narrower client access.
    for function in (rpc.new_pipe, rpc.accept_connections):
        assert inspect.signature(function).parameters['access'].default == security.PIPE_CLIENT_ACCESS
    calls = []
    monkeypatch.setattr(rpc, 'new_pipe', lambda name, **options: calls.append(('new', name, options)) or 'pending')
    monkeypatch.setattr(rpc, 'accept_connections',
                        lambda name, pending, dispatch, stop, **options: calls.append(('accept', pending, options)))
    endpoint = ssh_agent.default_endpoint(rpc.PREFIX + 'akdbx-alice')
    ssh_agent.AgentServer(endpoint, broker=None)._run_pipe()
    access = {'access': security.AGENT_CLIENT_ACCESS}
    assert calls == [('new', rpc.PREFIX + 'akdbx-alice-ssh', dict(first=True, **access)),
                     ('accept', 'pending', access)]


def test_an_account_with_the_client_access_connects_but_cannot_add_an_instance_or_ask_for_generic_write():
    # This account plays the desktop user: it has only PIPE_CLIENT_ACCESS on a pipe that it owns.
    name, handle = _pipe(f'O:{OWN}D:P(A;;FA;;;SY)(A;;0x{security.PIPE_CLIENT_ACCESS:x};;;{OWN})')
    received = []
    server = threading.Thread(target=_echo, args=(handle, received))
    server.start()
    try:
        with rpc.connect(name, broker_sid=OWN) as client:
            send_message(client, {'action': 'ping'})
            assert receive_message(client, deadline=time.monotonic() + 5) == {'ok': True}
        server.join(5)
        assert received == [{'action': 'ping'}]
        # No program of the desktop user can add a server instance of the broker's pipe name.
        with pytest.raises(pywintypes.error) as refused:
            win32pipe.CreateNamedPipe(name, win32pipe.PIPE_ACCESS_DUPLEX,
                                      win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_WAIT, 4, 65536, 65536, 1000, None)
        assert refused.value.winerror == 5
        # GENERIC_WRITE asks for FILE_APPEND_DATA as well: the CLI asks for FILE_WRITE_DATA.
        with pytest.raises(pywintypes.error) as denied:
            win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                 win32con.OPEN_EXISTING, 0, None)
        assert denied.value.winerror == 5
    finally:
        handle.Close()
        server.join(5)


def test_the_cli_refuses_a_pipe_that_the_broker_account_does_not_own():
    # A pipe that a program of this user made while the broker was stopped.
    name, handle = _pipe(f'O:{OWN}D:P(A;;FA;;;{OWN})(A;;FA;;;SY)')
    received = []
    server = threading.Thread(target=_echo, args=(handle, received))
    server.start()
    try:
        with pytest.raises(PermissionError, match='does not belong to the broker account'):
            rpc.connect(name, broker_sid=OTHER_USER)
        server.join(5)
        assert received == []  # Nothing was sent to it.
    finally:
        handle.Close()
        server.join(5)


def test_an_isolated_broker_takes_clients_that_the_access_list_admits(monkeypatch, as_isolated):
    def same_user_check(*_args, **_kwargs):
        raise AssertionError('a broker in its own account has no same-user peer')
    monkeypatch.setattr(rpc, 'verify_peer', same_user_check)
    name = rpc.PREFIX + 'akdbx-test-' + uuid.uuid4().hex
    pending = rpc.new_pipe(name, first=True)
    descriptor = win32security.GetSecurityInfo(pending, win32security.SE_KERNEL_OBJECT,
                                               win32security.DACL_SECURITY_INFORMATION)
    dacl = descriptor.GetSecurityDescriptorDacl()
    assert OTHER_USER in {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]) for i in range(dacl.GetAceCount())}
    stop, peers = threading.Event(), []

    def on_connection(connection):
        peers.append(connection.peer)
        with connection:
            send_message(connection, receive_message(connection, deadline=time.monotonic() + 5))

    accept = threading.Thread(target=rpc.accept_connections, args=(name, pending, on_connection, stop))
    accept.start()
    try:
        with rpc.connect(name, broker_sid=OWN) as client:
            send_message(client, {'action': 'ping'})
            assert receive_message(client, deadline=time.monotonic() + 5) == {'action': 'ping'}
        assert peers == [None]
    finally:
        stop.set()
        accept.join(5)


def test_the_isolated_broker_answers_ping_without_a_linux_peer_check(monkeypatch, as_isolated):
    def linux_only(_connection):
        raise AssertionError('Windows has no SO_PEERCRED')
    monkeypatch.setattr(broker_module, '_linux_peer_uid', linux_only)
    client, server = socket.socketpair()
    with client:
        worker = threading.Thread(target=broker_module._serve_connection, args=(server, Broker(None, object())))
        worker.start()
        send_message(client, {'action': 'ping'})
        response = receive_message(client, deadline=time.monotonic() + 10)
        worker.join(10)
    assert response['ok'] is True
    assert response['broker_own_account'] is True and response['cdp_handoff_protocol'] == devtools_handoff.PROTOCOL
    assert response['target_fill_modes'] == [] and response['native_field_supported'] is False
    assert devtools_handoff.own_account(response)


# ----- client SID --------------------------------------------------------------------------------------


@pytest.mark.parametrize('value', [OWN, 'S-1-5-18', 'S-1-5-32-544', MACHINE + '-513', MACHINE + '-987654',
                                   'S-1-5-21-1-2-3', 'not a sid', ''])
def test_the_client_sid_must_name_another_user_account(value):
    with pytest.raises(ValueError):
        security.valid_client_sid(value)


def test_another_local_user_is_a_valid_client():
    assert security.valid_client_sid(OTHER_USER) == OTHER_USER


def test_serve_refuses_an_invalid_client_sid_before_it_starts(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(runtime, '_client_sid', None)
    pipe = rpc.PREFIX + 'akdbx-test-' + uuid.uuid4().hex
    assert cli.main(['--socket', pipe, 'serve', str(tmp_path / 'unused.kdbx'), '--client-sid', OWN]) == 2
    assert '--client-sid: the client SID must name another Windows user account' in capsys.readouterr().err
    assert runtime.client_sid() is None


def test_serve_refuses_a_client_uid_on_windows(monkeypatch, tmp_path, capsys):
    pipe = rpc.PREFIX + 'akdbx-test-' + uuid.uuid4().hex
    assert cli.main(['--socket', pipe, 'serve', str(tmp_path / 'unused.kdbx'), '--client-uid', '1000']) == 2
    assert '--client-uid:' in capsys.readouterr().err


# ----- routes ------------------------------------------------------------------------------------------


@pytest.mark.parametrize('route, configured, isolated, expected', [
    ('cdp', (None, None, None), True, 'extension'),
    ('extension', (None, None, None), True, 'extension'),
    ('cdp', ('C:/cdp', None, None), True, 'cdp'),
    ('cdp', (None, 'C:/cdp', None), True, 'cdp'),
    ('cdp', (None, None, 'C:/slots'), True, 'cdp'),
    ('cdp', (None, None, None), False, 'cdp'),
])
def test_a_service_command_without_a_cdp_profile_keeps_the_extension_route(monkeypatch, route, configured, isolated,
                                                                            expected):
    # The manual service commands of docs/windows.md name no route or profile; 0.79.0-0.83.0 used the extension.
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER if isolated else None)
    assert devtools_handoff.windows_default_route(route, *configured) == expected


def test_a_cdp_pin_without_a_lent_socket_names_the_missing_connection(as_isolated):
    with pytest.raises(browser_slots.SlotError) as refused:
        browser_slots.select({'action': 'pin-password-target'}, Path('C:/profile'), None)
    assert str(refused.value) == devtools_handoff.WINDOWS_MISSING
    with pytest.raises(browser_slots.SlotError) as refused:
        browser_slots.select({'action': 'pin-card-target', browser_slots.FIELD: 'slot1'}, None,
                             browser_slots.BrowserSlots(Path('C:/slots')))
    assert str(refused.value) == devtools_handoff.WINDOWS_MISSING
    # The CLI shows it, and the refusal of a broker of 0.79.0 to 0.83.0.
    assert browser_slots.valid_message(devtools_handoff.WINDOWS_MISSING)
    assert browser_slots.valid_message(devtools_handoff.WINDOWS_CDP_REFUSAL)
    assert devtools_handoff.refusal('pin-target')['error'] == devtools_handoff.WINDOW_REFUSAL
    assert devtools_handoff.refusal('android-pin')['error'] == devtools_handoff.ANDROID_REFUSAL


def test_a_broker_of_this_user_keeps_its_cdp_pins():
    assert runtime.client_sid() is None
    request, profile, slot = browser_slots.select({'action': 'pin-password-target'}, Path('C:/profile'), None)
    assert profile == Path('C:/profile') and slot is None


def test_the_cli_lists_no_slots_for_a_windows_broker_in_its_own_account():
    caps = {'broker_own_account': True, 'browser_profile_root': 'C:\\slots'}
    assert browser_slots.client_status(caps, None) == {}


def test_an_isolated_broker_reads_its_sink_configuration(as_isolated, tmp_path):
    # 0.79.0 to 0.84.0 refused --secret-sinks here; now the configuration's own checks apply (test_windows_sinks).
    with pytest.raises(SinkError, match='invalid or unreadable private Windows sink configuration'):
        SecretCaptures(object(), tmp_path / 'missing.json')


# ----- trust file --------------------------------------------------------------------------------------


@pytest.fixture
def trust_file(monkeypatch, tmp_path):
    """A trust file read without the machine checks (they have their own tests below)."""
    path = tmp_path / 'client.json'
    monkeypatch.setattr(client_trust, 'windows_path', lambda: path)
    monkeypatch.setattr(security, 'read_machine_file', lambda target, limit: Path(target).read_bytes())

    def write(**value):
        path.write_text(json.dumps({'version': 1, **value}), encoding='utf-8')
    return write


PIPE = '\\\\.\\pipe\\akdbx-alice'


def test_the_trust_file_names_the_broker_account_pipe_and_origin(trust_file):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    assert client_trust.load() == {'broker_sid': OTHER_USER, 'socket': Path(PIPE),
                                   'unlock_origin': 'https://box.example.test',
                                   'capture_socket': Path(PIPE + '-capture')}
    assert client_trust.windows_broker_sid() == OTHER_USER
    assert cli.default_socket() == Path(PIPE)


@pytest.mark.parametrize('value', [
    dict(broker_sid=OWN, pipe=PIPE), dict(broker_sid='S-1-5-18', pipe=PIPE), dict(broker_sid=1001, pipe=PIPE),
    dict(broker_sid=OTHER_USER, pipe='\\\\.\\pipe\\other'), dict(broker_sid=OTHER_USER, pipe=PIPE + '-capture'),
    dict(broker_sid=OTHER_USER, pipe='\\\\server\\pipe\\akdbx-alice'), dict(broker_sid=OTHER_USER),
    dict(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='http://box.example.test'),
    dict(broker_sid=OTHER_USER, pipe=PIPE, socket=PIPE), dict(broker_sid=OTHER_USER, pipe=PIPE, version=2)])
def test_a_wrong_trust_file_is_refused_not_guessed(trust_file, value):
    trust_file(**value)
    with pytest.raises(client_trust.TrustError):
        client_trust.load()


def test_without_a_trust_file_the_cli_uses_its_own_broker(monkeypatch):
    absent = security.program_files() / ('akdbx-absent-' + uuid.uuid4().hex) / 'trust' / 'client.json'
    monkeypatch.setattr(client_trust, 'windows_path', lambda: absent)
    assert client_trust.load() is None and client_trust.windows_broker_sid() is None
    assert cli.default_socket() == rpc.default_pipe()


def test_the_cli_checks_the_trusted_broker_account_on_each_request(monkeypatch, trust_file):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE)
    seen = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, _):
            pass

    def connect(path, *, capture=False, broker_sid=None):
        seen.append((str(path), broker_sid))
        raise FileNotFoundError()
    monkeypatch.setattr(rpc, 'connect', connect)
    with pytest.raises(FileNotFoundError):
        cli.request(Path(PIPE), {'action': 'ping'})
    assert seen == [(PIPE, OTHER_USER)]


def test_the_trust_file_origin_is_the_cli_origin(trust_file, monkeypatch):
    monkeypatch.delenv('AKDBX_UNLOCK_ORIGIN', raising=False)
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    args = cli.parser().parse_args(['status'])
    cli.resolve_unlock_origin(args)
    assert args.unlock_origin == 'https://box.example.test'


def test_the_trust_file_must_be_the_machines(monkeypatch, tmp_path):
    # This user owns its temporary folder: a program of this user could point the CLI at its own pipe.
    path = tmp_path / 'client.json'
    path.write_text(json.dumps({'version': 1, 'broker_sid': OTHER_USER, 'pipe': PIPE}), encoding='utf-8')
    monkeypatch.setattr(client_trust, 'windows_path', lambda: path)
    with pytest.raises(client_trust.TrustError, match='must belong to the system or Administrators'):
        client_trust.load()


def test_the_trust_file_is_under_program_files():
    path = client_trust.windows_path()
    assert path.parent.parent.parent == security.program_files()
    assert path.parts[-3:] == ('akdbx', 'trust', f'client-{OWN}.json')


def test_a_machine_file_is_read_through_its_held_folders():
    hosts = Path(win32api.GetSystemDirectory()) / 'drivers' / 'etc' / 'hosts'
    assert security.read_machine_file(hosts, limit=1 << 20) == hosts.read_bytes()
    with pytest.raises(ValueError):
        security.read_machine_file(hosts, limit=1)
    with pytest.raises(FileNotFoundError):
        security.read_machine_file(hosts.parent / ('absent-' + uuid.uuid4().hex), limit=4096)
    with pytest.raises(PermissionError):
        security.read_machine_file(hosts.parent, limit=4096)  # A folder in place of the file.


def test_a_users_file_or_folder_is_not_a_machine_file(tmp_path):
    path = tmp_path / 'client.json'
    path.write_bytes(b'{}')
    with pytest.raises(PermissionError):
        security.read_machine_file(path, limit=4096)


# ----- review round 1 ----------------------------------------------------------------------------------


def test_the_capture_host_uses_the_trust_files_capture_pipe_over_its_registration(monkeypatch, trust_file):
    from akdbx import browser_import
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    seen = []

    def connect(path, *, capture=False, broker_sid=None):
        seen.append((str(path), capture, broker_sid))
        raise FileNotFoundError()
    monkeypatch.setattr(rpc, 'connect', connect)
    # Registered with its own pipe before the isolated setup.
    config = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test',
              'socket': '\\\\.\\pipe\\akdbx-old-capture'}
    message = {'private_url': 'https://box.example.test/totp?token=synthetic', 'source_url': 'https://example.test/',
               'payloads': []}
    with pytest.raises(FileNotFoundError):
        browser_import.capture(message, config)
    assert seen == [(PIPE + '-capture', True, OTHER_USER)]


def test_without_a_trust_file_the_capture_host_keeps_its_registered_pipe(monkeypatch):
    from akdbx import browser_import
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    seen = []

    def connect(path, *, capture=False, broker_sid=None):
        seen.append((str(path), broker_sid))
        raise FileNotFoundError()
    monkeypatch.setattr(rpc, 'connect', connect)
    message = {'private_url': 'https://box.example.test/totp?token=synthetic', 'source_url': 'https://example.test/',
               'payloads': []}
    for registered, expected in (('\\\\.\\pipe\\akdbx-old-capture', '\\\\.\\pipe\\akdbx-old-capture'),
                                 ('', str(rpc.capture_pipe(rpc.default_pipe())))):
        with pytest.raises(FileNotFoundError):
            browser_import.capture(message, {'extension_id': 'a' * 32, 'origin': 'https://box.example.test',
                                             'socket': registered})
        assert seen.pop() == (expected, None)


def _locked_broker():
    broker = Broker(None, object())
    assert broker.locked
    return broker


@pytest.mark.parametrize('request_', [
    {'action': 'pin-password-target', 'route': 'cdp', 'url': 'https://example.test/', 'handle': 'h'},
    {'action': 'list-password-frames', 'route': 'cdp'},
    {'action': 'pin-card-target', 'route': 'cdp'},
    {'action': 'pin-identity-target', 'route': 'cdp'},
    {'action': 'pin-code-target', 'route': 'cdp'},
    {'action': 'capture-page-shape'}])
def test_an_isolated_broker_no_longer_refuses_cdp_pins(as_isolated, request_):
    response = _locked_broker().dispatch(dict(request_))
    assert response.get('error') != devtools_handoff.WINDOWS_CDP_REFUSAL, response


def test_the_isolated_broker_offers_the_cdp_route(as_isolated):
    # akdbx isolate names the desktop user's profile; the broker account never opens it.
    broker = Broker(None, object(), default_fill_route='cdp', password_browser_profile=Path('C:/Users/alice/cdp'),
                    card_browser_profile=Path('C:/Users/alice/cdp'))
    status = broker.dispatch({'action': 'ping'})
    assert status['default_fill_route'] == 'cdp' and 'cdp' in status['fill_routes']
    assert status['password_browser_configured'] is True and status['code_browser_configured'] is True
    assert {'cdp', 'extension'} <= set(status['sms_fill_routes'])
    assert not {'native', 'window'} & set(status['sms_fill_routes'])
    assert broker.extension.default_route == 'cdp'


def test_a_broker_of_this_user_keeps_its_routes():
    status = Broker(None, object()).dispatch({'action': 'ping'})
    assert 'cdp' in status['fill_routes'] and status['default_fill_route'] == 'cdp'


def test_the_cli_leaves_the_cdp_refusal_to_the_broker():
    assert devtools_handoff.broker_refuses_cdp({'broker_own_account': True})
    assert not devtools_handoff.broker_refuses_cdp({'broker_own_account': True, 'cdp_handoff_protocol': 1})
    assert not devtools_handoff.broker_refuses_cdp({})


def test_ssh_commands_say_why_the_isolated_broker_has_no_agent():
    from akdbx import ssh_cli
    caps = {'ok': True, 'ssh_agent_protocol': ssh_cli.AGENT_PROTOCOL, 'ssh_agent': False, 'broker_own_account': True}
    _, error = ssh_cli._agent(lambda _payload: caps)
    assert 'runs without its SSH agent' in error['error'] and 'akdbx isolate again with --ssh-agent' in error['error']
    endpoint = rpc.PREFIX + 'akdbx-alice-ssh'
    found, error = ssh_cli._agent(lambda _payload: dict(caps, ssh_agent=True, ssh_auth_sock=endpoint))
    assert error is None and found['ssh_auth_sock'] == endpoint
    _, error = ssh_cli._agent(lambda _payload: dict(caps, broker_own_account=False))
    assert 'restart it with' in error['error']


def test_the_sid_must_be_written_as_windows_writes_it(trust_file):
    padded = MACHINE + '-0' + OTHER_USER.rsplit('-', 1)[1]  # OTHER_USER with a leading zero in its RID.
    assert win32security.ConvertSidToStringSid(win32security.ConvertStringSidToSid(padded)) == OTHER_USER
    with pytest.raises(ValueError):
        security.valid_client_sid(padded)
    trust_file(broker_sid=padded, pipe=PIPE)
    with pytest.raises(client_trust.TrustError):
        client_trust.load()
    own_padded = MACHINE + '-0' + OWN.rsplit('-', 1)[1]
    with pytest.raises(ValueError):
        security.valid_client_sid(own_padded)


# ----- review round 2 ----------------------------------------------------------------------------------


def test_an_isolated_broker_takes_secret_deliveries_to_its_sinks(monkeypatch, as_isolated):
    broker = _locked_broker()
    asked = []
    monkeypatch.setattr(broker.secrets, 'deliver', lambda request: asked.append(request['sink']) or {'ok': True})
    response = broker.dispatch({'action': 'deliver-secret', 'sink_protocol': 1, 'sink': 'app-env',
                                'field': 'client_secret', 'handle': 'h'})
    # The locked vault answers, not the refusal of 0.79.0 to 0.84.0; the unlocked delivery is in test_windows_sinks.
    assert response == {'ok': False, 'error': 'vault locked'} and asked == []
    assert broker.dispatch({'action': 'ping'})['windows_secret_sink_pipe'] is True


def test_the_cli_shows_the_sink_refusal_of_an_older_isolated_broker_before_its_sink_check(capsys):
    # A broker in its own account of 0.79.0 to 0.84.0 says so with no windows_secret_sink_pipe.
    from types import SimpleNamespace
    from akdbx import capture_cli
    sent = []

    def request(payload):
        sent.append(payload['action'])
        return {'ok': True, 'locked': False, 'broker_own_account': True, 'secret_sink_protocol': 1,
                'secret_sinks': []}
    args = SimpleNamespace(command='deliver-secret', sink='app-env', field='client_secret', handle='h')
    assert capture_cli.run(args, request) == 1
    assert json.loads(capsys.readouterr().out) == {
        'ok': False, 'error': devtools_handoff.WINDOWS_SINK_REFUSAL + '; request not sent'}
    assert sent == ['ping']
    assert not devtools_handoff.broker_refuses_sinks({'broker_own_account': True, 'windows_secret_sink_pipe': True})
    assert not devtools_handoff.broker_refuses_sinks({'windows_secret_sink_pipe': True})


def test_the_isolated_broker_shows_its_cdp_profiles_slots_and_sink_pipe(as_isolated):
    configured = ('password_browser_configured', 'card_browser_configured', 'identity_browser_configured',
                  'code_browser_configured')
    caps = {key: True for key in configured}
    caps.update(browser_profile_root='C:\\slots', browser_slots=['one'], windows_secret_sink_pipe=True,
                fill_routes=['cdp', 'extension'], browser_slot_protocol=1)
    status = devtools_handoff.restrict(caps)
    assert all(status[key] is True for key in configured)
    assert status['browser_profile_root'] == 'C:\\slots' and status['browser_slots'] == ['one']
    assert status['windows_secret_sink_pipe'] is True and status['fill_routes'] == ['cdp', 'extension']


def test_a_broker_of_this_user_keeps_its_cdp_profiles_and_sink_pipe():
    caps = {'password_browser_configured': True, 'browser_slots': ['one'], 'windows_secret_sink_pipe': True}
    assert devtools_handoff.restrict(dict(caps)) == caps


def test_the_capture_registration_from_before_the_isolated_setup_still_counts(trust_file):
    from akdbx import browser_import
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': '\\\\.\\pipe\\akdbx-old-capture'}
    new = {'extension_id': 'a' * 32, 'origin': 'https://box.example.test', 'socket': ''}
    assert browser_import._same_registration(old, new)
    assert not browser_import._same_registration(old, dict(new, extension_id='b' * 32))


def _install_beside(monkeypatch, tmp_path, existing, **options):
    """install_host_windows for Edge beside ``existing`` (Chrome's saved registration, or None); no registry
    change."""
    import winreg
    from types import SimpleNamespace
    from akdbx import browser_import
    config = tmp_path / 'browser-import.json'
    if existing is not None:
        config.write_text(json.dumps(existing), encoding='utf-8')
    monkeypatch.setattr(browser_import, 'config_path', lambda browser='chrome': config)
    monkeypatch.setattr(browser_import, 'windows_paths',
                        lambda browser: {'manifest': tmp_path / 'host.json', 'key': 'Software\\akdbx-unused'})
    monkeypatch.setattr(browser_import, 'host_executable', lambda: tmp_path / 'akdbx-browser-import.exe')
    monkeypatch.setattr(browser_import, '_registered', lambda key: None)
    monkeypatch.setattr(security, 'ensure_private_directory', lambda path: None)
    monkeypatch.setattr(security, 'read_private_optional',
                        lambda path, limit: Path(path).read_bytes() if Path(path).exists() else None)
    monkeypatch.setattr(security, 'write_new', lambda path, data: Path(path).write_bytes(data))
    keys = []

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False
    monkeypatch.setattr(winreg, 'CreateKey', lambda root, key: keys.append(key) or Key())
    monkeypatch.setattr(winreg, 'SetValueEx', lambda *values: None)
    values = dict(extension_id='a' * 32, origin='https://box.example.test', browser='edge', socket=None)
    browser_import.install_host_windows(SimpleNamespace(**dict(values, **options)))
    return keys, json.loads(config.read_text(encoding='utf-8'))


def test_a_second_browser_installs_beside_a_registration_from_before_the_isolated_setup(monkeypatch, tmp_path,
                                                                                       trust_file):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': '\\\\.\\pipe\\akdbx-old-capture'}
    keys, kept = _install_beside(monkeypatch, tmp_path, old)
    assert keys == ['Software\\akdbx-unused'] and kept == old  # Registered; the shared file is unchanged.
    (tmp_path / 'other').mkdir()
    with pytest.raises(ValueError, match='different private import configuration'):
        _install_beside(monkeypatch, tmp_path / 'other', dict(old, extension_id='b' * 32))


def test_without_a_trust_file_a_second_browser_needs_the_same_registration(monkeypatch, tmp_path):
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': ''}
    with pytest.raises(ValueError, match='different private import configuration'):
        _install_beside(monkeypatch, tmp_path, old)


def test_a_registration_with_another_origin_counts_only_with_a_trust_file(monkeypatch):
    from akdbx import browser_import
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    old = {'extension_id': 'a' * 32, 'origin': 'https://old.example.test', 'socket': ''}
    assert not browser_import._same_registration(old, dict(old, origin='https://box.example.test'))


def test_the_relay_command_reports_a_wrong_trust_file(monkeypatch, capsys):
    from types import SimpleNamespace
    from akdbx import relay_cli

    def load():
        raise client_trust.TrustError('C:\\Program Files\\akdbx\\trust\\client.json is not valid JSON')
    monkeypatch.setattr(client_trust, 'load', load)
    assert relay_cli.run(SimpleNamespace(relay_command='status'), lambda: pytest.fail('request sent')) == 2
    assert json.loads(capsys.readouterr().out)['error'].startswith('isolated setup: ')


# ----- review round 3 ----------------------------------------------------------------------------------


def test_the_installer_takes_the_trust_files_endpoint_and_refuses_another(monkeypatch, tmp_path, trust_file):
    from akdbx import browser_import
    trust_file(broker_sid=OTHER_USER, pipe=PIPE, unlock_origin='https://box.example.test')
    keys, written = _install_beside(monkeypatch, tmp_path, None, origin=None)
    assert keys and written['origin'] == 'https://box.example.test'
    for options, message in (({'origin': 'https://other.example.test'}, 'uses the origin https://box.example.test'),
                             ({'socket': '\\\\.\\pipe\\akdbx-other-capture'}, 'uses the capture pipe')):
        folder = tmp_path / uuid.uuid4().hex
        folder.mkdir()
        with pytest.raises(browser_import.InstallError, match=message):
            _install_beside(monkeypatch, folder, None, **options)
        assert not (folder / 'host.json').exists() and not (folder / 'browser-import.json').exists()
    folder = tmp_path / 'same'
    folder.mkdir()
    assert _install_beside(monkeypatch, folder, None, socket=PIPE + '-capture')[0]
    folder = tmp_path / 'case'
    folder.mkdir()  # Windows pipe names do not depend on case.
    assert _install_beside(monkeypatch, folder, None, socket=PIPE.replace('alice', 'Alice') + '-capture')[0]


def test_without_a_trust_file_the_installer_needs_an_origin(monkeypatch, tmp_path):
    from akdbx import browser_import
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    with pytest.raises(browser_import.InstallError, match='--origin is required'):
        _install_beside(monkeypatch, tmp_path, None, origin=None)


@pytest.mark.parametrize('encoding', ['utf-8-sig', 'utf-16'])
def test_the_trust_file_may_be_written_by_windows_powershell(trust_file, encoding):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE)
    path = client_trust.windows_path()
    path.write_bytes(path.read_text(encoding='utf-8').encode(encoding))  # utf-16 adds a byte order mark.
    assert client_trust.load()['broker_sid'] == OTHER_USER


def test_a_deeply_nested_trust_file_is_refused_cleanly(trust_file):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE)
    client_trust.windows_path().write_text('[' * 2000 + ']' * 2000, encoding='utf-8')
    with pytest.raises(client_trust.TrustError, match='not valid JSON'):
        client_trust.load()


def test_a_failed_program_files_lookup_refuses_instead_of_using_a_broker_of_this_user(monkeypatch):
    def lookup():
        raise OSError('known folder unavailable')
    monkeypatch.setattr(security, 'program_files', lookup)
    with pytest.raises(client_trust.TrustError, match='cannot find the trust file'):
        client_trust.load()
    with pytest.raises(client_trust.TrustError):
        cli.default_socket()


# ----- review round 4 ----------------------------------------------------------------------------------


def test_an_identity_lookup_failure_after_the_read_refuses_cleanly(monkeypatch, trust_file):
    trust_file(broker_sid=OTHER_USER, pipe=PIPE)

    def identity():
        raise pywintypes.error(1312, 'GetTokenInformation', 'synthetic failure')
    monkeypatch.setattr(security, 'current_identity', identity)
    with pytest.raises(client_trust.TrustError, match='cannot find the trust file'):
        client_trust.load()


def test_extension_build_reports_a_wrong_trust_file_instead_of_a_guessed_origin(monkeypatch, tmp_path, capsys):
    def load():
        raise client_trust.TrustError('synthetic trust error')
    monkeypatch.setattr(client_trust, 'load', load)
    monkeypatch.delenv('AKDBX_UNLOCK_ORIGIN', raising=False)
    monkeypatch.setattr(cli.extension_host, 'run', lambda *values: pytest.fail('the build ran'))
    for command in ('build', 'pack'):
        assert cli.main(['extension', command, '--output', str(tmp_path / 'out')]) == 2
        assert capsys.readouterr().err == 'isolated setup: synthetic trust error\n'
    seen = []
    monkeypatch.setattr(cli.extension_host, 'run', lambda args, socket, origin: seen.append(origin) or 0)
    # An origin given on the command line is the user's, not a guess.
    assert cli.main(['--unlock-origin', 'https://box.example.test', 'extension', 'build', '--output',
                     str(tmp_path / 'out')]) == 0
    assert cli.main(['extension', 'info']) == 0
    assert seen[0] == 'https://box.example.test' and len(seen) == 2


# ----- the lent Chrome socket (0.84.0) -----------------------------------------------------------------


HANDLE = devtools_handoff.HANDLE_FIELD


def _aces():
    """The entries of this process's access list: (mask, SID)."""
    descriptor = win32security.GetSecurityInfo(win32api.GetCurrentProcess(), win32security.SE_KERNEL_OBJECT,
                                               win32security.DACL_SECURITY_INFORMATION)
    acl = descriptor.GetSecurityDescriptorDacl()
    return [(acl.GetAce(index)[1], win32security.ConvertSidToStringSid(acl.GetAce(index)[2]))
            for index in range(acl.GetAceCount())]


def _tcp_pair():
    """A connected loopback TCP pair of this process: (client end, server end)."""
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=5)
        server, _ = listener.accept()
    return client, server


def test_the_cli_lends_only_handle_copies_to_the_broker_account_and_only_in_the_block():
    before = _aces()
    with security.lend_handles(OTHER_USER):
        assert _aces() == before + [(security.PROCESS_DUP_HANDLE, OTHER_USER)]
    assert _aces() == before
    with pytest.raises(RuntimeError):
        with security.lend_handles(OTHER_USER):
            raise RuntimeError('the request failed')
    assert _aces() == before  # The entry goes also when the request fails.
    for value in ('S-1-5-18', 'S-1-1-0', OTHER_USER + ')(A;;GA;;;WD', None):
        with pytest.raises(PermissionError):
            with security.lend_handles(value):
                pytest.fail('lent to ' + repr(value))
    assert _aces() == before


def test_the_broker_copies_the_lent_socket_from_the_pipe_client():
    name, server_pipe = _pipe(f'D:P(A;;FA;;;{OWN})')
    client_pipe = win32file.CreateFile(name, win32con.GENERIC_READ | win32con.GENERIC_WRITE, 0, None,
                                       win32con.OPEN_EXISTING, 0, None)
    lent, chrome_side = _tcp_pair()
    try:
        copy = rpc.take_lent_handle(rpc.PipeConnection(server_pipe), lent.fileno())
        taken = socket.socket(fileno=copy)
        assert taken.getpeername() == lent.getpeername()
        lent.close()  # The CLI closes its copy after the reply; the broker's copy stays connected.
        taken.sendall(b'x')
        chrome_side.settimeout(3)
        assert chrome_side.recv(1) == b'x'
        taken.close()
        assert chrome_side.recv(1) == b''
        event = win32event.CreateEvent(None, True, False, None)
        with pytest.raises(PermissionError, match='not a socket'):
            rpc.take_lent_handle(rpc.PipeConnection(server_pipe), int(event))
        event.Close()
    finally:
        lent.close()
        chrome_side.close()
        client_pipe.Close()
        server_pipe.Close()


PIN = {'action': 'pin-password-target', 'route': 'cdp', 'devtools_path': '/devtools/browser/synthetic', HANDLE: 1234}


@pytest.mark.parametrize('change', [{HANDLE: '1234'}, {HANDLE: True}, {HANDLE: 0}, {HANDLE: -4}, {HANDLE: 1 << 32},
                                    {'devtools_path': None}, {'action': 'search'}, {'route': 'extension'},
                                    {'action': 'pin-password-target', 'route': None}],
                         ids=str)
def test_the_broker_copies_a_handle_only_with_a_cdp_pin(as_isolated, monkeypatch, change):
    monkeypatch.setattr(rpc, 'take_lent_handle', lambda *args: pytest.fail('the broker copied a handle'))
    request = {key: value for key, value in {**PIN, **change}.items() if value is not None}
    passed = []
    with pytest.raises(devtools_handoff.HandoffRefused):
        # Without a route the pin takes the extension, the default here.
        devtools_handoff.take_lent(request, object(), passed, 'extension')
    assert passed == []


def test_a_handle_that_cannot_be_copied_refuses_the_request(as_isolated, monkeypatch):
    def refuse(connection, value):
        raise PermissionError('the lent handle is not a socket')
    monkeypatch.setattr(rpc, 'take_lent_handle', refuse)
    with pytest.raises(devtools_handoff.HandoffRefused):
        devtools_handoff.take_lent(dict(PIN), object(), [], 'cdp')
    copies = []
    monkeypatch.setattr(rpc, 'take_lent_handle', lambda connection, value: copies.append(value) or 99)
    passed = []
    assert devtools_handoff.take_lent(dict(PIN), object(), passed, 'cdp') == {
        key: value for key, value in PIN.items() if key != HANDLE}
    assert copies == [1234] and passed == [99]
    assert devtools_handoff.take_lent({'action': 'ping'}, object(), passed, 'cdp') == {'action': 'ping'}


def test_a_handle_that_no_isolated_broker_took_is_refused(monkeypatch):
    with pytest.raises(devtools_handoff.HandoffRefused):
        devtools_handoff.accept(dict(PIN), [], 'cdp')
    assert Broker(None, object()).dispatch({'action': 'ping', HANDLE: 8}) == broker_module.CONNECTION_ERROR
    # A broker of this user reads no handle: the request fails, and nothing is copied.
    monkeypatch.setattr(rpc, 'take_lent_handle', lambda *args: pytest.fail('the broker copied a handle'))
    client, server = socket.socketpair()
    with client:
        worker = threading.Thread(target=broker_module._serve_connection, args=(server, Broker(None, object())))
        worker.start()
        send_message(client, dict(PIN))
        response = receive_message(client, deadline=time.monotonic() + 10)
        worker.join(10)
    assert response == broker_module.CONNECTION_ERROR


def test_a_missing_windows_cdp_profile_names_the_windows_start_of_chrome(monkeypatch, tmp_path):
    monkeypatch.setattr(client_trust, 'windows_broker_sid', lambda: OTHER_USER)
    caps = {'cdp_handoff_protocol': 1, 'cdp_handoff_profiles': {'pin-password-target': str(tmp_path / 'none')}}
    with pytest.raises(devtools_handoff.Unavailable) as refused:
        devtools_handoff.client_handoff(None, caps, {'action': 'pin-password-target'}, 'cdp')
    assert str(refused.value) == devtools_handoff.WINDOWS_PROFILE_REFUSAL and 'umask' not in str(refused.value)


def test_the_broker_checks_the_lent_socket(as_isolated):
    from akdbx.target import TargetError
    client, server = _tcp_pair()
    with server:
        connection = devtools_handoff.checked_socket(client.detach())
        with connection:
            assert connection.getpeername() == server.getsockname()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.connect(server.getsockname())
        with pytest.raises(TargetError):
            devtools_handoff.checked_socket(udp.detach())
        with pytest.raises(TargetError):
            devtools_handoff.checked_socket(socket.socket().detach())  # not connected


@pytest.mark.parametrize('slot', [None, 'option', 'variable'])
def test_the_cli_lends_its_checked_chrome_socket_and_the_isolated_broker_pins_and_fills_over_it(monkeypatch, slot):
    """One account plays both sides: the CLI lends to the broker account (here this account) over a real pipe.

    With a slot root, the slot that the command names (--browser-slot or AGENT_DESKTOP_SLOT) gets the pin and the
    fill, and the other slot's Chrome gets no connection.
    """
    import os
    import shutil
    from types import SimpleNamespace
    from akdbx import cdp_peer
    from fake_devtools import FRAME, PAGE, PATH, TOP, DevTools
    from test_broker import Entry, RecordingTyper, Vault
    monkeypatch.setattr(runtime, '_client_sid', OWN)
    monkeypatch.setattr(client_trust, 'windows_broker_sid', lambda: OWN)
    monkeypatch.delenv('AGENT_DESKTOP_SLOT', raising=False)
    root = Path(os.environ['LOCALAPPDATA']) / ('akdbx-cdp-' + uuid.uuid4().hex)
    chrome = other = serving = None
    pipe = rpc.PREFIX + 'akdbx-test-' + uuid.uuid4().hex
    stop = threading.Event()
    lends = []
    real_lend = security.lend_handles

    def lend(sid):
        lends.append(sid)
        return real_lend(sid)
    monkeypatch.setattr(security, 'lend_handles', lend)
    checked = []
    real_check = cdp_peer.verify_peer
    monkeypatch.setattr(cdp_peer, 'verify_peer', lambda connection, uid=None: checked.append(uid) or real_check(
        connection, uid))
    try:
        security.ensure_private_directory(root)
        other = DevTools()
        chrome = DevTools()
        if slot is None:
            profile = root
            broker = Broker(Vault([Entry(url=TOP)]), RecordingTyper(), password_browser_profile=profile,
                            card_browser_profile=profile)
        else:
            profile = security.ensure_private_directory(root / 'slot2')
            (security.ensure_private_directory(root / 'slot1') / 'DevToolsActivePort').write_bytes(
                f'{other.port}\n{PATH}\n'.encode())
            broker = Broker(Vault([Entry(url=TOP)]), RecordingTyper(), browser_profile_root=root)
            if slot == 'variable':
                monkeypatch.setenv('AGENT_DESKTOP_SLOT', 'slot2')
        (profile / 'DevToolsActivePort').write_bytes(f'{chrome.port}\n{PATH}\n'.encode())
        serving = threading.Thread(target=rpc.serve, args=(pipe, broker, stop), daemon=True)
        serving.start()
        for _ in range(100):
            try:
                caps = cli.request(pipe, {'action': 'ping'})
                break
            except FileNotFoundError:
                time.sleep(0.05)
        assert caps['cdp_handoff_protocol'] == 1
        payload = dict(action='pin-password-target', password_protocol=1, page_id=PAGE, frame_id=FRAME, top_url=TOP,
                       selector='#password', mode='password')
        if slot is None:
            assert caps['cdp_handoff_profiles']['pin-password-target'] == str(profile)
        else:
            assert caps['browser_profile_root'] == str(root)
            fields, refusal = browser_slots.request_field(
                SimpleNamespace(browser_slot='slot2' if slot == 'option' else None), caps, 'cdp')
            assert refusal is None and fields == {browser_slots.FIELD: 'slot2'}
            payload.update(fields)
        before = _aces()
        handoff = devtools_handoff.client_handoff(None, caps, payload, 'cdp')
        assert payload['route'] == 'cdp' and payload['devtools_path'] == PATH and checked == [None]
        pin = cli.request(pipe, payload, **handoff)
        assert handoff['handoff'].fileno() == -1  # closed by the CLI after the reply
        assert pin['ok'] and pin['target_delivery'] == 'chromium-password-dom-v1', pin
        assert lends == [OWN] and _aces() == before
        handle = broker.dispatch(dict(action='search'))['entries'][0]['handle']
        assert broker.dispatch(dict(action='fill', handle=handle, mode='password', target=pin['target'],
                                    target_protocol=1)) == dict(ok=True, filled='password',
                                                                target_delivery='chromium-password-dom-v1')
        # One connection, made and checked by the CLI; the broker wrote every byte on it.
        assert chrome.accepted == 1 and [value[2] for value in chrome.page.delivered] == [Entry.password]
        assert chrome.before_handshake[0].startswith(b'GET ' + PATH.encode() + b' HTTP/1.1\r\n')
        assert other.accepted == 0 and not other.page.delivered
    finally:
        stop.set()
        if serving is not None and serving.ident is not None:  # a thread that started
            serving.join(10)
        for server in (chrome, other):
            if server is not None:
                server.close()
        shutil.rmtree(root, ignore_errors=True)
