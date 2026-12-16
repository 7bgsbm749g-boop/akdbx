"""Real Windows pipe and private-file checks, with a disposable encrypted vault."""
from contextlib import contextmanager
import json
import os
import sys
import threading
import uuid

import pytest

if sys.platform != 'win32':
    pytest.skip('native Windows APIs required', allow_module_level=True)

from akdbx import windows_rpc as rpc, windows_security as security, windows_sinks
from akdbx.broker import Broker, open_vault_with_password
from akdbx.protocol import ProtocolError
from akdbx.sink_helper import SinkError
from akdbx.secrets_capture import CAPTURED_FIELDS
from test_windows_browser import set_dacl, PUBLIC
from test_windows_isolation import OTHER_USER, OWN
from test_windows_native import private_dir, synthetic_vault


@pytest.fixture
def config(private_dir):
    path = private_dir / 'sinks.json'
    security.write_new(path, json.dumps(dict(version=1, helper_pipe=rpc.PREFIX + 'akdbx-' + uuid.uuid4().hex + '-sinks',
        sinks={'test': dict(path=str(private_dir / 'test.env'), key='TEST_KEY', field='client_secret',
                            entry_origin='https://example.test')})).encode())
    return path


@contextmanager
def helper(config):
    stop = threading.Event()
    name = config['helper_pipe']
    pending = rpc.new_pipe(name, first=True)
    thread = threading.Thread(target=rpc.accept_connections, args=(name, pending,
                              lambda conn: windows_sinks.handle(conn, config), stop))
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(10)
        assert not thread.is_alive()


def test_operator_sink_delivers_only_a_receipt(config, private_dir, synthetic_vault):
    vault = open_vault_with_password(synthetic_vault, 'synthetic master')
    broker = Broker(vault, object(), secret_sinks_path=config)
    entry = vault.entries[0]
    entry.set_custom_property(CAPTURED_FIELDS, 'client_secret')
    entry.set_custom_property('client_secret', 'synthetic-token', protect=True)
    status = broker.dispatch(dict(action='ping'))
    assert status['windows_secret_sink_pipe'] and status['secret_sinks'] == ['test']
    path = private_dir / 'test.env'
    with helper(windows_sinks.load_config(config)):
        for previous, expected in [(None, b'TEST_KEY=synthetic-token\n'),
                                   (b'OTHER=keep\r\nTEST_KEY=old\r\n', b'OTHER=keep\r\nTEST_KEY=synthetic-token\r\n')]:
            if previous is not None:
                security.replace_private(path, previous)
            handle = broker.dispatch(dict(action='search'))['entries'][0]['handle']
            result = broker.dispatch(dict(action='deliver-secret', sink_protocol=1, sink='test',
                                          field='client_secret', handle=handle))
            assert result == dict(ok=True, state='delivered', sink='test', field='client_secret', restarted=None)
            assert security.read_private(path)[0] == expected


@pytest.mark.parametrize('case', ['public-config', 'public-destination', 'other-definition', 'hard-link',
                                  'server-integrity', 'client-integrity'])
def test_helper_refuses_without_modifying_destination(config, private_dir, monkeypatch, case):
    path = private_dir / 'test.env'
    security.write_new(path, b'OTHER=keep\n')
    if case == 'public-config':
        set_dacl(config, PUBLIC)
        with pytest.raises(SinkError):
            windows_sinks.load_config(config)
        return
    refused = threading.Event()
    client = windows_sinks.load_config(config)
    server = windows_sinks.load_config(config)
    if case == 'public-destination':
        set_dacl(path, PUBLIC)
    elif case == 'hard-link':
        os.link(path, private_dir / 'second-name')
    elif case == 'other-definition':
        server['sinks']['test']['key'] = 'DIFFERENT'
    else:
        # Exercise each end separately. A client that accepts the helper still
        # cannot deliver to a helper that refuses the connecting client.
        main = threading.current_thread()
        def check(_):
            if (threading.current_thread() is main) == (case == 'server-integrity'):
                refused.set()
                raise PermissionError()
        monkeypatch.setattr(security, 'require_same_integrity', check)
    with helper(server), pytest.raises((SinkError, OSError, ProtocolError)):
        windows_sinks.deliver(client, client['sinks']['test'], 'synthetic-token')
    if case.endswith('-integrity'):
        assert refused.is_set()
    assert path.read_bytes() == b'OTHER=keep\n'


# ----- a broker in its own account (0.85.0) ------------------------------------------------------------


def _isolated_helper(config, monkeypatch, broker_sid):
    """windows_sinks.serve as the desktop user of an isolated setup whose trust file names ``broker_sid``."""
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'windows_broker_sid', lambda: broker_sid)
    stop = threading.Event()
    thread = threading.Thread(target=windows_sinks.serve, args=(windows_sinks.load_config(config), stop), daemon=True)
    thread.start()
    return stop, thread


def test_the_helper_of_an_isolated_setup_lets_in_the_broker_account(config, monkeypatch):
    import win32file
    import win32security
    stop, thread = _isolated_helper(config, monkeypatch, OTHER_USER)
    try:
        name = windows_sinks.load_config(config)['helper_pipe']
        for _ in range(100):
            try:
                handle = win32file.CreateFile(name, 0x00020000, 0, None, 3, 0, None)  # READ_CONTROL
                break
            except Exception:
                import time
                time.sleep(0.05)
        try:
            descriptor = win32security.GetSecurityInfo(
                handle, win32security.SE_KERNEL_OBJECT,
                win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
        finally:
            handle.Close()
        acl = descriptor.GetSecurityDescriptorDacl()
        entries = {win32security.ConvertSidToStringSid(acl.GetAce(i)[2]): acl.GetAce(i)[1]
                   for i in range(acl.GetAceCount())}
        # This user owns the pipe; the broker account may connect, read and write, not add an instance.
        assert win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) == OWN
        assert entries[OTHER_USER] == security.PIPE_CLIENT_ACCESS and set(entries) == {OWN, 'S-1-5-18', OTHER_USER}
    finally:
        stop.set()
        thread.join(10)


def test_an_isolated_broker_delivers_through_the_helper_of_its_desktop_user(config, private_dir, synthetic_vault,
                                                                          monkeypatch):
    # One account plays both sides: the broker serves "another" account (here this one), and the helper lets it in.
    from akdbx import runtime
    monkeypatch.setattr(runtime, '_client_sid', OWN)
    vault = open_vault_with_password(synthetic_vault, 'synthetic master')
    broker = Broker(vault, object(), secret_sinks_path=config)
    entry = vault.entries[0]
    entry.set_custom_property(CAPTURED_FIELDS, 'client_secret')
    entry.set_custom_property('client_secret', 'synthetic-token', protect=True)
    assert broker.dispatch(dict(action='ping'))['windows_secret_sink_pipe'] is True
    stop, thread = _isolated_helper(config, monkeypatch, OWN)
    try:
        handle = broker.dispatch(dict(action='search'))['entries'][0]['handle']
        result = None
        for _ in range(100):
            result = broker.dispatch(dict(action='deliver-secret', sink_protocol=1, sink='test',
                                          field='client_secret', handle=handle))
            if result.get('ok'):
                break
            import time
            time.sleep(0.05)
            handle = broker.dispatch(dict(action='search'))['entries'][0]['handle']
        assert result == dict(ok=True, state='delivered', sink='test', field='client_secret', restarted=None)
        assert security.read_private(private_dir / 'test.env')[0] == b'TEST_KEY=synthetic-token\n'
    finally:
        stop.set()
        thread.join(10)


def test_an_isolated_broker_refuses_a_helper_pipe_that_its_desktop_user_does_not_own(config, private_dir,
                                                                                    monkeypatch):
    # The broker serves another account: a pipe of this account is not that user's helper.
    from akdbx import runtime
    path = private_dir / 'test.env'
    security.write_new(path, b'OTHER=keep\n')
    loaded = windows_sinks.load_config(config)
    with helper(loaded):
        monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
        with pytest.raises(PermissionError):
            windows_sinks.deliver(loaded, loaded['sinks']['test'], 'synthetic-token')
    assert security.read_private(path)[0] == b'OTHER=keep\n'


def test_the_helper_refuses_to_start_with_a_trust_file_that_fails_its_checks(config, monkeypatch):
    from akdbx import client_trust

    def broken():
        raise client_trust.TrustError('synthetic')
    monkeypatch.setattr(client_trust, 'windows_broker_sid', broken)
    with pytest.raises(SinkError, match='trust file'):
        windows_sinks.serve(windows_sinks.load_config(config), threading.Event())
