from __future__ import annotations


import json
import os
import socket
import stat
import struct
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

import pytest

import akdbx.broker as broker_module
from akdbx.broker import (
    Broker,
    MAX_CREDENTIAL_BYTES,
    MAX_CREDENTIAL_CHARACTERS,
    MAX_METADATA_BYTES,
    MAX_OUTSTANDING_HANDLES,
    _serve_connection,
    serve,
)
from akdbx.protocol import receive_message, send_message


SECRET = "correct horse battery staple"


@dataclass
class Entry:
    uuid: str = "db-internal-uuid"
    title: str = "Example"
    username: str = "alice@example.com"
    password: str = SECRET
    url: str = "https://example.com/login"
    path: tuple[str, ...] = ("Root", "Web", "Example")


@dataclass
class Vault:
    entries: list


class RecordingTyper:
    def __init__(self):
        self.events = []

    def capture(self, pid, window):
        return (pid, window)

    def deliver(self, identity, steps, ready, *, guard=None):
        assert ready()
        assert guard is None or guard()
        for text in steps:
            if text is None:
                self.press_tab()
            else:
                self.type_text(text)

    def type_text(self, text):
        self.events.append(("type", text))

    def press_tab(self):
        self.events.append(("key", "tab"))


def target_capabilities():
    """Return independent capabilities, including for frozen broker fixtures."""
    from akdbx.native_fields import NativeFields
    return dict(identity_protocol=1, identity_delivery='cdp-identity-element-v1', identity_browser_configured=False, identity_fields_protocol=1, identity_update_protocol=1, identity_field_purpose_protocol=1, identity_notify_page=True, identity_tel_formats=['national', 'international'], identity_phone_digit_protocol=1, identity_tel_national_protocol=1, identity_bday_protocol=1, save_page_lifetime_protocol=1, save_page_max_minutes=30,
                target_fill_required=True, target_fill_protocol=1,
                target_fill_delivery='x11-send-event-v1', target_fill_modes=['username', 'totp', 'sms-code'], target_slot_protocol=1, browser_totp_protocol=1, password_fill_protocol=1, pin_focus_refusal_protocol=1, password_purpose_protocol=1, password_autocomplete_off_protocol=1, password_frame_protocol=1, password_frame_policy="same-site-chain-v1",
                password_fill_delivery='chromium-password-dom-v1', password_browser_configured=False, browser_slot_protocol=1, fill_log_protocol=1, fill_budget_protocol=1,
                additional_urls_protocol=1, additional_urls_policy='kp2a-exact-origin-v1', cross_site_url_protocol=1, cross_site_url_approval='private-page-master-password-v1', card_processor_approval_protocol=1, card_processor_approval='private-page-master-password-v1', card_processor_submission_protocol=1, pin_reason_protocol=1, pin_explain_protocol=1, page_shape_protocol=1, android_app_approval_protocol=1, android_app_approval='private-page-master-password-v1', entry_organize_protocol=1, entry_edit_protocol=1, group_create_protocol=1,
                secret_save_protocol=1, secret_save_field='password',
                secret_capture_protocol=1, secret_capture_delivery='chromium-dom-read-v1', secret_sink_protocol=1, secret_sinks=[],
                totp_capture_protocol=1, totp_qr_capture_protocol=1, passkey_protocol=1, passkey_routes=['extension'],
                passkey_delivery='extension-webauthn-v1', passkey_algorithms=['ES256'], extension_passkey_min_version='0.22.0',
                extension_passkey_page_methods_min_version='0.25.2',
                passkey_window_protocol=1, extension_passkey_window_min_version='0.23.0',
                android_fill_protocol=1, android_fill_delivery='android-accessibility-set-text-v1',
                android_chrome_delivery='android-chrome-verified-dom-v1',
                android_generated_password=True, android_pending_totp=True, android_read_delivery='android-chrome-verified-read-v1',
                android_fill_modes=['login', 'username', 'password', 'totp', 'sms', 'card', 'identity', 'read'],
                android_webview_protocol=1, android_webview_delivery='android-webview-verified-dom-v1',
                android_webview_modes=['login', 'username', 'password', 'totp'],
                android_webview_pages=1,
                android_devices_configured=False, android_managed_emulators=sys.platform.startswith('linux'),
                sms_protocol=1, sms_notifications_supported=True, sms_notifications_protocol=1, sms_notifications_any_text=True, sms_source_kinds=['shortcut', 'twilio', 'webhook'], sms_sources_configured=0,
                sms_fill_routes=['extension', 'native', 'window'], sms_message_ttl=600, sms_wait_diagnostics=True,
                code_protocol=1, code_browser_configured=False, code_delivery='cdp-code-element-v1', **NativeFields().capabilities())


def x11_target_request(broker):
    result = broker.dispatch({'action': 'pin-target', 'pid': 123, 'window': 456, 'target_protocol': 1})
    assert result['ok']
    return dict(target=result['target'], target_protocol=1)


def target_request(broker, mode='login'):
    """Issue a test DOM pin for broker tests; real Chromium tests bind real nodes.

    RecordingTyper records abstract steps only. It is not a keyboard backend
    in this fixture. X11 refusal tests must use x11_target_request instead.
    """
    import importlib
    import secrets
    assert isinstance(broker.typer, RecordingTyper)
    module = importlib.import_module(broker.__class__.__module__.rsplit('.', 1)[0] + '.browser_password')
    if not getattr(broker.passwords, '_recording_fixture', False):
        class RecordingPasswords(module.BrowserPasswords):
            _recording_fixture = True
            def deliver(self, pin, mode, username, password, site_url, ready, start_deadline):
                if mode != pin.mode:
                    raise module.DeliveryError(False)
                steps = [username, None, password] if mode == 'login' else [username if mode == 'username' else password]
                broker.typer.deliver(pin, steps, ready)
        broker.passwords = RecordingPasswords(clock=broker.clock)
    class Connection:
        def call(self, *args, **kwargs):
            return {}
        def close(self):
            pass
    token = secrets.token_hex(32)
    pin = module.PasswordPin(Connection(), 'synthetic-session', 'synthetic-node',
                             'synthetic-page', 'synthetic-frame', Entry.url, mode)
    with broker.passwords._lock:
        broker.passwords.pins[token] = broker.clock() + 30, pin
    return dict(target=token, target_protocol=1)


def make_broker(clock=lambda: 10):
    typer = RecordingTyper()
    return Broker(Vault([Entry()]), typer, clock=clock), typer


def test_search_response_never_contains_password_or_internal_uuid():
    broker, _ = make_broker()
    response = broker.dispatch({"action": "search", "query": "example"})
    serialized = json.dumps(response)
    assert response["ok"]
    assert SECRET not in serialized
    assert "db-internal-uuid" not in serialized
    assert response["entries"][0]["username"] == "alice@example.com"


def test_status_is_secret_free():
    broker, _ = make_broker()
    assert broker.dispatch({"action": "ping"}) == {"ok": True, "locked": False, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


@pytest.mark.parametrize("mode, expected", [
    ("login", [("type", Entry.username), ("key", "tab"), ("type", SECRET)]),
    ("username", [("type", Entry.username)]),
    ("password", [("type", SECRET)]),
])
def test_fill_without_terminal_returns_only_receipt_and_consumes_handle(mode, expected, capsys, caplog):
    broker, typer = make_broker()
    handle = broker.dispatch({"action": "search", "query": "Example"})["entries"][0]["handle"]
    assert typer.events == []
    response = broker.dispatch({"action": "fill", **target_request(broker, mode), "handle": handle, "mode": mode})
    assert response == {"ok": True, "filled": mode, "target_delivery": "chromium-password-dom-v1"}
    assert SECRET not in json.dumps(response)
    assert typer.events == expected
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False
    assert typer.events == expected
    assert capsys.readouterr() == ("", "")
    assert not caplog.records


@pytest.mark.parametrize("mode", ["invalid", None, {}, []])
def test_invalid_mode_types_nothing_and_consumes_handle(mode):
    broker, typer = make_broker()
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    assert broker.dispatch({"action": "fill", **target_request(broker, mode), "handle": handle, "mode": mode}) == {
        "ok": False, "error": "mode must be login, username, or password",
    }
    assert typer.events == []
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False


@pytest.mark.parametrize("elapsed", [300, 301])
def test_expired_handle_is_rejected_and_consumed(elapsed):
    now = [10]
    broker, typer = make_broker(clock=lambda: now[0])
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    now[0] += elapsed
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False
    now[0] = 10
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False
    assert typer.events == []


def test_handle_issuance_prunes_all_expired_handles():
    now = [10]
    broker, typer = make_broker(clock=lambda: now[0])
    expired = broker.dispatch({"action": "search"})["entries"][0]["handle"]

    now[0] += 300
    current = broker.dispatch({"action": "search"})["entries"][0]["handle"]

    assert list(broker._handles) == [current]
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": expired})["ok"] is False
    assert typer.events == []


def test_handle_resolution_prunes_other_expired_handles():
    now = [10]
    broker, _ = make_broker(clock=lambda: now[0])
    expired = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    now[0] += 100
    current = broker.dispatch({"action": "search"})["entries"][0]["handle"]

    now[0] += 200
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": current}) == {
        "ok": True, "filled": "login", "target_delivery": "chromium-password-dom-v1",
    }
    assert expired not in broker._handles


def test_outstanding_handles_are_bounded_by_evicting_oldest():
    broker, typer = make_broker()
    issued = [
        broker.dispatch({"action": "search"})["entries"][0]["handle"]
        for _ in range(MAX_OUTSTANDING_HANDLES + 1)
    ]

    assert len(broker._handles) == MAX_OUTSTANDING_HANDLES
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": issued[0]})["ok"] is False
    assert typer.events == []
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": issued[-1]}) == {
        "ok": True, "filled": "login", "target_delivery": "chromium-password-dom-v1",
    }


@pytest.mark.parametrize("handle", [None, 123, {}, [], "fabricated"])
def test_invalid_or_unknown_handle_types_nothing(handle):
    broker, typer = make_broker()
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False
    assert typer.events == []


def test_handles_cannot_be_used_by_another_broker():
    first, _ = make_broker()
    second, typer = make_broker()
    handle = first.dispatch({"action": "search"})["entries"][0]["handle"]
    assert second.dispatch({"action": "fill", **target_request(second), "handle": handle})["ok"] is False
    assert typer.events == []


@pytest.mark.parametrize("error", [ValueError, RuntimeError])
def test_keyboard_failure_withholds_error_text_and_consumes_handle(error, capsys, caplog):
    class FailingTyper(RecordingTyper):
        def type_text(self, text):
            raise error(text)

    typer = FailingTyper()
    broker = Broker(Vault([Entry()]), typer)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    assert broker.dispatch({"action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password"}) == {
        "ok": False, "error": "autofill failed",
    }
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False
    assert capsys.readouterr() == ("", "")
    assert not caplog.records


def test_metadata_operations_and_unsupported_actions_do_not_type():
    broker, typer = make_broker()
    assert broker.dispatch({"action": "search", "query": SECRET}) == {"ok": True, "entries": []}
    for action in ("ping", "search", "reveal", "clipboard", "export", "unlock"):
        response = broker.dispatch({"action": action})
        assert SECRET not in json.dumps(response)
    assert typer.events == []


@pytest.mark.parametrize(("mode", "username", "password"), [
    ("login", "unsafe\nusername", SECRET),
    ("login", Entry.username, "unsafe\tpassword"),
    ("username", "unsafe\rusername", SECRET),
    ("password", Entry.username, "unsafe\x00password"),
    ("password", Entry.username, "unsafe\x1bpassword"),
    ("password", Entry.username, "unsafe\x7fpassword"),
    ("password", Entry.username, "unsafe\x85password"),
])
def test_controls_rejected_before_guarded_delivery(mode, username, password):
    typer = RecordingTyper()
    broker = Broker(Vault([Entry(username=username, password=password)]), typer)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    assert broker.dispatch({"action": "fill", **target_request(broker, mode), "handle": handle, "mode": mode}) == {
        "ok": False, "error": "autofill failed",
    }
    assert typer.events == []
    assert broker.dispatch({"action": "fill", **target_request(broker), "handle": handle})["ok"] is False


@contextmanager
def running_broker(socket_path, broker):
    stop = threading.Event()
    thread = threading.Thread(target=serve, args=(socket_path, broker, stop), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 2
        while not socket_path.exists() or stat.S_IMODE(socket_path.stat().st_mode) != 0o600:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.005)
        yield
    finally:
        stop.set()
        thread.join(timeout=2)
        assert not thread.is_alive()


def test_unix_socket_permissions_and_wire_response_have_no_secret(tmp_path):
    broker, _ = make_broker()
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(socket_path))
            send_message(client, {"action": "search", "query": "example"})
            response = receive_message(client)
        assert SECRET not in json.dumps(response)
        assert stat.S_IMODE(os.stat(socket_path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(socket_path.parent).st_mode) == 0o700


def test_second_broker_refuses_live_socket_without_disrupting_first(tmp_path):
    socket_path = tmp_path / "private" / "broker.sock"
    first, _ = make_broker()
    with running_broker(socket_path, first):
        with pytest.raises(RuntimeError, match="already managed|live endpoint"):
            serve(socket_path, Broker(None, RecordingTyper()), threading.Event())

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(socket_path))
            send_message(client, {"action": "ping"})
            assert receive_message(client) == {"ok": True, "locked": False, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


def test_serve_rejects_unsafe_custom_runtime_directory_without_chmod(tmp_path):
    runtime = tmp_path / "shared"
    runtime.mkdir(mode=0o777)
    runtime.chmod(0o777)

    with pytest.raises(RuntimeError, match="mode 0700"):
        serve(runtime / "broker.sock", Broker(None, RecordingTyper()), threading.Event())

    assert stat.S_IMODE(runtime.stat().st_mode) == 0o777
    assert not (runtime / "broker.sock").exists()


def test_serve_supports_new_custom_private_runtime_directory(tmp_path):
    socket_path = tmp_path / "custom-runtime" / "custom.sock"
    with running_broker(socket_path, Broker(None, RecordingTyper())):
        assert stat.S_IMODE(socket_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(socket_path.stat().st_mode) == 0o600


def test_serve_rejects_private_leaf_below_replaceable_ancestor(tmp_path):
    replaceable = tmp_path / "replaceable"
    replaceable.mkdir(mode=0o777)
    replaceable.chmod(0o777)
    private = replaceable / "private"
    private.mkdir(mode=0o700)

    with pytest.raises(RuntimeError, match="replaceable"):
        serve(private / "broker.sock", Broker(None, RecordingTyper()), threading.Event())


def test_serve_reclaims_owned_stale_socket(tmp_path):
    socket_path = tmp_path / "private" / "broker.sock"
    socket_path.parent.mkdir(mode=0o700)
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(str(socket_path))
    stale.close()
    # Do not mistake the stale endpoint for running_broker's mode-0600
    # readiness condition. Retain its inode so the filesystem cannot reuse it
    # for the replacement before this identity assertion runs.
    socket_path.chmod(0o700)
    stale_fd = os.open(socket_path, os.O_PATH | os.O_NOFOLLOW)
    stale_identity = (socket_path.stat().st_dev, socket_path.stat().st_ino)

    try:
        with running_broker(socket_path, Broker(None, RecordingTyper())):
            current = socket_path.stat()
            assert (current.st_dev, current.st_ino) != stale_identity
    finally:
        os.close(stale_fd)


def test_shutdown_does_not_unlink_replacement_socket(tmp_path):
    socket_path = tmp_path / "private" / "broker.sock"
    broker, _ = make_broker()
    replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    with running_broker(socket_path, broker):
        original_inode = socket_path.stat().st_ino
        socket_path.unlink()
        replacement.bind(str(socket_path))
        assert socket_path.stat().st_ino != original_inode
    try:
        assert socket_path.exists()
        assert stat.S_ISSOCK(socket_path.stat().st_mode)
    finally:
        replacement.close()
        socket_path.unlink()


def test_idle_unix_client_does_not_block_other_requests(tmp_path):
    broker, _ = make_broker()
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as idle:
            idle.connect(str(socket_path))
            idle.sendall(b"\x00")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(0.5)
                client.connect(str(socket_path))
                send_message(client, {"action": "ping"})
                assert receive_message(client) == {"ok": True, "locked": False, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


def test_rpc_worker_admission_is_bounded_and_recovers(tmp_path, monkeypatch):
    monkeypatch.setattr(broker_module, "MAX_RPC_WORKERS", 2)
    original_serve_connection = broker_module._serve_connection
    release = threading.Event()
    both_started = threading.Event()
    counts_lock = threading.Lock()
    started = 0
    active = 0
    max_active = 0

    def blocking_serve_connection(connection, broker):
        nonlocal started, active, max_active
        with counts_lock:
            started += 1
            active += 1
            max_active = max(max_active, active)
            if started == 2:
                both_started.set()
        try:
            assert release.wait(2)
            original_serve_connection(connection, broker)
        finally:
            with counts_lock:
                active -= 1

    monkeypatch.setattr(
        broker_module, "_serve_connection", blocking_serve_connection,
    )
    socket_path = tmp_path / "private" / "broker.sock"
    held = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(2)]
    rejected = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with running_broker(socket_path, Broker(None, RecordingTyper())):
            for client in held:
                client.connect(str(socket_path))
            assert both_started.wait(1)

            rejected.settimeout(1)
            rejected.connect(str(socket_path))
            assert rejected.recv(1) == b""
            with counts_lock:
                assert started == 2
                assert active == 2
                assert max_active == 2

            for client in held:
                client.close()
            release.set()

            deadline = time.monotonic() + 2
            while True:
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(0.5)
                        client.connect(str(socket_path))
                        send_message(client, {"action": "ping"})
                        assert receive_message(client) == {"ok": True, "locked": True, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}
                    break
                except (ConnectionError, TimeoutError):
                    assert time.monotonic() < deadline
                    time.sleep(0.01)
    finally:
        release.set()
        for client in held:
            client.close()
        rejected.close()


def test_rpc_absolute_frame_deadline_stops_header_drip_and_recovers(
    tmp_path, monkeypatch,
):
    monkeypatch.setattr(broker_module, "CONNECTION_TIMEOUT", 0.2)
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, Broker(None, RecordingTyper())):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as drip:
            drip.settimeout(1)
            drip.connect(str(socket_path))
            started = time.monotonic()
            disconnected = False
            while time.monotonic() - started < 0.8:
                try:
                    drip.sendall(b"\x00")
                except (BrokenPipeError, ConnectionResetError):
                    disconnected = True
                    break
                time.sleep(0.04)  # shorter than the old per-read idle timeout
            if not disconnected:
                try:
                    disconnected = drip.recv(1) == b""
                except ConnectionResetError:
                    disconnected = True
            assert disconnected
            assert time.monotonic() - started < 0.8

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.5)
            client.connect(str(socket_path))
            send_message(client, {"action": "ping"})
            assert receive_message(client) == {"ok": True, "locked": True, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


def test_rpc_worker_start_failure_is_local_and_cleanup_still_completes(
    tmp_path, monkeypatch,
):
    socket_path = tmp_path / "private" / "broker.sock"
    original_start = threading.Thread.start
    injected = threading.Event()

    def fail_once(worker):
        if not injected.is_set():
            injected.set()
            raise RuntimeError("synthetic worker start failure")
        return original_start(worker)

    with running_broker(socket_path, Broker(None, RecordingTyper())):
        monkeypatch.setattr(threading.Thread, "start", fail_once)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as failed_client:
            failed_client.settimeout(1)
            failed_client.connect(str(socket_path))
            assert injected.wait(1)
            assert failed_client.recv(1) == b""
        monkeypatch.setattr(threading.Thread, "start", original_start)

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.5)
            client.connect(str(socket_path))
            send_message(client, {"action": "ping"})
            assert receive_message(client) == {"ok": True, "locked": True, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}

    assert not socket_path.exists()
    with running_broker(socket_path, Broker(None, RecordingTyper())):
        assert socket_path.is_socket()


def test_disconnected_unix_client_does_not_stop_broker(tmp_path):
    broker, _ = make_broker()
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(socket_path))
        client.close()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.5)
            client.connect(str(socket_path))
            send_message(client, {"action": "ping"})
            assert receive_message(client) == {"ok": True, "locked": False, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


def test_oversized_metadata_returns_generic_error_and_broker_stays_up(tmp_path):
    entry = Entry(title="x" * (MAX_METADATA_BYTES + 1))
    broker = Broker(Vault([entry]), RecordingTyper())
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(socket_path))
            send_message(client, {"action": "search"})
            assert receive_message(client) == {"ok": False, "error": "search failed"}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(socket_path))
            send_message(client, {"action": "ping"})
            assert receive_message(client) == {"ok": True, "locked": False, "version": "0.107.0", "lock_timeout_seconds": 3600, "lock_event_sources": {}, "unlock_notifications_supported": True, "unlock_notifications_protocol": 1, "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True, "unlock_link_protocol": 1, "unlock_link_max_failures": 3, "card_save_notifications_supported": True, "card_save_notifications_protocol": 1, "card_save_notifications_until_result": True, "write_notifications_supported": True, "write_notifications_protocol": 1, "write_notifications_until_result": True, "write_notification_kinds": ["password", "totp", "identity", "card", "url", "processor", "app"], "pairing_notifications_supported": True, "pairing_notifications_protocol": 1, "pairing_notifications_until_paired": True, "writes_available": False, "recovery_required": False, **expected_merge_capabilities(), **expected_sso_capabilities(), **expected_passwordless_capabilities(), "cards_supported": True, "card_protocol": 1, "card_delivery": "cdp-card-element-v1", "card_browser_configured": False, "card_frame_protocol": 1, "card_frame_rule": "merchant-site-or-processor-origin-v1", "card_processor_origins": ["https://checkoutshopper-live.adyen.com", "https://js.stripe.com", "https://www.computop-paygate.com"], "card_field_purpose_protocol": 1, "card_edit_protocol": 1, "blank_entry_protocol": 1, "generated_entry_protocol": 1, "generated_single_field": True, "generated_additional_urls": True, "generated_as_new_entry": True, "totp_supported": True, "totp_protocol": 1, "totp_import_supported": True, "totp_import_protocol": 1, **target_capabilities(), **expected_extension_capabilities(), **expected_ssh_capabilities()}


def test_unrelated_oversized_metadata_does_not_block_matching_entry():
    oversized = Entry(uuid="oversized", title="x" * (MAX_METADATA_BYTES + 1))
    target = Entry(uuid="target", title="Good", url="https://good.example")
    broker = Broker(Vault([oversized, target]), RecordingTyper())

    response = broker.dispatch({"action": "search", "query": "Good"})

    assert response["ok"] is True
    assert [entry["title"] for entry in response["entries"]] == ["Good"]


def test_total_search_response_budget_returns_generic_error():
    entries = [
        Entry(uuid=str(index), title=str(index) + "x" * 3000)
        for index in range(20)
    ]
    broker = Broker(Vault(entries), RecordingTyper())
    assert broker.dispatch({"action": "search"}) == {
        "ok": False,
        "error": "search failed",
    }


def test_concurrent_fills_do_not_interleave_keyboard_operations():
    first_started = threading.Event()
    release_first = threading.Event()

    class BlockingTyper(RecordingTyper):
        def type_text(self, text):
            self.events.append(("type", text))
            if text == "first-user":
                first_started.set()
                assert release_first.wait(1)

    typer = BlockingTyper()
    vault = Vault([
        Entry(uuid="first", title="First", username="first-user", password="first-pass"),
        Entry(uuid="second", title="Second", username="second-user", password="second-pass"),
    ])
    broker = Broker(vault, typer)
    first = broker.dispatch({"action": "search", "query": "First"})["entries"][0]["handle"]
    second = broker.dispatch({"action": "search", "query": "Second"})["entries"][0]["handle"]
    one = threading.Thread(target=broker.dispatch, args=({"action": "fill", **target_request(broker), "handle": first},))
    two = threading.Thread(target=broker.dispatch, args=({"action": "fill", **target_request(broker), "handle": second},))
    one.start()
    assert first_started.wait(1)
    two.start()
    time.sleep(0.05)
    assert typer.events == [("type", "first-user")]
    release_first.set()
    one.join(1)
    two.join(1)
    assert typer.events == [
        ("type", "first-user"), ("key", "tab"), ("type", "first-pass"),
        ("type", "second-user"), ("key", "tab"), ("type", "second-pass"),
    ]


def test_timed_out_queued_fill_never_starts_after_caller_disconnects(tmp_path):
    first_started = threading.Event()
    release_first = threading.Event()

    class BlockingTyper(RecordingTyper):
        def type_text(self, text):
            self.events.append(("type", text))
            if text == "first-user":
                first_started.set()
                assert release_first.wait(2)

    typer = BlockingTyper()
    broker = Broker(Vault([
        Entry(uuid="first", title="First", username="first-user", password="first-pass"),
        Entry(uuid="abandoned", title="Abandoned", username="abandoned-user", password="abandoned-pass"),
    ]), typer)
    first = broker.dispatch({"action": "search", "query": "First"})["entries"][0]["handle"]
    abandoned = broker.dispatch({"action": "search", "query": "Abandoned"})["entries"][0]["handle"]
    abandoned_target = target_request(broker)
    active = threading.Thread(
        target=broker.dispatch,
        args=({"action": "fill", **target_request(broker), "handle": first},),
    )
    active.start()
    assert first_started.wait(1)

    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(0.05)
            client.connect(str(socket_path))
            send_message(client, {
                "action": "fill", **abandoned_target,
                "handle": abandoned,
                "mode": "login",
                "start_deadline": time.monotonic() + 0.15,
            })
            with pytest.raises(TimeoutError):
                receive_message(client)

        # Let the caller's start deadline expire while the request remains
        # queued, then unblock the active fill. The abandoned credentials must
        # never reach the keyboard backend.
        time.sleep(0.15)
        release_first.set()
        active.join(1)
        assert not active.is_alive()
        time.sleep(0.05)
        assert all("abandoned" not in value for kind, value in typer.events if kind == "type")


def test_deadline_expiring_during_credential_preflight_types_nothing():
    now = [10.0]

    class ExpiringEntry:
        uuid = "expiring"

        @property
        def password(self):
            now[0] = 10.1
            return SECRET

    typer = RecordingTyper()
    broker = Broker(Vault([]), typer, clock=lambda: now[0])
    handle = broker._new_handle(ExpiringEntry())

    assert broker.dispatch({
        "action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password",
        "start_deadline": 10.05,
    }) == {"ok": False, "error": "autofill not started: request expired"}
    assert typer.events == []


def test_disconnect_during_credential_preflight_types_nothing():
    connected = [True]

    class DisconnectingEntry:
        uuid = "disconnecting"

        @property
        def password(self):
            connected[0] = False
            return SECRET

    typer = RecordingTyper()
    broker = Broker(Vault([]), typer, clock=lambda: 10.0)
    handle = broker._new_handle(DisconnectingEntry())

    assert broker.dispatch(
        {
            "action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password",
            "start_deadline": 11.0,
        },
        delivery_ready=lambda: connected[0],
    ) == {"ok": False, "error": "autofill not started: caller disconnected"}
    assert typer.events == []


@pytest.mark.parametrize("value", [
    "x" * (MAX_CREDENTIAL_CHARACTERS + 1),
    "\U0001f600" * (MAX_CREDENTIAL_BYTES // 4 + 1),
])
def test_oversized_credential_preflight_types_nothing(value):
    typer = RecordingTyper()
    broker = Broker(Vault([Entry(password=value)]), typer)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]

    assert broker.dispatch({
        "action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password",
    }) == {"ok": False, "error": "autofill failed"}
    assert typer.events == []


@pytest.mark.parametrize("trailing", [b"", b"unexpected trailing data"])
def test_unexpired_fill_from_closed_caller_types_nothing(trailing):
    broker, typer = make_broker(clock=time.monotonic)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    server_side, client_side = socket.socketpair()
    try:
        send_message(client_side, {
            "action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password",
            "start_deadline": time.monotonic() + 1,
        })
        client_side.sendall(trailing)
        client_side.close()
        _serve_connection(server_side, broker)
    finally:
        server_side.close()
        client_side.close()

    assert typer.events == []


def test_open_caller_with_trailing_protocol_data_is_rejected_before_typing():
    broker, typer = make_broker(clock=time.monotonic)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    server_side, client_side = socket.socketpair()
    worker = threading.Thread(target=_serve_connection, args=(server_side, broker))
    try:
        send_message(client_side, {
            "action": "fill", **target_request(broker, "password"), "handle": handle, "mode": "password",
            "start_deadline": time.monotonic() + 1,
        })
        client_side.sendall(b"unexpected trailing data")
        worker.start()
        assert receive_message(client_side) == {
            "ok": False,
            "error": "autofill not started: caller disconnected",
        }
        worker.join(1)
        assert not worker.is_alive()
    finally:
        client_side.close()
        server_side.close()

    assert typer.events == []


def test_wire_fill_without_start_deadline_is_not_started(tmp_path):
    broker, typer = make_broker(clock=time.monotonic)
    handle = broker.dispatch({"action": "search"})["entries"][0]["handle"]
    socket_path = tmp_path / "private" / "broker.sock"
    with running_broker(socket_path, broker):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(socket_path))
            send_message(client, {"action": "fill", **target_request(broker), "handle": handle})
            assert receive_message(client) == {
                "ok": False,
                "error": "autofill not started: invalid deadline",
            }
    assert typer.events == []


def test_real_encrypted_kdbx_round_trip_never_returns_secret(tmp_path):
    from pykeepass import PyKeePass, create_database

    database = tmp_path / "test.kdbx"
    create_database(str(database), password="vault-master-password")
    writable = PyKeePass(str(database), password="vault-master-password")
    writable.add_entry(writable.root_group, "Real Site", "real-user", SECRET, url="https://real.example")
    writable.save()

    reopened = PyKeePass(str(database), password="vault-master-password")
    typer = RecordingTyper()
    broker = Broker(reopened, typer)
    search = broker.dispatch({"action": "search", "query": "real.example"})
    assert SECRET not in json.dumps(search)
    fill = broker.dispatch({"action": "fill", **target_request(broker, "password"), "handle": search["entries"][0]["handle"], "mode": "password"})
    assert fill == {"ok": True, "filled": "password", "target_delivery": "chromium-password-dom-v1"}
    assert typer.events == [("type", SECRET)]


def expected_passwordless_capabilities():
    return {'passwordless_identity_supported': True, 'passwordless_identity_protocol': 1,
            'passwordless_auth_methods': ['email_code', 'passkey']}


def expected_sso_capabilities():
    return {'sso_identity_supported': True, 'sso_identity_protocol': 1,
            'sso_auth_methods': ['google', 'github', 'apple'], 'sso_auth_method_edit_protocol': 1}


def expected_ssh_capabilities():
    """SSH keys and the agent (off unless serve --ssh-agent)."""
    return {"ssh_key_protocol": 1, "ssh_key_types": ["ed25519", "ecdsa-p256", "rsa-4096"], "ssh_agent_protocol": 1,
            "ssh_agent": False}


def expected_extension_capabilities():
    from akdbx.extension_host import built_version
    return {"extension_protocol": 1, "extension_delivery": "extension-dom-v1",
            "extension_totp_protocol": 1, "extension_totp_min_version": "0.10.0",
            "extension_popup_totp_protocol": 1, "extension_popup_totp_min_version": "0.12.0",
            "extension_popup_sms_protocol": 1, "extension_popup_sms_min_version": "0.15.0",
            "extension_code_protocol": 1, "extension_code_min_version": "0.13.0",
            "extension_qr_capture_min_version": "0.14.0", "extension_qr_capture_firefox_min_version": "0.14.2", "extension_read_focus_min_version": "0.25.0", "extension_totp_alternation_min_version": "0.25.1", "extension_totp_split_min_version": "0.33.0", "extension_code_split_min_version": "0.36.0",
            "extension_focus_refusal_min_version": "0.26.0",
            "extension_capture_protocol": 1, "extension_capture_delivery": "extension-dom-read-v1",
            "extension_id": "jjoamaejjkldcjcpgncoomoaagdfimhg", "fill_routes": ["cdp", "extension"],
            "default_fill_route": "cdp", "extension_connected": False, "extension_paired": False,
            "extension_host_browsers": ["helium", "chrome", "edge", "chromium", "brave", "firefox"],
            "extension_version_expected": built_version(), "extension_browsers": []}


def expected_merge_capabilities(available=False):
    return {"merge_available": bool(available), "merge_engine": "akdbx-native-v1", "merge_same_credentials_only": True, "merge_protocol": 1, "merge_refresh_target_supported": True, "merge_preserve_conflicts_supported": True, "merge_preservation_policy": "capsule-v1", "merge_active_verification": "semantic-v1", "merge_diagnostics": "categories-v1", "admission_supported": True, "admission_protocol": 1, "admission_policy": "snapshot-admission-v1", "admission_verification": "native-containment-v1", "admission_group_verification": "group-semantic-v1", "admission_group_protocol": 2, "admission_group_verifiers": ["group-semantic-v1", "group-tag-sequence-v1", "native-group-selection-v1"], "admission_group_tags": "keepassium-2.5.171-sequence-v1", "admission_group_selection": "keepassxc-2.7.10-selection-v1", "admission_group_diagnostics": "group-categories-v1"}
