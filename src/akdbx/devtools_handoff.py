"""CDP pins of a broker in its own account: Linux (0.77.0) and Windows (0.84.0).

A broker in its own account (``serve --client-uid``) cannot open the desktop
user's Chrome profile, and Chrome's DevTools port belongs to that user. So for
each CDP pin request, the ``akdbx`` CLI of the desktop user reads
``DevToolsActivePort`` of the profile that the broker names (or of the chosen
slot), connects to Chrome's loopback port, checks with the kernel that the
server side of that connection belongs to the user, and passes the connected
socket with the request (SCM_RIGHTS on the broker's Unix socket). The CLI
writes nothing on that socket, closes its copy right after the send and never
receives a value: the broker does the WebSocket handshake itself, writes every
value to Chrome directly, and keeps every check of the CDP route. The pin keeps
that connection until its fill.

The broker takes at most one passed socket per request, only from the desktop
user that it serves, only with a pin request of the CDP route (``ACTIONS``), and
only when it runs in its own account. Before its first byte it checks that the
socket is a connected TCP socket between two loopback ends whose server side
belongs to that user. A socket that no pin takes is closed at the end of the
request. A broker of the desktop user itself takes no socket and no endpoint:
the kernel closes a passed socket, and a request that names a DevTools path is
refused.

Windows has no descriptor passing on a pipe, and a socket goes only to a process
that the sender may open, which the desktop user may not do with the broker. So
the CLI connects and checks as above (``cdp_peer.verify_peer``: Chrome's process
has the CLI's user, session and integrity level), then sends the socket's handle
value (``HANDLE_FIELD``) while the broker account may copy its handles
(``windows_security.lend_handles``). The broker copies the handle from the
process that the kernel names as the pipe client, and only then reads the request
on. It cannot open the desktop user's processes, so the server side's owner is
the CLI's check; the broker checks that the socket is a connected loopback TCP
socket with one established server side (``cdp_peer.verify_lent``). The CLI
keeps its copy until the reply and never reads or writes it.
"""
from __future__ import annotations

import contextlib
import contextvars
import os
from pathlib import Path
import re
import socket
import sys
import threading
from urllib.parse import urlsplit

from . import cdp_peer
from .runtime import client_uid, serves_another_user
from .target import TargetError

PROTOCOL = 1
# The request field with the WebSocket path that DevToolsActivePort names; only with a passed socket.
FIELD = 'devtools_path'
PATH = re.compile(r'/devtools/browser/[a-zA-Z0-9-]{1,80}')
# The requests that make a CDP pin (or read the page for one) and so may carry a socket.
ACTIONS = frozenset({'pin-password-target', 'list-password-frames', 'pin-card-target', 'pin-identity-target',
                     'pin-code-target', 'capture-page-shape'})
# The request field with the Windows handle value of the lent socket in the CLI's process.
HANDLE_FIELD = 'devtools_handle'
# browser_slots.MESSAGES accepts this refusal: a CDP pin of a broker in its own account came without a socket.
MISSING = ('browser connection missing: a broker in its own account gets the Chrome connection from the akdbx CLI '
           '0.77.0 or newer of the desktop user; pin again with that CLI')
WINDOWS_MISSING = ('browser connection missing: a broker in its own account on Windows gets the Chrome connection '
                   'from the akdbx CLI 0.84.0 or newer of the desktop user; pin again with that CLI')
# A macOS broker in its own account (0.87.0) takes no browser connection yet: it refuses each CDP pin so.
MACOS_MISSING = ('browser connection missing: CDP pins are not yet available with a broker in its own account on '
                 'macOS; pin with --route extension')
# The same for the requests that only CDP serves: capture-page-shape and a read pin in a child frame.
MACOS_CDP_ONLY = ('browser connection missing: capture-page-shape and reads in a child frame need CDP, which is not '
                  'yet available with a broker in its own account on macOS')
# Routes that reach the desktop directly. A broker in its own account refuses them before any work.
WINDOW_REFUSAL = 'autofill not started: window pins are not available with a broker in its own account'
NATIVE_REFUSAL = 'autofill not started: native field pins are not available with a broker in its own account'
ANDROID_REFUSAL = ('autofill not started: Android devices over adb are not available with a broker in its own '
                   'account')
# A Windows broker in its own account of 0.79.0 to 0.83.0 refuses a CDP pin so (browser_slots.MESSAGES).
WINDOWS_CDP_REFUSAL = ('autofill not started: CDP pins are not yet available with a broker in its own account on '
                       'Windows')
# A Windows broker in its own account of 0.79.0 to 0.84.0 refuses secret sinks so (capture_cli for those brokers).
WINDOWS_SINK_REFUSAL = 'secret sinks are not yet available with a broker in its own account on Windows'
# CLI refusals before any request is sent.
OLD_BROKER = ('the broker runs in its own account and lacks CDP handoff protocol 1; require broker 0.77.0 or '
              'newer; request not sent')
WINDOWS_OLD_BROKER = ('the broker runs in its own account and lacks CDP handoff protocol 1; require broker 0.84.0 '
                      'or newer on Windows; request not sent')
PROFILE_REFUSAL = ('browser connection not made: the CDP profile or its DevToolsActivePort is missing or fails the '
                   'checks of this user (start Chrome with umask 077 and --remote-debugging-port=0); '
                   'request not sent')
WINDOWS_PROFILE_REFUSAL = ('browser connection not made: the CDP profile or its DevToolsActivePort is missing or fails '
                           'the checks of this user (start Chrome as you with --user-data-dir set to that private '
                           'profile and --remote-debugging-port=0); request not sent')
PORT_REFUSAL = ('browser connection not made: the DevTools port does not answer, or it is not a port of this '
                'user; request not sent')

# Requests of the routes that a broker in its own account cannot serve, and their fixed refusal.
REFUSED = {'pin-target': WINDOW_REFUSAL, 'list-native-fields': NATIVE_REFUSAL, 'pin-native-target': NATIVE_REFUSAL,
           'android-devices': ANDROID_REFUSAL, 'android-inspect': ANDROID_REFUSAL, 'android-pin': ANDROID_REFUSAL,
           'android-google-sign-in': ANDROID_REFUSAL, 'android-request-app-approval': ANDROID_REFUSAL}
NOT_STARTED = frozenset({'pin-target', 'list-native-fields', 'pin-native-target', 'android-google-sign-in'})
# Card transport (browser_card): its stricter profile checks apply to these requests, as without isolation.
CARD_ACTIONS = frozenset({'pin-card-target', 'pin-identity-target', 'pin-code-target', 'capture-page-shape'})

_offered: contextvars.ContextVar = contextvars.ContextVar('akdbx_devtools_handoff', default=None)


class HandoffRefused(Exception):
    """A passed socket or DevTools path that the broker does not take; the request is refused."""


class Unavailable(Exception):
    """CLI side: no browser connection to pass; the message is the refusal to print."""


# ----- broker side ------------------------------------------------------------------------------------


def refusal(action):
    """A broker in its own account: the fixed refusal of a route that it cannot serve, or None.

    The broker answers it before the session: a locked broker does not ask for an unlock first.
    """
    if action not in REFUSED or not serves_another_user():
        return None
    return {'ok': False, 'error': REFUSED[action], **({'delivery': 'not-started'} if action in NOT_STARTED else {})}


def macos_refusal(request: dict, default_route):
    """A macOS broker in its own account: the fixed refusal of a CDP pin request, or None.

    It takes no browser connection yet. The broker answers before the session: a locked broker
    does not ask for an unlock first.
    """
    action = request.get('action')
    if (sys.platform != 'darwin' or not serves_another_user() or action not in ACTIONS
            or route(request, default_route) != 'cdp'):
        return None
    # The extension route cannot serve these two: the refusal does not send their user there.
    cdp_only = action == 'capture-page-shape' or (action == 'pin-password-target' and request.get('mode') == 'read'
                                                  and 'frame_origin' in request)
    return {'ok': False, 'error': MACOS_CDP_ONLY if cdp_only else MACOS_MISSING}


def windows_default_route(default_route, *configured):
    """``default_route``, but ``extension`` for a Windows broker in its own account with no CDP profile or slot root,
    and for each macOS broker in its own account.

    ``configured``: its password and card profiles and its slot root. A service command written by hand (docs/windows.md)
    names none of them, and 0.79.0-0.83.0 sent its pins to the extension; akdbx isolate names its route. A macOS
    broker in its own account takes no browser connection yet (MACOS_MISSING).
    """
    if (serves_another_user() and default_route == 'cdp'
            and (sys.platform == 'darwin' or os.name == 'nt' and all(value is None for value in configured))):
        return 'extension'
    return default_route


def broker_refuses_cdp(caps: dict) -> bool:
    """CLI side: a Windows broker in its own account of 0.79.0 to 0.83.0, which refuses CDP pins itself with
    WINDOWS_CDP_REFUSAL."""
    return caps.get('broker_own_account') is True and type(caps.get('cdp_handoff_protocol')) is not int


def broker_refuses_sinks(caps: dict) -> bool:
    """CLI side: a Windows broker in its own account without the sink pipe (0.79.0 to 0.84.0), which refuses
    deliveries. A macOS broker in its own account delivers to its sinks."""
    return (os.name == 'nt' and caps.get('broker_own_account') is True
            and caps.get('windows_secret_sink_pipe') is not True)


def restrict(caps: dict) -> dict:
    """A broker in its own account does not offer the window, native field and Android (adb) routes that it refuses.

    The Android credential provider (`mobile`, HTTPS pairing) does not use adb and stays as it is.
    """
    if not serves_another_user():
        return caps
    caps = dict(caps, native_field_supported=False, native_field_modes=[], target_fill_modes=[],
                android_fill_modes=[], android_webview_modes=[], android_devices_configured=False,
                android_managed_emulators=False, android_generated_password=False, android_pending_totp=False)
    caps.pop('target_slot_protocol', None)
    if isinstance(caps.get('sms_fill_routes'), list):
        caps['sms_fill_routes'] = [route for route in caps['sms_fill_routes'] if route not in {'native', 'window'}]
    if sys.platform == 'darwin':
        # It refuses CDP pins (MACOS_MISSING): status names no CDP route, browser profile or slot.
        for key in ('fill_routes', 'sms_fill_routes'):
            if isinstance(caps.get(key), list):
                caps[key] = [route for route in caps[key] if route != 'cdp']
        for key in ('password_browser_configured', 'card_browser_configured', 'identity_browser_configured',
                    'code_browser_configured'):
            if key in caps:
                caps[key] = False
        for key in ('browser_profile_root', 'browser_slots', 'browser_slots_live'):
            caps.pop(key, None)
    return caps


def own_account(caps: dict) -> bool:
    """CLI side: the broker runs in its own account (only such a broker names the handoff protocol, or,
    on Windows, broker_own_account)."""
    return type(caps.get('cdp_handoff_protocol')) is int or caps.get('broker_own_account') is True


def accepts_from(peer_uid: int) -> bool:
    """Linux: a socket may come only from the desktop user that this broker in its own account serves."""
    return sys.platform.startswith('linux') and serves_another_user() and peer_uid == client_uid()


def route(request: dict, default_route) -> str | None:
    """The route that the broker gives this pin request, as each pin dispatch decides it."""
    action = request.get('action')
    if action == 'capture-page-shape':
        return 'cdp'  # It has no route: it always reads over CDP.
    value = request.get('route', default_route)
    if (action == 'pin-password-target' and 'route' not in request and request.get('mode') == 'read'
            and 'frame_origin' in request):
        value = 'cdp'  # The extension reads only in the top document.
    return value


def take_lent(request, connection, fds: list, default_route):
    """Windows, a broker in its own account: copy the socket that the CLI lent with a CDP pin request.

    Returns the request without HANDLE_FIELD; the copy joins ``fds`` for ``accept``. A
    handle with another request, or one that the broker cannot copy as a socket, raises
    HandoffRefused before anything else is read from the request.
    """
    if not isinstance(request, dict) or HANDLE_FIELD not in request:
        return request
    value = request[HANDLE_FIELD]
    rest = {key: item for key, item in request.items() if key != HANDLE_FIELD}
    if (type(value) is not int or not 0 < value < 1 << 32 or not isinstance(rest.get(FIELD), str)
            or rest.get('action') not in ACTIONS or route(rest, default_route) != 'cdp'):
        raise HandoffRefused()
    from .windows_rpc import take_lent_handle
    try:
        fds.append(take_lent_handle(connection, value))
    except Exception:
        raise HandoffRefused() from None
    return rest


def accept(request: dict, fds: list, default_route):
    """Return ``(request without FIELD, PassedDevTools or None)``.

    ``fds`` holds the descriptors that came with the request (on Windows, the socket
    that ``take_lent`` copied); the one that is taken leaves the list, and the caller
    closes the rest (``close_passed``). Anything but one socket with a valid DevTools
    path, from a broker in its own account, with a pin request of the CDP route raises
    HandoffRefused.
    """
    if HANDLE_FIELD in request:
        raise HandoffRefused()  # Only take_lent takes it, in a Windows broker in its own account.
    if not fds and FIELD not in request:
        return request, None
    path = request.get(FIELD)
    # Only a broker in its own account reads descriptors at all (accepts_from); elsewhere fds is empty.
    if (len(fds) != 1 or not isinstance(path, str) or not PATH.fullmatch(path)
            or request.get('action') not in ACTIONS or route(request, default_route) != 'cdp'):
        raise HandoffRefused()
    return {key: value for key, value in request.items() if key != FIELD}, PassedDevTools(fds.pop(), path)


@contextlib.contextmanager
def offered(passed):
    """The passed browser connection of the request that this thread serves (browser_slots.select takes it)."""
    token = _offered.set(passed)
    try:
        yield
    finally:
        _offered.reset(token)
        if passed is not None:
            passed.close()


def current():
    return _offered.get()


def _close(fd: int) -> None:
    """Close a passed descriptor, or on Windows a copied socket handle."""
    try:
        if os.name != 'nt':
            os.close(fd)
            return
        try:
            socket.socket(fileno=fd).close()
        except OSError:
            import win32api
            win32api.CloseHandle(fd)  # Not a socket (take_lent copies only sockets).
    except Exception:
        pass


def close_passed(fds: list) -> None:
    """Close and forget each descriptor or copied socket of the list."""
    while fds:
        _close(fds.pop())


def checked_socket(fd: int) -> socket.socket:
    """The passed descriptor as a socket, after every check; it is closed on any refusal.

    A connected TCP socket between two loopback ends whose server side (Chrome's
    accepted socket) belongs to the desktop user that this broker serves; on Windows
    that owner is the CLI's check (``cdp_peer.verify_lent``). No byte is written or
    read here.
    """
    try:
        connection = socket.socket(fileno=fd)  # Raises for a descriptor that is not a socket.
    except BaseException:
        _close(fd)
        raise TargetError() from None
    try:
        if os.name == 'nt':
            # TCP only: on Windows an IPv4 stream socket is a TCP socket.
            if connection.family != socket.AF_INET or connection.type != socket.SOCK_STREAM:
                raise TargetError()
            connection.settimeout(2)
            cdp_peer.verify_lent(connection)
            return connection
        # TCP only: a UDP socket with the same two ports as a connection of the user would pass the
        # kernel's table of TCP connections.
        if connection.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP:
            raise TargetError()
        connection.settimeout(2)
        # IPv4, connected (getpeername raises otherwise), both ends 127.0.0.1, and the kernel names the
        # served user as the owner of the server side.
        cdp_peer.verify_peer(connection, uid=client_uid())
        return connection
    except BaseException:
        connection.close()
        raise TargetError() from None


class PassedDevTools:
    """One browser connection that the desktop user's CLI passed with a CDP pin request.

    It takes the place of a profile path (browser_slots.select): the CDP clients ask
    ``devtools_endpoint()`` (the checks run here, just before the handshake) and then
    ``open_verified_socket()``, which hands the socket over once. A second use refuses.
    """

    def __init__(self, fd: int, path: str):
        self._fd, self._path = fd, path
        self._socket = None
        self._lock = threading.Lock()

    def devtools_endpoint(self) -> str:
        with self._lock:
            fd, self._fd = self._fd, None
        if fd is None:
            raise TargetError()  # Used or closed already.
        connection = checked_socket(fd)
        with self._lock:
            self._socket = connection
        return 'ws://127.0.0.1:' + str(connection.getpeername()[1]) + self._path

    def open_verified_socket(self) -> socket.socket:
        with self._lock:
            connection, self._socket = self._socket, None
        if connection is None:
            raise TargetError()
        return connection  # The CDP client owns it from here.

    def close(self) -> None:
        """Close what no CDP client took."""
        with self._lock:
            fd, self._fd = self._fd, None
            connection, self._socket = self._socket, None
        if fd is not None:
            _close(fd)
        if connection is not None:
            connection.close()


def capabilities(broker) -> dict:
    """For a broker in its own account: the handoff protocol and the profile that each pin request uses.

    A Windows broker also says that it runs in its own account (an older one names no handoff protocol), and a
    macOS broker says only that.
    """
    if not serves_another_user():
        return {}
    if sys.platform == 'darwin':
        # No CDP handoff yet: the broker refuses each CDP pin itself (MACOS_MISSING), as 0.79.0-0.83.0 did on Windows.
        return {'broker_own_account': True}
    sources = {'pin-password-target': broker.passwords.profile, 'list-password-frames': broker.passwords.profile,
               'pin-card-target': broker.card_targets.profile, 'capture-page-shape': broker.card_targets.profile,
               'pin-identity-target': broker.identity_targets.profile, 'pin-code-target': broker.code_targets.profile}
    return {'cdp_handoff_protocol': PROTOCOL, **({'broker_own_account': True} if os.name == 'nt' else {}),
            # Absolute, as the transports read them (a relative path is the broker's working folder).
            'cdp_handoff_profiles': {action: os.path.abspath(os.fspath(path)) for action, path in sources.items()
                                     if path is not None}}


# ----- CLI side ---------------------------------------------------------------------------------------


def _profile(caps: dict, payload: dict):
    """The Chrome user-data folder for this request: the slot under the broker's root, else its profile."""
    from . import browser_slots
    root = caps.get('browser_profile_root')
    if isinstance(root, str):
        slot = payload.get(browser_slots.FIELD)
        # Without a valid slot the broker refuses with its slot message.
        return Path(root) / slot if os.path.isabs(root) and browser_slots.valid_name(slot) else None
    profiles = caps.get('cdp_handoff_profiles')
    path = profiles.get(payload.get('action')) if isinstance(profiles, dict) else None
    return Path(path) if isinstance(path, str) and os.path.isabs(path) else None


def connect(profile, action, broker_uid) -> tuple[socket.socket, str]:
    """Connect to the Chrome of ``profile`` as the desktop user; write and read nothing.

    The profile checks of the request's CDP transport run as this user (owner, mode,
    no symbolic link, a private DevToolsActivePort; the card transport's stricter
    checks for card, identity, code and page-shape requests), and the kernel must
    name this user as the owner of the server side (on Windows, also its desktop
    session and integrity level). A folder above the profile may also be writable by
    the broker account through a POSIX ACL entry (isolate gives it the vault folder).
    Returns the connected socket and the WebSocket path.
    """
    if action in CARD_ACTIONS:
        from .browser_card import browser_endpoint as endpoint
    else:
        from .browser_password import endpoint
    try:
        parts = urlsplit(endpoint(profile, writers=() if broker_uid is None else (broker_uid,)))
        port, path = parts.port, parts.path
    except Exception:
        raise Unavailable(WINDOWS_PROFILE_REFUSAL if os.name == 'nt' else PROFILE_REFUSAL) from None
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        connection.settimeout(2)
        connection.connect(('127.0.0.1', port))
        cdp_peer.verify_peer(connection)
    except Exception:
        connection.close()
        raise Unavailable(PORT_REFUSAL) from None
    return connection, path


def other_account(broker_uid) -> bool:
    """CLI side: the broker runs in another account, so CDP pin requests pass a socket.

    Linux: ``--broker-uid`` names another user. Windows: the trust file of an isolated
    setup names the broker account (a trust file that fails its checks: the request refuses).
    """
    if os.name == 'nt':
        from .client_trust import TrustError, windows_broker_sid
        try:
            return windows_broker_sid() is not None
        except TrustError:
            return False
    return sys.platform.startswith('linux') and broker_uid is not None and broker_uid != os.getuid()


def client_handoff(broker_uid, caps: dict, payload: dict, chosen_route) -> dict:
    """CLI side: the request options for one CDP pin request; ``{}`` when nothing is passed.

    For a broker in another account, on the CDP route, this connects to Chrome, adds
    FIELD (and the explicit route) to ``payload`` and returns ``{'handoff': socket}``
    for ``request()``, which passes it (Linux) or lends it (Windows) and closes it.
    Raises Unavailable with the refusal to print; nothing is sent then.
    """
    action = payload.get('action')
    if not other_account(broker_uid) or action not in ACTIONS or chosen_route != 'cdp':
        return {}
    if type(caps.get('cdp_handoff_protocol')) is not int or caps['cdp_handoff_protocol'] != PROTOCOL:
        raise Unavailable(WINDOWS_OLD_BROKER if os.name == 'nt' else OLD_BROKER)
    profile = _profile(caps, payload)
    if profile is None:
        return {}  # No slot or no profile: the broker refuses with its own message.
    connection, path = connect(profile, action, broker_uid)
    if action != 'capture-page-shape':
        payload.setdefault('route', 'cdp')
    payload[FIELD] = path
    return {'handoff': connection}
