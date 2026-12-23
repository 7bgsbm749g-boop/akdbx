from __future__ import annotations

import hashlib
import html
import json
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from .broker import UNLOCK_LINK_MAX_FAILURES, Broker, is_wrong_credentials, open_vault_with_password
from .identities import SAVE_FIELDS as IDENTITY_FIELDS, FIELD_LIMIT as IDENTITY_FIELD_LIMIT
from . import cards
from .extension_route import EXTENSION_ORIGIN
from . import page_results
from .page_results import REQUEST_HEADER, RESULT_HEADER, PageResults, request_id
from .portal import content_security_policy, field, render
from .broker_name import computer_name, display_name, isolated  # noqa: F401 (computer_name: other modules import it here)
from .writes import ENTRY_METADATA_FIELDS, expiry_text, group_paths
from .quick_unlock import (ALGORITHMS, MAX_CREDENTIAL_ID, MAX_RECORDS, PRF_BYTES, BadAssertion, QuickUnlock,
                           MAX_STORED, QuickUnlockError, Stale, b64u, unb64u, vault_id)
from .unlock_keys import (
    CHALLENGE_BYTES, KEYFILE_LIMIT, MAX_RESPONSES, RESPONSE_BYTES, ChallengeChanged, UnlockKeys, parse_hex,
    read_challenge,
)
from .runtime import (
    acquire_lifecycle_lock,
    listener_mode,
    peer_uid,
    peer_allowed,
    prepare_private_runtime_directory,
    remove_stale_socket,
    serves_another_user,
    unlink_socket_if_same,
)

MAX_BODY = 16 * 1024
# Failed master-password attempts allowed per unlock link, in total.
MAX_FAILED_ATTEMPTS = UNLOCK_LINK_MAX_FAILURES
MAX_HTTP_CONNECTIONS = 8
# Every route whose form a page script posts: the shared script, the security key setup
# (0.69.0) and the authenticator import page (0.69.0). The script asks one of them again for a
# reply that it lost (page_results).
RESULT_ROUTES = frozenset({'/', '/write', '/totp', '/card', '/identity', '/url', '/processor', '/app',
                           '/extension/pair', '/android/pair', '/quick-unlock', '/totp/import', '/approver',
                           '/approver/setup', '/approve'})
# The kind of write whose token each save or approval page carries (writes.issued).
WRITE_ROUTES = {'/write': 'password', '/totp': 'totp', '/totp/import': 'totp', '/card': 'card',
                '/identity': 'identity', '/url': 'url', '/processor': 'processor', '/app': 'app'}
# A '%' must start a two-digit hex escape. parse_qs keeps any other '%' as
# text, so such a form would otherwise reach the password check.
_INVALID_ESCAPE = re.compile(rb'%(?![0-9A-Fa-f]{2})')


def parse_form(raw: bytes, **options) -> dict[str, list[str]]:
    """Strictly parse an urlencoded form; raise ValueError for any malformed byte or escape."""
    if _INVALID_ESCAPE.search(raw):
        raise ValueError('invalid percent escape')
    return parse_qs(raw.decode('utf-8'), strict_parsing=True, errors='strict', **options)
# Content types the browser sends for a form with a file input.
_DISPOSITION = re.compile(r'form-data; name="([^"\r\n]*)"(?:; filename="([^"\r\n]*)")?')
_BOUNDARY = re.compile(r"[0-9A-Za-z'()+_,./:=?-]{1,70}")
# The page's key file and hardware key fields.
KEY_FIELDS = frozenset({'keyfile', 'challenge', 'response', 'hardware', 'hardware_route'})
# A security-key quick unlock (quick_unlock): the credential ID, the key's PRF secret
# and its signed assertion (client data, authenticator data, signature).
QUICK_FIELDS = frozenset({'quick_credential', 'quick_prf', 'quick_client', 'quick_auth', 'quick_signature'})
# The unlock form's box that shows a hidden security key setup after this one unlock.
SHOW_SETUP = 'show_key_setup'
SHOW_SETUP_LABEL = 'Show security key setup after this unlock'
HIDE_SETUP_LABEL = 'Do not show security key setup again'
THREAT_MODEL = ('If a key that can replace the master password does not fit your threat model, hide this with '
                'the box below.')
SETUP_HIDDEN = (f'Security key setup is hidden from now on. To show it once, select “{SHOW_SETUP_LABEL}” '
                'on the unlock page.')
SETUP_SHOWN = 'Security key setup shows after each master-password unlock again.'


def quick_credentials(values: dict[str, list]):
    """(credential, PRF secret, client data, authenticator data, signature) of a quick unlock form, or None.

    Raise ValueError when malformed.
    """
    if not QUICK_FIELDS & set(values):
        return None
    if set(values) - QUICK_FIELDS - {'password'} or values.get('password', ['']) != [''] or any(
            len(values.get(name, [])) != 1 or not isinstance(values[name][0], str) for name in QUICK_FIELDS):
        raise ValueError('invalid quick unlock form')
    credential = unb64u(values['quick_credential'][0], limit=MAX_CREDENTIAL_ID)
    prf = unb64u(values['quick_prf'][0], limit=PRF_BYTES)
    if len(prf) != PRF_BYTES:
        raise ValueError('invalid quick unlock secret')
    return (credential, prf, unb64u(values['quick_client'][0], limit=4096),
            unb64u(values['quick_auth'][0], limit=4096), unb64u(values['quick_signature'][0], limit=1024))


def is_multipart(headers) -> bool:
    return headers.get('Content-Type', '').split(';')[0].strip().lower() == 'multipart/form-data'


def body_limit(headers, plain: int) -> int:
    """The largest body: an uploaded key file may be up to KEYFILE_LIMIT."""
    return KEYFILE_LIMIT + plain if is_multipart(headers) else plain


def parse_multipart(raw: bytes, content_type: str) -> dict[str, list]:
    """Strictly parse a browser's multipart form, byte for byte.

    A text part gives a str, a file part (with a filename) gives bytes. Any
    malformed part, header or boundary raises ValueError.
    """
    from email.message import Message
    header = Message()
    header['Content-Type'] = content_type
    boundary = header.get_param('boundary')
    if not isinstance(boundary, str) or not _BOUNDARY.fullmatch(boundary):
        raise ValueError('invalid boundary')
    delimiter = b'--' + boundary.encode('ascii')
    close = b'\r\n' + delimiter + b'--'
    if not raw.startswith(delimiter + b'\r\n'):
        raise ValueError('invalid body')
    end = raw.rfind(close)
    if end < 0 or raw[end + len(close):] not in (b'', b'\r\n'):
        raise ValueError('invalid body')
    values: dict[str, list] = {}
    for part in raw[len(delimiter) + 2:end].split(b'\r\n' + delimiter + b'\r\n'):
        head, separator, content = part.partition(b'\r\n\r\n')
        if not separator:
            raise ValueError('invalid part')
        disposition = None
        for line in head.decode('utf-8').split('\r\n'):
            name, colon, value = line.partition(':')
            if not colon:
                raise ValueError('invalid part header')
            name = name.strip().lower()
            if name == 'content-disposition':
                if disposition is not None:
                    raise ValueError('invalid part header')
                disposition = _DISPOSITION.fullmatch(value.strip())
                if disposition is None:
                    raise ValueError('invalid part header')
            elif name != 'content-type':
                raise ValueError('invalid part header')
        if disposition is None:
            raise ValueError('invalid part')
        if delimiter in content:
            raise ValueError('invalid part')
        value = content if disposition.group(2) is not None else content.decode('utf-8')
        values.setdefault(disposition.group(1), []).append(value)
    return values


def parse_unlock_body(headers, raw: bytes) -> dict[str, list]:
    """An urlencoded or multipart unlock form; raise ValueError when it is malformed."""
    if is_multipart(headers):
        return parse_multipart(raw, headers.get('Content-Type', ''))
    return parse_form(raw)


def unlock_credentials(values: dict[str, list], configured_keyfile) -> tuple[str | None, UnlockKeys | None]:
    """The password and the page's keys from a parsed form; raise ValueError when invalid.

    The master password may be empty only when the page brings a key: an
    uploaded key file, or hardware key responses from the browsing computer.
    The password is then None (a vault with no master password). Keys on the
    broker's computer (its key file, its hardware key) never replace the
    password, so the link alone cannot open a vault.
    """
    def one(name, kind):
        found = values.get(name, [])
        if len(found) > 1 or any(not isinstance(item, kind) for item in found):
            raise ValueError('invalid field')
        return found[0] if found else None

    password = one('password', str)
    if password is None:
        raise ValueError('no password field')
    keyfile = one('keyfile', bytes)
    if keyfile == b'':
        keyfile = None  # The browser sends an empty part when no file is chosen.
    if keyfile is not None and configured_keyfile is not None:
        raise ValueError('the broker already has a key file')
    hardware = one('hardware', str)
    if hardware not in (None, 'on') or one('hardware_route', str) not in (None, 'broker', 'browser'):
        raise ValueError('invalid hardware field')
    texts = values.get('response', [])
    if len(texts) > MAX_RESPONSES or any(not isinstance(text, str) for text in texts):
        raise ValueError('invalid response field')
    responses = tuple(dict.fromkeys(parse_hex(text, RESPONSE_BYTES) for text in texts if text.strip()))
    if responses and hardware is None:
        raise ValueError('responses without the hardware key')
    challenge = None
    if responses:
        text = ''.join((one('challenge', str) or '').split())
        if not 2 <= len(text) <= 2 * CHALLENGE_BYTES or len(text) % 2:
            raise ValueError('invalid challenge')
        challenge = parse_hex(text, len(text) // 2)
    else:
        one('challenge', str)
    keys = UnlockKeys(keyfile=keyfile, challenge=challenge, responses=responses,
                      broker_key=hardware is not None and not responses)
    if keyfile is None and not keys.hardware:
        keys = None
    if not password:
        if keyfile is None and not responses:
            raise ValueError('empty password')
        if not responses:
            # The key file is then the user's only key: it must add key material.
            from .unlock_keys import keyfile_key
            if not keyfile_key(keyfile):
                raise ValueError('the key file has no key')
        password = None
    return password, keys


def call_opener(state, password, keys):
    """Call the state's opener; the page's keys go only to an opener that takes them."""
    if keys is None:
        return state.opener(state.database, password, state.keyfile)
    return state.opener(state.database, password, state.keyfile, keys=keys)


HARDWARE_CHANGED = ("The vault changed after this page opened. This attempt did not count toward the link's "
                    "limit. Try again with the hardware key.")


def hardware_problem(exc, computer: str) -> str:
    """The page text for a hardware key that gave no response; never a failed attempt."""
    from . import hardware_key
    tail = " This attempt did not count toward the link's limit."
    computer = isolated(computer)
    if isinstance(exc, hardware_key.NoHardwareKey):
        return (f"No hardware key was found on {computer}. Plug the key in there, or open this page on the "
                "computer with the key, in a browser with the akdbx extension, and try again." + tail)
    if isinstance(exc, hardware_key.TouchTimeout):
        return "The hardware key was not touched in time. Try again, and touch the key when it flashes." + tail
    return f"The hardware key did not answer: {exc}." + tail


def quick_button(state, action: str, label: str, *, unlock=False) -> str:
    """Only offer credentials enrolled for this vault and address."""
    rp = state.rp_id
    saved = state.quick.credentials(rp) if rp and state.quick.vault else []
    if not saved:
        return ''
    challenge = b64u(state.quick.new_challenge(rp, action=action))
    kind = 'submit' if unlock else 'button'
    return (f'<button type="{kind}" class="portal-submit unlock-submit"'
            f' data-quick-credentials="{html.escape(_compact(saved), quote=True)}" data-rp="{html.escape(rp, quote=True)}"'
            f' data-challenge="{challenge}"'
            f' data-idle-label="{label}" data-busy-label="Waiting for the security key…">'
            f'<span class="button-label">{label}</span>'
            '<span class="portal-progress unlock-progress" role="progressbar" aria-label="Waiting for the security key"'
            ' hidden></span></button>')


def quick_unlock_form(state, action: str) -> str:
    button = quick_button(state, action, 'Unlock with a security key', unlock=True)
    if not button:
        return ''
    return (f'<form data-unlock-form data-quick-form method="post" action="{action}" autocomplete="off">'
            f'{button}</form><p class="setup-note quick-or">Or unlock with the master password:</p>')


def quick_vault(state, quick, action, *, held=None):
    """Verify a fresh assertion, then open the file or check the vault already in memory."""
    from pykeepass.exceptions import CredentialsError
    from .unlock_keys import held_keys_match
    credential, prf, client, authenticator, signature = quick
    try:
        state.quick.verify(state.rp_id, state.origin, credential, client, authenticator, signature, action=action)
    except BadAssertion:
        raise CredentialsError('the security key answer is not valid for this page') from None
    password, material = state.quick.open(state.rp_id, credential, prf)
    keys = UnlockKeys(material=material) if material is not None else None
    if held is not None:
        # Only the file can tell us a setup is obsolete. Never remove one on an in-memory mismatch.
        if not held_keys_match(held, password, keys):
            raise QuickUnlockError('this key does not match the open vault')
        return held
    try:
        return call_opener(state, password, keys)
    except CredentialsError:
        try:
            state.quick.forget(state.rp_id, credential)
        except OSError:
            pass
        raise Stale() from None


def page_credentials(values, state):
    """A pairing or approval accepts exactly one way to authenticate."""
    quick = quick_credentials(values)
    if quick:
        return quick, None, None
    if set(values) - KEY_FIELDS - {'password'}:
        raise ValueError
    return None, *unlock_credentials(values, state.keyfile)


def _registration_id(text: str) -> bytes:
    credential = unb64u(text, limit=MAX_CREDENTIAL_ID)
    if b64u(credential) != text:
        raise ValueError('invalid credential ID')
    return credential


def _key_row(credential: str, created: int | None, common: str, single: bool) -> str:
    """Show a stable label even for older registrations without a usable timestamp."""
    try:
        _registration_id(credential)
    except ValueError:
        # Only the scoped list action can remove a registration without a usable ID.
        return ''
    fingerprint = hashlib.sha256(credential.encode('ascii')).hexdigest()[:10].upper()
    label = f'Key {fingerprint[:5]}-{fingerprint[5:]}'
    try:
        date = datetime.fromtimestamp(created, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    except (TypeError, ValueError, OSError, OverflowError):
        date = 'Date unknown'
    remove = 'Remove the security key set up here' if single else 'Remove'
    return (f'<div class="quick-key" data-credential="{html.escape(credential, quote=True)}">'
            f'<div><strong>{label}</strong><small>{date}</small>'
            '<span role="status" hidden>Matched</span></div>'
            f'<button type="button" class="quick-forget" data-quick-forget="one"{common}'
            f' aria-label="Remove {label}">{remove}</button></div>')


def quick_setup_section(state, message: str = '', error: bool = False) -> str:
    """After an unlock: set up a security key or passkey for the next unlocks, with a one-time token."""
    rp = state.rp_id
    if not rp or not state.quick.vault or not state.quick.available():
        return ''
    token, salt = state.quick.new_setup(rp)
    registrations = state.quick.registrations(rp)
    count = len(registrations)
    name = html.escape(f'akdbx on {display_name()}', quote=True)
    common = f' data-token="{html.escape(token, quote=True)}" data-rp="{html.escape(rp, quote=True)}"'
    note = (f'<p class="error" role="alert">{html.escape(message)}</p>' if error else
            f'<p class="quick-done" role="status">{html.escape(message)}</p>') if message else ''
    full, stored, damaged = count >= MAX_RECORDS, state.quick.stored(), state.quick.damaged()
    forget = ''
    if count and not damaged:
        rows = list(filter(None, (_key_row(credential, created, common, count == 1)
                                  for credential, created in registrations)))
        forget = ''.join(rows)
        if len(rows) > 1:
            forget = ('<div class="quick-heading">Security keys'
                      '<button type="button" class="quick-forget" data-quick-identify>Identify a key</button></div>'
                      + forget)
        if len(rows) < count:
            forget += '<p class="setup-note">Damaged key ID. Clear this list to remove it.</p>'
        if count > 1 or not rows:
            scope = f'all {count} security keys' if count > 1 else 'the security key'
            forget += (f'<button type="button" class="quick-forget" data-quick-forget{common}>'
                       f'Remove {scope} set up here</button>')
    store_full = stored >= MAX_STORED
    if (store_full or damaged) and stored > count:
        # Setups for other vaults or old addresses (a renamed relay) fill the broker: clear them here.
        forget += (f'<button type="button" class="quick-forget" data-quick-forget="all"{common}>Remove all '
                   f'{stored} security keys of this broker</button>')
    intro = ('A saved security key setup is damaged. No setups were changed. Remove all of them to set '
             'up a key again.' if damaged else
             f'{MAX_RECORDS} security keys are set up for this vault here, the limit. Remove one to set up '
             'another.' if full else
             f'This broker keeps {MAX_STORED} security key setups, its limit, for this and other vaults or '
             'addresses. Remove them to set up another.' if store_full else
             'Add a backup key, or a passkey on this device, in case you lose the first one.' if count else
             'Next time, unlock with a touch of a security key or with a passkey on this device, instead of the '
             'master password. The vault file does not change.')
    full = full or store_full or damaged
    label = 'Set up another security key' if count else 'Set up a security key'
    setup = '' if full else (
        f'<button type="button" class="portal-submit quick-setup-submit" data-quick-setup{common}'
        f' data-salt="{b64u(salt)}" data-name="{name}"><span class="button-label">{label}</span></button>')
    # Ticked: later unlocks show none of this, until the unlock form asks for it once.
    hide = (f'<label><input type="checkbox" data-quick-offer{common}{" checked" if state.quick.offer_hidden() else ""}>'
            f'{HIDE_SETUP_LABEL}</label>')
    return (f'<div class="quick-setup">{note}<p class="setup-note">{intro} {THREAT_MODEL}</p>{setup}'
            f'{forget}{hide}<p id="quick-status" class="portal-status" role="status" aria-live="polite"></p></div>')


def setup_option(state, checked: bool = False) -> str:
    """The unlock form's box that shows a hidden security key setup after this unlock; '' when not hidden.

    ``checked``: a failed attempt keeps the user's tick on the page that asks again.
    """
    if not state.rp_id or not state.quick.vault or not state.quick.available() or not state.quick.offer_hidden():
        return ''
    return (f'<label><input type="checkbox" name="{SHOW_SETUP}" value="on"{" checked" if checked else ""}>'
            f'{SHOW_SETUP_LABEL}</label>')


def unlocked_page(state, message: str = '', error: bool = False, *, offer: bool = True) -> bytes:
    """The page after this request unlocked the vault (never the page for an old link).

    ``offer`` False leaves out the security key setup and makes no setup token.
    """
    return _page("Vault unlocked", "<p>The broker is ready. You may close this page.</p>"
                 + (quick_setup_section(state, message, error) if offer else ''))


def _compact(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def browsing_first(keys, exc) -> bool:
    """After the broker's own key found nothing usable, offer this computer's key first.

    A late touch or a wrong password keeps the broker's key first.
    """
    from .hardware_key import HardwareKeyError, TouchTimeout
    return (keys is not None and keys.broker_key and isinstance(exc, HardwareKeyError)
            and not isinstance(exc, TouchTimeout))


# For ``keys_section``: the open vault has no challenge, so show no hardware key option.
NO_CHALLENGE = b''


def keys_section(state, *, open_section: bool = False, browsing_key: bool = False, seed: bytes | None = None) -> str:
    """The form's key file and hardware key fields; empty when the vault can use neither.

    The key file field shows when the broker has no key file of its own. The
    hardware key field shows for a vault that can use one (KDBX 4, Argon2).
    When the broker's computer has a key, the user chooses it or the key on
    the browsing computer (``browsing_key`` preselects the latter after the
    broker's key found nothing usable); otherwise the page asks the akdbx
    extension on the browsing computer. The page carries the broker's signed
    identity and a fresh signature for its challenge, which the extension
    checks without a request to the site.
    """
    from . import hardware_key
    parts, names = [], []
    if state.keyfile is None:
        names.append('key file')
        parts.append('<div class="field"><label for="keyfile">Key file</label>'
                     '<input id="keyfile" name="keyfile" type="file" aria-describedby="keyfile-note">'
                     '<p id="keyfile-note" class="setup-note">Only if the vault uses one. The broker keeps it '
                     'in memory and never saves it.</p></div>')
    # ``seed``: the open vault's challenge, or NO_CHALLENGE, when its own keys are checked (pairing an
    # open vault); None reads the vault file's header.
    seed = read_challenge(state.database) if seed is None else seed or None
    if seed is not None:
        names.append('hardware key')
        computer = html.escape(display_name())
        try:
            here = hardware_key.available()
        except Exception:
            here = False
        identity = getattr(getattr(state.broker, 'extension', None), 'identity', None)
        signed = ''
        if identity is not None:
            try:
                # The extension checks both without a request to the site: the public origin
                # statement, and a fresh signature by the same key for this page's challenge.
                signed = (f' data-hardware-identity="{html.escape(_compact(identity.message()), quote=True)}"'
                          f' data-hardware-proof="{html.escape(_compact(identity.sign_hardware(seed.hex())), quote=True)}"')
            except Exception:
                signed = ''
        touch = html.escape(f'Touch the hardware key on {isolated(display_name())} when it flashes.', quote=True)
        choice = ''
        if here:
            # Both routes stay selectable; after the broker found no usable key, this computer comes first.
            choice = ('<div class="hardware-route" role="radiogroup" aria-label="Where the key is">'
                      f'<label><input type="radio" name="hardware_route" value="broker" data-route="broker"'
                      f'{"" if browsing_key else " checked"}><span>Plugged into <strong><bdi>{computer}</bdi></strong></span></label>'
                      '<label><input type="radio" name="hardware_route" value="browser" data-route="extension"'
                      f'{" checked" if browsing_key else ""}><span>Plugged into this computer (akdbx extension)</span></label></div>')
            where = 'Touch the key when it flashes.'
        else:
            where = ('Plug the key into this computer and touch it when it flashes. The akdbx browser '
                     'extension talks to the key.')
        parts.append(
            '<div class="field unlock-hardware"><label><input type="checkbox" name="hardware" value="on"'
            f' data-hardware-key data-hardware-route="{"broker" if here else "extension"}"'
            f' data-hardware-challenge="{seed.hex()}" data-touch-text="{touch}"{signed} aria-describedby="hardware-note">'
            'Use my hardware key</label>'
            f'{choice}<p id="hardware-note" class="setup-note">{where}</p>'
            f'<input type="hidden" name="challenge" value="{seed.hex()}"></div>')
    if not parts:
        return ''
    # A vault may have no master password: its key file or hardware key alone opens it.
    parts.insert(0, '<p class="setup-note">No master password? Leave the password field empty.</p>')
    summary = ' or '.join(names)
    summary = summary[0].upper() + summary[1:]
    return (f'<details class="unlock-keys"{" open" if open_section else ""}>'
            f'<summary>{html.escape(summary)}</summary><div class="unlock-keys-body">{"".join(parts)}</div></details>')


REQUEST_IO_TIMEOUT = 5.0
CONNECTION_TIMEOUT = 15.0
# Once a whole request body is in, the rest is the broker's own work (the key
# check, a vault save), which can take longer on a busy computer.
WORK_TIMEOUT = 120.0


def read_body(handler, length: int) -> bytes:
    """Read a request body; once all of it is in, give the broker's own work its time (0.65.1).

    The connection deadline stops a peer that sends slowly. What follows a
    whole body is the broker's work: a deadline that ended it would close the
    connection after a save, and the page could not show the saved result.
    """
    cut = getattr(handler, 'form_cut', None)
    try:
        raw = handler.rfile.read(length)
    except BaseException:
        if cut is not None:
            cut()
        raise
    if len(raw) != length:
        if cut is not None:
            cut()  # No work runs for a form that did not arrive whole.
        return raw
    extend = getattr(getattr(handler, 'server', None), 'extend_request', None)
    if extend is not None:
        extend(handler.request, WORK_TIMEOUT)
    return raw


class ConnectionDeadline:
    """Absolute lifetime shared by a connection watchdog and its handler."""

    def __init__(self) -> None:
        self.expires_at = time.monotonic() + CONNECTION_TIMEOUT
        self.expired_event = threading.Event()
        self.timer = None

    def expire(self) -> None:
        self.expired_event.set()

    def expired(self) -> bool:
        return self.expired_event.is_set() or time.monotonic() >= self.expires_at

    def extend(self, seconds: float) -> None:
        """Move the deadline later (a hardware key's touch); never earlier."""
        self.expires_at = max(self.expires_at, time.monotonic() + seconds)


class ThreadingUnixHTTPServer(ThreadingHTTPServer):
    """HTTP over a filesystem-protected Unix socket for Tailscale Serve."""

    # Windows CPython does not expose AF_UNIX. The loopback HTTPS subclass
    # supplies AF_INET and its own initializer; keep importing it safe.
    address_family = getattr(socket, 'AF_UNIX', None)
    daemon_threads = True
    request_queue_size = MAX_HTTP_CONNECTIONS

    def __init__(
        self, server_address, *args, admit_root=False, **kwargs,
    ) -> None:
        if self.address_family is None:
            raise RuntimeError('Unix HTTP backend is unavailable on this platform')
        # Only the Tailscale Serve socket admits tailscaled (root) when the broker serves another user.
        self._admit_root = admit_root
        self._connection_slots = threading.BoundedSemaphore(MAX_HTTP_CONNECTIONS)
        self._deadline_lock = threading.Lock()
        self._deadlines: dict[socket.socket, ConnectionDeadline] = {}
        self._runtime_fd: int | None = None
        self._lifecycle_lock: int | None = None
        socket_path = Path(os.path.abspath(os.fspath(server_address)))
        runtime_path, self._runtime_fd = prepare_private_runtime_directory(
            socket_path.parent, listeners=True,
        )
        socket_path = runtime_path / socket_path.name
        self._socket_name = socket_path.name
        try:
            self._lifecycle_lock = acquire_lifecycle_lock(
                self._runtime_fd, self._socket_name,
            )
            remove_stale_socket(socket_path, self._runtime_fd, self._socket_name)
        except Exception:
            if self._lifecycle_lock is not None:
                os.close(self._lifecycle_lock)
                self._lifecycle_lock = None
            os.close(self._runtime_fd)
            self._runtime_fd = None
            raise
        super().__init__(str(socket_path), *args, **kwargs)

    def handle_error(self, request, client_address) -> None:
        # Unexpected exceptions may carry private form values. Never print a
        # traceback or exception message from a private HTTP worker.
        return

    def service_actions(self) -> None:
        # Expired staged secrets must be discarded even with no new requests.
        manager = getattr(self, 'write_manager', None)
        if manager is not None and manager.broker._vault_lock.acquire(blocking=False):
            try:
                manager._prune()
                manager.broker.card_targets.prune()
                manager.broker.identity_targets.prune()
            finally:
                manager.broker._vault_lock.release()
        # Expired codes and setup tokens go too, even when no one asks again.
        inbox = getattr(getattr(manager, 'broker', None), 'sms', None)
        if inbox is not None:
            inbox.prune()

    def get_request(self):
        # Reserve capacity before accept(), so no more than the bounded worker
        # count can become application-owned connections at once. Connections
        # beyond the cap remain in the kernel's bounded listen queue.
        self._connection_slots.acquire()
        try:
            request, client_address = super().get_request()
            if self.address_family == getattr(socket, 'AF_UNIX', None) and serves_another_user():
                # Any local user can reach the socket of a broker in its own account. Only
                # the desktop user, the broker account and, for Tailscale Serve, tailscaled (root)
                # get a byte read.
                uid = peer_uid(request)
                if not (uid == 0 and self._admit_root) and not peer_allowed(uid):
                    request.close()
                    raise OSError('socket peer of another user')
            request.settimeout(REQUEST_IO_TIMEOUT)
            return request, client_address
        except BaseException:
            self._connection_slots.release()
            raise

    @staticmethod
    def _expire_request(
        request: socket.socket, deadline: ConnectionDeadline,
    ) -> None:
        # The socket timeout above limits inactivity. This watchdog additionally
        # prevents a peer from extending a connection forever by slowly sending
        # bytes just before each inactivity deadline.
        deadline.expire()
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def extend_request(self, request: socket.socket, seconds: float) -> None:
        """Give one request more time; the watchdog follows the later deadline."""
        with self._deadline_lock:
            deadline = self._deadlines.get(request)
        if deadline is not None and not deadline.expired():
            deadline.extend(seconds)

    def _watch(self, request: socket.socket, deadline: ConnectionDeadline) -> None:
        remaining = deadline.expires_at - time.monotonic()
        if remaining > 0.05 and not deadline.expired_event.is_set():
            timer = threading.Timer(remaining, self._watch, args=(request, deadline))
            timer.daemon = True
            deadline.timer = timer
            timer.start()
            return
        self._expire_request(request, deadline)

    def request_expired(self, request: socket.socket) -> bool:
        with self._deadline_lock:
            deadline = self._deadlines.get(request)
        return deadline is None or deadline.expired()

    def process_request(self, request, client_address) -> None:
        try:
            super().process_request(request, client_address)
        except BaseException:
            # Thread creation can fail after get_request() reserved a slot.
            # Recover both the socket and capacity before propagating it.
            self.shutdown_request(request)
            self._connection_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        connection_deadline = ConnectionDeadline()
        with self._deadline_lock:
            self._deadlines[request] = connection_deadline
        deadline = threading.Timer(
            CONNECTION_TIMEOUT, self._watch,
            args=(request, connection_deadline),
        )
        deadline.daemon = True
        connection_deadline.timer = deadline
        deadline_started = False
        try:
            deadline.start()
            deadline_started = True
            try:
                self.finish_request(request, client_address)
            except (TimeoutError, ConnectionError, OSError):
                # Expected for expired or client-abandoned requests. Do not log
                # request data or a traceback for an untrusted connection.
                pass
            except Exception:
                self.handle_error(request, client_address)
        finally:
            if deadline_started:
                connection_deadline.expired_event.set()
                connection_deadline.timer.cancel()
            with self._deadline_lock:
                self._deadlines.pop(request, None)
            self.shutdown_request(request)
            self._connection_slots.release()

    def server_bind(self) -> None:
        # HTTPServer.server_bind assumes an INET (host, port) address.
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = None
        assert self._runtime_fd is not None
        os.chmod(self._socket_name, listener_mode(), dir_fd=self._runtime_fd)
        info = os.stat(
            self._socket_name, dir_fd=self._runtime_fd, follow_symlinks=False,
        )
        self._socket_identity = (info.st_dev, info.st_ino)

    def server_close(self) -> None:
        super().server_close()
        manager = getattr(self, 'write_manager', None)
        if manager is not None:
            with manager.broker._vault_lock:
                manager.broker.card_targets.close()
                manager.broker.identity_targets.close()
                manager.public_base = None
                for op in manager.operations.values():
                    op.password = None
                    op.import_candidates = ()
                    op.import_nonce = None
                    op.fill_refs.clear()
                    if op.state == 'pending':
                        op.state = 'cancelled'
        if self._runtime_fd is not None:
            unlink_socket_if_same(
                self._runtime_fd, self._socket_name,
                getattr(self, "_socket_identity", None),
            )
        if self._lifecycle_lock is not None:
            os.close(self._lifecycle_lock)
            self._lifecycle_lock = None
        if self._runtime_fd is not None:
            os.close(self._runtime_fd)
            self._runtime_fd = None


class UnlockState:
    """One private unlock link and its total budget of failed attempts.

    A link allows ``MAX_FAILED_ATTEMPTS`` failed authentication attempts in
    total, not per minute. The failure that reaches the limit blocks the link
    at once: its token stops working and the broker alerts unlock-notification
    subscribers that asked for blocked events. Time never expires a link, and
    the block is saved next to the notification state, so a broker restart
    keeps it. Only ``new_link`` (the broker's ``new-unlock-link`` action,
    after the user confirms) makes a new token. Reservations count toward the
    budget, so parallel requests cannot run more than the limit through the
    vault opener. Only incorrect credentials count as a failure.
    """

    def __init__(
        self,
        broker: Broker,
        database: Path,
        keyfile: Path | None,
        opener: Callable = open_vault_with_password,
        public_base: str | None = None,
    ) -> None:
        self.broker = broker
        self.database = database
        self.keyfile = keyfile
        self.opener = opener
        self.public_base = public_base
        self.token = secrets.token_urlsafe(32)
        self.failures = 0
        self.blocked = False
        # False while the block holds only in memory (its save failed).
        self.block_saved = True
        self.pending: set[int] = set()
        self.next_attempt = 0
        # Grows with each block and new link; a cross-site URL approval page
        # made before then stops working (approval_web).
        self.generation = 0
        self.lock = threading.Lock()
        self.unlock_lock = threading.Lock()
        # Security-key quick unlock setups, kept next to the unlock-link block.
        self.quick = QuickUnlock(broker.unlock_notifications, vault_id(database))
        approvals = getattr(broker, 'fill_approvals', None)
        if approvals is not None:
            # The fill budget and its passkeys belong to one vault file too.
            approvals.vault = vault_id(database)
        # The replies to the private pages' forms, for a page that loses one.
        self.results = PageResults()
        # Restore a block from before a restart before the page serves.
        if self._saved_block():
            self.blocked = True
            self.failures = MAX_FAILED_ATTEMPTS

    def _saved_block(self) -> bool:
        try:
            return self.broker.unlock_notifications.load_unlock_blocked()
        except Exception:
            # An unreadable or untrusted saved block fails closed: the link
            # stays blocked until the user confirms a new one.
            return True

    def _save_block(self, blocked: bool) -> None:
        """Save the block flag; raise OSError when it cannot be saved."""
        try:
            self.broker.unlock_notifications.save_unlock_blocked(blocked)
        except Exception:
            raise OSError('unlock block state could not be saved') from None

    @property
    def url(self) -> str:
        assert self.public_base is not None
        return self.public_base.rstrip("/") + "/?token=" + self.token

    @property
    def rp_id(self) -> str | None:
        """The WebAuthn relying party ID of this page: its host name (an IP address cannot be one)."""
        host = urlsplit(self.public_base).hostname if self.public_base else None
        return host if host and not re.fullmatch(r'[0-9.]+|.*:.*', host) else None

    @property
    def origin(self) -> str | None:
        """The link's non-secret HTTPS origin, without its token."""
        if self.public_base is None:
            return None
        parts = urlsplit(self.public_base)
        return f"{parts.scheme}://{parts.netloc}"

    def _matches(self, token: object) -> bool:
        # Called under self.lock. Bytes avoid compare_digest's refusal of
        # non-ASCII text, so any submitted value is simply invalid.
        return isinstance(token, str) and secrets.compare_digest(
            token.encode("utf-8", "surrogatepass"), self.token.encode("ascii"))

    def token_matches(self, token: str) -> bool:
        with self.lock:
            return self._matches(token)

    def issued(self, path: str, token: object) -> bool:
        """Whether the broker issued ``token`` for this page route and it still works (page_results, 0.69.0).

        Only a request with such a token keeps its reply, so requests with made-up
        tokens cannot push real replies out of the store. No check waits for a lock
        that slow work holds (the vault lock, the unlock attempts): a form never waits here.
        """
        if not isinstance(token, str) or not 0 < len(token) <= 128:
            return False
        if path == '/':
            # One read of the current link token: a replacement after this check
            # makes no difference, the reply is bound to the token that was sent.
            current = self.token
            return secrets.compare_digest(token.encode('utf-8', 'surrogatepass'), current.encode('ascii'))
        if path == '/quick-unlock':
            return self.quick.issued(token)
        if path == '/android/pair':
            return self.broker.mobile.pairing_code(token) is not None
        if path in ('/approver', '/approver/setup', '/approve'):
            return self.broker.fill_approvals.issued(path, token)
        if path == '/extension/pair':
            extension = getattr(self.broker, 'extension', None)
            return extension is not None and extension.pairing_issued(token)
        kind = WRITE_ROUTES.get(path)
        return kind is not None and self.broker.writes.issued(token, kind)

    def request_status(self, token: str) -> str:
        """Check one request's token, the block and the lock state together.

        The caller builds every response from the token it submitted, never
        from ``self.token``, so a request authorized by an old token cannot
        learn a replacement made after this check.
        """
        with self.lock:
            if not self._matches(token):
                return "invalid"
            if self.blocked:
                return "blocked"
            if not self.broker.locked:
                return "unlocked"
            return "ready"

    def remaining(self) -> int:
        with self.lock:
            return max(0, MAX_FAILED_ATTEMPTS - self.failures)

    def reserve_attempt(self, identity: str = "") -> int | None:
        """Atomically account for an attempt before expensive key derivation.

        The budget belongs to the link, not to an identity, so a stolen link
        cannot lock its owner out for a time window; it can only block itself.
        """
        with self.lock:
            if self.blocked or self.failures + len(self.pending) >= MAX_FAILED_ATTEMPTS:
                return None
            self.next_attempt += 1
            self.pending.add(self.next_attempt)
            return self.next_attempt

    def attempt_status(self, attempt: int, token: str) -> str:
        """Recheck mutable authorization state once this attempt reaches the opener."""
        with self.lock:
            if not self.broker.locked:
                self.pending.discard(attempt)
                return "unlocked"
            if self.blocked:
                self.pending.discard(attempt)
                return "blocked"
            if not self._matches(token):
                self.pending.discard(attempt)
                return "invalid"
            return "ready"

    def pairing_status(self, attempt: int, authorized: Callable[[], bool]) -> str:
        """Recheck a pairing attempt just before its password check.

        ``authorized`` reports whether the pairing token is still valid. A
        block revokes every pairing token, and the check runs under this
        link's lock, so a pairing token from before a block or a new link
        never gets a fresh budget.
        """
        with self.lock:
            if self.blocked:
                self.pending.discard(attempt)
                return "blocked"
            if attempt not in self.pending or not authorized():
                self.pending.discard(attempt)
                return "invalid"
            return "ready"

    def _revoke_pairings(self) -> None:
        # Called under self.lock. The hub lock never waits for this lock.
        extension = getattr(self.broker, "extension", None)
        if extension is not None:
            extension.revoke_pairings()
        if getattr(self.broker, 'mobile', None):
            self.broker.mobile.revoke_pairings()
        if getattr(self.broker, 'fill_approvals', None):
            self.broker.fill_approvals.revoke_pairings()

    def record_failure(self, attempt: int) -> bool:
        """Count one wrong password or key. Return True when it blocked the link."""
        with self.lock:
            if attempt not in self.pending:
                return False
            self.pending.discard(attempt)
            self.failures += 1
            if self.blocked or self.failures < MAX_FAILED_ATTEMPTS:
                return False
            # Block and alert under the broker's state lock, which also guards
            # subscribe-unlock: a subscriber either gets the blocked event or
            # sees unlock_blocked in its receipt, never neither.
            with self.broker._state_lock:
                self.blocked = True
                self.generation += 1
                try:
                    self._save_block(True)
                except OSError:
                    # The block holds in memory; a restart would lose it.
                    self.block_saved = False
                    print("akdbx: the unlock link is blocked, but the block could not be saved; "
                          "a broker restart would undo it. Check the broker's state folder.",
                          file=sys.stderr, flush=True)
                self._revoke_pairings()
                self.broker.unlock_notifications.publish_blocked()
            return True

    def record_success(self, attempt: int) -> None:
        self.quick.end_challenges()
        with self.lock:
            self.pending.discard(attempt)
            self.token = secrets.token_urlsafe(32)
            self.failures = 0
            try:
                self._save_block(False)
            except OSError:
                pass  # Only a confirmed new link clears a saved block.

    def cancel_attempt(self, attempt: int) -> None:
        """Release a reservation that did not reach a credential result."""
        with self.lock:
            self.pending.discard(attempt)

    def new_link(self) -> str | None:
        """Replace a blocked link with a fresh token and budget.

        Return the new private URL, or None when the current link is not
        blocked. Raise OSError, and keep the link blocked, when the cleared
        block cannot be saved: a restart must never undo a block silently.
        The broker cannot verify the user; the agent must have the user's
        confirmation before it asks for this.
        """
        with self.lock:
            if not self.blocked or self.public_base is None or self.pending:
                return None
            self._save_block(False)
            # Pairing links issued before now must not get the new budget.
            self._revoke_pairings()
            self.generation += 1
            self.token = secrets.token_urlsafe(32)
            self.failures = 0
            self.block_saved = True
            with self.broker._state_lock:
                self.blocked = False
                self.broker.unlock_url = self.url
                return self.broker.unlock_url


BLOCKED_TITLE = "Unlock link blocked"
BLOCKED_BODY = (
    "<p>This unlock link is blocked after three failed authentication attempts. "
    "It can no longer unlock the vault.</p>"
    "<p>Ask your agent for a new unlock link. If you did not make these attempts, "
    "tell your agent. Someone else may have used a private link.</p>"
)


OPEN_FAILED = ("Could not open the vault. This attempt did not count toward the link's limit. "
               "Check that the database file is available, then try again.")


def _page(title: str, body: str, *, named: bool = False) -> bytes:
    """``named``: the page was opened by a valid link, so it shows the broker's name."""
    return render(title, body, display_name() if named else None)


CARD_FORM = {'name', 'number', 'month', 'year', 'csc', 'confirmed'}
# 'confirmation' is only accepted from a page that an older broker made; the page no longer asks for it.
BLANK_ENTRY_FORM = {'password', 'confirmation', 'confirmed', *ENTRY_METADATA_FIELDS}
CARD_GONE = dict(
    saved='This card was already saved. You may close this page.',
    cancelled='This card page was cancelled. Ask for a new card page.',
    stale=cards.STALE, failed=cards.FAILED, expired=cards.EXPIRED)


def _group_label(path: str) -> str:
    return path or 'Top level (no folder)'


# The same for password, authenticator and identity pages; {kind} is lower case.
GONE = dict(
    saved='This {kind} was already saved to vault. You may close this page.',
    cancelled='This page was cancelled. Ask for a new save page.',
    stale='The vault changed after this page opened, so nothing was saved. Ask for a new save page.',
    failed='The save could not be confirmed. Ask for the save status before you try again.',
    expired='This page has expired or is no longer valid. Ask for a new save page.')
TOO_LONG = 'The entered details are too long. Shorten them and try again.'
# A save form that the broker cannot read: nothing was saved, and the page still works (0.69.0).
REJECTED = dict(ok=False, reason='rejected', error='The request was rejected, so nothing was saved. Try again.')


def _gone(kind: str, page_state: tuple) -> dict:
    """Result for a save page token that no longer opens a form."""
    reason, error = page_state
    if kind == 'card':
        message = CARD_GONE[reason]
    else:
        message = error if reason == 'failed' and error else GONE[reason].format(kind=SUBJECTS[kind].lower())
    return dict(ok=False, gone=True, reason=reason, error=message)


SUBJECTS = {'card': 'Card', 'identity': 'Identity', 'totp': 'Authenticator', 'password': 'Password'}


def _vault_text(message: str) -> str:
    """Save results name the vault, not the app."""
    return message.replace('AKDBX', 'vault')


def _save_result(kind: str, result: dict) -> tuple[str, str]:
    """The save result page title and body.

    ``data-save-result`` tells the page script the final state: saved,
    rejected (form still open), expired, stale, cancelled or failed.
    """
    reason = result['reason']
    # An earlier save that this page made is a success too.
    title = 'Success' if reason == 'saved' else 'Failure'
    if result['ok']:
        lines = [f'{SUBJECTS[kind]} saved to vault. You may close this page.']
        if kind in {'card', 'identity'}:
            lines.append(f'Saved as \u201c{result["title"]}\u201d in {_group_label(result["group"])}.')
    else:
        lines = [_vault_text(result['error'])]
    role = 'status' if reason == 'saved' else 'alert'
    paragraphs = ''.join(f'<p>{html.escape(line)}</p>' for line in lines)
    return title, (f'<div id="save-result" data-save-result="{html.escape(reason, quote=True)}" '
                   f'role="{role}">{paragraphs}</div>')


def _result_page(kind: str, result: dict) -> bytes:
    return _page(*_save_result(kind, result))


def _save_reason(op, result: dict) -> dict:
    """Add the page state to a password, authenticator or identity result."""
    if result['ok']:
        return dict(result, reason='saved')
    # A correctable form error leaves the write pending.
    return dict(result, reason='rejected' if op.state == 'pending' else 'failed')


def _submit(label: str, busy: str) -> str:
    """The shared save button: busy bar while saving, then a final state."""
    return (f'<button type="submit" class="portal-submit" data-idle-label="{html.escape(label, quote=True)}" '
            f'data-busy-label="{html.escape(busy, quote=True)}"><span class="button-label">{html.escape(label)}</span>'
            f'<span class="portal-progress" role="progressbar" aria-label="{html.escape(busy.rstrip(chr(0x2026)), quote=True)}" hidden></span></button>')


def _save_form(action: str, inner: str, label: str, busy: str, *, card: bool = False, autofill: bool = False) -> str:
    form = 'data-card-form ' if card else ''
    # The new-entry page lets the phone's password manager fill the account (autofill=True).
    return (f'<form {form}data-save-form method="post" action="{action}" autocomplete="{"on" if autofill else "off"}">{inner}'
            f'{_submit(label, busy)}</form>'
            '<p id="save-status" class="portal-status" role="status" aria-live="polite"></p>')


def _expiry_note(op) -> str:
    """When an identity or card save page stops working.

    The broker writes the time in UTC; the page script shows it in the
    viewer's time zone. Minutes are cut, never rounded up.
    """
    if op.expires_at is None:
        return ''
    stamp = expiry_text(op.expires_at)
    return (f'<p class="page-expiry" id="page-expiry">This page works until '
            f'<time datetime="{stamp}" data-local-time>{stamp[11:16]} UTC</time>. '
            'It stops sooner if the vault locks. After that, ask for a new save page.</p>')


def _entry_fields(groups: list) -> str:
    """The new-entry page: the vault details sit quietly on top, the account below.

    The title and the group say how and where the entry is kept, so they come
    first and look calmer. The username, password and site are what the user
    came to type, and the site is optional: it can be added later.
    """
    options = ''.join(f'<option value="{html.escape(path, quote=True)}"{" selected" if path == "" else ""}>'
                      f'{html.escape(_group_label(path))}</option>' for path in groups)
    # The top level is the default, so a save needs no extra tap. Not `required`: the top level has the
    # value "" (HTML treats that first option as a placeholder); the broker checks the group.
    group = ('<div class="field field-quiet"><label for="group">Group</label>'
             '<select id="group" name="group">' + options + '</select></div>')
    title = field('Title', 'title', kind='text', maxlength=4096, quiet=True)
    username = field('Username', 'username', kind='text', autocomplete='username', maxlength=4096)
    return (f'<div class="field-set">{title}{group}</div>' + username
            + field('Password', 'password', autocomplete='current-password')
            + field('Site URL (optional)', 'url', kind='text', inputmode='url', maxlength=4096, required=False))


def _card_form(op, action: str, groups: list) -> str:
    """Card save or update form. Title and group are non-secret and editable;
    an updated card keeps its group. Card values are never prefilled."""
    update = op.uuid is not None
    title = field('Title', 'title', kind='text', maxlength=4096, value=op.values['title'],
                  describedby='title-hint',
                  note='<p class="field-hint" id="title-hint">The name you and the agent see when choosing this card.</p>')
    current = op.values['group']
    options = [current] if update else groups
    choices = ''.join(f'<option value="{html.escape(path, quote=True)}"{" selected" if path == current else ""}>'
                      f'{html.escape(_group_label(path))}</option>' for path in options)
    hint = 'The vault folder this card is saved in.' + (' An updated card stays in its folder.' if update else '')
    # Not `required`: the top level has value "" and is the first option, which
    # HTML treats as a placeholder and would block the save. The broker checks it.
    control = 'disabled' if update else 'name="group"'
    group = (f'<div class="field"><label for="group">Group</label>'
             f'<select id="group" {control} aria-describedby="group-hint">{choices}</select>'
             f'<p class="field-hint" id="group-hint">{hint}</p></div>')
    fields = []
    for key, label, typ, limit, required, mode in (
            ('name', 'Cardholder name', 'text', 128, True, None),
            ('number', 'Card number', 'password', 32, True, 'numeric'),
            ('month', 'Expiry month (MM)', 'text', 2, True, 'numeric'),
            ('year', 'Expiry year (YYYY)', 'text', 4, True, 'numeric'),
            ('csc', 'Security code (optional)', 'password', 4, False, 'numeric')):
        note = f'<p class="field-error" id="{key}-error" hidden></p>'
        described = key + '-error'
        if key == 'number':
            # Only the detected brand is shown, never the number.
            note = '<p class="field-hint" id="card-brand" aria-live="polite"></p>' + note
            described += ' card-brand'
        fields.append(field(label, key, kind=typ, maxlength=limit, required=required, inputmode=mode,
                            describedby=described, note=note))
    label = 'Update card' if update else 'Save card'
    intro = ('<p>You are updating a saved card. Enter its current details.</p>' if update else
             '<p>Check the title and group, then enter the card details.</p>')
    inner = (f'{title}{group}{"".join(fields)}'
             '<label><input type="checkbox" name="confirmed" value="yes" required>I confirm this card and destination</label>')
    return intro + _save_form(action, inner, label, 'Saving card\u2026', card=True)


def _identity_title(op) -> str:
    """The identity's title field: the user may rename the identity on the page."""
    return field('Title', 'title', kind='text', maxlength=4096, value=op.values['title'], required=False,
                 describedby='title-hint',
                 note='<p class="field-hint" id="title-hint">The name you and the agent see when choosing '
                      'this identity. Leave it empty to keep the current title.</p>')


IDENTITY_ROUTE = '/.well-known/akdbx-identity'
# The akdbx extension's service worker sends this Origin; its manifest key fixes the ID.
EXTENSION_PAGE_ORIGIN = EXTENSION_ORIGIN.rstrip('/')


def handler_for(state: UnlockState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "akdbx"
        sys_version = ""

        def log_message(self, format, *args):
            return  # Never log URLs, identities, or form requests.

        def _identity_ok(self) -> bool:
            return bool(self._identity())

        def _identity(self) -> str:
            # The loopback HTTPS listener (Linux and Windows) terminates TLS
            # itself; never accept a caller-supplied proxy identity there.
            # Its configured origin is loopback or, for unlock from another
            # device, the Tailscale Serve name that proxies to the listener.
            # Only the filesystem-protected Unix-socket backend uses Tailscale's identity header.
            origin = getattr(self.server, 'local_origin', None)
            if origin is not None:
                expected = urlsplit(origin)
                if (self.headers.get_all('Host', []) != [expected.netloc]
                        or self.headers.get_all('Origin', []) not in ([], [origin])):
                    return ''
                return 'local user'
            return self.headers.get('Tailscale-User-Login', '')

        def _unlock_line(self) -> str:
            # Text only: _identity() still decides who may unlock. The loopback
            # HTTPS listener has no login to show; the legacy Tailscale socket
            # route shows the Tailscale login too.
            computer = html.escape(display_name())
            if getattr(self.server, 'local_origin', None) is not None:
                return f'Unlock the vault on <strong><bdi>{computer}</bdi></strong>.'
            login = html.escape(self._identity())
            return f'Unlock the vault on <strong><bdi>{computer}</bdi></strong> as <strong>{login}</strong>.'

        def _token(self) -> str:
            return parse_qs(urlsplit(self.path).query).get("token", [""])[0]

        def _expired(self) -> bool:
            return self.server.request_expired(self.request)

        def _send(self, status: HTTPStatus, body: bytes, *, content_type='text/html; charset=utf-8', import_page=False,
                  headers: dict | None = None) -> None:
            kept = getattr(self, '_result_request', None)
            if kept is not None:
                # Kept before the write: a page whose connection already closed can still ask for it.
                state.results.record(kept, status, content_type, body)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", content_security_policy(import_page=import_page))
            self.send_header("X-Content-Type-Options", "nosniff")
            # same-origin, not no-referrer: under no-referrer, Chromium sends
            # Origin: null on a form POST, which the Origin checks refuse.
            # Cross-origin requests still get no referrer, so the token stays here.
            self.send_header("Referrer-Policy", "same-origin")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def form_cut(self) -> None:
            """``read_body`` got less than the whole form: no work runs for it."""
            kept = getattr(self, '_result_request', None)
            if kept is not None:
                state.results.cut(kept)

        def _begin_result(self) -> bool:
            """Keep the reply of a page form that names its request; False after a refused repeat."""
            self._result_request = None
            ids = self.headers.get_all(REQUEST_HEADER, [])
            rid = request_id(ids[0]) if len(ids) == 1 else None
            path, identity = urlsplit(self.path).path, self._identity()
            if rid is None or path not in RESULT_ROUTES or not identity or not state.issued(path, self._token()):
                return True
            kept = state.results.begin(rid, path, self._token(), identity)
            if kept is None:
                # A request ID runs once: a repeat never runs the request again.
                self.close_connection = True  # Never read its form.
                self._send(HTTPStatus.CONFLICT, _page('Invalid request', '<p>Request rejected.</p>'))
                return False
            self._result_request = kept
            return True

        def _finish_result(self, raised: bool) -> None:
            kept, self._result_request = getattr(self, '_result_request', None), None
            if kept is not None:
                state.results.finish(kept, raised=raised, expired=self._expired())

        def _result_query(self) -> bool:
            """A page that lost its form's reply asks for it again (``X-Akdbx-Result``, page_results)."""
            asked = self.headers.get_all(RESULT_HEADER, [])
            if not asked:
                return False
            path, identity = urlsplit(self.path).path, self._identity()
            outcome, reply = 'unknown', None
            if len(asked) == 1 and identity and path in RESULT_ROUTES:
                # The ask waits for running work, but ends well within its own connection deadline.
                outcome, reply = state.results.answer(asked[0], path, self._token(), identity,
                                                      min(page_results.WAIT, CONNECTION_TIMEOUT * 2 / 3))
            if reply is not None:
                status, content_type, body = reply
                self._send(status, body, content_type=content_type, headers={RESULT_HEADER: outcome})
            else:
                status = {'working': HTTPStatus.ACCEPTED, 'none': HTTPStatus.OK}.get(outcome, HTTPStatus.NOT_FOUND)
                self._send(status, b'', content_type='text/plain; charset=utf-8', headers={RESULT_HEADER: outcome})
            return True

        def _write_request(self) -> bool:
            from .import_web import handle_import
            from .extension_web import handle_pairing
            from .mobile import handle_mobile
            from .sms_web import handle_sms
            from .approval_web import handle_approval
            from .fill_approvals_web import handle_fill_approvals
            if (handle_mobile(self, state) or handle_import(self, state) or handle_pairing(self, state)
                    or handle_sms(self, state)
                    or handle_approval(self, state) or handle_fill_approvals(self, state)):
                return True
            route = urlsplit(self.path).path
            kind = {'/write': 'password', '/totp': 'totp', '/card': 'card', '/identity': 'identity'}.get(route)
            if kind is None:
                return False
            if not self._identity_ok():
                self._send(HTTPStatus.NOT_FOUND, _page('Not found', '<p>Invalid password request.</p>'))
                return True
            # Read the whole form before any wait for the vault (0.65.1): the
            # connection deadline is for the sender, and the broker's own waits
            # come after it. Outside the vault lock, so a stalled sender cannot
            # block fills. The exact limit of this page is checked below.
            raw = None
            if self.command == 'POST':
                read = False
                try:
                    length = int(self.headers.get('Content-Length', '0'))
                    largest = (48 * 1024 if kind in {'identity', 'card'} else MAX_BODY) + 48 * 1024
                    if (self.headers.get('Content-Type', '').split(';')[0] == 'application/x-www-form-urlencoded'
                            and 0 < length <= largest):
                        read = True
                        raw = read_body(self, length)
                except Exception:
                    raw = None
                # A sender past the deadline, or a form that did not arrive
                # whole, gets no work time and no wait for the vault.
                if self._expired():
                    return True
                if read and (raw is None or len(raw) != length):
                    self._send(HTTPStatus.BAD_REQUEST, _result_page(kind, REJECTED))
                    return True
            with state.broker._vault_lock:
                op = state.broker.writes.by_token(self._token(), kind)
                if op is None and (kind == 'card' or self.command != 'GET'):
                    # Why the page no longer saves; a page script shows it on its button.
                    gone = _gone(kind, state.broker.writes.page_state(self._token(), kind))
                    self._send(HTTPStatus.NOT_FOUND, _result_page(kind, gone))
                    return True
                if op is None or op.password is not None:
                    self._send(HTTPStatus.NOT_FOUND, _page('Not found', '<p>Invalid or expired password request.</p>')
                               if self.command == 'GET' else
                               _result_page(kind, _gone(kind, ('expired', None))))
                    return True
                if self.command == 'GET':
                    destination = ''.join(f'<dt>{html.escape(key)}</dt><dd>{html.escape(value)}</dd>' for key, value in op.values.items())
                    action = route + '?token=' + html.escape(op.token, quote=True)
                    if kind == 'card':
                        body = _card_form(op, action, group_paths(state.broker.vault))
                    elif kind == 'identity':
                        # Only the fields the agent asked for; inputs are never prefilled.
                        fields = ''.join(field(IDENTITY_FIELDS[key], key, kind='date' if key == 'bday' else 'text',
                                               maxlength=None if key == 'bday' else IDENTITY_FIELD_LIMIT,
                                               required=len(op.fields) == 1) for key in op.fields)
                        hint = 'Enter the detail you want to save.' if len(op.fields) == 1 else 'Enter only the details you want to save.'
                        if op.uuid is not None:
                            # Saved values are never shown; empty fields keep them.
                            hint = ('You are updating a saved identity. Saved values are not shown. ' + hint
                                    + ('' if len(op.fields) == 1 else ' A field you leave empty keeps its saved value.'))
                        inner = (f'{_identity_title(op)}<p>{hint}</p>{fields}<label><input type="checkbox" name="confirmed" '
                                 'value="yes" required>I confirm this identity and destination</label>')
                        label = 'Update identity' if op.uuid is not None else 'Save identity'
                        body = (f'<dl><dt>Group</dt><dd>{html.escape(_group_label(op.values["group"]))}</dd></dl>'
                                + _save_form(action, inner, label, 'Saving identity\u2026'))
                    elif kind == 'totp':
                        replacement = '<p>This replaces the saved authenticator key.</p>' if op.replace else ''
                        setup = field('Setup key or otpauth TOTP URI', 'setup', maxlength=4096)
                        body = f'<dl>{destination}</dl><p>Import the setup key or otpauth URI for this account. This saves the authenticator in your vault without changing the website. Keep a separate recovery method.</p>{replacement}' + _save_form(
                            action, f'{setup}<label><input type="checkbox" name="confirmed" value="yes" required>I confirm this account and authenticator key</label>',
                            'Save authenticator', 'Saving authenticator\u2026')
                        body += '<p><a href="/totp/import?token=' + html.escape(op.token, quote=True) + '">Import QR images / Google export, or review a browser capture</a></p>'
                    else:
                        password_fields = field('Chosen password', 'password', autocomplete='new-password') + field('Repeat password', 'confirmation', autocomplete='new-password')
                        if op.needs_destination:
                            groups = group_paths(state.broker.vault, exclude_recycle_bin=True)
                            body = '<p>Enter the account details and choose where to keep them.</p>' + _save_form(
                                action, _entry_fields(groups), 'Save entry', 'Saving entry\u2026', autofill=True)
                        else:
                            body = f'<dl>{destination}</dl><p>Save only after the website has accepted this password. This changes only the copy in your vault.</p>' + _save_form(
                                action, f'{password_fields}<label><input type="checkbox" name="confirmed" value="yes" required>I confirm this destination and password update</label>',
                                'Save password', 'Saving password\u2026')
                    # Pages with their own lifetime say when they stop (none for a page without one).
                    # (The new-entry page keeps its lifetime but does not announce it.)
                    if not op.needs_destination:
                        body = _expiry_note(op) + body
                    title = {'card': 'Update card' if op.uuid else 'Save card',
                             'identity': 'Update identity' if op.uuid else 'Save identity',
                             'totp': 'Confirm authenticator',
                             'password': 'New Credential' if op.needs_destination else 'Confirm password'}[kind]
                    self._send(HTTPStatus.OK, _page(title, body))
                    return True
            too_long = False
            try:
                length = int(self.headers.get('Content-Length', '0'))
                # Each Unicode code point can use four percent-encoded UTF-8 bytes.
                # A card title and group can each be 4096 UTF-8 bytes.
                limit = 48 * 1024 if kind in {'identity', 'card'} else MAX_BODY
                if op.needs_destination:
                    # Four 4096-byte metadata fields may be percent-encoded.
                    limit += 48 * 1024
                too_long = length > limit
                if self.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded' or not 0 < length <= limit:
                    raise ValueError
                if raw is None:
                    raise ValueError
                if len(raw) != length or self._expired():
                    return True
                if op.needs_destination:
                    values = parse_form(raw, keep_blank_values=True, max_num_fields=len(BLANK_ENTRY_FORM))
                    if set(values) - BLANK_ENTRY_FORM:
                        raise ValueError
                else:
                    values = parse_qs(raw.decode('utf-8'), strict_parsing=True, keep_blank_values=True, errors='strict')
                if any(len(v) != 1 for v in values.values()):
                    raise ValueError
                if kind == 'totp' and set(values) - {'setup', 'confirmed'}:
                    raise ValueError
                if kind == 'card' and not CARD_FORM <= set(values) <= CARD_FORM | {'title', 'group'}:
                    raise ValueError
                # The page shows only the fields this save asked for.
                if kind == 'identity' and not (set(op.fields) | {'confirmed'} <= set(values)
                                               <= set(op.fields) | {'confirmed', 'title'}):
                    raise ValueError
            except Exception:
                # Too much text can be corrected on the open page; nothing was saved.
                self._send(HTTPStatus.BAD_REQUEST, _result_page(kind, dict(ok=False, reason='rejected', error=TOO_LONG))
                           if too_long else _result_page(kind, REJECTED))
                return True
            with state.broker._vault_lock:
                # Cancellation/expiry may have happened during the private POST.
                op = state.broker.writes.by_token(self._token(), kind)
                if op is None and not self._expired():
                    result = _gone(kind, state.broker.writes.page_state(self._token(), kind))
                elif op is not None and self._expired():
                    # The deadline ended before the save: nothing was saved and the page still
                    # works. No reply, so the page's ask hears 'none' (page_results).
                    return True
                elif op is None:
                    self._send(HTTPStatus.NOT_FOUND, _result_page(kind, _gone(kind, ('expired', None))))
                    return True
                else:
                    result = state.broker.session.run(
                        lambda: self._submit_write(kind, op, values),
                        lambda: _gone(kind, ('expired', None)))
            # No submitted fields, parser exceptions or secrets enter the page.
            if kind != 'card' and not result.get('gone'):
                result = _save_reason(op, result)
            status = (HTTPStatus.OK if result['ok'] else HTTPStatus.NOT_FOUND
                      if result.get('gone') or result['reason'] == 'expired' else HTTPStatus.CONFLICT)
            self._send(status, _result_page(kind, result))
            return True

        def _submit_write(self, kind, op, values):
            if kind == 'card':
                # The page may change the prepared title and group.
                chosen = {key: values[key][0] for key in ('title', 'group') if key in values}
                return state.broker.cards.submit(op, {k: values[k][0] for k in ('name', 'number', 'month', 'year', 'csc')},
                                                   values.get('confirmed') == ['yes'], chosen)
            elif kind == 'identity':
                return state.broker.identities.submit(op, {key: values[key][0] for key in op.fields},
                                                        values['confirmed'] == ['yes'], values.get('title', [None])[0])
            elif kind == 'totp':
                return state.broker.writes.submit_totp(op, values.get('setup', [''])[0], values.get('confirmed') == ['yes'])
            else:
                destination = ({key: values[key][0] for key in ENTRY_METADATA_FIELDS if key in values}
                               if op.needs_destination else None)
                # The new-entry page asks for the password once and has no confirmation box: pressing
                # save is the confirmation. An explicit "no" is still refused.
                confirmed = (None if op.needs_destination and 'confirmed' not in values
                             else values.get('confirmed') == ['yes'])
                return state.broker.writes.submit(op, values.get('password', [''])[0],
                                                  values.get('confirmation', [None if op.needs_destination else ''])[0],
                                                  confirmed, destination=destination)

        def _identity_route(self) -> bool:
            """``/.well-known/akdbx-identity``: the broker's public signed origin statement.

            The extension's service worker reads it over HTTPS from its trusted
            origin before it stores a first broker key, so a replaced native
            host cannot supply its own key for that origin. It holds only the
            public key and the signed statement, so it needs no token and also
            accepts the extension's own Origin. The Host check stays; no other
            Origin is accepted, so a web page on another origin cannot read it.
            """
            if urlsplit(self.path).path != IDENTITY_ROUTE:
                return False
            local = getattr(self.server, 'local_origin', None)
            own = local if local is not None else state.origin
            if local is not None:
                allowed = self.headers.get_all('Host', []) == [urlsplit(local).netloc]
            else:
                # The legacy Unix-socket route: only Tailscale Serve reaches it.
                allowed = bool(self.headers.get('Tailscale-User-Login', ''))
            allowed = allowed and self.headers.get_all('Origin', []) in ([], [own], [EXTENSION_PAGE_ORIGIN])
            identity = getattr(getattr(state.broker, 'extension', None), 'identity', None)
            if self.command != 'GET':
                self.close_connection = True  # Never read a request body here.
            if not allowed or identity is None:
                self._send(HTTPStatus.NOT_FOUND, _page('Not found', '<p>Not found.</p>'))
            elif self.command != 'GET':
                self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
                self.send_header('Allow', 'GET')
                self.send_header('Content-Length', '0')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
            else:
                body = json.dumps(identity.message(), sort_keys=True, separators=(',', ':')).encode('ascii')
                self._send(HTTPStatus.OK, body, content_type='application/json')
            return True

        def _other_method(self) -> None:
            if not self._identity_route():
                # The standard answer for every other route, as before.
                self.send_error(HTTPStatus.NOT_IMPLEMENTED, f'Unsupported method ({self.command!r})')

        do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _other_method

        def do_GET(self) -> None:
            if self._result_query() or self._identity_route() or self._write_request():
                return
            token = self._token()
            if not self._identity_ok():
                self._send_invalid()
                return
            if self._send_status(state.request_status(token)):
                return
            self._send(HTTPStatus.OK, self._unlock_page(token))

        def _send_invalid(self) -> None:
            self._send(HTTPStatus.NOT_FOUND, _page("Not found", "<p>This unlock request is invalid.</p>"))

        def _send_blocked(self) -> None:
            self._send(HTTPStatus.FORBIDDEN, _page(BLOCKED_TITLE, BLOCKED_BODY))

        def _send_status(self, status: str) -> bool:
            """Answer a request that cannot try a password; False when it can."""
            if status == "invalid":
                self._send_invalid()
            elif status == "blocked":
                self._send_blocked()
            elif status == "unlocked":
                self._send(HTTPStatus.OK, _page("Vault unlocked", "<p>The broker is ready. You may close this page.</p>"))
            else:
                return False
            return True

        def _unlock_page(self, token: str, error: str = "", *, keys_open: bool = False,
                         browsing_key: bool = False, show_setup: bool = False) -> bytes:
            # Always the token that authorized this request, never state.token:
            # a caller with an old link must not see its replacement.
            action = "?token=" + html.escape(token, quote=True)
            keys = keys_section(state, open_section=keys_open, browsing_key=browsing_key)
            password_field = field('Master password', 'password', autocomplete='current-password', autofocus=True)
            message = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ''
            encoding = ' enctype="multipart/form-data"' if keys else ''
            body = (f'{message}<p>{self._unlock_line()}</p>{quick_unlock_form(state, action)}'
                    f'<form data-unlock-form method="post" action="{action}"{encoding} autocomplete="off">'
                    f'{password_field}{keys}{setup_option(state, show_setup)}'
                    '<button type="submit" class="portal-submit unlock-submit"'
                    ' data-idle-label="Unlock vault" data-busy-label="Unlocking\u2026">'
                    '<span class="button-label">Unlock vault</span>'
                    '<span class="portal-progress unlock-progress" role="progressbar" aria-label="Unlocking" hidden></span></button>'
                    '</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>')
            return _page("Unlock vault", body)

        def _bad_request(self) -> None:
            self._send(HTTPStatus.BAD_REQUEST, _page("Invalid request", "<p>The request was rejected.</p>"))

        def _quick_route(self) -> bool:
            """``/quick-unlock``: set up or remove security keys, only with the token of an unlock page."""
            if urlsplit(self.path).path != '/quick-unlock':
                return False
            rejected = _page('Security key', '<p>The request was rejected.</p>')
            if self.command != 'POST' or not self._identity_ok():
                self._send(HTTPStatus.NOT_FOUND, _page('Not found', '<p>Not found.</p>'))
                return True
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 8192 or is_multipart(self.headers):
                    raise ValueError
                raw = read_body(self, length)
                if len(raw) != length:
                    raise ValueError
                values = parse_form(raw, keep_blank_values=True)
                if (not {'action', 'token'} <= set(values) <= {'action', 'token', 'credential', 'prf', 'public_key', 'alg'}
                        or any(len(item) != 1 for item in values.values())):
                    raise ValueError
                action, token = values['action'][0], values['token'][0]
                if action not in ('setup', 'forget', 'forget-one', 'forget-all', 'hide', 'show'):
                    raise ValueError
                # The page script also names the token in the address, which binds its kept reply
                # (page_results); it must be the form's token.
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                if query and query != {'token': [token]}:
                    raise ValueError
                if action == 'forget-one':
                    if set(values) != {'action', 'token', 'credential'}:
                        raise ValueError
                    target = _registration_id(values['credential'][0])
                elif action != 'setup' and set(values) != {'action', 'token'}:
                    raise ValueError
            except Exception:
                self._send(HTTPStatus.BAD_REQUEST, rejected)
                return True
            rp, broker = state.rp_id, state.broker
            choice = action in ('hide', 'show')
            locked = _page('Security key', '<p>The vault is locked, so this choice was not saved. Unlock it first, then '
                                           'change it on the page that unlocked it.</p>' if choice else
                                           '<p>The vault is locked. Unlock it first, then set up the security key '
                                           'on the page that unlocked it.</p>')
            # Broker.lock takes this lock too: the vault cannot close between the check and the read.
            with state.unlock_lock:
                vault = broker.vault
                if rp is None or vault is None or broker.locked:
                    self._send(HTTPStatus.CONFLICT, locked)
                    return True
                # The choice needs the same one-time token as a setup: only the page after an unlock has it.
                salt = state.quick.take_setup(token, rp)
                if salt is None:
                    self._send(HTTPStatus.FORBIDDEN, _page('Security key', (
                        '<p>This page has expired, so this choice was not saved. Unlock the vault again to change it.</p>'
                        if choice else '<p>This setup link was used or has expired. Unlock the vault again to set up '
                                       'a security key.</p>')))
                    return True
                # A failed setup answers with the unlocked page again, which has a new token.
                status, error = HTTPStatus.OK, False
                try:
                    if choice:
                        state.quick.hide_offer(action == 'hide')
                        message = SETUP_HIDDEN if action == 'hide' else SETUP_SHOWN
                    elif action == 'forget-one':
                        if not state.quick.forget(rp, target):
                            raise QuickUnlockError('this security key is no longer set up for this vault here')
                        message = 'Removed 1 security key.'
                    elif action in ('forget', 'forget-all'):
                        removed = state.quick.forget(rp) if action == 'forget' else state.quick.forget_all()
                        message = f'Removed {removed} security key{"" if removed == 1 else "s"}.'
                    else:
                        credential = unb64u(values['credential'][0], limit=MAX_CREDENTIAL_ID)
                        prf = unb64u(values['prf'][0], limit=PRF_BYTES)
                        key = unb64u(values['public_key'][0], limit=4096)
                        alg = int(values['alg'][0]) if values['alg'][0] in {str(a) for a in ALGORITHMS} else 0
                        holder = getattr(vault, 'keyfile', None)
                        state.quick.enroll(rp, credential, prf, salt, key, alg, getattr(vault, 'password', None),
                                           holder.getvalue() if holder is not None else None)
                        message = 'Security key set up. Next time, unlock with it.'
                except QuickUnlockError as exc:
                    status, error, message = HTTPStatus.CONFLICT, True, str(exc)[:1].upper() + str(exc)[1:] + '.'
                except (KeyError, ValueError):
                    status, error = HTTPStatus.BAD_REQUEST, True
                    message = 'The security key returned an invalid response. Try again.'
                except OSError:
                    status, error = HTTPStatus.SERVICE_UNAVAILABLE, True
                    message = ('Could not save this choice. Try again.' if choice else
                               'Could not save the security key setup. Try again.')
                self._send(status, unlocked_page(state, message, error))
            return True

        def do_POST(self) -> None:
            if not self._begin_result():
                return
            raised = True
            try:
                self._post()
                raised = False
            finally:
                self._finish_result(raised)

        def _post(self) -> None:
            if self._identity_route() or self._quick_route() or self._write_request():
                return
            identity = self._identity()
            submitted_token = self._token()
            if not identity:
                self._send_invalid()
                return
            if self._send_status(state.request_status(submitted_token)):
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > body_limit(self.headers, MAX_BODY):
                self._bad_request()
                return
            raw = read_body(self, length)
            if len(raw) != length:
                if not self._expired():
                    self._bad_request()
                return
            if self._expired():
                return
            # Parse before reserving: a malformed or empty form is not an attempt.
            try:
                values = parse_unlock_body(self.headers, raw)
                if not set(values) <= {'password', SHOW_SETUP} | KEY_FIELDS | QUICK_FIELDS:
                    raise ValueError
                # Only the password form has the box; it asks nothing of the vault.
                show_setup = values.pop(SHOW_SETUP, None)
                if show_setup not in (None, ['on']) or show_setup and QUICK_FIELDS & set(values):
                    raise ValueError
                quick = quick_credentials(values)
                by_key = quick is not None
                password, keys = (None, None) if quick else unlock_credentials(values, state.keyfile)
            except ValueError:
                self._bad_request()
                return
            finally:
                raw = b""
                values = None
            attempt = state.reserve_attempt(identity)
            if attempt is None:
                password = ""
                if state.blocked:
                    self._send_blocked()
                else:
                    # Every remaining attempt of this link is already running.
                    self._send(HTTPStatus.TOO_MANY_REQUESTS, self._unlock_page(
                        submitted_token, "Another unlock attempt is in progress. Wait for its result.",
                        show_setup=show_setup is not None))
                return

            try:
                if self._expired():
                    return
                with state.unlock_lock:
                    # Waiting behind another KDF may consume this request's
                    # entire network lifetime. Never begin new expensive work
                    # for a client whose absolute deadline has passed.
                    if self._expired():
                        return
                    if self._send_status(state.attempt_status(attempt, submitted_token)):
                        return
                    if keys is not None and keys.broker_key:
                        # The key on this computer waits up to its touch timeout.
                        from .hardware_key import TOUCH_TIMEOUT
                        self.server.extend_request(self.request, TOUCH_TIMEOUT + 20)
                    try:
                        vault = (quick_vault(state, quick, '?token=' + submitted_token) if quick
                                 else call_opener(state, password, keys))
                    except Exception as exc:
                        from .hardware_key import HardwareKeyError
                        if isinstance(exc, QuickUnlockError):
                            # No setup for this key here, or one that no longer opens the vault.
                            quick = None
                            state.cancel_attempt(attempt)
                            self._send(HTTPStatus.CONFLICT, self._unlock_page(
                                submitted_token, str(exc)[:1].upper() + str(exc)[1:] + ". This attempt did not "
                                "count toward the link's limit."))
                            return
                        # This computer's key comes first after the broker's found nothing usable, and
                        # stays first after a try that brought this computer's responses.
                        browsing = browsing_first(keys, exc) or (keys is not None and bool(keys.responses))
                        password, keys_used, keys = "", keys is not None, None
                        if isinstance(exc, (ChallengeChanged, HardwareKeyError)):
                            # No response, or one for another challenge: not a failed attempt.
                            state.cancel_attempt(attempt)
                            self._send(HTTPStatus.CONFLICT, self._unlock_page(
                                submitted_token, HARDWARE_CHANGED if isinstance(exc, ChallengeChanged)
                                else hardware_problem(exc, display_name()), keys_open=True,
                                browsing_key=browsing, show_setup=show_setup is not None))
                            return
                        if not is_wrong_credentials(exc):
                            # A store or I/O error says nothing about the
                            # password: it never counts toward the block.
                            state.cancel_attempt(attempt)
                            self._send(HTTPStatus.SERVICE_UNAVAILABLE, self._unlock_page(
                                submitted_token, OPEN_FAILED, show_setup=show_setup is not None))
                            return
                        if state.record_failure(attempt) or state.blocked:
                            self._send_blocked()
                            return
                        left = state.remaining()
                        self._send(HTTPStatus.UNAUTHORIZED, self._unlock_page(
                            submitted_token,
                            ("The security key did not unlock the vault. " if quick else
                             "Could not unlock the vault. Check your master password, key file "
                             "and hardware key, and try again. " if keys_used else
                             "Could not unlock the vault. Check your master password and try again. ")
                            + (f"{left} attempts left for this link." if left != 1 else
                               "1 attempt left for this link; another failure blocks it."),
                            keys_open=keys_used, browsing_key=browsing, show_setup=show_setup is not None))
                        return
                    finally:
                        password, keys = "", None

                    state.broker.unlock(vault)
                    state.record_success(attempt)  # invalidate the submitted URL
                    # Only a master-password unlock gets a setup token (0.68.0): a held key never adds
                    # more keys. A hidden setup shows only when this unlock's own form asked for it.
                    self._send(HTTPStatus.OK, unlocked_page(
                        state, offer=not by_key and (show_setup is not None or not state.quick.offer_hidden())))
            finally:
                state.cancel_attempt(attempt)

    return Handler


def start_unlock_server(
    broker: Broker,
    database: Path,
    keyfile: Path | None,
    socket_path: Path,
    public_base_url: str,
    opener: Callable = open_vault_with_password,
) -> tuple[ThreadingUnixHTTPServer, str]:
    socket_path = Path(socket_path).expanduser()
    if not socket_path.is_absolute():
        raise ValueError("unlock socket path must be absolute")
    state = UnlockState(broker, database, keyfile, opener, public_base=public_base_url)
    server = ThreadingUnixHTTPServer(str(socket_path), handler_for(state), admit_root=True)
    url = state.url
    broker.unlock_url = url
    broker.unlock_link = state
    broker.writes.public_base = public_base_url
    broker.merges.database = database
    server.write_manager = broker.writes
    thread = threading.Thread(target=server.serve_forever, name="akdbx-web-unlock", daemon=True)
    thread.start()
    return server, url
