"""Passkeys and security-key two-factor sign-in, answered by the broker through the browser extension.

akdbx acts as a WebAuthn authenticator for the user's own accounts. The
credential lives in the KeePass vault in KeePassXC's passkey format, so the
user's other KeePass apps (KeePassXC, KeePassXC-Browser, StrongBox and others
that read these attributes) can use it too. The private key never leaves the
broker: the agent sees only fixed receipts, and the browser sees only what a
security key gives a website (a public key, an attestation object, a
signature).

Nothing here signs without an approval. This module is the agent's way: each
registration (``create``) or sign-in (``get``) needs an agent pin. The other
way, the person's click in the extension's passkey window (fill extension
0.23.0), is passkey_window.py; it uses this module's checks, encodings and
storage. A pin (``pin-passkey``) binds one browser tab document, its exact
HTTPS origin, the selected entry (fresh search handle plus exact
metadata, and the page origin must be one of the entry's origins), the mode,
and for a sign-in the relying party ID stored with the entry. The extension's
wrapper of ``navigator.credentials`` (in every top-level HTTPS document from
0.23.0, else installed when the pin arms) then answers only the first
matching request in that document, within 60 seconds, before any window.
A locked vault refuses the pin, and a lock clears it.

The page's request goes from the extension's isolated world to its service
worker, which seals it to the broker under the extension's capture key
(``akdbx-extension-capture-v1``) and the pin, so the native host relays only
ciphertext. The broker builds ``clientDataJSON`` itself from the origin that
the browser reports for the pinned document, checks the relying party ID with
the WebAuthn rule (the origin's host or a registrable suffix of it, never a
public suffix), and seals its answer to the extension. The extension checks
the sealed facts against its own browser facts before the page gets it.

A registration saves the new credential as the entry's *pending* passkey (one
protected custom field). ``commit-passkey --site-accepted`` moves it into the
KeePassXC attributes after the agent saw the website accept the key; an
existing passkey needs ``--replace`` and stays in the entry's history.

Format notes, from KeePassXC's source (src/core/EntryAttributes.cpp,
src/browser/BrowserService.cpp, src/browser/BrowserPasskeys.cpp):

* ``KPEX_PASSKEY_USERNAME``, ``KPEX_PASSKEY_RELYING_PARTY``: plain;
  ``KPEX_PASSKEY_CREDENTIAL_ID``, ``KPEX_PASSKEY_PRIVATE_KEY_PEM``,
  ``KPEX_PASSKEY_USER_HANDLE``: protected; ``KPEX_PASSKEY_FLAG_BE`` and
  ``KPEX_PASSKEY_FLAG_BS``: ``"1"``; the entry gets the tag ``Passkey``.
* Credential ID and user handle are unpadded base64url text; the private key
  is an unencrypted PKCS#8 PEM. KeePassXC reads ``KPEX_PASSKEY_GENERATED_USER_ID``
  and ``KPXC_PASSKEY_USERNAME`` (StrongBox) first when present; so does akdbx.
* The signature counter is always 0. KeePassXC never counts, and a counter that
  akdbx raised would make the next KeePassXC sign-in look like a cloned key to
  a website that checks counters. Synced passkeys use 0 for the same reason.
* Attestation is ``none`` with akdbx's own AAGUID (``AAGUID`` below). A
  website that looks provider IDs up (FIDO Metadata Service) can name akdbx
  once that list has this ID. With ``none`` attestation there is no
  certificate, so the ID makes no claim of a certified device model. Flags:
  user present and user verified (the vault is open and an agent pin approved
  this one request), backup eligible and backed up (the credential is in a KDBX
  file that the user copies and syncs), as KeePassXC. A registration from a
  paired phone (``backed_up=False``) is backup eligible but not backed up.

New credentials use ES256 (ECDSA P-256 with SHA-256), which every WebAuthn
relying party accepts. A sign-in also works with an Ed25519 or RSA key that
KeePassXC created.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import re
import secrets
import threading
import uuid
from urllib.parse import urlsplit

from .public_suffix import registrable_domain

PROTOCOL = 1
DELIVERY = 'extension-webauthn-v1'
# A pin waits this long for the page's request; the extension drops its arm then too.
PIN_TTL = 60
# How long the broker waits for the extension to arm a document (a busy page can be slow); the CLI waits longer.
ARM_TIMEOUT = 20
# Fill extension that wraps navigator.credentials for a passkey pin.
EXTENSION_VERSION = (0, 22, 0)
# Fill extension whose credentials keep writable methods (toJSON, getTransports ...), as the browser's
# own: GitHub's webauthn-json assigns credential.toJSON in strict mode, and an older build throws there.
PAGE_METHODS_VERSION = (0, 25, 2)
MAX_RESULT_WAIT = 60
RESULT_TTL = 600
MAX_RESULTS = 32
MAX_REQUEST = 32 * 1024

PENDING_FIELD = 'akdbx.pending-passkey'
USERNAME = 'KPEX_PASSKEY_USERNAME'
CREDENTIAL_ID = 'KPEX_PASSKEY_CREDENTIAL_ID'
PRIVATE_KEY = 'KPEX_PASSKEY_PRIVATE_KEY_PEM'
RELYING_PARTY = 'KPEX_PASSKEY_RELYING_PARTY'
USER_HANDLE = 'KPEX_PASSKEY_USER_HANDLE'
FLAG_BE = 'KPEX_PASSKEY_FLAG_BE'
FLAG_BS = 'KPEX_PASSKEY_FLAG_BS'
GENERATED_USER_ID = 'KPEX_PASSKEY_GENERATED_USER_ID'  # Written by StrongBox; read only.
KPXC_USERNAME = 'KPXC_PASSKEY_USERNAME'                 # Written by StrongBox; read only.
PROTECTED = (CREDENTIAL_ID, PRIVATE_KEY, USER_HANDLE)
WRITTEN = (USERNAME, CREDENTIAL_ID, PRIVATE_KEY, RELYING_PARTY, USER_HANDLE, FLAG_BE, FLAG_BS)
TAG = 'Passkey'

# akdbx's provider ID in new credentials. The Android provider writes the same value.
AAGUID = uuid.UUID('dc7e23c2-babe-49f3-a060-9b92e818e504').bytes
ES256, EDDSA, RS256 = -7, -8, -257
UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40
B64URL = re.compile(r'[A-Za-z0-9_-]*')

INVALID = 'invalid passkey request; nothing changed'
NOT_ON_ORIGIN = 'passkey refused: the page origin is not one of the entry origins'
NO_PASSKEY = 'passkey refused: the entry has no passkey for this site; register one first (pin-passkey --mode create)'
# What each reason code from the extension's passkey arm means (fill extension 0.22.1+).
REASONS = {
    'tab-url': 'the tab no longer shows --top-url (read the address bar again, list frames, pin again)',
    'document': 'the frame is not that tab\'s current top document (list frames again and pin the main frame)',
    'busy': 'too many armed passkey pins in this browser; wait 60 seconds',
    'spec': 'the extension and the broker disagree on the pin format; update both',
    'relay-inject': 'the browser refused the extension\'s script in this document',
    'relay-result': 'the extension\'s script in this document gave no answer',
    'page-inject': 'the browser refused the extension\'s page script in this document',
    'page-result': 'the extension\'s page script gave no answer',
    'page-no-webauthn': 'the page has no WebAuthn (navigator.credentials) in its top document',
    'page-locked': 'the page locked navigator.credentials, so the extension cannot answer here',
    'install': 'the extension could not prepare this document',
    'timeout': 'the browser extension did not answer within 20 seconds (a busy page or a stopped service worker); '
               'pin again, and restart the browser if it repeats',
    'no-browser': 'no paired browser has this page ID now (it reconnected or closed); list frames again',
    'frame-id': 'the frame ID or top URL is malformed; use the values list-password-frames gave',
    'old-extension': 'the browser runs a fill extension older than 0.22.0; update it',
    'pins-full': 'too many open pins in the broker; wait 60 seconds',
    'channel-closed': 'the browser\'s connection closed during the pin (the extension restarted or the browser '
                      'closed); list frames and pin again',
    'reply': 'the extension gave a reply the broker does not accept; update the extension and the broker together',
    'reply-chain': 'the extension reported a frame chain that does not match the pinned document',
    'refused': 'the extension\'s service worker answered without a reason. If extension_browsers[].version is older '
               'than 0.23.1, update the extension. If it is 0.23.1 or newer, the browser runs older worker code than '
               'those files (a restart does not change that): open chrome://extensions, click the reload icon on '
               'the akdbx card once, pair again and pin again',
    'op': 'the extension does not know the pin operation; update it',
    'untrusted': 'the extension cannot verify this broker\'s connection (its address is not confirmed yet, for '
                 'example after the update from an older per-deployment build, or the broker\'s identity key '
                 'changed), so it cannot send the page\'s request to the broker. In that browser open the akdbx '
                 'toolbar popup and follow its trust message: confirm the address with Trust this address only if '
                 'it equals status extension_trust.origin; for an identity warning follow the popup\'s steps. '
                 'Then pin again',
}
PARTS = {'no-access': 'the browser does not let the extension script this page (site access or a policy)',
         'frame-gone': 'the document went away during the pin', 'error-page': 'the tab shows an error page'}


def describe(reason):
    """The text for a refusal code; codes are made only of known words, so unknown ones get a fixed hint."""
    if reason in REASONS:
        return REASONS[reason]
    for prefix, where in (('relay-', 'its relay script'), ('page-', 'its page script'), ('tab-', 'the tab check'),
                          ('document-', 'the document check'), ('trust-', 'the trust check'), ('arm-', 'the arm'), ('call-', 'the call around the arm'),
                          ('', 'the arm')):
        rest = reason[len(prefix):] if reason.startswith(prefix) else None
        if rest in PARTS:
            return PARTS[rest] + (f' ({where})' if prefix else '')
        if rest is not None and rest.startswith('exception-'):
            return f'the extension hit an internal error ({rest}) in {where}; report it with this code'
    return 'see the pin refusal reasons in the passkeys reference; list frames and pin again'


# One registration per entry at a time: commit-passkey names only the entry, so a second one could replace the first.
PENDING = 'passkey refused: the entry has a pending passkey; commit-passkey --site-accepted or --discard it first'
OLD_BROKER = 'broker lacks passkey protocol 1 (passkey_protocol); update the broker'


def capabilities():
    return dict(passkey_protocol=PROTOCOL, passkey_routes=['extension'], passkey_delivery=DELIVERY,
                passkey_algorithms=['ES256'], extension_passkey_min_version='.'.join(map(str, EXTENSION_VERSION)),
                extension_passkey_page_methods_min_version='.'.join(map(str, PAGE_METHODS_VERSION)))


class Refusal(Exception):
    """A page request that gets no credential: ``name`` is the DOMException the page sees."""

    def __init__(self, reason, name='NotAllowedError'):
        super().__init__(reason)
        self.reason, self.name = reason, name


# ----- encodings -----------------------------------------------------------
def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64url(text):
    if not isinstance(text, str) or not B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError('invalid base64url')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _head(major, number):
    if number < 24:
        return bytes([major << 5 | number])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if number < 1 << (8 * size):
            return bytes([major << 5 | info]) + number.to_bytes(size, 'big')
    raise ValueError('CBOR value too large')


def cbor(value):
    """Encode the few CBOR types WebAuthn needs, with CTAP2 canonical map key order."""
    if isinstance(value, bool):
        return b'\xf5' if value else b'\xf4'
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode('utf-8')
        return _head(3, len(data)) + data
    if isinstance(value, list):
        return _head(4, len(value)) + b''.join(cbor(item) for item in value)
    if isinstance(value, dict):
        # CTAP2 canonical order: major type, then encoded length, then bytewise.
        items = sorted(((cbor(k), cbor(v)) for k, v in value.items()), key=lambda kv: (kv[0][0] >> 5, len(kv[0]), kv[0]))
        return _head(5, len(items)) + b''.join(k + v for k, v in items)
    raise TypeError('unsupported CBOR type')


def client_data_json(kind, challenge, origin):
    """What a browser builds: the origin comes from the browser's facts for the pinned document, never the page."""
    return json.dumps({'type': kind, 'challenge': b64url(challenge), 'origin': origin, 'crossOrigin': False},
                      separators=(',', ':')).encode('utf-8')


def origin_host(origin):
    return urlsplit(origin).hostname or ''


def rp_id_valid(rp_id, origin):
    """The WebAuthn rule: the origin's host, or a registrable suffix of it that is not a public suffix."""
    host = origin_host(origin)
    if (not isinstance(rp_id, str) or not 0 < len(rp_id) <= 253 or not rp_id.isascii() or rp_id != rp_id.lower()
            or not host or ':' in host or re.fullmatch(r'[0-9.]+', host)):
        return False
    if rp_id == host:
        return True
    return host.endswith('.' + rp_id) and registrable_domain(rp_id) is not None


# ----- credentials -----------------------------------------------------------
def new_key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def private_key_pem(key):
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode('ascii')


def cose_es256(public_key):
    numbers = public_key.public_numbers()
    return cbor({1: 2, 3: ES256, -1: 1, -2: numbers.x.to_bytes(32, 'big'), -3: numbers.y.to_bytes(32, 'big')})


def registration(rp_id, origin, challenge, *, attachment='platform', cred_props=False, key=None, credential_id=None,
                 backed_up=True):
    """A ``none`` attestation for a new ES256 credential: (page response, credential id text, private key PEM)."""
    from cryptography.hazmat.primitives import serialization
    key = key or new_key()
    credential_id = credential_id or secrets.token_bytes(32)
    data = client_data_json('webauthn.create', challenge, origin)
    auth = (hashlib.sha256(rp_id.encode('ascii')).digest() + bytes([UP | UV | BE | (BS if backed_up else 0) | AT]) + bytes(4) + AAGUID
            + len(credential_id).to_bytes(2, 'big') + credential_id + cose_es256(key.public_key()))
    attestation = cbor({'fmt': 'none', 'attStmt': {}, 'authData': auth})
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    text = b64url(credential_id)
    response = dict(id=text, rawId=text, type='public-key', authenticatorAttachment=attachment,
                    response=dict(clientDataJSON=b64url(data), attestationObject=b64url(attestation),
                                  authenticatorData=b64url(auth), publicKey=b64url(spki), publicKeyAlgorithm=ES256,
                                  transports=['internal']),
                    clientExtensionResults={'credProps': {'rk': True}} if cred_props else {})
    return response, text, private_key_pem(key)


def assertion(rp_id, origin, challenge, credential_id, pem, user_handle, *, be=True, bs=True, client_hash=None):
    """Sign one assertion with a stored key (EC P-256, Ed25519 or RSA, as KeePassXC writes them)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    key = serialization.load_pem_private_key(pem.encode('ascii'), password=None)
    auth = hashlib.sha256(rp_id.encode('ascii')).digest() + bytes([UP | UV | (BE if be else 0) | (BS if bs else 0)]) + bytes(4)
    data = client_data_json('webauthn.get', challenge, origin)
    if client_hash is not None and (not isinstance(client_hash, bytes) or len(client_hash) != 32):
        raise ValueError('invalid client data hash')
    message = auth + (client_hash if client_hash is not None else hashlib.sha256(data).digest())
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
    elif isinstance(key, ed25519.Ed25519PrivateKey):
        signature = key.sign(message)
    elif isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError('unsupported passkey algorithm')
    return dict(id=credential_id, rawId=credential_id, type='public-key', authenticatorAttachment='platform',
                response=dict(clientDataJSON=b64url(data) if client_hash is None else '', authenticatorData=b64url(auth), signature=b64url(signature),
                              userHandle=user_handle or None),
                clientExtensionResults={})


# ----- page options ------------------------------------------------------------
def _binary(value, low, high):
    """The extension marks every BufferSource as {"$b64": base64url}; strings are never bytes."""
    if not isinstance(value, dict) or set(value) != {'$b64'}:
        raise Refusal('invalid request', 'TypeError')
    try:
        data = unb64url(value['$b64'])
    except ValueError:
        raise Refusal('invalid request', 'TypeError') from None
    if not low <= len(data) <= high:
        raise Refusal('invalid request', 'TypeError')
    return data


def _text(value, limit=256, optional=False):
    if optional and value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise Refusal('invalid request', 'TypeError')
    return value


def _descriptors(items):
    if items is None:
        return []
    if not isinstance(items, list) or len(items) > 64:
        raise Refusal('invalid request', 'TypeError')
    found = []
    for item in items:
        if not isinstance(item, dict) or item.get('type') != 'public-key':
            continue
        found.append(_binary(item.get('id'), 1, 1023))
    return found


def _rp_id(value, origin):
    rp_id = origin_host(origin) if value is None else _text(value, 253)
    if not rp_id_valid(rp_id, origin):
        raise Refusal('passkey refused: the relying party ID is not valid for the page origin', 'SecurityError')
    return rp_id


def parse_create(options, origin):
    if not isinstance(options, dict):
        raise Refusal('invalid request', 'TypeError')
    rp, user = options.get('rp'), options.get('user')
    if not isinstance(rp, dict) or not isinstance(user, dict):
        raise Refusal('invalid request', 'TypeError')
    _text(rp.get('name', ''))
    user_id = _binary(user.get('id'), 1, 64)
    name = _text(user.get('name'))  # Required, as in the browser; it may be empty.
    _text(user.get('displayName', ''))
    params = options.get('pubKeyCredParams')
    if not isinstance(params, list) or len(params) > 32:
        raise Refusal('invalid request', 'TypeError')
    # An empty list means the defaults, ES256 and RS256.
    if params and not any(isinstance(p, dict) and p.get('type') == 'public-key' and p.get('alg') == ES256 for p in params):
        raise Refusal('passkey refused: the site accepts no ES256 key', 'NotSupportedError')
    selection = options.get('authenticatorSelection') or {}
    if not isinstance(selection, dict):
        raise Refusal('invalid request', 'TypeError')
    attachment = selection.get('authenticatorAttachment')
    extensions = options.get('extensions') or {}
    if not isinstance(extensions, dict):
        raise Refusal('invalid request', 'TypeError')
    return dict(rp_id=_rp_id(rp.get('id'), origin), user_handle=b64url(user_id), username=name,
                challenge=_binary(options.get('challenge'), 16, 1024), exclude=_descriptors(options.get('excludeCredentials')),
                attachment=attachment if attachment in {'platform', 'cross-platform'} else 'platform',
                cred_props=extensions.get('credProps') is True)


def parse_get(options, origin):
    if not isinstance(options, dict):
        raise Refusal('invalid request', 'TypeError')
    return dict(rp_id=_rp_id(options.get('rpId'), origin), challenge=_binary(options.get('challenge'), 16, 1024),
                allow=_descriptors(options.get('allowCredentials')))


# ----- the vault ----------------------------------------------------------------
@dataclass
class Stored:
    credential_id: str
    private_key_pem: str
    rp_id: str
    user_handle: str
    username: str
    be: bool
    bs: bool


def _get(entry, key):
    getter = getattr(entry, 'get_custom_property', None)
    try:
        value = getter(key) if getter is not None else None
    except Exception:
        return None
    return value if isinstance(value, str) else None


def _flag(entry, key):
    value = _get(entry, key)
    return True if value is None else value in {'1', 'true', 'True'}


def stored(entry):
    """The entry's committed passkey in KeePassXC's format, or None."""
    credential = _get(entry, GENERATED_USER_ID) or _get(entry, CREDENTIAL_ID)
    pem, rp_id = _get(entry, PRIVATE_KEY), _get(entry, RELYING_PARTY)
    if not credential or not pem or not rp_id:
        return None
    return Stored(credential, pem, rp_id, _get(entry, USER_HANDLE) or '', _get(entry, KPXC_USERNAME) or _get(entry, USERNAME) or '',
                  _flag(entry, FLAG_BE), _flag(entry, FLAG_BS))


def configured(entry):
    return stored(entry) is not None


def _present(entry, key):
    element = getattr(entry, '_element', None)
    if element is not None:
        return element.find('./String[Key="' + key + '"]') is not None
    return _get(entry, key) is not None


def pending(entry):
    """Whether the entry has a pending passkey from a registration (presence only)."""
    return _present(entry, PENDING_FIELD)


def _pending_record(entry):
    """The pending credential this broker wrote, or None if absent, unprotected or malformed."""
    try:
        if not pending(entry) or not entry.is_custom_property_protected(PENDING_FIELD):
            return None
        record = json.loads(entry.get_custom_property(PENDING_FIELD))
        if (not isinstance(record, dict) or set(record) != {'v', 'credential_id', 'private_key_pem', 'rp_id', 'username', 'user_handle'}
                or record['v'] != 1 or not all(isinstance(record[k], str) for k in record if k != 'v')):
            return None
        return record
    except Exception:
        return None


def _state(entry):
    """The exact KeePassXC attributes and their protection, to prove a write changed only what it should."""
    element = entry._element
    state = {}
    for key in (*WRITTEN, GENERATED_USER_ID, KPXC_USERNAME):
        value = element.find('./String[Key="' + key + '"]/Value')
        state[key] = None if value is None else (value.text, value.get('Protected'))
    return state


@dataclass
class PinRecord:
    token: str
    pin_id: str
    mode: str
    origin: str
    rp_id: str | None
    entry_uuid: object
    metadata: dict
    expires: float
    # Set when the page's request claimed the pin, until its receipt is stored: the result waits, never "expired".
    answering: bool = False


class PasskeyManager:
    """Pins, page answers, receipts and commits; vault work runs under the broker's vault lock."""

    def __init__(self, broker):
        self.broker = broker
        self.condition = threading.Condition()
        self.records = {}   # pin_id -> PinRecord
        self.results = {}   # target token -> (receipt, expires)

    def capabilities(self):
        return capabilities()

    # ----- entries --------------------------------------------------------
    def _selected(self, request, *, write):
        broker = self.broker
        from .cards import is_card
        from .identities import is_identity
        from .secrets_capture import is_secret_record
        from .versions import active_entries
        from .writes import WriteError, _entry_write_clock, metadata, validate_metadata
        try:
            entry = broker._resolve(request.get('handle'))
        except ValueError:
            raise WriteError('unknown or expired handle; search again') from None
        if is_card(entry) or is_identity(entry) or is_secret_record(entry):
            raise WriteError('card, identity and secret records cannot hold a passkey')
        values = request.get('metadata')
        if not isinstance(values, dict) or metadata(entry) != values:
            raise WriteError('entry metadata mismatch; search again')
        validate_metadata(values)
        if write:
            _entry_write_clock(entry, broker.wall_clock)
            broker.writes._require_available()
        if sum(e.uuid == entry.uuid for e in active_entries(broker.vault)) != 1:
            raise WriteError('entry metadata mismatch; search again')
        return entry, dict(values)

    def _entry(self, record):
        from .versions import active_entries
        from .writes import metadata
        found = [e for e in active_entries(self.broker.vault) if e.uuid == record.entry_uuid]
        if len(found) != 1 or metadata(found[0]) != record.metadata:
            raise Refusal('passkey refused: the entry changed after the pin; search and pin again')
        return found[0]

    @staticmethod
    def _on_origin(entry, origin):
        from .totp import https_origin
        from .writes import allowed_origins
        try:
            return https_origin(origin + '/') in allowed_origins(entry)
        except Exception:
            return False

    # ----- pin -------------------------------------------------------------
    def pin(self, request):
        from . import extension_route as route
        from .extension_route import ExtensionError, ExtensionPin
        from .persistence import SaveError
        from .writes import WriteError
        required = {'action', 'passkey_protocol', 'route', 'page_id', 'frame_id', 'top_url', 'mode', 'handle', 'metadata'}
        if (set(request) - {'rp_id'} != required or request.get('route') != 'extension'
                or type(request.get('passkey_protocol')) is not int or request['passkey_protocol'] != PROTOCOL
                or request.get('mode') not in {'create', 'get'}
                or 'rp_id' in request and not isinstance(request['rp_id'], str)):
            return dict(ok=False, error=INVALID)
        mode = request['mode']
        try:
            origin = route._origin(request['top_url'])
        except ExtensionError:
            return dict(ok=False, error=INVALID)
        rp_id = request.get('rp_id')
        if rp_id is not None and not rp_id_valid(rp_id, origin):
            return dict(ok=False, error='passkey refused: --rp-id is not valid for the page origin')
        try:
            entry, values = self._selected(request, write=mode == 'create')
        except (WriteError, SaveError) as exc:
            return dict(ok=False, error=str(exc))
        if not self._on_origin(entry, origin):
            return dict(ok=False, error=NOT_ON_ORIGIN)
        if mode == 'create' and pending(entry):
            return dict(ok=False, error=PENDING)
        if mode == 'get':
            found = stored(entry)
            if found is None or not rp_id_valid(found.rp_id, origin) or rp_id is not None and rp_id != found.rp_id:
                return dict(ok=False, error=NO_PASSKEY)
            rp_id = found.rp_id
        hub = self.broker.extension
        spec = dict(mode=mode, ttl_ms=PIN_TTL * 1000)
        try:
            # A busy page can take a while to run the extension's scripts.
            channel, tab_id, pin_id, chain, created = hub._pin('passkey', request, spec, hardened=True,
                                                               needs=EXTENSION_VERSION, timeout=ARM_TIMEOUT)
        except route.StaleExtension as exc:
            return dict(ok=False, error=str(exc))
        except route.ExtensionRefusal as exc:
            reason = route.refusal_reason(exc.reason)  # Only a code of known words reaches the agent.
            if reason is not None:
                return dict(ok=False, error=f'passkey pin refused ({reason}): ' + describe(reason))
            return dict(ok=False, error='passkey pin refused: page missing, changed or not the top document, or no '
                                        'paired fill extension 0.22.0 or newer; list frames and pin again')
        except ExtensionError:
            return dict(ok=False, error='passkey pin refused: page missing, changed or not the top document, or no '
                                        'paired fill extension 0.22.0 or newer; list frames and pin again')
        pin = ExtensionPin(hub, channel, tab_id, request['frame_id'], pin_id, 'passkey', mode, request['top_url'],
                           request['top_url'], chain, created, created + PIN_TTL, spec=spec)
        if len(chain) != 1 or chain[0]['url'] != request['top_url'] or self.broker.clock() >= pin.expires:
            pin.close()
            return dict(ok=False, error='passkey pin refused: the page changed; list frames and pin again')
        try:
            token = hub._publish(pin)
        except ExtensionError:
            return dict(ok=False, error='passkey pin refused: too many open pins; retry')
        with self.condition:
            self._prune()
            self.records[pin_id] = PinRecord(token, pin_id, mode, origin, rp_id, entry.uuid, values, pin.expires)
        return dict(ok=True, target=token, mode=mode, origin=origin, expires_in=PIN_TTL, passkey_delivery=DELIVERY)

    def _prune(self):
        """Called with the condition held."""
        now = self.broker.clock()
        for pin_id, record in list(self.records.items()):
            if record.expires + RESULT_TTL <= now:
                self.records.pop(pin_id, None)
        for token, (_, expires) in list(self.results.items()):
            if expires <= now:
                self.results.pop(token, None)
        while len(self.results) > MAX_RESULTS:
            self.results.pop(next(iter(self.results)))

    def _finish(self, record, receipt):
        with self.condition:
            self.results[record.token] = (receipt, self.broker.clock() + RESULT_TTL)
            self._prune()
            self.condition.notify_all()

    # ----- the page's request (extension -> broker) --------------------------
    def answer(self, channel, message):
        """Answer one sealed page request for an armed pin; called under the vault lock."""
        from .extension_route import ExtensionError, PIN_ID
        if set(message) != {'type', 'id', 'op', 'pin_id', 'sealed'} or not isinstance(message['pin_id'], str) \
                or not PIN_ID.fullmatch(message['pin_id']):
            raise ExtensionError()
        hub = self.broker.extension
        # One step under the condition: a waiting passkey-result never sees the pin gone without `answering`.
        with self.condition:
            with hub._lock:
                token = next((t for t, p in hub.pins.items() if p.kind == 'passkey' and p.pin_id == message['pin_id']
                              and p.channel is channel), None)
                pin = hub.pins.pop(token) if token is not None else None
            record = self.records.get(message['pin_id'])
            if pin is not None and record is not None and record.token == token:
                record.answering = True
        if pin is None or record is None or record.token != token:
            if pin is not None:
                pin.close()
            raise ExtensionError()
        try:
            response, receipt = self._answer(channel, pin, record, message['sealed'])
            self._finish(record, receipt)
            facts = dict(tab_id=pin.tab_id, document_id=pin.document_id, pin_id=pin.pin_id, kind=pin.mode)
            return dict(ok=True, sealed=channel.seal(dict(values=response, facts=facts), 'passkey:' + pin.pin_id))
        except Refusal as exc:
            self._finish(record, dict(ok=False, state='refused', mode=record.mode, error=exc.reason))
            return dict(ok=False, error=exc.name)
        except Exception:
            self._finish(record, dict(ok=False, state='refused', mode=record.mode,
                                      error='passkey refused: the request could not be answered; nothing saved'))
            return dict(ok=False, error='NotAllowedError')
        finally:
            pin.close()

    def _answer(self, channel, pin, record, sealed):
        from .extension_route import _origin
        if pin.closed or pin.expires <= self.broker.clock():
            raise Refusal('passkey refused: the pin expired before the page asked; pin again')
        payload = channel.open(sealed, 'passkey-request:' + pin.pin_id)
        facts = payload.get('facts') if isinstance(payload, dict) else None
        if (payload is None or set(payload) != {'value', 'facts'} or not isinstance(payload['value'], str)
                or len(payload['value']) > MAX_REQUEST or not isinstance(facts, dict)
                or set(facts) != {'tab_id', 'document_id', 'pin_id', 'kind', 'url'}
                or (facts['tab_id'], facts['document_id'], facts['pin_id']) != (pin.tab_id, pin.document_id, pin.pin_id)):
            raise Refusal('passkey refused: the request did not come from the pinned document')
        if facts['kind'] != record.mode:
            raise Refusal('passkey refused: the page asked for another WebAuthn operation than the pin')
        try:
            origin = _origin(facts['url'])
        except Exception:
            origin = None
        if origin != record.origin:
            raise Refusal('passkey refused: the pinned document is no longer on the pinned origin', 'SecurityError')
        try:
            request = json.loads(payload['value'])
        except ValueError:
            raise Refusal('invalid request', 'TypeError') from None
        # {"kind": "create" | "get", "options": the page's publicKey options}, as the extension's page wrapper sends it.
        if (not isinstance(request, dict) or set(request) != {'kind', 'options'} or request['kind'] != record.mode
                or not isinstance(request['options'], dict)):
            raise Refusal('invalid request', 'TypeError')
        options = request['options']
        entry = self._entry(record)
        if not self._on_origin(entry, origin):
            raise Refusal(NOT_ON_ORIGIN, 'SecurityError')
        if record.mode == 'create':
            return self._create(entry, record, origin, options)
        return self._sign(entry, record, origin, options)

    def _create(self, entry, record, origin, options):
        from .persistence import SaveError
        from .writes import WriteError, _entry_changed_at
        request = parse_create(options, origin)
        if record.rp_id is not None and request['rp_id'] != record.rp_id:
            raise Refusal('passkey refused: the page asked for relying party ID ' + request['rp_id']
                          + ', not the pinned --rp-id', 'SecurityError')
        if pending(entry):
            raise Refusal(PENDING, 'InvalidStateError')
        existing = stored(entry)
        if existing is not None and existing.rp_id == request['rp_id']:
            try:
                if unb64url(existing.credential_id) in request['exclude']:
                    raise Refusal('passkey refused: the site already has this entry\'s passkey', 'InvalidStateError')
            except ValueError:
                pass
        response, credential_id, pem = registration(request['rp_id'], origin, request['challenge'],
                                                    attachment=request['attachment'], cred_props=request['cred_props'])
        value = json.dumps(dict(v=1, credential_id=credential_id, private_key_pem=pem, rp_id=request['rp_id'],
                                username=request['username'], user_handle=request['user_handle']), separators=(',', ':'))
        pem = None
        before = _state(entry)
        broker = self.broker

        def mutate(target):
            if pending(target):
                raise WriteError(PENDING)
            changed_at = _entry_changed_at(target, broker.wall_clock)
            target.save_history()
            target.set_custom_property(PENDING_FIELD, value, protect=True)
            target.mtime = changed_at

        def verify(target, password):
            if (_pending_record(target) is None or target.get_custom_property(PENDING_FIELD) != value
                    or _state(target) != before or target.password != password):
                raise WriteError('passkey save verification failed; vault update not confirmed')

        try:
            broker.totp_captures._commit(entry, record.metadata, mutate, verify)
        except (SaveError, WriteError) as exc:
            raise Refusal(str(exc)) from None
        finally:
            value = None
        receipt = dict(ok=True, state='pending', mode='create', rp_id=request['rp_id'], origin=origin,
                       passkey_configured=existing is not None, metadata=record.metadata, passkey_delivery=DELIVERY)
        return response, receipt

    def _sign(self, entry, record, origin, options):
        request = parse_get(options, origin)
        found = stored(entry)
        if found is None or found.rp_id != record.rp_id or request['rp_id'] != found.rp_id:
            raise Refusal(NO_PASSKEY)
        try:
            credential = unb64url(found.credential_id)
        except ValueError:
            raise Refusal('passkey refused: the stored credential ID is not base64url') from None
        if request['allow'] and credential not in request['allow']:
            raise Refusal('passkey refused: the site asked for another credential than this entry\'s passkey')
        try:
            response = assertion(found.rp_id, origin, request['challenge'], found.credential_id, found.private_key_pem,
                                 found.user_handle if B64URL.fullmatch(found.user_handle) else '', be=found.be, bs=found.bs)
        except Exception:
            raise Refusal('passkey refused: the stored private key could not sign') from None
        receipt = dict(ok=True, state='signed', mode='get', rp_id=found.rp_id, origin=origin, metadata=record.metadata,
                       passkey_delivery=DELIVERY)
        return response, receipt

    # What a passkey-note reports: the browser consumed the pin but could not ask the broker.
    NOTES = {
        'untrusted': None,  # The text is REASONS['untrusted'].
        'seal': 'passkey refused: the extension could not seal the page\'s request; nothing saved; pin again',
        'no-reply': 'passkey refused: the broker did not answer the extension in time; search the entry '
                    '(passkey_pending) before any retry',
    }

    def note(self, channel, message):
        """The browser consumed a pin but the page's request never reached ``answer``: end it with a receipt."""
        from .extension_route import ExtensionError, PIN_ID
        if (set(message) != {'type', 'id', 'op', 'pin_id', 'reason'} or not isinstance(message['pin_id'], str)
                or not PIN_ID.fullmatch(message['pin_id']) or message['reason'] not in self.NOTES):
            raise ExtensionError()
        hub = self.broker.extension
        reason = message['reason']
        text = ('passkey refused: ' + REASONS['untrusted']) if reason == 'untrusted' else self.NOTES[reason]
        # The pin's removal and its receipt in one step: a waiting passkey-result never sees the pin gone first.
        with self.condition:
            with hub._lock:
                token = next((t for t, p in hub.pins.items() if p.kind == 'passkey' and p.pin_id == message['pin_id']
                              and p.channel is channel), None)
                pin = hub.pins.pop(token) if token is not None else None
            record = self.records.get(message['pin_id'])
            if pin is None or record is None or record.token != token:
                return dict(ok=True)  # Already answered, expired or another channel's: nothing to end.
            self._finish(record, dict(ok=False, state='refused', mode=record.mode, error=text))
        pin.close()  # Sends the release to the browser, outside the lock.
        return dict(ok=True)

    # ----- receipts -------------------------------------------------------------
    def result(self, request, ready=lambda: True):
        if (set(request) - {'timeout'} != {'action', 'passkey_protocol', 'target'}
                or type(request.get('passkey_protocol')) is not int or request['passkey_protocol'] != PROTOCOL
                or not isinstance(request.get('target'), str)
                or 'timeout' in request and (type(request['timeout']) is not int
                                             or not 0 <= request['timeout'] <= MAX_RESULT_WAIT)):
            return dict(ok=False, error=INVALID)
        token = request['target']
        clock = self.broker.clock
        deadline = clock() + request.get('timeout', 0)
        with self.condition:
            while True:
                found = self.results.get(token)
                if found is not None:
                    return dict(found[0])
                record = next((r for r in self.records.values() if r.token == token), None)
                if record is None:
                    return dict(ok=False, error='unknown or expired passkey pin')
                now = clock()
                if not record.answering and (record.expires <= now or token not in self.broker.extension.pins):
                    return dict(ok=False, state='expired', mode=record.mode,
                                error='passkey pin ended before the page asked; nothing changed; pin again')
                if now >= deadline or not ready():
                    return dict(ok=True, state='waiting', mode=record.mode, expires_in=max(0, int(record.expires - now)))
                self.condition.wait(min(0.25, deadline - now))

    # ----- commit or discard -------------------------------------------------------
    def commit(self, request):
        """Move the pending passkey into KeePassXC's attributes (site accepted it), or discard it."""
        from .persistence import SaveError
        from .writes import WriteError, _entry_changed_at
        allowed = {'action', 'passkey_protocol', 'handle', 'metadata', 'decision', 'replace'}
        if (set(request) - allowed or not allowed - {'replace'} <= set(request)
                or type(request.get('passkey_protocol')) is not int or request['passkey_protocol'] != PROTOCOL
                or request.get('decision') not in {'site-accepted', 'discard'}
                or 'replace' in request and (type(request['replace']) is not bool or request['decision'] != 'site-accepted')):
            return dict(ok=False, error=INVALID)
        try:
            entry, values = self._selected(request, write=True)
        except (WriteError, SaveError) as exc:
            return dict(ok=False, error=str(exc))
        record = _pending_record(entry)
        if record is None:
            return dict(ok=False, error='no pending passkey on this entry; nothing changed')
        accept = request['decision'] == 'site-accepted'
        replaced = configured(entry) or any(_present(entry, key) for key in (CREDENTIAL_ID, PRIVATE_KEY, GENERATED_USER_ID))
        if accept and replaced and request.get('replace') is not True:
            return dict(ok=False, error='passkey already configured; explicit --replace is required; pending passkey kept')
        before = _state(entry)
        raw = entry.get_custom_property(PENDING_FIELD)
        written = {USERNAME: record['username'], CREDENTIAL_ID: record['credential_id'],
                   PRIVATE_KEY: record['private_key_pem'], RELYING_PARTY: record['rp_id'],
                   USER_HANDLE: record['user_handle'], FLAG_BE: '1', FLAG_BS: '1'}
        broker = self.broker

        def mutate(target):
            if target.get_custom_property(PENDING_FIELD) != raw or _state(target) != before:
                raise WriteError('entry changed; search again')
            changed_at = _entry_changed_at(target, broker.wall_clock)
            target.save_history()
            if accept:
                for key in (GENERATED_USER_ID, KPXC_USERNAME):
                    if _present(target, key):
                        target.delete_custom_property(key)  # StrongBox's names would shadow the new passkey.
                for key, value in written.items():
                    target.set_custom_property(key, value, protect=key in PROTECTED)
                    # PyKeePass keeps an existing field's protection flag: set it exactly.
                    target._element.find('./String[Key="' + key + '"]/Value').set(
                        'Protected', 'True' if key in PROTECTED else 'False')
                tags = list(target.tags or [])
                if TAG not in tags:
                    target.tags = [*tags, TAG]
            target.delete_custom_property(PENDING_FIELD)
            target.mtime = changed_at

        def verify(target, password):
            if accept:
                state = _state(target)
                # KeePass saves an empty value as no text.
                ok = all(state[key] is not None and (state[key][0] or '', state[key][1]) == (value, 'True' if key in PROTECTED else 'False')
                         for key, value in written.items())
                ok = ok and state[GENERATED_USER_ID] is None and state[KPXC_USERNAME] is None and TAG in (target.tags or [])
            else:
                ok = _state(target) == before
            if pending(target) or not ok or target.password != password:
                raise WriteError('passkey save verification failed; vault update not confirmed')

        try:
            broker.totp_captures._commit(entry, values, mutate, verify)
        except (SaveError, WriteError) as exc:
            return dict(ok=False, error=str(exc))
        except Exception:
            return dict(ok=False, error='passkey save failed; vault update not confirmed')
        finally:
            written = record = raw = None
        if accept:
            return dict(ok=True, state='saved', replaced=replaced, metadata=values)
        return dict(ok=True, state='discarded', metadata=values)
