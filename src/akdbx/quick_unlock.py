"""Quick unlock with a security key or passkey: a touch instead of the master password.

Any FIDO2 security key, or a phone or laptop passkey, works when the browser
supports the WebAuthn PRF extension. After a normal unlock, the user sets a
key up on the private page: the browser creates a credential for this page's
address (the relying party ID) and asks the key for its PRF secret for a
random salt. The broker then encrypts the open vault's unlock keys (the master
password and the key material) with a key derived from that secret, and keeps
only the ciphertext, the credential ID and the salt.

A later unlock page asks the key for a signed assertion over a one-time
challenge from the broker, together with the same secret. The broker checks the
signature with the public key saved at setup, and the exact page origin, the
relying party and user presence in it, so a touch on another page (even one on
the same host name, such as another localhost port) unlocks nothing. Then it
decrypts the keys and opens the vault as usual. The vault file never changes,
so other KeePass apps still open it with the password. The secret travels like
the password: inside the page's HTTPS request, never stored.

A bad assertion is a failed attempt of the unlock link. A valid assertion with
a secret that does not decrypt the setup (a browser that computes PRF wrongly)
and a setup whose keys no longer open the vault cost no attempt.

The records sit in the broker's private state folder, next to the unlock-link
block, with the same file checks, and belong to one vault file.

The user can hide the setup offer for good when a key that replaces the master
password does not fit their threat model. The choice is saved in the same
folder. The setup token then reaches only the page of an unlock that asked for
it with the unlock form's "Show security key setup after this unlock" box, so
no link or command alone ever reaches the setup.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from urllib.parse import urlsplit

INFO = b'akdbx quick unlock v1'
SALT_BYTES = 32
PRF_BYTES = 32
MAX_RECORDS = 8  # for one vault at one address
MAX_STORED = 64  # for the whole broker
# The state reader takes at most 512 KiB; a setup never makes the file larger than this.
MAX_FILE = 480 * 1024
MAX_CREDENTIAL_ID = 1023  # the WebAuthn limit
CHALLENGE_BYTES = 32
MAX_PENDING = 64
# COSE algorithms the page asks for: ES256, EdDSA, RS256.
ALGORITHMS = (-7, -8, -257)


class QuickUnlockError(Exception):
    """A fixed, secret-free reason; never a failed attempt."""


class BadAssertion(Exception):
    """The key's signed answer is not valid for this page: a failed attempt."""


class Stale(QuickUnlockError):
    def __init__(self):
        super().__init__('the security key setup no longer opens the vault: its password or keys changed (for '
                         'a vault with a hardware key, also when another app saved it with a new challenge). '
                         'Unlock with the password, then set the key up again')


class Full(QuickUnlockError):
    def __init__(self, stored=False):
        super().__init__(f'this broker keeps {MAX_STORED} security key setups, its limit; remove them first' if stored
                         else f'{MAX_RECORDS} security keys are already set up for this vault here; remove them first')


class Mismatch(QuickUnlockError):
    def __init__(self):
        super().__init__('the security key answered, but gave a different secret than at setup: another browser '
                         'computed it differently, or the key asked for its PIN at one time and not the other (for '
                         'example, a PIN set after setup). Unlock with the password, then set the key up again')


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64u(text: str, *, limit: int) -> bytes:
    if not isinstance(text, str) or not 0 < len(text) <= 4 * limit // 3 + 4 or not all(
            c.isalnum() or c in '-_' for c in text):
        raise ValueError('invalid base64url')
    data = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    if not 0 < len(data) <= limit:
        raise ValueError('invalid length')
    return data


def _cipher(prf: bytes, salt: bytes, rp_id: str, credential: bytes):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
               info=INFO + b'\0' + rp_id.encode('ascii') + b'\0' + credential).derive(prf)
    return AESGCM(key)


def _valid(record) -> bool:
    return (isinstance(record, dict) and record.get('v') == 2 and record.get('alg') in ALGORITHMS
            and all(isinstance(record.get(k), str) for k in ('rp_id', 'vault', 'credential', 'salt', 'nonce',
                                                              'ciphertext', 'public_key')))


def vault_id(database) -> str:
    """A non-secret name for one vault file, so a setup never applies to another vault ('' for none)."""
    if database is None:
        return ''
    return hashlib.sha256(os.path.realpath(os.fspath(database)).encode('utf-8', 'surrogatepass')).hexdigest()[:32]


def _origin(url: str):
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    port = parts.port or {'https': 443, 'http': 80}.get(scheme)
    return scheme, (parts.hostname or '').lower(), port


def public_key(der: bytes, alg: int):
    """The credential's public key from the page (SubjectPublicKeyInfo DER), checked against its algorithm."""
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    key = load_der_public_key(der)
    if alg == -7 and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    if alg == -8 and isinstance(key, ed25519.Ed25519PublicKey):
        return key
    if alg == -257 and isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048:
        return key
    raise ValueError('unsupported security key algorithm')


def _verify(key, alg: int, signature: bytes, data: bytes) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    if alg == -7:
        key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    elif alg == -8:
        key.verify(signature, data)
    else:
        key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())


class QuickUnlock:
    """The security-key setups of one broker and vault, kept by its unlock-notification store."""

    def __init__(self, store, vault: str = '', clock=time.time):
        self.store, self.vault, self.clock = store, vault, clock
        self.pending: dict[str, tuple[str, bytes, float]] = {}  # setup token -> (rp_id, salt, expiry)
        self.challenges: dict[str, tuple[str, float, str]] = {}  # challenge -> (rp_id, expiry, action)
        # Page loads run on several threads: tokens and challenges change only under this lock.
        self.lock = threading.Lock()

    def available(self) -> bool:
        """True when this broker has a private state folder to keep setups in."""
        try:
            return bool(self.store.quick_unlock_available())
        except Exception:
            return False

    def offer_hidden(self) -> bool:
        """True when the user hid the setup offer on the page after an unlock.

        A saved choice that cannot be read counts as hidden: the unlock page then
        offers the setup once, and the box there saves the choice again.
        """
        try:
            return bool(self.store.load_key_setup_hidden())
        except Exception:
            return True

    def hide_offer(self, hidden: bool) -> None:
        """Save the user's choice for the pages after later unlocks; raise OSError when it cannot be saved."""
        try:
            self.store.save_key_setup_hidden(hidden)
        except OSError:
            raise
        except Exception:
            raise OSError('the security key offer could not be saved') from None

    def _all(self, *, strict: bool):
        """Every saved record. ``strict`` (before a change) raises OSError when the file cannot be trusted."""
        try:
            records = self.store.load_quick_unlock()
        except (ValueError, OSError):
            if strict:
                raise OSError('the saved security key setups could not be read') from None
            return []
        valid = [record for record in records if _valid(record)]
        if strict and len(valid) != len(records):
            # A write would drop the damaged setup: change nothing.
            raise OSError('a saved security key setup is damaged')
        return valid

    def _mine(self, record, rp_id: str) -> bool:
        return record['rp_id'] == rp_id and record['vault'] == self.vault

    def _record(self, rp_id: str, credential: bytes):
        name = b64u(credential)
        return next((r for r in self._all(strict=False) if self._mine(r, rp_id) and r['credential'] == name), None)

    def credentials(self, rp_id: str) -> list[dict]:
        """The non-secret facts the unlock page gives the browser: credential IDs and salts."""
        return [{'id': r['credential'], 'salt': r['salt']} for r in self._all(strict=False) if self._mine(r, rp_id)]

    def registrations(self, rp_id: str) -> list[tuple[str, int | None]]:
        """Credential IDs and setup times for the private management page only."""
        return [(r['credential'], r.get('created')) for r in self._all(strict=False) if self._mine(r, rp_id)]

    def count(self, rp_id: str) -> int:
        return len(self.credentials(rp_id))

    def full(self, rp_id: str) -> bool:
        """True when this vault at this address has its most setups."""
        return self.count(rp_id) >= MAX_RECORDS

    def _raw(self) -> list:
        try:
            records = self.store.load_quick_unlock()
        except (ValueError, OSError):
            return []
        return records if isinstance(records, list) else []

    def stored(self) -> int:
        """All setups of this broker, for every vault and address, damaged ones too."""
        return len(self._raw())

    def damaged(self) -> bool:
        """True when a readable setup file holds a damaged setup: only removing all of them changes it."""
        return any(not _valid(record) for record in self._raw())

    def new_setup(self, rp_id: str, lifetime: float = 600.0) -> tuple[str, bytes]:
        """A one-time token and a fresh salt for one setup, given only to the page that just unlocked."""
        token, salt = secrets.token_urlsafe(32), os.urandom(SALT_BYTES)
        with self.lock:
            now = self.clock()
            self.pending = {k: v for k, v in self.pending.items() if v[2] > now}
            self.pending[token] = (rp_id, salt, now + lifetime)
            while len(self.pending) > MAX_PENDING:
                del self.pending[next(iter(self.pending))]
        return token, salt

    def end_setups(self) -> None:
        """A lock ends every setup token, so a page from before it changes nothing after a later unlock."""
        with self.lock:
            self.pending.clear()

    def issued(self, token: object) -> bool:
        """Whether this setup token is live now (page_results keeps replies only for issued tokens).

        One read of the table, without the lock: a form never waits here (new_setup replaces the table whole).
        """
        item = self.pending.get(token) if isinstance(token, str) else None
        return item is not None and item[2] > self.clock()

    def take_setup(self, token: str, rp_id: str) -> bytes | None:
        """The salt of a valid setup token for this address; the token works once."""
        with self.lock:
            item = self.pending.pop(token, None) if isinstance(token, str) else None
        if item is None or item[0] != rp_id or item[2] <= self.clock():
            return None
        return item[1]

    def new_challenge(self, rp_id: str, lifetime: float = 600.0, *, action: str = '') -> bytes:
        """Bind a one-time challenge to the page's route and request token."""
        challenge = os.urandom(CHALLENGE_BYTES)
        with self.lock:
            now = self.clock()
            self.challenges = {k: v for k, v in self.challenges.items() if v[1] > now}
            self.challenges[b64u(challenge)] = (rp_id, now + lifetime, action)
            while len(self.challenges) > MAX_PENDING:
                del self.challenges[next(iter(self.challenges))]
        return challenge

    def end_challenges(self) -> None:
        """After an unlock, older pages are old: their challenges end."""
        with self.lock:
            self.challenges.clear()

    def enroll(self, rp_id: str, credential: bytes, prf: bytes, salt: bytes, key: bytes, alg: int,
               password, material) -> None:
        """Encrypt the open vault's unlock keys for this credential and save them.

        Raise ValueError for an invalid answer, Full when the broker has no room,
        and OSError when the saved setups cannot be read or saved.
        """
        if len(prf) != PRF_BYTES or not 0 < len(credential) <= MAX_CREDENTIAL_ID or alg not in ALGORITHMS:
            raise ValueError('invalid security key answer')
        public_key(key, alg)
        if password is None and material is None:
            raise ValueError('no unlock keys to save')
        name = b64u(credential)
        records = [r for r in self._all(strict=True) if not (self._mine(r, rp_id) and r['credential'] == name)]
        if sum(self._mine(r, rp_id) for r in records) >= MAX_RECORDS:
            raise Full()
        if len(records) >= MAX_STORED:
            raise Full(stored=True)
        secret = json.dumps({'password': password, 'material': b64u(material) if material else None}).encode()
        nonce = os.urandom(12)
        ciphertext = _cipher(prf, salt, rp_id, credential).encrypt(nonce, secret, self._bound(rp_id, credential))
        records.append({'v': 2, 'rp_id': rp_id, 'vault': self.vault, 'credential': name, 'salt': b64u(salt),
                        'nonce': b64u(nonce), 'ciphertext': b64u(ciphertext), 'public_key': b64u(key),
                        'alg': alg, 'created': int(self.clock())})
        if len(json.dumps({'records': records}).encode()) > MAX_FILE:
            raise Full(stored=True)
        self.store.save_quick_unlock(records)

    def _bound(self, rp_id: str, credential: bytes) -> bytes:
        return json.dumps({'rp_id': rp_id, 'vault': self.vault, 'credential': b64u(credential)},
                          sort_keys=True).encode('ascii')

    def verify(self, rp_id: str, origin: str, credential: bytes, client_data: bytes, authenticator_data: bytes,
               signature: bytes, *, action: str = '') -> None:
        """Check the key's signed answer for this page.

        Raise QuickUnlockError (no attempt) when no setup exists for the key or the
        page's challenge expired, and BadAssertion (a failed attempt) when the answer
        is not a valid signature by that key for this origin.
        """
        from cryptography.exceptions import InvalidSignature
        record = self._record(rp_id, credential)
        if record is None:
            raise QuickUnlockError('this security key is not set up for this vault here; unlock with the '
                                   'password, then set it up')
        try:
            data = json.loads(client_data)
            challenge = data['challenge'] if isinstance(data, dict) else None
        except (ValueError, KeyError, UnicodeDecodeError):
            raise BadAssertion() from None
        with self.lock:
            item = self.challenges.pop(challenge, None) if isinstance(challenge, str) else None
        if item is None or item[0] != rp_id or item[1] <= self.clock() or item[2] != action:
            raise QuickUnlockError('this page expired; reload it and try again')
        if (data.get('type') != 'webauthn.get' or not isinstance(data.get('origin'), str)
                or _origin(data['origin']) != _origin(origin) or data.get('crossOrigin') is True
                or len(authenticator_data) < 37
                or authenticator_data[:32] != hashlib.sha256(rp_id.encode('ascii')).digest()
                or not authenticator_data[32] & 0x01):
            raise BadAssertion()
        try:
            key = public_key(unb64u(record['public_key'], limit=4096), record['alg'])
            _verify(key, record['alg'], signature, authenticator_data + hashlib.sha256(client_data).digest())
        except InvalidSignature:
            raise BadAssertion() from None
        except ValueError:
            raise QuickUnlockError('the security key setup is damaged; set it up again') from None

    def open(self, rp_id: str, credential: bytes, prf: bytes):
        """The saved (password, key material) for this credential's secret, after ``verify``.

        Raise QuickUnlockError when no setup exists for it here, and Mismatch when
        the secret does not decrypt it: the key signed, so the browser gave a wrong secret.
        """
        from cryptography.exceptions import InvalidTag
        record = self._record(rp_id, credential)
        if record is None:
            raise QuickUnlockError('this security key is not set up for this vault here; unlock with the '
                                   'password, then set it up')
        if len(prf) != PRF_BYTES:
            raise Mismatch()
        try:
            salt = unb64u(record['salt'], limit=SALT_BYTES)
            plain = _cipher(prf, salt, rp_id, credential).decrypt(
                unb64u(record['nonce'], limit=12), unb64u(record['ciphertext'], limit=1 << 20),
                self._bound(rp_id, credential))
        except InvalidTag:
            raise Mismatch() from None
        except ValueError:
            raise QuickUnlockError('the security key setup is damaged; set it up again') from None
        data = json.loads(plain)
        material = data.get('material')
        return data.get('password'), unb64u(material, limit=1 << 21) if material else None

    def forget(self, rp_id: str, credential: bytes | None = None) -> int:
        """Remove this address's setups for this vault (or one credential's); return how many were removed.

        Raise OSError when the saved setups cannot be read or saved.
        """
        records = self._all(strict=True)
        name = b64u(credential) if credential is not None else None
        keep = [r for r in records if not self._mine(r, rp_id) or (name is not None and r['credential'] != name)]
        if len(keep) != len(records):
            self.store.save_quick_unlock(keep)
        return len(records) - len(keep)

    def forget_all(self) -> int:
        """Remove every setup of this broker (all vaults and addresses); return how many were removed.

        Raise OSError when the saved setups cannot be read or saved.
        """
        try:
            records = self.store.load_quick_unlock()  # damaged setups too: the user asked to clear them
        except (ValueError, OSError):
            raise OSError('the saved security key setups could not be read') from None
        if records:
            self.store.save_quick_unlock([])
        return len(records)
