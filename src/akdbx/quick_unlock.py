"""Quick unlock with a security key or passkey: a touch instead of the master password.

Any FIDO2 security key, or a phone or laptop passkey, works when the browser
supports the WebAuthn PRF extension. After a normal unlock, the user sets a
key up on the private page: the browser creates a credential for this page's
address (the relying party ID) and asks the key for its PRF secret for a
random salt. The broker then encrypts the open vault's unlock keys (the master
password and the key material) with a key derived from that secret, and keeps
only the ciphertext, the credential ID and the salt.

A later unlock page asks the key for the same secret, and the broker decrypts
the keys and opens the vault as usual. The vault file never changes, so other
KeePass apps still open it with the password. The secret travels like the
password: inside the page's HTTPS request, never stored. A wrong secret is a
failed attempt of the unlock link; a setup whose keys no longer open the vault
(the password changed) is removed and costs no attempt.

The records sit in the broker's private state folder, next to the unlock-link
block, with the same file checks.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import time

INFO = b'akdbx quick unlock v1'
SALT_BYTES = 32
PRF_BYTES = 32
MAX_RECORDS = 8
MAX_CREDENTIAL_ID = 1023  # the WebAuthn limit


class QuickUnlockError(Exception):
    """A fixed, secret-free reason; never a failed attempt."""


class WrongKey(Exception):
    """The secret does not decrypt the setup: a failed attempt."""


class Stale(QuickUnlockError):
    def __init__(self):
        super().__init__('the security key setup no longer opens the vault: its password or keys changed. '
                         'Unlock with the password, then set the key up again')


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


def _bound(rp_id: str, credential: bytes) -> bytes:
    return json.dumps({'rp_id': rp_id, 'credential': b64u(credential)}, sort_keys=True).encode('ascii')


def _valid(record) -> bool:
    return (isinstance(record, dict) and record.get('v') == 1
            and all(isinstance(record.get(k), str) for k in ('rp_id', 'credential', 'salt', 'nonce', 'ciphertext')))


class QuickUnlock:
    """The security-key setups of one broker, kept by its unlock-notification store."""

    def __init__(self, store, clock=time.time):
        self.store, self.clock = store, clock
        self.pending: dict[str, tuple[str, bytes, float]] = {}  # setup token -> (rp_id, salt, expiry)

    def available(self) -> bool:
        """True when this broker has a private state folder to keep setups in."""
        try:
            return bool(self.store.quick_unlock_available())
        except Exception:
            return False

    def _records(self):
        try:
            return [record for record in self.store.load_quick_unlock() if _valid(record)]
        except (ValueError, OSError):
            return []

    def credentials(self, rp_id: str) -> list[dict]:
        """The non-secret facts the unlock page gives the browser: credential IDs and salts."""
        return [{'id': r['credential'], 'salt': r['salt']} for r in self._records() if r['rp_id'] == rp_id]

    def count(self, rp_id: str) -> int:
        return len(self.credentials(rp_id))

    def new_setup(self, rp_id: str, lifetime: float = 600.0) -> tuple[str, bytes]:
        """A one-time token and a fresh salt for one setup, given only to the page that just unlocked."""
        now = self.clock()
        self.pending = {k: v for k, v in self.pending.items() if v[2] > now}
        token, salt = secrets.token_urlsafe(32), os.urandom(SALT_BYTES)
        self.pending[token] = (rp_id, salt, now + lifetime)
        return token, salt

    def take_setup(self, token: str, rp_id: str) -> bytes | None:
        """The salt of a valid setup token for this address; the token works once."""
        item = self.pending.pop(token, None) if isinstance(token, str) else None
        if item is None or item[0] != rp_id or item[2] <= self.clock():
            return None
        return item[1]

    def enroll(self, rp_id: str, credential: bytes, prf: bytes, salt: bytes, password, material) -> None:
        """Encrypt the open vault's unlock keys for this credential and save them."""
        if len(prf) != PRF_BYTES or not 0 < len(credential) <= MAX_CREDENTIAL_ID:
            raise ValueError('invalid security key answer')
        secret = json.dumps({'password': password, 'material': b64u(material) if material else None}).encode()
        nonce = os.urandom(12)
        ciphertext = _cipher(prf, salt, rp_id, credential).encrypt(nonce, secret, _bound(rp_id, credential))
        record = {'v': 1, 'rp_id': rp_id, 'credential': b64u(credential), 'salt': b64u(salt), 'nonce': b64u(nonce),
                  'ciphertext': b64u(ciphertext), 'created': int(self.clock())}
        records = [r for r in self._records() if not (r['rp_id'] == rp_id and r['credential'] == record['credential'])]
        records.append(record)
        self.store.save_quick_unlock(records[-MAX_RECORDS:])

    def open(self, rp_id: str, credential: bytes, prf: bytes):
        """The saved (password, key material) for this credential's secret.

        Raise QuickUnlockError when no setup exists for it here, WrongKey when the
        secret does not decrypt it.
        """
        from cryptography.exceptions import InvalidTag
        name = b64u(credential)
        record = next((r for r in self._records() if r['rp_id'] == rp_id and r['credential'] == name), None)
        if record is None:
            raise QuickUnlockError('this security key is not set up for this broker; unlock with the password, '
                                   'then set it up')
        if len(prf) != PRF_BYTES:
            raise WrongKey()
        try:
            salt = unb64u(record['salt'], limit=SALT_BYTES)
            plain = _cipher(prf, salt, rp_id, credential).decrypt(
                unb64u(record['nonce'], limit=12), unb64u(record['ciphertext'], limit=1 << 20),
                _bound(rp_id, credential))
        except InvalidTag:
            raise WrongKey() from None
        except ValueError:
            raise QuickUnlockError('the security key setup is damaged; set it up again') from None
        data = json.loads(plain)
        material = data.get('material')
        return data.get('password'), unb64u(material, limit=1 << 21) if material else None

    def forget(self, rp_id: str, credential: bytes | None = None) -> int:
        """Remove this address's setups (or one credential's); return how many were removed."""
        records = self._records()
        name = b64u(credential) if credential is not None else None
        keep = [r for r in records if r['rp_id'] != rp_id or (name is not None and r['credential'] != name)]
        if len(keep) != len(records):
            self.store.save_quick_unlock(keep)
        return len(records) - len(keep)
