"""One approved Android provider, one broker unlock, no general RPC over HTTP.

The device code commits to BOTH TLS's leaf public key and the Keystore
signing key. The device pins that TLS key on every subsequent connection.
Only the local CLI can create a pairing link. The private page authorizes
the provider to verify Android caller identity and user presence, like the
desktop extension does for a browser. No client can download a vault here.
"""
from __future__ import annotations

import hashlib
import hmac
from http import HTTPStatus
import json
import re
import secrets
import threading
from types import SimpleNamespace

from . import android_remote, passkeys as pk, totp
from .broker_identity import canonical_origin
from .passkey_window import _usable
from .versions import live_entries

PAIR = '/android/pair'
API = '/android/v1'
DOMAIN = b'akdbx-android-v1\0'
DEVICE = re.compile('[0-9a-f]{32}')
MAX_BODY = 96 * 1024
DENIED = {'ok': False}


def _options(request):
    """Normalize WebAuthn JSON without accepting the extension's tagged encoding."""
    data = json.loads(request['options'])
    create = request['kind'] == 'create'
    rp = data['rp']['id'] if create else data['rpId']
    origin = request['origin']
    if not re.fullmatch(r'[a-z0-9.-]{1,253}', rp) or not pk.registrable_domain(rp):
        raise ValueError
    digest = request.get('hash')
    if re.fullmatch(r'android:apk-key-hash:[A-Za-z0-9_-]{43}', origin):
        # The provider checked the package and certificate against Digital Asset Links.
        if digest is not None:
            raise ValueError
        site = 'https://' + rp
    else:
        site = canonical_origin(origin)
        if site != origin or len(pk.unb64url(digest)) != 32:
            raise ValueError
    data['challenge'] = {'$b64': data['challenge']}
    if create:
        data['user']['id'] = {'$b64': data['user']['id']}
    for item in data.get('excludeCredentials' if create else 'allowCredentials', []):
        item['id'] = {'$b64': item['id']}
    parsed = (pk.parse_create if create else pk.parse_get)(data, site)
    if parsed.get('attachment') == 'cross-platform':
        raise ValueError
    return parsed, site


class Mobile:
    def __init__(self, broker):
        self.broker = broker
        self.lock = threading.Lock()
        self.pending = {}
        self.grants = {}
        self.recent = {}

    def _retire(self, device, now):
        """Keep only request IDs and outcomes, never authorization or button labels."""
        grant = self.grants.pop(device, None)
        if grant and grant.remote:
            until = min(now, grant.remote.until) + 60
            self.recent = {k: v for k, v in self.recent.items() if v[0] > now}
            if until > now:
                for key, state in grant.remote.end().items():
                    self.recent[device, key] = until, state

    def _grant(self, device, now):
        grant = self.grants.get(device)
        if grant and grant.remote and now >= grant.remote.until:
            self._retire(device, now)
            return None
        return grant

    def control(self, request):
        device = request.get('device')
        if not isinstance(device, str) or not DEVICE.fullmatch(device):
            return dict(ok=False, error='use the 32 hexadecimal digits shown by AKDBX')
        base = self.broker.writes.public_base
        if request['action'] == 'android-remote':
            with self.lock:
                now = self.broker.clock()
                grant = self._grant(device, now)
                key = request.get('value')
                if request.get('op') == 'status' and isinstance(key, str):
                    receipt = self.recent.get((device, key))
                    if receipt and now < receipt[0]:
                        return dict(ok=True, id=key, state=receipt[1])
                if not grant or not grant.remote:
                    return DENIED
                return grant.remote.control(request, now)
        if request['action'] == 'android-unpair':
            with self.broker._vault_lock, self.lock:
                self._retire(device, self.broker.clock())
                self.pending = {k: p for k, p in self.pending.items() if p.device != device}
            return dict(ok=True, device=device)
        if not base or self.broker.unlock_blocked or not getattr(self.broker, 'mobile_tls', False):
            return dict(ok=False, error='an unblocked broker HTTPS listener is required for Android pairing')
        remote = request['action'] == 'android-remote-pair'
        if remote and (request.get('register') or request.get('passwords')):
            return DENIED
        with self.lock:
            now = self.broker.clock()
            self.pending = {k: p for k, p in self.pending.items() if p.until > now and p.device != device}
            if len(self.pending) >= 16:
                return dict(ok=False, error='too many pending Android pairings')
            token = secrets.token_urlsafe(32)
            self.pending[token] = SimpleNamespace(device=device, until=now + 600, challenges={}, creates={},
                                                   remote=remote,
                                                   key=secrets.token_bytes(32), selections={},
                                                   passwords=request.get('passwords') is True,
                                                   register=request.get('register') is True)
        return dict(ok=True, device=device, pairing_url=base + PAIR + '?token=' + token)

    def pairing_code(self, token):
        with self.lock:
            item = self.pending.get(token)
            if not item or item.until <= self.broker.clock():
                return None
            rights = ['remote assistance only (no credentials)' if item.remote else 'use passkeys']
            if item.register:
                rights.append('create passkeys')
            if item.passwords:
                rights.append('receive passwords and authenticator codes')
            return ' '.join(re.findall('....', item.device)) + ' — ' + ', '.join(rights)

    def remote_pairing(self, token):
        with self.lock:
            return bool(token in self.pending and self.pending[token].remote)

    def approve(self, token):
        with self.broker._vault_lock, self.lock:
            item = self.pending.pop(token, None)
            if not item or item.until <= self.broker.clock() or self.broker.locked:
                return False
            now = self.broker.clock()
            self._retire(item.device, now)
            item.remote = android_remote.Assistance(now + 300) if item.remote else None
            self.grants[item.device] = item
            return True

    def revoke_pairings(self, *, all_devices=False):
        with self.lock:
            self.pending.clear()
            if all_devices:
                self.grants.clear()
                self.recent.clear()

    def call(self, body, tls_key):
        """Only for the TLS handler. Exceptions and broker errors stay private."""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        try:
            public = pk.unb64url(body['public'])
            if len(public) != 91 or not tls_key:
                return DENIED
            remote = body.get('remote') is True
            domain = android_remote.DOMAIN if remote else DOMAIN
            device = hashlib.sha256(domain + tls_key + public).hexdigest()[:32]
            with self.lock:
                now = self.broker.clock()
                grant = self._grant(device, now)
                if not grant or bool(grant.remote) != remote:
                    return DENIED
                if set(body) == ({'public', 'remote'} if remote else {'public'}):
                    grant.challenges = {k: t for k, t in grant.challenges.items() if t > now}
                    if len(grant.challenges) >= 32:
                        return DENIED
                    nonce = secrets.token_urlsafe(32)
                    grant.challenges[nonce] = now + 60
                    return dict(ok=True, nonce=nonce)
            key = serialization.load_der_public_key(public)
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                return DENIED
            message = body['message'].encode()
            key.verify(pk.unb64url(body['signature']), domain + message, ec.ECDSA(hashes.SHA256()))
            request = json.loads(message)
            with self.lock:
                if grant.challenges.pop(request.pop('nonce'), 0) <= self.broker.clock():
                    return DENIED
            def operation():
                with self.lock:
                    if self.grants.get(device) is not grant:
                        return DENIED
                    if grant.remote:
                        if (request.get('kind') == 'remote-stop' and grant.remote.session
                                and request.get('session') == grant.remote.session):
                            self._retire(device, self.broker.clock())
                            return dict(ok=True)
                        return grant.remote.phone(request, self.broker.clock())
                return self._perform(grant, request)
            result = self.broker.use_vault(operation, activity=not remote and request.get('kind') != 'status')
            return result if result.get('ok') is True else DENIED
        except Exception:
            return DENIED

    def _perform(self, grant, request):
        kind = request['kind']
        if kind == 'status':
            return dict(ok=True, passwords=grant.passwords, register=grant.register)
        selected = request.pop('selection', None)
        if kind in ('get', 'create'):
            parsed, site = _options(request)
        elif kind in ('password', 'totp') and grant.passwords:
            site = canonical_origin(request['origin'])
            if site != request['origin']:
                raise ValueError
        else:
            return DENIED
        if kind == 'create':
            if not grant.register or selected is not None:
                return DENIED
            # A retry of the same registration must not save another key.
            now = self.broker.clock()
            grant.creates = {k: t for k, t in grant.creates.items() if t > now}
            tag = (parsed['rp_id'], parsed['challenge'])
            if tag in grant.creates or len(grant.creates) >= 32:
                return DENIED
            grant.creates[tag] = now + 600
            record = SimpleNamespace(parsed=parsed, origin=request['origin'],
                                     candidates=[({'title': parsed['rp_id']}, None, None)])
            result = self.broker.passkey_window._save(record, 0, entry_origin=site)
            if "hash" in request:
                result["response"]["clientDataJSON"] = ""
            return dict(ok=True, credential=result)

        from .writes import passwordless_identity
        choices = []
        # The vault lock serializes selection, registration and grant replacement.
        now = self.broker.clock()
        grant.selections = {k: t for k, t in grant.selections.items() if t > now}
        if selected is None:
            if len(grant.selections) >= 32:
                return DENIED
            lookup = secrets.token_hex(16)
            grant.selections[lookup] = now + 120
        else:
            lookup = selected[:32]
            if lookup not in grant.selections:
                return DENIED
        binding = lookup.encode() + json.dumps(request, sort_keys=True).encode()
        for entry in live_entries(self.broker.vault):
            if not _usable(entry):
                continue
            name = entry.username or ''
            if kind == 'get':
                cred = pk.stored(entry)
                if (not cred or cred.rp_id != parsed['rp_id'] or
                        (parsed['allow'] and pk.unb64url(cred.credential_id) not in parsed['allow'])):
                    continue
                name = cred.username or name
            elif (not self.broker.passkeys._on_origin(entry, site) or
                  (kind == 'password' and (passwordless_identity(entry) or not entry.password)) or
                  (kind == 'totp' and not totp.configured(entry))):
                continue
            # Recompute on selection. A changed entry, device, caller or request cannot use this reference.
            facts = [grant.device, self.broker.writes.revision, str(entry.uuid), str(entry.mtime), entry.title, name,
                     cred.credential_id if kind == 'get' else None]
            ref = lookup + hmac.digest(grant.key, binding + json.dumps(facts).encode(), 'sha256').hex()
            if selected is None:
                if len(name) <= 256 and len(choices) < 256:
                    choices.append(dict(selection=ref, username=name, title=(entry.title or '')[:256]))
            elif hmac.compare_digest(selected, ref):
                grant.selections.pop(lookup)
                if kind == 'password':
                    return dict(ok=True, username=name, password=entry.password)
                if kind == 'totp':
                    return dict(ok=True, code=totp.code_at(totp.read_configuration(entry), self.broker.wall_clock()))
                result = pk.assertion(cred.rp_id, request['origin'], parsed['challenge'], cred.credential_id,
                                      cred.private_key_pem, cred.user_handle, be=cred.be, bs=cred.bs,
                                      client_hash=pk.unb64url(request['hash']) if 'hash' in request else None)
                return dict(ok=True, credential=result)
        return dict(ok=True, choices=choices) if selected is None else DENIED


def handle_mobile(handler, state):
    if handler.path != API:
        return False
    from .web_unlock import read_body
    handler.close_connection = True
    result = DENIED
    try:
        if (handler.command == 'POST' and getattr(handler.server, 'local_origin', None)
                and handler._identity() and 'Origin' not in handler.headers and 'Transfer-Encoding' not in handler.headers
                and handler.headers.get_all('Content-Type') == ['application/json']
                and len(handler.headers.get_all('Content-Length', [])) == 1):
            size = int(handler.headers['Content-Length'])
            if 0 < size <= MAX_BODY:
                raw = read_body(handler, size)
                if len(raw) == size and not handler._expired():
                    result = state.broker.mobile.call(json.loads(raw), handler.connection.context.mobile_tls_key)
    except Exception:
        result = DENIED
    handler._send(HTTPStatus.OK if result.get('ok') else HTTPStatus.FORBIDDEN,
                  json.dumps(result).encode(), content_type='application/json', headers={'Connection': 'close'})
    return True
