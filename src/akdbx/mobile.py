"""One approved Android provider, one broker unlock, no general RPC over HTTP.

The device code commits to BOTH TLS's leaf public key and the Keystore
signing key. The device pins that TLS key on every subsequent connection.
Only the local CLI can create a pairing link. The private page authorizes
the provider to verify Android caller identity and user presence, like the
desktop extension does for a browser. No client can download a vault here.

The first signed call after the approval must carry the attestation of the
device key (android_attestation): the key is in the phone's secure hardware,
needs the user's biometric or screen lock for each use, and belongs to the
official app. Until it does, the grant answers nothing. Each password, code
or passkey sign-in that the phone receives adds a line to the fill log.

AKDBX Remote is another app with its own signing domain. Its grant reaches
only android_remote: no vault entry, and no attested key, because it answers
the broker with no user at the screen and also runs on emulators.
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
from urllib.parse import urlsplit

from . import android_attestation, android_remote, passkeys as pk, totp
from .broker_identity import canonical_origin
from .passkey_window import _usable
from .versions import _in_groups, live_entries

PAIR = '/android/pair'
API = '/android/v1'
DOMAIN = b'akdbx-android-v1\0'
DEVICE = re.compile('[0-9a-f]{32}')
MAX_BODY = 96 * 1024
DENIED = {'ok': False}
MAX_LIMITS = 32
# The short device code: the first 40 bits of the device hash, in the extension's pairing alphabet.
CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
SHORT = re.compile('[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}')
# A phone that announced its key can be paired by its short code for this long; at most this many at once.
ANNOUNCE_SECONDS = 30 * 60
MAX_ANNOUNCED = 64
# The fill log's route for a delivery to a paired phone: the phone asked for it, not a CLI request.
PHONE_ROUTE = 'android-phone'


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


def short_code(device):
    """The 8-character code that the phone shows for a 32-digit device hash, such as ABCD-EFGH.

    40 bits cannot be ground for an attested key: each try is a new key in the phone's secure hardware."""
    bits = int(device[:10], 16)
    letters = ''.join(CODE_ALPHABET[bits >> shift & 31] for shift in range(35, -1, -5))
    return letters[:4] + '-' + letters[4:]


def parse_code(text):
    """A typed device code as the broker takes it: 32 lower-case hex digits, or a short code as ABCD-EFGH."""
    if not isinstance(text, str):
        return None
    plain = re.sub(r'[\s-]', '', text)
    if re.fullmatch('[0-9a-fA-F]{32}', plain):
        return plain.lower()
    code = plain[:4].upper() + '-' + plain[4:].upper()
    return code if len(plain) == 8 and SHORT.fullmatch(code) else None


def _host(value):
    """The lower-case host of an HTTPS origin or of a bare host name; None for anything else (a path or query)."""
    from .totp import https_origin
    if not isinstance(value, str) or len(value) > 256 or '?' in value or '#' in value:
        return None
    url = value if '://' in value else 'https://' + value
    try:
        return https_origin(url)[1] if urlsplit(url).path in ('', '/') else None
    except Exception:
        return None


def pairing_limits(request):
    """The site hosts and group paths a pairing may use (empty: no limit) in the order given, or an error text.

    The CLI uses it too, to refuse a bad limit before it asks the broker and to check the broker's echo."""
    sites, groups = request.get('sites', []), request.get('groups', [])
    if (not isinstance(sites, list) or not isinstance(groups, list) or len(sites) > MAX_LIMITS
            or len(groups) > MAX_LIMITS):
        return f'name at most {MAX_LIMITS} sites and {MAX_LIMITS} groups'
    hosts = [_host(site) for site in sites]
    if None in hosts:
        return 'name each site as an HTTPS origin or a host name, for example example.com'
    paths = [group.strip('/') if isinstance(group, str) and len(group) <= 256 else '' for group in groups]
    if '' in paths:
        return 'name each group by its path, for example Internet/Shopping'
    return tuple(dict.fromkeys(hosts)), tuple(dict.fromkeys(paths))


def _on_sites(site, hosts):
    """A site is allowed when its host is a named host or a subdomain of one."""
    host = _host(site)
    return not hosts or host is not None and any(host == name or host.endswith('.' + name) for name in hosts)


def _groups(vault, paths):
    """The uuids of the named groups, or an error text. A path that names no group, or more than one (an unnamed
    ancestor, a name with a slash), is refused: the grant then holds each group by its identity, with its subgroups."""
    from collections import Counter
    from .writes import WriteError, group_for
    try:
        found = tuple(group_for(vault, path, exclude_recycle_bin=True).uuid for path in paths)
    except WriteError:
        found = ()
    counts = Counter(group.uuid for group in vault.groups) if found else {}
    if len(found) != len(paths) or any(counts[uuid] != 1 for uuid in found):
        return 'each group must name exactly one vault group outside the recycle bin, by its full path'
    return found


class Mobile:
    def __init__(self, broker):
        self.broker = broker
        self.lock = threading.Lock()
        self.pending = {}
        self.grants = {}
        # Device hashes whose phones asked for a short code: they need no secret, only the TLS connection.
        self.announced = {}
        self.attest = android_attestation.describe

    def control(self, request):
        device = request.get('device')
        code = device if isinstance(device, str) and SHORT.fullmatch(device) else None
        if code:
            device = self._resolve(code)
            if not DEVICE.fullmatch(device):
                return dict(ok=False, error=device)
        elif not isinstance(device, str) or not DEVICE.fullmatch(device):
            return dict(ok=False, error='use the device code shown by AKDBX, such as ABCD-EFGH')
        if request['action'] == 'android-pairing-status':
            with self.lock:
                grant = self._active_grant(device)
                return dict(ok=True, device=device, paired=grant is not None, pending=self._pending(device),
                            register=bool(grant and grant.register), passwords=bool(grant and grant.passwords))
        base = self.broker.writes.public_base
        if request['action'] == 'android-unpair':
            with self.lock:
                grant = self.grants.pop(device, None)
                self.pending = {k: p for k, p in self.pending.items() if p.device != device}
            if grant and not grant.remote:
                # A request that already has the vault ends before the reply. It also needs self.lock: do not hold it here.
                with self.broker._vault_lock:
                    pass
            return dict(ok=True, device=device, **({'code': code} if code else {}))
        if request['action'] == 'android-remote':
            with self.lock:
                grant = self._active_grant(device)
                if not grant or not grant.remote:
                    return dict(ok=False, error='this device is not paired: run akdbx android remote-pair CODE')
                return grant.remote.control(request, self.broker.clock())
        remote = request['action'] == 'android-remote-pair'
        if remote:
            request = dict(passwords=False, register=False)
        limits = pairing_limits(request)
        if isinstance(limits, str):
            return dict(ok=False, error=limits)
        sites, groups = limits
        # An early answer about the groups when the vault is open and not busy (a merge holds it for minutes):
        # the approval checks them again in any case.
        if groups and self.broker._vault_lock.acquire(timeout=1):
            try:
                found = None if self.broker.locked else _groups(self.broker.vault, groups)
            finally:
                self.broker._vault_lock.release()
            if isinstance(found, str):
                return dict(ok=False, error=found)
        if not base or self.broker.unlock_blocked or not getattr(self.broker, 'mobile_tls', False):
            return dict(ok=False, error='an unblocked broker HTTPS listener is required for Android pairing')
        with self.lock:
            now = self.broker.clock()
            self.pending = {k: p for k, p in self.pending.items() if p.until > now and p.device != device}
            if len(self.pending) >= 16:
                return dict(ok=False, error='too many pending Android pairings')
            token = secrets.token_urlsafe(32)
            self.pending[token] = SimpleNamespace(device=device, until=now + 600, challenges={}, creates={},
                                                   key=secrets.token_bytes(32), selections={}, attested=None,
                                                   passwords=request.get('passwords', True) is True,
                                                   register=request.get('register', True) is True,
                                                   sites=sites, groups=groups, group_ids=(), remote=remote,
                                                   shown=code or ' '.join(re.findall('....', device)))
        return dict(ok=True, device=device, pairing_url=base + PAIR + '?token=' + token, sites=list(sites),
                    groups=list(groups), **({'code': code} if code else {}))

    def _active_grant(self, device):
        # Locking stops vault admission before it clears the device grants.
        session = self.broker.session
        with session.condition:
            # As in Broker.lock, active work can renew an elapsed idle deadline.
            if session.closing or session.deadline is None or (session.due() and not session.active_work):
                return None
            return self.grants.get(device)

    def _pending(self, device):
        now = self.broker.clock()
        return any(p.device == device and p.until > now for p in self.pending.values())

    def subscribe_paired(self, request):
        # Serialize registration with approval. A replacement link can coexist
        # with the old grant until the user approves the new rights.
        with self.lock:
            device = request['code']
            paired = self._active_grant(device) is not None and not self._pending(device)
            return self.broker.pairing_notifications.subscribe_android(request, paired=paired)

    def _resolve(self, code):
        """The device hash that a short code names, or an error text. Only one phone may show the code."""
        with self.lock:
            now = self.broker.clock()
            self.announced = {d: t for d, t in self.announced.items() if t > now}
            known = (set(self.announced) | set(self.grants)
                     | {p.device for p in self.pending.values() if p.until > now})
        found = [device for device in known if short_code(device) == code]
        if not found:
            return ('no phone shows this code: in AKDBX select Show device code (or connect to the broker again), '
                    'then run the command again within 30 minutes')
        if len(found) > 1:
            return ('more than one phone shows this code: in AKDBX select Show full code, then run the command '
                    'with those 32 digits')
        return found[0]

    def announce(self, device):
        """Remember a phone's device hash for its short code; refused, not evicted, when full."""
        with self.lock:
            now = self.broker.clock()
            self.announced = {d: t for d, t in self.announced.items() if t > now}
            if device not in self.announced and len(self.announced) >= MAX_ANNOUNCED:
                return DENIED
            self.announced[device] = now + ANNOUNCE_SECONDS
        return dict(ok=True, code=short_code(device))

    def pairing_view(self, token):
        """The code the phone shows, what it may do, and where: for the private page. None for a dead link."""
        with self.lock:
            item = self.pending.get(token)
            if not item or item.until <= self.broker.clock():
                return None
            if item.remote:
                return (item.shown, ['Show the phone to your agent and let it tap, scroll and type there, each time you '
                                     'allow a session on the phone'],
                        ['One app or the whole device: you choose on the phone for each session',
                         'Nothing in your vault'])
            rights = ['Sign in with passkeys']
            if item.register:
                rights.append('Create passkeys')
            if item.passwords:
                rights.append('Receive passwords and authenticator codes')
            # Quoted, so that a group name with a comma or spaces cannot look like another group.
            names = [json.dumps(group, ensure_ascii=False) for group in item.groups]
            scope = [f'{site} and its subdomains' for site in item.sites]
            scope += [f'Entries in the group {name} and its subgroups' for name in names]
            if not scope:
                scope = ['Every site and entry in your vault']
            if item.register and names:
                scope.append(f'New passkeys go to the group {names[0]}')
            return item.shown, rights, scope

    def pairing_code(self, token):
        view = self.pairing_view(token)
        if view is None:
            return None
        shown, rights, scope = view
        return shown + ' — ' + ', '.join(rights) + '; ' + ', '.join(scope)

    def remote_pairing(self, token):
        with self.lock:
            return token in self.pending and self.pending[token].remote

    def approve(self, token):
        with self.broker._vault_lock, self.lock:
            item = self.pending.pop(token, None)
            if not item or item.until <= self.broker.clock() or self.broker.locked:
                return False
            item.group_ids = _groups(self.broker.vault, item.groups)
            if isinstance(item.group_ids, str):
                return item.group_ids
            item.remote = android_remote.Assistance() if item.remote else None
            self.grants[item.device] = item
            try:
                self.broker.pairing_notifications.publish(subject=item.device)
            except Exception:
                pass  # A notification failure must not undo the approved pairing.
            return True

    def body_limit(self):
        with self.lock:
            now = self.broker.clock()
            waiting = any(grant.remote and grant.remote.awaits_screen(now) for grant in self.grants.values())
            return android_remote.MAX_SCREEN_BODY if waiting else MAX_BODY

    def revoke_pairings(self, *, all_devices=False):
        with self.lock:
            self.pending.clear()
            if all_devices:
                self.grants.clear()

    def call(self, body, tls_key):
        """Only for the TLS handler. Exceptions and broker errors stay private."""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        try:
            public = pk.unb64url(body['public'])
            if len(public) != 91 or not tls_key:
                return DENIED
            remote = body.pop('remote', None) is True
            domain = android_remote.DOMAIN if remote else DOMAIN
            device = hashlib.sha256(domain + tls_key + public).hexdigest()[:32]
            if set(body) == {'public', 'announce'} and not remote:
                # The phone asks for its short code before the pairing; this grants nothing.
                return self.announce(device) if body['announce'] is True else DENIED
            with self.lock:
                grant = self.grants.get(device)
                # The approval page named what one app may do: the other app cannot use that approval.
                if not grant or bool(grant.remote) != remote:
                    return DENIED
                now = self.broker.clock()
                if set(body) == {'public'}:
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
            if remote:
                # No vault access: a merge that holds the vault for minutes does not end the session.
                with self.lock:
                    if self._active_grant(device) is not grant:
                        return DENIED
                    return grant.remote.phone(request, self.broker.clock())
            chain = request.pop('attestation', None)
            if grant.attested is None:
                # Only a status call with the key's attestation runs before the key is attested.
                if request.get('kind') != 'status' or not isinstance(chain, list) or len(chain) > 16:
                    return DENIED
                try:
                    attested = self.attest([pk.unb64url(item) for item in chain], public,
                                           hashlib.sha256(DOMAIN + tls_key).digest())
                except android_attestation.Refused as exc:
                    # The phone proved the paired key: it may learn why the key is refused (an older app).
                    return dict(ok=False, error=f'attestation: {exc}')
                with self.lock:
                    if self.grants.get(device) is not grant:
                        return DENIED
                    grant.attested = attested
            def operation():
                with self.lock:
                    if self.grants.get(device) is not grant:
                        return DENIED
                return self._perform(grant, request)
            result = self.broker.use_vault(operation, activity=request.get('kind') != 'status')
            return result if result.get('ok') is True else DENIED
        except Exception:
            return DENIED

    def _perform(self, grant, request):
        kind = request['kind']
        if kind == 'status':
            return dict(ok=True, passwords=grant.passwords, register=grant.register, key=grant.attested)
        selected = request.pop('selection', None)
        if kind in ('get', 'create'):
            parsed, site = _options(request)
        elif kind in ('password', 'totp') and grant.passwords:
            site = canonical_origin(request['origin'])
            if site != request['origin']:
                raise ValueError
        else:
            return DENIED
        # A phone limited to some sites gets nothing on others.
        if not _on_sites(site, grant.sites):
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
            # A phone limited to groups saves its new passkeys in the first one, where it can use them.
            result = self.broker.passkey_window._save(record, 0, entry_origin=site, groups=grant.group_ids)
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
            if not _usable(entry) or grant.group_ids and not _in_groups(entry, grant.group_ids):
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
                    reply = dict(ok=True, username=name, password=entry.password)
                elif kind == 'totp':
                    reply = dict(ok=True, code=totp.code_at(totp.read_configuration(entry), self.broker.wall_clock()))
                else:
                    result = pk.assertion(cred.rp_id, request['origin'], parsed['challenge'], cred.credential_id,
                                          cred.private_key_pem, cred.user_handle, be=cred.be, bs=cred.bs,
                                          client_hash=pk.unb64url(request['hash']) if 'hash' in request else None)
                    reply = dict(ok=True, credential=result)
                self._log(kind, entry, site)
                return reply
        return dict(ok=True, choices=choices) if selected is None else DENIED


    def _log(self, kind, entry, site):
        """The fill log line of a delivery to the phone; it names no fill session."""
        approvals = getattr(self.broker, 'fill_approvals', None)
        if approvals is not None:
            # A phone delivery counts as a use for the fill budget; the biometric on the phone approved it.
            approvals.note_use(entry)
        log = getattr(self.broker, 'fill_log', None)
        if log is None:
            return
        log.begin({})
        log.record('android-phone', {'target_url': site}, {'ok': True, 'android_delivery': PHONE_ROUTE},
                   {'entries': [entry], 'mode': 'passkey' if kind == 'get' else kind}, None)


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
            if 0 < size <= state.broker.mobile.body_limit():
                raw = read_body(handler, size)
                if len(raw) == size and not handler._expired():
                    result = state.broker.mobile.call(json.loads(raw), handler.connection.context.mobile_tls_key)
    except Exception:
        result = DENIED
    handler._send(HTTPStatus.OK if result.get('ok') else HTTPStatus.FORBIDDEN,
                  json.dumps(result).encode(), content_type='application/json', headers={'Connection': 'close'})
    return True
