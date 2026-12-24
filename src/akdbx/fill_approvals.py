"""The fill budget, and passkey approvals for the fills above it.

Off until the user sets up an approval passkey (``akdbx approver enroll``: a private
page that needs the master password, then the passkey of a phone or a security
key). From then on, a fill of a vault secret (``ACTIONS``) runs without a question
when its entry was filled in the last 30 days, or when fewer than 3 new entries
were filled in the last 24 hours. Any other fill is refused with ``REFUSED`` until
the user approves its entry: ``akdbx approve --handle H`` makes a private page that
names the entries, and the user approves them with the passkey for the minutes that
the page names. The broker checks the passkey's signature over its own one-time
challenge, so a program that can only reach the broker's socket cannot approve.

The budget stops a misused socket from reading the whole vault one fill at a time.
It protects only when nothing else of the user's account can change akdbx: the
isolated level (docs/isolation.md). Its state (the passkey's public key, which
entries were filled and when) is in the broker's private state folder, beside the
quick-unlock records. Deliveries to a paired phone count as uses, but they are
never refused: each one already needs the user's biometric on the phone.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import re
import secrets
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

RECENT = 30 * 86400  # a fill of an entry filled within this time is not new
WINDOW = 86400
NEW_PER_WINDOW = 3
MAX_USED = 4000  # uses in all vaults together: one file holds every vault's record
MAX_APPROVERS = 4
LINK_LIFETIME = 600
DEFAULT_MINUTES = 60
MAX_MINUTES = 24 * 60
MAX_ENTRIES = 32
MAX_LABEL = 80
MAX_PENDING = 16
MAX_FAILURES = 3
MAX_LISTED = 32  # approvals in one status reply
# The fills of vault secrets: each names an entry handle.
ACTIONS = frozenset({'fill', 'fill-totp', 'fill-card', 'fill-identity', 'namecheap-domains', 'android-google-sign-in'})
CONTROL = frozenset({'approver-enroll', 'approver-remove', 'approver-status', 'approve'})
APPROVER_ROUTE = '/approver'
SETUP_ROUTE = '/approver/setup'
APPROVE_ROUTE = '/approve'
ERROR = ('fill budget reached: this entry was not filled in the last 30 days, and 3 new entries were filled in the '
         'last 24 hours. Run akdbx approve --handle with the same handle, give the user the private link to approve '
         'it with their passkey, then fill again')
REFUSED = {'ok': False, 'error': ERROR}
UNREADABLE = {'ok': False, 'error': 'the fill budget state cannot be read; nothing was filled'}
# The replies that refuse a fill before it starts.
REFUSALS = (REFUSED, UNREADABLE)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def unb64u(text, *, limit: int) -> bytes:
    if not isinstance(text, str) or not re.fullmatch('[A-Za-z0-9_-]*', text) or len(text) > limit * 4 // 3 + 4:
        raise ValueError('invalid encoding')
    data = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    if not data or len(data) > limit:
        raise ValueError('invalid encoding')
    return data


def capabilities():
    return {'fill_budget_protocol': 1}


def _rp_id(base):
    """The WebAuthn relying party of the broker's pages: its host name (an IP address cannot be one)."""
    host = urlsplit(base).hostname if isinstance(base, str) else None
    return host if host and not re.fullmatch(r'[0-9.]+|.*:.*', host) else None


def _record(data):
    """One vault's saved record, with anything malformed refused (ValueError)."""
    approvers, used, new = data.get('approvers', []), data.get('used', {}), data.get('new', [])
    if (not isinstance(approvers, list) or not isinstance(used, dict) or not isinstance(new, list)
            or not all(isinstance(item, dict) and isinstance(item.get('rp_id'), str)
                       and isinstance(item.get('credential'), str) and isinstance(item.get('public_key'), str)
                       and item.get('alg') in (-7, -8, -257) and type(item.get('count')) is int
                       for item in approvers)
            or not all(isinstance(k, str) and isinstance(v, (int, float)) for k, v in used.items())
            or not all(isinstance(t, (int, float)) for t in new)):
        raise ValueError('invalid fill approval state')
    return {'approvers': approvers, 'used': dict(used), 'new': list(new)}


def _state(data):
    """The saved state: one record for each vault file (quick_unlock.vault_id), as for the quick-unlock setups."""
    vaults = (data or {}).get('vaults', {})
    if not isinstance(vaults, dict) or not all(isinstance(k, str) and isinstance(v, dict) for k, v in vaults.items()):
        raise ValueError('invalid fill approval state')
    return {'v': 1, 'vaults': {key: _record(value) for key, value in vaults.items()}}


def _empty():
    return {'approvers': [], 'used': {}, 'new': []}


def _window(times, now):
    """The new-entry times of the last 24 hours. A time ahead of the clock (it was set back) still counts."""
    return [t for t in times if t > now - WINDOW]


def _use(state, record, key, now):
    """Record a fill of an entry. Above MAX_USED uses in all vaults, uses older than 30 days go first, then the oldest."""
    record['used'][key] = int(now)
    records = list(state['vaults'].values())
    if sum(len(item['used']) for item in records) <= MAX_USED:
        return
    for item in records:
        for old in [k for k, t in item['used'].items() if t <= now - RECENT]:
            item['used'].pop(old)
    excess = sum(len(item['used']) for item in records) - MAX_USED
    if excess > 0:
        for _, n, old in sorted((t, n, k) for n, item in enumerate(records) for k, t in item['used'].items())[:excess]:
            records[n]['used'].pop(old)


def describe(entry):
    """What the approval page shows of an entry, never a secret: (kind, title, group, account or card)."""
    from . import cards, identities
    group = '/'.join(name or '' for name in list(entry.path or [])[:-1])
    if cards.is_card(entry):
        try:
            data = cards.metadata(entry)
            detail = f"{data.get('brand') or 'card'} ending {data.get('last_four') or ''}"
        except Exception:
            detail = ''
        return 'Card', entry.title or '', group, detail
    if identities.is_identity(entry):
        return 'Identity', entry.title or '', group, ''
    return 'Login', entry.title or '', group, ' '.join(filter(None, (entry.username or '', entry.url or '')))


def verify_assertion(record, rp_id, origin, challenge_ok, client, authenticator, signature):
    """Check a passkey's signed answer for this page; return its sign count, or raise ValueError.

    ``challenge_ok`` takes the challenge text from the client data and says whether it
    is a live one-time challenge of this page (and ends it).
    """
    from cryptography.exceptions import InvalidSignature
    from .quick_unlock import _origin, _verify, public_key
    try:
        data = json.loads(client)
    except (ValueError, UnicodeDecodeError):
        raise ValueError('invalid client data') from None
    if (not isinstance(data, dict) or data.get('type') != 'webauthn.get' or not isinstance(data.get('origin'), str)
            or _origin(data['origin']) != _origin(origin) or data.get('crossOrigin') is True
            or not isinstance(data.get('challenge'), str) or len(authenticator) < 37
            or authenticator[:32] != hashlib.sha256(rp_id.encode('ascii')).digest()
            # User presence and user verification (the biometric or the PIN).
            or authenticator[32] & 0x05 != 0x05):
        raise ValueError('invalid assertion')
    if not challenge_ok(data['challenge']):
        raise ValueError('expired challenge')
    try:
        key = public_key(unb64u(record['public_key'], limit=4096), record['alg'])
        _verify(key, record['alg'], signature, authenticator + hashlib.sha256(client).digest())
    except InvalidSignature:
        raise ValueError('invalid signature') from None
    count = int.from_bytes(authenticator[33:37], 'big')
    if (count or record['count']) and count <= record['count']:
        raise ValueError('the passkey sign count went back: a copy of the passkey may exist')
    return count


# grant()'s answer for a token with no pending approval.
GONE_ERROR = 'this approval link was used or has expired'

class FillApprovals:
    """The fill budget of one broker, and the links and approvals that change it."""

    def __init__(self, broker, store, clock=time.time):
        self.broker, self.store, self.clock = broker, store, clock
        self.lock = threading.Lock()
        self.links = {}    # password page token -> (kind, expiry)
        self.setups = {}   # setup token -> (rp_id, expiry)
        self.pending = {}  # approval page token -> SimpleNamespace
        self.grants = []   # SimpleNamespace(entries, until, label)
        self.held_new = {}  # entry -> fills of it that run now and take a new-entry place
        # The broker's vault file (quick_unlock.vault_id); the unlock pages set it.
        self.vault = ''
        self._saved = None

    # State -----------------------------------------------------------------------------------------------------

    def _load(self):
        """The state (raise ValueError when it cannot be read); held in memory after the first read."""
        if self._saved is None:
            self._saved = _state(self.store.load_fill_approvals() if self.store is not None else None)
        return self._saved

    def _save(self, state, *, required=False):
        if self.store is None:
            if required:
                raise OSError('fill approvals need a private state folder')
            return
        try:
            self.store.save_fill_approvals(state)
        except OSError:
            # The state in memory still holds; a fill does not fail because a write did.
            if required:
                raise

    def _mine(self, state, *, create=False):
        """This vault's record; an empty one that is not saved when it has none."""
        if create:
            return state['vaults'].setdefault(self.vault, _empty())
        return state['vaults'].get(self.vault) or _empty()

    def _approvers(self, state, rp_id=None):
        return [item for item in self._mine(state)['approvers'] if rp_id is None or item['rp_id'] == rp_id]

    # The budget --------------------------------------------------------------------------------------------------

    def hold(self, action, entry):
        """(hold, None) when the fill may run, or (None, refusal). ``settle`` ends every hold."""
        if action not in ACTIONS or entry is None:
            return None, None
        with self.lock:
            try:
                mine = self._mine(self._load())
            except ValueError:
                return None, dict(UNREADABLE)
            if not mine['approvers']:
                return None, None
            now, key = self.clock(), entry.uuid.hex
            last = mine['used'].get(key)
            if last is not None and last > now - RECENT:
                kind = 'recent'
            elif any(grant.until > now and grant.entries.get(key) == describe(entry) for grant in self.grants):
                # An approval covers the entry as its page showed it, not the entry after a change.
                kind = 'approved'
            elif key in self.held_new or len(_window(mine['new'], now)) + len(self.held_new) < NEW_PER_WINDOW:
                # Fills that run now hold their places; another fill of the same entry shares its place.
                kind = 'new'
                self.held_new[key] = self.held_new.get(key, 0) + 1
            else:
                return None, dict(REFUSED)
            return SimpleNamespace(key=key, kind=kind), None

    def settle(self, hold, delivered):
        """Record a fill that delivered a secret, or may have. A fill that delivered nothing records nothing."""
        if hold is None:
            return
        with self.lock:
            mine = self._mine(self._saved) if self._saved is not None else _empty()
            now = self.clock()
            last = mine['used'].get(hold.key)
            # The first fill of a new entry that delivered takes its place for good.
            first = (delivered and bool(mine['approvers']) and hold.kind == 'new'
                     and (last is None or last <= now - RECENT))
            if hold.kind == 'new':
                # The held place ends with it: fills of the entry that still run now count as recent ones.
                left = 0 if first else self.held_new.get(hold.key, 0) - 1
                if left > 0:
                    self.held_new[hold.key] = left
                else:
                    self.held_new.pop(hold.key, None)
            if not delivered or not mine['approvers']:
                return
            if first:
                mine['new'] = _window(mine['new'], now) + [int(now)]
            _use(self._saved, mine, hold.key, now)
            self._save(self._saved)

    def note_use(self, entry):
        """A delivery to a paired phone: the entry counts as filled now."""
        with self.lock:
            try:
                mine = self._mine(self._load())
            except ValueError:
                return
            if mine['approvers']:
                _use(self._saved, mine, entry.uuid.hex, self.clock())
                self._save(self._saved)

    # Requests from the CLI -------------------------------------------------------------------------------------------

    def control(self, request):
        action = request['action']
        base = getattr(self.broker.writes, 'public_base', None)
        try:
            with self.lock:
                state = self._load()
        except ValueError:
            return dict(ok=False, error='the fill budget state cannot be read')
        if action == 'approver-status':
            return self._status(state)
        if not base or self.broker.unlock_blocked:
            return dict(ok=False, error='an unblocked broker HTTPS listener is required for fill approvals')
        if self.store is None or not self.store.fill_approvals_available():
            return dict(ok=False, error='fill approvals need the private state folder of a broker with an unlock link')
        rp_id = _rp_id(base)
        if action in ('approver-enroll', 'approver-remove'):
            if set(request) != {'action'}:
                return dict(ok=False, error='invalid approver request')
            if action == 'approver-enroll' and rp_id is None:
                return dict(ok=False, error='a passkey needs a broker address with a host name, not an IP address')
            if action == 'approver-remove' and not self._mine(state)['approvers']:
                return dict(ok=False, error='no approval passkey is set up')
            if action == 'approver-enroll' and len(self._mine(state)['approvers']) >= MAX_APPROVERS:
                return dict(ok=False, error=f'at most {MAX_APPROVERS} approval passkeys; remove them first')
            token = secrets.token_urlsafe(32)
            with self.lock:
                now = self.clock()
                self.links = {k: v for k, v in self.links.items() if v[1] > now}
                if len(self.links) >= MAX_PENDING:
                    return dict(ok=False, error='too many open approver links')
                self.links[token] = (action.split('-')[1], now + LINK_LIFETIME)
            return dict(ok=True, private_url=base + APPROVER_ROUTE + '?token=' + token)
        return self._approve_request(request, state, base, rp_id)

    def _status(self, state):
        now = self.clock()
        with self.lock:
            grants = [g for g in self.grants if g.until > now]
        rp_id = _rp_id(getattr(self.broker.writes, 'public_base', None))
        mine = self._mine(state)
        return dict(ok=True, enrolled=bool(mine['approvers']), approvers=len(mine['approvers']),
                    approvers_here=len(self._approvers(state, rp_id)) if rp_id else 0,
                    recent_days=RECENT // 86400, new_per_day=NEW_PER_WINDOW,
                    new_today=len(_window(mine['new'], now)),
                    approvals_total=len(grants),
                    approvals=[dict(label=g.label, entries=len(g.entries), minutes_left=math.ceil((g.until - now) / 60))
                               for g in grants[-MAX_LISTED:]])

    def _approve_request(self, request, state, base, rp_id):
        handles, minutes, label = request.get('handles'), request.get('minutes', DEFAULT_MINUTES), request.get('label', '')
        if (set(request) - {'action', 'handles', 'minutes', 'label'} or not isinstance(handles, list)
                or not 1 <= len(handles) <= MAX_ENTRIES or type(minutes) is not int or not 1 <= minutes <= MAX_MINUTES
                or not isinstance(label, str) or len(label) > MAX_LABEL):
            return dict(ok=False, error=f'name 1 to {MAX_ENTRIES} handles, 1 to {MAX_MINUTES} minutes and a label of at '
                                        f'most {MAX_LABEL} characters')
        if not self._mine(state)['approvers']:
            return dict(ok=False, error='no approval passkey is set up: fills have no budget')
        if rp_id is None or not self._approvers(state, rp_id):
            return dict(ok=False, error='no approval passkey is set up for this broker address; run akdbx approver '
                                        'enroll again')
        entries = {}
        for handle in handles:
            entry = self.broker._peek(handle)
            if entry is None:
                return dict(ok=False, error='unknown or expired handle; search again')
            entries[entry.uuid.hex] = describe(entry)
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = self.clock()
            self.pending = {k: p for k, p in self.pending.items() if p.until > now}
            if len(self.pending) >= MAX_PENDING:
                return dict(ok=False, error='too many open approval links')
            self.pending[token] = SimpleNamespace(entries=entries, minutes=minutes, label=label, until=now + LINK_LIFETIME,
                                                  challenges={}, failures=0)
        return dict(ok=True, private_url=base + APPROVE_ROUTE + '?token=' + token, entries=len(entries),
                    minutes=minutes)

    # The master-password page (extension_web.handle_pairing) ---------------------------------------------------------

    def pairing_code(self, token):
        """What the page asks the user to confirm, or None for a link that is not live."""
        with self.lock:
            item = self.links.get(token) if isinstance(token, str) else None
            if item is None or item[1] <= self.clock():
                return None
            return ('set up the passkey that approves fills of entries that were not filled recently'
                    if item[0] == 'enroll' else
                    'remove every approval passkey: fills then have no budget')

    def approve(self, token):
        """After the master password: a page with the setup button, or the removal."""
        with self.lock:
            item = self.links.pop(token, None)
            if item is None or item[1] <= self.clock():
                return False
            if item[0] == 'remove':
                try:
                    state = copy.deepcopy(self._load())
                except ValueError:
                    state = _state(None)  # a damaged file is replaced
                state['vaults'].pop(self.vault, None)
                try:
                    self._save(state, required=True)
                except OSError:
                    return 'the change could not be saved'
                self._saved = state
                self.grants.clear()
                self.pending.clear()
                return SimpleNamespace(title='Approval passkey removed', body=(
                    '<p>Every approval passkey is removed. Fills have no budget now. Set one up again with '
                    '<code>akdbx approver enroll</code>.</p>'))
            rp_id = _rp_id(getattr(self.broker.writes, 'public_base', None))
            if rp_id is None:
                return 'a passkey needs a broker address with a host name'
            setup = secrets.token_urlsafe(32)
            self.setups = {k: v for k, v in self.setups.items() if v[1] > self.clock()}
            self.setups[setup] = (rp_id, self.clock() + LINK_LIFETIME)
        import html
        return SimpleNamespace(title='Set up the approval passkey', body=(
            '<p>Use the passkey of your phone or a security key. Do not save it in akdbx or in this vault: '
            'a passkey that the broker holds cannot approve its own fills.</p>'
            f'<p><button type="button" data-approver-setup data-action="{SETUP_ROUTE}" '
            f'data-token="{html.escape(setup, quote=True)}" data-rp="{html.escape(rp_id, quote=True)}">'
            'Create the approval passkey</button></p>'
            '<p id="approval-status" class="portal-status" role="status" aria-live="polite"></p>'))

    def revoke_pairings(self, *, all_devices=False):
        with self.lock:
            self.links.clear()
            self.setups.clear()

    def issued(self, route, token):
        """Whether ``token`` is a live link of this page route (page_results)."""
        with self.lock:
            now = self.clock()
            if route == APPROVER_ROUTE:
                item = self.links.get(token)
            elif route == SETUP_ROUTE:
                item = self.setups.get(token)
            else:
                pending = self.pending.get(token)
                item = (None, pending.until) if pending is not None else None
            return item is not None and item[1] > now

    def take_setup(self, token, rp_id):
        with self.lock:
            item = self.setups.pop(token, None) if isinstance(token, str) else None
        return item is not None and item[0] == rp_id and item[1] > self.clock()

    def enroll(self, rp_id, credential, public_der, alg, vault_credentials):
        """Save a new approval passkey. Refuse one that the vault holds: the broker could sign with it."""
        from .quick_unlock import public_key
        public_key(public_der, alg)  # ValueError for a key that does not match its algorithm
        if credential in vault_credentials:
            raise ValueError('this passkey is saved in the vault, so the broker could approve its own fills; '
                             'use the passkey of your phone or a security key')
        with self.lock:
            state = copy.deepcopy(self._load())
            mine = self._mine(state, create=True)
            if len(mine['approvers']) >= MAX_APPROVERS:
                raise ValueError(f'at most {MAX_APPROVERS} approval passkeys')
            mine['approvers'] = [item for item in mine['approvers']
                                 if (item['rp_id'], item['credential']) != (rp_id, b64u(credential))]
            mine['approvers'].append(dict(rp_id=rp_id, credential=b64u(credential), public_key=b64u(public_der),
                                          alg=alg, count=0, added=int(self.clock())))
            self._save(state, required=True)
            self._saved = state

    # The approval page (fill_approvals_web) -----------------------------------------------------------------------

    def page(self, token, rp_id):
        """The pending approval with a new one-time challenge, or None."""
        with self.lock:
            item = self.pending.get(token) if isinstance(token, str) else None
            now = self.clock()
            if item is None or item.until <= now:
                return None
            item.challenges = {k: t for k, t in item.challenges.items() if t > now}
            if len(item.challenges) >= 8:
                item.challenges.pop(next(iter(item.challenges)))
            challenge = b64u(secrets.token_bytes(32))
            item.challenges[challenge] = now + LINK_LIFETIME
            credentials = [a['credential'] for a in self._approvers(self._load(), rp_id)]
            return SimpleNamespace(entries=list(item.entries.values()), minutes=item.minutes, label=item.label,
                                   challenge=challenge, credentials=credentials)

    def grant(self, token, rp_id, origin, credential, client, authenticator, signature):
        """Check the passkey's answer and start the approval. Return an error text, or None."""
        with self.lock:
            item = self.pending.get(token) if isinstance(token, str) else None
            now = self.clock()
            if item is None or item.until <= now:
                return GONE_ERROR
            state = self._load()
            record = next((a for a in self._approvers(state, rp_id) if a['credential'] == b64u(credential)), None)

            def live(challenge):
                return item.challenges.pop(challenge, 0) > now

            try:
                if record is None:
                    raise ValueError('not an approval passkey of this broker')
                count = verify_assertion(record, rp_id, origin, live, client, authenticator, signature)
            except ValueError:
                item.failures += 1
                if item.failures >= MAX_FAILURES:
                    self.pending.pop(token, None)
                return 'the passkey answer is not valid for this approval'
            record['count'] = count
            self.pending.pop(token, None)
            # Each approval needs the user's passkey, so the user bounds their number.
            self.grants = [g for g in self.grants if g.until > now]
            self.grants.append(SimpleNamespace(entries=dict(item.entries), until=now + item.minutes * 60,
                                               label=item.label))
            self._save(state)
            return None
