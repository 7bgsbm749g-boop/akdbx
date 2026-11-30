"""The passkey window: the person at the browser approves a page's WebAuthn call (fill extension 0.23.0).

Agents use passkey pins (``pin-passkey``, passkeys.py): one tab document, one
call, 60 seconds. This is the other way to approve the same thing, for a
person using the paired akdbx extension in their own browser, as with any
password manager that keeps passkeys:

* The extension wraps ``navigator.credentials`` in top-level HTTPS documents
  (webauthn.js and webauthn-page.js, loaded at document start). An armed agent pin always answers
  first. Without one, the call comes here, sealed with the extension's capture
  key, together with the browser's facts for the document.
* Options that akdbx cannot answer (an RP ID that only the browser can check,
  as with related origins; a short challenge; no ES256) and a registration
  that asks for a roaming security key go to the browser unchanged. That
  depends only on what the page sent, never on the vault.
* Otherwise the extension always opens its passkey window, whether or not the
  vault has something for the site: the page cannot learn the vault's
  contents from a window, its focus or its timing (WebAuthn's privacy rules).
* Sign-in (``get``): the vault entries whose KeePassXC passkey has this relying
  party ID (and is one the site allows) are listed; with none, the window says
  so. Registration (``create``): a login entry for this site that has no
  passkey yet, or a new entry; with private writes unavailable, the window
  says akdbx cannot save now. A credential the site excluded is checked only
  after the person chose akdbx (``InvalidStateError`` then, as an
  authenticator gives it after consent).
* The person chooses: an account or entry, "Use another device or security
  key" (the browser's own WebAuthn, unchanged), or Cancel
  (``NotAllowedError``). Nothing is signed or saved before that click; no
  agent command can make it.

The credential is the same as for a pin: ES256 for a new key, ``none``
attestation, counter 0, KeePassXC's attributes and the ``Passkey`` tag. A
registration from the window is saved at once, as KeePassXC does; the entry's
previous values stay in its history. The relying party ID check, the
client data from the browser's own origin, and sealing in both directions are
those of passkeys.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import secrets
import threading

from .passkeys import (CREDENTIAL_ID, DELIVERY, FLAG_BE, FLAG_BS, GENERATED_USER_ID, KPXC_USERNAME, MAX_REQUEST,
                       PRIVATE_KEY, PROTECTED, RELYING_PARTY, TAG, USER_HANDLE, USERNAME, B64URL, Refusal, assertion,
                       configured, parse_create, parse_get, pending, registration, stored, unb64url)

PROTOCOL = 1
EXTENSION_VERSION = (0, 23, 0)
# The page wrapper gives up after 90 seconds; the window ends before that.
REQUEST_TTL = 85
MAX_PENDING = 8
MAX_CANDIDATES = 16
NAMES = {'NotAllowedError', 'InvalidStateError', 'NotSupportedError', 'SecurityError', 'TypeError'}


def capabilities():
    return dict(passkey_window_protocol=PROTOCOL,
                extension_passkey_window_min_version='.'.join(map(str, EXTENSION_VERSION)))


@dataclass
class WindowRequest:
    id: str
    kind: str
    origin: str
    channel_id: str
    tab_id: int
    document_id: str
    parsed: dict
    expires: float
    rp_name: str = ''
    # Filled when the open window asks (details), never before: the page's focus change must not wait on the vault.
    # get: (label, entry uuid, credential id text); create: (label, entry uuid or None for a new entry, metadata or None)
    candidates: list | None = None
    event: threading.Event = field(default_factory=threading.Event)
    decision: tuple | None = None
    waiting: bool = False

    def summary(self, now):
        return dict(request_id=self.id, kind=self.kind, origin=self.origin, rp_id=self.parsed['rp_id'],
                    rp_name=self.rp_name, user_name=self.parsed.get('username', ''),
                    candidates=[dict(label, index=i) for i, (label, _, _) in enumerate(self.candidates or [])],
                    expires_in=max(0, int(self.expires - now)))


def _usable(entry):
    from .cards import is_card
    from .identities import is_identity
    from .secrets_capture import is_secret_record
    return not (is_card(entry) or is_identity(entry) or is_secret_record(entry))


def _recycle_bin_uuid(vault):
    try:
        group = vault.recyclebin_group
    except Exception:
        return None
    return group.uuid if group is not None and not group.is_root_group else None


def _entries(vault):
    """Live entries: not in the akdbx archive and not in the recycle bin."""
    from .versions import active_entries
    deleted = _recycle_bin_uuid(vault)
    for entry in active_entries(vault):
        group = getattr(entry, 'group', None)
        while deleted is not None and group is not None and group.uuid != deleted:
            group = getattr(group, 'parentgroup', None)
        if deleted is None or group is None:
            yield entry


def _label(entry):
    return dict(title=(entry.title or '')[:256], username=(entry.username or '')[:256])


class PasskeyWindow:
    """Requests that wait for the person's choice in the extension's passkey window."""

    def __init__(self, broker):
        self.broker = broker
        self._lock = threading.Lock()
        self.pending = {}

    def capabilities(self):
        return capabilities()

    def _finish(self, request, decision):
        """Called with the lock held."""
        if request.decision is not None:
            return False
        request.decision = decision
        request.event.set()
        return True

    def _prune(self):
        now = self.broker.clock()
        for key, request in list(self.pending.items()):
            if request.expires <= now and not request.waiting:
                self._finish(request, ('expired',))
                self.pending.pop(key, None)

    def clear(self):
        """At lock: every waiting request ends; nothing is signed or saved."""
        with self._lock:
            for request in self.pending.values():
                self._finish(request, ('locked',))
            self.pending.clear()

    # ----- offer (extension -> broker) ----------------------------------------
    def offer(self, channel, sealed):
        """A page's WebAuthn call with no agent pin. Returns the window summary, fallback or a refusal name."""
        from .extension_route import ExtensionError, _origin
        payload = channel.open(sealed, 'passkey-offer')
        facts = payload.get('facts') if isinstance(payload, dict) else None
        if (payload is None or set(payload) != {'value', 'facts'} or not isinstance(payload['value'], str)
                or len(payload['value']) > MAX_REQUEST or not isinstance(facts, dict)
                or set(facts) != {'tab_id', 'document_id', 'kind', 'url'} or type(facts['tab_id']) is not int
                or not isinstance(facts['document_id'], str) or not 0 < len(facts['document_id']) <= 128
                or facts['kind'] not in {'get', 'create'}):
            raise ExtensionError()
        try:
            origin = _origin(facts['url'])
            request = json.loads(payload['value'])
        except (ExtensionError, ValueError):
            return dict(ok=True, fallback=True)
        if (not isinstance(request, dict) or set(request) != {'kind', 'options'} or request['kind'] != facts['kind']
                or not isinstance(request['options'], dict)):
            return dict(ok=True, fallback=True)
        kind, options = facts['kind'], request['options']
        # What the page itself asked decides whether akdbx can answer at all; the vault never does, before
        # the person's click. Options akdbx cannot use (a related-origin RP ID, a short challenge, no
        # ES256) and a request for a roaming security key go to the browser, which applies its own rules.
        try:
            parsed = parse_get(options, origin) if kind == 'get' else parse_create(options, origin)
        except Refusal:
            return dict(ok=True, fallback=True)
        if kind == 'create' and parsed['attachment'] == 'cross-platform':
            return dict(ok=True, fallback=True)
        # From here the window opens whether or not the vault has something for this site, and the vault is read
        # only when the open window asks (details): the page cannot learn the vault's contents from the window,
        # its focus or its timing. An excluded credential is checked only after the click.
        rp = options.get('rp') if kind == 'create' and isinstance(options.get('rp'), dict) else {}
        rp_name = rp.get('name')[:256] if isinstance(rp.get('name'), str) else ''
        now = self.broker.clock()
        window = WindowRequest(secrets.token_hex(16), kind, origin, channel.id, facts['tab_id'], facts['document_id'],
                               parsed, now + REQUEST_TTL, rp_name=rp_name)
        with self._lock:
            self._prune()
            # One request per tab: a newer call replaces an older one.
            for other in [r for r in self.pending.values() if r.channel_id == channel.id and r.tab_id == window.tab_id]:
                self._finish(other, ('replaced',))
                self.pending.pop(other.id, None)
            if len(self.pending) >= MAX_PENDING:
                return dict(ok=True, fallback=True)
            self.pending[window.id] = window
        return dict(ok=True, request_id=window.id, sealed=channel.seal(
            dict(values=window.summary(now), facts=dict(request_id=window.id, tab_id=window.tab_id)),
            'passkey-offer:' + window.id))

    def details(self, channel, request_id):
        """What the open window shows: the candidates, read from the vault now, once per request."""
        from .extension_route import ExtensionError
        with self._lock:
            request = self.pending.get(request_id) if isinstance(request_id, str) else None
            if request is None or request.channel_id != channel.id:
                raise ExtensionError()
        if request.candidates is None:
            with self.broker._vault_lock:
                candidates = (self._get(request.parsed) if request.kind == 'get'
                              else self._create(request.parsed, request.origin, request.rp_name))
            with self._lock:
                if request.candidates is None:
                    request.candidates = candidates
        return dict(ok=True, sealed=channel.seal(dict(values=request.summary(self.broker.clock()),
                                                      facts=dict(request_id=request.id)),
                                                 'passkey-details:' + request.id))

    def _get(self, parsed):
        candidates = []
        for entry in _entries(self.broker.vault):
            found = stored(entry) if _usable(entry) else None
            if found is None or found.rp_id != parsed['rp_id']:
                continue
            try:
                credential = unb64url(found.credential_id)
            except ValueError:
                continue
            if parsed['allow'] and credential not in parsed['allow']:
                continue
            label = _label(entry)
            if found.username:
                label['username'] = found.username[:256]
            candidates.append((label, entry.uuid, found.credential_id))
            if len(candidates) >= MAX_CANDIDATES:
                break
        return candidates

    def _create(self, parsed, origin, rp_name):
        from .passkeys import PasskeyManager
        from .writes import WriteError, metadata
        try:
            self.broker.writes._require_available()
        except WriteError:
            return []  # The window says akdbx cannot save now and offers the browser.
        candidates = []
        for entry in _entries(self.broker.vault):
            if (_usable(entry) and not configured(entry) and not pending(entry)
                    and not any(_present(entry, key) for key in (CREDENTIAL_ID, PRIVATE_KEY, GENERATED_USER_ID))
                    and PasskeyManager._on_origin(entry, origin)):
                candidates.append((_label(entry), entry.uuid, metadata(entry)))
                if len(candidates) >= MAX_CANDIDATES - 1:
                    break
        title = (rp_name.strip() or parsed['rp_id'])[:256]
        candidates.append((dict(title=title, username=parsed['username'][:256], new=True), None, None))
        return candidates

    # ----- decision (window -> broker) ------------------------------------------
    def decide(self, channel, request_id, sealed):
        from .extension_route import ExtensionError
        if not isinstance(request_id, str):
            raise ExtensionError()
        payload = channel.open(sealed, 'passkey-decide:' + request_id)
        value = payload.get('value') if isinstance(payload, dict) else None
        if (not isinstance(value, dict) or payload.get('facts') != {'request_id': request_id}
                or set(value) - {'index'} != {'choice'} or value['choice'] not in {'use', 'cancel', 'fallback'}):
            raise ExtensionError()
        with self._lock:
            self._prune()
            request = self.pending.get(request_id)
            if request is None or request.channel_id != channel.id:
                return dict(ok=False, error='This request ended.')
            if value['choice'] == 'use':
                index = value.get('index')
                if type(index) is not int or not 0 <= index < len(request.candidates or []):
                    return dict(ok=False, error='invalid choice')
                decision = ('use', index)
            else:
                decision = (value['choice'],)
            if not self._finish(request, decision):
                return dict(ok=False, error='This request was already answered.')
            if decision == ('cancel',) and not request.waiting:
                # Cancelled before the extension waits on it (the page aborted during the offer, or the window
                # could not open): no wait follows, so it ends now and holds no pending place until it expires.
                # Any other early choice stays for the wait that follows.
                self.pending.pop(request.id, None)
        return dict(ok=True)

    # ----- the answer (broker -> page) -------------------------------------------
    def wait(self, channel, request_id):
        """Wait for the person's choice, then sign or save. The result is sealed to the extension."""
        from .extension_route import ExtensionError
        with self._lock:
            request = self.pending.get(request_id) if isinstance(request_id, str) else None
            if request is None or request.channel_id != channel.id or request.waiting:
                raise ExtensionError()
            request.waiting = True
        try:
            request.event.wait(max(0.0, request.expires - self.broker.clock()))
            with self._lock:
                if request.decision is None:
                    self._finish(request, ('expired',))
                decision = request.decision
            if decision[0] == 'fallback':
                return dict(ok=True, fallback=True)
            if decision[0] != 'use':
                return dict(ok=False, error='NotAllowedError')

            def complete():
                with self.broker._vault_lock:
                    return self._complete(request, decision[1])
            result = self.broker.session.run(complete, lambda: dict(ok=False, error='NotAllowedError'))
            if result.get('ok') is not True:
                return dict(ok=False, error=result.get('error') if result.get('error') in NAMES else 'NotAllowedError')
            facts = dict(request_id=request.id, tab_id=request.tab_id, document_id=request.document_id,
                         kind=request.kind)
            return dict(ok=True, sealed=channel.seal(dict(values=result['credential'], facts=facts),
                                                     'passkey-window:' + request.id))
        finally:
            with self._lock:
                self.pending.pop(request.id, None)

    def _complete(self, request, index):
        """{ok, credential}, or {ok: False, error: the DOMException name the page gets}."""
        try:
            credential = self._sign(request, index) if request.kind == 'get' else self._save(request, index)
            return dict(ok=True, credential=credential)
        except Refusal as exc:
            return dict(ok=False, error=exc.name)
        except Exception:
            return dict(ok=False, error='NotAllowedError')

    def _sign(self, request, index):
        _, uuid, credential_id = request.candidates[index]
        found = [e for e in _entries(self.broker.vault) if e.uuid == uuid]
        current = stored(found[0]) if len(found) == 1 else None
        if current is None or current.credential_id != credential_id or current.rp_id != request.parsed['rp_id']:
            raise Refusal('the passkey changed; try again')
        return assertion(current.rp_id, request.origin, request.parsed['challenge'], current.credential_id,
                         current.private_key_pem, current.user_handle if B64URL.fullmatch(current.user_handle) else '',
                         be=current.be, bs=current.bs)

    def _save(self, request, index):
        from .persistence import SaveError
        from .writes import WriteError, _append_entry, _entry_changed_at, group_for
        label, uuid, values = request.candidates[index]
        parsed, broker = request.parsed, self.broker
        broker.writes._require_available()
        # After the person chose akdbx, as an authenticator checks it: the vault already holds a credential
        # that the site excluded (the account has it), so this one is not made.
        for entry in _entries(broker.vault):
            found = stored(entry)
            if found is not None and found.rp_id == parsed['rp_id']:
                try:
                    excluded = unb64url(found.credential_id) in parsed['exclude']
                except ValueError:
                    excluded = False
                if excluded:
                    raise Refusal('the vault already holds a passkey that the site excluded', 'InvalidStateError')
        response, credential_id, pem = registration(parsed['rp_id'], request.origin, parsed['challenge'],
                                                    attachment=parsed['attachment'], cred_props=parsed['cred_props'])
        written = {USERNAME: parsed['username'], CREDENTIAL_ID: credential_id, PRIVATE_KEY: pem,
                   RELYING_PARTY: parsed['rp_id'], USER_HANDLE: parsed['user_handle'], FLAG_BE: '1', FLAG_BS: '1'}
        pem = None

        def write(target):
            for key in (GENERATED_USER_ID, KPXC_USERNAME):
                if _present(target, key):
                    target.delete_custom_property(key)
            for key, value in written.items():
                target.set_custom_property(key, value, protect=key in PROTECTED)
                target._element.find('./String[Key="' + key + '"]/Value').set(
                    'Protected', 'True' if key in PROTECTED else 'False')
            tags = list(target.tags or [])
            if TAG not in tags:
                target.tags = [*tags, TAG]

        def saved(target):
            return all((target.get_custom_property(key) or '') == value for key, value in written.items()) \
                and TAG in (target.tags or [])

        try:
            if uuid is None:
                created = {}

                def mutate(candidate):
                    entry = _append_entry(candidate, group_for(candidate, ''),
                                          dict(title=label['title'], username=parsed['username'], url=request.origin), '')
                    write(entry)
                    created['uuid'] = entry.uuid

                def verify(candidate):
                    found = [e for e in _entries(candidate) if e.uuid == created.get('uuid')]
                    if len(found) != 1 or not saved(found[0]):
                        raise WriteError('passkey save verification failed; vault update not confirmed')

                broker.vault = broker.vault._akdbx_store.commit(broker.vault, mutate, verify_candidate=verify)
                broker.writes.invalidate_revision()
            else:
                entries = [e for e in _entries(broker.vault) if e.uuid == uuid]
                if len(entries) != 1 or configured(entries[0]) or pending(entries[0]):
                    raise Refusal('the entry changed; try again')

                def mutate(target):
                    if configured(target) or pending(target):
                        raise WriteError('entry changed; search again')
                    changed_at = _entry_changed_at(target, broker.wall_clock)
                    target.save_history()
                    write(target)
                    target.mtime = changed_at

                def verify(target, password):
                    if not saved(target) or target.password != password:
                        raise WriteError('passkey save verification failed; vault update not confirmed')

                broker.totp_captures._commit(entries[0], values, mutate, verify)
        except (SaveError, WriteError) as exc:
            raise Refusal(str(exc)) from None
        finally:
            written = None
        return response


def _present(entry, key):
    element = getattr(entry, '_element', None)
    return element is not None and element.find('./String[Key="' + key + '"]') is not None


__all__ = ['PasskeyWindow', 'capabilities', 'PROTOCOL', 'EXTENSION_VERSION', 'DELIVERY']
