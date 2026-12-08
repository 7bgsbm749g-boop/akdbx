"""Private approval page for a cross-site additional URL (0.62.0).

An agent stages one exact HTTPS origin on another site for a login entry
(``add-url --cross-site``). This page shows the entry and that origin in plain
words. Decline takes one click. Approve also takes the master password: the
agent holds this page's link, so a click alone could come from the agent, and
the agent never knows the master password. As on the pairing page, a wrong
password counts toward the unlock link's three failed attempts; a block or a
new unlock link ends every approval page made before it.
"""
from __future__ import annotations

import hmac
import html
from http import HTTPStatus
from urllib.parse import urlsplit

from .portal import field

ROUTE = '/url'
MAX_BODY = 4096
TITLE = 'Approve another website'
WAIT = 'Saving the website. Please wait.'
UNCONFIRMED = 'The result is not confirmed. Ask the agent to search the entry before it tries again.'
LINK_ENDED = 'unlock link blocked or replaced; start again'
GONE = dict(
    saved='This website was already approved. You may close this page.',
    cancelled='This request was declined or cancelled. Nothing was changed.',
    stale='The vault changed after this page opened, so nothing was changed. Ask the agent for a new approval page.',
    failed='The change could not be confirmed. Ask the agent to search the entry before it tries again.',
    expired='This page has expired or is no longer valid. Ask the agent for a new approval page.')
BLOCKED = ('<p>Master-password attempts are blocked after three failures. Ask your agent for a new unlock '
           'link, then for a new approval page. If you did not make these attempts, tell your agent: '
           'someone else has the link.</p>')


ENDED = ('This page ended when the unlock link was blocked or replaced. Nothing was changed. '
         'Ask the agent for a new approval page.')


def not_confirmed(error: str) -> str:
    return f'The website was not approved ({error}). Ask the agent to search the entry before it tries again.'


def _result(reason: str, message: str, *, alert: bool) -> str:
    role = 'alert' if alert else 'status'
    return (f'<div id="save-result" data-save-result="{html.escape(reason, quote=True)}" role="{role}">'
            f'<p>{html.escape(message)}</p></div>')


def handle_cross_site_url(handler, state) -> bool:
    from .totp import https_origin
    from .unlock_keys import ChallengeChanged, held_keys_match, vault_seed
    from .hardware_key import HardwareKeyError
    from .web_unlock import (HARDWARE_CHANGED, KEY_FIELDS, NO_CHALLENGE, _page, _submit, body_limit, computer_name,
                             hardware_problem, is_multipart, keys_section, parse_unlock_body, unlock_credentials)
    from .writes import expiry_text
    if urlsplit(handler.path).path != ROUTE:
        return False
    broker = state.broker
    writes = broker.writes
    token = handler._token()

    def send(status, body, title=TITLE):
        handler._send(status, _page(title, body))

    def current():
        """The pending request of this token; call under the vault lock."""
        op = writes.by_token(token, 'url')
        if op is not None and op.link_generation != getattr(state, 'generation', 0):
            # A block or a new unlock link came after the agent staged it.
            op.state, op.error = 'failed', LINK_ENDED
            writes.notify_result(op)
            return None
        return op

    def end_old_pages():
        """After a block: fail every approval page of an older link generation; call under the vault lock."""
        for other in list(writes.operations.values()):
            if (other.kind == 'url' and other.state == 'pending'
                    and other.link_generation != getattr(state, 'generation', 0)):
                other.state, other.error = 'failed', LINK_ENDED
                writes.notify_result(other)

    def gone():
        reason, error = writes.page_state(token, 'url')
        if reason == 'failed' and error == LINK_ENDED:
            reason, message = 'expired', ENDED
        elif reason == 'failed' and error:
            message = not_confirmed(error)
        else:
            message = GONE[reason]
        send(HTTPStatus.NOT_FOUND, _result(reason, message, alert=reason != 'saved'),
             'Success' if reason == 'saved' else 'Not available')

    identity = handler._identity()
    if not identity or handler.command not in {'GET', 'POST'}:
        send(HTTPStatus.NOT_FOUND, '<p>Invalid approval request.</p>', 'Not found')
        return True
    with broker._vault_lock:
        op = current()
        if op is None:
            gone()
            return True
        staged = op
        facts = dict(op.values)
        origin = op.url[:-1]
        expires_at = op.expires_at

    def by_keys(vault=None):
        # An open vault with no master password: its key file or hardware key decides.
        held = getattr(vault if vault is not None else broker.vault, 'password', None)
        return not (isinstance(held, str) and held)

    def authorized():
        # Called under the link's lock just before the password check: the page
        # must still be pending, unexpired, of this link generation and unlocked.
        return (not broker.locked and broker.vault is not None and staged.state == 'pending'
                and staged.link_generation == state.generation and staged.expires > broker.clock())

    def ended():
        """Send why the page ended; fail a page that a block or new link ended."""
        with broker._vault_lock:
            current()
            gone()

    def form(error=''):
        action = ROUTE + '?token=' + html.escape(token, quote=True)
        message = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ''
        rows = ''.join(f'<dt>{label}</dt><dd>{html.escape(value)}</dd>' for label, value in (
            ('Entry', facts['title']), ('Username', facts['username']), ('Saved website', facts['url']),
            # Quoted, so no folder name can read as the top level.
            ('Group', f'\u201c{facts["group"]}\u201d' if facts['group'] else 'Top level (no folder)')))
        rows += f'<dt>New website</dt><dd><strong>{html.escape(origin)}</strong></dd>'
        stamp = expiry_text(expires_at) if expires_at is not None else ''
        expiry = (f'<p class="page-expiry" id="page-expiry">This page works until '
                  f'<time datetime="{stamp}" data-local-time>{stamp[11:16]} UTC</time>. '
                  'It stops sooner if the vault locks.</p>') if stamp else ''
        keys = keys_section(state, seed=vault_seed(broker.vault) or NO_CHALLENGE) if by_keys() else ''
        encoding = ' enctype="multipart/form-data"' if keys else ''
        common = (f'data-unlock-form data-wait-text="{WAIT}" data-unconfirmed-text="{UNCONFIRMED}" '
                  f'method="post" action="{action}" autocomplete="off"')
        return (f'{message}{expiry}<p>An agent asks to use one saved login on another website.</p><dl>{rows}</dl>'
                f'<p>If you approve, akdbx can fill this login on <strong>{html.escape(origin)}</strong> too, '
                'as it does on the saved website. Approve only if this website belongs to the same account. '
                'You can remove it later in KeePassXC (Additional URLs).</p>'
                f'<form {common}{encoding}><input type="hidden" name="decision" value="approve">'
                + field('Master password', 'password', autocomplete='current-password', autofocus=True,
                        required=not keys) + keys
                + _submit('Approve', 'Approving…') + '</form>'
                f'<form {common}><input type="hidden" name="decision" value="decline">'
                + _submit('Decline', 'Declining…') + '</form>'
                '<p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>')

    if state.blocked:
        send(HTTPStatus.FORBIDDEN, BLOCKED)
        return True
    if handler.command == 'GET':
        send(HTTPStatus.OK, form())
        return True
    try:
        sender = handler.headers.get('Origin')
        base = getattr(writes, 'public_base', None)
        if not isinstance(sender, str) or not isinstance(base, str) or https_origin(sender) != https_origin(base):
            raise ValueError
        length = int(handler.headers.get('Content-Length', '0'))
        if ((handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded'
                and not is_multipart(handler.headers))
                or not 0 < length <= body_limit(handler.headers, MAX_BODY)):
            raise ValueError
        raw = handler.rfile.read(length)
        if len(raw) != length:
            raise ValueError
        values = parse_unlock_body(handler.headers, raw)
        raw = b''
        decision = values.pop('decision', None)
        if decision == ['decline']:
            if values:
                raise ValueError
            password = keys = None
        elif decision == ['approve'] and set(values) <= {'password'} | KEY_FIELDS:
            password, keys = unlock_credentials(values, state.keyfile)
            if password is None and not by_keys():
                raise ValueError  # The open vault has a master password: it decides.
        else:
            raise ValueError
        values = None
    except Exception:
        send(HTTPStatus.BAD_REQUEST, '<p>Request rejected.</p>', 'Invalid request')
        return True
    if handler._expired():
        return True
    if decision == ['decline']:
        with broker._vault_lock:
            op = current()
            if op is None:
                gone()
                return True
            writes.decline_cross_site_url(op)
        send(HTTPStatus.OK, _result('cancelled', 'Declined. Nothing was changed. You may close this page.',
                                    alert=False), 'Declined')
        return True
    attempt = state.reserve_attempt(identity)
    if attempt is None:
        password = keys = None
        if state.blocked:
            send(HTTPStatus.FORBIDDEN, BLOCKED)
        else:
            send(HTTPStatus.TOO_MANY_REQUESTS, form('Another master-password attempt is in progress. Wait for its result.'))
        return True
    try:
        with state.unlock_lock:
            if handler._expired():
                return True
            # Not counted as an attempt: a block, a new link, a lock or the
            # expiry may have ended the page while its form was read.
            status = state.pairing_status(attempt, authorized)
            vault = broker.vault
            if status != 'ready' or vault is None:
                password = keys = None
                state.cancel_attempt(attempt)
                if status == 'blocked':
                    send(HTTPStatus.FORBIDDEN, BLOCKED)
                else:
                    ended()
                return True
            keys_used = keys is not None
            try:
                if by_keys(vault):
                    if keys is not None and keys.broker_key and hasattr(handler, 'server'):  # the key's touch
                        from .hardware_key import TOUCH_TIMEOUT
                        handler.server.extend_request(handler.request, TOUCH_TIMEOUT + 20)
                    ok = held_keys_match(vault, password, keys, state.keyfile)
                else:
                    held = getattr(vault, 'password', None)
                    ok = isinstance(held, str) and bool(held) and isinstance(password, str) and hmac.compare_digest(
                        password.encode('utf-8'), held.encode('utf-8'))
            except (ChallengeChanged, HardwareKeyError) as exc:
                # No response, or one for another challenge: not a failed attempt.
                state.cancel_attempt(attempt)
                send(HTTPStatus.CONFLICT, form(HARDWARE_CHANGED if isinstance(exc, ChallengeChanged)
                                               else hardware_problem(exc, computer_name())))
                return True
            except Exception:
                state.cancel_attempt(attempt)
                send(HTTPStatus.SERVICE_UNAVAILABLE, form('The keys could not be checked. Try again.'))
                return True
            finally:
                password = keys = None
            if not ok:
                if state.record_failure(attempt) or state.blocked:
                    # The block ends this page now, so a waiting agent hears at once.
                    with broker._vault_lock:
                        end_old_pages()
                    send(HTTPStatus.FORBIDDEN, BLOCKED)
                    return True
                send(HTTPStatus.UNAUTHORIZED, form(
                    'Check the master password, key file and hardware key.' if keys_used
                    else 'The master password is not correct.'))
                return True
        with broker._vault_lock:
            if handler._expired():
                return True
            op = current()
            if op is None:
                gone()
                return True
            result = broker.session.run(lambda: writes.approve_cross_site_url(op),
                                        lambda: dict(ok=False, error=None))
        if result['ok']:
            send(HTTPStatus.OK, _result('saved', f'Approved. akdbx can now fill this login on {origin}. '
                                                  'You may close this page.', alert=False), 'Success')
        elif result['error'] is None:
            send(HTTPStatus.NOT_FOUND, _result('expired', GONE['expired'], alert=True), 'Not available')
        else:
            send(HTTPStatus.CONFLICT, _result('failed', not_confirmed(result['error']), alert=True), 'Failure')
        return True
    finally:
        state.cancel_attempt(attempt)
