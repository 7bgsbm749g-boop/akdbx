"""Private HTTPS page that pairs a browser extension key with the broker.

The extension shows a code; this page shows the same code and asks for the
master password. A locked broker unlocks with the same entry. The password is
checked against the one the broker holds and is never stored or returned.
Failed attempts count toward the current unlock link's total of three: when
that link is blocked, this page refuses master-password attempts too, and a
block or a new link invalidates every pairing link issued before it. Only a
wrong password counts; a malformed form or a vault store error does not.
"""
from __future__ import annotations

import hmac
import html
from http import HTTPStatus
from urllib.parse import urlsplit

from .portal import field

ROUTE = '/extension/pair'
MAX_BODY = 4096
FORM_TITLE = 'Pair the browser extension'
SUCCESS_TITLE = 'Successfully paired'
# Status lines while the shared script posts the form (the unlock page has its own).
WAIT = 'Pairing the extension. Please wait.'
UNCONFIRMED = 'Pairing result not confirmed. Open the pairing page again from the akdbx extension.'


def handle_pairing(handler, state):
    from .broker import is_wrong_credentials
    from .totp import https_origin
    from .unlock_keys import ChallengeChanged
    from .hardware_key import TOUCH_TIMEOUT, HardwareKeyError
    from .web_unlock import (HARDWARE_CHANGED, KEY_FIELDS, OPEN_FAILED, _page, _submit, body_limit, browsing_first, read_body,
                             call_opener, display_name, hardware_problem, is_multipart, keys_section,
                             parse_unlock_body, unlock_credentials)
    from .fill_approvals import APPROVER_ROUTE
    from .mobile import PAIR, SHORT as SHORT_CODE
    route = urlsplit(handler.path).path
    mobile, approver = route == PAIR, route == APPROVER_ROUTE
    if route not in {ROUTE, PAIR, APPROVER_ROUTE}:
        return False
    broker = state.broker
    # The page of the fill approval passkey asks for the master password the same way.
    hub = broker.mobile if mobile else broker.fill_approvals if approver else broker.extension

    def send(status, body, title=FORM_TITLE):
        if mobile and status == HTTPStatus.NOT_FOUND:
            body = ('<p>This Android link has expired or is invalid. Use <code>akdbx android pair</code> '
                    'with the code on the device for a new ten-minute link.</p>')
        if mobile and title == FORM_TITLE:
            title = 'Pair an Android device'
        if approver and status == HTTPStatus.NOT_FOUND:
            body = ('<p>This link has expired or is invalid. Run <code>akdbx approver enroll</code> (or '
                    '<code>remove</code>) again for a new ten-minute link.</p>')
        if approver and title == FORM_TITLE:
            title = 'Fill approval passkey'
        # Only a page of a valid pairing link names the broker.
        handler._send(status, _page(title, body, named=code is not None and status != HTTPStatus.NOT_FOUND))

    identity = handler._identity()
    token = handler._token()
    code = hub.pairing_code(token)
    if not identity or code is None or handler.command not in {'GET', 'POST'}:
        send(HTTPStatus.NOT_FOUND, '<p>This pairing link is not valid any more. A link expires after one hour '
                                   'or when the broker restarts, the unlock link is blocked or a new unlock link is made.</p><p>Click the akdbx extension button again, then '
                                   'choose <strong>Open the pairing page</strong> for a new link.</p>')
        return True

    def by_keys():
        # A locked broker opens the vault file; so does an open vault with no
        # master password, to check the keys the page brings. Otherwise the
        # held master password decides.
        held = getattr(broker.vault, 'password', None)
        return broker.locked or not (isinstance(held, str) and held)

    def held_seed():
        # The challenge of the vault in memory, which the pairing check uses; not the file's.
        from .unlock_keys import vault_seed
        from .web_unlock import NO_CHALLENGE
        return vault_seed(broker.vault) or NO_CHALLENGE

    def form(error='', keys_open=False, browsing_key=False):
        action = route + '?token=' + html.escape(token, quote=True)
        message = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ''
        unlock = '<p>The vault is locked: this also unlocks it.</p>' if broker.locked else ''
        keys = keys_section(state, open_section=keys_open, browsing_key=browsing_key,
                            seed=None if broker.locked else held_seed()) if by_keys() else ''
        encoding = ' enctype="multipart/form-data"' if keys else ''
        # The unlock page's form and button: the shared script posts it, shows the busy
        # state and then replaces the sheet with the result page (success or error).
        if approver:
            return (f'{message}<p>Continue only if you asked to {html.escape(code)}.</p>{unlock}'
                    '<form data-unlock-form data-wait-text="Checking the master password…" '
                    'data-unconfirmed-text="Not confirmed. Run the akdbx approver command again." '
                    f'method="post" action="{action}"{encoding} autocomplete="off">'
                    + field('Master password', 'password', autocomplete='current-password', autofocus=True) + keys +
                    '<label><input type="checkbox" name="confirmed" value="yes" required>'
                    'I asked for this change</label>' + _submit('Continue', 'Checking…') +
                    '</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>')
        if mobile:
            shown, rights, scope = hub.pairing_view(token) or (code, [], [])

            def items(values):
                return ''.join(f'<li>{html.escape(value)}</li>' for value in values)
            size = '' if SHORT_CODE.fullmatch(shown) else ' is-long'
            return (f'{message}<p>Pair only your own phone with the official AKDBX app. Check that AKDBX on the '
                    'phone shows this code:</p>'
                    f'<p class="pairing-code{size}">{html.escape(shown)}</p>'
                    f'<p class="permission-heading">This phone can</p><ul class="permission-list">{items(rights)}</ul>'
                    f'<p class="permission-heading">On</p><ul class="permission-list">{items(scope)}</ul>{unlock}'
                    '<form data-unlock-form data-wait-text="Pairing Android…" '
                    'data-unconfirmed-text="Check the pairing in AKDBX on your phone." '
                    f'method="post" action="{action}"{encoding} autocomplete="off">'
                    + field('Master password', 'password', autocomplete='current-password', autofocus=True) + keys +
                    '<label><input type="checkbox" name="confirmed" value="yes" required>'
                    'My phone shows this code and I approve these permissions</label>'
                    + _submit('Pair Android', 'Pairing Android…') +
                    '</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>')
        return (f'{message}<p>A browser extension wants to fill from your vault. Continue only if the akdbx '
                f'extension popup on this computer shows this code:</p><p class="pairing-code">{html.escape(code)}</p>'
                f'{unlock}<form data-unlock-form data-wait-text="{WAIT}" data-unconfirmed-text="{UNCONFIRMED}" '
                f'method="post" action="{action}"{encoding} autocomplete="off">'
                + field('Master password', 'password', autocomplete='current-password', autofocus=True) + keys +
                '<label><input type="checkbox" name="confirmed" value="yes" required>'
                'The extension shows this code</label>' + _submit('Pair the extension', 'Pairing the extension\u2026') +
                '</form><p id="unlock-status" class="portal-status unlock-status" role="status" aria-live="polite"></p>')

    blocked = ('<p>Master-password attempts are blocked after three failures. Ask your agent for a new '
               'unlock link, then open the pairing page again. If you did not make these attempts, tell your '
               'agent: someone else has the link.</p>')
    if state.blocked:
        send(HTTPStatus.FORBIDDEN, blocked)
        return True
    if handler.command == 'GET':
        send(HTTPStatus.OK, form())
        return True
    try:
        origin = handler.headers.get('Origin')
        base = getattr(broker.writes, 'public_base', None)
        if not isinstance(origin, str) or not isinstance(base, str) or https_origin(origin) != https_origin(base):
            raise ValueError
        length = int(handler.headers.get('Content-Length', '0'))
        if ((handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded'
                and not is_multipart(handler.headers))
                or not 0 < length <= body_limit(handler.headers, MAX_BODY)):
            raise ValueError
        raw = read_body(handler, length)
        if len(raw) != length:
            raise ValueError
        values = parse_unlock_body(handler.headers, raw)
        raw = b''
        if not {'password', 'confirmed'} <= set(values) <= {'password', 'confirmed'} | KEY_FIELDS \
                or values.pop('confirmed') != ['yes']:
            raise ValueError
        password, keys = unlock_credentials(values, state.keyfile)
        values = None
        if password is None and not by_keys():
            raise ValueError  # The open vault has a master password: it decides.
    except Exception:
        send(HTTPStatus.BAD_REQUEST, '<p>Request rejected.</p>')
        return True
    if handler._expired():
        return True
    attempt = state.reserve_attempt(identity)
    if attempt is None:
        if state.blocked:
            send(HTTPStatus.FORBIDDEN, blocked)
        else:
            send(HTTPStatus.TOO_MANY_REQUESTS, form('Another master-password attempt is in progress. Wait for its result.'))
        return True
    try:
        with state.unlock_lock:
            if handler._expired():
                return True
            # Recheck the pairing link and the block just before the password
            # check: either may have changed while this attempt waited.
            status = state.pairing_status(attempt, lambda: hub.pairing_code(token) is not None)
            if status != 'ready':
                password = ''
                if status == 'blocked':
                    send(HTTPStatus.FORBIDDEN, blocked)
                else:
                    send(HTTPStatus.NOT_FOUND, '<p>This pairing link is not valid any more. Click the akdbx '
                                               'extension button again for a new link.</p>')
                return True
            ok = False
            keys_used = keys is not None
            # After a try with this computer's key, that route stays selected.
            from_browser = keys is not None and bool(keys.responses)
            checked, was_locked = by_keys(), broker.locked
            if checked:
                if keys is not None and keys.broker_key and hasattr(handler, 'server'):  # the key's touch
                    handler.server.extend_request(handler.request, TOUCH_TIMEOUT + 20)
                try:
                    if was_locked:
                        vault = call_opener(state, password, keys)
                    else:
                        # The open vault stays as it is: its own password and key material decide,
                        # with no read of the vault file, so a file another app changed cannot.
                        from .unlock_keys import held_keys_match
                        ok = held_keys_match(broker.vault, password, keys, state.keyfile)
                except Exception as exc:
                    browsing = browsing_first(keys, exc) or from_browser
                    password = keys = None
                    if isinstance(exc, (ChallengeChanged, HardwareKeyError)):
                        # No response, or one for another challenge: not a failed attempt.
                        state.cancel_attempt(attempt)
                        send(HTTPStatus.CONFLICT, form(HARDWARE_CHANGED if isinstance(exc, ChallengeChanged)
                                                       else hardware_problem(exc, display_name()), keys_open=True,
                                                       browsing_key=browsing))
                        return True
                    if not is_wrong_credentials(exc):
                        # A store or I/O error is not a failed attempt.
                        state.cancel_attempt(attempt)
                        send(HTTPStatus.SERVICE_UNAVAILABLE, form(OPEN_FAILED))
                        return True
                else:
                    if was_locked:
                        ok = broker.unlock(vault) or not broker.locked
                if ok and was_locked:
                    state.record_success(attempt)
            else:
                # Keys from a page that was opened while the vault was locked
                # are not checked: the held master password decides.
                held = getattr(broker.vault, 'password', None)
                ok = isinstance(held, str) and bool(held) and isinstance(password, str) and hmac.compare_digest(
                    password.encode('utf-8'), held.encode('utf-8'))
            browsing = from_browser
            password = keys = None
            if not ok:
                if state.record_failure(attempt) or state.blocked:
                    send(HTTPStatus.FORBIDDEN, blocked)
                    return True
                send(HTTPStatus.UNAUTHORIZED, form(
                    'Could not unlock the vault. Check the master password, key file and hardware '
                    'key.' if keys_used and checked else 'The master password is not correct.',
                    keys_open=keys_used and checked, browsing_key=browsing))
                return True
        approved = hub.approve(token)
        if isinstance(approved, str):
            again = 'Run the akdbx approver command again.' if approver else 'Pair the phone again.'
            send(HTTPStatus.CONFLICT, f'<p>Not approved: {html.escape(approved)}. {again}</p>')
            return True
        if not approved:
            send(HTTPStatus.NOT_FOUND, '<p>This pairing request expired. Open akdbx in the browser again.</p>')
            return True
        if approver:
            send(HTTPStatus.OK, approved.body, approved.title)
            return True
        if mobile:
            send(HTTPStatus.OK, '<p>Approved. Select Check approval on the phone to finish the pairing. It lasts '
                                'until the vault locks or the broker restarts.</p>', 'Android approval granted')
            return True
        send(HTTPStatus.OK, '<p>The extension stays paired until the browser or the broker restarts. '
                            'You may close this page.</p>', SUCCESS_TITLE)
        return True
    finally:
        state.cancel_attempt(attempt)
