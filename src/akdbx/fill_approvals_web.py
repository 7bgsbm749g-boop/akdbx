"""The two passkey pages of fill approvals (fill_approvals).

``/approver/setup`` saves the approval passkey that the page creates after the master
password page (``/approver``, extension_web.handle_pairing). ``/approve`` names the
entries of one approval, and the passkey's signature over the page's one-time
challenge approves them. The pages' script posts both forms (portal.SCRIPT).
"""
from __future__ import annotations

import html
import json
from http import HTTPStatus
from urllib.parse import parse_qs, urlsplit

from .fill_approvals import APPROVE_ROUTE, GONE_ERROR, SETUP_ROUTE, unb64u

MAX_BODY = 12 * 1024
FIELDS = {SETUP_ROUTE: {'token', 'credential', 'public_key', 'alg'},
          APPROVE_ROUTE: {'token', 'credential', 'client', 'auth', 'signature'}}
TITLE = {SETUP_ROUTE: 'Set up the approval passkey', APPROVE_ROUTE: 'Approve fills'}
STATUS = '<p id="approval-status" class="portal-status" role="status" aria-live="polite"></p>'


def handle_fill_approvals(handler, state):
    from .passkeys import stored, unb64url
    from .quick_unlock import MAX_CREDENTIAL_ID
    from .totp import https_origin
    from .versions import live_entries
    from .web_unlock import _page, parse_form, read_body
    route = urlsplit(handler.path).path
    if route not in FIELDS:
        return False
    broker = state.broker
    approvals = broker.fill_approvals
    rp_id, origin = state.rp_id, state.origin

    def send(status, body, named=False):
        # ``named``: a valid link opened the page, so it names the broker.
        handler._send(status, _page(TITLE[route], body, named=named))

    token = handler._token()
    if not handler._identity() or handler.command not in ({'GET', 'POST'} if route == APPROVE_ROUTE else {'POST'}):
        send(HTTPStatus.NOT_FOUND, '<p>Not found.</p>')
        return True
    if handler.command == 'GET':
        page = approvals.page(token, rp_id) if rp_id else None
        if page is None:
            send(HTTPStatus.NOT_FOUND, '<p>This approval link was used or has expired. Ask the agent for a new one.</p>')
            return True
        if not page.credentials:
            send(HTTPStatus.CONFLICT, '<p>No approval passkey is set up for this address. Set one up with '
                                      '<code>akdbx approver enroll</code>.</p>', named=True)
            return True
        rows = ''.join(f'<li style="white-space: pre-wrap">{kind} <strong>{html.escape(title)}</strong>'
                       + (f', group <code>{html.escape(group)}</code>' if group else '')
                       + (f', {html.escape(detail)}' if detail else '') + '</li>'
                       for kind, title, group, detail in page.entries)
        label = f' for the task <strong>{html.escape(page.label)}</strong>' if page.label else ''
        send(HTTPStatus.OK, named=True, body=(
            f'<p>An agent asks for your approval to fill these entries{label}. The approval lasts {page.minutes} '
            'minutes. Approve only a task that you asked for.</p>'
            f'<ul>{rows}</ul>'
            f'<p><button type="button" data-fill-approve data-action="{APPROVE_ROUTE}" '
            f'data-token="{html.escape(token, quote=True)}" data-rp="{html.escape(rp_id, quote=True)}" '
            f'data-challenge="{page.challenge}" '
            f'data-credentials="{html.escape(json.dumps(page.credentials), quote=True)}">'
            'Approve with your passkey</button></p>' + STATUS))
        return True
    try:
        request_origin = handler.headers.get('Origin')
        if (not isinstance(request_origin, str) or not origin
                or https_origin(request_origin) != https_origin(origin)):
            raise ValueError
        length = int(handler.headers.get('Content-Length', '0'))
        if (handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded'
                or not 0 < length <= MAX_BODY):
            raise ValueError
        raw = read_body(handler, length)
        if len(raw) != length:
            raise ValueError
        values = parse_form(raw)
        if set(values) != FIELDS[route] or any(len(item) != 1 for item in values.values()):
            raise ValueError
        values = {key: item[0] for key, item in values.items()}
        # The page script names the token in the address too (page_results); it must be the form's token.
        if parse_qs(urlsplit(handler.path).query, keep_blank_values=True) != {'token': [values['token']]}:
            raise ValueError
        credential = unb64u(values['credential'], limit=MAX_CREDENTIAL_ID)
        if route == APPROVE_ROUTE:
            # Decoded before the token check, so a malformed answer gets the unnamed rejection page.
            answer = (unb64u(values['client'], limit=4096), unb64u(values['auth'], limit=4096),
                      unb64u(values['signature'], limit=1024))
    except Exception:
        send(HTTPStatus.BAD_REQUEST, '<p>The request was rejected.</p>')
        return True
    if rp_id is None:
        send(HTTPStatus.CONFLICT, '<p>A passkey needs a broker address with a host name.</p>')
        return True
    if route == APPROVE_ROUTE:
        try:
            error = approvals.grant(token, rp_id, origin, credential, *answer)
        except ValueError:
            error = 'the passkey answer is not valid for this approval'
        if error:
            # A pending approval's page keeps the broker's name after a refused answer.
            send(HTTPStatus.CONFLICT, f'<p>Not approved: {html.escape(error)}.</p>', named=error != GONE_ERROR)
        else:
            send(HTTPStatus.OK, '<p>Approved. The agent can fill these entries now. You may close this page.</p>',
                 named=True)
        return True
    # The setup checks the open vault's passkeys: the vault must stay open until it ends.
    with state.unlock_lock:
        vault = broker.vault
        if vault is None or broker.locked:
            send(HTTPStatus.CONFLICT, '<p>The vault is locked. Run <code>akdbx approver enroll</code> again.</p>')
            return True
        if not approvals.take_setup(token, rp_id):
            send(HTTPStatus.FORBIDDEN, '<p>This setup link was used or has expired. Run <code>akdbx approver enroll'
                                       '</code> again.</p>')
            return True
        try:
            held = set()
            for entry in live_entries(vault):
                found = stored(entry)
                if found is not None:
                    try:
                        held.add(unb64url(found.credential_id))
                    except ValueError:
                        pass
            alg = int(values['alg']) if values['alg'] in ('-7', '-8', '-257') else 0
            approvals.enroll(rp_id, credential, unb64u(values['public_key'], limit=4096), alg, held)
        except ValueError as exc:
            send(HTTPStatus.CONFLICT, f'<p>Not set up: {html.escape(str(exc))}. Run <code>akdbx approver enroll</code> '
                                      'again.</p>', named=True)
            return True
        except OSError:
            send(HTTPStatus.SERVICE_UNAVAILABLE, '<p>The approval passkey could not be saved. Run <code>akdbx '
                                                 'approver enroll</code> again.</p>', named=True)
            return True
    send(HTTPStatus.OK, '<p>Approval passkey set up. From now on, a fill of an entry that was not filled in the last '
                        '30 days needs your approval, after 3 new entries in a day.</p>', named=True)
    return True
