"""Private approval pages: the one place where the user widens trust (0.62.0, 0.64.0).

An agent stages a request; this page shows exactly what would widen, in plain
words. Decline takes one click. Approve also requires vault credentials: the
agent holds this page's link, so a click alone could come from the agent, and
the agent never knows the master password. As on the pairing page, a wrong
password counts toward the unlock link's three failed attempts; a block or a
new unlock link ends every approval page made before it.

Kinds (route, what the approval writes):

* ``/url``: a sign-in origin on another site for one login (a ``KP2A_URL*`` field);
* ``/processor``: a payment processor origin on the user's vault list
  (``processor_list``), for every card and shop; a trusted user can also have
  akdbx sign a submission to the built-in list here, or sign one for an origin
  already on the vault list (or a removal from the built-in list);
* ``/app``: one Android app (package and signing certificate) may receive one
  login in its web view (``writes.allowed_apps``).
"""
from __future__ import annotations

import hmac
import html
from http import HTTPStatus
from urllib.parse import urlsplit

from .portal import field

LINK_ENDED = 'unlock link blocked or replaced; start again'
GONE = dict(
    saved='This request was already approved. You may close this page.',
    cancelled='This request was declined or cancelled. Nothing was changed.',
    stale='The vault changed after this page opened, so nothing was changed. Ask the agent for a new approval page.',
    failed='The change could not be confirmed. Ask the agent to check the result before it tries again.',
    expired='This page has expired or is no longer valid. Ask the agent for a new approval page.')
BLOCKED = ('<p>Authentication attempts are blocked after three failures. Ask your agent for a new unlock '
           'link, then for a new approval page. If you did not make these attempts, tell your agent: '
           'someone else has the link.</p>')
ENDED = ('This page ended when the unlock link was blocked or replaced. Nothing was changed. '
         'Ask the agent for a new approval page.')
UNCONFIRMED = 'The result is not confirmed. Ask the agent to check the result before it tries again.'


def not_confirmed(error: str) -> str:
    return f'The request was not approved ({error}). Ask the agent to check the result before it tries again.'


def _result(reason: str, message: str, *, alert: bool) -> str:
    role = 'alert' if alert else 'status'
    return (f'<div id="save-result" data-save-result="{html.escape(reason, quote=True)}" role="{role}">'
            f'<p>{html.escape(message)}</p></div>')


def _rows(items):
    """Definition rows; a value of (text, True) is shown in bold."""
    out = ''
    for label, value in items:
        strong = isinstance(value, tuple)
        text = html.escape(value[0] if strong else value)
        out += f'<dt>{html.escape(label)}</dt><dd>{f"<strong>{text}</strong>" if strong else text}</dd>'
    return f'<dl>{out}</dl>'


def _group(name):
    # Quoted, so no folder name can read as the top level.
    return f'\u201c{name}\u201d' if name else 'Top level (no folder)'


def _fingerprint(signer):
    return ':'.join(signer[i:i + 2] for i in range(0, len(signer), 2))


class UrlPage:
    """A sign-in origin on another site for one login (0.62.0)."""
    route, kind = '/url', 'url'
    title = 'Approve another website'
    wait = 'Saving the website. Please wait.'

    def __init__(self, op):
        self.facts, self.origin = dict(op.values), op.url[:-1]

    def body(self, trusted):
        facts, origin = self.facts, self.origin
        if not facts['url']:
            # A login saved without a website (the new-entry page makes them): this sets its first one.
            rows = _rows((('Entry', facts['title']), ('Username', facts['username']), ('Saved website', 'None yet'),
                          ('Group', _group(facts['group'])), ('Website', (origin,))))
            return (f'<p>An agent asks to set the website of one saved login.</p>{rows}'
                    f'<p>If you approve, the broker saves <strong>{html.escape(origin)}</strong> as this login\'s website '
                    'and can fill the login there. Approve only if this website belongs to the same account. '
                    'You can change it later in KeePassXC.</p>')
        rows = _rows((('Entry', facts['title']), ('Username', facts['username']), ('Saved website', facts['url']),
                      ('Group', _group(facts['group'])), ('New website', (origin,))))
        return (f'<p>An agent asks to use one saved login on another website.</p>{rows}'
                f'<p>If you approve, the broker can fill this login on <strong>{html.escape(origin)}</strong> too, '
                'as it does on the saved website. Approve only if this website belongs to the same account. '
                'You can remove it later in KeePassXC (Additional URLs).</p>')

    def approve(self, writes, op, send):
        return writes.approve_cross_site_url(op)

    def approved(self):
        return f'Approved. The broker can now fill this login on {self.origin}. You may close this page.'


class ProcessorPage:
    """A payment processor origin for the vault list, or a signed submission to the built-in list (0.64.0)."""
    route, kind = '/processor', 'processor'
    title = 'Approve a payment processor'
    wait = 'Saving your approval. Please wait.'

    def __init__(self, op):
        from .processor_list import site_of
        self.mode, self.origin = op.values['mode'], op.values['origin']
        self.shop, self.site = op.values.get('shop'), site_of(self.origin) or self.origin
        # An origin with a port covers only itself (card_processor.approved_covers).
        self.whole_site = urlsplit(self.origin).port is None
        self.title = {'approve': 'Approve a payment processor',
                      'send-add': "Submit a payment processor to the built-in list",
                      'send-remove': "Request removal from the built-in processor list"}[self.mode]

    def offers_send(self, trusted):
        return self.mode == 'approve' and trusted

    @staticmethod
    def send_box():
        return ('<p><label><input type="checkbox" name="send" value="yes"> Also send it to akdbx\'s built-in '
                'list</label></p><p class="hint">The broker signs a public pull request with only this address, '
                'the date and your signature, never the shop. Trusted users only.</p>')

    def body(self, trusted):
        site, origin = html.escape(self.site), html.escape(self.origin)
        if self.mode == 'approve':
            rows = _rows((('Payment processor', (self.site,)), ('Exact address', self.origin),
                          ('Where the agent met it', self.shop + ' (as the agent reports)')))
            return (f'<p>An agent asks to let card details go to a payment processor\'s card form.</p>{rows}'
                    + (f'<p>If you approve, the broker may fill card fields (and checkout address fields when an '
                       f'agent asks for them) in frames from every HTTPS address of <strong>{site}</strong> on the '
                       f'standard port (this one: <strong>{origin}</strong>) on any shop, for every card. '
                       if self.whole_site else
                       f'<p>If you approve, the broker may fill card fields (and checkout address fields when an '
                       f'agent asks for them) in frames from <strong>{origin}</strong> only (the company <strong>'
                       + site + '</strong>) on any shop, for every card. ')
                    + 'Each fill still goes '
                    'only to the checkout page that the agent verified. Approve only if you know that this company '
                    'takes card payments for shops. You can remove it later in KeePassXC: the entry '
                    '\u201cakdbx: approved payment processors\u201d, one line per address; to withdraw a site, '
                    'delete every line of that site.</p>')
        rows = _rows((('Payment processor', (self.site,)), ('Exact address', self.origin)))
        if self.mode == 'send-add':
            what = ('add this address to akdbx\'s built-in list, for all users. '
                    'It ships in the next release')
        else:
            what = ('remove this address from akdbx\'s built-in list. '
                    'It ships at once, in a release of its own')
        return (f'<p>An agent asks to send a signed request to akdbx\'s public repository.</p>{rows}'
                f'<p>If you approve, the broker signs the request with your submission key: only the address, the date '
                f'and your signature, never a shop or anything about a purchase. The agent then opens a public pull '
                f'request to {what} once its checks pass.</p>')

    def approve(self, writes, op, send):
        return writes.approve_processor(op, send)

    def approved(self):
        if self.mode == 'approve':
            where = f'{self.site} addresses' if self.whole_site else self.origin
            return (f'Approved. The broker can now fill card fields in frames from {where}. '
                    'You may close this page.')
        return 'Approved and signed. The agent opens the pull request now. You may close this page.'


class AppPage:
    """One Android app may receive one login in its web view (0.64.0)."""
    route, kind = '/app', 'app'
    title = 'Approve an Android app'
    wait = 'Saving your approval. Please wait.'

    def __init__(self, op):
        self.facts, self.app = dict(op.values), dict(op.app)

    def body(self, trusted):
        facts, app = self.facts, self.app
        rows = _rows((('App', (app['label'] or app['package'],)), ('Package', app['package']),
                      ('Signing key (SHA-256)', _fingerprint(app['signer'])),
                      ('Login', facts['title']), ('Username', facts['username']), ('Saved website', facts['url']),
                      ('Group', _group(facts['group']))))
        package = html.escape(app['package'])
        return ('<p>An agent asks to let one Android app receive one saved login.</p>' + rows +
                '<p>If you approve, the broker can fill this login into sign-in pages that this app shows inside '
                'itself (its web view), on the Android devices that use this broker. <strong>The app can read what '
                'goes into its own web view, the same as if you typed it there.</strong> Approve only if you '
                'trust this app with this account. You can remove it later in KeePassXC: the additional URL '
                f'androidapp://{package} and the field akdbx.android-app-signer.{package}.</p>')

    def approve(self, writes, op, send):
        return writes.approve_app(op)

    def approved(self):
        return f'Approved. The broker can now fill this login in {self.app["label"] or self.app["package"]}. ' \
               'You may close this page.'


PAGES = {page.route: page for page in (UrlPage, ProcessorPage, AppPage)}
ROUTE = UrlPage.route


def _read_form(handler, writes):
    """``(form, read)``: the whole bounded form of a POST from the page's own origin, or None.

    ``read`` says that the headers were acceptable and a read was tried.
    """
    from .totp import https_origin
    from .web_unlock import MAX_BODY, body_limit, is_multipart, read_body
    try:
        sender = handler.headers.get('Origin')
        base = getattr(writes, 'public_base', None)
        if not isinstance(sender, str) or not isinstance(base, str) or https_origin(sender) != https_origin(base):
            return None, False
        length = int(handler.headers.get('Content-Length', '0'))
        if ((handler.headers.get('Content-Type', '').split(';')[0] != 'application/x-www-form-urlencoded'
                and not is_multipart(handler.headers))
                or not 0 < length <= body_limit(handler.headers, MAX_BODY)):
            return None, False
    except Exception:
        return None, False
    try:
        raw = read_body(handler, length)
    except Exception:
        return None, True
    return (raw if len(raw) == length else None), True


def handle_approval(handler, state) -> bool:
    from .unlock_keys import ChallengeChanged, held_keys_match, vault_seed
    from .hardware_key import HardwareKeyError
    from .web_unlock import (HARDWARE_CHANGED, NO_CHALLENGE, _page, _submit, display_name,
                             hardware_problem, keys_section, parse_unlock_body, page_credentials, quick_button, quick_vault,
                             QuickUnlockError)
    from pykeepass.exceptions import CredentialsError
    from .writes import expiry_text
    page_kind = PAGES.get(urlsplit(handler.path).path)
    if page_kind is None:
        return False
    kind = page_kind.kind
    broker = state.broker
    writes = broker.writes
    token = handler._token()
    page = None

    def send(status, body, title=None):
        # A processor page names its own mode in the title. Only a page of a pending request
        # (``page``, set once the token matched one) names the broker.
        handler._send(status, _page(title or getattr(page, 'title', None) or page_kind.title, body,
                                    named=page is not None))

    def current():
        """The pending request of this token; call under the vault lock."""
        op = writes.by_token(token, kind)
        if op is not None and op.link_generation != getattr(state, 'generation', 0):
            # A block or a new unlock link came after the agent staged it.
            op.state, op.error = 'failed', LINK_ENDED
            writes.notify_result(op)
            return None
        return op

    def end_old_pages():
        """After a block: fail every approval page of an older link generation; call under the vault lock."""
        for other in list(writes.operations.values()):
            if (other.kind in PAGE_KINDS and other.state == 'pending'
                    and other.link_generation != getattr(state, 'generation', 0)):
                other.state, other.error = 'failed', LINK_ENDED
                writes.notify_result(other)

    def gone():
        reason, error = writes.page_state(token, kind)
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
    # Read the whole form before any wait for the vault (0.65.1): the connection
    # deadline is for the sender, and the broker's own waits come after it.
    raw = None
    if handler.command == 'POST':
        raw, read = _read_form(handler, writes)
        # A sender past the deadline, or a form that did not arrive whole, gets
        # no work time and no wait for the vault.
        if handler._expired():
            return True
        if read and raw is None:
            send(HTTPStatus.BAD_REQUEST, '<p>Request rejected.</p>', 'Invalid request')
            return True
    with broker._vault_lock:
        op = current()
        if op is None:
            gone()
            return True
        staged = op
        page = page_kind(op)
        expires_at = op.expires_at
        # Only a trusted user's page offers to send a processor to the built-in list.
        offers_send = getattr(page, 'offers_send', lambda trusted: False)(_trusted(broker))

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

    action = page_kind.route + '?token=' + html.escape(token, quote=True)

    def form(error=''):
        message = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ''
        stamp = expiry_text(expires_at) if expires_at is not None else ''
        expiry = (f'<p class="page-expiry" id="page-expiry">This page works until '
                  f'<time datetime="{stamp}" data-local-time>{stamp[11:16]} UTC</time>. '
                  'It stops sooner if the vault locks.</p>') if stamp else ''
        keys = keys_section(state, seed=vault_seed(broker.vault) or NO_CHALLENGE) if by_keys() else ''
        encoding = ' enctype="multipart/form-data"' if keys else ''
        common = (f'data-unlock-form data-wait-text="{page_kind.wait}" data-unconfirmed-text="{UNCONFIRMED}" '
                  f'method="post" action="{action}" autocomplete="off"')
        explained = page.body(offers_send)
        box = page.send_box() if offers_send else ''
        quick = quick_button(state, action, 'Approve with a passkey')
        return (f'{message}{expiry}{explained}'
                f'<form {common}{encoding}><input type="hidden" name="decision" value="approve">' + box + quick
                + field('Master password', 'password', autocomplete='current-password', autofocus=not quick,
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
        if raw is None:
            raise ValueError
        values = parse_unlock_body(handler.headers, raw)
        raw = b''
        decision = values.pop('decision', None)
        send_too = False
        if decision == ['decline']:
            if values:
                raise ValueError
            password = keys = None
        elif decision == ['approve']:
            choice = values.pop('send', None)
            if choice not in (None, ['yes']) or choice is not None and not offers_send:
                raise ValueError
            send_too = choice == ['yes']
            quick, password, keys = page_credentials(values, state)
            if not quick and password is None and not by_keys():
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
            writes.decline_approval(op)
        send(HTTPStatus.OK, _result('cancelled', 'Declined. Nothing was changed. You may close this page.',
                                    alert=False), 'Declined')
        return True
    attempt = state.reserve_attempt(identity)
    if attempt is None:
        password = keys = None
        if state.blocked:
            send(HTTPStatus.FORBIDDEN, BLOCKED)
        else:
            send(HTTPStatus.TOO_MANY_REQUESTS, form('Another authentication attempt is in progress. Wait for its result.'))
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
                if quick:
                    quick_vault(state, quick, action, held=vault)
                    ok = True
                elif by_keys(vault):
                    if keys is not None and keys.broker_key and hasattr(handler, 'server'):  # the key's touch
                        from .hardware_key import TOUCH_TIMEOUT
                        handler.server.extend_request(handler.request, TOUCH_TIMEOUT + 20)
                    ok = held_keys_match(vault, password, keys, state.keyfile)
                else:
                    held = getattr(vault, 'password', None)
                    ok = isinstance(held, str) and bool(held) and isinstance(password, str) and hmac.compare_digest(
                        password.encode('utf-8'), held.encode('utf-8'))
            except CredentialsError:
                ok = False
            except QuickUnlockError as exc:
                state.cancel_attempt(attempt)
                send(HTTPStatus.CONFLICT, form(str(exc)[:1].upper() + str(exc)[1:] + '.'))
                return True
            except (ChallengeChanged, HardwareKeyError) as exc:
                # No response, or one for another challenge: not a failed attempt.
                state.cancel_attempt(attempt)
                send(HTTPStatus.CONFLICT, form(HARDWARE_CHANGED if isinstance(exc, ChallengeChanged)
                                               else hardware_problem(exc, display_name())))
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
                    'The security key could not be verified.' if quick else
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
            result = broker.session.run(lambda: page.approve(writes, op, send_too),
                                        lambda: dict(ok=False, error=None))
        if result['ok']:
            send(HTTPStatus.OK, _result('saved', page.approved(), alert=False), 'Success')
        elif result['error'] is None:
            send(HTTPStatus.NOT_FOUND, _result('expired', GONE['expired'], alert=True), 'Not available')
        else:
            send(HTTPStatus.CONFLICT, _result('failed', not_confirmed(result['error']), alert=True), 'Failure')
        return True
    finally:
        state.cancel_attempt(attempt)


PAGE_KINDS = tuple(page.kind for page in PAGES.values())


def _trusted(broker):
    """True when the vault holds a submission key that this release trusts; never raises."""
    try:
        from .processor_list import trusted
        return broker.vault is not None and trusted(broker.vault)
    except Exception:
        return False


# The name before 0.64.0.
handle_cross_site_url = handle_approval
