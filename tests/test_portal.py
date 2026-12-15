"""Presentation contracts against real handlers; synthetic fixtures only."""
import base64
import hashlib
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

import pytest

from pykeepass.exceptions import CredentialsError
from akdbx import portal
from akdbx.broker import Broker
from akdbx.web_unlock import start_unlock_server
from test_broker import Entry, RecordingTyper, Vault
from test_cards import begin as begin_card, post as post_card
from test_import_totp import private as import_private, nonce
from test_totp import KEY, prepare
from test_web_unlock import call
from test_writes import begin, deployed, template, private_post


class Markup(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page.decode())

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def check_page(headers, page):
    assert b'KeePass' not in page
    assert b'<title>AKDBX: ' in page
    policy = headers['Content-Security-Policy']
    directives = dict(part.strip().split(' ', 1) for part in policy.split(';'))
    assert directives['default-src'] == "'none'"
    assert directives['base-uri'] == "'none'"
    assert directives['form-action'] == "'self'"
    assert directives['frame-ancestors'] == "'none'"
    assert "'unsafe-inline'" not in directives['script-src']
    assert "'unsafe-eval'" not in directives['script-src']
    scripts = re.findall(rb'<script>(.*?)</script>', page, re.S)
    assert scripts == [portal.SCRIPT.encode()]
    digest = base64.b64encode(hashlib.sha256(scripts[0]).digest()).decode()
    assert f"'sha256-{digest}'" in directives['script-src']
    markup = Markup(page)
    for tag, attrs in markup.tags:
        assert not any(name.startswith('on') for name in attrs)
        if tag == 'input' and attrs.get('type') == 'password':
            toggle, = [a for t, a in markup.tags if t == 'button' and a.get('aria-controls') == attrs['id']]
            assert toggle['type'] == 'button'
            assert toggle['aria-pressed'] == 'false'
            assert toggle['aria-label'].startswith('Show ')
            assert 'value' not in attrs
    return markup


@pytest.mark.parametrize('kind', ['password', 'card', 'totp', 'import'])
def test_private_forms_results_errors_and_branding(deployed, kind):
    broker, _, _, socket = deployed
    if kind == 'card':
        op = begin_card(broker)
    elif kind in {'totp', 'import'}:
        op = prepare(broker)
    else:
        op = begin(broker)
    parts = urlsplit(op['private_url'])
    route = ('/totp/import' if kind == 'import' else parts.path) + '?' + parts.query
    code, headers, page = call(socket, 'GET', route)
    assert code == 200
    markup = check_page(headers, page)
    assert b'AKDBX' not in page.split(b'<section', 1)[1].split(b'</section>', 1)[0]
    if kind == 'import':
        manual, = [a for t, a in markup.tags if t == 'input' and a.get('id') == 'manual']
        assert 'name' not in manual and 'required' not in manual
        assert manual['maxlength'] == '8192'
        assert "script-src 'self' " in headers['Content-Security-Policy']
        import json
        code, headers, page = import_private(socket, op, '/totp/import', {'payloads': json.dumps([KEY])})
        assert code == 200
        check_page(headers, page)
        code, headers, page = import_private(socket, op, '/totp/review', {
            'choice': '0', 'nonce': nonce(broker, op), 'confirmed': 'yes'})
    elif kind == 'card':
        code, headers, page = post_card(socket, op, confirmed='no')
        assert code == 409
        check_page(headers, page)
        code, headers, page = post_card(socket, op)
    elif kind == 'totp':
        from urllib.parse import urlencode
        code, headers, page = call(socket, 'POST', route, urlencode({'setup': KEY, 'confirmed': 'yes'}))
    else:
        code, headers, page = private_post(socket, op, confirmation='mismatch')
        assert code == 409
        check_page(headers, page)
        code, headers, page = private_post(socket, op)
    assert code == 200
    check_page(headers, page)
    assert b'saved to vault. You may close this page.' in page and b'>Success</h1>' in page
    assert b'AKDBX' not in page.split(b'<section', 1)[1].split(b'</section>', 1)[0]


def test_unlock_failed_rate_limit_and_ready_pages(tmp_path):
    def opener(*_args):
        raise CredentialsError('synthetic diagnostic must not appear')

    broker = Broker(None, RecordingTyper())
    socket = tmp_path / 'private' / 'portal.sock'
    server, url = start_unlock_server(broker, tmp_path / 'unused.kdbx', None,
                                      socket, 'https://node.example', opener=opener)
    parts = urlsplit(url)
    route = parts.path + '?' + parts.query
    try:
        code, headers, page = call(socket, 'GET', route)
        assert code == 200
        check_page(headers, page)
        assert b'<h1 id="portal-title">Unlock vault</h1>' in page
        assert b'role="progressbar"' in page and b'aria-valuenow' not in page
        assert b'role="status"' in page
        for left in (2, 1):
            code, headers, page = call(socket, 'POST', route, 'password=synthetic')
            assert code == 401
            check_page(headers, page)
            assert b'data-unlock-form' in page and b'role="alert"' in page
            assert f'{left} attempt'.encode() in page
            assert b'synthetic diagnostic' not in page
        for method in ['POST', 'GET', 'POST']:
            code, headers, page = call(socket, method, route, 'password=synthetic' if method == 'POST' else None)
            assert code == 403
            check_page(headers, page)
            assert b'Unlock link blocked' in page and b'Ask your agent for a new unlock link' in page
            assert b'<form' not in page and b'synthetic diagnostic' not in page
        url = broker.dispatch({'action': 'new-unlock-link', 'user_confirmed': True})['unlock_url']
        parts = urlsplit(url)
        route = parts.path + '?' + parts.query
        broker.unlock(Vault([Entry()]))
        for method in ['GET', 'POST']:
            code, headers, page = call(socket, method, route, 'password=synthetic' if method == 'POST' else None)
            assert code == 200
            check_page(headers, page)
            assert b'The broker is ready.' in page
    finally:
        server.shutdown()
        server.server_close()


def test_visibility_controls_do_not_inspect_or_persist_secrets():
    # Visibility uses types/attributes. Only standard form encoding handles the POST.
    # The card checks read values locally (tests/test_card_validation.py);
    # outside them the script reads no input value.
    outside = portal.SCRIPT.replace(portal.CARD_CHECK, '')
    outside = outside[:outside.index('function cardFields')] + outside[outside.index('function showCardErrors'):]
    outside = outside.replace('form.elements.namedItem("number").value.replace(/[ -]/g, "").length', '')
    # Only the non-secret title and group are kept after a final card result.
    outside = outside.replace('.map(control => [control, control.value])', '').replace('control.value = text', '')
    assert not re.search(r'\b(value|XMLHttpRequest|console|localStorage|sessionStorage)\b', outside)
    assert portal.SCRIPT.count('new FormData(form)') == 1
    # Standard form encoding, except multipart for a form with a key file field.
    assert ('request(form.action, form.enctype === "multipart/form-data" ? data : new URLSearchParams(data))'
            in portal.SCRIPT)
    escaped = portal.field('Master <password>', 'secret"name')
    assert 'Master &lt;password&gt;' in escaped and 'id="secret&quot;name"' in escaped


def test_finished_password_and_identity_pages_report_why_they_no_longer_save(deployed):
    from test_identities import begin as begin_identity, private_path
    broker, _, _, socket = deployed
    saved = begin(broker)
    assert private_post(socket, saved)[0] == 200
    # A repeated post (for example after a lost response) reports the earlier save.
    code, _, body = private_post(socket, saved)
    assert code == 404 and b'data-save-result="saved"' in body and b'>Success</h1>' in body
    assert b'This password was already saved to vault. You may close this page.' in body
    cancelled = begin_identity(broker, fields=['tel'])
    broker.dispatch(dict(action='cancel-write', write_handle=cancelled['write_handle']))
    code, _, body = call(socket, 'POST', private_path(cancelled), 'tel=1&confirmed=yes')
    assert code == 404 and b'data-save-result="cancelled"' in body and b'>Failure</h1>' in body
    # The unchanged GET answer for a finished non-card page.
    assert call(socket, 'GET', private_path(cancelled))[0] == 404


def test_too_long_password_form_stays_correctable(deployed):
    broker, _, _, socket = deployed
    op = begin(broker)
    code, _, body = private_post(socket, op, password='p' * 9000, confirmation='p' * 9000)
    assert code == 400 and b'data-save-result="rejected"' in body
    assert b'The entered details are too long. Shorten them and try again.' in body
    assert broker.dispatch(dict(action='write-status', write_handle=op['write_handle']))['state'] == 'pending'
    assert private_post(socket, op)[0] == 200
