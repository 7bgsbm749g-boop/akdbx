"""A page that lost its form's reply asks the broker again and gets the real result.

The shared page script sends a request ID with each form. When the reply does
not arrive (here: the broker's work outlasts the connection's work time, so the
watchdog closes the connection after the save), the page asks again with its
own URL and token. The broker answers with the reply it kept for that request,
says that the request still runs, says that the request stopped before any
work, or says that it cannot tell. Only the last one leaves a page at "not
confirmed".

All vaults, credentials and origins are synthetic.
"""
from __future__ import annotations

import html
import json
import re
import secrets
import shutil
import subprocess
import socket as sockets
import threading
import time
from http.client import HTTPException, HTTPResponse
from urllib.parse import urlencode, urlsplit

import pytest

from akdbx import fill_approvals, page_results, persistence, portal, web_unlock
from akdbx.broker import Broker, open_vault_with_password
from akdbx.page_results import KEEP, KEEP_SECONDS, PageResults
from akdbx.web_unlock import RESULT_ROUTES, start_unlock_server
from test_android_app_approval import app_vault, request_approval  # noqa: F401  (fixture)
from test_android_route import device_file  # noqa: F401  (fixture)
from test_broker import RecordingTyper
from test_card_processor_lists import stage as stage_processor
from test_cards import CARD, begin as begin_card
from test_cross_site_urls import PAGE_ORIGIN, page, stage as stage_url, status
from test_extension_route import attach
from test_identities import IDENTITY, begin as begin_identity
from test_totp import prepare as begin_totp
from test_web_unlock import UnixHTTPConnection, wait_for
from test_writes import CHOSEN, MASTER, begin as begin_password, deployed, template  # noqa: F401  (fixtures)
from totp_vectors import URI

DEADLINE = 1.0
WORK = 2.0  # longer than the work time: the connection closes before the reply
LOGIN = 'owner@example.test'


def request_id() -> str:
    return secrets.token_hex(16)


def send(socket, method, path, body=None, headers=None, *, login=LOGIN):
    """One request as a browser page sends it; None when the connection closed without a reply."""
    connection = UnixHTTPConnection(socket, timeout=30)
    sent = {'Tailscale-User-Login': login} if login else {}
    if body is not None:
        sent.update({'Content-Type': 'application/x-www-form-urlencoded', 'Origin': PAGE_ORIGIN})
    sent.update(headers or {})
    try:
        connection.request(method, path, body=None if body is None else urlencode(body), headers=sent)
        response = connection.getresponse()
        return response.status, response.headers, response.read().decode()
    except (HTTPException, ConnectionError):
        return None
    finally:
        connection.close()


def send_whole(socket, path, form, headers):
    """A form POST whose head and form leave in one write; its status, or None as for ``send``.

    A route that refuses a made-up token answers before it reads the form (by
    design) and closes. A form that ``send`` writes after the head can then
    reset the connection before the reply is read (a CI flake). In one write,
    the server's first read takes the form too.
    """
    body = urlencode(form).encode()
    head = {'Host': 'localhost', 'Tailscale-User-Login': LOGIN, 'Content-Type': 'application/x-www-form-urlencoded',
            'Origin': PAGE_ORIGIN, 'Content-Length': str(len(body)), **headers}
    request = f'POST {path} HTTP/1.1\r\n' + ''.join(f'{name}: {value}\r\n' for name, value in head.items()) + '\r\n'
    connection = sockets.socket(sockets.AF_UNIX, sockets.SOCK_STREAM)
    connection.settimeout(30)
    try:
        connection.connect(str(socket))
        connection.sendall(request.encode() + body)
        response = HTTPResponse(connection)
        try:
            response.begin()
            response.read()
            return response.status
        finally:
            response.close()
    except (HTTPException, ConnectionError):
        return None
    finally:
        connection.close()


def ask(socket, path, rid, **kwargs):
    """The page's ask for the reply to its request."""
    return send(socket, 'GET', path, headers={'X-Akdbx-Result': rid}, **kwargs)


def result(socket, path, rid):
    """Ask as the page does: again at once while the broker says the request still runs."""
    until = time.monotonic() + 30
    while True:
        code, headers, body = ask(socket, path, rid)
        if headers['X-Akdbx-Result'] != 'working' or time.monotonic() > until:
            return code, headers, body
        assert code == 202 and body == ''


@pytest.fixture
def short_work(monkeypatch):
    """The connection gets a short deadline and a short work time, so long work loses its reply."""
    monkeypatch.setattr(web_unlock, 'CONNECTION_TIMEOUT', DEADLINE)
    monkeypatch.setattr(web_unlock, 'WORK_TIMEOUT', DEADLINE)


@pytest.fixture
def slow_saves(short_work, monkeypatch):
    commit = persistence.VaultStore.commit

    def slow(self, *args, **kwargs):
        time.sleep(WORK)
        return commit(self, *args, **kwargs)

    monkeypatch.setattr(persistence.VaultStore, 'commit', slow)


def form_route(socket, path):
    """The route that the page's script posts its form to (the form's action)."""
    code, _, body = send(socket, 'GET', path)
    assert code == 200
    action = re.search(r'<form [^>]*data-(?:save|unlock)-form[^>]*action="([^"]*)"', body)
    return urlsplit(html.unescape(action.group(1))).path or '/'


def pairing(broker):
    channel, _ = attach(broker, {}, paired=False)
    token = broker.extension._pairing_info(channel.digest)['url'].split('token=')[1]
    return channel, '/extension/pair?token=' + token


def stage(kind, broker):
    """A page of this kind: its path, its form, and a check of the broker's real state."""
    if kind in {'url', 'processor', 'app'}:
        result = {'url': stage_url, 'processor': stage_processor, 'app': request_approval}[kind](broker)
        return page(result), {'decision': 'approve', 'password': MASTER}, lambda: status(broker, result)['state']
    if kind == 'pairing':
        channel, path = pairing(broker)
        return (path, {'password': MASTER, 'confirmed': 'yes'},
                lambda: 'saved' if broker.extension.approved == [channel.digest] else 'pending')
    begin, form = {'card': (begin_card, CARD), 'identity': (begin_identity, IDENTITY),
                   'password': (begin_password, {'password': CHOSEN, 'confirmation': CHOSEN}),
                   'totp': (begin_totp, {'setup': URI})}[kind]
    prepared = begin(broker)
    return (page(prepared), form | {'confirmed': 'yes'},
            lambda: broker.dispatch({'action': 'write-status', 'write_handle': prepared['write_handle']})['state'])


KINDS = ['url', 'processor', 'app', 'card', 'identity', 'password', 'totp', 'pairing']


def lab(request, kind):
    return request.getfixturevalue('app_vault' if kind == 'app' else 'deployed')


def slow_pairing(broker, monkeypatch):
    approve = broker.extension.approve

    def slow(token):
        time.sleep(WORK)
        return approve(token)

    monkeypatch.setattr(broker.extension, 'approve', slow)


@pytest.mark.parametrize('kind', KINDS)
def test_a_page_that_lost_its_reply_gets_the_saved_result(request, slow_saves, monkeypatch, kind):
    broker, _, _, socket = lab(request, kind)
    path, form, state = stage(kind, broker)
    assert form_route(socket, path) in RESULT_ROUTES
    if kind == 'pairing':
        slow_pairing(broker, monkeypatch)
    rid = request_id()
    # The work outlasts the connection: the page gets no reply at all.
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid}) is None
    code, headers, body = result(socket, path, rid)
    assert headers['X-Akdbx-Result'] == 'done'
    if kind == 'pairing':
        assert code == 200 and 'Successfully paired' in body
    else:
        assert code == 200 and 'data-save-result="saved"' in body
    assert state() == 'saved'
    assert MASTER not in body and CHOSEN not in body
    # The kept reply stays readable for another ask.
    assert ask(socket, path, rid)[2] == body


def test_an_unlock_page_that_lost_its_reply_gets_the_unlocked_page(tmp_path, template, short_work):
    database = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, database)

    def slow_open(*args):
        time.sleep(WORK)
        return open_vault_with_password(*args)

    broker = Broker(None, RecordingTyper())
    socket = tmp_path / 'private' / 'unlock.sock'
    server, url = start_unlock_server(broker, database, None, socket, PAGE_ORIGIN, opener=slow_open)
    try:
        parts = urlsplit(url)
        path = parts.path + '?' + parts.query
        assert form_route(socket, path) in RESULT_ROUTES
        rid = request_id()
        assert send(socket, 'POST', path, {'password': MASTER}, {'X-Akdbx-Request': rid}) is None
        # The unlock replaced the link's token; the page asks with its own, old one.
        code, headers, body = result(socket, path, rid)
        assert headers['X-Akdbx-Result'] == 'done' and code == 200 and 'Vault unlocked' in body
        assert not broker.locked
        assert MASTER not in body
        # A normal visit of that old link only says that it is invalid.
        assert 'This unlock request is invalid' in send(socket, 'GET', path)[2]
    finally:
        server.shutdown()
        server.server_close()


def test_an_ask_waits_for_work_that_still_runs(deployed, slow_saves, monkeypatch):
    monkeypatch.setattr(page_results, 'WAIT', 0.2)
    broker, _, _, socket = deployed
    path, form, state = stage('card', broker)
    rid = request_id()
    worker = threading.Thread(target=send, args=(socket, 'POST', path, form, {'X-Akdbx-Request': rid}), daemon=True)
    worker.start()
    answers, until = [], time.monotonic() + 10
    while time.monotonic() < until and answers[-1:] != ['done']:
        code, headers, body = ask(socket, path, rid)
        answers.append(headers['X-Akdbx-Result'])
        assert code == {'unknown': 404, 'working': 202, 'done': 200}[answers[-1]]
    # Before the POST arrives the broker knows nothing; then it says the save still runs.
    answers = [answer for answer in answers if answer != 'unknown' or 'working' in answers[answers.index(answer):]]
    assert answers[-1] == 'done' and 'working' in answers and 'data-save-result="saved"' in body
    assert state() == 'saved'
    worker.join(10)


def test_a_reply_that_arrives_is_kept_too(deployed):
    broker, _, _, socket = deployed
    path, form, _ = stage('card', broker)
    rid = request_id()
    code, headers, body = send(socket, 'POST', path, form, {'X-Akdbx-Request': rid})
    assert code == 200 and 'data-save-result="saved"' in body and 'X-Akdbx-Result' not in headers
    # The connection could still drop during the reply: the same reply can be asked for.
    assert ask(socket, path, rid)[2] == body
    # A request without an ID works as before, and nothing is kept for it.
    path, form, _ = stage('identity', broker)
    assert send(socket, 'POST', path, form)[0] == 200


def test_a_request_id_runs_once(deployed):
    broker, _, _, socket = deployed
    path, _, state = stage('url', broker)
    rid = request_id()
    wrong = {'decision': 'approve', 'password': 'synthetic-wrong-password'}
    assert send(socket, 'POST', path, wrong, {'X-Akdbx-Request': rid})[0] == 401
    # The same ID again does not run: no second password check.
    code, _, body = send(socket, 'POST', path, {'decision': 'approve', 'password': MASTER},
                         {'X-Akdbx-Request': rid})
    assert code == 409 and 'Request rejected.' in body
    assert state() == 'pending' and broker.unlock_link.failures == 1
    assert ask(socket, path, rid)[0] == 401


@pytest.mark.parametrize('kind', ['url', 'card', 'pairing'])
def test_a_form_that_did_not_arrive_whole_changed_nothing(deployed, kind):
    broker, _, _, socket = deployed
    path, form, state = stage(kind, broker)
    rid = request_id()
    body = urlencode(form).encode()
    client = sockets.socket(sockets.AF_UNIX, sockets.SOCK_STREAM)
    client.settimeout(5)
    try:
        client.connect(str(socket))
        client.sendall((f'POST {path} HTTP/1.1\r\nHost: localhost\r\nOrigin: {PAGE_ORIGIN}\r\n'
                        f'Tailscale-User-Login: {LOGIN}\r\nX-Akdbx-Request: {rid}\r\n'
                        'Content-Type: application/x-www-form-urlencoded\r\n'
                        f'Content-Length: {len(body) + 10}\r\n\r\n').encode() + body)
        client.shutdown(sockets.SHUT_WR)  # The connection drops before the rest of the form.
        assert client.recv(4096).startswith(b'HTTP/1.0 400 ')
    finally:
        client.close()
    code, headers, body = ask(socket, path, rid)
    assert (code, headers['X-Akdbx-Result'], body) == (200, 'none', '')
    assert state() == 'pending'


def test_a_request_that_reached_its_deadline_before_any_work_changed_nothing(deployed, short_work):
    broker, _, _, socket = deployed
    path, form, state = stage('url', broker)
    rid = request_id()
    taken = threading.Event()

    def hold():
        with broker._vault_lock:
            taken.set()
            time.sleep(WORK)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert taken.wait(5)
    # The form is in, but the vault stays busy past the work time: the broker stops first.
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid}) is None
    holder.join(10)
    code, headers, body = result(socket, path, rid)
    assert (code, headers['X-Akdbx-Result'], body) == (200, 'none', '')
    assert state() == 'pending'


@pytest.mark.parametrize('kind', ['card', 'password'])
def test_a_save_that_reached_its_deadline_just_before_the_save_saved_nothing(deployed, short_work, monkeypatch, kind):
    broker, _, _, socket = deployed
    path, form, state = stage(kind, broker)
    lookup, calls = broker.writes.by_token, []

    def slow(*args, **kwargs):
        calls.append(args)
        if len(calls) == 2:
            time.sleep(WORK)  # The last check before the save outlasts the work time.
        return lookup(*args, **kwargs)

    monkeypatch.setattr(broker.writes, 'by_token', slow)
    rid = request_id()
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid}) is None
    code, headers, body = result(socket, path, rid)
    # Not a final 'expired' page: nothing was saved, and the page still works.
    assert (code, headers['X-Akdbx-Result'], body) == (200, 'none', '')
    assert len(calls) == 2 and state() == 'pending'
    assert 'data-save-form' in send(socket, 'GET', path)[2]


def test_the_broker_says_unknown_only_when_it_cannot_tell(deployed):
    broker, _, _, socket = deployed
    path, form, _ = stage('card', broker)
    other, _, _ = stage('card', broker)
    rid = request_id()
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid})[0] == 200
    unknown = (404, 'unknown', '')

    def answer(*args, **kwargs):
        code, headers, body = ask(*args, **kwargs)
        return code, headers['X-Akdbx-Result'], body

    # A request that the broker never got.
    assert answer(socket, path, request_id()) == unknown
    # The reply is bound to its page, its route and its caller.
    assert answer(socket, other, rid) == unknown
    assert answer(socket, path.replace('/card', '/identity'), rid) == unknown
    assert answer(socket, path, rid, login='someone-else@example.test') == unknown
    assert answer(socket, path, rid, login='') == unknown
    assert answer(socket, path, 'not-a-request-id') == unknown
    assert answer(socket, path, rid.upper()) == unknown
    assert ask(socket, path, rid)[1]['X-Akdbx-Result'] == 'done'


@pytest.mark.parametrize('route', ['/card', '/', '/url', '/extension/pair', '/quick-unlock', '/totp/import'])
def test_requests_with_made_up_tokens_never_push_out_a_kept_reply(deployed, route):
    """Someone who reaches the relay but has no page token keeps nothing (0.69.0, follow-up A2 of 0.67.1)."""
    broker, _, _, socket = deployed
    path, form, _ = stage('card', broker)
    rid = request_id()
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid})[0] == 200
    for _ in range(KEEP + 4):
        made_up = f'{route}?token={secrets.token_urlsafe(32)}'
        assert send_whole(socket, made_up, {'password': 'x'}, {'X-Akdbx-Request': request_id()}) is not None
    code, headers, body = ask(socket, path, rid)
    assert code == 200 and headers['X-Akdbx-Result'] == 'done' and 'data-save-result="saved"' in body


def test_only_a_token_that_the_broker_issued_keeps_a_reply(deployed):
    broker, _, _, socket = deployed
    state = broker.unlock_link
    path, form, _ = stage('card', broker)
    token = urlsplit(path).query.split('token=')[1]
    assert state.issued('/card', token) and not state.issued('/identity', token)
    assert not state.issued('/card', token[:-1]) and not state.issued('/card', 'é' * 8)
    assert state.issued('/', state.token) and not state.issued('/', token)
    assert not state.issued('/elsewhere', token) and not state.issued('/card', '')
    # A save that is done or cancelled does no more work: its token keeps no new reply (crossfire S3).
    rid = request_id()
    assert send(socket, 'POST', path, form, {'X-Akdbx-Request': rid})[0] == 200 and not state.issued('/card', token)
    assert ask(socket, path, rid)[1]['X-Akdbx-Result'] == 'done'  # Its page still gets the reply it kept.
    path, form, _ = stage('card', broker)
    token = urlsplit(path).query.split('token=')[1]
    handle = next(h for h, op in broker.writes.operations.items() if op.token == token)
    assert state.issued('/card', token)
    assert broker.dispatch({'action': 'cancel-write', 'write_handle': handle})['state'] == 'cancelled'
    assert not state.issued('/card', token)
    path, form, _ = stage('card', broker)
    token = urlsplit(path).query.split('token=')[1]
    setup, _ = state.quick.new_setup('localhost')
    pair = urlsplit(pairing(broker)[1]).query.split('token=')[1]
    # No issued check waits for a lock that other work holds: the vault lock (a slow save), the setup
    # table's lock, or the extension hub's lock while it releases pins (crossfire A2).
    taken, done = threading.Event(), threading.Event()

    def hold():
        with broker._vault_lock, state.quick.lock, broker.extension._lock:
            taken.set()
            done.wait(5)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    try:
        assert taken.wait(5)
        started = time.monotonic()
        assert state.issued('/card', token) and state.issued('/quick-unlock', setup)
        assert state.issued('/extension/pair', pair) and not state.issued('/extension/pair', setup)
        assert time.monotonic() - started < 1
    finally:
        done.set()
        holder.join(5)


def test_a_save_form_the_broker_cannot_read_says_nothing_was_saved(deployed):
    """A refusal is a result page that the page script reads: no "not confirmed" (0.69.0)."""
    broker, _, _, socket = deployed
    path, form, state = stage('card', broker)
    code, _, body = send(socket, 'POST', path, form | {'unexpected': 'field'})
    assert code == 400 and 'data-save-result="rejected"' in body and 'nothing was saved' in body
    assert state() == 'pending' and 'data-save-form' in send(socket, 'GET', path)[2]


def test_the_authenticator_import_page_gets_its_lost_reply(deployed, short_work, monkeypatch):
    broker, _, _, socket = deployed
    prepared = begin_totp(broker)
    path = page(prepared).replace('/totp?', '/totp/import?')
    stage_import = broker.writes.stage_totp_import

    def slow(*args, **kwargs):
        time.sleep(WORK)
        return stage_import(*args, **kwargs)

    monkeypatch.setattr(broker.writes, 'stage_totp_import', slow)
    rid = request_id()
    assert send(socket, 'POST', path, {'payloads': f'["{URI}"]'}, {'X-Akdbx-Request': rid}) is None
    code, headers, body = result(socket, path, rid)
    assert code == 200 and headers['X-Akdbx-Result'] == 'done' and 'Choose exactly one account' in body


def test_every_route_of_the_page_script_keeps_its_replies(deployed, app_vault, tmp_path, template):  # noqa: F811
    """The script posts every form to one of these routes, and each of them keeps its replies."""
    broker, _, _, socket = deployed
    routes = {form_route(socket, stage(kind, broker)[0]) for kind in KINDS}
    # Enable the same form on this fixture. The mobile operation route itself requires TLS.
    broker.mobile_tls = True
    device = broker.dispatch(dict(action='android-pair', device='ab' * 16))
    pairing_url = urlsplit(device['pairing_url'])
    routes.add(form_route(socket, pairing_url.path + '?' + pairing_url.query))
    # Pages with their own requests (0.69.0): the security key setup and the authenticator import.
    assert 'request("/quick-unlock?token=" + encodeURIComponent(' in portal.SCRIPT
    routes.add('/quick-unlock')
    importer = page(begin_totp(broker)).replace('/totp?', '/totp/import?')
    assert '<form method="post" action="/totp/import?token=' in send(socket, 'GET', importer)[2]
    routes.add('/totp/import')
    # The fill approval pages (0.91.0): the master password form of /approver is the pairing form above under
    # its own route, and the passkey buttons of the setup and approval pages post to the route their page names.
    assert 'request(button.getAttribute("data-action") + "?token=" + encodeURIComponent(token), fields)' in portal.SCRIPT
    routes.update({fill_approvals.APPROVER_ROUTE, fill_approvals.SETUP_ROUTE, fill_approvals.APPROVE_ROUTE})
    locked = Broker(None, RecordingTyper())
    unlock_socket = tmp_path / 'private' / 'locked.sock'
    database = tmp_path / 'locked.kdbx'
    shutil.copyfile(template, database)
    server, url = start_unlock_server(locked, database, None, unlock_socket, PAGE_ORIGIN)
    try:
        parts = urlsplit(url)
        routes.add(form_route(unlock_socket, parts.path + '?' + parts.query))
    finally:
        server.shutdown()
        server.server_close()
    assert routes == RESULT_ROUTES


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_kept_replies_are_bounded_in_time_and_number():
    clock = Clock()
    results = PageResults(clock)
    ids = [request_id() for _ in range(KEEP + 3)]
    for rid in ids:
        request = results.begin(rid, '/card', 'token', LOGIN)
        results.record(request, 200, 'text/html', b'saved')
        results.finish(request, raised=False, expired=False)
    # Only the newest KEEP replies stay.
    assert [results.answer(rid, '/card', 'token', LOGIN)[0] for rid in ids[:3]] == ['unknown'] * 3
    assert results.answer(ids[-1], '/card', 'token', LOGIN) == ('done', (200, 'text/html', b'saved'))
    clock.now += KEEP_SECONDS
    assert results.answer(ids[-1], '/card', 'token', LOGIN) == ('unknown', None)


def test_a_long_request_that_ends_last_keeps_its_reply():
    clock = Clock()
    results = PageResults(clock)
    long = request_id()
    request = results.begin(long, '/card', 'token', LOGIN)
    others = [request_id() for _ in range(KEEP)]
    for rid in others:
        other = results.begin(rid, '/card', 'token', LOGIN)
        results.record(other, 200, 'text/html', b'saved')
        results.finish(other, raised=False, expired=False)
    # The same clock reading for all, as on a coarse clock: the order they end decides.
    results.record(request, 200, 'text/html', b'long')
    results.finish(request, raised=False, expired=False)
    assert results.answer(long, '/card', 'token', LOGIN) == ('done', (200, 'text/html', b'long'))
    assert results.answer(others[0], '/card', 'token', LOGIN) == ('unknown', None)
    assert results.answer(others[1], '/card', 'token', LOGIN)[0] == 'done'


def test_a_running_request_is_never_dropped_and_its_id_runs_once():
    clock = Clock()
    results = PageResults(clock)
    running = request_id()
    request = results.begin(running, '/', 'token', LOGIN)
    assert results.begin(running, '/', 'token', LOGIN) is None
    for _ in range(KEEP + 5):
        other = results.begin(request_id(), '/', 'token', LOGIN)
        results.finish(other, raised=False, expired=True)
    clock.now += 2 * KEEP_SECONDS
    assert results.answer(running, '/', 'token', LOGIN, wait=0) == ('working', None)
    results.record(request, 200, 'text/html', b'unlocked')
    results.finish(request, raised=False, expired=False)
    assert results.answer(running, '/', 'token', LOGIN) == ('done', (200, 'text/html', b'unlocked'))


@pytest.mark.parametrize('reply, raised, expired, cut, outcome', [
    (True, False, False, False, 'done'),
    (True, True, True, False, 'done'),     # The reply was kept before its write failed.
    (True, False, False, True, 'none'),    # A refusal of a form that did not arrive whole.
    (False, True, False, True, 'none'),    # The form's read failed.
    (False, False, True, False, 'none'),   # Stopped at the deadline before any work.
    (False, True, True, False, 'unknown'),  # The handler failed: the broker cannot say.
    (False, False, False, False, 'unknown'),
])
def test_what_an_ended_request_answers(reply, raised, expired, cut, outcome):
    results = PageResults()
    rid = request_id()
    request = results.begin(rid, '/url', 'token', LOGIN)
    if reply:
        results.record(request, 200, 'text/html', b'page')
    if cut:
        results.cut(request)
    waiting = {}
    asker = threading.Thread(target=lambda: waiting.update(
        answer=results.answer(rid, '/url', 'token', LOGIN, wait=5)))
    asker.start()
    results.finish(request, raised=raised, expired=expired)
    asker.join(5)
    assert waiting['answer'][0] == outcome
    assert results.answer(rid, '/url', 'token', LOGIN)[0] == outcome
    # Whatever it answers, a request ID runs once.
    assert results.begin(rid, '/url', 'token', LOGIN) is None


# The page script's ask loop, in Node with a virtual clock: every ask stalls until its own time limit,
# fails at once, or hears "working" for a while and then nothing.
ASK_LOOP = r"""
let now = 0;
const timers = [];
globalThis.performance = {now: () => now};
globalThis.setTimeout = (resume, ms) => timers.push([now + ms, resume]);
AbortSignal.timeout = ms => ({ms});
const answers = JSON.parse(require("fs").readFileSync(0, "utf8"));
let asks = 0;
globalThis.fetch = (url, options) => new Promise((resolve, reject) => {
  const answer = answers[Math.min(asks++, answers.length - 1)];
  if (answer === "stall") timers.push([now + options.signal.ms, () => reject(new Error("timeout"))]);
  else if (answer === "fail") reject(new Error("network"));
  else timers.push([now + 1000, () => resolve({headers: {get: () => answer}})]);
});
class NothingDone extends Error {}
async function brokerPage() { throw new Error(); }
__ASK__
(async () => {
  let ended = false;
  askAgain("/card?token=t", "id").catch(() => null).finally(() => { ended = true; });
  while (!ended) {
    await new Promise(resolve => setImmediate(resolve));
    if (ended || !timers.length) break;
    timers.sort((a, b) => a[0] - b[0]);
    const [at, run] = timers.shift();
    now = at;
    run();
  }
  process.stdout.write(JSON.stringify({gave_up_at: now, asks}));
})();
"""


@pytest.mark.parametrize('answers, last_answer', [(['stall'], 0), (['fail'], 0),
                                                  (['working', 'working', 'stall'], 2250)])
def test_the_page_gives_up_a_minute_after_the_last_answer_never_later(answers, last_answer):
    """0.67.1 gave up at about 62 s: the pause after the last ask ran past the minute (A5)."""
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js runs the page script checks')
    script = portal.SCRIPT
    ask = script[script.index('  async function askAgain('):script.index('  // One same-origin POST')]
    run = subprocess.run([node, '-e', ASK_LOOP.replace('__ASK__', ask)], input=json.dumps(answers),
                         capture_output=True, text=True, timeout=30, check=True)
    outcome = json.loads(run.stdout)
    assert last_answer + 59000 <= outcome['gave_up_at'] <= last_answer + 60000, outcome
