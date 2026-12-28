"""Isolated synthetic Chromium. Never uses a user desktop/profile or real vault."""
import base64
import json
import shutil
import socket as sockets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from pykeepass.exceptions import CredentialsError
from akdbx.broker import Broker
from akdbx.web_unlock import SETUP_HIDDEN, SETUP_SHOWN, start_unlock_server
from test_broker import Entry, RecordingTyper, Vault
from test_cards import CARD, begin as begin_card, post as post_card
from test_target import isolated_x11
from test_target_chromium import synthetic_chromium, wait_for
from test_web_unlock import call
from test_windows_unlock import certificates  # noqa: F401
from test_identities import begin as begin_identity
from test_totp import KEY, prepare as prepare_totp
from test_writes import begin as begin_password, deployed, template


# The page script's request ID on a form, and its ask for a lost reply.
PAGE_HEADERS = ('X-Akdbx-Request', 'X-Akdbx-Result')


def cut_post(socket, path, body, headers):
    """Send a form that stops before its end, as a dropped connection does."""
    client = sockets.socket(sockets.AF_UNIX, sockets.SOCK_STREAM)
    client.settimeout(12)
    try:
        client.connect(str(socket))
        lines = [f'POST {path} HTTP/1.1', 'Host: localhost', 'Tailscale-User-Login: owner@example.test',
                 'Content-Type: application/x-www-form-urlencoded', f'Content-Length: {len(body) + 10}']
        lines += [f'{name}: {value}' for name, value in headers.items()]
        client.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode() + body)
        client.shutdown(sockets.SHUT_WR)
        while client.recv(4096):
            pass
    finally:
        client.close()


def start_bridge(socket):
    class Bridge(BaseHTTPRequestHandler):
        # Only this disposable loopback listener adds a synthetic identity.
        def route(self):
            length = int(self.headers.get('Content-Length', 0))
            assert 0 <= length <= 49152
            body = self.rfile.read(length) if length else None
            asked = {name: self.headers[name] for name in PAGE_HEADERS if name in self.headers}
            posting = self.command == 'POST'
            stall = getattr(self.server, 'stall_ask', None)
            if stall is not None and 'X-Akdbx-Result' in asked and not getattr(self.server, 'stalled', False):
                # The first ask stalls on the way: no answer while the test runs.
                self.server.stalled = True
                stall.wait(60)
                self.close_connection = True
                return
            if posting and (getattr(self.server, 'lose_request', False) or getattr(self.server, 'cut_request', False)):
                # The form never reaches the broker, or reaches it only in part;
                # either way the browser gets no reply.
                if getattr(self.server, 'cut_request', False):
                    cut_post(socket, self.path, body or b'', asked)
                self.close_connection = True
                return
            # The unlock form posts multipart when it has a key file field.
            code, headers, page = call(socket, self.command, self.path, body, timeout=12,
                                       content_type=self.headers.get('Content-Type',
                                                                     'application/x-www-form-urlencoded'),
                                       headers=asked)
            self.send_response(code)
            for key, value in headers.items():
                if key.lower() not in {'server', 'date'}:
                    self.send_header(key, value)
            self.end_headers()
            if posting and getattr(self.server, 'drop_response', False):
                # Deliver headers but truncate the response after the server
                # acts, so the browser never gets the whole reply to its POST.
                self.wfile.write(page[:16])
                self.close_connection = True
                return
            self.wfile.write(page)

        do_GET = do_POST = route

        def log_message(self, *_args):
            pass

    bridge = ThreadingHTTPServer(('127.0.0.1', 0), Bridge)
    worker = threading.Thread(target=bridge.serve_forever, daemon=True)
    worker.start()
    return bridge, worker


@pytest.fixture
def portal_lab(tmp_path):
    entered = threading.Event()
    release = threading.Event()
    attempts = []
    broker = Broker(None, RecordingTyper())

    def opener(*_args):
        attempts.append('attempt')  # No submitted value is inspected or retained.
        entered.set()
        assert release.wait(8), 'synthetic request gate expired'
        if len(attempts) == 1:
            raise CredentialsError('synthetic failure')
        return Vault([Entry()])

    socket = tmp_path / 'private' / 'portal.sock'
    server, url = start_unlock_server(broker, tmp_path / 'unused.kdbx', None,
                                      socket, 'http://127.0.0.1', opener=opener)

    bridge, worker = start_bridge(socket)
    parts = urlsplit(url)
    address = f'http://127.0.0.1:{bridge.server_port}{parts.path}?{parts.query}'
    try:
        yield address, entered, release, attempts, broker, bridge
    finally:
        release.set()
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)
        server.shutdown()
        server.server_close()


def navigate(cdp, session, address):
    cdp.call('Page.navigate', {'url': address}, session)
    wait_for(cdp, session, "document.readyState === 'complete' && document.title === 'AKDBX: Unlock vault'")


def test_background_drift_redraws_at_most_five_times_a_second(synthetic_chromium, portal_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    navigate(cdp, session, portal_lab[0])
    # Each new position of a light redraws the blurred sheet above it, so count the positions in two
    # seconds of animation time, at the start and at the fastest part, and compare the two lights.
    changes = cdp.evaluate("""(() => {
      const lights = [...document.querySelectorAll('.light')];
      const animations = lights.map(light => light.getAnimations()[0]);
      animations.forEach(animation => animation.pause());
      return [0, 11000].map(start => lights.map((light, i) => {
        const at = []; let last = null;
        for (let t = start + 5; t < start + 2000; t += 10) {
          animations[i].currentTime = t;
          const now = getComputedStyle(light).transform;
          if (last !== null && now !== last) at.push(t);
          last = now;
        }
        return at;
      }));
    })()""", session)
    for first, second in changes:
        assert 1 <= len(first) <= 10
        assert first == second  # The lights move together, so they share each redraw.


@pytest.mark.parametrize('reduced', [False, True])
def test_unlock_visibility_pending_failure_and_success(synthetic_chromium, portal_lab, tmp_path, reduced):
    _, _, cdp, session, _, _ = synthetic_chromium
    address, entered, release, attempts, broker, _ = portal_lab
    cdp.call('Emulation.setDeviceMetricsOverride', {
        'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}, session)
    cdp.call('Emulation.setEmulatedMedia', {'features': [
        {'name': 'prefers-reduced-motion', 'value': 'reduce' if reduced else 'no-preference'}]}, session)
    navigate(cdp, session, address)
    wait_for(cdp, session, "document.getAnimations().every(a => a.effect.getTiming().iterations === Infinity || a.playState === 'finished')")
    assert cdp.evaluate("document.querySelector('h1').textContent", session) == 'Unlock vault'
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'password'
    assert cdp.evaluate("document.querySelector('[data-password-toggle]').getAttribute('aria-label')", session) == 'Show master password'
    # Native validation must not start a pending state or a request.
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    assert not attempts
    assert cdp.evaluate("document.querySelector('.unlock-submit').disabled", session) is False
    # Activate the eye by keyboard, including when its SVG is the click target.
    cdp.evaluate("document.querySelector('[data-password-toggle]').focus()", session)
    cdp.call('Input.dispatchKeyEvent', {'type': 'keyDown', 'key': ' ', 'code': 'Space', 'windowsVirtualKeyCode': 32}, session)
    cdp.call('Input.dispatchKeyEvent', {'type': 'keyUp', 'key': ' ', 'code': 'Space', 'windowsVirtualKeyCode': 32}, session)
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'text'
    assert cdp.evaluate("document.querySelector('[data-password-toggle]').getAttribute('aria-pressed')", session) == 'true'
    cdp.evaluate("document.querySelector('.password-toggle svg').dispatchEvent(new MouseEvent('click', {bubbles:true}))", session)
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'password'
    # Input is public synthetic text. Tests never read/return a password value.
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': 'public-synthetic-test-only'}, session)
    rect = cdp.evaluate("(() => {const r=document.querySelector('.unlock-submit').getBoundingClientRect();return [r.width,r.height]})()", session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    assert entered.wait(3)
    pending = cdp.evaluate("""(() => {
      const form=document.querySelector('form'), button=form.querySelector('.unlock-submit');
      const bar=button.querySelector('[role=progressbar]'), r=button.getBoundingClientRect();
      const b=bar.getBoundingClientRect(), style=getComputedStyle(button);
      const duplicate=new Event('submit',{bubbles:true,cancelable:true});
      form.dispatchEvent(duplicate);
      return {busy:form.getAttribute('aria-busy'),disabled:button.disabled,
        pressed:button.classList.contains('is-pending'),label:button.innerText,
        barVisible:!bar.hidden,indeterminate:!bar.hasAttribute('aria-valuenow'),
        size:[r.width,r.height],contained:b.left>=r.left&&b.right<=r.right&&b.top>=r.top&&b.bottom<=r.bottom,
        clipped:style.overflow==='hidden',radius:style.borderRadius,opacity:style.opacity,
        buttonTransform:style.transform,sheetTransform:getComputedStyle(document.querySelector('.sheet')).transform,
        fieldTransform:getComputedStyle(document.querySelector('.field')).transform,
        buttonRect:[r.left,r.top,r.right,r.bottom],barRect:[b.left,b.top,b.right,b.bottom],
        animation:getComputedStyle(bar,'::before').animationName,
        outsideBusy:!document.querySelector('#unlock-status').closest('[aria-busy=true]'),
        status:document.querySelector('#unlock-status').textContent,
        duplicatePrevented:duplicate.defaultPrevented,
        noOverflow:document.documentElement.scrollWidth<=innerWidth};
    })()""", session)
    (tmp_path / 'synthetic-pending.json').write_text(json.dumps(pending, indent=2))
    assert pending['busy'] == 'true' and pending['disabled'] and pending['pressed']
    assert pending['size'] == rect
    assert pending['barVisible'] and pending['contained'] and pending['clipped'] and pending['indeterminate']
    assert pending['opacity'] == '1' and pending['radius'] == '13px'
    assert pending['outsideBusy'] and pending['duplicatePrevented'] and pending['noOverflow']
    assert pending['label'] == 'Unlocking…'
    assert pending['status'] == 'Unlocking the vault. Please wait.'
    assert pending['animation'] == ('none' if reduced else 'unlock-loading')
    motion = cdp.call('Runtime.evaluate', {
        'expression': """(async () => {
          const bar=document.querySelector('.unlock-progress');
          const first=getComputedStyle(bar,'::before').transform;
          // The eased bar barely moves in its first frames; sample well apart.
          await new Promise(resolve => setTimeout(resolve, 300));
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
          return {first,last:getComputedStyle(bar,'::before').transform};
        })()""", 'awaitPromise': True, 'returnByValue': True}, session)
    assert 'exceptionDetails' not in motion
    positions = motion['result']['value']
    assert (positions['first'] == positions['last']) is reduced
    assert attempts == ['attempt'] and broker.locked
    # Capture only presentation: the synthetic input is hidden on submission.
    shot = cdp.call('Page.captureScreenshot', {'format': 'png'}, session)
    (tmp_path / 'synthetic-pending.png').write_bytes(base64.b64decode(shot['data']))
    (tmp_path / 'synthetic-pending.json').write_text(json.dumps(pending, indent=2))
    release.set()
    wait_for(cdp, session, "!!document.querySelector('[role=alert]') && !document.querySelector('.unlock-submit').disabled")
    assert broker.locked and len(attempts) == 1
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'password'
    assert cdp.evaluate("document.querySelector('#password').hasAttribute('value')", session) is False
    assert cdp.evaluate("document.querySelector('#password').checkValidity()", session) is False
    assert cdp.evaluate("document.querySelector('.unlock-progress').hidden", session) is True
    assert cdp.evaluate("document.querySelector('form').getAttribute('aria-busy')", session) is None
    assert cdp.evaluate("document.querySelector('[role=alert]').textContent", session).startswith('Could not unlock')
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': 'public-synthetic-test-only'}, session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    assert not broker.locked and len(attempts) == 2
    assert cdp.evaluate("document.querySelector('.sheet').textContent.includes('The broker is ready.')", session)
    assert cdp.evaluate("document.querySelector('form') === null", session)


def test_csp_blocks_unapproved_scripts_and_history_restores_controls(synthetic_chromium, portal_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    address, _, _, attempts, _, _ = portal_lab
    navigate(cdp, session, address)
    # Executed via DOM insertion, so Chrome enforces the real response CSP.
    cdp.evaluate("""(() => {
      const script=document.createElement('script');
      script.textContent='window.unapprovedScriptRan=true';document.body.append(script);
      const button=document.createElement('button');
      button.setAttribute('onclick','window.unapprovedHandlerRan=true');
      document.body.append(button);button.click();button.remove();
    })()""", session)
    assert cdp.evaluate("window.unapprovedScriptRan === undefined && window.unapprovedHandlerRan === undefined", session)
    # The hash-authorized script must still work under the same CSP.
    cdp.evaluate("document.querySelector('[data-password-toggle]').click()", session)
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'text'
    # Simulate a back/forward-cache pageshow after an interrupted request.
    cdp.evaluate("""(() => {
      document.querySelector('form').setAttribute('aria-busy','true');
      const b=document.querySelector('.unlock-submit');b.disabled=true;b.classList.add('is-pending');
      b.querySelector('.unlock-progress').hidden=false;
      window.dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));
    })()""", session)
    assert cdp.evaluate("document.querySelector('#password').type", session) == 'password'
    assert cdp.evaluate("!document.querySelector('.unlock-submit').disabled && document.querySelector('.unlock-progress').hidden && !document.querySelector('.unlock-submit').classList.contains('is-pending')", session)
    assert cdp.evaluate("document.querySelector('form').hasAttribute('aria-busy')", session) is False
    assert not attempts


def test_a_lost_unlock_reply_shows_the_brokers_result(synthetic_chromium, portal_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    address, _, release, attempts, broker, bridge = portal_lab
    navigate(cdp, session, address)
    release.set()
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': 'public-synthetic-test-only'}, session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "!!document.querySelector('[role=alert]')")
    # The next POST unlocks the synthetic broker, but its reply is lost: the
    # page asks the broker again and shows the real result (until 0.67.0 it
    # said "not confirmed").
    bridge.drop_response = True
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': 'public-synthetic-test-only'}, session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    assert not broker.locked and len(attempts) == 2
    assert cdp.evaluate("document.querySelector('.sheet').textContent.includes('The broker is ready.')", session)
    assert cdp.evaluate("document.querySelector('form') === null", session)


@pytest.mark.parametrize('mode, text', [
    # The broker never got the form: it cannot say, so the page says so.
    ('lose_request', 'Unlock result not confirmed. Check its status before trying again.'),
    # The broker got only part of the form and did nothing.
    ('cut_request', 'Nothing was changed. The request was interrupted. Try again.'),
])
def test_an_unlock_without_a_result_restores_the_controls(synthetic_chromium, portal_lab, mode, text):
    _, _, cdp, session, _, _ = synthetic_chromium
    address, _, release, attempts, broker, bridge = portal_lab
    navigate(cdp, session, address)
    release.set()
    setattr(bridge, mode, True)
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': 'public-synthetic-test-only'}, session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('#unlock-status').classList.contains('is-error')")
    assert broker.locked and not attempts
    assert cdp.evaluate("document.querySelector('[role=alert]') === null", session)
    assert cdp.evaluate("document.querySelector('#unlock-status').textContent", session) == text
    assert cdp.evaluate("!document.querySelector('.unlock-submit').disabled && document.querySelector('.unlock-progress').hidden", session)
    assert cdp.evaluate("document.querySelector('#password').checkValidity()", session) is False
    assert cdp.evaluate("getComputedStyle(document.querySelector('#unlock-status')).position", session) == 'static'


@pytest.fixture
def card_lab(deployed):
    broker, _, _, socket = deployed
    entered, release = threading.Event(), threading.Event()
    original = broker.cards.submit

    def gated(*args, **kwargs):
        # Hold the save so the busy state can be observed; no value is read.
        entered.set()
        assert release.wait(8), 'synthetic save gate expired'
        return original(*args, **kwargs)

    broker.cards.submit = gated
    bridge, worker = start_bridge(socket)
    try:
        yield broker, socket, f'http://127.0.0.1:{bridge.server_port}', entered, release
    finally:
        release.set()
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)


def open_card_page(cdp, session, base, prepared):
    parts = urlsplit(prepared['private_url'])
    cdp.call('Page.navigate', {'url': base + parts.path + '?' + parts.query}, session)
    wait_for(cdp, session, "document.readyState === 'complete' && document.title === 'AKDBX: Save card'")


def enter(cdp, session, values):
    # Public synthetic test values only; tests never read a card value back.
    for key, text in values.items():
        cdp.evaluate(f"document.getElementById('{key}').value = ''", session)
        cdp.evaluate(f"document.getElementById('{key}').focus()", session)
        cdp.call('Input.insertText', {'text': text}, session)


def saved_screen(cdp, session):
    """The small saved screen: the result page's sheet, with no form left."""
    wait_for(cdp, session, "document.querySelector('[data-save-result=saved]') !== null")
    return cdp.evaluate("""(() => { const sheet = document.querySelector('main > .sheet');
      return {forms: sheet.querySelectorAll('form, input, select, button, #page-expiry, dl').length,
        heading: document.getElementById('portal-title').textContent, tab: document.title,
        focused: document.activeElement === document.getElementById('portal-title'),
        role: document.getElementById('save-result').getAttribute('role'),
        lines: [...sheet.querySelectorAll('#save-result p')].map(p => p.textContent)}; })()""", session)


def button(cdp, session):
    return cdp.evaluate("""(() => { const b = document.querySelector('.portal-submit');
      return {disabled: b.disabled, pending: b.classList.contains('is-pending'), done: b.classList.contains('is-done'),
        error: b.classList.contains('is-error'), label: b.querySelector('.button-label').textContent,
        bar: !b.querySelector('.portal-progress').hidden, busy: b.form.getAttribute('aria-busy'),
        status: document.getElementById('save-status').textContent}; })()""", session)


def test_card_page_checks_details_then_shows_busy_and_saved_states(synthetic_chromium, card_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, _, base, entered, release = card_lab
    prepared = begin_card(broker)
    open_card_page(cdp, session, base, prepared)
    assert cdp.evaluate("document.getElementById('title').value", session) == 'Synthetic Visa'
    assert cdp.evaluate("[...document.querySelectorAll('#group option')].map(o => [o.value, o.selected])", session) == [
        ['', False], ['Web', True]]
    enter(cdp, session, dict(CARD, number='4111 1111 1111 1112', month='13', csc='12'))
    assert cdp.evaluate("document.getElementById('card-brand').textContent", session) == 'Detected brand: Visa.'
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    # The page refuses the checksum, month and code itself; nothing is sent.
    assert cdp.evaluate("[...document.querySelectorAll('.field-error:not([hidden])')].map(e => e.id)", session) == [
        'number-error', 'month-error', 'csc-error']
    assert cdp.evaluate("document.activeElement.id", session) == 'number'
    assert not entered.wait(.3)
    assert button(cdp, session)['status'] == 'Check the marked card details.'
    enter(cdp, session, dict(number=CARD['number'], month=CARD['month'], csc=CARD['csc']))
    assert cdp.evaluate("document.querySelectorAll('.field-error:not([hidden])').length", session) == 0
    cdp.evaluate("document.getElementById('title').value = 'Synthetic travel card'", session)
    cdp.evaluate("document.getElementById('group').value = ''", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    assert entered.wait(3)
    pending = button(cdp, session)
    assert pending['disabled'] and pending['pending'] and pending['bar'] and pending['busy'] == 'true'
    assert pending['label'] == 'Saving card\u2026'
    release.set()
    # The page ends on the small saved screen: no form, fields or expiry note.
    assert saved_screen(cdp, session) == dict(
        forms=0, heading='Success', tab='AKDBX: Success', focused=True, role='status',
        lines=['Card saved to vault. You may close this page.',
               'Saved as \u201cSynthetic travel card\u201d in Top level (no folder).'])
    assert broker.dispatch(dict(action='write-status', write_handle=prepared['write_handle'])) == dict(
        ok=True, state='saved', title='Synthetic travel card', group='')


def test_save_page_shows_its_expiry_in_the_viewer_time_zone(synthetic_chromium, card_lab):
    from datetime import datetime, timedelta, timezone
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, _, base, _, _ = card_lab
    prepared = begin_card(broker, valid_minutes=25)
    cdp.call('Emulation.setTimezoneOverride', {'timezoneId': 'Asia/Kolkata'}, session)
    try:
        open_card_page(cdp, session, base, prepared)
        shown = cdp.evaluate("[document.querySelector('time[data-local-time]').getAttribute('datetime'),"
                             " document.getElementById('page-expiry').textContent]", session)
    finally:
        cdp.call('Emulation.setTimezoneOverride', {'timezoneId': ''}, session)
    local = datetime.strptime(prepared['expires_at'], '%Y-%m-%dT%H:%M:%SZ').replace(
        tzinfo=timezone.utc) + timedelta(hours=5, minutes=30)
    assert shown[0] == prepared['expires_at']
    # India has no daylight saving time: UTC+5:30 all year.
    assert 'UTC' not in shown[1] and 'GMT+5:30' in shown[1]
    assert any(local.strftime(form) in shown[1] for form in ('%H:%M', '%I:%M'))
    assert shown[1].startswith('This page works until ') and shown[1].endswith('It stops sooner if the vault locks. After that, ask for a new save page.')


def test_card_page_shows_broker_refusal_and_vault_change(synthetic_chromium, card_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, socket, base, _, release = card_lab
    release.set()
    first = begin_card(broker)
    assert post_card(socket, first)[0] == 200
    # A duplicate title passes the page checks but the broker refuses it.
    duplicate = begin_card(broker)
    open_card_page(cdp, session, base, duplicate)
    enter(cdp, session, CARD)
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    wait_for(cdp, session, "document.getElementById('save-status').classList.contains('is-error')")
    refused = button(cdp, session)
    assert not refused['disabled'] and not refused['error'] and refused['label'] == 'Save card'
    assert refused['status'] == 'A card with this title already exists in this group. Choose another title.'
    # Another save changes the vault; this page can no longer save.
    other = begin_card(broker, metadata=dict(title='Synthetic other card', group='Web'))
    assert post_card(socket, other)[0] == 200
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('.portal-submit').classList.contains('is-error')")
    changed = button(cdp, session)
    assert changed['disabled'] and changed['label'] == 'Vault changed'
    assert cdp.evaluate("[document.getElementById('portal-title').textContent, document.title]", session) == [
        'Failure', 'AKDBX: Failure']
    assert changed['status'].startswith('The vault changed after this page opened')


SAVES = {
    # kind: (prepare, gated broker method, page title, idle label, busy label, synthetic input)
    'identity': (lambda broker: begin_identity(broker, fields=['tel']), ('identities', 'submit'),
                 'Save identity', 'Save identity', 'Saving identity\u2026', {'tel': '+49 000 000001'}),
    'identity-update': (lambda broker: prepare_identity_update(broker), ('identities', 'submit'),
                        'Update identity', 'Update identity', 'Saving identity\u2026', {'tel': '+49 000 000002'}),
    'password': (begin_password, ('writes', 'submit'), 'Confirm password', 'Save password',
                 'Saving password\u2026', {'password': 'public-synthetic-pass', 'confirmation': 'public-synthetic-pass'}),
    'totp': (prepare_totp, ('writes', 'submit_totp'), 'Confirm authenticator', 'Save authenticator',
             'Saving authenticator\u2026', {'setup': KEY}),
}


def prepare_identity_update(broker):
    from akdbx.identities import IdentityManager
    saved = begin_identity(broker, fields=['email'])
    # Save directly (bypassing the test gate), then select it for an update.
    op = broker.writes.operations[saved['write_handle']]
    assert IdentityManager.submit(broker.identities, op, {'email': 'synthetic-only@example.test'}, True)['ok']
    handle = broker.dispatch(dict(action='search-identities', identity_protocol=1, query=''))['entries'][0]['handle']
    return broker.dispatch(dict(action='update-identity', identity_protocol=1, handle=handle, fields=['tel'],
                                metadata=dict(title='Sample shipping', group='Web')))


@pytest.fixture
def save_lab(deployed, request):
    broker, _, _, socket = deployed
    entered, release = threading.Event(), threading.Event()
    owner, name = SAVES[request.param][1]
    target = getattr(broker, owner)
    original = getattr(target, name)

    def gated(*args, **kwargs):
        # Hold the save so the busy state can be observed; no value is read.
        entered.set()
        assert release.wait(8), 'synthetic save gate expired'
        return original(*args, **kwargs)

    setattr(target, name, gated)
    bridge, worker = start_bridge(socket)
    try:
        yield request.param, broker, socket, f'http://127.0.0.1:{bridge.server_port}', entered, release
    finally:
        release.set()
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)


def open_save_page(cdp, session, base, prepared, title):
    parts = urlsplit(prepared['private_url'])
    cdp.call('Page.navigate', {'url': base + parts.path + '?' + parts.query}, session)
    wait_for(cdp, session, f"document.readyState === 'complete' && document.title === 'AKDBX: {title}'")


@pytest.mark.parametrize('save_lab', list(SAVES), indirect=True)
def test_save_pages_share_the_busy_state_and_saved_screen(synthetic_chromium, save_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    kind, broker, _, base, entered, release = save_lab
    prepare, _, title, idle, busy, values = SAVES[kind]
    prepared = prepare(broker)
    open_save_page(cdp, session, base, prepared, title)
    assert button(cdp, session)['label'] == idle
    if kind.startswith('identity'):
        # Only the editable title and the requested field are on the page.
        assert cdp.evaluate("[...document.querySelectorAll('form input[name]')].map(i => i.name)", session) == [
            'title', 'tel', 'confirmed']
    enter(cdp, session, values)
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    assert entered.wait(3)
    pending = button(cdp, session)
    assert pending['disabled'] and pending['pending'] and pending['bar'] and pending['busy'] == 'true'
    assert pending['label'] == busy and pending['status'] == 'Saving. Please wait.'
    release.set()
    subject = {'identity': 'Identity', 'identity-update': 'Identity', 'password': 'Password', 'totp': 'Authenticator'}[kind]
    # Every save page ends on the same small saved screen as a card.
    assert saved_screen(cdp, session) == dict(
        forms=0, heading='Success', tab='AKDBX: Success', focused=True, role='status',
        lines=[f'{subject} saved to vault. You may close this page.']
        + (['Saved as \u201cSample shipping\u201d in Web.'] if subject == 'Identity' else []))
    assert broker.dispatch(dict(action='write-status', write_handle=prepared['write_handle']))['state'] == 'saved'


@pytest.mark.parametrize('save_lab', ['identity'], indirect=True)
def test_private_birth_date_page_keeps_a_correction_out_of_the_receipt(synthetic_chromium, save_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    _, broker, _, base, _, release = save_lab
    release.set()
    prepared = begin_identity(broker, fields=['bday'])
    open_save_page(cdp, session, base, prepared, 'Save identity')
    assert cdp.evaluate("""[...document.querySelectorAll('form input[name]')].map(i=>i.name)""", session) == [
        'title', 'bday', 'confirmed']
    assert cdp.evaluate("""document.getElementById('bday').type === 'date' &&
        document.getElementById('bday').autocomplete === 'off'""", session)
    cdp.evaluate("""document.getElementById('bday').value='9999-01-01';
        document.querySelector('[name=confirmed]').click();document.querySelector('.portal-submit').click()""", session)
    wait_for(cdp, session, "document.body.innerText.includes('valid date of birth')")
    assert cdp.evaluate("!document.body.innerText.includes('9999')", session)
    cdp.evaluate("""document.getElementById('bday').value='2000-02-29';
        document.querySelector('.portal-submit').click()""", session)
    result = saved_screen(cdp, session)
    assert not result['forms'] and result['heading'] == 'Success' and '2000' not in str(result)
    assert broker.dispatch(dict(action='write-status', write_handle=prepared['write_handle']))['state'] == 'saved'


@pytest.mark.parametrize('save_lab', ['password'], indirect=True)
def test_save_page_keeps_a_correctable_form_and_shows_a_final_error(synthetic_chromium, save_lab):
    _, _, cdp, session, _, _ = synthetic_chromium
    kind, broker, socket, base, _, release = save_lab
    release.set()
    prepared = begin_password(broker)
    open_save_page(cdp, session, base, prepared, SAVES[kind][2])
    enter(cdp, session, {'password': 'public-synthetic-pass', 'confirmation': 'public-synthetic-other'})
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    wait_for(cdp, session, "document.getElementById('save-status').classList.contains('is-error')")
    refused = button(cdp, session)
    assert not refused['disabled'] and not refused['error'] and refused['label'] == 'Save password'
    assert refused['status'] == 'confirm destination and matching safe nonempty passwords'
    # The agent cancels the page; the next save shows the dashed error state.
    broker.dispatch(dict(action='cancel-write', write_handle=prepared['write_handle']))
    enter(cdp, session, {'password': 'public-synthetic-pass', 'confirmation': 'public-synthetic-pass'})
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('.portal-submit').classList.contains('is-error')")
    cancelled = button(cdp, session)
    assert cancelled['disabled'] and cancelled['label'] == 'Cancelled'
    assert cancelled['status'] == 'This page was cancelled. Ask for a new save page.'
    assert cdp.evaluate("document.getElementById('portal-title').textContent", session) == 'Failure'


def tap(cdp, session, x, y):
    cdp.call('Input.dispatchTouchEvent', {'type': 'touchStart', 'touchPoints': [{'x': x, 'y': y}]}, session)
    cdp.call('Input.dispatchTouchEvent', {'type': 'touchEnd', 'touchPoints': []}, session)


def test_new_entry_page_takes_a_tap_anywhere_in_a_box_and_saves_a_typed_site(synthetic_chromium, password_page):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, _, base = password_page
    prepared = broker.dispatch(dict(action='create-entry'))
    cdp.call('Emulation.setDeviceMetricsOverride', {'width': 390, 'height': 1200, 'deviceScaleFactor': 2, 'mobile': True}, session)
    cdp.call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 1}, session)
    open_save_page(cdp, session, base, prepared, 'New Credential')
    # A touch screen gets no backdrop blur and no drifting light.
    assert cdp.evaluate("matchMedia('(hover: none) and (pointer: coarse)').matches", session)
    assert cdp.evaluate("[...document.querySelectorAll('*')].filter(e => getComputedStyle(e).backdropFilter !== 'none').length", session) == 0
    assert cdp.evaluate("[...document.querySelectorAll('.light')].map(e => getComputedStyle(e).animationName)", session) == ['none', 'none']
    # The boxes slide in; wait until they rest.
    wait_for(cdp, session, "document.getAnimations().filter(a => a.effect.getComputedTiming().iterations !== Infinity "
                           "&& a.playState === 'running').length === 0")
    assert cdp.evaluate("[...document.querySelectorAll('form .field')].map(f => f.querySelector('input,select').id)", session) == [
        'title', 'group', 'username', 'password', 'url']
    assert cdp.evaluate("document.querySelectorAll('input[type=password]').length", session) == 1
    # The box is taller than its input; a tap on the padding below the input must focus it, and a tap
    # there while it is focused must not take the focus away (that closes the phone's keyboard).
    box = "(() => { const r = document.getElementById('%s').closest('.field').getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; })()"
    # The group list fills its whole box, label included: a tap on its top edge reaches it.
    left, top, width, height = cdp.evaluate(box % 'group', session)
    for y in (top + 2, top + 12, top + height - 3):
        tap(cdp, session, left + width / 2, y)
        assert cdp.evaluate('document.activeElement.id', session) == 'group'
        cdp.evaluate('document.activeElement.blur()', session)
    for name in ('title', 'username', 'password', 'url'):
        left, top, width, height = cdp.evaluate(box % name, session)
        tap(cdp, session, left + width / 2, top + height - 3)
        assert cdp.evaluate('document.activeElement.id', session) == name
        tap(cdp, session, left + 16, top + height - 3)
        assert cdp.evaluate('document.activeElement.id', session) == name
    enter(cdp, session, {'title': 'My X', 'username': 'me', 'password': 'public-synthetic-pass', 'url': 'x.com'})
    # The top level is already chosen; the entry is saved there unless another group is picked.
    assert cdp.evaluate("document.getElementById('group').value", session) == ''
    cdp.evaluate("document.getElementById('group').value = 'Web'", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    saved_screen(cdp, session)
    found = broker.dispatch({'action': 'search', 'query': 'My X'})['entries']
    assert [(e['title'], e['username'], e['url'], e['group']) for e in found] == [('My X', 'me', 'https://x.com/', 'Web')]


@pytest.fixture
def password_page(deployed):
    broker, _, _, socket = deployed
    bridge, worker = start_bridge(socket)
    try:
        yield broker, bridge, f'http://127.0.0.1:{bridge.server_port}'
    finally:
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)


@pytest.mark.parametrize('mode', ['drop_response', 'lose_request', 'cut_request'])
def test_a_save_page_that_lost_its_reply_shows_what_the_broker_knows(synthetic_chromium, password_page, mode):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, bridge, base = password_page
    prepare, _, title, idle, _, values = SAVES['password']
    prepared = prepare(broker)
    open_save_page(cdp, session, base, prepared, title)
    enter(cdp, session, values)
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    setattr(bridge, mode, True)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)

    def state():
        return broker.dispatch(dict(action='write-status', write_handle=prepared['write_handle']))['state']
    if mode == 'drop_response':
        # The broker saved; the page asks again and ends on the saved screen.
        assert saved_screen(cdp, session)['lines'] == ['Password saved to vault. You may close this page.']
        assert state() == 'saved'
        return
    wait_for(cdp, session, "document.getElementById('save-status').classList.contains('is-error')")
    shown = button(cdp, session)
    assert not shown['disabled'] and not shown['error'] and shown['label'] == idle
    assert shown['status'] == ('Save result not confirmed. Ask for the save status before you try again.'
                               if mode == 'lose_request' else
                               'Nothing was saved: the request stopped before the save started. Try again.')
    assert state() == 'pending'


def test_a_save_page_whose_ask_stalls_ends_it_and_asks_again(synthetic_chromium, password_page):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, bridge, base = password_page
    prepare, _, title, _, _, values = SAVES['password']
    prepared = prepare(broker)
    open_save_page(cdp, session, base, prepared, title)
    enter(cdp, session, values)
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    bridge.drop_response, bridge.stall_ask = True, threading.Event()
    try:
        cdp.evaluate("document.querySelector('.portal-submit').click()", session)
        # The first ask gets no answer; the page ends it after 20 seconds and asks again.
        deadline = time.monotonic() + 40
        while not cdp.evaluate("document.querySelector('[data-save-result=saved]') !== null", session):
            assert time.monotonic() < deadline, 'the page still waits for the stalled ask'
            time.sleep(.2)
        assert bridge.stalled
    finally:
        bridge.stall_ask.set()
    assert saved_screen(cdp, session)['lines'] == ['Password saved to vault. You may close this page.']


@pytest.fixture
def pairing_lab(deployed, tmp_path):
    """The pairing page behind a gated bridge that passes the page's own origin as the broker's public one."""
    from http.client import HTTPConnection
    from test_extension_route import attach
    broker, _, _, socket = deployed
    channel, _ = attach(broker, {}, paired=False)
    token = broker.extension._pairing_info(channel.digest)['url'].split('token=')[1]
    entered, release = threading.Event(), threading.Event()

    class UnixConnection(HTTPConnection):
        def connect(self):
            import socket as socket_module
            self.sock = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            self.sock.settimeout(12)
            self.sock.connect(str(socket))

    class Bridge(BaseHTTPRequestHandler):
        def route(self):
            length = int(self.headers.get('Content-Length', 0))
            assert 0 <= length <= 4096
            body = self.rfile.read(length) if length else None
            headers = {'Tailscale-User-Login': 'owner@example.test'}
            if self.command == 'POST':
                # Hold the request so the busy state can be observed; no value is read.
                entered.set()
                assert release.wait(8), 'synthetic pairing gate expired'
                bridge_origin = f'http://127.0.0.1:{self.server.server_port}'
                # Like a TLS front end: the browser's origin here is the broker's public origin.
                if self.headers.get('Origin') == bridge_origin:
                    headers['Origin'] = broker.writes.public_base
                headers['Content-Type'] = self.headers.get('Content-Type', '')
            connection = UnixConnection('localhost')
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            page = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in {'server', 'date'}:
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(page)
            connection.close()

        do_GET = do_POST = route

        def log_message(self, *_args):
            pass

    bridge = ThreadingHTTPServer(('127.0.0.1', 0), Bridge)
    worker = threading.Thread(target=bridge.serve_forever, daemon=True)
    worker.start()
    try:
        yield (broker, channel, f'http://127.0.0.1:{bridge.server_port}/extension/pair?token={token}',
               entered, release)
    finally:
        release.set()
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)


def pairing_button(cdp, session):
    return cdp.evaluate("""(() => { const b = document.querySelector('.portal-submit');
      return {disabled: b.disabled, pending: b.classList.contains('is-pending'), label: b.querySelector('.button-label').textContent,
        bar: !b.querySelector('.portal-progress').hidden, busy: b.form.getAttribute('aria-busy'),
        status: document.getElementById('unlock-status').textContent}; })()""", session)


def test_pairing_page_shows_the_unlock_busy_state_then_successfully_paired(synthetic_chromium, pairing_lab, tmp_path):
    from test_writes import MASTER
    _, _, cdp, session, _, _ = synthetic_chromium
    broker, channel, address, entered, release = pairing_lab
    cdp.call('Page.navigate', {'url': address}, session)
    wait_for(cdp, session, "document.readyState === 'complete' && document.title === 'AKDBX: Pair the browser extension'")
    assert cdp.evaluate("document.getElementById('portal-title').textContent", session) == 'Pair the browser extension'
    idle = pairing_button(cdp, session)
    assert not idle['disabled'] and not idle['pending'] and not idle['bar'] and idle['label'] == 'Pair the extension'
    # The synthetic master password of the test vault; it is never read back.
    cdp.evaluate("document.querySelector('#password').focus()", session)
    cdp.call('Input.insertText', {'text': MASTER}, session)
    cdp.evaluate("document.querySelector('input[name=confirmed]').click()", session)
    cdp.evaluate("document.querySelector('.portal-submit').click()", session)
    assert entered.wait(3)
    pending = pairing_button(cdp, session)
    assert pending['disabled'] and pending['pending'] and pending['bar'] and pending['busy'] == 'true'
    assert pending['label'] == 'Pairing the extension…' and pending['status'] == 'Pairing the extension. Please wait.'
    shot = cdp.call('Page.captureScreenshot', {'format': 'png'}, session)
    (tmp_path / 'pairing-pending.png').write_bytes(base64.b64decode(shot['data']))
    release.set()
    wait_for(cdp, session, "document.getElementById('portal-title').textContent === 'Successfully paired'")
    assert cdp.evaluate("document.title", session) == 'AKDBX: Successfully paired'
    assert cdp.evaluate("document.querySelector('.sheet').textContent.includes("
                        "'The extension stays paired until the browser or the broker restarts.')", session)
    assert cdp.evaluate("document.querySelector('form') === null", session)
    assert broker.extension.approved == [channel.digest]


@pytest.fixture
def keys_lab(synthetic_chromium, tmp_path, monkeypatch):
    """An unlock page for a vault that can use a hardware key; the opener records only the keys."""
    import shutil
    from akdbx import hardware_key
    from test_unlock_keys import YUBIKEY_VAULT
    _, _, cdp, session, _, _ = synthetic_chromium
    lab = type('Lab', (), {})()
    lab.received, lab.here = [], False
    monkeypatch.setattr(hardware_key, 'available', lambda: lab.here)
    broker = Broker(None, RecordingTyper())

    def opener(_database, password, keyfile, keys=None):
        # Only the synthetic key material and whether a password came are kept.
        lab.received.append((password is None, keyfile, keys))
        return Vault([Entry()])
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    database = folder / 'vault.kdbx'
    shutil.copyfile(YUBIKEY_VAULT, database)

    def start():
        socket = tmp_path / 'private' / 'portal.sock'
        server, url = start_unlock_server(broker, database, None, socket, 'http://127.0.0.1', opener=opener)
        bridge, worker = start_bridge(socket)
        lab.stop = lambda: (bridge.shutdown(), bridge.server_close(), worker.join(3), server.shutdown(),
                            server.server_close())
        parts = urlsplit(url)
        cdp.call('Emulation.setDeviceMetricsOverride', {
            'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}, session)
        navigate(cdp, session, f'http://127.0.0.1:{bridge.server_port}{parts.path}?{parts.query}')
    lab.start, lab.cdp, lab.session, lab.broker, lab.stop = start, cdp, session, broker, lambda: None
    yield lab
    lab.stop()


def type_into(cdp, session, selector, text):
    cdp.evaluate(f"document.querySelector('{selector}').focus()", session)
    cdp.call('Input.insertText', {'text': text}, session)


def test_key_file_reaches_the_broker_byte_for_byte_with_no_master_password(keys_lab, tmp_path):
    """The page's own script posts the key file as multipart; a chosen file lets the password be empty."""
    from pathlib import Path
    lab, cdp, session = keys_lab, keys_lab.cdp, keys_lab.session
    lab.start()
    key = tmp_path / 'synthetic.key'
    key.write_bytes(bytes(range(256)) * 3 + b'\r\n--\r\n\x00')
    assert cdp.evaluate("document.querySelector('form').enctype", session) == 'multipart/form-data'
    assert cdp.evaluate("document.querySelector('.unlock-keys').open", session) is False
    assert cdp.evaluate("document.querySelector('#password').required", session) is True
    cdp.evaluate("document.querySelector('.unlock-keys summary').click()", session)
    assert cdp.evaluate("document.documentElement.scrollWidth <= innerWidth", session) is True
    document = cdp.call('DOM.getDocument', {}, session)
    node = cdp.call('DOM.querySelector', {'nodeId': document['root']['nodeId'], 'selector': '#keyfile'}, session)
    cdp.call('DOM.setFileInputFiles', {'files': [str(key)], 'nodeId': node['nodeId']}, session)
    # Choosing a key file makes the master password optional (a vault with none).
    wait_for(cdp, session, "document.querySelector('#password').required === false")
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    assert not lab.broker.locked and len(lab.received) == 1
    no_password, keyfile, keys = lab.received[0]
    assert no_password and keyfile is None and keys.keyfile == Path(key).read_bytes() and not keys.hardware


def test_hardware_key_on_the_broker_computer(keys_lab):
    lab, cdp, session = keys_lab, keys_lab.cdp, keys_lab.session
    lab.here = True
    lab.start()
    cdp.evaluate("document.querySelector('.unlock-keys summary').click()", session)
    assert cdp.evaluate("document.querySelector('[data-hardware-key]').dataset.hardwareRoute", session) == 'broker'
    cdp.evaluate("document.querySelector('[data-hardware-key]').click()", session)
    wait_for(cdp, session, "document.querySelector('#password').required === false")
    # The broker's own key goes with the master password, never instead of it.
    type_into(cdp, session, '#password', 'public-synthetic-test-only')
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    no_password, _, keys = lab.received[0]
    assert not no_password and keys.broker_key and not keys.responses


def test_hardware_key_through_the_extension_on_the_browsing_computer(keys_lab):
    """The page side of the extension protocol, with a stand-in for the content script."""
    from test_unlock_keys import YUBIKEY_RESPONSE, YUBIKEY_SEED
    lab, cdp, session = keys_lab, keys_lab.cdp, keys_lab.session
    lab.start()
    stand_in = """(() => {
      window.seenChallenges = [];
      window.addEventListener("message", event => {
        const data = event.data;
        if (!data || data.akdbx_hardware !== "request") return;
        window.seenChallenges.push(data.challenge);
        const id = data.akdbx_hardware_id;
        window.postMessage({akdbx_hardware: "ack", akdbx_hardware_id: id}, location.origin);
        setTimeout(() => window.postMessage({akdbx_hardware: "result", akdbx_hardware_id: id,
          responses: ["RESPONSE"]}, location.origin), 300);
      });
    })()""".replace('RESPONSE', YUBIKEY_RESPONSE)
    cdp.evaluate(stand_in, session)
    cdp.evaluate("document.querySelector('.unlock-keys summary').click()", session)
    assert cdp.evaluate("document.querySelector('[data-hardware-key]').dataset.hardwareRoute", session) == 'extension'
    cdp.evaluate("document.querySelector('[data-hardware-key]').click()", session)
    type_into(cdp, session, '#password', 'public-synthetic-test-only')
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('#unlock-status').textContent.startsWith('Touch your hardware key')")
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    assert cdp.evaluate("window.seenChallenges", session) == [YUBIKEY_SEED.hex()]
    no_password, _, keys = lab.received[0]
    assert not no_password and keys.responses == (bytes.fromhex(YUBIKEY_RESPONSE),) and keys.challenge == YUBIKEY_SEED
    assert not keys.broker_key


def test_hardware_key_without_the_extension_keeps_the_form(keys_lab):
    lab, cdp, session = keys_lab, keys_lab.cdp, keys_lab.session
    lab.start()
    cdp.evaluate("document.querySelector('.unlock-keys summary').click()", session)
    cdp.evaluate("document.querySelector('[data-hardware-key]').click()", session)
    type_into(cdp, session, '#password', 'public-synthetic-test-only')
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    # The page waits 5 s for an extension to answer.
    import time
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and not cdp.evaluate(
            "document.querySelector('#unlock-status').classList.contains('is-error')", session):
        time.sleep(0.1)
    assert cdp.evaluate("document.querySelector('#unlock-status').textContent", session).startswith(
        'The extension did not answer.')
    # Nothing was sent, and the password and the choice stay for the next try.
    assert lab.received == [] and lab.broker.locked
    assert cdp.evaluate("document.querySelector('[data-hardware-key]').checked", session) is True
    assert cdp.evaluate("document.querySelector('#password').checkValidity()", session) is True
    assert cdp.evaluate("!document.querySelector('.unlock-submit').disabled", session) is True


def test_an_empty_password_never_uses_the_broker_key(keys_lab):
    """A vault with no master password: the key must come from this computer, through the extension."""
    from test_unlock_keys import YUBIKEY_RESPONSE, YUBIKEY_SEED
    lab, cdp, session = keys_lab, keys_lab.cdp, keys_lab.session
    lab.here = True
    lab.start()
    cdp.evaluate("""(() => {
      window.addEventListener("message", event => {
        const data = event.data;
        if (!data || data.akdbx_hardware !== "request") return;
        const id = data.akdbx_hardware_id;
        window.postMessage({akdbx_hardware: "ack", akdbx_hardware_id: id}, location.origin);
        window.postMessage({akdbx_hardware: "result", akdbx_hardware_id: id, responses: ["RESPONSE"]},
          location.origin);
      });
    })()""".replace('RESPONSE', YUBIKEY_RESPONSE), session)
    cdp.evaluate("document.querySelector('.unlock-keys summary').click()", session)
    assert cdp.evaluate("document.querySelector('[data-hardware-key]').dataset.hardwareRoute", session) == 'broker'
    cdp.evaluate("document.querySelector('[data-hardware-key]').click()", session)
    cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
    wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
    no_password, _, keys = lab.received[0]
    assert no_password and not keys.broker_key and keys.responses == (bytes.fromhex(YUBIKEY_RESPONSE),)
    assert keys.challenge == YUBIKEY_SEED


def test_security_key_quick_unlock_with_a_virtual_authenticator(synthetic_chromium, tmp_path):
    """Set up a security key after a password unlock, then unlock with only a touch.

    Chromium's virtual WebAuthn authenticator stands in for the key and gives a
    real PRF (hmac-secret) answer. The page uses http://localhost: an IP address
    cannot be a WebAuthn relying party ID.
    """
    from test_quick_unlock import MASTER, vault_file
    _, _, cdp, session, _, _ = synthetic_chromium
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    broker = Broker(None, RecordingTyper(), notification_state_path=state / 'notifications.json')
    socket = tmp_path / 'private' / 'portal.sock'
    # The bridge connects per request, so it can start first: the page's origin must be exact.
    bridge, worker = start_bridge(socket)
    server, url = start_unlock_server(broker, vault_file(tmp_path), None, socket,
                                      f'http://localhost:{bridge.server_port}')
    try:
        cdp.call('WebAuthn.enable', {'enableUI': False}, session)
        authenticator = cdp.call('WebAuthn.addVirtualAuthenticator', {'options': {
            'protocol': 'ctap2', 'ctap2Version': 'ctap2_1', 'transport': 'usb', 'hasResidentKey': True,
            'hasUserVerification': True, 'isUserVerified': True, 'hasPrf': True,
            'automaticPresenceSimulation': True}}, session)['authenticatorId']
        cdp.call('Emulation.setDeviceMetricsOverride', {
            'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}, session)
        base = f'http://localhost:{bridge.server_port}'

        def page_for(link):
            parts = urlsplit(link)
            navigate(cdp, session, f'{base}{parts.path}?{parts.query}')

        page_for(broker.unlock_url)
        assert cdp.evaluate("document.querySelector('[data-quick-form]') === null", session)
        type_into(cdp, session, '#password', MASTER)
        cdp.evaluate("document.querySelector('.unlock-submit').click()", session)
        wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
        assert not broker.locked
        assert cdp.evaluate("document.querySelector('[data-quick-setup]').dataset.rp", session) == 'localhost'
        assert cdp.evaluate("document.documentElement.scrollWidth <= innerWidth", session) is True
        cdp.evaluate("document.querySelector('[data-quick-setup]').click()", session)
        wait_for(cdp, session, "!!document.querySelector('.quick-done')")
        assert cdp.evaluate("document.querySelector('.quick-done').textContent", session) == \
            'Security key set up. Next time, unlock with it.'
        credentials = cdp.call('WebAuthn.getCredentials', {'authenticatorId': authenticator}, session)['credentials']
        assert len(credentials) == 1 and credentials[0]['rpId'] == 'localhost'
        assert broker.unlock_notifications.load_quick_unlock()[0]['rp_id'] == 'localhost'

        # Two registrations can belong to the same authenticator. Identify one response,
        # cancel removal, then remove the second registration and unlock with the first.
        cdp.evaluate("document.querySelector('[data-quick-setup]').click()", session)
        wait_for(cdp, session, "document.querySelectorAll('.quick-key').length === 2")
        saved = broker.unlock_notifications.load_quick_unlock()
        assert len(saved) == 2
        cdp.evaluate("""(() => {
          const get = navigator.credentials.get.bind(navigator.credentials);
          navigator.credentials.get = async options => {
            delete navigator.credentials.get;
            const answer = await get(options);
            window.identified = answer.id;
            return answer;
          };
          document.querySelector('[data-quick-identify]').click();
        })()""", session)
        wait_for(cdp, session, "document.querySelectorAll('.quick-key.matched').length === 1")
        assert cdp.evaluate("document.querySelector('.quick-key.matched').dataset.credential === window.identified",
                            session)
        assert cdp.evaluate("document.documentElement.scrollWidth <= innerWidth", session)
        cdp.evaluate("window.confirm = () => false; document.querySelector('[data-quick-forget=one]').click()", session)
        assert not cdp.evaluate("document.querySelector('[data-quick-forget=one]').disabled", session)
        assert cdp.evaluate("""(() => {
          window.confirm = () => true;
          document.querySelectorAll('[data-quick-forget=one]')[1].click();
          return !document.querySelector('.quick-setup :enabled');
        })()""", session)
        wait_for(cdp, session, "document.querySelector('.quick-done').textContent === 'Removed 1 security key.'")
        assert broker.unlock_notifications.load_quick_unlock() == saved[:1]

        broker.lock()
        page_for(broker.unlock_url)
        assert cdp.evaluate("document.querySelector('[data-quick-form] .button-label').textContent", session) == \
            'Unlock with a security key'
        cdp.evaluate("document.querySelector('[data-quick-form] .unlock-submit').click()", session)
        wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
        assert not broker.locked
        assert broker.vault.find_entries(title='Synthetic site', first=True) is not None
        # A security-key unlock never offers the setup: a held key adds no keys (0.68.0).
        assert cdp.evaluate("document.querySelector('.quick-setup') === null", session)

        # After a master-password unlock, the box under the setup hides it from later unlocks; the page keeps it.
        broker.lock()
        page_for(broker.unlock_url)
        type_into(cdp, session, '#password', MASTER)
        cdp.evaluate("document.querySelector('form:not([data-quick-form]) .unlock-submit').click()", session)
        wait_for(cdp, session, "!!document.querySelector('[data-quick-offer]')")
        cdp.evaluate("document.querySelector('[data-quick-offer]').click()", session)
        wait_for(cdp, session, "!!document.querySelector('.quick-done')")
        assert cdp.evaluate("document.querySelector('.quick-done').textContent", session) == SETUP_HIDDEN
        assert cdp.evaluate("document.querySelector('[data-quick-offer]').checked", session) is True
        assert broker.unlock_notifications.load_key_setup_hidden() is True
        broker.lock()
        page_for(broker.unlock_url)
        type_into(cdp, session, '#password', MASTER)
        cdp.evaluate("document.querySelector('form:not([data-quick-form]) .unlock-submit').click()", session)
        wait_for(cdp, session, "document.querySelector('h1').textContent === 'Vault unlocked'")
        assert cdp.evaluate("document.querySelector('.quick-setup') === null", session)
        # The unlock form's box shows it after that one unlock; clearing the box shows it for good.
        broker.lock()
        page_for(broker.unlock_url)
        cdp.evaluate("document.querySelector('[name=show_key_setup]').click()", session)
        type_into(cdp, session, '#password', MASTER)
        cdp.evaluate("document.querySelector('form:not([data-quick-form]) .unlock-submit').click()", session)
        wait_for(cdp, session, "!!document.querySelector('[data-quick-offer]')")
        assert cdp.evaluate("document.querySelector('[data-quick-offer]').checked", session) is True
        cdp.evaluate("document.querySelector('[data-quick-offer]').click()", session)
        wait_for(cdp, session, "!!document.querySelector('.quick-done')")
        assert cdp.evaluate("document.querySelector('.quick-done').textContent", session) == SETUP_SHOWN
        assert broker.unlock_notifications.load_key_setup_hidden() is False
        assert cdp.evaluate("document.documentElement.scrollWidth <= innerWidth", session) is True
        # A lost reply that the broker kept: the page asks for it and shows it (0.69.0).
        cdp.evaluate("""(() => { const real = window.fetch; window.fetch = async (url, options) => {
          const reply = await real(url, options);
          if (options?.method === 'POST') throw new TypeError('network');
          return reply; }; })()""", session)
        cdp.evaluate("document.querySelector('[data-quick-offer]').click()", session)
        wait_for(cdp, session, f"document.querySelector('.quick-done')?.textContent === {json.dumps(SETUP_HIDDEN)}")
        assert broker.unlock_notifications.load_key_setup_hidden() is True
        assert cdp.evaluate("document.querySelector('[data-quick-offer]').checked", session) is True
        # A request that never reached the broker: the ask finds no reply, so the box stays as set and says so.
        cdp.evaluate("""(() => { const real = window.fetch; window.fetch = (url, options) =>
          options?.method === 'POST' ? Promise.reject(new TypeError('network')) : real(url, options); })()""", session)
        cdp.evaluate("document.querySelector('[data-quick-offer]').click()", session)
        wait_for(cdp, session, "document.getElementById('quick-status').textContent !== ''")
        assert cdp.evaluate("document.getElementById('quick-status').textContent", session) == (
            'Could not confirm this choice. The page after your next master-password unlock shows whether it was saved.')
        assert cdp.evaluate("[document.querySelector('[data-quick-offer]').checked, "
                            "document.querySelector('[data-quick-offer]').disabled]", session) == [False, True]
        assert broker.unlock_notifications.load_key_setup_hidden() is True

    finally:
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)
        server.shutdown()
        server.server_close()


@pytest.fixture
def sms_lab(synthetic_chromium, tmp_path):
    _, _, cdp, session, _, _ = synthetic_chromium
    broker = Broker(Vault([Entry()]), RecordingTyper(), sms_sources_path=tmp_path / 'state' / 'sms.json')
    socket = tmp_path / 'private' / 'portal.sock'
    server, _ = start_unlock_server(broker, tmp_path / 'unused.kdbx', None, socket, 'https://node.example:9443')
    bridge, worker = start_bridge(socket)
    try:
        setup = broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='iphone', kind='shortcut'))
        key = urlsplit(setup['private_url']).query.split('=', 1)[1]
        token = broker.sms.setup(key).token
        cdp.call('Emulation.setDeviceMetricsOverride', {
            'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}, session)

        def visit(*, test_only=False):
            receipt = (broker.dispatch(dict(action='sms-test-page', sms_protocol=1, name='iphone'))
                       if test_only else setup)
            page = urlsplit(receipt['private_url'])
            cdp.call('Page.navigate', {'url': f'http://127.0.0.1:{bridge.server_port}{page.path}?{page.query}'}, session)
            wait_for(cdp, session, "document.readyState === 'complete' && !!document.querySelector('.is-wizard')")

        def evaluate(expression):
            return cdp.evaluate(expression, session)

        def until(expression, seconds=5):
            deadline = time.monotonic() + seconds
            while not evaluate(expression):
                assert time.monotonic() < deadline, expression
                time.sleep(.05)

        yield broker, token, visit, evaluate, until
    finally:
        bridge.shutdown()
        bridge.server_close()
        worker.join(3)
        server.shutdown()
        server.server_close()
        broker.unlock_notifications.close()


def test_sms_setup_wizard_tests_each_shortcuts_automation_in_turn(sms_lab):
    broker, token, visit, evaluate, until = sms_lab
    visit()
    visible = "Array.from(document.querySelectorAll('ol.setup-steps:not([hidden]) > li'))"
    tests = evaluate(f"{visible}.map((li, i) => [i, li.getAttribute('data-test')]).filter(x => x[1])")
    assert [sample for _, sample in tests] == ['Your test code is 482913', 'Your OTP is 482913']
    assert 'contains <code>OTP</code>' in evaluate(f"{visible}.map(li => li.innerHTML).join('|')")

    def open_step(index):
        evaluate(f"document.querySelector('[data-wizard]').setAttribute('data-step', '{index - 1}');"
                 "document.querySelector('[data-wizard-next]').click()")
        until(f"document.querySelector('[data-wizard]').getAttribute('data-step') === '{index}'")

    first, second = tests[0][0], tests[1][0]
    # A code that arrived while the action was being edited cannot pass the test.
    broker.sms.receive(token, 'Me', 'Your test code is 482913')
    open_step(first)
    until("!document.querySelector('[data-wizard-test]').hidden")
    until("document.querySelector('[data-wizard-test]').dataset.count === '1'")
    assert evaluate(f"!{visible}[{first}].hidden")
    # On a test step Skip test is the one way on.
    assert evaluate("document.querySelector('[data-wizard-next]').hidden") is True
    assert evaluate("document.querySelector('[data-wizard-skip]').hidden") is False
    # A typed variable name is ordinary text. The page should explain how to bind the variable.
    broker.sms.receive(token, 'Me', 'Shortcut Input')
    until("document.querySelector('.sms-test-text').textContent.includes('blue Message')")
    broker.sms.receive(token, 'Me', 'Your test code is 482913')
    until(f"document.querySelector('[data-wizard]').getAttribute('data-step') === '{first + 1}'", 20)
    assert evaluate("document.querySelector('.wizard-done').hidden") is True

    broker.sms.receive(token, 'Me', 'Your OTP is 482913')
    open_step(second)
    until("document.querySelector('[data-wizard-test]').dataset.count === '4'")
    until("document.querySelector('.sms-test-text').textContent === 'Waiting for your test text…'")
    # A code that came through the first automation (a resent test text) does not pass the OTP test.
    broker.sms.receive(token, 'Me', 'Your test code is 482913')
    until("document.querySelector('.sms-test-text').textContent.includes('different filter')", 20)
    assert evaluate("document.querySelector('.wizard-done').hidden") is True
    broker.sms.receive(token, 'Me', 'Your OTP is 482913')
    until("!document.querySelector('.wizard-done').hidden", 20)
    assert evaluate("document.querySelector('.wizard-done-title').textContent") == 'Code received'
    assert '482913' not in evaluate("document.body.innerText.replace(/Your (test code|OTP) is 482913/g, '')")


def test_skipping_one_shortcut_test_does_not_pass_both(sms_lab):
    broker, token, visit, evaluate, until = sms_lab
    visit()
    next_test = """(() => {
        const next = document.querySelector('[data-wizard-next]');
        for (let i = 0; i < 40 && !next.hidden; i++) next.click();
    })()"""
    evaluate(next_test)
    until("!document.querySelector('[data-words=code]').hidden")
    evaluate("document.querySelector('[data-wizard-skip]').click()")
    evaluate(next_test)
    until("!document.querySelector('[data-words=otp]').hidden")
    broker.sms.receive(token, '', 'Your OTP is 482913')
    until("document.querySelector('.wizard').classList.contains('is-skipped')")
    assert evaluate("document.querySelector('.wizard-done-title').textContent") == 'Tests incomplete'
    assert '“code”' in evaluate("document.querySelector('.wizard-done-text').textContent")


def test_shortcut_test_page_distinguishes_a_connection_failure_from_silence(sms_lab, synthetic_chromium):
    broker, token, visit, evaluate, until = sms_lab
    _, _, cdp, session, _, _ = synthetic_chromium
    cdp.call('Network.enable', {}, session)
    cdp.call('Network.setBlockedURLs', {'urls': ['*/sms/setup/wait*']}, session)
    visit(test_only=True)
    until("document.querySelector('.sms-test-text').textContent.includes('Retrying')")
    assert not evaluate("document.body.innerText.includes('No new request')")
    # Both requests reach the broker before the suspended page reconnects.
    broker.sms.receive(token, '', 'Your test code is 482913')
    broker.sms.rejected_request(broker.sms.source_for(token))
    cdp.call('Network.setBlockedURLs', {'urls': []}, session)
    until("document.querySelector('.wizard').classList.contains('is-passed')")


def test_shortcut_test_page_recovers_from_silence_and_empty_or_invalid_requests(sms_lab):
    broker, token, visit, evaluate, until = sms_lab
    inbox = broker.sms
    # An earlier code cannot complete a new test-only page.
    inbox.receive(token, '', 'Example code 357913')
    visit(test_only=True)
    text = "document.querySelector('.sms-test-text').textContent"
    until(f"{text}.includes('No new request yet')", 16)
    assert evaluate("document.querySelector('.wizard-done').hidden")
    evaluate("document.querySelector('.sms-help summary').click()")
    assert evaluate("document.body.innerText.includes('Run Immediately')")
    assert evaluate("document.documentElement.scrollWidth <= innerWidth")
    inbox.receive(token, 'PrivateSender', ' ')
    until(f"{text}.includes('without message text')")
    assert evaluate(f"{text}.includes('Play') && {text}.includes('Shortcut Input')")
    until(f"{text}.includes('No newer request yet')", 16)
    assert evaluate(f"{text}.includes('Play') && {text}.includes('saved Message automation')")
    inbox.rejected_request(inbox.source_for(token), missing_text=True)
    until(f"{text}.includes('without a valid text field')")
    assert not evaluate(f"{text}.includes('No newer request yet')")
    inbox.rejected_request(inbox.source_for(token))
    until(f"{text}.includes('timed out')")
    assert evaluate(f"{text}.includes('incomplete') && {text}.includes('invalid body') && {text}.includes('Try again')")
    assert evaluate("document.querySelector('.wizard-done').hidden")
    inbox.receive(token, 'PrivateSender', 'Example OTP code 357913')
    until("document.querySelector('.wizard').classList.contains('is-passed')")
    assert evaluate("document.querySelector('.wizard-done-title').textContent") == 'Code received'
    assert not evaluate("/357913|PrivateSender|Example|Play/.test(document.body.innerText)")
    assert inbox.source_for(token).name == 'iphone'


def test_pair_and_approve_with_the_vault_passkey(synthetic_chromium, tmp_path, certificates, template):
    from akdbx.local_https import start_local_unlock_server
    from test_cross_site_urls import stage, status
    from test_extension_route import attach
    from test_local_https import free_port
    from test_mobile import Device
    from test_writes import MASTER

    _, _, cdp, session, _, _ = synthetic_chromium
    cert, key = certificates
    key.chmod(0o600)
    database = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, database)
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    broker = Broker(None, RecordingTyper(), notification_state_path=state / 'notifications.json')
    origin = f'https://localhost:{free_port()}'
    server, link = start_local_unlock_server(broker, database, None, origin, cert, key)

    def visit(url, selector):
        cdp.call('Page.navigate', {'url': url}, session)
        wait_for(cdp, session, f'!!document.querySelector({json.dumps(selector)})')

    def click(selector):
        cdp.evaluate(f'document.querySelector({json.dumps(selector)}).click()', session)

    try:
        cdp.call('WebAuthn.enable', {'enableUI': False}, session)
        cdp.call('WebAuthn.addVirtualAuthenticator', {'options': {
            'protocol': 'ctap2', 'ctap2Version': 'ctap2_1', 'transport': 'usb', 'hasResidentKey': True,
            'hasUserVerification': True, 'isUserVerified': True, 'hasPrf': True,
            'automaticPresenceSimulation': True}}, session)
        cdp.call('Emulation.setDeviceMetricsOverride', {
            'width': 390, 'height': 844, 'deviceScaleFactor': 1, 'mobile': True}, session)
        navigate(cdp, session, link)
        type_into(cdp, session, '#password', MASTER)
        click('.unlock-submit')
        wait_for(cdp, session, "!!document.querySelector('[data-quick-setup]')")
        click('[data-quick-setup]')
        wait_for(cdp, session, "!!document.querySelector('.quick-done')")
        broker.lock()
        channel, _ = attach(broker, {}, paired=False)
        visit(broker.extension._pairing_info(channel.digest)['url'], '[name=confirmed]')
        wait_for(cdp, session, "document.getAnimations().every(a => a.effect.getTiming().iterations === Infinity || a.playState === 'finished')")
        shot = cdp.call('Page.captureScreenshot', {'format': 'png'}, session)
        (tmp_path / 'pairing.png').write_bytes(base64.b64decode(shot['data']))
        assert cdp.evaluate("!!document.querySelector('[data-quick-credentials]')", session)
        click('[data-quick-credentials]')
        assert cdp.evaluate("document.querySelector('[name=confirmed]').matches(':invalid') && !document.querySelector('[aria-busy=true]')", session)
        click('[name=confirmed]')
        type_into(cdp, session, '#password', 'synthetic-autofill')
        click('[data-quick-credentials]')
        wait_for(cdp, session, "document.title === 'AKDBX: Successfully paired'")
        assert not broker.locked and channel.digest in broker.extension.approved
        assert not cdp.evaluate("!!document.querySelector('.quick-setup')", session)

        device = Device(broker, server, cert)
        visit(origin + device.pair(passwords=True), '[name=confirmed]')
        click('[name=confirmed]')
        click('[data-quick-credentials]')
        wait_for(cdp, session, "document.title === 'AKDBX: Android approval granted'")

        change = stage(broker)
        visit(change['private_url'], '[name=decision]')
        click('[data-quick-credentials]')
        wait_for(cdp, session, "document.title === 'AKDBX: Success'")
        assert status(broker, change)['state'] == 'saved'

        visit(broker.dispatch(dict(action='approver-enroll'))['private_url'], '[name=confirmed]')
        click('[name=confirmed]')
        click('[data-quick-credentials]')
        wait_for(cdp, session, "!!document.querySelector('[data-approver-setup]')")
    finally:
        server.shutdown()
        server.server_close()
        broker.unlock_notifications.close()
