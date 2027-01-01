"""Real card transport in an isolated Chrome, TLS site, profile and X desktop.

Only public payment test numbers are used. Never attaches to a user browser.
"""
import json
import os
from pathlib import Path
import shutil
import signal
import ssl
import sys
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from akdbx.broker import Broker
from akdbx.browser_card import BrowserCards, CDP, CardTargetError, browser_endpoint, failure, TTL, MAX_PINS
from akdbx.cards import FIELDS, MARKER
from test_broker import Entry, Vault, RecordingTyper, running_broker
from akdbx import cli, extension_host, reasons
from test_cards import CARD
from test_writes import deployed, template
from test_target import isolated_x11
from card_form_fixtures import (AMAZON_FRAME_PATH, AMAZON_FRAME_QUERY, AMAZON_POST_PATH, AMAZON_REDIRECT_PATH,
                                CHAIN_HOSTS, HINTLESS, amazon_page, chain_page)

HTML = b'''<!doctype html><title>Synthetic card destination test</title>
<style>input,select{display:block;width:230px;height:25px;margin:5px}</style>
<input id="address" autocomplete="street-address"><input id="number" autocomplete="cc-number">
<input id="name" autocomplete="cc-name"><input id="month" autocomplete="cc-exp-month">
<input id="year" autocomplete="cc-exp-year"><input id="expiry" autocomplete="cc-exp">
<input id="csc" autocomplete="cc-csc"><input id="password" type="password" autocomplete="current-password">
<select id="months" autocomplete="cc-exp-month"><option value=""></option><option value="9">September</option></select>
<select id="years" autocomplete="cc-exp-year"><option value=""></option><option value="2031">2031</option></select>
<script>window.events=[];document.addEventListener('input', e=>events.push(e.target.id));</script>'''


class CardEntry(Entry):
    def get_custom_property(self, key):
        return {MARKER: 'v1', **{field: CARD[k] for k, field in FIELDS.items()}}.get(key)


def wait_for_browser_endpoint(profile, process, deadline):
    # Chrome creates this file before publishing the complete header. Existence
    # alone is not readiness. Reuse the production validator without weakening
    # it, and retry only this non-secret test-browser startup phase.
    while time.monotonic() < deadline:
        assert process.poll() is None, 'isolated Chrome exited'
        try:
            return browser_endpoint(profile)
        except (FileNotFoundError, CardTargetError):
            time.sleep(.05)
    raise AssertionError('isolated Chrome did not publish a valid debugging header')


def connect_test_browser(profile, process, deadline):
    import websocket
    # The published port file can precede a responsive WebSocket server. Retry
    # only preparation of this owned synthetic browser, before pinning any DOM
    # target. Peer ownership/permission/protocol errors still fail immediately.
    while time.monotonic() < deadline:
        wait_for_browser_endpoint(profile, process, deadline)
        try:
            return CDP(profile)
        except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError, TimeoutError,
                websocket.WebSocketTimeoutException, websocket.WebSocketConnectionClosedException):
            time.sleep(.05)
    raise AssertionError('isolated Chrome did not accept a verified debugging connection')


def card_browser_binary():
    """Require all native dependencies in card CI; allow optional local runs."""
    if sys.platform == 'darwin':
        binary = Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
        assert binary.is_file(), 'macOS CDP tests require Google Chrome'
        return str(binary)
    binary = shutil.which('google-chrome') or shutil.which('chromium')
    if not binary or not shutil.which('openssl') or not shutil.which('Xvfb'):
        message = 'Card safety tests require Chrome/Chromium, Xvfb and openssl'
        if os.environ.get('AKDBX_REQUIRE_CARD_CHROMIUM') == '1':
            pytest.fail(message)
        pytest.skip(message + '; set AKDBX_REQUIRE_CARD_CHROMIUM=1 to require them')
    return binary


STRIPE_CARD_FRAME = (
    'https://js.stripe.com/v3/elements-inner-accessory-target-'
    '0123456789abcdef0123456789abcdef.html#merchant=synthetic'
)
# Stripe's classic Card Element frame, with the fragment shape a live page uses.
STRIPE_CARD_ELEMENT_FRAME = (
    'https://js.stripe.com/v3/elements-inner-card-'
    'fedcba9876543210fedcba9876543210.html'
    '#__shared_params__[version]=v3&wait=false&rtl=false&componentName=card'
)
# Stripe's "habanero" card form (hosted Checkout, setup-mode invoice pages): the
# shape Stripe serves, with standard autocomplete tokens and the labels a page
# shows. The last input is hidden the way a decoy is: it must never take a card.
STRIPE_HABANERO_FRAME = (
    'https://js.stripe.com/v3/elements-inner-habanero-'
    '00112233445566778899aabbccddeeff.html#wait=false&mids[guid]=synthetic'
)
HABANERO = b'''<!doctype html><style>input{display:block;margin:4px 10px}label{margin:0 10px}</style>
  <form novalidate>
  <label for=payment-numberInput>Card number</label>
  <input id=payment-numberInput name=number autocomplete=cc-number inputmode=numeric>
  <label for=payment-expiryInput>Expiry (MM/YY)</label>
  <input id=payment-expiryInput name=expiry autocomplete=cc-exp inputmode=numeric placeholder="MM / YY">
  <label for=payment-cvcInput>Security code</label>
  <input id=payment-cvcInput name=cvc autocomplete=cc-csc inputmode=numeric>
  <label for=payment-nameInput>Name on card</label>
  <input id=payment-nameInput name=name autocomplete=cc-name>
  <input id=payment-hiddenNumber name=hiddenNumber autocomplete=cc-number tabindex=-1 aria-hidden=true
    style="position:absolute;opacity:0;width:1px;height:1px">
  </form>
  <script>
  document.querySelector('#payment-expiryInput').addEventListener('input', e => {
      e.target.value = e.target.value.replace('/', ' / ');
  });
  </script>'''
# Stripe-hosted Checkout: its top page is on Stripe's own site.
CHECKOUT_URL = 'https://checkout.stripe.com/c/pay/cs_test_synthetic'
# Hosts that are neither the merchant's site nor in the processor table.
UNLISTED_HOSTS = ('pay.unlisted.test', 'js.stripe.com.evil.test')


def frame_page(src, width=550, height=360):
    return f'<!doctype html><iframe src="{src}" style="width:{width}px;height:{height}px"></iframe>'.encode()


@pytest.fixture
def chrome(tmp_path, request):
    windows = os.name == 'nt'
    if windows:
        from windows_chromium_lab import browser_binary
        binary = browser_binary()
        assert binary is not None, 'Windows CDP tests require an installed browser'
        desktop = None
    else:
        binary = card_browser_binary()
        desktop = None if sys.platform == 'darwin' else request.getfixturevalue('isolated_x11')
    cert, key = tmp_path / 'cert.pem', tmp_path / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=127.0.0.1', '-keyout', str(key), '-out', str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_GET(self):
            requests.append(self.path)
            if urlsplit(self.path).path == AMAZON_REDIRECT_PATH:
                self.send_response(302)
                self.send_header('Location', AMAZON_FRAME_PATH + AMAZON_FRAME_QUERY)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            body = HTML
            amazon = amazon_page(self.headers.get('Host'), self.path)
            if amazon is not None:
                body = amazon
            elif chain_page(self.path) is not None:
                body = chain_page(self.path)
            elif self.path == '/hintless':
                body = HINTLESS.encode()
            elif self.path == '/framed':
                body = b'<!doctype html><iframe src="/frame" style="width:600px;height:600px"></iframe>'
            elif self.path == '/framed-sandbox':
                body = b'<!doctype html><iframe sandbox=allow-scripts src="/frame" style="width:600px;height:250px"></iframe>'
            elif self.path == '/computop':
                body = b'<!doctype html><iframe id=merchant src=/computop-merchant style="width:650px;height:500px"></iframe>'
            elif self.path == '/computop-merchant':
                body = b'''<!doctype html><iframe id=processor name=PGForm style="width:550px;height:350px"></iframe>
                  <form id=processorPost method=post target=PGForm action="https://www.computop-paygate.com/payssl.aspx"></form>
                  <script>processorPost.submit()</script>'''
            elif self.path == '/payssl.aspx':
                body = b'''<!doctype html><style>input{display:block;width:230px;height:25px;margin:5px}</style>
                  <form><input id=creditCardHolder name=creditCardHolder autocomplete=off maxlength=40>
                  <input id=_KKnr name=_KKnr autocomplete=off maxlength=30>
                  <input id=expiry_date name=expiry_date autocomplete=off>
                  <input id=cccvc name=cccvc autocomplete=off maxlength=4>
                  <input id=unrelated autocomplete=off></form>'''
            elif self.path == '/processor':
                body = b'<!doctype html><iframe id="merchant" src="/merchant-frame" style="width:650px;height:500px"></iframe>'
            elif self.path == '/merchant-frame':
                body = b'''<!doctype html><iframe id="processor"
                  src="https://checkoutshopper-live.adyen.com/checkoutshopper/securedfields/live_test/6.3.0/securedFields.html"
                  style="width:550px;height:300px"></iframe>'''
            elif self.path == '/stripe':
                body = (f'<!doctype html><iframe src="{STRIPE_CARD_FRAME}" '
                        'style="width:550px;height:300px"></iframe>').encode()
            elif self.path == urlsplit(STRIPE_CARD_FRAME).path:
                body = b'''<!doctype html><style>input{display:block;margin:10px}</style>
                  <input id=payment-numberInput name=number autocomplete=cc-number>
                  <input id=payment-expiryInput name=expiry autocomplete=cc-exp placeholder="MM / YY">
                  <input id=payment-cvcInput name=cvc autocomplete=cc-csc>
                  <input id=other-number name=other autocomplete=cc-number>
                  <input name=cardnumber autocomplete=cc-number>
                  <script>
                  document.querySelector('#payment-expiryInput').addEventListener('input', e => {
                      e.target.value = e.target.value.replace('/', ' / ');
                  });
                  </script>'''
            elif self.path == '/hosted-checkout':
                body = frame_page('https://js.stripe.com/hosted-fields#' + 'x' * 165000)
            elif self.path == '/hosted-fields':
                body = b'<input id=zip autocomplete="billing postal-code"><input id=number autocomplete=cc-number>'
            elif self.path == urlsplit(STRIPE_HABANERO_FRAME).path:
                body = HABANERO
            elif self.path in ('/habanero', urlsplit(CHECKOUT_URL).path, '/intermediate'):
                body = frame_page(STRIPE_HABANERO_FRAME)
            elif self.path.startswith('/frame-of/') and self.path.split('/')[2] in UNLISTED_HOSTS:
                # The same card form, served from an origin the rule does not list.
                body = frame_page(STRIPE_HABANERO_FRAME.replace('js.stripe.com', self.path.split('/')[2], 1))
            elif self.path.startswith('/via/') and self.path.split('/')[2] in UNLISTED_HOSTS:
                # A listed frame below a frame of another site.
                body = frame_page(f'https://{self.path.split("/")[2]}/intermediate', 600, 420)
            elif self.path == '/stripe-card':
                body = (f'<!doctype html><iframe name="__privateStripeFrame5551" '
                        f'title="Secure card payment input frame" src="{STRIPE_CARD_ELEMENT_FRAME}" '
                        'style="width:550px;height:300px"></iframe>').encode()
            elif self.path == urlsplit(STRIPE_CARD_ELEMENT_FRAME).path:
                # Synthetic Card Element: inputs without ids, decoys named
                # "hidden", and a Payment Element binding that must not apply.
                body = b'''<!doctype html><style>input{display:block;margin:10px}</style>
                  <form novalidate>
                  <input class=decoy name=hidden autocomplete=fake tabindex=-1>
                  <input type=text name=cardnumber autocomplete=cc-number placeholder="Card number" inputmode=numeric>
                  <input type=text name=exp-date autocomplete=cc-exp placeholder="MM / YY" inputmode=numeric>
                  <input type=text name=cvc autocomplete=cc-csc placeholder="CVC" inputmode=numeric>
                  <input class=decoy name=hidden autocomplete=fake tabindex=-1>
                  <input id=payment-numberInput name=number autocomplete=cc-number>
                  </form>
                  <script>
                  const n = document.querySelector('[name=cardnumber]');
                  n.addEventListener('input', () => { n.value = n.value.replace(/([0-9]{4})(?=[0-9])/g, '$1 '); });
                  const e = document.querySelector('[name=exp-date]');
                  e.addEventListener('input', () => { e.value = e.value.replace('/', ' / '); });
                  </script>'''
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            # The synthetic form has no secrets or fields. A POST-navigation
            # keeps the iframe owner's src empty, matching hosted checkout.
            assert self.path == '/payssl.aspx' or urlsplit(self.path).path == AMAZON_POST_PATH
            self.do_GET()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    class TLSServer(ThreadingHTTPServer):
        def get_request(self):
            client, address = self.socket.accept()
            client.settimeout(2)
            try:
                return tls.wrap_socket(client, server_side=True), address
            except BaseException:
                client.close()
                raise
    server = TLSServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    url = 'https://127.0.0.1:' + str(server.server_port) + '/payment'
    profile = tmp_path / 'slot1'
    if windows:
        from akdbx.windows_security import ensure_private_directory
        ensure_private_directory(profile)
    else:
        profile.mkdir(mode=0o700)
    # A test may ask for origin isolation: same-site frames then become OOPIFs.
    marker = request.node.get_closest_marker('isolate_origins')
    isolate = ['--isolate-origins=' + ','.join(marker.args)] if marker else []
    log = (tmp_path / 'chrome.log').open('wb')
    environment = {**os.environ, 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent/akdbx-card-test', 'NO_AT_BRIDGE': '1'}
    launch = {} if windows else dict(start_new_session=True, umask=0o077)
    process = subprocess.Popen([binary, '--user-data-dir=' + str(profile), '--no-first-run',
        '--no-default-browser-check', '--disable-background-networking', '--disable-component-update',
        '--disable-sync', '--disable-extensions', '--disable-gpu', '--disable-dev-shm-usage',
        '--renderer-process-limit=2', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
        '--site-per-process', '--no-proxy-server', *isolate,
        '--host-resolver-rules=MAP checkoutshopper-live.adyen.com 127.0.0.1:' + str(server.server_port) +
        ',MAP www.computop-paygate.com 127.0.0.1:' + str(server.server_port) +
        ',MAP js.stripe.com 127.0.0.1:' + str(server.server_port) +
        ',MAP checkout.stripe.com 127.0.0.1:' + str(server.server_port) +
        ''.join(f',MAP {host} 127.0.0.1:{server.server_port}' for host in UNLISTED_HOSTS + CHAIN_HOSTS) +
        ',MAP login.example.test 127.0.0.1:' + str(server.server_port) +
        ''.join(f',MAP {host}.amazon.{domain} 127.0.0.1:{server.server_port}'
                for host in ('www', 'apx-security') for domain in ('co.uk', 'com', 'de')),
        '--ignore-certificate-errors', '--window-size=1000,1000', '--headless=new' if desktop is None else '--ozone-platform=x11', url],
        env=environment, stdout=subprocess.DEVNULL, stderr=log, **launch)
    cdp = None
    try:
        # Cold CI Chrome preparation gets a separate bounded budget. Production
        # connection/fill deadlines and every post-pin assertion are unchanged.
        deadline = time.monotonic() + 60
        cdp = connect_test_browser(profile, process, deadline)
        page, session = None, None
        while time.monotonic() < deadline:
            pages = [t for t in cdp.call('Target.getTargets')['targetInfos'] if t['type'] == 'page' and t['url'] == url]
            if pages:
                page = pages[0]['targetId']
                session = cdp.call('Target.attachToTarget', dict(targetId=page, flatten=True))['sessionId']
                if cdp.call('Runtime.evaluate', dict(expression="!!document.getElementById('number')", returnByValue=True), session)['result'].get('value'):
                    break
            time.sleep(.05)
        assert page and session
        frame = cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']['id']
        broker = Broker(Vault([CardEntry()]), RecordingTyper(), card_browser_profile=profile, default_fill_route='cdp')
        yield SimpleNamespace(broker=broker, cdp=cdp, session=session, page=page, frame=frame,
            url=url, profile=profile, process=process, lab=desktop, requests=requests)
    finally:
        if 'broker' in locals():
            broker.card_targets.close()
        if cdp:
            try:
                cdp.call('Browser.close')
            except Exception:
                pass
            cdp.close()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            if windows:
                process.kill()
                process.wait(timeout=5)
            else:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        # This group was created by this fixture with its own
                        # browser profile and start_new_session=True.
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)
                except ProcessLookupError:
                    process.wait(timeout=5)
        log.close()
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)
        # Each function owns a fresh profile. Keep its bounded Chrome log for
        # CI evidence, not hundreds of stopped-browser caches across the suite.
        # Never remove a profile while its exact owned process is still alive.
        if process.poll() is not None:
            shutil.rmtree(profile, ignore_errors=windows)


def evaluate(chrome, expression):
    result = chrome.cdp.call('Runtime.evaluate', dict(expression=expression, returnByValue=True), chrome.session)
    assert 'exceptionDetails' not in result
    return result['result'].get('value')


def pin(chrome, field='cc-number', selector='#number', **changes):
    request = dict(action='pin-card-target', card_protocol=1, page_id=chrome.page, frame_id=chrome.frame,
                   top_url=chrome.url, frame_url=chrome.url, field=field, selector=selector)
    request.update(changes)
    return chrome.broker.dispatch(request)


def handle(chrome):
    return chrome.broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']


def fill(chrome, target, field='cc-number', **changes):
    request = dict(action='fill-card', card_protocol=1, handle=handle(chrome), target=target['target'], field=field)
    request.update(changes)
    return chrome.broker.dispatch(request)


@pytest.mark.parametrize('field,selector,formatting,expected', [
    ('cc-number', '#number', None, CARD['number']), ('cc-name', '#name', None, CARD['name']),
    ('cc-exp-month', '#month', None, '09'), ('cc-exp-year', '#year', 'YY', '31'),
    ('cc-exp-year', '#year', 'YYYY', '2031'), ('cc-exp', '#expiry', 'MM/YY', '09/31'),
    ('cc-exp', '#expiry', 'MM/YYYY', '09/2031'), ('cc-csc', '#csc', None, '123'),
    ('cc-exp-month', '#months', None, '9'), ('cc-exp-year', '#years', 'YYYY', '2031')])
def test_real_transport_fills_only_pinned_field_and_reports_no_values(chrome, field, selector, formatting, expected):
    evaluate(chrome, "document.getElementById('address').focus()")
    evaluate(chrome, f'document.querySelector({json.dumps(selector)}).scrollIntoView({{block:"center"}})')
    target = pin(chrome, field, selector)
    assert target['ok'], evaluate(chrome, '''(()=>{const e=document.querySelector(''' + json.dumps(selector) + '''); const r=e.getBoundingClientRect(); return {rect:r.toJSON(),hit:document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)?.id,visible:document.visibilityState,secure:isSecureContext,type:e.type,autocomplete:e.autocomplete,viewport:[innerWidth,innerHeight]};})()''')
    result = fill(chrome, target, field, **({'format': formatting} if formatting else {}))
    assert result == dict(ok=True, filled=field, card_delivery='cdp-card-element-v1')
    assert evaluate(chrome, f'document.querySelector({json.dumps(selector)}).value') == expected
    assert evaluate(chrome, "address.value === '' && password.value === '' && document.activeElement.id === 'address'")
    assert evaluate(chrome, 'events') == [selector[1:]]
    assert chrome.broker.typer.events == []
    assert 'number' not in result and 'value' not in result


@pytest.mark.parametrize('mutation', [
    "number.outerHTML='<input id=number autocomplete=cc-number>'",
    "number.setAttribute('autocomplete','street-address')", "number.type='email'",
    "number.disabled=true", "number.readOnly=true", "number.style.display='none'",
    "number.parentElement.style.opacity='0'",
    "number.parentElement.style.filter='opacity(0)'",
    "number.parentElement.style.maskImage='linear-gradient(transparent,transparent)'",
    "number.style.setProperty('-webkit-mask-box-image-source','linear-gradient(transparent,transparent)')",
    "number.remove()", "number.setAttribute('maxlength','2')",
    "number.insertAdjacentHTML('afterend','<form id=newForm></form>');newForm.append(number)",
    "number.insertAdjacentHTML('afterend','<input id=number autocomplete=cc-number>')",
    "history.pushState({},'', '/changed')",
    "number.insertAdjacentHTML('afterend','<div style=\"position:fixed;inset:0;background:white\"></div>')"])
def test_changed_or_wrong_field_refuses_without_writing_anywhere(chrome, mutation):
    target = pin(chrome)
    assert target['ok']
    evaluate(chrome, mutation)
    assert fill(chrome, target)['ok'] is False
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")
    assert not fill(chrome, target)['ok']
    assert chrome.broker.typer.events == []


@pytest.mark.parametrize('mutation,changes,reason', [
    ('', dict(selector='#missing'), 'selector-none'),
    ('', dict(selector='input'), 'selector-many'),
    ("number.setAttribute('autocomplete','street-address')", {}, 'token-conflict'),
    ("number.removeAttribute('autocomplete')", {}, 'token-missing'),
    ("number.setAttribute('autocomplete','off')", {}, 'token-off'),
    ("number.type='email'", {}, 'field-kind'),
    ("number.disabled=true", {}, 'field-disabled'),
    ("number.style.display='none'", {}, 'field-hidden'),
    ("number.insertAdjacentHTML('afterend','<div style=\"position:fixed;inset:0;background:white\"></div>')", {},
     'field-covered'),
    # The pin's style guard and its diagnosis share styleChain.
    ("number.parentElement.style.filter='opacity(0)'", {}, 'field-style'),
    # The broker's own checks of the request against the tab, before any page script.
    ('', dict(top_url='https://other.invalid/payment', frame_url='https://other.invalid/payment'), 'page-changed'),
    ('PAGE', dict(frame_url='PAGE#other'), 'frame-changed'),
    ('', dict(top_url='http://example.test/payment', frame_url='http://example.test/payment'), 'page-insecure')])
def test_a_refused_card_pin_names_its_reason_before_any_entry_is_read(chrome, mutation, changes, reason):
    from akdbx import reasons
    if mutation == 'PAGE':
        changes = {k: v.replace('PAGE', chrome.url) for k, v in changes.items()}
    elif mutation:
        evaluate(chrome, mutation)
    response = pin(chrome, **changes)
    assert response['ok'] is False and response['delivery'] == 'not-started'
    if reason is None:
        assert 'reason' not in response and response['error'].startswith('card fill not started: target unavailable')
    else:
        text = {'token-conflict': 'autocomplete=street-address', 'field-style': 'filter: opacity(0) on <body>'}.get(reason)
        assert response == reasons.refusal(reason, 'card fill', text)
    assert chrome.broker.card_targets.pins == {}
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def capture(chrome, selector='#number', kind='card', field='cc-number', **extra):
    request = dict(action='capture-page-shape', shape_protocol=1, page_id=chrome.page, frame_id=chrome.frame,
                   top_url=chrome.url, frame_url=chrome.url, selector=selector, kind=kind, field=field)
    return chrome.broker.dispatch(request | extra)


def test_a_page_shape_keeps_structure_and_reasons_and_never_a_value(chrome):
    evaluate(chrome, """number.value = '4111 1111 1111 1111';
      number.setAttribute('data-private', 'jane@example.com'); number.setAttribute('name', 'holder-123456789');
      number.setAttribute('aria-label', 'Card number'); number.style.opacity = '0';
      // A date-like widget keeps its shown value in ARIA value attributes.
      number.setAttribute('aria-valuenow', '9'); number.setAttribute('aria-valuetext', 'September');""")
    response = capture(chrome)
    assert response['ok'] and response['reasons'] == ['field-hidden'], response
    # The random port can contain the same digits as the test card.
    assert response['top_origin'] == response['frame_origin'] == 'https://' + urlsplit(chrome.url).netloc
    text = json.dumps({k: v for k, v in response.items() if k not in ('top_origin', 'frame_origin')})
    for private in ('4111', 'jane@example.com', '123456789', 'data-private', 'aria-value', 'September'):
        assert private not in text
    target = response['shape']['target']
    assert target['attributes'] == {'id': 'number', 'autocomplete': 'cc-number', 'name': '[redacted]',
                                    'aria-label': 'Card number'}
    assert target['tag'] == 'input' and target['style']['opacity'] == '0'
    assert capture(chrome, kind='vault')['ok'] is False
    assert chrome.broker.card_targets.pins == {}


def test_a_page_shape_of_a_contact_field_hides_dates_on_other_controls(chrome):
    evaluate(chrome, """document.body.innerHTML = '<form><input id="phone" type="tel" autocomplete="tel">' +
        '<input type="number" aria-label="Day" data-testid="day-09">' +
        '<input autocomplete="bday" aria-label="1987-03-09"></form>';
        phone.setAttribute('name', 'private-prefix-' + 'x'.repeat(128) + '@example.test'); phone.focus()""")
    reply = capture(chrome, selector='#phone', kind='identity', field='tel')
    assert reply['ok'] and reply['shape']['target']['attributes']['autocomplete'] == 'tel'
    assert all(private not in json.dumps(reply) for private in ('day-09', '1987-03-09', 'private-prefix'))


@pytest.mark.parametrize('token', ['address-level1', 'address-level2', 'address-line3', 'section-1 shipping postal-code'])
def test_page_shape_replays_address_tokens_without_numeric_section_names(chrome, token):
    from page_shape_render import render
    request = dict(kind='identity', field=token.split()[-1], selector='#where')
    evaluate(chrome, f"""document.body.innerHTML = '<form><input id="where" autocomplete="{token}"></form>';
        document.getElementById('where').focus()""")
    reply = capture(chrome, **request)
    assert reply['ok'] and reply['reasons'] == []
    assert reply['shape']['target']['attributes']['autocomplete'] == token.replace('section-1', 'section-redacted')
    evaluate(chrome, 'document.body.innerHTML=' + json.dumps(render(reply['shape'])) +
             ";document.getElementById('where').focus()")
    assert shape_pin(chrome, request)['ok']


@pytest.mark.parametrize('target_id', ['s2', 'codeEntry-0', 'codeEntry-1'])
def test_page_shape_replay_can_use_a_reviewed_id_without_disclosing_it(chrome, target_id):
    from page_shape_render import load, render
    if target_id == 's2':
        fixture = load(Path(__file__).parent / 'page_shapes' / 'identity-tel-national.json')
        page, request = render(fixture['shape']), fixture['request']
        expected, position = fixture['reasons'], None
    else:
        page = PHONE_DIGITS
        expected, position = [], int(target_id[-1])
        request = dict(kind='identity', field='tel', selector='#' + target_id, phone_digit=position + 1, of_last=4)
    focus = ';document.getElementById(' + json.dumps(target_id) + ')?.focus()'
    evaluate(chrome, 'document.body.innerHTML=' + json.dumps(page) + focus)
    reply = capture(chrome, **request)
    assert reply['reasons'] == expected
    shape = reply['shape']
    assert shape['target']['attributes']['id'] == '[redacted]'
    page = render(shape, target_id=target_id, target_index=position)
    evaluate(chrome, 'document.body.innerHTML=' + json.dumps(page) + focus)
    assert shape['target']['attributes']['id'] == '[redacted]'
    pin = shape_pin(chrome, request)
    assert pin['ok'] == (not reply['reasons'])
    assert ([] if pin['ok'] else [pin.get('reason')]) == reply['reasons'][:1]


def test_page_shape_keeps_the_style_refusal_without_any_resource_url(chrome):
    from page_shape_render import render
    evaluate(chrome, """document.body.innerHTML='<form><input id="tel" autocomplete="tel"><input id="other"></form>';
        document.getElementById('other').style.maskImage='url("#private-1987-03-09")';
        document.getElementById('tel').style.filter='url("#private-filter")';
        document.getElementById('tel').focus()""")
    request = dict(selector='#tel', kind='identity', field='tel')
    reply = capture(chrome, **request)
    assert reply['reasons'] == ['field-style']
    assert all(marker not in json.dumps(reply) for marker in ('private-', 'url('))
    refused = shape_pin(chrome, request)
    assert (refused['reason'], refused['page_text']) == ('field-style', 'filter: url(...) on <input>')
    evaluate(chrome, 'document.body.innerHTML=' + json.dumps(render(reply['shape'])) +
             ";document.getElementById('tel').focus()")
    assert shape_pin(chrome, request).get('reason') == 'field-style'


@pytest.mark.parametrize('mutation,reason', [
    ("number.removeAttribute('autocomplete')", 'token-missing'),
    ("number.parentElement.style.opacity = '0'", 'field-hidden'),
    ("number.setAttribute('autocomplete', 'shipping cc-number')", 'token-conflict')])
def test_a_captured_shape_renders_and_refuses_with_the_same_reason(chrome, mutation, reason, tmp_path):
    """Capture, render the shape on a fresh page, pin there: the same named reason (the fixture pipeline)."""
    from page_shape_render import render
    evaluate(chrome, mutation)
    captured = capture(chrome)
    assert captured['reasons'][:1] == [reason], captured
    evaluate(chrome, 'document.body.innerHTML = ' + json.dumps(render(captured['shape'])))
    response = pin(chrome)
    assert response['ok'] is False and response.get('reason') == reason, response


def test_a_page_shape_prints_origins_never_a_path_that_may_hold_a_token(chrome):
    """A page address passed with --top-url-file stays private: the reply names origins only."""
    url = chrome.url.replace('/payment', '/confirm-email/synthetic-key-0f3a9c/') + '?code=synthetic-code#done'
    chrome.cdp.call('Page.navigate', {'url': url}, chrome.session)
    deadline = time.monotonic() + 10
    while not evaluate(chrome, "location.pathname.startsWith('/confirm-email') && !!document.getElementById('number')"):
        assert time.monotonic() < deadline
        time.sleep(.05)
    frame = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']['frame']['id']
    response = capture(chrome, top_url=url, frame_url=url, frame_id=frame)
    for private in ('synthetic-key', 'synthetic-code', 'confirm-email', '#done'):
        assert private not in json.dumps(response)
    assert response['ok'] and response['reasons'] == [], response
    origin = url.split('/confirm-email')[0]
    assert response['top_origin'] == response['frame_origin'] == origin


def test_a_page_shape_is_captured_while_the_vault_is_locked(chrome):
    chrome.broker.lock()
    assert chrome.broker.locked
    response = capture(chrome)
    assert response['ok'] and response['reasons'] == [] and response['shape']['matches'] == 1, response
    assert chrome.broker.locked


@pytest.mark.parametrize('changes, reason', [
    (dict(top_url='https://other.invalid/payment', frame_url='https://other.invalid/payment'), 'page-changed'),
    ('PAGE', 'frame-changed')])
def test_a_page_shape_of_a_changed_page_gives_its_reason_and_no_shape(chrome, changes, reason):
    """Another document than the one named is never read: its shape would carry the requested origin."""
    if changes == 'PAGE':
        changes = dict(frame_url=chrome.url + '#other')
    response = capture(chrome, **changes)
    assert response['ok'] and response['shape'] is None and reason in response['reasons'], response


def test_a_page_shape_of_a_phone_digit_box_uses_the_box_rules_of_its_pin(chrome):
    evaluate(chrome, f'document.body.insertAdjacentHTML("beforeend", {json.dumps(PHONE_DIGITS)});'
                     'document.getElementById("codeEntry-0").focus()')
    box = dict(selector='#codeEntry-0', kind='identity', field='tel')
    assert 'token-missing' in capture(chrome, **box)['reasons']
    digit = capture(chrome, **box, phone_digit=1, of_last=4)
    assert digit['ok'] and digit['reasons'] == [], digit
    # The pin's place and count checks: another digit's box, or another number of boxes.
    for place in (dict(phone_digit=2, of_last=4), dict(phone_digit=1, of_last=6)):
        other = capture(chrome, **box, **place)
        assert other['ok'] and other['reasons'] == ['field-place'], (place, other)
    wide = capture(chrome, **dict(box, selector='#wide-0'), phone_digit=1, of_last=4)
    assert wide['ok'] and wide['reasons'][:1] == ['field-kind'], wide
    # The pin's own option rules: a card, a count outside the range or a purpose is not a capture.
    for extra in (dict(kind='card', field='cc-number'), dict(of_last=99), dict(field_purpose='tel')):
        assert capture(chrome, **(box | dict(phone_digit=1, of_last=4) | extra))['ok'] is False
    assert chrome.broker.card_targets.pins == {}


def test_the_diagnosis_finds_a_digit_box_group_as_the_digit_pin_does():
    """DIAGNOSE keeps its own copy of the digit pin's group rule (the pin is also in the fill extension)."""
    from akdbx.browser_identity import DIGIT_PIN_SCRIPT
    from akdbx.field_rules import DIAGNOSE
    for part in ("['text','tel','number'].includes(n.type)", 'n.maxLength === 1', 'n.getRootNode() === doc',
                 'node && i < 8; ++i, node = node.parentElement', "node.querySelectorAll('input')",
                 'if (boxes.length > 1) return boxes;'):
        assert part in DIGIT_PIN_SCRIPT and part in DIAGNOSE, part
    assert 'boxes.length === digit.count && boxes[digit.index] === el' in DIAGNOSE


def test_a_page_shape_in_a_sandboxed_frame_names_its_reason(chrome):
    """A sandbox gives the frame an opaque origin: its parents are of another origin, the walk stops there."""
    framed = chrome.url.replace('/payment', '/framed-sandbox')
    chrome.cdp.call('Page.navigate', dict(url=framed), chrome.session)
    deadline, shape = time.monotonic() + 5, None
    while time.monotonic() < deadline:
        # The browser runs a sandboxed frame in its own process: it is a target of its own.
        frames = [t for t in chrome.cdp.call('Target.getTargets')['targetInfos']
                  if t['type'] == 'iframe' and t.get('parentId') == chrome.page and t['url'].endswith('/frame')]
        if frames:
            shape = capture(chrome, top_url=framed, frame_url=frames[0]['url'], frame_id=frames[0]['targetId'])
            if shape['ok'] and 'selector-none' not in shape['reasons']:
                break
        time.sleep(.05)
    assert shape and shape['ok'] and shape['shape'] and 'frame-cross-site' in shape['reasons'], shape


def test_the_shared_visibility_rule_for_the_popup_and_for_explain(chrome):
    """view=false (the popup's form partners): anywhere on the page, also below the fold of a scrolling box (an app
    shell); a pin still needs the field in the viewport. page=false: the field's own reasons on a hidden page too."""
    from akdbx.field_rules import FIELD_RULES
    evaluate(chrome, """document.documentElement.style.cssText = 'height:100%;overflow:hidden';
      document.body.style.cssText = 'height:100%;overflow:hidden;margin:0';
      document.body.insertAdjacentHTML('beforeend',
        '<div id=app style="height:100vh;overflow:auto"><div style="height:3000px"></div><input id=deep></div>');""")
    shown = evaluate(chrome, '(() => { const rules = ' + FIELD_RULES + '; const el = document.getElementById("deep");'
                             ' return [rules.shown(el, false), rules.shown(el, true)]; })()')
    assert shown == [None, 'field-offscreen']
    hidden = evaluate(chrome, '(() => { const rules = ' + FIELD_RULES + '; const el = document.getElementById("number");'
                              ' el.disabled = true;'
                              ' Object.defineProperty(document, "visibilityState", {get: () => "hidden", configurable: true});'
                              ' const found = [rules.shown(el), rules.shown(el, true, false)];'
                              ' delete document.visibilityState; return found; })()')
    assert hidden == ['page-focus', 'field-disabled']


@pytest.mark.parametrize('where', ['field', 'frame-centre'])
def test_a_same_origin_frame_is_checked_at_the_field_point_as_the_pin_checks_it(chrome, where):
    """A cover over the field's point on the parent page refuses with frame-owner; one over the frame's centre does not."""
    framed = chrome.url.replace('/payment', '/framed')
    chrome.cdp.call('Page.navigate', dict(url=framed), chrome.session)
    deadline, frame = time.monotonic() + 3, None
    while time.monotonic() < deadline:
        tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
        if tree.get('childFrames') and tree['childFrames'][0]['frame']['url'].endswith('/frame'):
            frame = tree['childFrames'][0]['frame']
            if evaluate(chrome, "!!document.querySelector('iframe')?.contentDocument?.getElementById('number')"):
                break
        time.sleep(.01)
    assert frame
    evaluate(chrome, "document.querySelector('iframe').style.height='250px';")
    evaluate(chrome, """((where) => { const f = document.querySelector('iframe'), n = f.contentDocument.getElementById('number');
      const b = f.getBoundingClientRect(), r = n.getBoundingClientRect();
      const x = where === 'field' ? b.left + f.clientLeft + r.left + r.width / 2 : b.left + b.width / 2;
      const y = where === 'field' ? b.top + f.clientTop + r.top + r.height / 2 : b.top + b.height / 2;
      const c = document.createElement('div');
      c.style.cssText = `position:fixed;left:${x - 3}px;top:${y - 3}px;width:6px;height:6px;background:white;z-index:9`;
      document.body.append(c); })(""" + json.dumps(where) + ')')
    request = dict(top_url=framed, frame_url=frame['url'], frame_id=frame['id'])
    response = pin(chrome, **request)
    shape = capture(chrome, **request)
    if where == 'field':
        assert response['ok'] is False and response.get('reason') == 'frame-owner', response
        assert shape['ok'] and shape['reasons'] == ['frame-owner'], shape
    else:
        assert response['ok'], response
        assert shape['ok'] and shape['reasons'] == [], shape


def shape_pin(chrome, request):
    """The pin of a fixture's own kind with the options that its capture recorded, on this page (0.69.0: every
    kind, not only cards). A password pin names a purpose only when the capture did (field_purpose)."""
    kind, page = request['kind'], dict(page_id=chrome.page, frame_id=chrome.frame, top_url=chrome.url)
    options = {k: request[k] for k in ('field_purpose', 'allow_autocomplete_off', 'phone_digit', 'of_last')
               if k in request}
    if kind in ('username', 'password'):
        if 'field_purpose' in options:
            options['password_purpose'] = options.pop('field_purpose')
        return chrome.broker.dispatch(dict(action='pin-password-target', password_protocol=1, **page,
                                           selector=request['selector'], mode=kind, **options))
    action, protocol = {'card': ('pin-card-target', 'card_protocol'), 'identity': ('pin-identity-target', 'identity_protocol'),
                        'code': ('pin-code-target', 'sms_protocol')}[kind]
    return chrome.broker.dispatch(dict(action=action, **{protocol: 1}, **page, frame_url=chrome.url,
                                       field=request['field'], selector=request['selector'], **options))


def test_every_page_shape_fixture_is_free_of_values_and_reproduces_its_reason(chrome, monkeypatch):
    from pathlib import Path
    from page_shape_render import load, render
    from akdbx import page_shape
    fixtures = sorted((Path(__file__).parent / 'page_shapes').glob('*.json'))
    # A fixture of every kind that capture-page-shape records.
    assert {load(path)['request']['kind'] for path in fixtures} == set(page_shape.KINDS)
    # This page's broker pins passwords over the card route's browser.
    monkeypatch.setattr(chrome.broker.passwords, 'profile', chrome.broker.card_targets.profile)
    for path in fixtures:
        text = path.read_text(encoding='utf-8')
        fixture = load(path)
        assert '@' not in text and not __import__('re').search(r'[0-9]{6,}', text), path.name
        assert '"value"' not in text, path.name
        request = fixture['request']
        # The field has the keyboard focus only when it had it at the capture (page state, as the shape records).
        focus = ';document.querySelector(' + json.dumps(request['selector']) + ')?.focus()'
        evaluate(chrome, 'document.body.innerHTML = ' + json.dumps(render(fixture['shape'])) +
                 (focus if fixture['shape']['focused'] else ''))
        response = shape_pin(chrome, request)
        assert response['ok'] is False and response.get('reason') == fixture['reasons'][0], (path.name, response)


def test_birth_date_pins_bind_one_focused_numeric_part_or_one_date(chrome, deployed, tmp_path, capsys, caplog):
    from urllib.parse import urlencode
    from test_identities import LABEL, private_path, saved_identity
    from test_web_unlock import call
    from test_writes import reopened

    broker, typer, path, web = deployed
    broker.identity_targets.profile = chrome.profile
    rpc = tmp_path / 'private' / 'birth.sock'
    evaluate(chrome, """document.body.innerHTML = `<form><fieldset><legend>Date of birth</legend>
      <input id="day" type="number" aria-label="Day" min="1" max="31">
      <input id="month" type="number" aria-label="Month" min="1" max="12" autocomplete="off">
      <input id="year" type="number" aria-label="Year" autocomplete="section-me billing BDAY-YEAR">
      </fieldset><input id="full" type="date" autocomplete="bday">
      <div role="group" aria-label="Date"><div><span id="text-label" hidden>Date Day</span>
        <input id="textDay" type="text" role="spinbutton" aria-labelledby="text-label">
      </div></div><input id="other"></form>`;
      window.changes = [];
      for (const event of ['input','change','keydown','paste','submit'])
        document.addEventListener(event, e => changes.push([event, e.target.id]));
      day.focus()""")
    initial = dict(kind='identity', selector='#day', field='bday-day', field_purpose='bday-day')
    evaluate(chrome, "day.setAttribute('data-testid','day-09'); other.setAttribute('aria-label','1987-03-09')")
    shape = capture(chrome, **initial)
    assert shape['reasons'] == [] and shape['shape']['target']['attributes'] == {'type': 'number'}
    assert '1987-03-09' not in json.dumps(shape) and 'day-09' not in json.dumps(shape)
    assert shape_pin(chrome, initial)['ok']
    chrome.broker.identity_targets.close()

    def command(*args):
        assert cli.main(['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', *args]) == 0
        output = capsys.readouterr()
        assert '1987-03-09' not in output.out + output.err + caplog.text
        return json.loads(output.out)

    def handle():
        return command('search-identities', LABEL, '--exact', '--group', 'Web')['entries'][0]['handle']

    with running_broker(rpc, broker):
        saved_identity(broker, web, tel='+1 555 0100')
        pending = command('update-identity', '--title', LABEL, '--group', 'Web', '--fields', 'bday', '--', handle())
        assert call(web, 'POST', private_path(pending), urlencode(dict(bday='1987-03-09', confirmed='yes')))[0] == 200
        broker.vault = reopened(path)
        for element, field, options in [
            ('day', 'bday-day', ['--field-purpose', 'bday-day']),
            ('month', 'bday-month', ['--field-purpose', 'bday-month', '--allow-autocomplete-off']),
            ('year', 'bday-year', []), ('full', 'bday', []),
            ('textDay', 'bday-day', ['--field-purpose', 'bday-day']),
        ]:
            evaluate(chrome, f"document.getElementById('{element}').focus()")
            target = command('pin-identity-target', '--route', 'cdp', '--page-id', chrome.page, '--frame-id', chrome.frame,
                             '--top-url', chrome.url, '--frame-url', chrome.url, '--selector', '#' + element,
                             '--field', field, *options)['target']
            receipt = command('fill-identity', '--field', field, '--target', target, '--notify-page', '--', handle())
            assert receipt == dict(ok=True, filled=field, identity_delivery='cdp-identity-element-v1')
        assert evaluate(chrome, """day.valueAsNumber === 9 && month.valueAsNumber === 3 &&
          year.valueAsNumber === 1987 && full.value === '1987-03-09' && textDay.value === '09' && other.value === ''""")
        assert evaluate(chrome, 'changes') == [[event, name] for name in ('day', 'month', 'year', 'full', 'textDay')
                                                for event in ('input', 'change')]
        assert not typer.events and all(line['outcome'] == 'filled' for line in command('fill-log')['lines'])


def test_tel_national_requires_a_distinct_pin_and_delivers_only_national_digits(chrome, tmp_path, capsys, caplog):
    from page_shape_render import load, render
    from test_identities import SyntheticPhone

    fixture = load(Path(__file__).parent / 'page_shapes' / 'identity-tel-national.json')
    evaluate(chrome, 'document.body.innerHTML = ' + json.dumps(render(fixture['shape'])) + ';s2.focus()')
    assert capture(chrome, **fixture['request'])['reasons'] == ['token-conflict']
    assert shape_pin(chrome, fixture['request'])['reason'] == 'token-conflict'
    request = dict(kind='identity', field='tel-national', selector='#s2')
    assert capture(chrome, **request)['reasons'] == []
    override = dict(request, field_purpose='tel-national', allow_autocomplete_off=True)
    assert shape_pin(chrome, override) == failure(kind='identity')
    assert not capture(chrome, **override)['ok']
    assert not chrome.broker.identity_targets.pins

    phone = SyntheticPhone(uuid='mobile', title='Mobile', path=('Web', 'Mobile'))
    phone.tel = '07000 000000'
    chrome.broker.vault.entries.append(phone)
    rpc = tmp_path / 'private' / 'national.sock'

    def command(*args, code=0):
        assert cli.main(['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', *args]) == code
        output = capsys.readouterr()
        for value in (phone.tel, '7000000000'):
            assert value not in output.out + output.err + caplog.text
        return json.loads(output.out)

    def target():
        return command('pin-identity-target', '--route', 'cdp', '--page-id', chrome.page, '--frame-id', chrome.frame,
                       '--top-url', chrome.url, '--frame-url', chrome.url, '--selector', '#s2',
                       '--field', 'tel-national')['target']

    def deliver(token, *options, code=0):
        handle = command('search-identities', 'Mobile', '--exact')['entries'][0]['handle']
        return command('fill-identity', '--field', 'tel-national', '--format', 'national', '--calling-code', '44',
                       *options, '--target', token, '--', handle, code=code)

    with running_broker(rpc, chrome.broker):
        token = target()
        evaluate(chrome, "s2.autocomplete = 'tel'")
        assert deliver(token, code=1) == failure(kind='identity')
        assert evaluate(chrome, "s2.value === '' && events.length === 0")
        evaluate(chrome, "s2.autocomplete = 'section-order shipping mobile TEL-NATIONAL'")
        assert deliver(token, code=1) == failure(kind='identity')
        token = target()
        evaluate(chrome, "s2.replaceWith(s2.cloneNode()); s2.focus()")
        assert deliver(token, code=1) == failure(kind='identity')
        assert evaluate(chrome, "s2.value === '' && events.length === 0")
        assert deliver(target(), '--notify-page') == dict(ok=True, filled='tel-national',
                                                         identity_delivery='cdp-identity-element-v1')
        assert evaluate(chrome, "s2.value === '7000000000' && events.join() === 's2'")
        # A page handler that changes the field after the write makes delivery uncertain.
        evaluate(chrome, "s2.value = ''; s2.oninput = () => { s2.value = '' }")
        token = target()
        assert deliver(token, '--notify-page', code=1) == failure(True, kind='identity')
        assert deliver(token, '--notify-page', code=1) == failure(kind='identity')
        assert evaluate(chrome, "events.join() === 's2,s2'")
        log = command('fill-log')
        assert [line['outcome'] for line in log['lines']] == ['filled', 'uncertain']


def content_world(chrome):
    """The built fill extension's content script in an isolated world of the test page (no extension APIs)."""
    context = chrome.cdp.call('Page.createIsolatedWorld', {'frameId': chrome.frame, 'worldName': 'akdbx-content-test'},
                              chrome.session)['executionContextId']

    def run(expression):
        result = chrome.cdp.call('Runtime.evaluate', {'expression': expression, 'contextId': context,
                                                      'returnByValue': True, 'awaitPromise': True}, chrome.session)
        assert 'exceptionDetails' not in result, result
        return result['result'].get('value')
    run(extension_host._content_script())
    return run


def test_birth_date_parts_require_unambiguous_purpose_and_unchanged_empty_fields(chrome):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      globalThis.setup = () => {
        document.body.innerHTML = '<form><fieldset><legend>Date of birth</legend><label for="part">Day</label>' +
          '<input type="number" id="part"><input id="other"></fieldset></form>';
        globalThis.part = document.getElementById('part');
        part.focus();
      };
      globalThis.pin = (extra = {}) => api.pin('identity',
        {selector:'#part', field:'bday-day', field_purpose:'bday-day', ...extra}, location.href, location.href);
      globalThis.write = (value, notify_page=false) => api.fill(key, 'identity', {value,notify_page}, 30000);
      setup()""")
    assert run("pin({field_purpose:undefined})") is None
    assert run("pin({field:'bday-month',field_purpose:'bday-month'})") is None
    assert run("pin({field:'bday',field_purpose:'bday'})") is None
    for change in (
        "part.type='hidden'", "part.type='date'", "part.type='email'", "part.type='password'",
        "part.setAttribute('aria-label','Day or Month')", "part.placeholder='MM'", "part.value='4'",
        "part.setAttribute('aria-labelledby','missing')", "part.setAttribute('role','button')",
        "part.setAttribute('aria-valuenow','0')", "part.setAttribute('aria-valuetext','1')",
        "part.parentElement.setAttribute('aria-disabled','true')",
        "part.parentElement.setAttribute('aria-hidden','true')", "part.setAttribute('aria-readonly','true')",
        "part.parentElement.style.opacity=0", "part.parentElement.hidden=true", "part.readOnly=true",
        "part.parentElement.disabled=true", "part.labels[0].remove()", "part.autocomplete='off'",
        "part.setAttribute('autocomplete','bday-day bday-month')", "part.autocomplete='cc-exp-month'",
        "part.autocomplete='tel'", "part.autocomplete='bday'", "part.autocomplete='bday-year'",
        "part.autocomplete='mobile bday-day'", "part.autocomplete='bday-day webauthn'",
        "document.querySelector('legend').textContent='Expiration date'",
        "part.autocomplete='bday-day'; document.querySelector('legend').textContent='Expiration date'",
        "part.autocomplete='bday-day'; part.labels[0].textContent='Expiry date'",
        "part.autocomplete='bday-day'; part.labels[0].textContent='Valid through'",
        "part.autocomplete='bday-day'; document.querySelector('legend').textContent='Valid\\n  until'",
        "part.after(part.cloneNode())", "document.getElementById('other').focus()",
    ):
        run('setup();' + change)
        assert run('pin()') is None, change
    for change in (
        "part.value='4'", "part.type='text'", "part.setAttribute('aria-label','Month')",
        "part.setAttribute('aria-valuenow','2')", "part.placeholder='DD'", "part.name='other'",
        "part.max='31'", "part.autocomplete='bday-day'", "part.labels[0].textContent='Month'",
        "part.setAttribute('role','spinbutton')", "part.parentElement.style.display='none'",
        "part.replaceWith(part.cloneNode()); document.getElementById('part').focus()",
        "document.querySelector('legend').textContent='Other date'", "document.getElementById('other').focus()",
    ):
        assert run('setup(); (async()=>!!(globalThis.key=await pin()))()')
        run(change)
        assert run("write('09',true)") == 'refused', change
        assert run("write('09')") == 'refused'
        assert run("part.value !== '9' && document.getElementById('other').value === ''")
    for attributes, value in [
        ('max="8"', '09'), ('min="10"', '09'), ('step="2"', '09'), ('', '00'), ('', '32'),
        ('type="text" pattern="[0-5]"', '09'), ('type="text" maxlength="1"', '09'),
        ('type="tel" minlength="3"', '09'), ('', '１'), ('', '3.2'), ('', '1987-03-09'),
    ]:
        run("""setup(); part.outerHTML='<input id="part" ' + """ + json.dumps(attributes) +
            """ + '>'; globalThis.part=document.getElementById('part');part.focus()""")
        assert run('(async()=>!!(globalThis.key=await pin()))()')
        assert run(f'write({json.dumps(value)})') == 'refused' and run("part.value === ''")
    run("""setup(); part.type='text'; part.labels[0].remove(); part.setAttribute('aria-labelledby','day-label');
      part.insertAdjacentHTML('beforebegin','<span id="day-label">Day, Date of birth</span>');
      part.focus(); part.addEventListener('input',()=>{part.value='';})""")
    assert run('(async()=>!!(globalThis.key=await pin()))()')
    assert run("write('09',true)") == 'uncertain'
    assert run("write('09',true)") == 'refused'
    assert run('(async()=>!!(globalThis.key=await pin()))()')
    assert run("write('09')") == 'filled' and run("part.value === '09'")


@pytest.mark.parametrize('change', ['reference', 'legend', 'group', 'spaced-role', 'title'])
def test_birth_date_binding_rechecks_referenced_text_and_named_group_through_wrappers(chrome, change):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      document.body.innerHTML = '<fieldset><legend>Date of birth</legend><div role="group">' +
        '<span id="which">Day</span><input type="number" id="part" aria-labelledby="which" ' +
        'autocomplete="bday-day"></div></fieldset>';
      globalThis.part = document.getElementById('part');
      globalThis.pin = () => api.pin('identity', {selector:'#part',field:'bday-day'},location.href,location.href);
      part.focus()""")
    if change == 'group':
        run("""document.querySelector('legend').remove();
            document.querySelector('fieldset').setAttribute('aria-label','Date of birth')""")
    if change == 'spaced-role':
        run("""part.parentElement.setAttribute('role','group ');
            part.parentElement.setAttribute('aria-label','Date of birth')""")
    if change == 'title':
        run("part.removeAttribute('aria-labelledby');part.title='Day'")
    assert run('(async()=>!!(globalThis.key=await pin()))()')
    run({
        'reference': """document.getElementById('which').innerHTML='<span hidden>Day</span><img alt="Month">'""",
        'legend': "document.querySelector('legend').textContent='Expiration date'",
        'group': "document.querySelector('fieldset').setAttribute('aria-label','Valid through')",
        'spaced-role': "part.parentElement.setAttribute('aria-label','Expiration date')",
        'title': "part.title='Month'",
    }[change])
    assert run("api.fill(key,'identity',{value:'09',notify_page:true},30000)") == 'refused'
    assert run("part.value === ''") and run('pin()') is None


@pytest.mark.parametrize('label', ['<img id="ref" alt="Day">', '<span id="ref" title="Day"> </span>',
                                   '<textarea id="ref">Day</textarea>'])
def test_birth_date_requires_actual_plain_text_on_external_references(chrome, label):
    run = content_world(chrome)
    run("document.body.innerHTML=" + json.dumps(label + '<input type="number" id="part" '
        'autocomplete="bday-day" aria-labelledby="ref">') + ";document.getElementById('part').focus()")
    assert run("""globalThis.__akdbxContent.pin('identity',{selector:'#part',field:'bday-day'},
               location.href,location.href)""") is None


def test_birth_date_text_spinbuttons_require_one_referenced_part(chrome):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      globalThis.setup = () => {
        document.body.innerHTML = '<fieldset><legend>Date of birth</legend>' +
          '<span hidden id="prefix">Date</span><span hidden id="unit">Day</span>' +
          '<div role="group" aria-labelledby="prefix"><div><input id="part" type="text" ' +
          'role="spinbutton" aria-labelledby="prefix unit" placeholder="DD">' +
          '<span hidden id="next">Month</span><input id="other" type="text" role="spinbutton" ' +
          'aria-labelledby="prefix next" placeholder="MM"></div></div></fieldset>';
        for (const id of ['prefix', 'unit', 'part']) globalThis[id] = document.getElementById(id);
        globalThis.group = part.closest('[role=group]');
        globalThis.edits = 0;
        part.oninput = part.onchange = () => edits++;
        part.focus();
      };
      globalThis.pin = (extra = {}) => api.pin('identity', {
        selector:'input[type="text"][role="spinbutton"][aria-labelledby]:focus',
        field:'bday-day', field_purpose:'bday-day', ...extra}, location.href, location.href);
      globalThis.write = () => api.fill(key, 'identity', {value:'09',notify_page:true}, 30000);
      setup()""")
    assert run('pin({field_purpose:undefined})') is None
    for change in (
        "part.setAttribute('aria-labelledby','prefix')", "part.setAttribute('aria-labelledby','unit unit')",
        "part.autocomplete='bday-day'; part.setAttribute('aria-labelledby','unit unit')",
        "part.autocomplete='bday-day'; prefix.textContent='Day'",
        "part.setAttribute('aria-labelledby','prefix unit next')", "part.setAttribute('aria-labelledby','unit prefix')",
        "unit.textContent='Day Month'", "unit.textContent='Month'", "unit.textContent='Day of payment'",
        "prefix.textContent='Expiration date'", "prefix.textContent='Appointment date'",
        "group.setAttribute('aria-label','Date of birth')", "part.setAttribute('aria-label','Month')",
        "part.setAttribute('aria-label','Day')", "part.title='Year'", "part.placeholder='MM'",
        "unit.innerHTML='<span>Day</span>'", "unit.after(unit.cloneNode(true))",
        "part.insertAdjacentHTML('beforebegin','<label for=part>Day</label>')",
        "document.querySelector('legend').textContent='Expiry date'",
        "document.querySelector('legend').textContent='Valid through'",
        "part.autocomplete='bday-day'; document.querySelector('legend').textContent='Expiration date'",
        "part.autocomplete='bday-day'; document.querySelector('legend').textContent='Expiry date (required)'",
        "part.autocomplete='bday-day'; document.querySelector('legend').textContent='Appointment date (required)'",
        "group.setAttribute('aria-label','Date')", "group.setAttribute('aria-labelledby','missing')",
        "part.autocomplete='cc-exp-month'", "part.autocomplete='off'", "part.type='number'",
        "part.setAttribute('aria-valuenow','0')", "part.setAttribute('aria-valuetext','1')",
        "part.setAttribute('aria-valuetext','MM')", "part.value='1'", "part.value='DD'",
        "part.setAttribute('aria-valuetext','Empty'); part.value='1'",
        "part.readOnly=true", "group.setAttribute('aria-hidden','true')",
    ):
        run('setup();' + change)
        assert run('pin()') is None, change
    for change in (
        "unit.textContent='Month'", "prefix.textContent='Valid until'", "part.value='1'",
        "part.setAttribute('aria-valuetext','Empty')", "part.setAttribute('aria-valuenow','1')",
        "group.setAttribute('aria-labelledby','unit')", "group.hidden=true",
        "document.getElementById('other').focus()",
        "document.querySelector('legend').textContent='Expiry date'",
        "part.replaceWith(part.cloneNode()); document.getElementById('part').focus()",
    ):
        assert run('setup(); (async()=>!!(globalThis.key=await pin()))()')
        run(change)
        assert run('write()') == 'refused', change
        assert run("edits===0 && document.getElementById('part').value!=='09' && document.getElementById('other').value===''")
    for shape in (
        "part.setAttribute('aria-valuetext','Empty')",
        "unit.outerHTML='<label id=unit for=part>Day</label>'",
        "unit.textContent='Date Day'; part.setAttribute('aria-labelledby','unit')",
        "part.setAttribute('aria-labelledby','unit'); part.setAttribute('aria-valuetext','DD')",
        "group.setAttribute('aria-labelledby',''); group.setAttribute('aria-label','Date of birth')",
    ):
        run('setup();' + shape)
        assert run('(async()=>!!(globalThis.key=await pin()))()'), shape
        assert run('write()') == 'filled'
        assert run("edits===2 && part.value==='09'")
        assert run('pin()') is None
    # Preserve unambiguous token-based fields inside or outside a named group.
    for shape in (
        "document.querySelector('legend').textContent='Date of birth (required)'",
        "unit.textContent='Jour'; part.setAttribute('aria-labelledby','unit'); part.placeholder=''",
        "group.removeAttribute('role'); document.querySelector('legend').remove()",
    ):
        run("setup(); part.autocomplete='bday-day';" + shape)
        assert run('(async()=>!!(globalThis.key=await pin({field_purpose:undefined})))()'), shape
        assert run('write()') == 'filled'


def test_birth_date_empty_pattern_refuses_before_any_event(chrome):
    run = content_world(chrome)
    run("""globalThis.api=globalThis.__akdbxContent;
        document.body.innerHTML='<input type="text" id="part" autocomplete="bday-day" pattern="">';
        globalThis.part=document.getElementById('part');
        globalThis.count=0;part.oninput=()=>count++;part.focus()""")
    assert run("""(async()=>!!(globalThis.key=await api.pin('identity',{selector:'#part',field:'bday-day'},
               location.href,location.href)))()""")
    assert run("api.fill(key,'identity',{value:'09',notify_page:true},30000)") == 'refused'
    assert run("count===0 && part.value===''")


def test_native_birth_date_probe_uses_the_same_step_base_as_the_cleared_input(chrome):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      globalThis.setup = async (field, type, base) => {
        document.body.innerHTML = '<input id="part" step="2">';
        globalThis.part = document.getElementById('part');
        part.type=type; part.autocomplete=field; part.defaultValue=base; part.value=''; part.focus();
        globalThis.count=0; part.oninput=()=>count++;
        globalThis.key=await api.pin('identity',{selector:'#part',field},location.href,location.href);
        return !!key;
      };
      globalThis.write = value => api.fill(key, 'identity', {value,notify_page:true},30000)""")
    for field, kind, base, valid, invalid in [
        ('bday-day', 'number', '1', '09', '08'),
        ('bday', 'date', '1970-01-02', '2000-01-01', '2000-01-02'),
    ]:
        setup = f"setup('{field}','{kind}','{base}')"
        assert run(setup)
        assert run(f"write('{invalid}')") == 'refused'
        assert run("part.value==='' && count===0")
        assert run(setup)
        assert run(f"write('{valid}')") == 'filled' and run('count===1 && part.validity.valid')
        assert run(setup)
        run("part.removeAttribute('value')")
        assert run(f"write('{invalid}')") == 'refused' and run("part.value==='' && count===0")


def test_birth_date_tokens_exclude_the_popup_and_honour_calendar_and_range_limits(chrome):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      document.body.innerHTML = '<form><input id="date"><input id="pw" type="password"></form>';
      globalThis.el = document.getElementById('date');
      globalThis.send = async (field, value) => {
        const key = await api.pin('identity',{selector:'#date',field},location.href,location.href);
        return key ? api.fill(key,'identity',{value},30000) : 'no-pin';
      }""")
    for field, invalid, valid in [('bday', '1900-02-29', '2000-02-29'), ('bday-month', '13', '12'),
                                  ('bday-day', '32', '31'), ('bday-year', '0000', '1987')]:
        run(f"el.value=''; el.autocomplete='section-person billing {field}'; el.focus()")
        assert run('api.probe()') is None
        assert run("document.getElementById('pw').focus(); api.probe().roles") == ['password']
        assert run(f"el.focus(); send('{field}', '{invalid}')") == 'refused'
        assert run(f"send('{field}', '{valid}')") == 'filled'
        assert run(f"send('{field}', '{valid}')") == 'no-pin'
    run("el.value=''; el.type='date'; el.autocomplete='bday'; el.max='1990-01-01'; el.focus()")
    assert run("send('bday','1990-01-02')") == 'refused'
    assert run("send('bday','1990-01-01')") == 'filled'
    run("el.value=''; el.setAttribute('aria-label','Expiration date')")
    assert run("send('bday','1990-01-01')") == 'no-pin'
    run("el.setAttribute('aria-label','Geburtsdatum')")
    assert run("send('bday','1990-01-01')") == 'filled'


def test_editable_birth_segments_need_one_confirmed_beforeinput_and_never_paint_a_value(chrome):
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
      globalThis.setup = () => {
        document.body.innerHTML = '<span id="name">Date of birth</span><div role="group" aria-labelledby="name">' +
          '<span id="part" role="spinbutton" contenteditable="true" inputmode="numeric" aria-label="Day, "' +
          ' aria-labelledby="part name" aria-valuemin="1" aria-valuemax="31">dd</span>' +
          '<span id="next" role="spinbutton" tabindex="0">mm</span></div>';
        globalThis.part = document.getElementById('part');
        globalThis.count = 0;
        part.addEventListener('beforeinput',()=>count++);
        part.focus();
      };
      globalThis.pin = (extra = {}) => api.pin('identity',
        {selector:'#part',field:'bday-day',field_purpose:'bday-day',...extra},location.href,location.href);
      globalThis.write = async (notify_page=true) => {
        const key = await pin();
        return key ? api.fill(key,'identity',{value:'09',notify_page},30000) : 'no-pin';
      }""")
    for change in (
        "part.contentEditable='false'", "part.inputMode='text'", "part.setAttribute('role','textbox')",
        "part.textContent='2'", "part.textContent='mm'", "part.setAttribute('aria-valuenow','10')",
        "part.setAttribute('aria-readonly','true')", "part.setAttribute('aria-hidden','true')",
        "part.setAttribute('disabled','')", "part.setAttribute('aria-valuetext','3')",
        "part.innerHTML='<span>dd</span>'", "part.setAttribute('aria-label','Month')",
        "part.setAttribute('aria-labelledby','part missing')", "part.setAttribute('autocomplete','cc-exp')",
        "part.setAttribute('aria-labelledby','name')",
        "part.removeAttribute('aria-label'); part.setAttribute('aria-labelledby','name'); part.setAttribute('placeholder','DD')",
        "part.removeAttribute('aria-label'); part.setAttribute('aria-labelledby','which'); "
        "part.insertAdjacentHTML('beforebegin','<span id=\"which\" aria-label=\"Month\">Day</span>')",
        "part.setAttribute('aria-labelledby','part icon'); "
        "part.insertAdjacentHTML('beforebegin','<img id=\"icon\" alt=\"Month\">')",
        "part.parentElement.contentEditable='true'", "part.parentElement.style.opacity=0",
    ):
        assert run('setup();' + change + ';write()') == 'no-pin', change
        assert run('count') == 0
    assert run("setup();pin({field_purpose:undefined})") is None
    run("""part.removeAttribute('aria-label'); part.setAttribute('aria-labelledby','which');
        part.insertAdjacentHTML('beforebegin','<span id="which">Day</span>')""")
    assert run("(async()=>!!(globalThis.key=await pin()))()")
    run("document.getElementById('which').setAttribute('aria-label','Month')")
    assert run("api.fill(key,'identity',{value:'09',notify_page:true},30000)") == 'refused'
    assert run('count') == 0
    run('setup()')
    assert run('write(false)') == 'refused' and run("count===0 && part.textContent==='dd'")
    assert run('write()') == 'uncertain' and run("count===1 && part.textContent==='dd'")
    assert run("setup();(async()=>!!(globalThis.key=await pin()))()")
    run("part.textContent='6'")
    assert run("api.fill(key,'identity',{value:'09',notify_page:true},30000)") == 'refused'
    assert run('count') == 0
    for effect in ("", "part.textContent='09'", "part.setAttribute('aria-valuenow','9')",
                   "part.textContent='09'; part.setAttribute('aria-valuenow','8')",
                   "part.textContent='09'; part.setAttribute('aria-valuenow','9'); part.hidden=true"):
        run("setup(); part.onbeforeinput=e=>{e.preventDefault();" + effect + "}")
        assert run("write()") == 'uncertain' and run('count') == 1
    run("""setup();part.onbeforeinput=e=>{
        if(e.target!==part || e.inputType!=='insertText' || e.data!=='09')return;
        e.preventDefault(); part.textContent=e.data;
        part.setAttribute('aria-valuenow',String(Number(e.data)));document.getElementById('next').focus();
      }""")
    assert run("write()") == 'filled' and run('count') == 1
    assert run("part.focus();write()") == 'no-pin'


def test_editable_birth_segment_cannot_confirm_a_value_while_announcing_empty(chrome):
    run = content_world(chrome)
    run("""globalThis.send = async text => {
      document.body.innerHTML = '<span role="spinbutton" contenteditable="true" inputmode="numeric" ' +
        'aria-label="Day" aria-valuetext="Empty">dd</span>';
      const part = document.querySelector('span');
      part.focus();
      part.onbeforeinput = e => {
        e.preventDefault(); part.textContent=e.data;
        part.setAttribute('aria-valuenow', '9'); part.setAttribute('aria-valuetext',text);
      };
      const api = globalThis.__akdbxContent;
      const key = await api.pin('identity',{selector:'span',field:'bday-day',field_purpose:'bday-day'},
                                location.href,location.href);
      return key ? api.fill(key,'identity',{value:'09',notify_page:true},30000) : 'no-pin';
    }""")
    assert run("send('Empty')") == 'uncertain'
    assert run("send('DD')") == 'uncertain'
    assert run("send('9th')") == 'filled'


def test_the_popup_never_guesses_a_tel_national_input_is_a_username(chrome):
    evaluate(chrome, """document.body.innerHTML = '<form><input id="phone" type="text"'
        + ' autocomplete="section-main mobile tel-national"><input id="pw" type="password"></form>'""")
    run = content_world(chrome)
    assert run("document.getElementById('phone').focus(); globalThis.__akdbxContent.probe()?.roles") is None
    assert run("document.getElementById('pw').focus(); globalThis.__akdbxContent.probe().roles") == ['password']
    run("""document.getElementById('phone').insertAdjacentHTML('beforebegin',
        '<input id="before" autocomplete="name">')""")
    assert run('globalThis.__akdbxContent.probe().roles') == ['password']
    run("document.getElementById('phone').type = 'tel'")
    assert run('globalThis.__akdbxContent.probe().roles') == ['password']
    for hint in ('', 'on', 'off', 'username', 'section-login username webauthn', 'email', 'work email webauthn'):
        run(f"document.getElementById('before').autocomplete = '{hint}'")
        assert run('globalThis.__akdbxContent.probe().roles') == ['password', 'username']
    for hint in ('name', 'email tel-national', 'tel-national username', 'cc-number', 'one-time-code'):
        run(f"document.getElementById('before').setAttribute('autocomplete', '{hint}')")
        assert run('globalThis.__akdbxContent.probe().roles') == ['password']


def test_tel_national_checks_the_exact_token_type_and_digits_in_the_content_script(chrome):
    evaluate(chrome, """document.body.innerHTML = '<form><input id="other" autocomplete="email">'
        + '<input id="phone" type="tel" autocomplete="tel-national"></form>'""")
    run = content_world(chrome)
    run("""globalThis.api = globalThis.__akdbxContent;
        globalThis.phone = document.getElementById('phone');
        globalThis.args = (extra = {}) => ['identity', {selector:'#phone', field:'tel-national', ...extra},
                                            location.href, location.href, false];
        phone.focus()""")
    assert run('api.probe()') is None
    assert run("document.getElementById('other').focus(); api.probe().roles") == ['email']
    run('phone.focus()')
    for token in ('', 'on', 'off', 'tel', 'tel-country-code', 'tel-area-code', 'tel-local', 'tel-extension',
                  'email', 'one-time-code', 'cc-number', 'unknown', 'tel-national webauthn', 'tel-national tel',
                  'tel-national tel-national', 'mobile shipping tel-national', 'home work tel-national'):
        run(f"phone.setAttribute('autocomplete', {json.dumps(token)})")
        assert run("api.pin(...args({field_purpose:'tel-national', allow_autocomplete_off:true}))") is None, token
        assert run("api.pin(...args())") is None, token
    run("phone.autocomplete = 'tel-national'")
    for kind in ('email', 'password', 'number', 'hidden'):
        run(f"phone.type = '{kind}'; phone.focus()")
        assert run("api.diagnose(...args())[0]") == 'field-kind'
        assert run("api.pin(...args())") is None
    run("""phone.type = 'text'; phone.focus(); phone.autocomplete = 'section-person billing home TEL-NATIONAL';
        globalThis.write = async (value) => api.fill(await api.pin(...args()), 'identity', {value}, 30000)""")
    for value in ('+44 7000 000000', '07000 000000', '12', '1' * 15, '１２３４', 123456):
        assert run(f'write({json.dumps(value)})') == 'refused'
    run('phone.maxLength = 9')
    assert run("write('7000000000')") == 'refused'
    assert run("phone.value === ''")
    run('phone.maxLength = 10')
    assert run("write('7000000000')") == 'filled'
    assert run("phone.value === '7000000000' && document.getElementById('other').value === ''")


# The autofill names of the HTML standard, and words that sites use for the same details.
DETAIL_VALUES = """name honorific-prefix given-name additional-name family-name honorific-suffix nickname username
current-password one-time-code organization-title organization street-address address-line1 address-line2 address-line3
address-level4 address-level3 address-level2 address-level1 country country-name postal-code cc-name cc-given-name
cc-additional-name cc-family-name cc-number cc-exp cc-exp-month cc-exp-year cc-csc cc-type transaction-currency
transaction-amount language bday bday-day bday-month bday-year sex url photo tel tel-country-code tel-national
tel-area-code tel-local tel-extension email impp webauthn address city zip phone cvc password otp
locality suburb district area line2 ccnumber cc_number ccnum number security-code verification ssn tax-id""".split()
OFF_VALUES = ('nope', 'none', 'false', 'off nope', 'disabled', 'no-autofill', 'xq-17')


def test_only_a_value_that_names_no_detail_counts_as_autocomplete_off(chrome):
    from akdbx.field_rules import FIELD_RULES

    def token(kind, field, value, attested=True, allow=True):
        return evaluate(chrome, '(() => { const rules = ' + FIELD_RULES + ", el = document.createElement('input');"
                        f"el.setAttribute('autocomplete', {json.dumps(value)});"
                        f"return rules.purpose(el, {json.dumps(kind)}, {json.dumps(field)}, {json.dumps(attested)}, {json.dumps(allow)});"
                        '})()')

    for kind, field in (('identity', 'postal-code'), ('identity', 'address-level2'), ('card', 'cc-number')):
        for value in OFF_VALUES:
            assert token(kind, field, value) is None, (field, value)
            # Both the purpose and the allow option, as for autocomplete=off.
            assert token(kind, field, value, allow=False) == token(kind, field, value, attested=False) == 'token-off', value
        for value in DETAIL_VALUES:
            if value != field:
                assert token(kind, field, value) == 'token-conflict', (field, value)
    # Sites write new-password on a text field to switch autofill off; card data never goes to such a field.
    assert token('identity', 'postal-code', 'new-password') is None
    assert token('identity', 'postal-code', 'new-password', allow=False) == 'token-off'
    assert token('card', 'cc-number', 'new-password') == 'token-conflict'
    assert token('identity', 'tel-national', 'nope') == 'token-off'
    assert token('username', None, 'nope') == 'token-conflict'


@pytest.mark.parametrize('kind,field', [('identity', 'address-line1'), ('card', 'cc-number')])
def test_a_value_that_names_no_detail_pins_with_its_purpose_and_a_refusal_shows_the_value(chrome, kind, field):
    """The same result over CDP and in the extension's content script."""
    evaluate(chrome, "document.body.innerHTML = '<form><input id=line placeholder=\"Address *\"></form>'")
    run, manager = content_world(chrome), getattr(chrome.broker, kind + '_targets')
    allowed = dict(field_purpose=field, allow_autocomplete_off=True)

    def both(value, options):
        evaluate(chrome, f"line.setAttribute('autocomplete', {json.dumps(value)}); line.focus()")
        arguments = json.dumps([kind, dict(selector='#line', field=field, **options), chrome.url, chrome.url, False])
        held = run(f'globalThis.__akdbxContent.pin(...{arguments})')
        answer = chrome.broker.dispatch(dict(action=f'pin-{kind}-target', **{kind + '_protocol': 1}, page_id=chrome.page,
                                             frame_id=chrome.frame, top_url=chrome.url, frame_url=chrome.url,
                                             field=field, selector='#line', **options))
        assert (held is not None) is answer['ok'], (value, held, answer)
        if answer['ok']:
            run(f'globalThis.__akdbxContent.release({json.dumps(held)})')
            manager._close(manager.consume(answer['target']))
            return None, None
        found = run(f'globalThis.__akdbxContent.diagnose(...{arguments})')[0]
        assert reasons.split(found) == (answer['reason'], answer.get('page_text')), (value, found, answer)
        assert reasons.valid_refusal(answer, kind + ' fill')
        return answer['reason'], answer.get('page_text')

    for value in ('nope', 'off nope', 'off'):
        assert both(value, allowed) == (None, None)
        assert both(value, dict(field_purpose=field))[0] == 'token-off'
    assert both('new-password', allowed) == ((None, None) if kind == 'identity' else
                                             ('token-conflict', 'autocomplete=new-password'))
    for value in ('one-time-code', 'email', 'city'):
        assert both(value, allowed) == ('token-conflict', 'autocomplete=' + value)
    assert both('nope', {}) == ('token-off', 'autocomplete=nope')
    assert both('off', {}) == ('token-off', None)
    # Bounded, printable, and one line.
    reason, text = both('email\n\u202e<b> "x" ' + 'y' * 300, allowed)
    assert reason == 'token-conflict' and text.startswith('autocomplete=email?<b> "x" y') and len(text) == 100


@pytest.mark.parametrize('kind,field,selector,change,reason', [
    ('card', 'cc-number', '#number', "number.style.opacity = '0'", 'field-hidden'),
    ('card', 'cc-number', '#number', "number.autocomplete = 'off'", 'token-off'),
    ('identity', 'street-address', '#address', "address.style.filter = 'blur(1px)'", 'field-style'),
])
def test_the_extension_names_a_refused_pin_as_the_cdp_route_does(chrome, kind, field, selector, change, reason):
    """Fill extension 0.29.0: its content script's diagnosis of a refused card or identity pin gives the CDP
    route's first reason for the same field."""
    evaluate(chrome, change + f";document.querySelector({json.dumps(selector)}).focus()")
    run = content_world(chrome)
    arguments = json.dumps([kind, dict(selector=selector, field=field), chrome.url, chrome.url, False])
    assert run(f'globalThis.__akdbxContent.pin(...{arguments})') is None
    assert reasons.split(run(f'globalThis.__akdbxContent.diagnose(...{arguments})')[0])[0] == reason
    action = 'pin-identity-target' if kind == 'identity' else 'pin-card-target'
    refused = chrome.broker.dispatch(dict(action=action, **{kind + '_protocol': 1}, page_id=chrome.page,
                                          frame_id=chrome.frame, top_url=chrome.url, frame_url=chrome.url,
                                          field=field, selector=selector))
    assert refused.get('reason') == reason, refused


@pytest.mark.parametrize('markup,kind,also', [
    # A cardholder field marked with the generic full-name token: the address action, and the name on card.
    ('<input id="holder" autocomplete="name">', 'identity', ['cc-name']),
    # A masked input with no hint: taken as a login password, and it may take any card detail.
    ('<input id="holder" type="password">', 'login', ['cc-name', 'cc-number', 'cc-exp-month', 'cc-exp-year',
                                                      'cc-exp', 'cc-csc']),
])
def test_the_popup_offers_card_details_beside_a_guessed_role(chrome, markup, kind, also):
    """Crossfire S5 (fill extension 0.29.0): a field that its role guess gives to another detail also offers
    the card details it may take; the user's choice then pins it as that card detail."""
    evaluate(chrome, f"document.body.insertAdjacentHTML('beforeend', {json.dumps(markup)})")
    run = content_world(chrome)
    run("document.getElementById('holder').focus()")
    found = run('globalThis.__akdbxContent.probe()')
    assert found['kind'] == kind and found['also'] == also, found
    chosen = run(f'globalThis.__akdbxContent.probe({json.dumps(also[0])})')
    assert chosen['kind'] == 'card' and chosen['roles'][0] == also[0] and 'also' not in chosen, chosen
    # A field whose own token names a card detail offers nothing more.
    run("document.getElementById('number').focus()")
    found = run('globalThis.__akdbxContent.probe()')
    assert found['kind'] == 'card' and 'also' not in found, found

DRAWER = ("const d=document.createElement('div');d.id='drawer';number.before(d);d.append(number);"
          "d.style.padding='16px';d.style.boxShadow='0 0 16px #000';")


@pytest.mark.parametrize('style', [
    # A side drawer that trims only its own shadow (Twilio console). The CDP isolated world cannot see
    # closed shadow roots, and a closed wrapper that mirrors the drawer swaps the edges an inset clips,
    # so this route refuses every clip-path; the extension route accepts this one (issue #69).
    "d.style.clipPath='inset(-32px 0px -32px -32px)'", "d.style.clipPath='inset(0px)'",
    "d.style.clipPath='inset(0px 0px 0px 40px)'", "d.style.clipPath='inset(-32px round 8px)'",
    "d.style.clipPath='polygon(0 0,100% 0,100% 100%,0 100%)'", "d.style.clipPath='circle(100%)'",
    "d.style.clipPath='url(#none)'", "d.style.clip='rect(0px,999px,999px,0px)';d.style.position='absolute'"])
def test_the_cdp_route_refuses_any_ancestor_clip(chrome, style):
    evaluate(chrome, DRAWER + style)
    assert pin(chrome)['ok'] is False
    assert chrome.broker.card_targets.pins == {}
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def test_a_clip_added_after_the_cdp_pin_refuses_the_fill(chrome):
    evaluate(chrome, DRAWER)
    target = pin(chrome)
    assert target['ok']
    evaluate(chrome, "drawer.style.clipPath='inset(-32px 0px -32px -32px)'")
    assert fill(chrome, target)['ok'] is False
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


# Issue #69: wrap #number in a shadow host whose tree draws it through one wrapper. The field stays in
# the document (slotted), and its centre still hit-tests to it under every one of these styles.
SLOTTED = ("const n=document.getElementById('number'),host=document.createElement('div');host.id='host';"
           "n.before(host);host.append(n);")
HIDING = {'opacity': 'opacity:0', 'mask': 'mask-image:linear-gradient(transparent,transparent)',
          'filter': 'filter:opacity(0)', 'polygon': 'clip-path:polygon(110px 10px,130px 10px,130px 25px,110px 25px)'}


def shadow(mode, style=''):
    return (SLOTTED + f"host.attachShadow({{mode:'{mode}'}}).innerHTML="
            f"'<div style=\"{style}\"><slot></slot></div>';")


def no_values(chrome):
    return evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


@pytest.mark.parametrize('style', [*HIDING.values(), ''], ids=[*HIDING, 'visible'])
def test_the_cdp_route_refuses_a_field_slotted_into_a_closed_shadow_root(chrome, style):
    """The page cannot see a closed root's wrappers; the broker sees the root over CDP and refuses."""
    evaluate(chrome, shadow('closed', style))
    hit = ("(()=>{const r=number.getBoundingClientRect();"
           "return document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)===number})()")
    assert evaluate(chrome, hit)  # The hit test alone would accept it.
    refused = pin(chrome)
    # Its own reason (A14, 0.69.0). The pin script sees none of the wrappers; the capture's visibility
    # check (checkVisibility, on the flat tree) also sees a wrapper's plain opacity.
    assert refused['ok'] is False and refused.get('reason') == 'field-shadow', refused
    assert chrome.broker.card_targets.pins == {}
    assert no_values(chrome)
    shape = capture(chrome)
    hidden = ['field-hidden'] if style == HIDING['opacity'] else []
    assert shape['ok'] and shape['reasons'] == [*hidden, 'field-shadow'], shape


@pytest.mark.parametrize('style', HIDING.values(), ids=HIDING)
def test_the_style_guard_checks_the_wrappers_of_an_open_shadow_root(chrome, style):
    evaluate(chrome, shadow('open', style))
    assert pin(chrome)['ok'] is False
    assert no_values(chrome)


def test_a_field_slotted_into_a_visible_open_shadow_root_still_fills(chrome):
    evaluate(chrome, shadow('open'))
    target = pin(chrome)
    assert target['ok']
    assert fill(chrome, target)['ok']
    assert evaluate(chrome, "number.value") == CARD['number']


def test_a_closed_shadow_root_attached_after_the_pin_refuses_the_fill(chrome):
    evaluate(chrome, SLOTTED)
    target = pin(chrome)
    assert target['ok']
    evaluate(chrome, "host.attachShadow({mode:'closed'}).innerHTML='<div style=\"opacity:0\"><slot></slot></div>'")
    assert fill(chrome, target)['ok'] is False
    assert no_values(chrome)


@pytest.mark.parametrize('name', ['assignedSlot', 'parentElement'])
def test_a_form_control_named_like_a_dom_property_cannot_steer_the_style_walk(chrome, name):
    """A control outside the form, named assignedSlot or parentElement, becomes form[name]; the walk ignores it."""
    evaluate(chrome, "const n=document.getElementById('number'),w=document.createElement('div'),f=document.createElement('form');"
                     "f.id='f';w.style.opacity='0';n.before(w);w.append(f);f.append(n);"
                     f"document.body.insertAdjacentHTML('beforeend','<input name={name} form=f>');")
    assert evaluate(chrome, f"document.getElementById('f').{name}.tagName") == 'INPUT'  # The clobbering is real.
    assert pin(chrome)['ok'] is False
    assert no_values(chrome)


@pytest.mark.parametrize('changes', [dict(selector='#address'), dict(selector='#password'), dict(selector='input'),
    dict(selector='#missing'), dict(field='cc-csc'), dict(top_url='https://wrong.test/'),
    dict(frame_url='https://wrong.test/'), dict(frame_id='wrong-frame'), dict(page_id='wrong-page'),
    dict(card_protocol=True), dict(selector='[')])
def test_ambiguous_non_card_and_wrong_origin_pins_refused(chrome, changes):
    assert not pin(chrome, **changes)['ok']
    assert chrome.broker.card_targets.pins == {}
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def test_reused_expired_mismatched_and_disconnected_authorizations_never_write(chrome):
    target = pin(chrome)
    assert not fill(chrome, target, 'cc-csc')['ok']
    assert not fill(chrome, target)['ok']
    target = pin(chrome)
    chrome.broker.card_targets.pins[target['target']]['expires'] = chrome.broker.clock() - 1
    assert not fill(chrome, target)['ok']
    target = pin(chrome)
    assert not chrome.broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle(chrome),
        field='cc-number', target=target['target'], start_deadline=chrome.broker.clock() + 3), delivery_ready=lambda: False)['ok']
    assert evaluate(chrome, "number.value === ''")


@pytest.mark.skipif(sys.platform != 'linux', reason='requires an interactive X11 browser and XTest')
def test_real_omnibox_focus_cannot_receive_card_value(chrome):
    from Xlib import X, Xatom, XK
    from Xlib.ext import xtest
    root, d = chrome.lab.display.screen().root, chrome.lab.display
    atom = d.intern_atom('_NET_WM_PID')
    windows = [w for w in root.query_tree().children
        if (p := w.get_full_property(atom, Xatom.CARDINAL)) is not None and list(p.value) == [chrome.process.pid]
        and w.get_wm_class() and w.get_attributes().map_state == X.IsViewable]
    assert len(windows) == 1
    chrome.lab.activate(windows[0])
    evaluate(chrome, 'number.focus()')
    target = pin(chrome)
    assert target['ok']
    def key(name, down=True):
        xtest.fake_input(d, X.KeyPress if down else X.KeyRelease, d.keysym_to_keycode(XK.string_to_keysym(name)))
        d.sync()
    key('Control_L'); key('l'); key('l', False); key('Control_L', False)
    # This actual browser shortcut removes focus from the page.
    deadline = time.monotonic() + 2
    while evaluate(chrome, 'document.hasFocus()') and time.monotonic() < deadline:
        time.sleep(.01)
    assert evaluate(chrome, 'document.hasFocus()') is False
    canary = chrome.url.replace('/payment', '/omnibox-canary')
    # All characters are public synthetic test data; no vault value is typed.
    for char in canary:
        sym = ord(char)
        code = d.keysym_to_keycode(sym)
        row = d.get_keyboard_mapping(code, 1)[0]
        shift = row[0] != sym
        if shift: key('Shift_L')
        xtest.fake_input(d, X.KeyPress, code); xtest.fake_input(d, X.KeyRelease, code)
        if shift: key('Shift_L', False)
    d.sync()
    result = fill(chrome, target)
    assert result['ok']
    assert evaluate(chrome, 'number.value') == CARD['number']
    assert evaluate(chrome, 'document.hasFocus()') is False
    key('Return'); key('Return', False)
    deadline = time.monotonic() + 3
    while '/omnibox-canary' not in chrome.requests and time.monotonic() < deadline:
        time.sleep(.01)
    assert '/omnibox-canary' in chrome.requests
    assert not any(CARD['number'] in request for request in chrome.requests)
    assert chrome.broker.typer.events == []


def test_navigation_destroys_pin_and_cannot_fill_new_document(chrome):
    target = pin(chrome)
    assert target['ok']
    chrome.cdp.call('Page.navigate', dict(url=chrome.url.replace('/payment', '/other-page')), chrome.session)
    deadline = time.monotonic() + 3
    while evaluate(chrome, 'location.href') == chrome.url and time.monotonic() < deadline:
        time.sleep(.01)
    assert not fill(chrome, target)['ok']
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def test_isolated_world_ignores_page_setter_overrides_and_does_not_submit(chrome):
    evaluate(chrome, '''window.leaked=false;window.submitted=false;
        Object.defineProperty(HTMLInputElement.prototype,'value',{set(v){window.leaked=true;},get(){return 'bad';}});
        document.querySelectorAll=()=>[];window.Event=()=>{throw Error('page Event override');};
        document.addEventListener('submit',()=>{window.submitted=true;});''')
    target = pin(chrome)
    assert target['ok']
    assert fill(chrome, target)['ok']
    assert evaluate(chrome, '!window.leaked && !window.submitted')
    # Observe the synthetic value through a second isolated world, whose
    # builtins were not replaced by the deliberately hostile page fixture.
    context = chrome.cdp.call('Page.createIsolatedWorld', dict(frameId=chrome.frame, worldName='synthetic-inspection'), chrome.session)['executionContextId']
    assert chrome.cdp.call('Runtime.evaluate', dict(expression='number.value', returnByValue=True, contextId=context), chrome.session)['result']['value'] == CARD['number']


def test_receipt_is_uncertain_when_page_rejects_value_and_never_echoes_it(chrome):
    evaluate(chrome, "number.addEventListener('input',()=>{number.value='';})")
    target = pin(chrome)
    result = fill(chrome, target)
    assert result == failure(True)
    assert CARD['number'] not in str(result)
    assert evaluate(chrome, "number.value === '' && address.value === ''")


@pytest.mark.parametrize('location',['number','document.body'])
@pytest.mark.parametrize('after_dispatch',[False,True])
def test_blended_same_origin_input_or_ancestor_refuses_pin_fill_and_success(chrome,location,after_dispatch):
    mutation='''const e=ELEMENT;
      e.parentElement.style.background='black';e.style.mixBlendMode='multiply';'''.replace('ELEMENT',location)
    if after_dispatch:
        evaluate(chrome,"number.addEventListener('input',()=>{"+mutation+"})")
    target=pin(chrome);assert target['ok']
    if not after_dispatch:
        evaluate(chrome,mutation)
        assert not pin(chrome)['ok']
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']==('uncertain' if after_dispatch else 'not-started')
    assert evaluate(chrome,'number.value')==(CARD['number'] if after_dispatch else '')
    assert CARD['number'] not in str(result) and chrome.broker.typer.events==[]
    assert not fill(chrome,target)['ok']
    assert not chrome.broker.card_targets.pins


def test_same_origin_frame_is_bound_and_hidden_parent_is_refused(chrome):
    framed = chrome.url.replace('/payment', '/framed')
    chrome.cdp.call('Page.navigate', dict(url=framed), chrome.session)
    deadline = time.monotonic() + 3
    frames = None
    while time.monotonic() < deadline:
        tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
        if tree.get('childFrames') and tree['childFrames'][0]['frame']['url'].endswith('/frame'):
            frames = tree['childFrames'][0]['frame']
            if evaluate(chrome, "!!document.querySelector('iframe')?.contentDocument?.getElementById('number')"):
                break
        time.sleep(.01)
    assert frames
    # Keep the whole iframe centre visible on the deliberately small X screen.
    evaluate(chrome, "document.querySelector('iframe').style.height='250px';")
    request = dict(top_url=framed, frame_url=frames['url'], frame_id=frames['id'])
    target = pin(chrome, **request)
    assert target['ok']
    assert fill(chrome, target)['ok']
    assert evaluate(chrome, "document.querySelector('iframe').contentDocument.getElementById('number').value") == CARD['number']
    evaluate(chrome, "document.querySelector('iframe').contentDocument.getElementById('number').value='';")
    target = pin(chrome, **request)
    assert target['ok']
    evaluate(chrome, "document.querySelector('iframe').style.display='none'")
    assert not fill(chrome, target)['ok']
    assert evaluate(chrome, "document.querySelector('iframe').contentDocument.getElementById('number').value") == ''



@pytest.mark.parametrize('owner', ["document.querySelector('iframe')", 'document.body'])
@pytest.mark.parametrize('effect', ['translate:7px 5px', 'transform:translate(-3px,9px)',
                                    'transform:translateX(1px) rotate(1deg)', 'scale:1.1'])
def test_a_same_origin_card_frame_in_a_moved_dialog_fills_and_a_turned_one_refuses(chrome, owner, effect):
    """A 2D translation keeps the frame's axes, as on cross-origin card frames; rotation or scale refuses."""
    framed = chrome.url.replace('/payment', '/framed')
    chrome.cdp.call('Page.navigate', dict(url=framed), chrome.session)
    deadline, frame = time.monotonic() + 3, None
    while time.monotonic() < deadline:
        tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
        if tree.get('childFrames') and tree['childFrames'][0]['frame']['url'].endswith('/frame'):
            frame = tree['childFrames'][0]['frame']
            if evaluate(chrome, "!!document.querySelector('iframe')?.contentDocument?.getElementById('number')"):
                break
        time.sleep(.01)
    assert frame
    evaluate(chrome, "document.querySelector('iframe').style.height='250px';")
    target = pin(chrome, top_url=framed, frame_url=frame['url'], frame_id=frame['id'])
    assert target['ok']
    evaluate(chrome, '(' + owner + ').style.cssText += ' + json.dumps(';' + effect))
    moved = effect.startswith(('translate:', 'transform:translate('))
    assert fill(chrome, target)['ok'] is moved
    value = evaluate(chrome, "document.querySelector('iframe').contentDocument.getElementById('number').value")
    assert value == (CARD['number'] if moved else '')

# Covers that take no clicks: click-through (pointer-events: none), an inert element, and the
# opaque ::backdrop of a popover. Like elementFromPoint and the extension route, the CDP route's
# native hit test skips each one (0.61.4): a cover cannot keep a value from the page.
POINTER_TRANSPARENT_COVERS = {
    'pointer-events': '<div style="position:fixed;inset:0;background:white;z-index:2147483647;pointer-events:none"></div>',
    'inert': '<div inert style="position:fixed;inset:0;background:white;z-index:2147483647"></div>',
    'popover-backdrop': ('<style>#p::backdrop{background:white}</style><div id="p" popover="manual" '
                         'style="position:fixed;width:0;height:0;border:0;padding:0"></div>'),
}


@pytest.mark.parametrize('cover', POINTER_TRANSPARENT_COVERS.values(), ids=POINTER_TRANSPARENT_COVERS)
def test_pointer_transparent_cover_does_not_refuse_pin_or_fill(chrome, cover):
    evaluate(chrome, f"document.body.insertAdjacentHTML('beforeend', {json.dumps(cover)});"
                     "document.getElementById('p')?.showPopover(); true")
    target = pin(chrome)
    assert target['ok'], target
    assert fill(chrome, target)['ok']
    assert evaluate(chrome, 'number.value') == CARD['number']


def test_native_input_hit_handles_scrolled_main_document(chrome):
    evaluate(chrome,"document.body.style.minHeight='3000px';number.style.marginTop='450px';scrollTo(0,400)")
    assert evaluate(chrome,'scrollY')==400
    target=pin(chrome);assert target['ok']
    assert fill(chrome,target)['ok']
    assert evaluate(chrome,'number.value')==CARD['number']


def test_native_input_hit_handles_scrolled_same_origin_frame_and_top(chrome):
    framed=chrome.url.replace('/payment','/framed')
    chrome.cdp.call('Page.navigate',dict(url=framed),chrome.session)
    deadline=time.monotonic()+3
    frame=None
    while time.monotonic()<deadline:
        tree=chrome.cdp.call('Page.getFrameTree',session=chrome.session)['frameTree']
        if tree.get('childFrames') and tree['childFrames'][0]['frame']['url'].endswith('/frame'):
            frame=tree['childFrames'][0]['frame']
            if evaluate(chrome,"!!document.querySelector('iframe')?.contentDocument?.getElementById('number')"):break
        time.sleep(.01)
    assert frame
    evaluate(chrome,"""document.body.style.minHeight='3000px';
      const f=document.querySelector('iframe');f.style.height='250px';f.style.marginTop='400px';
      f.contentDocument.getElementById('number').style.marginTop='300px';
      f.contentWindow.scrollTo(0,250);scrollTo(0,300);""")
    assert evaluate(chrome,'scrollY')==300
    target=pin(chrome,top_url=framed,frame_url=frame['url'],frame_id=frame['id'])
    assert target['ok'] and fill(chrome,target)['ok']
    assert evaluate(chrome,"document.querySelector('iframe').contentDocument.getElementById('number').value")==CARD['number']


def test_cross_origin_frame_is_explicitly_unsupported(chrome):
    assert not pin(chrome, frame_url=chrome.url.replace('127.0.0.1', 'localhost'))['ok']


def test_hash_routed_main_frame_pin_keeps_exact_navigation_checks(chrome):
    evaluate(chrome,"location.hash='/checkout'")
    url=chrome.url+'#/checkout'
    target=pin(chrome,top_url=url,frame_url=url)
    assert target['ok'], target
    assert fill(chrome,target)['ok']
    evaluate(chrome,"number.value=''")
    target=pin(chrome,top_url=url,frame_url=url)
    assert target['ok']
    evaluate(chrome,"location.hash='/changed'")
    assert not fill(chrome,target)['ok']
    assert evaluate(chrome,"number.value === ''")


def test_cli_rpc_real_browser_fill_is_receipt_only(chrome, tmp_path, capsys):
    socket = tmp_path / 'r' / 's'
    prefix = ['--socket', str(socket)]
    with running_broker(socket, chrome.broker):
        assert cli.main([*prefix, 'search-cards', 'Example']) == 0
        selected = json.loads(capsys.readouterr().out)['entries'][0]
        assert cli.main([*prefix, 'pin-card-target', '--page-id', chrome.page,
            '--frame-id', chrome.frame, '--top-url', chrome.url, '--frame-url', chrome.url,
            '--selector', '#number', '--field', 'cc-number']) == 0
        target = json.loads(capsys.readouterr().out)
        assert cli.main([*prefix, 'fill-card', selected['handle'], '--target', target['target'], '--field', 'cc-number']) == 0
        output = capsys.readouterr()
        assert json.loads(output.out) == dict(ok=True, filled='cc-number', card_delivery='cdp-card-element-v1')
        assert CARD['number'] not in output.out + output.err
        assert evaluate(chrome, 'number.value') == CARD['number']


@pytest.mark.parametrize('mutation', ["number.outerHTML='<input id=number autocomplete=cc-number>'",
                                    "history.pushState({},'', '/last-moment-change')"])
def test_last_check_to_write_race_still_refuses_changed_destination(chrome, mutation, monkeypatch):
    target = pin(chrome)
    assert target['ok']
    transport = chrome.broker.card_targets.pins[target['target']]['cdp']
    original = transport.call
    def race(method, params=None, session=None):
        if method == 'Runtime.callFunctionOn' and 'this.fill(value' in params.get('functionDeclaration',''):
            evaluate(chrome, mutation)
        return original(method, params, session)
    monkeypatch.setattr(transport, 'call', race)
    assert not fill(chrome, target)['ok']
    assert evaluate(chrome, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def test_tab_switch_after_pin_refuses_hidden_page(chrome):
    target = pin(chrome)
    page = chrome.cdp.call('Target.createTarget', dict(url='about:blank'))['targetId']
    session = chrome.cdp.call('Target.attachToTarget', dict(targetId=page, flatten=True))['sessionId']
    try:
        chrome.cdp.call('Page.bringToFront', session=session)
        deadline = time.monotonic() + 2
        while evaluate(chrome, "document.visibilityState === 'visible'") and time.monotonic() < deadline:
            time.sleep(.01)
        assert not fill(chrome, target)['ok']
        assert evaluate(chrome, "number.value === ''")
    finally:
        chrome.cdp.call('Target.closeTarget', dict(targetId=page))


def test_blocked_renderer_cannot_apply_a_delayed_fill_after_authorization_expiry(chrome, monkeypatch):
    target = pin(chrome)
    transport = chrome.broker.card_targets.pins[target['target']]['cdp']
    original = transport.call
    def block_before_write(method, params=None, session=None):
        if method == 'Runtime.callFunctionOn' and 'this.fill(value' in params.get('functionDeclaration',''):
            # Bound the synthetic renderer stall to five seconds, beyond the
            # four-second authorization. Only this test browser is affected.
            evaluate(chrome, 'setTimeout(()=>{const end=performance.now()+5000;while(performance.now()<end){}},20)')
            time.sleep(.05)
        return original(method, params, session)
    monkeypatch.setattr(transport, 'call', block_before_write)
    assert fill(chrome, target) == failure(True)
    time.sleep(3.2)  # allow the explicitly bounded renderer stall to end
    assert evaluate(chrome, "number.value === '' && address.value === ''")


def test_private_identity_save_and_cli_fill_on_real_loopback_https(chrome, deployed, tmp_path, capsys):
    from test_identities import IDENTITY, LABEL, post
    from test_writes import reopened

    broker, _, path, web = deployed
    broker.identity_targets.profile = chrome.profile
    rpc = tmp_path / 'private' / 'identity-rpc.sock'

    def command(*args, code=0):
        assert cli.main(['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', *args]) == code
        captured = capsys.readouterr()
        for value in (v for v in IDENTITY.values() if len(v) > 2):
            assert value not in captured.out + captured.err
        return json.loads(captured.out)

    def target(field, selector, code=0, url=None):
        return command('pin-identity-target', '--route', 'cdp', '--page-id', chrome.page, '--frame-id', chrome.frame,
                       '--top-url', url or chrome.url, '--frame-url', url or chrome.url, '--selector', selector,
                       '--field', field, code=code)

    with running_broker(rpc, broker):
        pending = command('create-identity', '--title', LABEL, '--group', 'Web')
        assert post(web, pending)[0] == 200
        broker.vault = reopened(path)
        # The lab fails if a fill triggers a handler that would submit the form.
        evaluate(chrome, '''document.body.insertAdjacentHTML("beforeend", '<form id="identity-checkout"></form>');
          const checkout = document.getElementById("identity-checkout");
          window.submitAttempts = 0;
          window.identityKeyEvents = 0;
          for (const event of ["keydown", "keypress", "keyup"]) {
            document.addEventListener(event, () => { window.identityKeyEvents++; }, true);
          }
          checkout.addEventListener("submit", e => { e.preventDefault(); window.submitAttempts++; });
          for (const event of ["input", "change"]) checkout.addEventListener(event, () => checkout.requestSubmit());''')
        tags = {
            'name': '<input autocomplete="name">',
            'address-line1': '<input autocomplete="SECTION-livraison-é SHIPPING address-line1">',
            'address-line2': '<input autocomplete="shipping address-line2">',
            'street-address': '<textarea autocomplete="street-address"></textarea>',
            'address-level2': '<input autocomplete="address-level2">',
            'postal-code': '<input autocomplete="postal-code">',
            'country': '<select autocomplete="country"><option value=""></option><option value="NZ" disabled>Unavailable</option><option value="NZ">New Zealand</option></select>',
            'tel': '<input type="tel" autocomplete="shipping mobile tel">',
            'email': '<input type="email" autocomplete="email" multiple>',
        }
        for field, tag in tags.items():
            selector = '#identity-' + field
            element = f'<div id="identity-{field}">{tag}</div>'
            evaluate(chrome, f'document.getElementById("identity-checkout").insertAdjacentHTML("beforeend", {json.dumps(element)})')
            selector += ' > *'
            get = f'document.querySelector({json.dumps(selector)})'
            evaluate(chrome, f'{get}.focus()')
            pin = target(field, selector)
            handle = command('search-identities', LABEL)['entries'][0]['handle']
            result = command('fill-identity', '--field', field, '--target', pin['target'], '--', handle)
            assert result == dict(ok=True, filled=field, identity_delivery='cdp-identity-element-v1')
            expected = IDENTITY.get(field, IDENTITY['address-line1'] + '\n' + IDENTITY['address-line2'])
            assert evaluate(chrome, f'{get}.value === {json.dumps(expected)} && document.activeElement === {get}')
            if field == 'country':
                assert evaluate(chrome, f'{get}.selectedIndex === 2')
            evaluate(chrome, f'{get}.parentElement.remove()')

        evaluate(chrome, "document.body.insertAdjacentHTML('beforeend','<input id=phone autocomplete=tel>'); phone.focus()")
        assert target('email', '#phone', code=1)['delivery'] == 'not-started'
        evaluate(chrome, "phone.autocomplete = 'worK email'")
        assert target('email', '#phone', code=1)['delivery'] == 'not-started'
        evaluate(chrome, "phone.autocomplete = 'tel'")
        assert target('tel', '#phone', code=1, url=chrome.url.replace('https:', 'http:'))['delivery'] == 'not-started'
        pin = target('tel', '#phone')
        evaluate(chrome, 'password.focus()')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--target', pin['target'], '--', handle,
                       code=1)['delivery'] == 'not-started'
        evaluate(chrome, 'phone.focus()')
        fresh_pin = target('tel', '#phone')
        assert command('fill-identity', '--field', 'tel', '--target', fresh_pin['target'], '--', handle,
                       code=1)['delivery'] == 'not-started'
        fresh_handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--target', pin['target'], '--', fresh_handle,
                       code=1)['delivery'] == 'not-started'
        assert evaluate(chrome, "phone.value === '' && password.value === '' && submitAttempts === 0 && identityKeyEvents === 0")

        # A form that listens on an ancestor must receive both events on the pinned field.
        evaluate(chrome, """window.phoneEvents = [];
          for (const type of ['input', 'change']) document.addEventListener(type, e => {
            if (e.target === phone) phoneEvents.push([type, phone.value.length > 0]);
          });""")
        def notify_phone(code=0):
            pin = target('tel', '#phone')
            handle = command('search-identities', LABEL)['entries'][0]['handle']
            return command('fill-identity', '--notify-page', '--field', 'tel', '--target', pin['target'],
                           '--', handle, code=code)

        assert notify_phone()['ok']
        assert evaluate(chrome, 'JSON.stringify(phoneEvents)') == '[["input",true],["change",true]]'
        evaluate(chrome, "phone.addEventListener('change', () => { phone.value = ''; }, {once:true})")
        assert notify_phone(code=1)['delivery'] == 'uncertain'

        evaluate(chrome, """phoneEvents.length = 0;
          phone.addEventListener('input', () => { phone.value = ''; }, {once:true})""")
        assert notify_phone(code=1)['delivery'] == 'uncertain'
        assert evaluate(chrome, 'JSON.stringify(phoneEvents)') == '[["input",false]]'

        evaluate(chrome, """phoneEvents.length = 0;
          phone.addEventListener('input', () => { password.focus(); }, {once:true})""")
        assert notify_phone(code=1)['delivery'] == 'uncertain'
        assert evaluate(chrome, 'JSON.stringify(phoneEvents)') == '[["input",true]]'

        evaluate(chrome, """document.body.insertAdjacentHTML('beforeend',
          '<select id="region" autocomplete="country"><option></option><option>NZ</option></select>');
          window.regionEvents = [];
          for (const type of ['input', 'change']) document.addEventListener(type, e => {
            if (e.target === region) regionEvents.push(type);
          });
          region.focus()""")
        pin = target('country', '#region')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--notify-page', '--field', 'country', '--target', pin['target'],
                       '--', handle)['ok']
        assert evaluate(chrome, "regionEvents.join() === 'input,change' && region.value === 'NZ'")

        # No autocomplete hint: only an explicit field purpose pins it; "off" needs its own flag.
        evaluate(chrome, "phone.remove(); document.body.insertAdjacentHTML('beforeend', "
                         "'<input id=bare type=tel><input id=hintoff type=tel autocomplete=off>"
                         "<input id=other autocomplete=email>'); bare.focus()")
        assert target('tel', '#bare', code=1)['delivery'] == 'not-started'
        assert command('pin-identity-target', '--page-id', chrome.page, '--frame-id', chrome.frame,
                       '--top-url', chrome.url, '--frame-url', chrome.url, '--selector', '#bare', '--field', 'tel',
                       '--field-purpose', 'email', code=1)['error'].endswith('request not sent')
        purpose = ('--field-purpose', 'tel')

        def purpose_pin(selector, *extra, code=0):
            return command('pin-identity-target', '--route', 'cdp', '--page-id', chrome.page, '--frame-id', chrome.frame,
                           '--top-url', chrome.url, '--frame-url', chrome.url, '--selector', selector,
                           '--field', 'tel', *purpose, *extra, code=code)
        pin = purpose_pin('#bare')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--format', 'national', '--calling-code', '44',
                       '--target', pin['target'], '--', handle, code=1)['delivery'] == 'not-started'
        pin = purpose_pin('#bare')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--format', 'national', '--calling-code', '49',
                       '--target', pin['target'], '--', handle) == dict(ok=True, filled='tel',
                                                                          identity_delivery='cdp-identity-element-v1')
        assert evaluate(chrome, "bare.value === '30000000'")
        pin = purpose_pin('#bare')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--format', 'international',
                       '--target', pin['target'], '--', handle)['ok']
        assert evaluate(chrome, "bare.value === '+4930000000'")
        evaluate(chrome, 'hintoff.focus()')
        assert purpose_pin('#hintoff', code=1)['delivery'] == 'not-started'
        pin = purpose_pin('#hintoff', '--allow-autocomplete-off')
        handle = command('search-identities', LABEL)['entries'][0]['handle']
        assert command('fill-identity', '--field', 'tel', '--target', pin['target'], '--', handle)['ok']
        assert evaluate(chrome, f"hintoff.value === {json.dumps(IDENTITY['tel'])}")
        evaluate(chrome, 'other.focus()')
        assert purpose_pin('#other', '--allow-autocomplete-off', code=1)['delivery'] == 'not-started'
        assert evaluate(chrome, "other.value === '' && submitAttempts === 0 && identityKeyEvents === 0")
    assert broker.typer.events == []


def hintless(chrome):
    url = chrome.url.replace('/payment', '/hintless')
    evaluate(chrome, f'location.href = {json.dumps(url)}')
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if evaluate(chrome, "location.pathname === '/hintless' && document.readyState === 'complete' && "
                                "!!document.getElementById('two-lists')"):
                break
        except AssertionError:
            pass
        time.sleep(.05)
    frame = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']['frame']['id']
    return SimpleNamespace(url=url, frame=frame)


def hintless_pin(chrome, page, selector, field, **changes):
    return pin(chrome, field, selector, top_url=page.url, frame_url=page.url, frame_id=page.frame, **changes)


def refused(reason, page_text=None):
    """A card pin refused before any entry was read, with its named reason."""
    return reasons.refusal(reason, 'card fill', page_text)


@pytest.mark.parametrize('field,selector,expected', [
    ('cc-number', '#pidlInput_accountToken', CARD['number']), ('cc-csc', '#pidlInput_cvvToken', CARD['csc']),
    ('cc-number', '#hint-on', CARD['number'])])
def test_a_card_field_without_a_hint_fills_only_with_its_purpose(chrome, field, selector, expected):
    page = hintless(chrome)
    assert hintless_pin(chrome, page, selector, field) == refused('token-missing')
    target = hintless_pin(chrome, page, selector, field, field_purpose=field)
    assert target['ok'], target
    assert fill(chrome, target, field) == dict(ok=True, filled=field, card_delivery='cdp-card-element-v1')
    assert evaluate(chrome, f'document.querySelector({json.dumps(selector)}).value') == expected
    assert evaluate(chrome, 'events') == ['input:' + selector[1:]]
    assert chrome.broker.typer.events == []


def test_a_card_purpose_never_overrides_another_hint_or_off(chrome):
    page = hintless(chrome)
    # A hint for another detail, or with a section the card grammar refuses, still refuses.
    for selector in ('#conflict', '#sub-hint'):
        value = evaluate(chrome, f'document.querySelector("{selector}").getAttribute("autocomplete")')
        assert hintless_pin(chrome, page, selector, 'cc-number', field_purpose='cc-number') == refused(
            'token-conflict', 'autocomplete=' + value)
    # A purpose for another field, or one that is not a card detail, refuses.
    assert hintless_pin(chrome, page, '#pidlInput_accountToken', 'cc-number', field_purpose='cc-csc') == failure()
    assert hintless_pin(chrome, page, '#pidlInput_accountToken', 'cc-number', field_purpose='postal-code') == failure()
    # autocomplete=off needs its own flag, which needs the purpose.
    assert hintless_pin(chrome, page, '#hint-off', 'cc-number', field_purpose='cc-number') == refused('token-off')
    assert hintless_pin(chrome, page, '#hint-off', 'cc-number', allow_autocomplete_off=True) == failure()
    target = hintless_pin(chrome, page, '#hint-off', 'cc-number', field_purpose='cc-number', allow_autocomplete_off=True)
    assert target['ok'], target
    assert fill(chrome, target) == dict(ok=True, filled='cc-number', card_delivery='cdp-card-element-v1')
    assert evaluate(chrome, "events") == ['input:hint-off']
    # A hint added after the pin refuses the fill.
    target = hintless_pin(chrome, page, '#pidlInput_cvvToken', 'cc-csc', field_purpose='cc-csc')
    evaluate(chrome, "pidlInput_cvvToken.setAttribute('autocomplete', 'cc-number')")
    assert fill(chrome, target, 'cc-csc') == failure()
    assert evaluate(chrome, "pidlInput_cvvToken.value") == ''


def dropdown_state(chrome, selector):
    return evaluate(chrome, f"""(() => {{ const b = document.querySelector({json.dumps(selector)});
        return [b.firstElementChild.textContent, b.getAttribute('aria-expanded'),
                document.querySelectorAll('[role=listbox]').length]; }})()""")


@pytest.mark.parametrize('field,selector,formatting,shown', [
    ('cc-exp-month', '#pidlInput_expiryMonth', None, '09'),
    ('cc-exp-year', '#pidlInput_expiryYear', 'YYYY', '2031'),
    ('cc-exp-year', '#pidlInput_expiryYear', 'YY', '2031'),
    ('cc-exp-year', '#short-year', 'YYYY', '31'),
    ('cc-exp-month', '#combo-month', None, '9'),
    # Microsoft's card form: a combobox button with aria-haspopup="true".
    ('cc-exp-month', '#ms-month', None, '09'),
    # A value attribute counts when the text is that month's name.
    ('cc-exp-month', '#one-based-names', None, 'September')])
def test_an_aria_expiry_dropdown_chooses_the_one_matching_option(chrome, field, selector, formatting, shown):
    page = hintless(chrome)
    # Without the purpose, a dropdown button is not a card field: it needs the named purpose.
    assert hintless_pin(chrome, page, selector, field) == refused('token-missing')
    target = hintless_pin(chrome, page, selector, field, field_purpose=field)
    assert target['ok'], target
    result = fill(chrome, target, field, **({'format': formatting} if formatting else {}))
    assert result == dict(ok=True, filled=field, card_delivery='cdp-card-element-v1')
    assert dropdown_state(chrome, selector) == [shown, 'false', 0]
    assert evaluate(chrome, 'events') == ['open:' + selector[1:], 'choose:' + selector[1:] + '=' + shown]
    assert chrome.broker.typer.events == []


# '#zero-based-names': names counted from 0, so data-value 9 is October: never chosen.
# '#ms-late-menu': an aria-haspopup="true" combobox whose owned list renders as a menu after the click.
@pytest.mark.parametrize('selector', ['#ambiguous', '#no-match', '#disabled-match', '#never-opens',
                                      '#zero-based-names', '#ms-late-menu'])
def test_an_aria_dropdown_with_no_single_match_refuses_and_keeps_the_selection(chrome, selector):
    page = hintless(chrome)
    target = hintless_pin(chrome, page, selector, 'cc-exp-month', field_purpose='cc-exp-month')
    assert target['ok'], target
    assert fill(chrome, target, 'cc-exp-month') == failure()
    # It closed what it opened, and chose nothing.
    assert dropdown_state(chrome, selector) == ['Month', 'false', 0]
    assert evaluate(chrome, 'events') == ['open:' + selector[1:], 'close:' + selector[1:]]


@pytest.mark.parametrize('selector', ['#plain-button', '#submit-dropdown', '#menu-dropdown', '#two-lists',
                                      '#ms-menu'])
def test_a_button_that_is_not_an_aria_listbox_dropdown_refuses(chrome, selector):
    page = hintless(chrome)
    assert hintless_pin(chrome, page, selector, 'cc-exp-month', field_purpose='cc-exp-month') == failure()
    # A card number never goes to a dropdown, even a well-formed one.
    assert hintless_pin(chrome, page, '#pidlInput_expiryMonth', 'cc-number', field_purpose='cc-number') == refused(
        'field-kind')
    assert evaluate(chrome, 'events') == []


def test_an_aria_dropdown_whose_list_changes_owner_refuses(chrome):
    page = hintless(chrome)
    target = hintless_pin(chrome, page, '#pidlInput_expiryMonth', 'cc-exp-month', field_purpose='cc-exp-month')
    assert target['ok'], target
    evaluate(chrome, "pidlInput_expiryMonth.setAttribute('aria-controls', 'year-list')")
    assert fill(chrome, target, 'cc-exp-month') == failure()
    assert evaluate(chrome, 'events') == []


# '#stale-label' shows 8, the data-value of option 9 (values counted from 0); '#stale-value' carries
# value=9 (October, counted from 0), which equals option 9's text. Both pages ignore the click.
@pytest.mark.parametrize('selector,label', [('#stale-label', '8'), ('#stale-value', 'October')])
def test_an_ignored_dropdown_click_is_uncertain_whatever_the_stale_label_or_value(chrome, selector, label):
    page = hintless(chrome)
    target = hintless_pin(chrome, page, selector, 'cc-exp-month', field_purpose='cc-exp-month')
    assert target['ok'], target
    assert fill(chrome, target, 'cc-exp-month') == failure(True)
    assert evaluate(chrome, f"document.querySelector('{selector}').firstElementChild.textContent") == label


# A split "Enter the missing digits from the last four digits of your number" challenge, modelled
# on a real sign-up page: two editable one-digit boxes, then two disabled boxes that show the known
# digits. Synthetic numbers only; the masked hint copies the page's own form.
PHONE_DIGITS = '''<form id="phone-digits"><p id="masked">We'll send a code to *********28.</p>
  <div id="boxes" style="display:flex">
  <input type="text" maxlength="1" id="codeEntry-0" aria-label="Enter code digit 1" inputmode="numeric" style="width:30px">
  <input type="text" maxlength="1" id="codeEntry-1" aria-label="Enter code digit 2" inputmode="numeric" style="width:30px">
  <input type="text" maxlength="1" id="codeEntry-2" aria-label="Enter code digit 3" inputmode="numeric" style="width:30px" disabled value="2">
  <input type="text" maxlength="1" id="codeEntry-3" aria-label="Enter code digit 4" inputmode="numeric" style="width:30px" disabled value="8">
  </div>
  <div id="wide" style="display:flex">
  <input type="tel" maxlength="2" id="wide-0" style="width:30px"><input type="tel" maxlength="2" id="wide-1" style="width:30px">
  </div></form>'''
PHONES = {'Synthetic phone': '+1 (555) 010-0128', 'Other phone': '+1 555 010 4799', 'Short phone': '+1 28'}


class PhoneEntry(Entry):
    def get_custom_property(self, key):
        from akdbx.identities import MARKER as IDENTITY_MARKER, property_key
        return {IDENTITY_MARKER: 'v1', property_key('tel'): PHONES[self.title]}.get(key)


def test_phone_digit_pins_fill_only_their_own_digit_of_the_saved_number(chrome, tmp_path, capsys):
    """CDP route: each editable box gets its digit of the last four; nothing else reaches the page or the output."""
    broker = Broker(Vault([PhoneEntry(uuid=title, title=title, path=('Root', 'Web', title)) for title in PHONES]),
                    RecordingTyper(), card_browser_profile=chrome.profile, default_fill_route='cdp')
    rpc = tmp_path / 'private' / 'phone-digit-rpc.sock'
    secrets = [*PHONES.values(), '15550100128', '15550104799', '*********28']

    def command(*args, code=0):
        assert cli.main(['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', *args]) == code
        captured = capsys.readouterr()
        for value in secrets:
            assert value not in captured.out + captured.err
        return json.loads(captured.out)

    def box(n):
        return f'document.getElementById("codeEntry-{n}")'

    def pin(selector, digit, of_last='4', code=0):
        return command('pin-identity-target', '--route', 'cdp', '--page-id', chrome.page, '--frame-id', chrome.frame,
                       '--top-url', chrome.url, '--frame-url', chrome.url, '--selector', selector, '--field', 'tel',
                       '--phone-digit', digit, '--of-last', of_last, code=code)

    def fill(target, title='Synthetic phone', *extra, code=0):
        handle = command('search-identities', title, '--exact')['entries'][0]['handle']
        return command('fill-identity', '--field', 'tel', *extra, '--target', target, '--', handle, code=code)

    with running_broker(rpc, broker):
        evaluate(chrome, f'''document.body.insertAdjacentHTML("beforeend", {json.dumps(PHONE_DIGITS)});
          window.digitKeys = 0;
          for (const event of ["keydown", "keypress", "keyup"]) document.addEventListener(event, () => digitKeys++, true);
          // The page moves the focus to the next box after a digit, as split-code pages do.
          for (const n of [0, 1]) document.getElementById("codeEntry-" + n).addEventListener("input",
            () => document.getElementById("codeEntry-" + (n + 1)).focus());''')
        state = f'[0, 1, 2, 3].map(n => document.getElementById("codeEntry-" + n).value).join()'
        evaluate(chrome, f'{box(0)}.focus()')
        # A box at another place or a wrong box count refuses with field-place, before any entry is read.
        for refused in (pin('#codeEntry-0', '2', code=1), pin('#codeEntry-0', '1', of_last='6', code=1)):
            assert refused['delivery'] == 'not-started' and refused.get('reason') == 'field-place', refused
        # Digit 1, with the page's own events: the focus then moves on to digit 2's box.
        target = pin('#codeEntry-0', '1')
        assert target == dict(ok=True, field='tel', target=target['target'], expires_in=TTL,
                              identity_delivery='cdp-identity-element-v1')
        assert fill(target['target'], 'Synthetic phone', '--notify-page') == dict(
            ok=True, filled='tel', identity_delivery='cdp-identity-element-v1')
        assert evaluate(chrome, f'{state} === "0,,2,8" && document.activeElement === {box(1)}')
        # Digit 2, silently.
        target = pin('#codeEntry-1', '2')
        assert fill(target['target'])['ok']
        assert evaluate(chrome, f'{state} === "0,1,2,8"')

        evaluate(chrome, f'{box(0)}.value = ""; {box(1)}.value = ""; {box(0)}.focus()')
        # The disabled boxes show 2 and 8: a saved number that ends otherwise is another number.
        target = pin('#codeEntry-0', '1')
        assert fill(target['target'], 'Other phone', code=1)['delivery'] == 'not-started'
        # Only that check refused it: without the known digits, the same number fills its digit.
        evaluate(chrome, f'{box(2)}.value = ""; {box(3)}.value = ""; {box(0)}.focus()')
        assert fill(pin('#codeEntry-0', '1')['target'], 'Other phone')['ok']
        assert evaluate(chrome, f'{state} === "4,,,"')
        evaluate(chrome, f'{box(0)}.value = ""; {box(2)}.value = "2"; {box(3)}.value = "8"; {box(0)}.focus()')
        # A saved number with fewer digits than boxes refuses.
        target = pin('#codeEntry-0', '1')
        assert fill(target['target'], 'Short phone', code=1)['delivery'] == 'not-started'
        # A format never applies to a digit pin.
        target = pin('#codeEntry-0', '1')
        assert fill(target['target'], 'Synthetic phone', '--format', 'national', code=1)['delivery'] == 'not-started'
        assert evaluate(chrome, f'{state} === ",,2,8"')
        # A box that the page disables after the pin refuses the fill.
        target = pin('#codeEntry-0', '1')
        evaluate(chrome, f'{box(0)}.disabled = true')
        assert fill(target['target'], code=1)['delivery'] == 'not-started'
        evaluate(chrome, f'{box(0)}.disabled = false; {box(0)}.focus()')
        # A box that turns into a wider one after the pin refuses the fill.
        target = pin('#codeEntry-0', '1')
        evaluate(chrome, f'{box(0)}.maxLength = 2')
        assert fill(target['target'], code=1)['delivery'] == 'not-started'
        evaluate(chrome, f'{box(0)}.maxLength = 1; {box(0)}.focus()')
        assert evaluate(chrome, f'{state} === ",,2,8"')
        # A disabled box, even one that holds the focus no longer, never pins; nor does a read-only one.
        assert pin('#codeEntry-2', '3', code=1)['reason'] == 'field-disabled'
        evaluate(chrome, f'{box(1)}.readOnly = true; {box(1)}.focus()')
        assert pin('#codeEntry-1', '2', code=1)['reason'] == 'field-disabled'
        # A box that takes more than one character refuses.
        evaluate(chrome, 'document.getElementById("wide-0").focus()')
        assert pin('#wide-0', '1', of_last='2', code=1)['reason'] == 'field-kind'
        # An unfocused box refuses: a box needs no autocomplete token, so the reason is the focus.
        evaluate(chrome, f'{box(1)}.readOnly = false; {box(0)}.blur()')
        assert pin('#codeEntry-0', '1', code=1)['reason'] == 'field-focus'
        assert evaluate(chrome, f'{state} === ",,2,8" && document.getElementById("wide-0").value === "" && digitKeys === 0')
    assert broker.typer.events == []
