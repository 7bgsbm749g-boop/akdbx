"""Card frames below a frame of the merchant's own site, in a real Chrome with synthetic hosts and card data.

A checkout can put a page of another host of its site between the top page and
the processor's card form. No document reads one of another origin, so each
part of the chain has its own guard (card_processor.merchant_guards).
"""
import json
import time

import pytest

from akdbx import password_frames
from akdbx.browser_card import CardTargetError, DELIVERY, secure_url
from akdbx.card_processor import document_url, merchant_documents
from card_form_fixtures import CHAIN_HOSTS
from test_card_chromium import capture, chrome, fill, pin
from test_cards import CARD
from test_target import isolated_x11

TOP, SHOP, PAY, APEX, THIRD, ONE, TWO, PROCESSOR = CHAIN_HOSTS
NUMBER = dict(selector='#card_number', field_purpose='cc-number', allow_autocomplete_off=True)
isolated = pytest.mark.isolate_origins(f'https://{SHOP}')


class Checkout:
    """The top page of ``hosts[0]`` with one frame inside the other, one for each further host."""

    def __init__(self, chrome, *hosts, query=''):
        self.chrome = chrome
        chrome.broker.card_targets.approved = chrome.broker.identity_targets.approved = \
            lambda: (f'https://{PROCESSOR}',)
        self.urls = [f'https://{host}/chain/{"/".join(hosts[i + 1:])}{query if hosts[i + 1:] else ""}'
                     for i, host in enumerate(hosts)]
        chrome.cdp.call('Page.navigate', {'url': self.urls[0]}, chrome.session)
        self.path = self.loaded()
        self.request = dict(top_url=self.urls[0], frame_url=self.urls[-1], frame_id=self.path[-1]['frame']['id'])

    def loaded(self, replaced=None):
        """The browser's records of the chain, once its card form is there (another frame than ``replaced``)."""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                frames, _ = password_frames.forest(self.chrome.cdp, self.chrome.session, self.chrome.page)
                leaf = [i for i, hop in frames.items() if document_url(hop['frame']) == self.urls[-1]]
                path = password_frames.chain(frames, leaf[0], len(self.urls)) if len(leaf) == 1 else []
                if ([document_url(hop['frame']) for hop in path] == self.urls and leaf[0] != replaced
                        and self.run(-1, "!!document.querySelector('#card_number')", path)):
                    return path
            except Exception:  # A frame that is still loading.
                pass
            time.sleep(.05)
        pytest.fail('the checkout frames did not load')

    def run(self, index, script, path=None):
        """Run a script in the document at this place of the chain, in a world of its own."""
        hop = (path or self.path)[index]
        context = self.chrome.cdp.call('Page.createIsolatedWorld', {'frameId': hop['frame']['id'],
                                       'worldName': 'akdbx-test'}, hop['session'])['executionContextId']
        result = self.chrome.cdp.call('Runtime.evaluate', {'expression': script, 'contextId': context,
                                                           'returnByValue': True}, hop['session'])
        assert 'exceptionDetails' not in result, result
        return result['result'].get('value')

    def pin(self, field='cc-number', **options):
        return pin(self.chrome, field, **self.request, **(options or NUMBER))

    def capture(self):
        return capture(self.chrome, **self.request, **NUMBER)

    def empty(self):
        return self.run(-1, "Array.from(document.querySelectorAll('input,select')).every(e => e.value === '')")

    def refuses(self, reason):
        refused, shape = self.pin(), self.capture()
        assert not refused['ok'] and refused['delivery'] == 'not-started' and refused.get('reason') == reason, refused
        assert shape['ok'] and shape['reasons'] == [reason], shape
        assert self.empty() and not self.chrome.broker.card_targets.pins


@pytest.mark.parametrize('hosts,processes', [
    pytest.param((TOP, SHOP, PROCESSOR), 2, id='site'),
    pytest.param((TOP, SHOP, PROCESSOR), 3, marks=isolated, id='site-own-process'),
    pytest.param((TOP, TOP, SHOP, SHOP, PROCESSOR), 3, marks=isolated, id='two-of-each'),
    pytest.param((TOP, SHOP, TOP, PROCESSOR), 4, marks=isolated, id='back-to-the-top-origin'),
    pytest.param((TOP, SHOP, PAY, PROCESSOR), 2, id='three-origins'),
    pytest.param((APEX, SHOP, PAY), 3, marks=isolated, id='card-form-on-the-site'),
    pytest.param((APEX, SHOP, PAY), 1, id='card-form-on-the-site-in-process'),
])
def test_a_card_form_below_frames_of_the_merchant_site_fills_once(chrome, hosts, processes):
    checkout = Checkout(chrome, *hosts)
    assert len({hop['target'] for hop in checkout.path}) == processes
    shape = checkout.capture()
    assert shape['ok'] and shape['reasons'] == [] and shape['shape']['hit'] == 'target', shape
    for field, options, selector, expected in (
            ('cc-number', NUMBER, '#card_number', CARD['number']),
            ('cc-exp-month', dict(selector='#card_expiry_month'), '#card_expiry_month', '09')):
        target = checkout.pin(field, **options)
        assert target['ok'], target
        assert fill(chrome, target, field) == {'ok': True, 'filled': field, 'card_delivery': DELIVERY}
        assert checkout.run(-1, f'document.querySelector({json.dumps(selector)}).value') == expected
        assert not fill(chrome, target, field)['ok']  # Single use.
    assert checkout.run(-1, "document.querySelector('#card_cvn').value === ''")
    assert not chrome.broker.card_targets.pins and not chrome.broker.typer.events


def test_an_address_beside_the_card_fills_below_a_frame_of_the_site(chrome):
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR)
    checkout.run(-1, "document.querySelector('#bill_to_address_postal_code').focus()")
    request = dict(checkout.request, action='pin-identity-target', identity_protocol=1, page_id=chrome.page,
                   field='postal-code', selector='#bill_to_address_postal_code')
    assert not chrome.broker.dispatch(request)['ok']  # Only with the address opt-in.
    target = chrome.broker.dispatch(dict(request, address_processor=True))
    assert target['ok'], target
    manager = chrome.broker.identity_targets
    assert manager.fill(manager.consume(target['target']), 'AB12 3CD', 'postal-code', lambda: True)['ok']
    assert checkout.run(-1, "document.querySelector('#bill_to_address_postal_code').value") == 'AB12 3CD'


# ----- a card frame that a document of the page opened -----------------------------
SOURCE = "document.querySelector('#next').src"


@pytest.mark.parametrize('hosts', [
    pytest.param((TOP, PROCESSOR), id='top-page'),
    pytest.param((TOP, SHOP, PROCESSOR), id='site'),
    pytest.param((TOP, SHOP, PROCESSOR), marks=isolated, id='site-own-process'),
])
def test_a_card_form_opened_by_a_blob_document_of_the_page_fills(chrome, hosts):
    """The src of the <iframe> stays the blob: URL of the page's own document that opened the card form."""
    checkout = Checkout(chrome, *hosts, query='?blob')
    assert checkout.run(-2, SOURCE).startswith(f'blob:https://{hosts[-2]}/')
    shape = checkout.capture()
    assert shape['ok'] and shape['reasons'] == [] and shape['shape']['hit'] == 'target', shape
    target = checkout.pin()
    assert target['ok'], target
    assert fill(chrome, target, 'cc-number') == {'ok': True, 'filled': 'cc-number', 'card_delivery': DELIVERY}
    assert checkout.run(-1, "document.querySelector('#card_number').value") == CARD['number']


@pytest.mark.parametrize('source', [
    pytest.param(f'blob:https://{THIRD}/0b6c2c5e-7d0f-4a57-9f0e-3c1f1c6f0a11', id='blob-of-another-site'),
    pytest.param(f'blob:https://{TOP}/0b6c2c5e-7d0f-4a57-9f0e-3c1f1c6f0a11', id='blob-of-the-top-page'),
    pytest.param(f'blob:https://{PROCESSOR}/0b6c2c5e-7d0f-4a57-9f0e-3c1f1c6f0a11', id='blob-of-the-processor'),
    pytest.param('blob:null/0b6c2c5e-7d0f-4a57-9f0e-3c1f1c6f0a11', id='blob-of-no-origin'),
    pytest.param(f'https://{SHOP}/chain/x', id='page-of-the-same-origin'),
    pytest.param(f'https://{PROCESSOR}/chain//', id='another-page-of-the-processor'),
    pytest.param('data:text/html,x', id='data'),
])
def test_a_card_form_in_an_iframe_with_another_src_refuses(chrome, source):
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR, query='?blob')
    # The page opens the card form again after the new src loaded, or after the browser refused to load it.
    checkout.run(1, "(() => { const f = document.querySelector('#next'); const open = () => { f.onload = null; "
                    f"clearTimeout(late); f.contentWindow.location.replace({json.dumps(checkout.urls[-1])}); "
                    "document.title = 'opened'; }; const late = setTimeout(open, 700); "
                    f"f.onload = open; f.src = {json.dumps(source)}; }})()")
    deadline = time.monotonic() + 10
    while checkout.run(1, "document.title") != 'opened':
        assert time.monotonic() < deadline, source
        time.sleep(.05)
    checkout.path = checkout.loaded()
    checkout.request['frame_id'] = checkout.path[-1]['frame']['id']
    assert checkout.run(1, SOURCE) == source
    checkout.refuses('frame-owner')


@pytest.mark.parametrize('sandbox', ['', 'allow-scripts', 'allow-same-origin allow-forms allow-popups',
                                     'allow-scripts allow-same-origin'])
def test_a_card_form_in_a_sandboxed_blob_frame_needs_scripts_and_the_origin(chrome, sandbox):
    """With less, the page shows a document that it does not trust: a link in it can open a card form."""
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR, query='?blob')
    # Without scripts the document cannot open the card form itself: the page does it, as a click on a link would.
    follow = '' if 'allow-scripts' in sandbox else f"f.contentWindow.location.replace({json.dumps(checkout.urls[-1])}); "
    checkout.run(1, "(() => { const f = document.querySelector('#next'); f.onload = () => { f.onload = null; " + follow +
                    f"document.title = 'opened'; }}; f.setAttribute('sandbox', {json.dumps(sandbox)}); f.src = f.src; }})()")
    deadline = time.monotonic() + 10
    while True:
        assert time.monotonic() < deadline, sandbox
        try:
            if checkout.run(1, 'document.title') == 'opened':
                checkout.path = checkout.loaded()
                if (checkout.run(-1, 'origin') == 'null') is not ('allow-same-origin' in sandbox):
                    break
        except CardTargetError:  # The frame was replaced between the two calls.
            pass
        time.sleep(.05)
    checkout.request['frame_id'] = checkout.path[-1]['frame']['id']
    if sandbox == 'allow-scripts allow-same-origin':
        target = checkout.pin()
        assert target['ok'] and fill(chrome, target)['ok'], target
    else:
        refused = checkout.pin()
        assert not refused['ok'] and refused.get('reason') == 'frame-owner', refused
        assert checkout.empty() and not chrome.broker.card_targets.pins


def test_an_iframe_opened_by_a_blob_document_that_gets_another_blob_src_after_the_pin_refuses(chrome):
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR, query='?blob')
    for change in ("f.src = URL.createObjectURL(new Blob(['x'], {type: 'text/html'}))",
                   "f.contentWindow.location.replace(f.src)"):
        target = checkout.pin()
        assert target['ok'], target
        checkout.run(1, "(() => { const f = document.querySelector('#next'); " + change + " })()")
        result = fill(chrome, target)
        assert not result['ok'] and result['delivery'] == 'not-started', (change, result)
        assert not chrome.broker.card_targets.pins, change
        checkout = Checkout(chrome, TOP, SHOP, PROCESSOR, query='?blob')


# ----- a frame with padding ------------------------------------------------------
@pytest.mark.parametrize('between', [pytest.param(SHOP, id='site'), pytest.param(SHOP, marks=isolated, id='own-process')])
@pytest.mark.parametrize('padding,zoom', [('0 21px', 1), ('9.4px 5.3px 17.7px 30.5px', 1), ('3% 21px', 1.1)])
def test_each_card_field_fills_in_a_padded_frame_of_a_scrolled_page(chrome, between, padding, zoom):
    """The card page begins inside the padding of its <iframe>, and its size does not hold the padding."""
    checkout = Checkout(chrome, TOP, between, PROCESSOR, query='?blob')
    checkout.run(0, "document.body.style.height = '3000px'; const f = document.querySelector('#next'); "
                    "f.style.position = 'fixed'; f.style.left = f.style.top = '0'; scrollTo(0, 247)")
    checkout.run(1, f"document.documentElement.style.zoom = '{zoom}'; "
                    f"document.querySelector('#next').style.padding = '{padding}'")
    checkout.run(-1, "document.body.style.padding = '900px 0'; scrollTo(0, 850)")
    assert checkout.capture()['reasons'] == []
    for field, selector, options, expected in (
            ('cc-number', '#card_number', NUMBER, CARD['number']), ('cc-exp-month', '#card_expiry_month', {}, '09'),
            ('cc-exp-year', '#card_expiry_year', {}, '2031'),
            ('cc-csc', '#card_cvn', dict(field_purpose='cc-csc', allow_autocomplete_off=True), CARD['csc'])):
        target = checkout.pin(field, **dict(options, selector=selector))
        assert target['ok'], (field, target)
        chosen = dict(format='YYYY') if field == 'cc-exp-year' else {}
        assert fill(chrome, target, field, **chosen) == {'ok': True, 'filled': field, 'card_delivery': DELIVERY}
        assert checkout.run(-1, f'document.querySelector({json.dumps(selector)}).value') == expected


@pytest.mark.parametrize('hosts', [
    pytest.param((TOP, SHOP, PROCESSOR), id='processor'), pytest.param((TOP, TOP, TOP), id='top-origin')])
def test_a_cover_over_the_field_in_a_padded_frame_refuses_and_one_beside_it_does_not(chrome, hosts):
    """The checked point moves with the padding, so it is the place where the field shows."""
    checkout = Checkout(chrome, *hosts)
    x, y = checkout.run(-1, "(() => { const b = document.querySelector('#card_number').getBoundingClientRect(); "
                            "return [b.left + b.width / 2, b.top + b.height / 2]; })()")
    checkout.run(1, "document.querySelector('#next').style.padding = '60px 0 0 140px'")
    for left, top, covered in ((0, 0, False), (140, 60, True)):
        checkout.run(1, "(() => { document.querySelector('#cover')?.remove(); const c = document.createElement('div'); "
                        "const b = document.querySelector('#next').getBoundingClientRect(); c.id = 'cover'; "
                        "c.style.cssText = 'position:fixed;width:8px;height:8px;background:white;' + "
                        f"`left:${{b.left + {2 + left + x - 4}}}px;top:${{b.top + {2 + top + y - 4}}}px`; "
                        "document.body.append(c); })()")
        if covered:
            checkout.refuses('frame-owner')
        else:
            assert checkout.capture()['reasons'] == []
            assert checkout.pin()['ok']
            chrome.broker.card_targets.pins.clear()


# ----- who may be between --------------------------------------------------------
@pytest.mark.parametrize('hosts', [
    pytest.param((ONE, TWO, PROCESSOR), id='two-customers-of-a-hosting-domain'),
    pytest.param((TOP, THIRD, PROCESSOR), id='third-site'),
    pytest.param((TOP, SHOP, THIRD, PROCESSOR), id='third-site-below-the-site'),
    pytest.param((TOP, THIRD, SHOP, PROCESSOR), id='third-site-above-the-site'),
    pytest.param((TOP, PROCESSOR, PROCESSOR), id='the-processor-itself'),
])
def test_a_frame_of_another_site_between_refuses(chrome, hosts):
    checkout = Checkout(chrome, *hosts)
    refused = checkout.pin()
    assert not refused['ok'] and refused.get('reason') == 'frame-cross-site', refused
    shape = checkout.capture()
    assert shape['ok'] and shape['reasons'][0] == 'frame-cross-site', shape
    assert checkout.empty() and not chrome.broker.card_targets.pins


def test_the_site_frame_gives_no_right_to_an_unlisted_card_form(chrome):
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR)
    chrome.broker.card_targets.approved = lambda: ()
    checkout.refuses('frame-not-processor')


def test_a_card_form_of_the_top_origin_below_a_site_frame_refuses(chrome):
    # It is read from inside, through every frame above it: that needs the top page's origin in all of them.
    checkout = Checkout(chrome, TOP, SHOP, TOP)
    assert not checkout.pin()['ok'] and checkout.empty() and not chrome.broker.card_targets.pins


def documents(*urls, **changes):
    found = []
    for index, url in enumerate(urls):
        host = url.split('/')[2]
        frame = dict(id=f'F{index}', url=url, securityOrigin='/'.join(url.split('/')[:3]),
                     domainAndRegistry='.'.join(host.split('.')[-2:]))
        found.append(dict(frame=frame, session='S', target='page'))
    found[-1]['frame'].update(changes)
    return found


@pytest.mark.parametrize('parents,reason', [
    (documents(f'https://{TOP}/a', f'https://{TOP}/b'), 'passes'),
    (documents(f'https://{TOP}/a', f'https://{SHOP}/b'), 'passes'),
    (documents(f'https://{TOP}/a', f'http://{SHOP}/b'), 'page-insecure'),
    (documents(f'https://{TOP}/a', f'https://{THIRD}/b'), 'frame-cross-site'),
    # The browser gives no registrable domain to a public suffix or an IP address.
    (documents('https://one.co.test/a', 'https://two.co.test/b', domainAndRegistry=''), 'frame-cross-site'),
    ([dict(hop, frame=dict(hop['frame'], domainAndRegistry='')) for hop in
      documents('https://127.0.0.1/a', 'https://127.0.0.2/b')], 'frame-cross-site'),
    # A sandboxed document has the URL of the site and an origin of its own.
    (documents(f'https://{TOP}/a', f'https://{SHOP}/b', securityOrigin='null'), 'frame-owner'),
])
def test_the_rule_for_the_documents_above_a_card_frame(parents, reason):
    request = dict(top_url=parents[0]['frame']['url'])
    if reason == 'passes':
        assert merchant_documents(parents, request, secure_url, CardTargetError) is None
        return
    with pytest.raises(CardTargetError) as refused:
        merchant_documents(parents, request, secure_url, CardTargetError)
    assert refused.value.reason == reason


# ----- the frame between is shown and stays the same -------------------------------
FRAME = "const f = document.querySelector('#next'), b = f.getBoundingClientRect(); "
COVER = ("const c = document.createElement('div'); c.id = 'cover'; "
         "c.style.cssText = 'position:fixed;inset:0;background:white;z-index:9'; document.body.append(c); ")
CLIP = "const w = document.createElement('div'); w.id = 'wrap'; f.replaceWith(w); w.append(f); "
HIDDEN = {
    'opacity': "f.style.opacity = '0'",
    'visibility': "f.style.visibility = 'hidden'",
    'parent-opacity': "document.body.style.opacity = '0'",
    'filter': "document.body.style.filter = 'opacity(0)'",
    'mask': "f.style.maskImage = 'linear-gradient(transparent, transparent)'",
    'clip-path': "f.style.clipPath = 'inset(0 0 90% 0)'",
    'rotated': "f.style.transform = 'rotate(20deg)'",
    'scaled': "f.style.transform = 'scale(.5)'",
    'inert': "f.setAttribute('inert', '')",
    'covered': COVER,
    'clipped': "document.body.style.cssText = 'height:5px;overflow:hidden;contain:paint'",
    'off-screen': "f.style.marginLeft = '-5000px'",
    'scrolled-away': "document.body.style.paddingBottom = '5000px'; scrollTo(0, 3000)",
}
RESTORE = ("document.body.removeAttribute('style'); f.removeAttribute('inert'); f.style.cssText = SIZE; "
           "document.querySelector('#cover')?.remove(); scrollTo(0, 0)")


@pytest.mark.parametrize('between', [
    pytest.param(TOP, id='top-origin'), pytest.param(SHOP, id='site'),
    pytest.param(SHOP, marks=isolated, id='site-own-process')])
@pytest.mark.parametrize('document', [0, 1], ids=['on-the-top-page', 'in-the-frame-between'])
def test_a_frame_that_is_not_shown_refuses_as_one_of_the_top_origin_does(chrome, between, document):
    checkout = Checkout(chrome, TOP, between, PROCESSOR)
    size = checkout.run(document, "document.querySelector('#next').style.cssText")
    change = lambda script: checkout.run(document, '(() => { ' + FRAME + script + ' })()')  # noqa: E731
    restore = RESTORE.replace('SIZE', json.dumps(size))
    wrong = {}
    for name, script in HIDDEN.items():
        target = checkout.pin()
        assert target['ok'], (name, target)
        change(script)
        filled, refused = fill(chrome, target), checkout.pin()
        if filled['ok'] or filled['delivery'] != 'not-started' or refused['ok'] or refused.get('reason') != 'frame-owner':
            wrong[name] = (filled, refused)
        change(restore)
    assert not wrong and checkout.empty()
    # A moved dialog and a scrolled page still show the field.
    for script in ("f.style.transform = 'translate(13px, 11px)'",
                   "document.body.style.paddingBottom = '2000px'; scrollTo(0, 5)"):
        change(script)
        target = checkout.pin()
        assert target['ok'], (script, target)
        assert fill(chrome, target)['ok']
        change(restore)


@pytest.mark.parametrize('between', [pytest.param(SHOP, id='site'), pytest.param(SHOP, marks=isolated, id='own-process')])
def test_a_frame_between_that_changes_after_the_pin_refuses(chrome, between):
    changes = {
        'navigated': (1, "location.href = location.href.replace('/chain/', '/chain//')"),
        'reloaded': (1, 'location.reload()'),
        'address-changed': (1, "history.pushState({}, '', '/chain/other')"),
        'address-changed-back': (0, "const u = location.href; history.pushState({}, '', '/x'); history.replaceState({}, '', u)"),
        'attribute-changed-back': (0, "f.setAttribute('name', 'x'); f.removeAttribute('name')"),
        'sandboxed': (0, "f.setAttribute('sandbox', 'allow-scripts allow-same-origin')"),
        'moved-in-the-page': (0, CLIP),
        'removed': (0, 'f.remove()'),
        'card-frame-removed': (1, 'f.remove()'),
    }
    for name, (document, script) in changes.items():
        checkout = Checkout(chrome, TOP, between, PROCESSOR)
        target = checkout.pin()
        assert target['ok'], (name, target)
        checkout.run(document, '(() => { ' + FRAME + script + ' })()')
        result = fill(chrome, target)
        assert not result['ok'] and result['delivery'] == 'not-started', (name, result)
        assert not chrome.broker.card_targets.pins, name
        chrome.cdp.call('Page.navigate', {'url': 'about:blank'}, chrome.session)


def test_a_sandboxed_frame_between_refuses(chrome):
    checkout = Checkout(chrome, TOP, SHOP, PROCESSOR)
    # The attribute counts from the next load of the frame.
    checkout.run(0, "(() => { " + FRAME + "f.setAttribute('sandbox', 'allow-scripts'); f.src = f.src; })()")
    checkout.path = checkout.loaded(replaced=checkout.request['frame_id'])
    checkout.request['frame_id'] = checkout.path[-1]['frame']['id']
    refused = checkout.pin()
    assert not refused['ok'] and refused.get('reason') == 'frame-owner', refused
