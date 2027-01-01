"""Card frames of another origin under the one rule, using public synthetic card data.

A card field may be in the merchant's own site or in an exact listed processor
origin (card_processor.frame_kind); inside the frame it binds by its standard
autocomplete token, as on the merchant's own page.
"""
import json
import time

import pytest

from akdbx import card_processor, cli, extension_host, page_shape, reasons
from akdbx.browser_card import BrowserCards, CardTargetError, DELIVERY
from akdbx.browser_identity import BrowserIdentities
from akdbx.card_processor import RULE, document_url, frame_kind, https_origin
from conftest import TEST_PROCESSORS as PROCESSOR_ORIGINS
from test_card_chromium import (CHECKOUT_URL, STRIPE_CARD_ELEMENT_FRAME, STRIPE_CARD_FRAME, STRIPE_HABANERO_FRAME,
                                UNLISTED_HOSTS, capture, chrome, evaluate, pin, fill)
from test_cards import CARD
from test_target import isolated_x11


URL='https://checkoutshopper-live.adyen.com/checkoutshopper/securedfields/live_test/6.3.0/securedFields.html'
COMPUTOP='https://www.computop-paygate.com/payssl.aspx'
NETCUP='https://www.customercontrolpanel.de/rechnungen.php?action=pay'
MERCHANT='https://www.merchant.test/checkout'


def prepare(chrome, selector='#number', *, merchant_path='/processor', endpoint=URL, nested=False):
    url=chrome.url.replace('/payment', merchant_path)+'#card-checkout'
    chrome.cdp.call('Page.navigate',{'url':url},chrome.session)
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        frames=[t for t in chrome.cdp.call('Target.getTargets')['targetInfos']
                if t['type']=='iframe' and t['url']==endpoint and (nested or t.get('parentId')==chrome.page)]
        if len(frames)==1:
            frame=frames[0]
            session=chrome.cdp.call('Target.attachToTarget',{'targetId':frame['targetId'],'flatten':True})['sessionId']
            ready=chrome.cdp.call('Runtime.evaluate',{'expression':'!!document.querySelector('+json.dumps(selector)+')','returnByValue':True},session)
            if ready.get('result',{}).get('value'):
                chrome.cdp.call('Runtime.evaluate',{'expression':'document.querySelector('+json.dumps(selector)+').scrollIntoView({block:"center"})'},session)
                return dict(top_url=url,frame_url=endpoint,frame_id=frame['targetId']),session
        time.sleep(.05)
    pytest.fail('isolated processor frame did not load')


def child(chrome, session, expression):
    result=chrome.cdp.call('Runtime.evaluate',{'expression':expression,'returnByValue':True},session)
    assert 'exceptionDetails' not in result
    return result['result'].get('value')


def empty(chrome, session):
    return child(chrome, session, "Array.from(document.querySelectorAll('input')).every(e => e.value === '')")


# ----- the rule itself ----------------------------------------------------------
@pytest.mark.parametrize('top,frame,kind', [
    (NETCUP, 'https://www.customercontrolpanel.de/other', 'merchant'),
    (NETCUP, STRIPE_HABANERO_FRAME, 'processor'),       # netcup's invoice payment (Stripe setup mode)
    (CHECKOUT_URL, STRIPE_HABANERO_FRAME, 'site'),      # Stripe-hosted Checkout
    ('https://www.amazon.co.uk/checkout', 'https://apx-security.amazon.co.uk/cpe/pm/register', 'site'),
    (MERCHANT, 'https://pay.merchant.test/card', 'site'),
    (MERCHANT, URL, 'processor'), (MERCHANT, COMPUTOP, 'processor'),
    (MERCHANT, STRIPE_CARD_FRAME, 'processor'), (MERCHANT, STRIPE_CARD_ELEMENT_FRAME, 'processor'),
    # Any page of a listed origin: no path or input table narrows it.
    (MERCHANT, 'https://js.stripe.com/v3/a-future-element.html?x=1', 'processor'),
    (MERCHANT, 'https://JS.Stripe.com:443/v3/x.html', 'processor'),
])
def test_one_rule_takes_the_merchant_site_or_a_listed_processor(top, frame, kind):
    assert frame_kind(top, frame) == kind


@pytest.mark.parametrize('frame', [
    'https://pay.unlisted.test/v3/elements.html',            # unlisted cross-site origin
    'https://js.stripe.com.evil.test/v3/elements.html',      # look-alike origins
    'https://js-stripe.com/v3/elements.html', 'https://js.stripe.co/v3/elements.html',
    'https://evil.test/https://js.stripe.com/', 'https://js.stripe.com./v3/elements.html',
    'https://m.stripe.network/inner.html',                   # the processor's other hosts are not listed
    'https://checkoutshopper-test.adyen.com/securedFields.html', 'https://computop-paygate.com/payssl.aspx',
    'http://js.stripe.com/v3/elements.html',                 # HTTP
    'https://js.stripe.com:444/v3/elements.html', 'https://js.stripe.com:bad/', 'https://js.stripe.com:65536/',
    'https://js.stripe.com:0/', 'https://user@js.stripe.com/', 'https://user:pw@js.stripe.com/',
    'https://js.stripe.com\\@evil.test/', 'https://js.stripe.com/\x00', 'https://js.strıpe.com/',
    'blob:https://js.stripe.com/0f0f', 'data:text/html,x', 'about:blank', 'javascript:1', '', None, 7,
])
def test_unlisted_lookalike_and_insecure_frames_are_refused(frame):
    assert frame_kind(MERCHANT, frame) is None


@pytest.mark.parametrize('top,frame', [
    ('http://www.merchant.test/checkout', 'https://www.merchant.test/checkout'),   # wrong (HTTP) top page
    ('http://www.merchant.test/checkout', STRIPE_HABANERO_FRAME),
    ('https://127.0.0.1/pay', 'https://10.0.0.1/pay'),       # an IP address has no site
    ('https://127.0.0.1:8443/pay', 'https://127.0.0.1:9443/pay'),
    ('https://[::1]/pay', 'https://[::2]/pay'),
    ('https://a.github.io/pay', 'https://b.github.io/pay'),  # public suffix neighbours
    ('https://shop.co.uk/pay', 'https://evil.co.uk/pay'),
    (MERCHANT, 'https://m.stripe.com/inner.html'),           # the processor's site, not its listed origin
])
def test_frames_of_another_site_need_the_table(top, frame):
    assert frame_kind(top, frame) is None


def test_the_built_in_list_is_a_list_of_exact_https_origins():
    from importlib import resources

    from akdbx.card_processor import BUILT_IN_FILE, load_built_in
    built_in = load_built_in(resources.files('akdbx').joinpath(BUILT_IN_FILE).read_text(encoding='utf-8'))
    assert len(set(built_in)) == len(built_in)
    for origin in built_in:
        assert https_origin(origin + '/any/path?q#f') == origin


def request_for(frame_url, **changes):
    request = dict(action='pin-card-target', card_protocol=1, page_id='page', frame_id='frame',
                   top_url=MERCHANT, frame_url=frame_url, selector='#payment-numberInput', field='cc-number')
    request.update(changes)
    return request


@pytest.mark.parametrize('request_', [
    request_for(STRIPE_HABANERO_FRAME.replace('js.stripe.com', 'pay.unlisted.test')),
    request_for(STRIPE_HABANERO_FRAME.replace('js.stripe.com', 'js.stripe.com.evil.test')),
    request_for(STRIPE_HABANERO_FRAME.replace('https:', 'http:')),
    request_for(STRIPE_HABANERO_FRAME, top_url='http://www.merchant.test/checkout'),
    request_for(STRIPE_HABANERO_FRAME.replace('js.stripe.com', 'js.stripe.com:444')),
    request_for(STRIPE_HABANERO_FRAME.replace('js.stripe.com', 'user@js.stripe.com')),
    # The retired vendor keys are not part of a pin request: refuse when unsure.
    request_for(STRIPE_HABANERO_FRAME, processor='stripe', processor_protocol=1),
    request_for(STRIPE_HABANERO_FRAME, processor='stripe'),
])
def test_refused_frames_never_open_transport(request_):
    calls = []
    cards = BrowserCards('/synthetic/profile', connector=lambda _: calls.append(True))
    with pytest.raises(CardTargetError):
        cards.pin(dict(request_))
    assert not calls


def test_addresses_never_go_to_a_processor_or_another_origin_of_the_site():
    calls = []
    identities = BrowserIdentities('/synthetic/profile', connector=lambda _: calls.append(True))
    for frame_url in (STRIPE_HABANERO_FRAME, 'https://pay.merchant.test/address'):
        with pytest.raises(CardTargetError):
            identities.pin(dict(action='pin-identity-target', identity_protocol=1, page_id='page', frame_id='frame',
                                top_url=MERCHANT, frame_url=frame_url, selector='#zip', field='postal-code'))
    assert not calls


def test_status_advertises_the_rule_and_the_processor_table():
    caps = BrowserCards('/synthetic/profile').capabilities()
    assert caps['card_frame_rule'] == RULE and caps['card_frame_protocol'] == 1
    assert caps['card_processor_origins'] == list(PROCESSOR_ORIGINS)
    assert not {'card_processors', 'card_processor_frames_protocol', 'stripe_card_element'} & set(caps)


# ----- Stripe habanero (hosted Checkout and setup-mode invoice pages) -------------
HABANERO = {'cc-number': '#payment-numberInput', 'cc-exp': '#payment-expiryInput',
            'cc-csc': '#payment-cvcInput', 'cc-name': '#payment-nameInput'}


def habanero(chrome, selector=HABANERO['cc-number']):
    return prepare(chrome, selector, merchant_path='/habanero', endpoint=STRIPE_HABANERO_FRAME)


def test_habanero_fills_its_four_fields_once_by_their_tokens(chrome, capsys):
    request, session = habanero(chrome)
    assert frame_kind(request['top_url'], request['frame_url']) == 'processor'
    for field, expected, options in (
        ('cc-number', CARD['number'], {}),
        ('cc-exp', '09 / 31', {'format': 'MM/YY'}),
        ('cc-csc', CARD['csc'], {}),
        ('cc-name', CARD['name'], {}),
    ):
        selector = HABANERO[field]
        target = pin(chrome, field, selector, **request)
        assert target['ok'], target
        result = fill(chrome, target, field, **options)
        assert result == {'ok': True, 'filled': field, 'card_delivery': DELIVERY}
        assert child(chrome, session, f'document.querySelector({json.dumps(selector)}).value') == expected
        assert not fill(chrome, target, field, **options)['ok']  # Single use.
    assert child(chrome, session, "document.querySelector('#payment-hiddenNumber').value === ''")
    assert CARD['number'] not in capsys.readouterr().out
    assert not chrome.broker.typer.events


@pytest.mark.parametrize('field,selector,mutation', [
    ('cc-number', '#payment-hiddenNumber', None),                     # hidden field
    ('cc-number', HABANERO['cc-number'], "document.querySelector('#payment-numberInput').style.opacity = '0'"),
    ('cc-number', HABANERO['cc-number'], "document.querySelector('#payment-numberInput').style.display = 'none'"),
    ('cc-number', HABANERO['cc-number'], "document.querySelector('#payment-numberInput').disabled = true"),
    ('cc-exp', HABANERO['cc-number'], None),                         # another field's token
    ('cc-name', HABANERO['cc-csc'], None),
    ('cc-number', HABANERO['cc-number'],
     "document.querySelector('#payment-numberInput').autocomplete = 'shipping cc-number'"),
    ('cc-number', HABANERO['cc-number'], "document.querySelector('#payment-numberInput').autocomplete = 'off'"),
    ('cc-number', 'input', None),                                     # not one exact input
])
def test_habanero_refuses_hidden_and_mismatched_fields(chrome, field, selector, mutation):
    request, session = habanero(chrome)
    if mutation:
        child(chrome, session, mutation)
    assert not pin(chrome, field, selector, **request)['ok']
    assert not chrome.broker.card_targets.pins and empty(chrome, session)


def test_habanero_field_purpose_does_not_override_a_token(chrome):
    request, session = habanero(chrome)
    # The purpose binds a field with no hint; a field with another token stays refused.
    assert not pin(chrome, 'cc-number', HABANERO['cc-csc'], field_purpose='cc-number', **request)['ok']
    child(chrome, session, "document.querySelector('#payment-numberInput').removeAttribute('autocomplete')")
    assert not pin(chrome, 'cc-number', HABANERO['cc-number'], **request)['ok']
    target = pin(chrome, 'cc-number', HABANERO['cc-number'], field_purpose='cc-number', **request)
    assert target['ok'], target
    assert fill(chrome, target) == {'ok': True, 'filled': 'cc-number', 'card_delivery': DELIVERY}


def test_habanero_wrong_top_page_other_tab_or_changed_frame_url_are_refused(chrome):
    request, session = habanero(chrome)
    other = chrome.cdp.call('Target.createTarget', {'url': 'about:blank', 'background': True})['targetId']
    try:
        assert not pin(chrome, **dict(request, page_id=other))['ok']
        assert not pin(chrome, **dict(request, top_url=request['top_url'].replace('/habanero', '/stripe')))['ok']
        assert not pin(chrome, **dict(request, top_url=request['top_url'].split('#')[0]))['ok']
        assert not pin(chrome, **dict(request, frame_url=STRIPE_CARD_FRAME))['ok']
        assert not pin(chrome, **dict(request, frame_url=request['frame_url'] + '&changed'))['ok']
        # The frame of this tab named with the right URLs, but with a frame ID of the top.
        assert not pin(chrome, **dict(request, frame_id=chrome.page))['ok']
    finally:
        chrome.cdp.call('Target.closeTarget', {'targetId': other})
    assert empty(chrome, session) and not chrome.broker.card_targets.pins


@pytest.mark.parametrize('host', UNLISTED_HOSTS)
def test_the_same_form_on_an_unlisted_or_lookalike_origin_is_refused(chrome, host):
    endpoint = STRIPE_HABANERO_FRAME.replace('js.stripe.com', host, 1)
    request, session = prepare(chrome, HABANERO['cc-number'], merchant_path='/frame-of/' + host, endpoint=endpoint)
    for extra in ({}, {'field_purpose': 'cc-number'}, {'field_purpose': 'cc-number', 'allow_autocomplete_off': True}):
        refused = pin(chrome, 'cc-number', HABANERO['cc-number'], **request, **extra)
        # The reason names the remedy: the user approves the processor origin.
        assert not refused['ok'] and refused.get('reason') == 'frame-not-processor', refused
    shape = capture(chrome, HABANERO['cc-number'], **request)
    assert shape['ok'] and shape['reasons'][0] == 'frame-not-processor', shape
    assert empty(chrome, session) and not chrome.broker.card_targets.pins


@pytest.mark.parametrize('host', UNLISTED_HOSTS[:1])
def test_a_listed_frame_below_a_frame_of_another_site_is_refused(chrome, host):
    request, session = prepare(chrome, HABANERO['cc-number'], merchant_path='/via/' + host,
                               endpoint=STRIPE_HABANERO_FRAME, nested=True)
    target = [t for t in chrome.cdp.call('Target.getTargets')['targetInfos'] if t['targetId'] == request['frame_id']][0]
    assert target['parentId'] != chrome.page  # The intermediate frame of another site is its parent.
    refused = pin(chrome, 'cc-number', HABANERO['cc-number'], **request)
    assert not refused['ok'] and refused.get('reason') == 'frame-cross-site', refused
    shape = capture(chrome, HABANERO['cc-number'], **request)
    assert shape['ok'] and shape['shape'] is None and shape['reasons'] == ['frame-cross-site'], shape
    assert empty(chrome, session) and not chrome.broker.card_targets.pins


def same_site_frame(chrome, top_url, endpoint, selector):
    """The card frame of a top page on the frame's own site: in process, or an OOPIF when isolated."""
    chrome.cdp.call('Page.navigate', {'url': top_url}, chrome.session)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        oopif = [t for t in chrome.cdp.call('Target.getTargets')['targetInfos']
                 if t['type'] == 'iframe' and t['url'] == endpoint and t.get('parentId') == chrome.page]
        if oopif:
            session = chrome.cdp.call('Target.attachToTarget', {'targetId': oopif[0]['targetId'], 'flatten': True})['sessionId']
            run = lambda expression: child(chrome, session, expression)  # noqa: E731
            frame_id = oopif[0]['targetId']
        else:
            tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
            frames = [c['frame'] for c in tree.get('childFrames', []) if document_url(c['frame']) == endpoint]
            if document_url(tree['frame']) != top_url or len(frames) != 1:
                time.sleep(.05)
                continue
            frame_id = frames[0]['id']
            context = chrome.cdp.call('Page.createIsolatedWorld', {'frameId': frame_id, 'worldName': 'akdbx-test'},
                                      chrome.session)['executionContextId']
            def run(expression, context=context):
                result = chrome.cdp.call('Runtime.evaluate', {'expression': expression, 'contextId': context,
                                                              'returnByValue': True}, chrome.session)
                assert 'exceptionDetails' not in result
                return result['result'].get('value')
        if run('!!document.querySelector(' + json.dumps(selector) + ')'):
            return dict(top_url=top_url, frame_url=endpoint, frame_id=frame_id), run, bool(oopif)
        time.sleep(.05)
    pytest.fail('same-site card frame did not load')


def test_a_page_shape_of_a_disabled_hidden_field_names_no_frame_owner(chrome):
    # A disabled field is not checked further, so it has no point for the merchant hit test.
    request, run, _ = same_site_frame(chrome, CHECKOUT_URL, STRIPE_HABANERO_FRAME, HABANERO['cc-number'])
    run('(f => { f.disabled = true; f.style.display = "none"; })(document.querySelector(' +
        json.dumps(HABANERO['cc-number']) + '))')
    shape = capture(chrome, HABANERO['cc-number'], **request)
    assert shape['ok'] and shape['reasons'] == ['field-disabled'], shape


@pytest.mark.parametrize('isolated', [
    False, pytest.param(True, marks=pytest.mark.isolate_origins('https://js.stripe.com'))])
def test_stripe_hosted_checkout_is_the_merchant_site(chrome, isolated):
    request, run, oopif = same_site_frame(chrome, CHECKOUT_URL, STRIPE_HABANERO_FRAME, HABANERO['cc-number'])
    assert oopif is isolated and frame_kind(request['top_url'], request['frame_url']) == 'site'
    for field, expected in (('cc-number', CARD['number']), ('cc-name', CARD['name'])):
        target = pin(chrome, field, HABANERO[field], **request)
        assert target['ok'], target
        assert fill(chrome, target, field) == {'ok': True, 'filled': field, 'card_delivery': DELIVERY}
        assert run(f'document.querySelector({json.dumps(HABANERO[field])}).value') == expected
    assert not pin(chrome, 'cc-number', '#payment-hiddenNumber', **request)['ok']
    assert not chrome.broker.typer.events


# ----- Stripe Payment Element and classic Card Element (regression pages) ---------
def test_stripe_fills_three_exact_fields_and_handles_spaced_expiry(chrome):
    request, session = prepare(chrome, '#payment-numberInput', merchant_path='/stripe', endpoint=STRIPE_CARD_FRAME)

    child(chrome, session, "document.querySelector('#payment-numberInput').autocomplete = 'cc-name'")
    assert not pin(chrome, 'cc-number', '#payment-numberInput', **request)['ok']
    child(chrome, session, "document.querySelector('#payment-numberInput').autocomplete = 'cc-number'")

    for field, selector, expected, options in (
        ('cc-number', '#payment-numberInput', CARD['number'], {}),
        ('cc-exp', '#payment-expiryInput', '09 / 31', {'format': 'MM/YY'}),
        ('cc-csc', '#payment-cvcInput', CARD['csc'], {}),
    ):
        target = pin(chrome, field, selector, **request)
        assert target['ok']
        assert fill(chrome, target, field, **options) == {
            'ok': True, 'filled': field, 'card_delivery': DELIVERY,
        }
        assert child(chrome, session, f'document.querySelector({json.dumps(selector)}).value') == expected
        assert not fill(chrome, target, field, **options)['ok']
    assert child(chrome, session, "document.querySelector('#other-number').value === ''")
    assert child(chrome, session, "document.querySelector('[name=cardnumber]').value === ''")
    assert not chrome.broker.typer.events


def test_stripe_refuses_a_field_whose_token_changed_after_the_pin(chrome):
    selector = '#payment-numberInput'
    request, session = prepare(chrome, selector, merchant_path='/stripe', endpoint=STRIPE_CARD_FRAME)
    target = pin(chrome, 'cc-number', selector, **request)
    assert target['ok']
    child(chrome, session, f'document.querySelector({json.dumps(selector)}).autocomplete = "cc-csc"')
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert child(chrome, session, f'document.querySelector({json.dumps(selector)}).value === ""')


def test_stripe_translated_merchant_keeps_native_hit_tests(chrome):
    selector = '#payment-numberInput'
    request, session = prepare(chrome, selector, merchant_path='/stripe', endpoint=STRIPE_CARD_FRAME)
    evaluate(chrome, """document.body.style.translate = '12px 15px';
        document.querySelector('iframe').style.transform = 'translate(13px, 11px)'""")
    center = child(chrome, session, """(() => {
        const box = document.querySelector('#payment-numberInput').getBoundingClientRect();
        return {x: box.left + box.width / 2, y: box.top + box.height / 2};
    })()""")
    for unsafe_style in (
        "f.style.transform = 'rotate(10deg)'",
        "f.style.translate = '0px 0px 10px'",
        """const point = POINT, box = f.getBoundingClientRect();
        const x = box.left + f.clientLeft + point.x;
        const y = box.top + f.clientTop + point.y;
        const cover = document.createElement('div');
        cover.id = 'cover';
        cover.style.cssText = 'position:fixed;z-index:3;width:8px;height:8px;background:white';
        cover.style.left = (x - 4) + 'px';
        cover.style.top = (y - 4) + 'px';
        document.documentElement.append(cover);
        """.replace('POINT', json.dumps(center)),
    ):
        target = pin(chrome, 'cc-number', selector, **request)
        assert target['ok']
        evaluate(chrome, "{ const f=document.querySelector('iframe'); " + unsafe_style + " }")
        assert fill(chrome, target)['delivery'] == 'not-started'
        assert child(chrome, session, f'document.querySelector({json.dumps(selector)}).value === ""')
        evaluate(chrome, """document.querySelector('iframe').style.cssText =
            'width:550px;height:300px;transform:translate(13px, 11px)';
            document.getElementById('cover')?.remove()""")
    target = pin(chrome, 'cc-number', selector, **request)
    assert target['ok']
    assert fill(chrome, target) == dict(ok=True, filled='cc-number', card_delivery=DELIVERY)


CARD_ELEMENT = {'cc-number': 'input[name="cardnumber"]', 'cc-exp': 'input[name="exp-date"]',
                'cc-csc': 'input[name="cvc"]'}


def card_element(chrome, selector='input[name="cardnumber"]'):
    return prepare(chrome, selector, merchant_path='/stripe-card', endpoint=STRIPE_CARD_ELEMENT_FRAME)


def test_stripe_card_element_fills_each_exact_field_once(chrome):
    request, session = card_element(chrome)
    for field, expected, options in (
        ('cc-number', CARD['number'], {}),
        ('cc-exp', '09/31', {'format': 'MM/YY'}),
        ('cc-csc', CARD['csc'], {}),
    ):
        selector = CARD_ELEMENT[field]
        target = pin(chrome, field, selector, **request)
        assert target['ok']
        assert fill(chrome, target, field, **options) == {
            'ok': True, 'filled': field, 'card_delivery': DELIVERY,
        }
        # The synthetic frame groups digits and spaces the expiry, as Stripe does.
        value = child(chrome, session, f'document.querySelector({json.dumps(selector)}).value')
        assert value.replace(' ', '') == expected
        assert not fill(chrome, target, field, **options)['ok']  # Single use.
    assert child(chrome, session, """Array.from(document.querySelectorAll('[name=hidden],#payment-numberInput'))
        .every(e => e.value === '')""")
    assert not chrome.broker.typer.events


@pytest.mark.parametrize('field,selector,mutation', [
    ('cc-number', 'form > input:first-child', None),                       # Decoy without a card token.
    ('cc-number', 'form > input:first-child',                              # Hidden decoy with one.
     "Object.assign(document.querySelector('form > input:first-child'), {autocomplete: 'cc-number'}).style.opacity = '0'"),
    ('cc-exp', 'input[name="cardnumber"]', None),                         # Wrong field for the input.
    ('cc-name', 'input[name="cardnumber"]', None),
    ('cc-number', 'input[name="cardnumber"]',
     "document.querySelector('[name=cardnumber]').autocomplete = 'shipping cc-number'"),
    ('cc-number', 'input[name="cardnumber"]',
     "document.querySelector('form').append(Object.assign(document.createElement('input'), {name: 'cardnumber'}))"),
])
def test_stripe_card_element_refuses_decoys_and_other_inputs(chrome, field, selector, mutation):
    request, session = card_element(chrome)
    if mutation:
        child(chrome, session, mutation)
    assert not pin(chrome, field, selector, **request)['ok']
    assert not chrome.broker.card_targets.pins and empty(chrome, session)


@pytest.mark.parametrize('location', ['processor', 'merchant'])
def test_stripe_card_element_covered_input_refuses_pin_and_fill(chrome, location):
    request, session = card_element(chrome)
    target = pin(chrome, 'cc-number', CARD_ELEMENT['cc-number'], **request)
    assert target['ok']
    cover = """(() => { const c = document.createElement('div');
      c.style.cssText = 'position:fixed;inset:0;background:white;z-index:2147483647';
      document.body.append(c); })()"""
    if location == 'processor':
        child(chrome, session, cover)
    else:
        evaluate(chrome, cover)
    result = fill(chrome, target)
    assert not result['ok'] and result['delivery'] == 'not-started'
    # A fresh pin names the cause: the field in its own frame, or the frame's owner on the merchant page.
    reason = 'field-covered' if location == 'processor' else 'frame-owner'
    refused = pin(chrome, 'cc-number', CARD_ELEMENT['cc-number'], **request)
    assert not refused['ok'] and refused.get('reason') == reason, refused
    shape = capture(chrome, CARD_ELEMENT['cc-number'], **request)
    assert shape['ok'] and shape['reasons'] == [reason], shape
    if location == 'merchant':
        # A reason of the field itself does not hide the cover on the merchant page.
        child(chrome, session, "document.querySelector('input[name=\"cardnumber\"]').autocomplete = 'off'")
        shape = capture(chrome, CARD_ELEMENT['cc-number'], **request)
        assert shape['ok'] and shape['reasons'] == ['token-off', 'frame-owner'], shape
    assert empty(chrome, session) and not chrome.broker.typer.events


COVER = """(() => { const c = document.createElement('div');
  c.style.cssText = 'position:fixed;inset:0;background:white;z-index:2147483647';
  document.body.append(c); })()"""


@pytest.mark.parametrize('frame', ['processor', pytest.param('site', id='site-in-process')])
def test_a_page_shape_names_a_merchant_cover_beside_a_style_reason_of_the_field(chrome, frame):
    """A10 variant (0.69.0): a field with a style reason keeps its point for the merchant page's hit test."""
    if frame == 'processor':
        request, session = prepare(chrome)
        selector, run = '#number', lambda expression: child(chrome, session, expression)
    else:
        selector = HABANERO['cc-number']
        request, run, oopif = same_site_frame(chrome, CHECKOUT_URL, STRIPE_HABANERO_FRAME, selector)
        assert not oopif
    run(f"document.querySelector({json.dumps(selector)}).style.filter = 'blur(1px)'")
    shape = capture(chrome, selector, **request)
    assert shape['ok'] and shape['reasons'] == ['field-style'], shape
    evaluate(chrome, COVER)
    shape = capture(chrome, selector, **request)
    assert shape['ok'] and shape['reasons'] == ['field-style', 'frame-owner'], shape
    refused = pin(chrome, 'cc-number', selector, **request)
    assert not refused['ok'] and refused.get('reason') == 'field-style', refused
    assert not chrome.broker.card_targets.pins and not chrome.broker.typer.events


@pytest.mark.parametrize('mode', ['closed', 'open'])
def test_a_processor_field_drawn_through_a_closed_shadow_root_names_its_reason(chrome, mode):
    """A14 (0.69.0): only CDP sees the card frame's closed root, so the pin and the capture name it."""
    request, session = prepare(chrome)
    child(chrome, session, f"document.body.attachShadow({{mode:'{mode}'}}).innerHTML='<div><slot></slot></div>'")
    target = pin(chrome, **request)
    shape = capture(chrome, **request)
    if mode == 'open':
        assert target['ok'] and shape['ok'] and shape['reasons'] == [], (target, shape)
        return
    assert not target['ok'] and target.get('reason') == 'field-shadow', target
    assert shape['ok'] and shape['reasons'] == ['field-shadow'], shape
    assert not chrome.broker.card_targets.pins and empty(chrome, session)


def test_a_page_shape_that_the_merchant_check_finds_changed_keeps_no_shape(chrome, monkeypatch):
    # The merchant page can move (history.pushState) while the card frame stays loaded.
    request, _ = card_element(chrome)
    monkeypatch.setattr(page_shape, '_merchant_reason', lambda *_, **__: 'page-changed')
    shape = capture(chrome, CARD_ELEMENT['cc-number'], **request)
    assert shape['ok'] and shape['shape'] is None and shape['reasons'] == ['page-changed'], shape


# ----- the CLI ------------------------------------------------------------------
def card_cli(monkeypatch, frame_url, capabilities, *extra, route=None):
    calls = []
    def request(_socket, payload, **kwargs):
        calls.append(payload)
        return dict(ok=True, cards_supported=True, card_protocol=1, card_delivery=DELIVERY,
                    extension_protocol=1, **capabilities)
    monkeypatch.setattr(cli, 'request', request)
    code = cli.main(['pin-card-target', '--page-id', 'page', '--frame-id', 'frame', '--top-url', NETCUP,
        *(['--frame-url', frame_url] if frame_url else []), *(['--route', route] if route else []),
        '--selector', '#payment-numberInput', '--field', 'cc-number', *extra])
    return code, calls


@pytest.mark.parametrize('capabilities', [
    {}, {'card_frame_rule': 'merchant-site-or-processor-origin-v0'}, {'card_frame_rule': 1},
    {'card_processor_frames_protocol': 1, 'card_processors': ['adyen', 'computop', 'stripe']}])
def test_cli_refuses_a_broker_without_the_rule_for_another_origin(monkeypatch, capsys, capabilities):
    for frame_url in (STRIPE_HABANERO_FRAME, 'https://pay.customercontrolpanel.de/card'):
        code, calls = card_cli(monkeypatch, frame_url, capabilities)
        assert code == 1 and calls == [{'action': 'ping'}]
        out = json.loads(capsys.readouterr().out)
        assert out['ok'] is False and RULE in out['error'] and 'pin request not sent' in out['error']


def test_cli_sends_only_the_standard_keys_and_ignores_the_old_processor_flag(monkeypatch, capsys):
    rule = {'card_frame_rule': RULE}
    for frame_url, capabilities, extra in (
        (STRIPE_HABANERO_FRAME, rule, ()), (STRIPE_HABANERO_FRAME, rule, ('--processor', 'stripe')),
        (NETCUP + '#same-origin', {}, ()),  # The merchant's own origin needs no rule.
    ):
        _code, calls = card_cli(monkeypatch, frame_url, capabilities, *extra)
        assert len(calls) == 2 and calls[1]['frame_url'] == frame_url
        assert not any(key.startswith('processor') for key in calls[1])
    _code, calls = card_cli(monkeypatch, None, {}, route='extension')
    assert len(calls) == 2 and calls[1]['route'] == 'extension' and 'frame_url' not in calls[1]
    capsys.readouterr()


def test_cli_help_does_not_offer_the_retired_processor_flag(capsys):
    with pytest.raises(SystemExit):
        cli.main(['pin-card-target', '--help'])
    assert '--processor' not in capsys.readouterr().out


# ----- the fill extension's user-click popup -------------------------------------
def popup_probe(chrome, session, focus, before=None):
    """Run the built fill extension's content script in an isolated world of
    this document, focus one input and return the popup's probe (None refuses).
    The broker then checks the frame's origin chain (extension_route.card_route)."""
    frame = chrome.cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']['id']
    context = chrome.cdp.call('Page.createIsolatedWorld', {'frameId': frame, 'worldName': 'akdbx-content-test'},
                              session)['executionContextId']
    def run(expression):
        result = chrome.cdp.call('Runtime.evaluate', {'expression': expression, 'contextId': context,
                                                      'returnByValue': True}, session)
        assert 'exceptionDetails' not in result, result
        return result['result'].get('value')
    run(extension_host._content_script())
    if before:
        child(chrome, session, before)
    run(f'document.querySelector({json.dumps(focus)}).focus()')
    assert run(f'document.activeElement === document.querySelector({json.dumps(focus)})')
    return run('globalThis.__akdbxContent.probe()')


@pytest.mark.parametrize('page,endpoint,focus,roles', [
    ('/habanero', STRIPE_HABANERO_FRAME, '#payment-numberInput', ['cc-number', 'cc-exp', 'cc-csc', 'cc-name']),
    ('/stripe', STRIPE_CARD_FRAME, '#payment-numberInput', ['cc-number', 'cc-exp', 'cc-csc']),
    ('/stripe-card', STRIPE_CARD_ELEMENT_FRAME, 'input[name="cardnumber"]', ['cc-number', 'cc-exp', 'cc-csc']),
])
def test_popup_probe_finds_card_fields_by_their_tokens(chrome, page, endpoint, focus, roles):
    _request, session = prepare(chrome, focus, merchant_path=page, endpoint=endpoint)
    found = popup_probe(chrome, session, focus)
    assert found['kind'] == 'card' and found['roles'] == roles, found
    assert found['formats'] == {'cc-exp': 'MM/YY'}


@pytest.mark.parametrize('focus,before', [
    ('#payment-hiddenNumber', None),                                     # hidden field
    ('#payment-numberInput', "document.querySelector('#payment-numberInput').style.opacity = '0'"),
    ('#payment-numberInput', "document.querySelector('#payment-numberInput').autocomplete = 'cc-type'"),
])
def test_popup_probe_refuses_hidden_fields_and_other_details(chrome, focus, before):
    _request, session = habanero(chrome, focus)
    assert popup_probe(chrome, session, focus, before) is None
    assert empty(chrome, session)


@pytest.mark.parametrize('value', ['off', 'fake'])
def test_popup_probe_only_asks_which_detail_a_field_without_one_takes(chrome, value):
    """A value that names no detail is the same as off: the popup gets the choices for the user, and no field to fill."""
    focus = '#payment-numberInput'
    _request, session = habanero(chrome, focus)
    found = popup_probe(chrome, session, focus, f"document.querySelector('{focus}').autocomplete = '{value}'")
    assert set(found) == {'t', 'choose'}
    assert found['choose'] == ['cc-name', 'cc-number', 'cc-exp-month', 'cc-exp-year', 'cc-exp', 'cc-csc']
    assert empty(chrome, session)


# ----- Adyen secured fields (regression page) and the shared guards --------------
@pytest.mark.parametrize('field,selector,formatting,key',[
    ('cc-number','#number',None,'number'),('cc-csc','#csc',None,'csc'),
    ('cc-exp','#expiry','MM/YY',None)])
def test_attested_oopif_fills_retained_field_without_secret_receipts(chrome,field,selector,formatting,key,capsys):
    request,session=prepare(chrome,selector)
    target=pin(chrome,field,selector,**request)
    assert target['ok']
    result=fill(chrome,target,field,**({'format':formatting} if formatting else {}))
    assert result==dict(ok=True,filled=field,card_delivery=DELIVERY)
    expected=CARD[key] if key else '09/31'
    assert child(chrome,session,'document.querySelector('+json.dumps(selector)+').value')==expected
    assert child(chrome,session,"address.value === '' && password.value === ''")
    assert chrome.broker.typer.events==[]
    assert CARD['number'] not in json.dumps(result)+capsys.readouterr().out
    assert not fill(chrome,target,field)['ok']


@pytest.mark.parametrize('mutation',[
    "f.style.display='none'", "f.style.opacity='0'", "f.style.transform='translateX(1px) rotate(1deg)'",
    "f.remove()", "f.outerHTML=f.outerHTML",
    "f.insertAdjacentHTML('beforebegin','<div id=newParent></div>');newParent.append(f)",
    "f.insertAdjacentHTML('afterend','<div style=\"position:fixed;inset:0;background:white\"></div>')",
    "f.contentDocument.getElementById('processor').style.display='none'",
    "f.contentDocument.getElementById('processor').setAttribute('sandbox','allow-scripts')",
    "history.pushState({},'', '/other-merchant-route')"])
def test_merchant_ancestor_changes_refuse_before_secret_dispatch(chrome,mutation):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    evaluate(chrome,"const f=document.getElementById('merchant');"+mutation)
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='not-started'
    assert chrome.broker.typer.events==[]
    assert CARD['number'] not in str(result)


@pytest.mark.parametrize('owner',[
    "merchant.contentDocument.getElementById('processor')",'merchant','document.body'])
@pytest.mark.parametrize('effect',[
    'rotate:180deg','translate:1px 1px 1px','scale:-1','scale:1.01','rotate:1deg','transform:translateZ(9px)',
    'filter:opacity(0)','filter:blur(1px)','filter:blur(0px) opacity(0)','mix-blend-mode:screen',
    'mask-image:linear-gradient(transparent,transparent)','clip-path:inset(100%)',
    '-webkit-mask-box-image-source:linear-gradient(transparent,transparent)',
    'clip:rect(0px,0px,0px,0px)','offset-path:path("M 0 0 L 100 100")'])
def test_unsupported_owner_and_ancestor_effects_never_receive_card(chrome,owner,effect):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    evaluate(chrome,'('+owner+').style.cssText += '+json.dumps(';'+effect))
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='not-started' and 'page_text' not in result
    assert child(chrome,session,"number.value === ''")
    # A fresh pin names the property and the element that has it.
    refused=pin(chrome,**request)
    tag='body' if 'body' in owner else 'iframe'
    assert refused['reason']=='frame-owner' and reasons.valid_refusal(refused,'card fill'),refused
    assert refused['page_text'].startswith(effect.split(':')[0]+': ') and refused['page_text'].endswith(f' on <{tag}>'),refused
    assert json.dumps(refused['page_text']) in refused['error']
    assert not chrome.broker.card_targets.pins and chrome.broker.typer.events==[]


@pytest.mark.parametrize('owner',[
    "merchant.contentDocument.getElementById('processor')",'merchant','document.body'])
@pytest.mark.parametrize('effect',['translate:7px 5px','transform:translate(-3px,9px)'])
def test_a_moved_dialog_is_accepted_for_every_frame(chrome,owner,effect):
    """A 2D translation keeps the frame's axes; the hit tests use the moved rectangle."""
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    evaluate(chrome,'('+owner+').style.cssText += '+json.dumps(';'+effect))
    assert fill(chrome,target)==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']


@pytest.mark.parametrize('owner',[
    "merchant.contentDocument.getElementById('processor')",'merchant','document.body'])
@pytest.mark.parametrize('effect',[
    'backdrop-filter:blur(4px)','perspective:600px','scale:1','rotate:0deg','translate:calc(1% + 4px) 2px',
    'filter:blur(0px) brightness(1)','filter:drop-shadow(0 2px 8px rgba(0,0,0,.4))'])
def test_a_style_that_hides_and_moves_nothing_is_accepted_for_every_frame(chrome,owner,effect):
    request,session=prepare(chrome)
    evaluate(chrome,'('+owner+').style.cssText += '+json.dumps(';'+effect))
    target=pin(chrome,**request);assert target['ok'],target
    assert fill(chrome,target)==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']


FRAME="merchant.contentDocument.getElementById('processor')"


def test_a_frame_that_differs_from_its_page_by_the_rounding_of_one_pixel_fills(chrome):
    """On a scaled screen or a zoomed page, the browser rounds the box and its page on their own."""
    request,session=prepare(chrome)
    evaluate(chrome,f"document.documentElement.style.zoom='1.1';{FRAME}.scrollIntoView({{block:'center'}})")
    for step in range(40):
        height=evaluate(chrome,f"{FRAME}.style.height='{160+step*.3:.1f}px';{FRAME}.clientHeight")
        # The page gets its new size a moment after the box: wait for it, then for a last change.
        end=time.monotonic()+10
        while abs(child(chrome,session,'innerHeight')-height)>1:
            assert time.monotonic()<end
            time.sleep(.02)
        time.sleep(.25)
        if child(chrome,session,'innerHeight')!=height:
            break
    assert abs(child(chrome,session,'innerHeight')-height)==1
    target=pin(chrome,**request);assert target['ok'],target
    assert fill(chrome,target)==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']


def test_a_refused_frame_names_a_size_that_does_not_fit_and_what_covers_it(chrome,monkeypatch):
    request,session=prepare(chrome)
    width,height=evaluate(chrome,f"[{FRAME}.clientWidth,{FRAME}.clientHeight]")
    shown=card_processor._shown_above
    with monkeypatch.context() as patch:  # No accepted style gives the two different sizes.
        patch.setattr(card_processor,'_shown_above',lambda cdp,state,point,frame:
                      shown(cdp,state,dict(point,width=point['width']+2),frame))
        refused=pin(chrome,**request)
    assert refused['reason']=='frame-owner',refused
    assert refused['page_text']==f'its box is {width}x{height} and its page {width+2}x{height}'
    evaluate(chrome,"document.body.insertAdjacentHTML('beforeend',"
             "'<my-cover style=\"position:fixed;inset:0;background:white\"></my-cover>')")
    refused=pin(chrome,**request)
    assert refused['reason']=='frame-owner' and refused['page_text']=='covered by <my-cover>',refused
    assert reasons.valid_refusal(refused,'card fill') and empty(chrome,session)


@pytest.mark.parametrize('location',['top','merchant','processor'])
def test_opaque_click_through_covers_do_not_refuse_pin_or_fill(chrome,location):
    """A pointer-events:none cover takes no clicks and cannot keep the value from the page (0.61.4)."""
    request,session=prepare(chrome)
    expression='''(()=>{
      const d=DOCUMENT, cover=d.createElement('div');
      cover.style.cssText='position:fixed;inset:0;background:magenta;z-index:2147483647;pointer-events:none';
      d.body.append(cover);
    })()'''
    if location=='processor':
        child(chrome,session,expression.replace('DOCUMENT','document'))
    else:
        evaluate(chrome,expression.replace('DOCUMENT','merchant.contentDocument' if location=='merchant' else 'document'))
    target=pin(chrome,**request);assert target['ok']
    assert fill(chrome,target)==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']


@pytest.mark.parametrize('location',['top','merchant','processor'])
def test_opaque_covers_that_take_clicks_refuse_pin_and_fill(chrome,location):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    expression='''(()=>{
      const d=DOCUMENT, cover=d.createElement('div');
      cover.style.cssText='position:fixed;inset:0;background:magenta;z-index:2147483647';
      d.body.append(cover);
    })()'''
    if location=='processor':
        child(chrome,session,expression.replace('DOCUMENT','document'))
    else:
        evaluate(chrome,expression.replace('DOCUMENT','merchant.contentDocument' if location=='merchant' else 'document'))
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='not-started'
    assert child(chrome,session,"number.value === ''")
    assert not pin(chrome,**request)['ok']
    assert not chrome.broker.card_targets.pins and chrome.broker.typer.events==[]


@pytest.mark.parametrize('location',['number','document.body'])
def test_mask_box_on_processor_input_or_ancestor_never_receives_card(chrome,location):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    child(chrome,session,location+".style.setProperty('-webkit-mask-box-image-source','linear-gradient(transparent,transparent)')")
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='not-started'
    assert child(chrome,session,"number.value === ''")
    assert not pin(chrome,**request)['ok']


def apply_hidden_blend(chrome, session, location):
    expression='''(()=>{
      const e=ELEMENT;
      e.parentElement.style.background='black';
      e.style.mixBlendMode='multiply';
      return e.ownerDocument.defaultView.getComputedStyle(e).mixBlendMode;
    })()'''
    if location in ('number','document.body'):
        result=child(chrome,session,expression.replace('ELEMENT',location))
    else:
        result=evaluate(chrome,expression.replace('ELEMENT',location))
    assert result=='multiply'


@pytest.mark.parametrize('location',[
    'number','document.body',"merchant.contentDocument.getElementById('processor')",
    'merchant','merchant.parentElement'])
@pytest.mark.parametrize('after_dispatch',[False,True])
def test_blended_processor_inputs_owners_and_ancestors_never_report_success(chrome,monkeypatch,location,after_dispatch):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    if after_dispatch:
        transport=chrome.broker.card_targets.pins[target['target']]['cdp']
        original=transport.call
        def change_after_dispatch(method,params=None,session=None):
            result=original(method,params,session)
            if method=='Runtime.callFunctionOn' and 'this.fill(value' in params.get('functionDeclaration',''):
                apply_hidden_blend(chrome,child_session,location)
            return result
        child_session=session
        monkeypatch.setattr(transport,'call',change_after_dispatch)
    else:
        apply_hidden_blend(chrome,session,location)
        assert not pin(chrome,**request)['ok']
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']==('uncertain' if after_dispatch else 'not-started')
    assert child(chrome,session,'number.value')==(CARD['number'] if after_dispatch else '')
    assert CARD['number'] not in str(result) and chrome.broker.typer.events==[]
    assert not fill(chrome,target)['ok']
    assert not chrome.broker.card_targets.pins


def test_cover_after_write_is_uncertain(chrome):
    request,session=prepare(chrome)
    child(chrome,session,"""number.addEventListener('input',()=>{
      const cover=document.createElement('div');
      cover.style.cssText='position:fixed;inset:0;background:magenta;z-index:2147483647';
      document.body.append(cover);
    })""")
    target=pin(chrome,**request);assert target['ok']
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='uncertain'
    assert child(chrome,session,'number.value')==CARD['number']
    assert CARD['number'] not in str(result) and not fill(chrome,target)['ok']


def test_native_owner_hit_uses_scrolled_top_document_coordinates(chrome):
    request,session=prepare(chrome)
    evaluate(chrome,"document.body.style.minHeight='3000px';merchant.style.marginTop='400px';scrollTo(0,300)")
    assert evaluate(chrome,'scrollY')==300
    target=pin(chrome,**request);assert target['ok']
    assert fill(chrome,target)==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']


def test_covered_rotated_processor_cannot_fool_axis_aligned_hit_test(chrome):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    point=child(chrome,session,"(()=>{const r=number.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2,w:r.width,h:r.height};})()")
    geometry=evaluate(chrome,'''(()=>{
      const d=merchant.contentDocument, f=d.getElementById('processor');
      f.style.rotate='180deg';
      const r=f.getBoundingClientRect(), p=POINT;
      const actual={x:r.right-(f.clientLeft+p.x)*r.width/f.offsetWidth,
                    y:r.bottom-(f.clientTop+p.y)*r.height/f.offsetHeight};
      const guard={x:r.left+(f.clientLeft+p.x)*r.width/f.offsetWidth,
                   y:r.top+(f.clientTop+p.y)*r.height/f.offsetHeight};
      const cover=d.createElement('div');
      cover.style.cssText=`position:fixed;left:${actual.x-p.w/2-2}px;top:${actual.y-p.h/2-2}px;width:${p.w+4}px;height:${p.h+4}px;background:white;z-index:9999`;
      d.body.append(cover);
      return {actualCovered:d.elementFromPoint(actual.x,actual.y)===cover,
              wrongPointHitsFrame:d.elementFromPoint(guard.x,guard.y)===f};
    })()'''.replace('POINT',json.dumps(point)))
    assert geometry==dict(actualCovered=True,wrongPointHitsFrame=True)
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='not-started'
    assert child(chrome,session,"number.value === ''")


def test_slow_verification_does_not_consume_fresh_fill_deadline(chrome,monkeypatch):
    from akdbx import card_processor
    request,session=prepare(chrome)
    original=card_processor.check
    checks=0
    def slow_first_check(*args,**kwargs):
        nonlocal checks
        checks+=1
        if checks==1:time.sleep(4.2)
        return original(*args,**kwargs)
    monkeypatch.setattr(card_processor,'check',slow_first_check)
    target=pin(chrome,**request);assert target['ok']
    start=time.monotonic()
    result=fill(chrome,target)
    assert time.monotonic()-start<4
    assert result==dict(ok=True,filled='cc-number',card_delivery=DELIVERY)
    assert child(chrome,session,'number.value')==CARD['number']
    assert not fill(chrome,target)['ok']


def test_verification_cannot_issue_an_already_expired_pin(chrome,monkeypatch):
    from akdbx import card_processor
    request,session=prepare(chrome)
    now=[0]
    chrome.broker.card_targets.clock=lambda:now[0]
    original=card_processor.check
    def expired_check(*args,**kwargs):
        now[0]=31
        return original(*args,**kwargs)
    monkeypatch.setattr(card_processor,'check',expired_check)
    assert not pin(chrome,**request)['ok']
    assert not chrome.broker.card_targets.pins
    assert child(chrome,session,"number.value === ''")


@pytest.mark.parametrize('mutation',[
    "number.outerHTML='<input id=number autocomplete=cc-number>'", "number.disabled=true",
    "number.autocomplete='street-address'", "number.style.display='none'",
    "history.pushState({},'', '/changed-processor-route')"])
def test_processor_document_and_field_changes_refuse_without_writing(chrome,mutation):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    child(chrome,session,mutation)
    assert not fill(chrome,target)['ok']
    assert child(chrome,session,"Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


def test_other_tab_and_changed_frame_or_top_urls_are_refused(chrome):
    request,_=prepare(chrome)
    other=chrome.cdp.call('Target.createTarget',{'url':'about:blank','background':True})['targetId']
    try:
        assert not pin(chrome,**dict(request,page_id=other))['ok']
        assert not pin(chrome,**dict(request,frame_url=URL+'?changed'))['ok']
        assert not pin(chrome,**dict(request,top_url=request['top_url'].replace('#card-checkout','#other')))['ok']
    finally:
        chrome.cdp.call('Target.closeTarget',{'targetId':other})


@pytest.mark.parametrize('field,selector,expression',[
    ('cc-number','#number',"number.addEventListener('input',()=>{number.value=number.value.replace(/(....)(?=.)/g,'$1 ');})"),
    ('cc-exp','#expiry',"expiry.addEventListener('input',()=>{expiry.value=expiry.value.replace('/',' / ');})")])
def test_processor_whitespace_formatting_keeps_receipts_secret_free(chrome,field,selector,expression):
    request,session=prepare(chrome,selector)
    child(chrome,session,expression)
    target=pin(chrome,field,selector,**request);assert target['ok']
    result=fill(chrome,target,field,**({'format':'MM/YY'} if field=='cc-exp' else {}))
    assert result==dict(ok=True,filled=field,card_delivery=DELIVERY)
    assert CARD['number'] not in str(result)


def test_processor_rejection_is_uncertain_and_never_retried(chrome):
    request,session=prepare(chrome)
    child(chrome,session,"number.addEventListener('input',()=>{number.value='';})")
    target=pin(chrome,**request);assert target['ok']
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='uncertain'
    assert not fill(chrome,target)['ok']


def test_merchant_change_after_dispatch_is_uncertain_and_pin_is_consumed(chrome,monkeypatch):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    transport=chrome.broker.card_targets.pins[target['target']]['cdp']
    original=transport.call
    def change_after_dispatch(method,params=None,session=None):
        result=original(method,params,session)
        if method=='Runtime.callFunctionOn' and 'this.fill(value' in params.get('functionDeclaration',''):
            evaluate(chrome,"history.pushState({},'', '/merchant-changed-after-dispatch')")
        return result
    monkeypatch.setattr(transport,'call',change_after_dispatch)
    result=fill(chrome,target)
    assert not result['ok'] and result['delivery']=='uncertain'
    assert child(chrome,session,'number.value')==CARD['number']
    assert CARD['number'] not in str(result)
    assert not fill(chrome,target)['ok']


def test_processor_deadline_and_tab_visibility_still_gate_dispatch(chrome):
    request,session=prepare(chrome)
    target=pin(chrome,**request);assert target['ok']
    result=fill(chrome,target,start_deadline=chrome.broker.clock()-1)
    assert not result['ok'] and result['delivery']=='not-started'
    assert child(chrome,session,"number.value === ''")
    target=pin(chrome,**request);assert target['ok']
    other=chrome.cdp.call('Target.createTarget',{'url':'about:blank'})['targetId']
    try:
        assert not fill(chrome,target)['ok']
        assert child(chrome,session,"number.value === ''")
    finally:
        chrome.cdp.call('Target.closeTarget',{'targetId':other})


@pytest.mark.parametrize('frame,expected',[
    ({'url':'https://merchant.test/'},'https://merchant.test/'),
    ({'url':'https://merchant.test/','urlFragment':'#/checkout'},'https://merchant.test/#/checkout'),
    ({'url':'https://merchant.test/#/checkout','urlFragment':'#/checkout'},'https://merchant.test/#/checkout')])
def test_browser_hash_routes_preserve_the_exact_document_url(frame,expected):
    assert document_url(frame)==expected


@pytest.mark.parametrize('frame',[
    {'url':'https://merchant.test/','urlFragment':'not-a-fragment'},
    {'url':'https://merchant.test/#/other','urlFragment':'#/checkout'}])
def test_conflicting_browser_fragments_are_not_silently_ignored(frame):
    with pytest.raises(ValueError):document_url(frame)


@pytest.mark.parametrize('mode,style,fills', [('open', 'opacity:0', False), ('closed', 'opacity:0', False),
                                              ('closed', '', False), ('open', '', True)])
def test_a_processor_frame_slotted_into_a_shadow_root_is_checked_on_the_merchant_page(chrome, mode, style, fills):
    """Issue #69 for processor frames: the merchant's iframe owner is drawn through the root's wrapper."""
    request, session = prepare(chrome, '#payment-numberInput', merchant_path='/stripe', endpoint=STRIPE_CARD_FRAME)
    evaluate(chrome, f"document.body.attachShadow({{mode:'{mode}'}}).innerHTML="
                     f"'<div style=\"{style}\"><slot></slot></div>'")
    target = None
    for _ in range(6):  # The processor frame lays out again after the body is slotted.
        time.sleep(.25)
        target = pin(chrome, 'cc-number', '#payment-numberInput', **request)
        if target['ok'] or not fills:
            break
    assert target['ok'] is fills
    if fills:
        assert fill(chrome, target, 'cc-number')['ok']
        assert child(chrome, session, "document.querySelector('#payment-numberInput').value") == CARD['number']
    else:
        assert child(chrome, session, "document.querySelector('#payment-numberInput').value") == ''


def test_long_hosted_address_and_card_bind_the_complete_url(chrome, tmp_path):
    import hashlib
    from argparse import Namespace
    from akdbx import page_url
    url = 'https://js.stripe.com/hosted-fields#' + 'x' * 165000
    path = tmp_path / 'url'
    path.write_text(url)
    path.chmod(0o600)
    args = Namespace(command='pin-identity-target', frame_url_file=path)
    assert page_url.resolve(args) is None
    request, session = prepare(chrome, '#zip', merchant_path='/hosted-checkout', endpoint=url)
    child(chrome, session, "document.querySelector('#zip').focus()")
    request.update(frame_url=args.frame_url, frame_url_sha256=args.frame_url_sha256)
    assert args.frame_url == 'https://js.stripe.com'
    assert args.frame_url_sha256 == hashlib.sha256(url.encode()).hexdigest()
    address = dict(request, selector='#zip', field='postal-code', address_processor=True)
    manager = chrome.broker.identity_targets
    payload = dict(address, action='pin-identity-target', identity_protocol=1, page_id=chrome.page)
    assert not chrome.broker.dispatch({k: v for k, v in payload.items() if k != 'address_processor'})['ok']
    wrong = hashlib.sha256((url[:-1] + 'y').encode()).hexdigest()
    assert not chrome.broker.dispatch(dict(payload, frame_url_sha256=wrong))['ok']
    shape = capture(chrome, kind='identity', **address)
    assert shape['ok'] and not shape['reasons'], shape
    assert 'xxxx' not in json.dumps(shape)
    target = chrome.broker.dispatch(payload)
    assert target['ok'], target
    saved = manager.consume(target['target'])
    assert manager.fill(saved, 'AB12 3CD', 'postal-code', lambda: True)['ok']
    assert child(chrome, session, 'document.querySelector("#zip").value') == 'AB12 3CD'
    target = pin(chrome, **request)
    assert target['ok'], target
    child(chrome, session, 'location.hash = "changed"')
    assert not fill(chrome, target)['ok']
    assert child(chrome, session, 'document.querySelector("#number").value') == ''
