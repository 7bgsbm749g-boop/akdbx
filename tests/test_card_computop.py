"""Computop-shaped OOPIFs on isolated TLS sites; public synthetic cards only.

Computop's hosted card page is a listed processor origin, loaded by a POST form
into a blank named iframe. Its inputs say autocomplete=off and carry no card
token, so each pin names the field's purpose and allows that `off` hint.
"""
import json
import time

import pytest

from akdbx import cli
from akdbx.browser_card import BrowserCards, CardTargetError, DELIVERY
from akdbx.card_processor import RULE, frame_kind
from test_card_chromium import capture, chrome, evaluate, pin, fill
from test_card_processor import child
from test_cards import CARD
from test_target import isolated_x11

URL = 'https://www.computop-paygate.com/payssl.aspx'
FIELDS = {'cc-name': '#creditCardHolder', 'cc-number': '#_KKnr', 'cc-exp': '#expiry_date', 'cc-csc': '#cccvc'}


def prepare(chrome):
    url = chrome.url.replace('/payment', '/computop') + '#checkout'
    chrome.cdp.call('Page.navigate', {'url': url}, chrome.session)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        frames = [t for t in chrome.cdp.call('Target.getTargets')['targetInfos']
                  if t['type'] == 'iframe' and t['url'] == URL and t.get('parentId') == chrome.page]
        if len(frames) == 1:
            frame = frames[0]
            session = chrome.cdp.call('Target.attachToTarget',
                {'targetId': frame['targetId'], 'flatten': True})['sessionId']
            if child(chrome, session, "!!document.querySelector('#cccvc')"):
                return dict(top_url=url, frame_url=URL, frame_id=frame['targetId']), session
        time.sleep(.05)
    pytest.fail('isolated Computop frame did not load')


def attested(chrome, field, selector, request, **changes):
    """A pin that names the field's purpose and allows its autocomplete=off hint."""
    return pin(chrome, field, selector, **{**request, 'field_purpose': field, 'allow_autocomplete_off': True, **changes})


def untouched(chrome, session):
    return child(chrome, session, "Array.from(document.querySelectorAll('input')).every(e=>e.value==='')")


@pytest.mark.parametrize('field,selector,formatting,expected', [
    ('cc-name', '#creditCardHolder', None, CARD['name']),
    ('cc-number', '#_KKnr', None, CARD['number']),
    ('cc-exp', '#expiry_date', 'MM/YY', '09/31'),
    ('cc-csc', '#cccvc', None, CARD['csc']),
])
def test_computop_fills_only_the_attested_field(chrome, field, selector, formatting, expected, capsys):
    request, session = prepare(chrome)
    target = attested(chrome, field, selector, request)
    assert target['ok']
    result = fill(chrome, target, field, **({'format': formatting} if formatting else {}))
    assert result == dict(ok=True, filled=field, card_delivery=DELIVERY)
    assert child(chrome, session, 'document.querySelector(' + json.dumps(selector) + ').value') == expected
    assert child(chrome, session, 'unrelated.value') == ''
    assert chrome.broker.typer.events == []
    assert CARD['number'] not in str(result) + capsys.readouterr().out
    assert not fill(chrome, target, field)['ok']


def test_computop_needs_the_purpose_and_its_off_flag(chrome):
    request, session = prepare(chrome)
    assert frame_kind(request['top_url'], request['frame_url']) == 'processor'
    assert not pin(chrome, 'cc-number', '#_KKnr', **request)['ok']
    assert not pin(chrome, 'cc-number', '#_KKnr', **dict(request, field_purpose='cc-number'))['ok']
    assert not attested(chrome, 'cc-number', '#_KKnr', request, field_purpose='cc-csc')['ok']
    assert not pin(chrome, 'cc-number', '#_KKnr', **dict(request, allow_autocomplete_off=True))['ok']
    assert untouched(chrome, session) and not chrome.broker.card_targets.pins


@pytest.mark.parametrize('value', ['off off', 'nope'])
def test_a_value_that_names_no_detail_needs_the_same_flags_as_off(chrome, value):
    request, session = prepare(chrome)
    pinned = attested(chrome, 'cc-number', '#_KKnr', request)
    child(chrome, session, f"_KKnr.autocomplete='{value}'")
    assert not fill(chrome, pinned)['ok']  # The value changed after the pin.
    refused = pin(chrome, 'cc-number', '#_KKnr', **dict(request, field_purpose='cc-number'))
    assert refused['reason'] == 'token-off' and refused['page_text'] == 'autocomplete=' + value
    assert untouched(chrome, session)
    assert fill(chrome, attested(chrome, 'cc-number', '#_KKnr', request))['ok']
    assert child(chrome, session, '_KKnr.value') == CARD['number']


@pytest.mark.parametrize('mutation', [
    "_KKnr.id='other'", "_KKnr.type='email'", "_KKnr.autocomplete='off cc-csc'",
    "_KKnr.autocomplete='cc-csc'", "_KKnr.autocomplete='shipping cc-number'", "_KKnr.readOnly=true",
    "_KKnr.disabled=true", "_KKnr.style.filter='opacity(0)'", "_KKnr.style.opacity='0'",
    "_KKnr.insertAdjacentHTML('afterend','<input id=_KKnr name=_KKnr autocomplete=off>')",
])
@pytest.mark.parametrize('after_pin', [False, True])
def test_changed_or_unrecognised_computop_field_is_not_filled(chrome, mutation, after_pin):
    request, session = prepare(chrome)
    target = attested(chrome, 'cc-number', '#_KKnr', request) if after_pin else None
    if target:
        assert target['ok']
    child(chrome, session, mutation)
    if target:
        result = fill(chrome, target)
        assert not result['ok'] and result['delivery'] == 'not-started'
    else:
        assert not attested(chrome, 'cc-number', '#_KKnr', request)['ok']
    assert untouched(chrome, session)


@pytest.mark.parametrize('after_pin', [False, True])
def test_computop_replacement_requires_a_fresh_pin(chrome, after_pin):
    request, session = prepare(chrome)
    target = attested(chrome, 'cc-number', '#_KKnr', request) if after_pin else None
    if target:
        assert target['ok']
    child(chrome, session, "window.originalNumber=_KKnr;_KKnr.replaceWith(_KKnr.cloneNode())")
    if after_pin:
        result = fill(chrome, target)
        assert not result['ok'] and result['delivery'] == 'not-started'
        assert child(chrome, session, '_KKnr.value') == ''
    else:
        # A fresh pin captures the current legitimate input, not its history.
        target = attested(chrome, 'cc-number', '#_KKnr', request)
        assert target['ok']
        assert fill(chrome, target) == dict(ok=True, filled='cc-number', card_delivery=DELIVERY)
        assert child(chrome, session, '_KKnr.value') == CARD['number']
    assert child(chrome, session, 'originalNumber.value') == ''


@pytest.mark.parametrize('location', ['top', 'merchant', 'processor'])
def test_computop_opaque_covers_that_take_clicks_refuse(chrome, location):
    request, session = prepare(chrome)
    target = attested(chrome, 'cc-number', '#_KKnr', request)
    assert target['ok']
    cover = "const c=document.createElement('div');c.style='position:fixed;inset:0;background:black;z-index:999999';document.body.append(c)"
    if location == 'processor':
        child(chrome, session, cover)
    elif location == 'top':
        evaluate(chrome, cover)
    else:
        evaluate(chrome, "const d=merchant.contentDocument,c=d.createElement('div');c.style='position:fixed;inset:0;background:black;z-index:999999';d.body.append(c)")
    result = fill(chrome, target)
    assert not result['ok'] and result['delivery'] == 'not-started'
    assert child(chrome, session, '_KKnr.value') == ''


@pytest.mark.parametrize('mutation', [
    "_KKnr.autocomplete='cc-csc'", "_KKnr.id='changed'", "document.body.style.mixBlendMode='multiply'",
])
def test_computop_post_dispatch_changes_are_uncertain(chrome, mutation):
    request, session = prepare(chrome)
    child(chrome, session, "_KKnr.addEventListener('input',()=>{" + mutation + "})")
    target = attested(chrome, 'cc-number', '#_KKnr', request)
    assert target['ok']
    result = fill(chrome, target)
    assert not result['ok'] and result['delivery'] == 'uncertain'
    assert CARD['number'] not in str(result)
    assert not fill(chrome, target)['ok']


@pytest.mark.parametrize('mutation', [
    "p.remove()", "p.method='get'", "p.target='other'", "p.action='https://evil.test/pay'",
    "p.after(p.cloneNode())", "f.name='other'", "f.src='about:blank'",
])
@pytest.mark.parametrize('after_pin', [False, True])
def test_computop_blank_iframe_requires_retained_unique_post_form(chrome, mutation, after_pin):
    request, session = prepare(chrome)
    target = attested(chrome, 'cc-number', '#_KKnr', request) if after_pin else None
    if target:
        assert target['ok']
    evaluate(chrome, "const d=merchant.contentDocument,p=d.getElementById('processorPost'),f=d.getElementById('processor');" + mutation)
    if target:
        result = fill(chrome, target)
        assert not result['ok'] and result['delivery'] == 'not-started'
    else:
        assert not attested(chrome, 'cc-number', '#_KKnr', request)['ok']


def test_computop_post_form_change_during_dispatch_is_uncertain(chrome, monkeypatch):
    request, session = prepare(chrome)
    target = attested(chrome, 'cc-number', '#_KKnr', request)
    assert target['ok']
    transport = chrome.broker.card_targets.pins[target['target']]['cdp']
    original = transport.call
    def change_form(method, params=None, session=None):
        result = original(method, params, session)
        if method == 'Runtime.callFunctionOn' and 'this.fill(value' in params.get('functionDeclaration', ''):
            evaluate(chrome, "merchant.contentDocument.getElementById('processorPost').remove()")
        return result
    monkeypatch.setattr(transport, 'call', change_form)
    result = fill(chrome, target)
    assert not result['ok'] and result['delivery'] == 'uncertain'
    assert child(chrome, session, '_KKnr.value') == CARD['number']
    assert not fill(chrome, target)['ok']


@pytest.mark.parametrize('url', [
    URL.replace('https:', 'http:'), URL.replace('www.', ''),
    URL.replace('.com/', '.com.evil.test/'), URL.replace('www.', 'test.'),
    URL.replace('https://', 'https://user@'), URL.replace('.com/', '.com:444/'),
])
def test_computop_is_listed_by_its_exact_origin_only(url):
    assert frame_kind('https://merchant.test/pay', URL + '?any=page') == 'processor'
    assert frame_kind('https://merchant.test/pay', url) is None
    calls = []
    cards = BrowserCards('/synthetic/profile', connector=lambda _: calls.append(True))
    with pytest.raises(CardTargetError):
        cards.pin(dict(action='pin-card-target', card_protocol=1, page_id='page', frame_id='frame',
                       top_url='https://merchant.test/pay', frame_url=url, selector='#_KKnr', field='cc-number',
                       field_purpose='cc-number', allow_autocomplete_off=True))
    assert not calls


def test_computop_cli_requires_the_rule(monkeypatch, capsys):
    calls = []
    def request(_socket, payload, **kwargs):
        calls.append(payload)
        return dict(ok=True, cards_supported=True, card_protocol=1, card_delivery=DELIVERY, card_field_purpose_protocol=1,
                    card_processor_frames_protocol=1, card_processors=['adyen', 'computop', 'stripe'])
    monkeypatch.setattr(cli, 'request', request)
    assert cli.main(['pin-card-target', '--page-id', 'page', '--frame-id', 'frame',
        '--top-url', 'https://merchant.test/pay', '--frame-url', URL, '--selector', '#_KKnr',
        '--field', 'cc-number', '--field-purpose', 'cc-number', '--allow-autocomplete-off']) == 1
    assert calls == [{'action': 'ping'}]
    assert RULE in capsys.readouterr().out


def test_a_page_shape_reads_the_out_of_process_processor_frame_while_locked(chrome):
    """capture-page-shape reaches the frame the pin reaches, gives the pin's reasons and prints origins."""
    request, session = prepare(chrome)
    chrome.broker.lock()
    shape = capture(chrome, '#_KKnr', **request)
    assert shape['ok'] and shape['reasons'] == ['token-off'], shape
    assert shape['shape']['target']['attributes']['id'] == '_KKnr'
    assert shape['frame_origin'] == 'https://www.computop-paygate.com'
    assert '/computop' not in json.dumps(shape) and 'payssl' not in json.dumps(shape)
    assert capture(chrome, '#_KKnr', **request, field_purpose='cc-number')['reasons'] == ['token-off']
    # With the pin's own opt-in, the shape has no reason, as the attested pin succeeds.
    assert capture(chrome, '#_KKnr', **request, field_purpose='cc-number', allow_autocomplete_off=True)['reasons'] == []
    assert chrome.broker.locked and untouched(chrome, session)
