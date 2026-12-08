"""Amazon's own card form in a real Chrome, with synthetic pages and a public test card.

The storefront `www.amazon.<domain>` and its card frame `apx-security.amazon.<domain>` are one site, so
the one card frame rule takes the frame as the merchant's own site, with no Amazon-specific code. Chrome
normally draws it in the merchant's own process; with origin isolation it is an OOPIF. Both shapes fill.
The name on card says autocomplete="name", so its pin names the purpose `cc-name`.
"""
import json
import re
import time

import pytest

from akdbx import cli
from akdbx.browser_card import DELIVERY
from akdbx.browser_card import BrowserCards, CardTargetError
from akdbx.card_processor import RULE, document_url, frame_kind
from card_form_fixtures import (AMAZON_FIELD_SELECTORS as SELECTORS, AMAZON_FRAME_PATH, AMAZON_FRAME_QUERY,
                                AMAZON_POST_PATH, AMAZON_POST_QUERY,
                                AMAZON_TOP_PATH, AMAZON_TOP_QUERY)
from test_card_chromium import chrome, evaluate, fill, pin
from test_cards import CARD
from test_target import isolated_x11

TOP = 'https://www.amazon.co.uk' + AMAZON_TOP_PATH + AMAZON_TOP_QUERY
FRAME = 'https://apx-security.amazon.co.uk' + AMAZON_FRAME_PATH + AMAZON_FRAME_QUERY
# The live checkout's shape: a form POSTed into a named iframe with no src.
POSTED = TOP + '&owner=post'
POST_FRAME = 'https://apx-security.amazon.co.uk' + AMAZON_POST_PATH + AMAZON_POST_QUERY
EXPECTED = {'cc-number': '4111 1111 1111 1111', 'cc-exp': '09/31', 'cc-csc': CARD['csc'], 'cc-name': CARD['name']}
OPTIONS = {'cc-exp': {'format': 'MM/YY'}}


class Frame:
    """Reads and changes the synthetic card frame's DOM (an isolated world when in-process)."""

    def __init__(self, chrome, frame_id, in_process):
        self.chrome, self.in_process = chrome, in_process
        if in_process:
            self.session = chrome.session
            self.context = chrome.cdp.call('Page.createIsolatedWorld', {'frameId': frame_id,
                                           'worldName': 'synthetic-test'}, chrome.session)['executionContextId']
        else:
            self.session = chrome.cdp.call('Target.attachToTarget', {'targetId': frame_id, 'flatten': True})['sessionId']
            self.context = None

    def __call__(self, expression):
        params = {'expression': expression, 'returnByValue': True}
        if self.context is not None:
            params['contextId'] = self.context
        result = self.chrome.cdp.call('Runtime.evaluate', params, self.session)
        assert 'exceptionDetails' not in result, result
        return result['result'].get('value')

    def values(self):
        return self("Array.from(document.querySelectorAll('input'), e => e.value)")


def card_frame(url):
    return url.startswith(('https://apx-', 'https://login.'))


def amazon(chrome, top=TOP, *, in_process=True):
    """Open the synthetic checkout; return the pin request and the card frame.

    ``in_process``: whether Chrome must draw the card frame in the tab's process (None: either).
    """
    chrome.cdp.call('Page.navigate', {'url': top}, chrome.session)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
        if document_url(tree['frame']) == top:
            local, pending = [], [tree]
            while pending:
                node = pending.pop()
                local += [c['frame'] for c in node.get('childFrames', []) if card_frame(c['frame']['url'])]
                pending += node.get('childFrames', [])
            remote = [t for t in chrome.cdp.call('Target.getTargets')['targetInfos']
                      if t['type'] == 'iframe' and card_frame(t['url'])]
            if local or remote:
                if in_process is not None:
                    assert bool(local) == in_process and bool(remote) != in_process, (local, remote)
                frame_id = local[0]['id'] if local else remote[0]['targetId']
                url = document_url(local[0]) if local else remote[0]['url']
                frame = Frame(chrome, frame_id, bool(local))
                if frame("document.readyState === 'complete' && document.querySelectorAll('input').length === 4"):
                    return dict(top_url=top, frame_url=url, frame_id=frame_id), frame
        time.sleep(.05)
    pytest.fail('synthetic Amazon card frame did not load')


def pin_amazon(chrome, request, field, selector=None):
    # The name field's token is the generic `name`: the agent names its purpose.
    purpose = {'field_purpose': 'cc-name'} if field == 'cc-name' else {}
    return pin(chrome, field, selector or SELECTORS[field], **request, **purpose)


def fills_every_field(chrome, request, frame):
    for field in ('cc-number', 'cc-exp', 'cc-csc', 'cc-name'):
        target = pin_amazon(chrome, request, field)
        assert target == dict(ok=True, target=target['target'], expires_in=30, field=field, card_delivery=DELIVERY)
        receipt = fill(chrome, target, field, **OPTIONS.get(field, {}))
        assert receipt == dict(ok=True, filled=field, card_delivery=DELIVERY)
        assert not fill(chrome, target, field, **OPTIONS.get(field, {}))['ok']   # Single use.
        # The target is a random 64-hex token: it may contain a short test value such as CSC 123 by chance.
        assert re.fullmatch('[0-9a-f]{64}', target['target'])
        shown = json.dumps(dict(target, target=None)) + json.dumps(receipt)
        for secret in (CARD['number'], CARD['name'], CARD['csc']):
            assert secret not in shown
    assert frame.values() == [EXPECTED[f] for f in ('cc-number', 'cc-exp', 'cc-csc', 'cc-name')]
    assert frame("document.body.dataset.submitted === undefined")   # Never submits.
    assert not chrome.broker.typer.events


def test_the_card_frame_is_the_merchant_site_and_the_name_needs_its_purpose(chrome):
    request, frame = amazon(chrome)
    assert frame_kind(request['top_url'], request['frame_url']) == 'site'
    # Without the purpose, the generic `name` token is not a card field.
    assert pin(chrome, 'cc-name', SELECTORS['cc-name'], **request)['delivery'] == 'not-started'
    # The retired vendor keys are not part of a pin request.
    assert not pin_amazon(chrome, dict(request, processor='amazon', processor_protocol=1), 'cc-number')['ok']
    assert frame.values() == ['', '', '', '']


def test_an_in_process_amazon_frame_fills_each_exact_field_once(chrome):
    request, frame = amazon(chrome)
    fills_every_field(chrome, request, frame)


@pytest.mark.isolate_origins('https://apx-security.amazon.co.uk')
def test_an_out_of_process_amazon_frame_fills_each_exact_field_once(chrome):
    request, frame = amazon(chrome, in_process=False)
    fills_every_field(chrome, request, frame)


def test_a_frame_posted_into_a_named_iframe_fills_each_exact_field_once(chrome):
    """The live amazon.co.uk checkout: the iframe has no src; a unique POST form targets its name."""
    request, frame = amazon(chrome, POSTED)
    assert request['frame_url'] == POST_FRAME
    assert evaluate(chrome, "document.getElementById('apx').hasAttribute('src')") is False
    fills_every_field(chrome, request, frame)


@pytest.mark.isolate_origins('https://apx-security.amazon.co.uk')
def test_a_frame_posted_into_a_named_out_of_process_iframe_fills(chrome):
    request, frame = amazon(chrome, POSTED, in_process=False)
    fills_every_field(chrome, request, frame)


def test_two_post_forms_for_the_named_iframe_are_ambiguous(chrome):
    request, frame = amazon(chrome, POSTED + '&forms=2')
    assert evaluate(chrome, 'document.forms.length') == 2
    for field in SELECTORS:
        assert pin_amazon(chrome, request, field)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


@pytest.mark.parametrize('mutation,valid_after', [
    ("document.forms[0].remove()", False),                                      # No form.
    ("document.body.append(document.forms[0].cloneNode())", False),              # Two forms.
    ("document.forms[0].action = document.forms[0].action + '&other=1'", False), # Action is not the frame URL.
    ("document.forms[0].target = 'other-iframe'", False),                        # Target is not the iframe's name.
    ("document.forms[0].method = 'get'", False),
    ("document.getElementById('apx').name = 'other-iframe'", False),             # The iframe's name changed.
    # Still one valid binding, so a new pin may take it; the pinned one must not.
    ("document.getElementById('apx').setAttribute('sandbox', 'allow-scripts')", True),
    ("document.getElementById('popover').append(document.forms[0])", True),      # The form moved.
])
def test_post_form_changes_after_the_pin_refuse_the_fill(chrome, mutation, valid_after):
    request, frame = amazon(chrome, POSTED)
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok']
    evaluate(chrome, mutation)
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']
    assert pin_amazon(chrome, request, 'cc-number')['ok'] is valid_after


@pytest.mark.parametrize('domain', ['com', 'de'])
def test_other_storefronts_fill_their_own_card_frame(chrome, domain):
    top = TOP.replace('amazon.co.uk', 'amazon.' + domain)
    request, frame = amazon(chrome, top)
    assert request['frame_url'] == FRAME.replace('amazon.co.uk', 'amazon.' + domain)
    target = pin_amazon(chrome, request, 'cc-number')
    assert fill(chrome, target)['ok']
    assert frame.values()[0] == EXPECTED['cc-number']


@pytest.mark.parametrize('query', [
    '&frame=apx-security.amazon.com',   # Another storefront's card frame: another site.
    '&frame=login.example.test',        # Same markup on a host that is not Amazon's.
])
def test_frames_of_another_site_refuse(chrome, query):
    request, frame = amazon(chrome, TOP + query, in_process=None)
    for field in SELECTORS:
        assert pin_amazon(chrome, request, field)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


def test_a_frame_below_a_frame_of_the_top_origin_fills(chrome):
    """Every frame between the top page and the card frame has the top page's own origin."""
    request, frame = amazon(chrome, TOP + '&layout=nested', in_process=None)
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok'], target
    assert fill(chrome, target) == dict(ok=True, filled='cc-number', card_delivery=DELIVERY)
    assert frame.values()[0] == EXPECTED['cc-number']


def test_a_wrong_or_changed_top_url_refuses(chrome):
    request, frame = amazon(chrome)
    assert not pin_amazon(chrome, dict(request, top_url=TOP + '&other=1'), 'cc-number')['ok']
    assert not pin_amazon(chrome, dict(request, frame_url=request['frame_url'] + '&other=1'), 'cc-number')['ok']
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok']
    evaluate(chrome, "history.pushState({}, '', location.href + '&changed=1')")
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


@pytest.mark.parametrize('field,mutation', [
    ('cc-number', "document.querySelector('[data-testid=\"cvv-text-input\"]').dataset.testid = 'card-text-input'"),
    ('cc-number', "document.querySelector('[data-testid=\"card-text-input\"]').autocomplete = 'off'"),
    ('cc-number', "document.querySelector('[data-testid=\"card-text-input\"]').type = 'email'"),
    ('cc-number', "document.querySelector('[data-testid=\"card-text-input\"]').style.opacity = '0'"),
    ('cc-exp', "document.querySelector('[data-testid=\"date-expiration-text-input\"]').autocomplete = 'cc-exp-month'"),
    ('cc-csc', "document.querySelector('[data-testid=\"cvv-text-input\"]').removeAttribute('data-testid')"),
    ('cc-name', "document.querySelector('[data-testid=\"input-text-input\"]').autocomplete = 'email'"),
    ('cc-name', "document.querySelector('[data-testid=\"input-text-input\"]').type = 'email'"),
    ('cc-name', "document.getElementById('card').insertAdjacentHTML('beforeend', "
                "'<input type=text data-testid=input-text-input autocomplete=name>')"),   # Not one exact input.
])
def test_decoys_and_changed_bindings_refuse_pin_and_fill(chrome, field, mutation):
    request, frame = amazon(chrome)
    target = pin_amazon(chrome, request, field)
    assert target['ok']
    frame(mutation)
    assert fill(chrome, target, field, **OPTIONS.get(field, {}))['delivery'] == 'not-started'
    assert pin_amazon(chrome, request, field)['delivery'] == 'not-started'
    assert all(v == '' for v in frame.values())


OUTLINE = "document.querySelector('[data-testid=\"card-wrapper\"] [data-testid=\"outline-inner\"]')"


def painted_on_top(frame, field):
    """The test id of the element that the browser paints on top at the field's centre, click-through or not.

    This is the hit test that akdbx 0.61.1 to 0.61.3 used (pointer-events:none counted), so it shows that the
    live shape's outline covers each input."""
    box = frame(f"""(() => {{ const r = document.querySelector({json.dumps(SELECTORS[field])}).getBoundingClientRect();
        return [r.left + r.width / 2, r.top + r.height / 2]; }})()""")
    if frame.in_process:
        offset = evaluate(frame.chrome, "(() => { const r = document.getElementById('apx').getBoundingClientRect();"
                                         " return [r.left + document.getElementById('apx').clientLeft,"
                                         " r.top + document.getElementById('apx').clientTop]; })()")
        box = [box[0] + offset[0], box[1] + offset[1]]
    hit = frame.chrome.cdp.call('DOM.getNodeForLocation', dict(x=round(box[0]), y=round(box[1]),
                                ignorePointerEventsNone=True), frame.session)
    described = frame.chrome.cdp.call('DOM.describeNode', dict(backendNodeId=hit['backendNodeId']), frame.session)
    attributes = described['node'].get('attributes', [])
    return dict(zip(attributes[::2], attributes[1::2])).get('data-testid')


@pytest.mark.parametrize('in_process', [
    True, pytest.param(False, marks=pytest.mark.isolate_origins('https://apx-security.amazon.co.uk'))],
    ids=['in-process', 'out-of-process'])
def test_the_live_shape_with_click_through_outlines_pins_and_fills_all_four_fields(chrome, in_process):
    """The live form: a backdrop and its pressable target, then each input under two pointer-events:none outline
    siblings. The browser paints outline-inner over every input; akdbx skips click-through layers, so each of
    the four fields pins and fills (0.61.2 and 0.61.3 refused every live field on the CDP route)."""
    request, frame = amazon(chrome, POSTED, in_process=in_process)
    assert frame("!!document.querySelector('[data-testid=\"WebModal-pressable\"]')")
    assert frame("document.querySelectorAll('[data-testid=outline-outer],[data-testid=outline-inner]').length") == 8
    for field in SELECTORS:
        assert painted_on_top(frame, field) == 'outline-inner', field
    fills_every_field(chrome, request, frame)


@pytest.mark.parametrize('where', ['merchant', 'frame'])
def test_an_opaque_click_through_cover_does_not_refuse(chrome, where):
    """A pointer-events:none cover takes no clicks and cannot keep the value from the page, so it does not refuse."""
    request, frame = amazon(chrome)
    cover = """{ const c = document.createElement('div');
        c.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:white;pointer-events:none';
        document.documentElement.append(c); }"""
    (evaluate if where == 'merchant' else (lambda _chrome, expression: frame(expression)))(chrome, cover)
    fills_every_field(chrome, request, frame)


def test_an_outline_that_takes_clicks_refuses(chrome):
    """Only click-through layers are skipped: the same outline with pointer events is a cover."""
    request, frame = amazon(chrome)
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok']
    frame(OUTLINE + ".style.pointerEvents = 'auto'")
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert pin_amazon(chrome, request, 'cc-number')['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


@pytest.mark.parametrize('field,selector', [
    ('cc-number', SELECTORS['cc-csc']), ('cc-csc', SELECTORS['cc-number']),
    ('cc-name', SELECTORS['cc-number']), ('cc-number', 'input'), ('cc-exp-month', SELECTORS['cc-exp']),
    ('cc-number', 'button'),
])
def test_each_field_binds_only_its_own_input(chrome, field, selector):
    request, frame = amazon(chrome)
    assert pin_amazon(chrome, request, field, selector)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


def test_an_owner_whose_src_is_not_the_frame_url_refuses(chrome):
    """The owner's src must be the exact frame URL, as for every processor; the same origin is not enough."""
    request, frame = amazon(chrome, TOP + '&owner=redirect')
    assert request['frame_url'] == FRAME   # The redirect's target, while the iframe src is the redirect.
    assert evaluate(chrome, "document.getElementById('apx').src").startswith(
        'https://apx-security.amazon.co.uk/cpe/pm/start?')
    for field in SELECTORS:
        assert pin_amazon(chrome, request, field)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


def test_two_frames_with_the_same_url_are_told_apart_by_frame_id(chrome):
    request, frame = amazon(chrome, TOP + '&layout=both', in_process=None)
    tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
    direct = [c['frame'] for c in tree['childFrames'] if c['frame']['url'].startswith('https://apx-')]
    deadline = time.monotonic() + 8
    while not any(g['frame']['url'].startswith('https://apx-') for c in tree['childFrames']
                  for g in c.get('childFrames', [])):
        assert time.monotonic() < deadline, 'nested card frame did not load'
        time.sleep(.05)
        tree = chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']
    nested = [g['frame'] for c in tree['childFrames'] for g in c.get('childFrames', [])
              if g['frame']['url'].startswith('https://apx-')]
    request = dict(request, frame_id=direct[0]['id'], frame_url=document_url(direct[0]))
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok'], target
    assert fill(chrome, target)['ok']
    assert Frame(chrome, direct[0]['id'], True).values()[0] == EXPECTED['cc-number']
    if nested:  # The copy in the merchant frame is another frame: it stays empty.
        assert Frame(chrome, nested[0]['id'], True).values() == ['', '', '', '']


def test_a_second_card_frame_with_the_same_url_stays_empty(chrome):
    request, frame = amazon(chrome)
    evaluate(chrome, f"""const f = document.createElement('iframe');
        f.src = {json.dumps(request['frame_url'])}; f.style.cssText = 'width:10px;height:10px';
        document.body.append(f)""")
    deadline = time.monotonic() + 8
    while len(chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree'].get('childFrames', [])) < 2:
        assert time.monotonic() < deadline
        time.sleep(.05)
    second = [c['frame'] for c in chrome.cdp.call('Page.getFrameTree', session=chrome.session)['frameTree']['childFrames']
              if c['frame']['id'] != request['frame_id']]
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok'], target
    assert fill(chrome, target)['ok'] and frame.values()[0] == EXPECTED['cc-number']
    deadline = time.monotonic() + 8
    while not Frame(chrome, second[0]['id'], True)("document.querySelectorAll('input').length === 4"):
        assert time.monotonic() < deadline
        time.sleep(.05)
    assert Frame(chrome, second[0]['id'], True).values() == ['', '', '', '']


@pytest.mark.parametrize('where', ['merchant', 'frame'])
def test_an_opaque_cover_refuses_pin_and_a_late_cover_refuses_fill(chrome, where):
    request, frame = amazon(chrome)
    cover = """{ const c = document.createElement('div'); c.id = 'cover';
        c.style.cssText = 'position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:9;background:white';
        document.documentElement.append(c); }"""
    run = evaluate if where == 'merchant' else (lambda _chrome, expression: frame(expression))
    run(chrome, cover)
    assert pin_amazon(chrome, request, 'cc-number')['delivery'] == 'not-started'
    run(chrome, "document.getElementById('cover').remove()")
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok']
    run(chrome, cover)
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert frame.values() == ['', '', '', '']


def test_a_translated_popover_still_fills_and_a_rotated_one_refuses(chrome):
    request, frame = amazon(chrome)
    evaluate(chrome, "document.getElementById('popover').style.transform = 'translate(7px, 9px)'")
    target = pin_amazon(chrome, request, 'cc-number')
    assert fill(chrome, target)['ok']
    evaluate(chrome, "document.getElementById('popover').style.transform = 'rotate(2deg)'")
    assert pin_amazon(chrome, request, 'cc-csc')['delivery'] == 'not-started'
    assert frame.values()[2] == ''


def test_a_changed_iframe_owner_refuses_the_fill(chrome):
    request, frame = amazon(chrome)
    target = pin_amazon(chrome, request, 'cc-number')
    assert target['ok']
    evaluate(chrome, "document.getElementById('apx').setAttribute('name', 'renamed')")
    assert fill(chrome, target)['delivery'] == 'not-started'
    assert frame.values()[0] == ''


# ----- request rules, without a browser ----------------------------------------
@pytest.mark.parametrize('top,frame', [
    (TOP.replace('https:', 'http:'), FRAME),
    (TOP, FRAME.replace('https:', 'http:')),
    (TOP, FRAME.replace('amazon.co.uk', 'amazon.com')),
    (TOP, FRAME.replace('apx-security.amazon.co.uk', 'apx-security.amazon.co.uk.evil.test')),
    (TOP, FRAME.replace('apx-security.amazon.co.uk', 'user@apx-security.amazon.co.uk')),
    (TOP, FRAME.replace('apx-security.amazon.co.uk', 'apx-security.amazon.co.uk:bad')),
    (TOP, FRAME.replace('apx-security.amazon.co.uk', 'apx-security.amazon.example')),
    (TOP, FRAME.replace('apx-security.amazon.co.uk', 'apx-security.evilamazon.co.uk')),
    (TOP.replace('www.amazon.co.uk', 'www.amazon.co.uk.evil.test'), FRAME),
])
def test_only_https_frames_of_the_same_storefront_site(top, frame):
    assert frame_kind(top, frame) is None
    calls = []
    cards = BrowserCards('/synthetic/profile', connector=lambda _: calls.append(True))
    with pytest.raises(CardTargetError):
        cards.pin(dict(action='pin-card-target', card_protocol=1, page_id='P', frame_id='F', top_url=top,
                       frame_url=frame, selector=SELECTORS['cc-number'], field='cc-number'))
    assert not calls


@pytest.mark.parametrize('top', [TOP, TOP.replace('www.', 'smile.'), TOP.replace('www.amazon.co.uk', 'amazon.co.uk')])
def test_any_storefront_host_of_the_site_takes_its_card_frame(top):
    assert frame_kind(top, FRAME) == 'site'
    # A port does not change the site, as for passwords (same-site-chain-v1).
    assert frame_kind(top, FRAME.replace('amazon.co.uk/', 'amazon.co.uk:444/')) == 'site'
    for domain in ('com', 'de', 'co.jp', 'com.au'):
        assert frame_kind(f'https://www.amazon.{domain}/checkout', f'https://apx-security.amazon.{domain}/x?y=1') == 'site'


@pytest.mark.parametrize('caps,sent', [(dict(card_frame_rule=RULE), True),
                                       (dict(card_processor_frames_protocol=1, card_processors=['amazon']), False)])
def test_cli_sends_a_frame_of_another_origin_only_to_a_broker_with_the_rule(monkeypatch, capsys, caps, sent):
    calls = []

    def request(_socket, payload, **kwargs):
        calls.append(payload)
        return dict(ok=True, cards_supported=True, card_protocol=1, card_delivery=DELIVERY,
                    extension_protocol=1, **caps)
    monkeypatch.setattr(cli, 'request', request)
    code = cli.main(['pin-card-target', '--page-id', 'P', '--frame-id', 'F', '--top-url', TOP, '--frame-url', FRAME,
                     '--selector', SELECTORS['cc-number'], '--field', 'cc-number', '--processor', 'amazon'])
    out = capsys.readouterr().out
    if sent:
        assert len(calls) == 2 and not any(k.startswith('processor') for k in calls[1])
        assert calls[1]['frame_url'] == FRAME and calls[1]['top_url'] == TOP
    else:
        assert code == 1 and calls == [{'action': 'ping'}]
        assert RULE in out
