"""A texted code that a page takes in one box per digit, on the real CDP and extension routes; synthetic pages only."""
import json
import sys

import pytest

from akdbx import reasons
from akdbx.browser_card import failure
from akdbx.browser_code import DELIVERY as CDP_DELIVERY
from akdbx.extension_route import DELIVERY as EXT_DELIVERY
from akdbx.sms import SmsInbox
from test_extension_browser import harness, private_dir, certificates  # noqa: F401
from test_target import isolated_x11  # noqa: F401
from test_target_chromium import synthetic_chromium  # noqa: F401
from test_totp_browser import browser, split_page  # noqa: F401

if sys.platform == 'win32':
    from test_windows_chromium import lab as windows_lab  # noqa: F401

REFUSED = failure(kind='code')
NO_GROUP = reasons.refusal('field-box-group', 'code fill')


@pytest.fixture
def page(browser, tmp_path):  # noqa: F811
    b = browser
    b.broker.sms = SmsInbox(tmp_path / 'sms-state' / 'sources.json')
    token = b.broker.sms.add_source('iphone', 'shortcut')
    spec = dict(action='pin-code-target', sms_protocol=1, frame_url=b.url, field='one-time-code',
                **{k: b.spec[k] for k in ('page_id', 'frame_id', 'top_url', 'route') if k in b.spec})

    def text(code):
        assert b.broker.sms.receive(token, 'Example', f'Your verification code is {code}') == 'kept'
        return inbox()[0]

    def inbox():
        return [m['id'] for m in b.broker.dispatch(dict(action='sms-wait', sms_protocol=1))['messages']]

    b.text, b.inbox = text, inbox
    b.pin = lambda selector='#b0': b.broker.dispatch({**spec, 'selector': selector})
    b.fill = lambda message, pin: b.broker.dispatch(dict(action='fill-sms-code', sms_protocol=1, message=message,
                                                         target=pin['target'], target_protocol=1))
    b.receipt = dict(ok=True, filled='one-time-code',
                     code_delivery=EXT_DELIVERY if b.route == 'extension' else CDP_DELIVERY)
    b.untouched = lambda: b.evaluate('splitBoxes.every(e => e.value === "") && edits === 0 && keyEvents === 0')
    return b


@pytest.mark.parametrize('code,options', [
    ('0471', dict(boxes=4)), ('90471', dict(boxes=5)), ('050471', {}), ('050471', dict(halves=True)),
    ('050471', dict(attributes='type=tel autocomplete=one-time-code')), ('07081804', dict(boxes=8)),
])
def test_a_texted_code_fills_one_box_per_digit_in_order_once(page, code, options):
    split_page(page, **options)
    pin, message = page.pin(), page.text(code)
    assert pin['ok'], pin
    result = page.fill(message, pin)
    assert result == page.receipt, result
    assert page.evaluate(f'completed.length === 1 && completed[0] === {json.dumps(code)} && edits === {len(code)} && keyEvents === 0')
    assert page.evaluate('key.value === "unrelated"') and page.inbox() == []


def test_a_page_that_takes_the_code_and_removes_its_boxes_got_it(page):
    split_page(page)
    page.evaluate('document.addEventListener("input", () => { if (completed.length) group.remove(); }); true')
    pin, message = page.pin(), page.text('050471')
    assert page.fill(message, pin) == page.receipt
    assert page.evaluate('completed.length === 1 && completed[0] === "050471" && !document.getElementById("group")')


@pytest.mark.parametrize('selector,options', [
    ('#b1', {}),  # Not the first box.
    ('#b0', dict(boxes=3)), ('#b0', dict(boxes=9)),
    ('#b0', dict(attributes='type=text pattern="[A-Za-z0-9]*"')),  # Recovery code boxes.
    ('#b0', dict(extra={'3': 'aria-label="Card number"'})), ('#b0', dict(extra={'3': 'disabled'})),
    ('#b0', dict(extra={'3': 'style="opacity:0"'})), ('#b0', dict(style='flex-direction:column')),
])
def test_boxes_that_are_not_one_group_for_a_code_refuse_the_pin_by_name(page, selector, options):
    split_page(page, **options)
    page.evaluate(f'document.querySelector({json.dumps(selector)}).focus()')
    assert page.pin(selector) == NO_GROUP
    assert page.untouched()


# Each hides one later box in a way that only the checks of a pinned field see.
@pytest.mark.parametrize('change', [
    'b3.parentElement.style.filter = "opacity(0)"',
    'group.insertAdjacentHTML("beforeend", `<div style="position:fixed;background:white;left:${b3.getBoundingClientRect().left}px;'
    'top:${b3.getBoundingClientRect().top}px;width:24px;height:30px"></div>`)',
    'b3.parentElement.attachShadow({mode: "closed"}).innerHTML = \'<div style="opacity:0"><slot></slot></div>\'',
])
def test_every_box_passes_the_checks_of_the_pinned_one(page, change):
    split_page(page)
    page.evaluate(change + '; true')
    refused = page.pin()
    assert refused['ok'] is False and refused['delivery'] == 'not-started', refused
    assert page.untouched()


@pytest.mark.parametrize('change', [
    'b3.remove()', 'b3.outerHTML = "<input id=b3 maxlength=1>"', 'b3.disabled = true', 'b3.style.filter = "opacity(0)"',
    'b1.focus()', 'group.insertAdjacentHTML("beforeend", "<input maxlength=1>")', 'group.style.flexDirection = "row-reverse"',
])
def test_boxes_that_changed_after_the_pin_get_no_digit_and_the_text_stays(page, change):
    split_page(page)
    pin, message = page.pin(), page.text('050471')
    assert pin['ok'], pin
    page.evaluate(change + '; true')
    assert page.fill(message, pin) == REFUSED
    assert page.untouched() and page.inbox() == [message]


@pytest.mark.parametrize('code', ['50471', '0504712'])
def test_a_code_of_another_length_gets_no_box_and_the_text_stays(page, code):
    split_page(page)
    pin, message = page.pin(), page.text(code)
    assert page.fill(message, pin) == REFUSED
    assert page.untouched() and page.inbox() == [message]


def test_a_page_that_closes_a_box_gets_no_further_digit(page):
    split_page(page)
    page.evaluate('closeAfter = 2; true')
    pin, message = page.pin(), page.text('050471')
    assert page.fill(message, pin) == failure(True, kind='code')
    assert page.evaluate('edits === 3 && completed.length === 0 && splitBoxes.slice(3).every(e => e.value === "")')
    assert page.inbox() == []


def test_a_webhook_address_never_goes_to_the_boxes(page):
    split_page(page)
    pin = page.broker.dispatch(dict(action='pin-code-target', sms_protocol=1, frame_url=page.url, field='webhook-url',
                                    selector='#b0', **{k: page.spec[k] for k in ('page_id', 'frame_id', 'top_url', 'route')
                                                       if k in page.spec}))
    if pin['ok']:
        assert page.fill(page.text('050471'), pin)['ok'] is False
    assert page.untouched()
