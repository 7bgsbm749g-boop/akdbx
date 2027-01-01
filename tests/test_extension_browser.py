"""The extension route in a real browser on native Windows, Linux or macOS; synthetic values only.

A disposable headless profile loads the built extension. A uniquely named test
host is registered for the duration of the test, then removed: on Windows under
the browser's own native-messaging registry key (for Helium that is Chromium's
key, so the test also proves where Helium looks), on Linux and macOS in the
profile's NativeMessagingHosts folder. The broker runs on a test pipe or Unix socket with
a synthetic vault. Values reach pages only through the extension route; the
pages report SHA-256 digests, so no test reads back a field value. The test
observer uses the disposable profile's debugging port only to prepare pages.

On Linux and macOS, set AKDBX_TEST_EXTENSION_BROWSER to a Chromium that still
loads an unpacked extension (Chromium or Chrome for Testing; Google Chrome 137+
does not), and on Linux AKDBX_TEST_BROWSER_NO_SANDBOX=1 on a host without user
namespaces. For Google Chrome stable, also set AKDBX_TEST_LOAD_EXTENSION=pipe:
the lab then loads the extension with Extensions.loadUnpacked over
--remote-debugging-pipe.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
import uuid

import pytest

if sys.platform not in ('win32', 'darwin') and not sys.platform.startswith('linux'):
    pytest.skip('native Windows, Linux or macOS required', allow_module_level=True)

from akdbx import broker_identity, extension_host, extension_route as route
from akdbx.broker import Broker, serve
from akdbx.local_https import start_local_unlock_server
from akdbx.browser_card import failure as card_failure
from akdbx.reasons import refusal
from akdbx.cards import FIELDS, MARKER
from akdbx.identities import MARKER as IDENTITY_MARKER, property_key as identity_property
from akdbx.target import failure, focus_failure
from test_broker import Entry, Vault
from card_form_fixtures import (AMAZON_FIELD_SELECTORS, AMAZON_FRAME, AMAZON_FRAME_PATH, AMAZON_POST_PATH,
                                AMAZON_TOP_PATH, AMAZON_TOP_QUERY, HINTLESS, amazon_page)
from popup_fixtures import ADDRESS, ADDRESS_FORM, ADDRESS_TITLE, DECOYS, FILLED, AddressEntry
from test_windows_unlock import certificates  # noqa: F401
from windows_chromium_lab import FORM, ORIGIN, chromium_lab
from test_writes import MASTER as WRITE_MASTER, template  # noqa: F401  (fixture)


def named(reason, kind='card', page_text=None):
    """A pin refusal that names its check before any entry is read (fill extension 0.29.0, as the CDP route)."""
    return refusal(reason, kind + ' fill', page_text)


def conflict(value, kind='card'):
    """The refusal of a field whose autocomplete value names another detail; it shows the value."""
    return named('token-conflict', kind, 'autocomplete=' + value)


CARD = dict(name='Synthetic Cardholder', number='4111111111111111', month='09', year='2031', csc='123')


class NoKeys:
    """A window backend that fails the test if any keyboard delivery starts."""

    def capture(self, pid, window):
        return ('synthetic-window', pid, window)

    def deliver(self, *args, **kwargs):
        pytest.fail('a DOM-only credential reached the keyboard backend')


class CardEntry(Entry):
    def get_custom_property(self, key):
        return {MARKER: 'v1', **{field: CARD[k] for k, field in FIELDS.items()}}.get(key)


PHONE = '+44 7000-000000'  # Synthetic only.
PHONE_NATIONAL = '7000000000'


class IdentityEntry(Entry):
    def get_custom_property(self, key):
        return {IDENTITY_MARKER: 'v1', identity_property('tel'): PHONE,
                identity_property('bday'): '1987-03-09',
                identity_property('email'): 'synthetic-only@example.test'}.get(key)


if sys.platform == 'win32':
    from test_windows_native import private_dir  # noqa: F401
else:
    @pytest.fixture
    def private_dir(tmp_path):
        path = tmp_path / 'private'
        path.mkdir(mode=0o700)
        return path

USERNAME = 'Synthetic.User+42@example.test'
PASSWORD = 'Synthetic-ONLY!$`\\Aa19 Ω'
EMPTY = hashlib.sha256(b'').hexdigest()
STRIPE_PATH = '/v3/elements-inner-accessory-target-' + 'b' * 32 + '.html'
STRIPE = 'https://js.stripe.com' + STRIPE_PATH
CARD_ELEMENT_PATH = '/v3/elements-inner-card-' + 'd' * 32 + '.html'
CARD_ELEMENT = 'https://js.stripe.com' + CARD_ELEMENT_PATH + '#__shared_params__[version]=v3&componentName=card'
# Stripe's "habanero" card form (hosted Checkout, setup-mode invoice pages).
# A hosted card page that the merchant's iframe loads at one URL and that then moves, inside the
# iframe, to its session URL on the same origin: the iframe's src no longer names the document.
MOVING_PATH = '/v3/start-session.html'
MOVING = 'https://js.stripe.com' + MOVING_PATH
OPEN_BY_BLOB = "stripe.src = page('<script>location.replace(" + json.dumps(STRIPE) + ")</' + 'script>')"
HABANERO_PATH = '/v3/elements-inner-habanero-' + 'e' * 32 + '.html'
HABANERO = 'https://js.stripe.com' + HABANERO_PATH
DIGEST = '''<script>
window.syntheticEvents = [];
document.addEventListener('input', e => syntheticEvents.push({field: e.target.id, trusted: e.isTrusted}));
async function digest(id) {
  const data = new TextEncoder().encode(document.getElementById(id).value);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}
</script>'''


def drawer(field, clip, extra=''):
    """A side drawer (inline-block, so they all fit on screen) around one phone input."""
    return (f'<div style="display:inline-block;margin:12px;padding:8px;box-shadow:0 0 16px #000;'
            f'clip-path:{clip};{extra}"><input id="{field}" type="tel" style="width:120px;height:24px"></div>')


# Accepted: insets that hold their whole field. Refused: everything else, on the extension route.
DRAWERS_ACCEPTED = {
    'drawer-phone': drawer('drawer-phone', 'inset(-32px 0px -32px -32px)'),  # Twilio's shadow trim
    'zero-phone': drawer('zero-phone', 'inset(0px)'),
    'percent-phone': drawer('percent-phone', 'inset(-10% 4px)'),
    'moved-phone': drawer('moved-phone', 'inset(-32px 0px -32px -32px)', 'transform:translateX(0px)'),
    # The field's border box starts 8px (the padding) below the drawer's. Each inset is widened by its
    # 0.1% rounding margin, so 7px holds the field and 8px, which only touches it, refuses.
    'clear-phone': drawer('clear-phone', 'inset(7px 0px 0px)'),
}
DRAWERS_REFUSED = {
    'cut-phone': drawer('cut-phone', 'inset(0px 0px 0px 40px)'),
    'touch-phone': drawer('touch-phone', 'inset(8px 0px 0px)'),
    'round-phone': drawer('round-phone', 'inset(-32px round 8px)'),
    'shape-phone': drawer('shape-phone', 'polygon(0 0,100% 0,100% 100%,0 100%)'),
    'scaled-phone': drawer('scaled-phone', 'inset(-32px)', 'transform:scale(1.01)'),
    # An SVG viewport scales the drawer with no CSS transform anywhere.
    'svg-phone': ('<svg viewBox="0 0 160 60" style="width:320px;height:120px"><foreignObject width="160" height="60">'
                  + drawer('svg-phone', 'inset(-32px)') + '</foreignObject></svg>'),
    # Slotted into a shadow tree: a closed one flips the drawer, an open one only slots it.
    'closed-phone': '<div id="closed-host">' + drawer('closed-phone', 'inset(-32px 0px -32px -32px)') + '</div>',
    'open-phone': '<div id="open-host">' + drawer('open-phone', 'inset(-32px)') + '</div>',
}
# What each refusal says: the clip, or nothing when only the shadow tree around a good inset refuses.
DRAWER_TEXTS = {
    'cut-phone': 'clip-path: inset(0px 0px 0px 40px) on <div>',
    'touch-phone': 'clip-path: inset(8px 0px 0px) on <div>',
    'round-phone': 'clip-path: inset(-32px round 8px) on <div>',
    'shape-phone': 'clip-path: polygon(0px 0px, 100% 0px, 100% 100%, 0px 100%) on <div>',
    'scaled-phone': 'clip-path: inset(-32px) on <div>',
    'svg-phone': 'clip-path: inset(-32px) on <div>',
    'closed-phone': None, 'open-phone': None,
}
DRAWER_PAGE = ('<!doctype html><meta charset="utf-8"><form>' + ''.join(DRAWERS_ACCEPTED.values())
               + ''.join(DRAWERS_REFUSED.values()) + '</form><script>'
               'document.getElementById("closed-host").attachShadow({mode: "closed"}).innerHTML = '
               '\'<div style="transform:scaleX(-1)"><slot></slot></div>\';'
               'document.getElementById("open-host").attachShadow({mode: "open"}).innerHTML = "<slot></slot>";'
               '</script>' + DIGEST)
SECRET = 'SynthCapture-0123456789abcdefOnly'
GROUPED_KEY = 'jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp'  # A synthetic Base32 setup key.
SECRET_STYLE = '<style>body{margin:0}code,input{display:block;margin:4px;font:16px monospace}</style>'
# A click-through cover (pointer-events: none) and an opaque cover that takes pointer events.
COVER = 'position:fixed;left:0;top:0;width:900px;height:300px;background:#fff;pointer-events:none'
OPAQUE = COVER.replace(';pointer-events:none', '')
LOGIN_FRAME = ('<!doctype html><meta charset="utf-8"><h1>Outer page</h1>'
               '<iframe id="login-frame" src="https://auth.example.com/login" style="width:600px;height:300px;border:0;{}">'
               '</iframe><iframe id="decoy" src="https://auth.example.com/decoy" style="width:200px;height:100px;border:0">'
               '</iframe>')
# An icon and a formula: chrome.dom throws for elements that are not HTML.
ICON = '<svg width="16" height="16"><path d="M0 0h16v16z"/></svg><math><mi>x</mi></math>'
PAGES = {
    '/settings/tools/apiaccess/whitelisted-ips': f'<!doctype html>{SECRET_STYLE}<main></main>',
    '/settings/tools/apiaccess/': f"""<!doctype html>{SECRET_STYLE}
        <section><label>API Key:</label><code id="key">{'1234abcd' * 4}</code></section>
        <section><h3>Whitelisted IPs</h3><button>Edit</button><button>Add IP</button>
        <input placeholder="IP Address"><label>Description<input></label>
        <input type="password"><button>Save Changes</button>
        <table><tr><th>IP Address</th><th>Description</th></tr>
        <tr><td>192.0.2.1</td><td>192.0.2.2</td></tr></table></section>""",
    '/secret': f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<p>Copy it now.</p><code id="secret" tabindex="0">{SECRET}</code>',
    # A long key shortened in the middle, with a see-through full copy over it for selection.
    '/secret-shortened': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<a role="button" tabindex="0" style="display:block;'
                          'position:relative;width:320px;white-space:nowrap"><span aria-hidden="true" style="display:flex;'
                          f'pointer-events:none"><span id="secret" style="width:150px;overflow:hidden">{SECRET}</span>…'
                          f'<span style="width:150px;overflow:hidden;direction:rtl">{SECRET}</span></span><span style="position:'
                          f'absolute;inset:0;overflow:hidden;color:transparent">{SECRET}</span></a>'),
    '/secret-split': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div style="display:flex;white-space:nowrap">'
                      f'<span id="secret" style="width:150px;overflow:hidden;text-overflow:ellipsis">{SECRET[:-6]}</span>'
                      f'<span>{SECRET[-6:]}</span></div>'),
    # A setup key in an element that is not focusable (GitHub shows its key in a <div>): the
    # extension's read pin focuses it itself (fill extension 0.25.0). Two matches and an opaque cover refuse.
    '/secret-plain': f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<p>Copy it now.</p><div id="secret">{SECRET}</div>',
    '/secret-plain-two': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div id="secret">{SECRET}</div>'
                          f'<div id="secret">{SECRET}</div>'),
    # A read-only input is never focused by the pin (a select-on-focus handler would put the secret on
    # PRIMARY), and a selection in the focused input stops the pin from moving focus.
    '/secret-input': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<input id="secret" readonly value="{SECRET}" '
                      'style="width:600px"><script>secret.addEventListener("focus", () => secret.select());</script>'),
    # A shadow host that would pass focus on to a read-only input inside it.
    '/secret-shadow-input': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div id="secret" style="height:30px"></div>'
                             '<script>const root = secret.attachShadow({mode: "closed", delegatesFocus: true}); '
                             f'root.innerHTML = \'<input readonly value="{SECRET}" style="width:600px">\'; '
                             'root.querySelector("input").addEventListener("focus", e => e.target.select());</script>'),
    # An input with selected text inside a shadow tree: the document's active element is its host.
    '/secret-plain-shadow-note': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div id="host"></div>'
                                  f'<div id="secret">{SECRET}</div><script>const root = host.attachShadow({{mode: "closed"}}); '
                                  'root.innerHTML = \'<input value="a note">\'; window.note = root.querySelector("input");'
                                  '</script>'),
    '/secret-link': f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<a id="secret" href="#key">{SECRET}</a>',
    '/secret-plain-note': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<input id="note" value="a note">'
                           f'<div id="secret">{SECRET}</div>'),
    '/secret-plain-covered': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div id="secret">{SECRET}</div>'
                              f'<div style="{OPAQUE}"></div>'),
    # An authenticator setup key printed in groups, and prose that has only Base32 letters.
    '/totp-grouped': f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0">{GROUPED_KEY}</code>',
    '/totp-prose': f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0">you will not see this again</code>',
    # An opaque cover that takes pointer events: the DOM hit test refuses it on both routes.
    '/secret-opaque-cover': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0">{SECRET}</code>'
                             f'<div style="{OPAQUE}"></div>'),
    # A click-through cover: elementFromPoint ignores it, so a read pin and a card pin pass it on
    # both routes (the CDP route's native hit test skips it too from akdbx 0.61.4).
    '/secret-covered': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0">{SECRET}</code>'
                        f'<div style="{COVER}"></div>'),
    '/card-covered': ('<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number" '
                      f'style="width:200px;height:30px"></form><div style="{COVER}"></div>' + DIGEST),
    '/card-opaque': ('<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number" '
                     f'style="width:200px;height:30px"></form><div style="{OPAQUE}"></div>' + DIGEST),
    # A floating label above, not over, the field centre: benign, both routes fill it.
    '/card-label': ('<!doctype html><meta charset="utf-8"><form><div style="position:relative">'
                    '<input id="number" autocomplete="cc-number" style="width:220px;height:44px">'
                    '<label for="number" style="position:absolute;left:8px;top:2px;font-size:10px;pointer-events:none">'
                    'Card number</label></div></form>' + DIGEST),
    # A phone input with no autocomplete hint next to a separate country picker, as many sign-up pages have.
    '/phone': ('<!doctype html><meta charset="utf-8"><form><select id="country"><option value="+44">+44</option>'
               '</select><input id="phone" type="tel" name="phoneNumber" style="width:200px;height:30px">'
               '<input id="phone-on" type="tel" autocomplete="on"><input id="phone-off" type="tel" autocomplete="off">'
               '<input id="phone-email" type="text" autocomplete="email"><input id="phone-national" type="tel" '
               'inputmode="tel" autocomplete="tel-national"></form>' + DIGEST),
    '/drawer': DRAWER_PAGE,
    '/card-hintless': HINTLESS + DIGEST,
    '/framed-visible': LOGIN_FRAME.format(''),
    '/framed-icon': LOGIN_FRAME.format('').replace('</h1>', ICON + '</h1>'),
    '/framed-hidden': LOGIN_FRAME.format('opacity:0'),
    '/decoy': '<!doctype html><meta charset="utf-8"><p>decoy</p>',
    # A view transition that never ends, with a white click-through root and no snapshot images:
    # the read pin's own DOM checks refuse it.
    '/secret-view-transition': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<style>@keyframes hold{{from{{opacity:1}}'
                                'to{opacity:1}}::view-transition{background:#fff;pointer-events:none}::view-transition-group(root)'
                                '{animation:hold 60s;pointer-events:none}::view-transition-image-pair(root){display:none}'
                                f'</style><code id="secret" tabindex="0">{SECRET}</code><script>secret.focus(); '
                                'document.startViewTransition(() => {}).ready.then(() => { window.ready = true; });</script>'),
    # A modal dialog that holds the secret; the page behind it is inert. It reads.
    '/secret-modal': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<dialog id="d"><code id="secret" tabindex="0">'
                      f'{SECRET}</code></dialog><script>d.showModal()</script>'),
    # A long token that wraps over many lines in a narrow box: visible, so it reads.
    '/secret-wrapped': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0" '
                        'style="width:190px;overflow-wrap:anywhere">' + 'Synth' + 'abcdefghij' * 40 + '</code>'),
    # Ordinary pages that must keep working: a cookie popover elsewhere on the page (its transparent
    # ::backdrop spans the viewport), an inert background behind a dialog that holds the secret or
    # the field, a copy button over a corner of the secret's box, and a transparent click-through
    # layer over the field (it hides nothing).
    '/secret-cookie-popover': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<code id="secret" tabindex="0">{SECRET}</code>'
                               '<div id="p" popover="manual" style="position:fixed;inset:auto 0 0 0;margin:0;width:auto;'
                               'height:80px;border:0;background:#eee">We use cookies.</div><script>p.showPopover();</script>'),
    '/secret-inert-background': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<main inert style="height:600px;'
                                 'background:#ddd"><p>Page content</p></main><div role="dialog" style="position:fixed;left:100px;'
                                 f'top:100px;width:500px;height:200px;background:#fff"><code id="secret" tabindex="0">{SECRET}</code>'
                                 '</div>'),
    '/secret-copy-button': (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<div style="position:relative;width:700px">'
                            f'<code id="secret" tabindex="0">{SECRET}</code><button style="position:absolute;right:4px;top:0;'
                            'height:19px">Copy</button></div>'),
    '/card-cookie-popover': ('<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number" '
                             'style="width:200px;height:30px"></form><div id="p" popover="manual" style="position:fixed;'
                             'inset:auto 0 0 0;margin:0;width:auto;height:80px;border:0;background:#eee">We use cookies.</div>'
                             '<script>p.showPopover();</script>' + DIGEST),
    '/card-inert-background': ('<!doctype html><meta charset="utf-8"><main inert style="height:600px;background:#ddd">'
                               '<p>Page content</p></main><dialog id="d"><form><input id="number" autocomplete="cc-number" '
                               'style="width:200px;height:30px"></form></dialog><script>d.showModal();</script>' + DIGEST),
    '/card-clear-layer': ('<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number" '
                          'style="width:200px;height:30px"></form>'
                          f'<div style="{COVER.replace("background:#fff", "background:transparent")}"></div>' + DIGEST),
    # The Stripe frame with a merchant element over one corner of the frame, away from the inputs.
    '/checkout-corner': f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>
<div id="chip" style="position:absolute;width:40px;height:20px;background:#ccc;pointer-events:none"></div>
<script>const box = stripe.getBoundingClientRect(); chip.style.left = (box.right - 50) + 'px';
chip.style.top = (box.bottom + scrollY - 30) + 'px';</script>''',
    # The processor frame loads at one URL and moves inside its iframe to the card page; the same move
    # from an iframe whose src names another origin.
    MOVING_PATH: f'<!doctype html><meta charset="utf-8"><script>location.replace({STRIPE_PATH!r})</script>',
    '/checkout-moved': f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="{MOVING}" style="width:400px;height:200px;border:0"></iframe>''',
    '/moving-elsewhere': f'<!doctype html><meta charset="utf-8"><script>location.replace({STRIPE!r})</script>',
    '/checkout-moved-cross': '''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="https://evil.example.net/moving-elsewhere" style="width:400px;height:200px;border:0"></iframe>''',
    # The same move from an iframe whose src names another host of the card frame's own site.
    '/checkout-moved-site': '''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="https://m.stripe.com/moving-elsewhere" style="width:400px;height:200px;border:0"></iframe>''',
    # The page writes a document of its own into the iframe, and that opens the card page: the src stays
    # its blob: URL. The same card page in an iframe whose src is a blob: URL of another origin, and beside
    # an iframe that shows another document of the page.
    **{'/checkout-blob' + name: f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
{other}<iframe id="stripe" style="width:400px;height:200px;border:0"></iframe>
<script>const page = text => URL.createObjectURL(new Blob([text], {{type: 'text/html'}}));
{script}</script>''' for name, other, script in (
        ('', '', OPEN_BY_BLOB),
        ('-sandboxed', '', "stripe.setAttribute('sandbox', 'allow-scripts'); " + OPEN_BY_BLOB),
        ('-scriptless', '', "stripe.setAttribute('sandbox', 'allow-same-origin allow-forms'); stripe.src = page('A note');"
                            f"setTimeout(() => stripe.contentWindow.location.replace({STRIPE!r}), 300)"),
        ('-foreign', '', "stripe.src = 'blob:https://js.stripe.com/0b6c2c5e-7d0f-4a57-9f0e-3c1f1c6f0a11';"
                         f"setTimeout(() => stripe.contentWindow.location.replace({STRIPE!r}), 300)"),
        ('-beside', '<iframe id="other" style="width:400px;height:40px;border:0"></iframe>',
         f"other.src = page('A note'); stripe.src = {STRIPE!r}"),
        # The other iframe has the size of the card frame, so its place on the page would pass for it.
        ('-beside-moved', '<iframe id="other" style="width:400px;height:200px;border:0"></iframe>',
         "other.src = page('A note'); stripe.src = 'https://evil.example.net/moving-elsewhere'"))},
    '/pay-step-blob': f'''<!doctype html><meta charset="utf-8"><h1>Payment step</h1>
<iframe id="stripe" style="width:400px;height:200px;border:0"></iframe>
<script>const page = text => URL.createObjectURL(new Blob([text], {{type: 'text/html'}})); {OPEN_BY_BLOB}</script>''',
    # The same iframe with padding, in a fixed frame of a scrolled page.
    '/pay-step-padded': f'''<!doctype html><meta charset="utf-8"><h1>Payment step</h1>
<iframe id="stripe" style="width:400px;height:200px;border:0;padding:0 21px"></iframe>
<script>const page = text => URL.createObjectURL(new Blob([text], {{type: 'text/html'}})); {OPEN_BY_BLOB}</script>''',
    '/checkout-below-site-padded': '''<!doctype html><meta charset="utf-8"><body style="height:3000px">
<iframe id="next" src="https://auth.example.com/pay-step-padded" style="position:fixed;left:0;top:0;width:520px;height:430px">
</iframe><script>scrollTo(0, 247)</script>''',
    # One frame for each field, all with the same address, on a page with an icon and a formula.
    '/checkout-icon': f'''<!doctype html><meta charset="utf-8"><h1>Merchant {ICON}</h1>
<iframe id="stripe" src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>
<iframe src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>''',
    # A dialog as payment pages draw it, on a zoomed page: one frame for each field, all with the same
    # address, in boxes whose sizes are not whole pixels.
    '/checkout-dialog': f'''<!doctype html><meta charset="utf-8"><style>html{{zoom:1.1}}
.back{{backdrop-filter:blur(4px);perspective:600px}} .box{{scale:1;filter:drop-shadow(0 2px 8px #000);translate:calc(1% + 3px) 2px}}
.box div{{width:300.7px;height:150.5px}} iframe{{border:0;width:100%;height:100%;float:left}}</style>
<div class="back"><div class="box"><div><iframe id="stripe" src="{STRIPE}"></iframe></div>
<div><iframe src="{STRIPE}"></iframe></div></div></div>''',
    # A frame between the merchant page and the processor frame: of the top origin, of another host of
    # its site, two such frames, and of another site.
    '/pay-step': f'''<!doctype html><meta charset="utf-8"><h1>Payment step</h1>
<iframe id="next" src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>''',
    '/pay-step-moved': f'''<!doctype html><meta charset="utf-8"><h1>Payment step</h1>
<iframe id="next" src="{MOVING}" style="width:400px;height:200px;border:0"></iframe>''',
    '/pay-steps': f'''<!doctype html><meta charset="utf-8"><h1>Payment steps</h1>
<iframe id="next" src="{ORIGIN}/pay-step" style="width:460px;height:320px;border:0"></iframe>''',
    **{'/checkout-below-' + name: f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="next" src="{src}" style="width:520px;height:430px;border:0"></iframe>''' for name, src in {
        'top': ORIGIN + '/pay-step', 'site': 'https://auth.example.com/pay-step',
        'site-moved': 'https://auth.example.com/pay-step-moved', 'two': 'https://auth.example.com/pay-steps',
        'site-blob': 'https://auth.example.com/pay-step-blob', 'other': 'https://evil.example.net/pay-step'}.items()},
    # A card field in a same-origin child frame, and the same frame under an opaque cover in the top
    # page: the hit test through every parent document refuses it.
    '/card-field': ('<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number" '
                    'style="width:200px;height:30px"></form>' + DIGEST),
    '/card-frame': ('<!doctype html><meta charset="utf-8"><iframe id="pay" src="/card-field" '
                    'style="width:400px;height:200px;border:0"></iframe>'),
    '/card-frame-opaque': ('<!doctype html><meta charset="utf-8"><iframe id="pay" src="/card-field" '
                           'style="width:400px;height:200px;border:0"></iframe>'
                           f'<div style="{OPAQUE}"></div>'),
    # The Stripe frame with an opaque cover in the merchant page over the number input's centre.
    '/checkout-opaque': f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>
<div id="cover" style="position:absolute;width:150px;height:30px;background:#fff"></div>
<script>const box = stripe.getBoundingClientRect(); cover.style.left = (box.left + 2) + 'px';
cover.style.top = (box.top + scrollY + 2) + 'px';</script>''',
    # A hidden middle frame in a closed shadow root (window.frames leaves it out) and a visible
    # about:blank decoy whose owner probe the page reads and forwards to the hidden frame.
    '/framed-shadow-decoy': '''<!doctype html><meta charset="utf-8"><h1>Outer page</h1>
<iframe id="decoy" style="width:600px;height:300px;border:0"></iframe><div id="host"></div>
<script>
const root = host.attachShadow({mode: 'closed'});
root.innerHTML = '<iframe src="/middle" style="width:600px;height:300px;border:0;opacity:0"></iframe>';
const hidden = root.querySelector('iframe');
decoy.contentWindow.addEventListener('message', event => {
  if (event.data && event.data.akdbx_owner) hidden.contentWindow.postMessage(event.data, location.origin);
}, true);
</script>''',
    '/middle': ('<!doctype html><meta charset="utf-8"><iframe src="https://auth.example.com/login" '
                'style="width:580px;height:280px;border:0"></iframe>'),
    # A secret in a same-site child frame: the extension reads only in the top document.
    '/framed-secret': ('<!doctype html><meta charset="utf-8"><iframe id="keys" src="https://auth.example.com/secret" '
                       'style="width:700px;height:200px;border:0"></iframe>'),
    # An attacker with pages on the login origin: the login page stops the first (genuine) owner
    # probe, and a visible decoy on the same origin relays its own probe through the top page.
    '/login-suppress': FORM + '''<script>let first = true;
addEventListener('message', event => {
  if (event.data && event.data.akdbx_owner && first) {
    first = false;
    event.stopImmediatePropagation();
  }
}, true);</script>''',
    '/decoy-relay': '''<!doctype html><meta charset="utf-8"><p>decoy</p><script>
addEventListener('message', event => {
  if (event.data && event.data.akdbx_owner) parent.postMessage({relay: event.data.akdbx_owner}, '*');
}, true);</script>''',
    '/framed-suppress': '''<!doctype html><meta charset="utf-8"><h1>Outer page</h1>
<iframe id="decoy" src="https://auth.example.com/decoy-relay" style="width:600px;height:300px;border:0"></iframe>
<iframe id="login" src="https://auth.example.com/login-suppress" style="width:600px;height:300px;border:0;opacity:0"></iframe>
<script>
addEventListener('message', event => {
  if (event.data && event.data.relay) login.contentWindow.postMessage({akdbx_owner: event.data.relay}, 'https://auth.example.com');
});
</script>''',
    # A hostile page: the real login frame is transparent inside a closed shadow root, and the page
    # forwards the nonce that its own visible decoy frame receives to the login frame.
    '/framed-forward': '''<!doctype html><meta charset="utf-8"><h1>Outer page</h1>
<iframe id="decoy" src="/decoy" style="width:600px;height:300px;border:0"></iframe><div id="host"></div>
<script>
const root = host.attachShadow({mode: 'closed'});
root.innerHTML = '<iframe src="https://auth.example.com/login" style="width:600px;height:300px;border:0;opacity:0"></iframe>';
const login = root.querySelector('iframe');
decoy.addEventListener('load', () => decoy.contentWindow.addEventListener('message', event => {
  if (event.data && event.data.akdbx_owner) login.contentWindow.postMessage(event.data, 'https://auth.example.com');
}, true));
</script>''',
    '/replacing': '''<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number">
<input id="expiry" autocomplete="cc-exp" maxlength="5"></form>
<script>number.addEventListener('input', () => { const fresh = expiry.cloneNode(); expiry.replaceWith(fresh); });</script>''' + DIGEST,
    '/clearing': '''<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number">
<input id="expiry" autocomplete="cc-exp" maxlength="5"></form>
<script>number.addEventListener('input', () => { expiry.value = ''; });</script>''' + DIGEST,
    '/masked': '''<!doctype html><meta charset="utf-8"><form><input id="number" autocomplete="cc-number">
<input id="csc" type="password" autocomplete="cc-csc"></form>''' + DIGEST,
    '/hidden': '''<!doctype html><meta charset="utf-8"><form><input id="username" autocomplete="username">
<input id="password" type="password" autocomplete="current-password" style="opacity:0"></form>''' + DIGEST,
    '/checkout': f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe id="stripe" src="{STRIPE}" style="width:400px;height:200px;border:0"></iframe>
<iframe id="fake" src="https://evil.example.net{STRIPE_PATH}" style="width:400px;height:200px;border:0"></iframe>''',
    STRIPE_PATH: '''<!doctype html><meta charset="utf-8"><style>input{display:block;width:200px;height:24px}</style>
<input id="payment-numberInput" name="number" autocomplete="cc-number">
<input id="payment-expiryInput" name="expiry" autocomplete="cc-exp">''' + DIGEST,
    '/habanero': f'''<!doctype html><meta charset="utf-8"><h1>Invoice</h1>
<iframe id="stripe" src="{HABANERO}" style="width:400px;height:320px;border:0"></iframe>''',
    HABANERO_PATH: '''<!doctype html><meta charset="utf-8"><style>input{display:block;width:200px;height:24px}</style>
<form><label for="payment-numberInput">Card number</label>
<input id="payment-numberInput" name="number" autocomplete="cc-number" inputmode="numeric">
<label for="payment-expiryInput">Expiry (MM/YY)</label>
<input id="payment-expiryInput" name="expiry" autocomplete="cc-exp" placeholder="MM / YY">
<label for="payment-cvcInput">Security code</label>
<input id="payment-cvcInput" name="cvc" autocomplete="cc-csc">
<label for="payment-nameInput">Name on card</label>
<input id="payment-nameInput" name="name" autocomplete="cc-name">
<input id="payment-hiddenNumber" autocomplete="cc-number" tabindex="-1" aria-hidden="true"
 style="position:absolute;opacity:0;width:1px;height:1px"></form>''' + DIGEST,
    '/card-element': f'''<!doctype html><meta charset="utf-8"><h1>Merchant</h1>
<iframe name="__privateStripeFrame5551" title="Secure card payment input frame" src="{CARD_ELEMENT}"
 style="width:400px;height:240px;border:0"></iframe>''',
    # Synthetic classic Card Element: no ids, two decoys named "hidden".
    CARD_ELEMENT_PATH: '''<!doctype html><meta charset="utf-8"><style>input{display:block;width:200px;height:24px}</style>
<form><input name="hidden" autocomplete="fake">
<input type="text" name="cardnumber" autocomplete="cc-number" placeholder="Card number">
<input type="text" name="exp-date" autocomplete="cc-exp" placeholder="MM / YY">
<input type="text" name="cvc" autocomplete="cc-csc" placeholder="CVC">
<input name="hidden" autocomplete="fake"></form>
<script>
async function digestName(name, index = 0) {
  const data = new TextEncoder().encode(document.getElementsByName(name)[index].value);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}
</script>''',
    # SMS verification codes: one whole-code field, six-box style and URL decoys, and two frames.
    '/sms': ('<!doctype html><meta charset="utf-8"><style>input{display:block;margin:6px;width:160px;height:24px}</style>'
             '<form><input id="otp" autocomplete="one-time-code" inputmode="numeric" maxlength="6">'
             '<input id="boxes" maxlength="1"><input id="hook" type="url"><input id="check" type="checkbox"></form>'
             + DIGEST),
    '/sms-frame': ('<!doctype html><meta charset="utf-8"><style>input{width:160px;height:24px}</style>'
                   '<input id="otp" autocomplete="one-time-code" maxlength="6">'),
    '/address': '<!doctype html><meta charset="utf-8">' + ADDRESS_FORM + DIGEST,
    # Address fields without IDs, whose input handlers add a hint after one field and a note before another.
    '/address-shifting': ('<!doctype html><meta charset="utf-8"><form><input name="given" autocomplete="given-name">'
                          '<input name="line1" autocomplete="address-line1"><input name="postal" autocomplete="postal-code">'
                          '</form><script>document.querySelector("[name=given]").addEventListener("input", e =>'
                          ' e.target.insertAdjacentHTML("afterend", "<span>Looks good</span>"));'
                          'document.querySelector("[name=line1]").addEventListener("input", e =>'
                          ' e.target.insertAdjacentHTML("beforebegin", "<p>Street and number</p>"));'
                          'async function digestName(name) { const data = new TextEncoder().encode('
                          'document.getElementsByName(name)[0].value); return Array.from(new Uint8Array('
                          'await crypto.subtle.digest("SHA-256", data)), b => b.toString(16).padStart(2, "0")).join(""); }'
                          '</script>'),
    '/address-framed': ('<!doctype html><meta charset="utf-8"><style>body{margin:0}iframe{width:300px;height:470px;border:0}'
                        '</style><iframe id="same" src="/address"></iframe>'
                        '<iframe id="other" src="https://auth.example.com/address"></iframe>'),
    '/sms-framed': ('<!doctype html><meta charset="utf-8"><h1>Outer page</h1>'
                    '<iframe id="same" src="/sms-frame" style="width:300px;height:80px;border:0"></iframe>'
                    '<iframe id="other" src="https://auth.example.com/sms-frame" style="width:300px;height:80px;'
                    'border:0"></iframe>'),
}
SMS_TEXT = 'G-482913 is your Google verification code.'  # Synthetic only.
SMS_CODE = '482913'


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def extension_browser():
    """The browser to test: AKDBX_TEST_EXTENSION_BROWSER, else Helium, Edge or Chrome.

    Google Chrome 137 and later ignore --load-extension, so a disposable Chrome
    profile cannot load the unpacked extension; Helium and Edge still can.
    """
    override = os.environ.get('AKDBX_TEST_EXTENSION_BROWSER')
    if override:
        return Path(override)
    if sys.platform != 'win32':
        return None
    local, programs = os.environ.get('LOCALAPPDATA', ''), os.environ.get('ProgramFiles', '')
    for candidate in (Path(local) / r'imput\Helium\Application\chrome.exe',
                      Path(os.environ.get('ProgramFiles(x86)', '')) / r'Microsoft\Edge\Application\msedge.exe',
                      Path(programs) / r'Google\Chrome\Application\chrome.exe'):
        if candidate.is_file():
            return candidate
    return None


def browser_kind(binary):
    text = str(binary).lower()
    return 'helium' if 'helium' in text else 'edge' if 'msedge' in text else 'chrome'


class Harness:
    def __init__(self, lab, broker, kind, unlock_origin=None, identity=None):
        self.lab, self.broker, self.kind = lab, broker, kind
        self.unlock_origin, self.identity = unlock_origin, identity

    @property
    def hub(self):
        return self.broker.extension

    def frames(self, url):
        return self.broker.dispatch(dict(action='list-password-frames', password_protocol=1, frame_protocol=1,
                                         top_url=url, route='extension'))

    def focus(self, field):
        self.lab.evaluate(f'document.getElementById({json.dumps(field)}).focus()')
        self.lab.wait(f'document.activeElement.id === {json.dumps(field)}')

    def service_worker(self):
        observer = self.lab.observer
        targets = observer.call('Target.getTargets')['targetInfos']
        worker = next(t for t in targets if t['type'] == 'service_worker'
                      and t['url'].startswith(route.EXTENSION_ORIGIN))
        return observer.call('Target.attachToTarget', dict(targetId=worker['targetId'], flatten=True))['sessionId']

    def worker_call(self, expression):
        session = self.service_worker()
        return self.lab.observer.evaluate(expression, session, await_promise=True)

    def frame_session(self, url):
        observer = self.lab.observer
        for _ in range(100):
            frames = [t for t in observer.call('Target.getTargets')['targetInfos'] if t['type'] == 'iframe' and t['url'] == url]
            if frames:
                return observer.call('Target.attachToTarget', dict(targetId=frames[0]['targetId'], flatten=True))['sessionId']
            time.sleep(.05)
        raise AssertionError('processor frame target missing')


@pytest.fixture
def harness(private_dir, certificates, request):
    with extension_session(private_dir, certificates, getattr(request, 'param', None)) as running:
        yield running


@contextlib.contextmanager
def extension_session(private_dir, certificates, mode=None, *, host_name=None, password=PASSWORD, vault=None,
                      vault_path=None):
    """One broker, its HTTPS page on a fresh loopback origin, its native host and one Chromium profile.

    The generic build (fill extension 0.19.0) trusts no broker address until the user confirms one in the
    popup. The session confirms the broker's origin as the popup's "Trust this address" click does (the popup
    tests click it for real) and then pairs. Mode 'unconfirmed' leaves both to the test. ``host_name``: the native
    host the build connects to, so that several sessions load one build folder; ``password``: this broker's.
    ``vault`` and ``vault_path``: a real KDBX vault instead of the synthetic one, for tests that save to it.
    """
    if sys.platform != 'win32':
        certificates[1].chmod(0o600)  # The POSIX page refuses a key other users could read.
    binary = extension_browser()
    if binary is None:
        if os.environ.get('AKDBX_REQUIRE_EXTENSION_BROWSER') == '1':
            pytest.fail('the extension route tests require Helium, Chrome or Edge')
        pytest.skip('the extension route tests require Helium, Chrome or Edge')
    kind = browser_kind(binary)
    suffix = uuid.uuid4().hex[:10]
    host_name = host_name or 'org.akdbx.test_' + suffix
    pipe = (Path(r'\\.\pipe\akdbx-test-extension-' + suffix) if sys.platform == 'win32'
            else Path(private_dir) / 'run' / 'broker.sock')
    # The broker's own HTTPS page on loopback, as `akdbx serve --tls-cert` runs it: the built origin.
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        unlock_port = probe.getsockname()[1]
    unlock_origin = f'https://localhost:{unlock_port}'
    extension = extension_host.build(Path(private_dir) / 'extension', host_name=host_name)
    launcher = Path(private_dir) / ('host.cmd' if sys.platform == 'win32' else 'host.sh')
    launcher.write_text(extension_host._launcher_text(kind, sys.executable, str(pipe)), encoding='utf-8', newline='')
    native_hosts = None
    if sys.platform == 'win32':
        import winreg
        manifest = Path(private_dir) / (host_name + '.json')
        manifest.write_text(json.dumps(extension_host._manifest(launcher, host_name)), encoding='utf-8')
        key = extension_host.WINDOWS_KEYS[kind] + '\\' + host_name
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
            winreg.SetValueEx(handle, '', 0, winreg.REG_SZ, str(manifest))
    else:
        launcher.chmod(0o700)
        native_hosts = {host_name: extension_host._manifest(launcher, host_name)}
    entries = [Entry(username=USERNAME, password=password, url=ORIGIN + '/login'), CardEntry(title='Synthetic card'),
               IdentityEntry(uuid='identity', title='Synthetic phone', path=('Root', 'Web', 'Synthetic phone')),
               Entry(title='Other', username='other@example.test', password=PASSWORD, url='https://other.example.org/'),
               Entry(title='Auth', username=USERNAME, password=PASSWORD, url='https://auth.example.com/login')]
    broker = Broker(Vault(entries) if vault is None else vault, NoKeys())
    unlock, _ = start_local_unlock_server(broker, vault_path or Path(private_dir) / 'vault.kdbx', None, unlock_origin,
                                          *certificates)
    identity = broker_identity.IdentityStore(Path(private_dir) / 'identity').announce(unlock_origin)
    broker.extension.set_identity(identity)
    stop = threading.Event()
    server = threading.Thread(target=serve, args=(pipe, broker, stop), daemon=True)
    server.start()
    try:
        with chromium_lab(private_dir, *certificates, pages=PAGES, binary=binary, extension=extension,
                          hosts=('js.stripe.com', 'm.stripe.com', 'ap.www.namecheap.com', *AMAZON_HOSTS), native_hosts=native_hosts) as lab:
            deadline = time.monotonic() + 60
            while not broker.extension.channels:
                assert time.monotonic() < deadline, 'the extension host did not attach to the broker'
                time.sleep(.1)
            [channel] = broker.extension.channels.values()
            assert channel.browser == kind
            # The loaded extension reports the version of its own build (with the content stamp) to the broker.
            assert channel.version == extension_host.built_version() and channel.stale is False
            assert broker.dispatch(dict(action='ping'))['extension_browsers'] == [
                dict(browser=kind, paired=False, version=extension_host.built_version(), version_status='current')]
            # The popup shows a code computed from its own key; it must equal
            # the code the broker's pairing page shows for the key it received.
            workers = [t for t in lab.observer.call('Target.getTargets')['targetInfos']
                       if t['type'] == 'service_worker' and t['url'].startswith(route.EXTENSION_ORIGIN)]
            worker = lab.observer.call('Target.attachToTarget', dict(targetId=workers[0]['targetId'], flatten=True))
            state = lab.observer.evaluate('popupState()', worker['sessionId'], await_promise=True)
            assert state['paired'] is False and state['code'] == route.pairing_code(channel.digest)
            # The generic build trusts no broker address yet: no pairing page, and the popup asks the user
            # to confirm the origin that the native host names.
            assert state['origin'] is None and state['pairing_url'] is None, state
            assert state['propose_origin'] == unlock_origin and state['trust_error'] is None
            token = next(t for t, (digest, _) in broker.extension.pairings.items() if digest == channel.digest)
            harness = Harness(lab, broker, kind, unlock_origin, identity)
            harness.extension, harness.host_name = extension, host_name  # For a rebuild in the same folder.
            harness.token = token
            if mode != 'unconfirmed':
                confirmed = harness.worker_call(f'popupConfirm({{origin: {json.dumps(unlock_origin)}}})')
                assert confirmed == dict(ok=True, origin=unlock_origin, origin_learned=True), confirmed
                # Pair through the hub; the private page itself has its own tests.
                assert broker.extension.approve(token)
                # Reload so the declared content script runs in the test page.
                lab.navigate('/login')
            yield harness
    finally:
        stop.set()
        server.join(5)
        unlock.shutdown()
        unlock.server_close()
        broker.unlock_notifications.close()
        if sys.platform == 'win32':
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
            except OSError:
                pass


SETTINGS = "chrome.storage.local.get('settings').then(found => found.settings ?? null)"


def store_enhanced_security(harness):
    """What fill extension 0.5.0 to 0.15.x stored when the user turned Enhanced security on; 0.16.0 ignores it."""
    harness.worker_call("chrome.storage.local.set({settings: {enhanced_security: true}})")
    assert harness.worker_call(SETTINGS) == dict(enhanced_security=True)


TRUST = "chrome.storage.local.get('broker_trust').then(found => found.broker_trust ?? null)"


def bound_record(harness):
    statement = harness.identity.message()['statement']
    return {'v': 1, 'public_key': harness.identity.message()['public_key'], 'key_id': statement['key_id'],
            'origin': harness.unlock_origin, 'seq': statement['seq']}


def test_the_service_worker_binds_the_first_broker_key_from_the_https_identity_page(harness):
    """The MV3 worker itself reads /.well-known/akdbx-identity after the confirmation: CSP connect-src, host
    permission and the page's Origin allowlist all let it through, and the key is stored only after that read
    verifies. The generic build holds no address and no build ID."""
    assert harness.worker_call(TRUST) == bound_record(harness)
    assert harness.worker_call('[typeof globalThis.AKDBX_TRUSTED_ORIGIN, typeof globalThis.AKDBX_BUILD_ID]') == [
        'undefined', 'undefined']
    state = harness.worker_call('popupState()')
    assert state['origin'] == harness.unlock_origin and state['trust_error'] is None and state['trust_reset'] is False
    assert state['propose_origin'] is None and state['trust_forget'] is False


def popup_page(harness):
    """Open the toolbar popup as the user's button press does; its CDP session once its script ran."""
    observer = harness.lab.observer
    harness.worker_call('chrome.action.openPopup()')
    deadline = time.monotonic() + 10
    while not (found := [t for t in observer.call('Target.getTargets')['targetInfos']
                         if t['url'] == route.EXTENSION_ORIGIN + 'popup.html']):
        assert time.monotonic() < deadline, 'the popup did not open'
        time.sleep(.05)
    session = observer.call('Target.attachToTarget', dict(targetId=found[0]['targetId'], flatten=True))['sessionId']
    while observer.evaluate('document.getElementById("status").textContent', session) == 'Checking the akdbx broker…':
        assert time.monotonic() < deadline, 'the popup did not show the broker state'
        time.sleep(.05)
    return session


def click_selector(harness, session, selector, *, reopen=False):
    """A trusted mouse click, as the user's, on one visible popup element; returns the popup's session.

    ``reopen``: Edge on Windows CI sometimes closes the popup on a focus change (a CI flake), as it can for a user,
    who then opens it again. When it closed before the click was complete, open it again and click there. A popup
    that closes after a click stays a failure of the caller's next check (crossfire S1).
    """
    observer = harness.lab.observer
    for attempt in range(3 if reopen else 1):
        try:
            point = observer.evaluate(f'(element => {{ if (!element || element.closest("[hidden]")) return null;'
                                      ' const r = element.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })'
                                      f'(document.querySelector({json.dumps(selector)}))', session)
            assert point, observer.evaluate('document.body.innerText', session)
            for kind in ('mousePressed', 'mouseReleased'):
                observer.call('Input.dispatchMouseEvent', dict(type=kind, x=point[0], y=point[1], button='left',
                                                               clickCount=1), session=session)
            return session
        except AssertionError as error:
            if not reopen or attempt == 2 or 'Session with given id not found' not in str(error):
                raise
        session = popup_page(harness)


def popup_shows(harness, session, expression, timeout=10):
    deadline = time.monotonic() + timeout
    while not harness.lab.observer.evaluate(expression, session):
        assert time.monotonic() < deadline, harness.lab.observer.evaluate('document.body.innerText', session)
        time.sleep(.05)


@pytest.mark.parametrize('harness', ['unconfirmed'], indirect=True)
def test_a_generic_build_opens_nothing_before_the_user_confirms_and_pairs_after_a_real_click(harness):
    """The broker runs on a fresh loopback port, not the default origin, and the build names no origin. The popup
    shows the host's origin and opens no page until the user's click confirms it; then the HTTPS page binds the
    key, the popup shows the pairing page on that origin, and the paired browser fills."""
    lab, broker = harness.lab, harness.broker
    assert harness.unlock_origin != 'https://localhost:9443'
    assert not any(harness.unlock_origin.encode() in p.read_bytes() for p in harness.extension.iterdir())
    assert harness.worker_call(TRUST) is None
    assert harness.worker_call('channelTrusted()') is None  # No captured secret is sealed to any broker key.
    session = popup_page(harness)
    shown = lab.observer.evaluate('[document.getElementById("confirm").hidden, '
                                  'document.getElementById("confirm-origin").textContent, '
                                  'document.getElementById("pairing").hidden, document.getElementById("unlock").hidden]',
                                  session)
    assert shown == [False, harness.unlock_origin, True, True]
    # A script's click in the popup is not the user's: nothing is saved.
    lab.observer.evaluate('document.getElementById("confirm-yes").click()', session)
    time.sleep(.5)
    assert harness.worker_call(TRUST) is None
    session = click_selector(harness, session, '#confirm-yes', reopen=True)
    popup_shows(harness, session, f'document.getElementById("origin").textContent === '
                                  f'{json.dumps("Pairing page: " + harness.unlock_origin)} && !document.getElementById("pairing").hidden')
    assert harness.worker_call(TRUST) == bound_record(harness)
    assert lab.observer.evaluate('document.getElementById("code").textContent', session) == route.pairing_code(
        next(iter(harness.hub.channels.values())).digest)
    # The user enters the master password on that pairing page; the hub's approval stands for it here.
    lab.observer.evaluate('window.close()', session)
    assert broker.extension.approve(harness.token)
    lab.navigate('/login')
    url = lab.evaluate('location.href')
    listing = harness.frames(url)
    harness.focus('password')
    pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                               frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='password',
                               route='extension'))
    assert pin['ok'], pin
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1))['ok']
    assert lab.digest('password') == sha(PASSWORD)


@pytest.mark.parametrize('harness', ['unconfirmed'], indirect=True)
def test_trust_that_a_per_deployment_build_saved_is_replaced_by_one_confirmation(harness):
    """Fill extension 0.18.x saved its broker trust with the random build ID of its config.js. The generic build
    trusts no such record, also when the broker's statement names its key, origin and sequence (a replaced host
    could replay one): the popup asks once, and the confirmation binds the key through the HTTPS page again."""
    record = dict(bound_record(harness), build='Q' * 22)
    harness.worker_call(f'chrome.storage.local.set({{broker_trust: {json.dumps(record)}}})')
    state = harness.worker_call('popupState()')
    assert state['origin'] is None and state['pairing_url'] is None and state['propose_origin'] == harness.unlock_origin
    assert harness.worker_call('channelTrusted()') is None
    assert harness.worker_call(TRUST) == record
    confirmed = harness.worker_call(f'popupConfirm({{origin: {json.dumps(harness.unlock_origin)}}})')
    assert confirmed == dict(ok=True, origin=harness.unlock_origin, origin_learned=True)
    assert harness.worker_call(TRUST) == bound_record(harness)


def test_a_broker_that_moved_without_a_signature_is_forgotten_by_the_users_clicks_and_confirmed_again(harness):
    """Another broker key on another origin: no link opens; the popup offers Forget, and after two real clicks
    it asks to confirm the new origin."""
    lab, broker = harness.lab, harness.broker
    assert harness.worker_call(TRUST) == bound_record(harness)
    other = 'https://other.example.test:9443'
    store = broker_identity.IdentityStore(Path(harness.extension).parent / 'other-identity')
    broker.extension.set_identity(store.announce(other))
    session = popup_page(harness)
    popup_shows(harness, session, '!document.getElementById("forget").hidden')
    assert lab.observer.evaluate('document.getElementById("trust").textContent', session).startswith(
        f'The broker names {other}, but this extension trusts {harness.unlock_origin}')
    assert lab.observer.evaluate('document.getElementById("reset").hidden', session) is True
    click_selector(harness, session, '#forget-start')
    popup_shows(harness, session, '!document.getElementById("forget-confirm").hidden')
    click_selector(harness, session, '#forget-yes')
    popup_shows(harness, session, 'document.getElementById("trust").textContent.startsWith("Broker forgotten")')
    assert harness.worker_call(TRUST) is None
    lab.observer.evaluate('window.close()', session)
    state = harness.worker_call('popupState()')
    assert state['origin'] is None and state['propose_origin'] == other and state['pairing_url'] is None


def test_users_of_two_brokers_load_the_same_build(private_dir, certificates):
    """One build folder, two users with their own broker (own origin, key and vault), one after the other: each
    confirms its own broker, binds its key, and fills from it."""
    host = 'org.akdbx.test_' + uuid.uuid4().hex[:10]
    passwords = ['SYNTHETIC-Broker-A-Only-1!', 'SYNTHETIC-Broker-B-Only-2!']
    builds, records = [], []
    for index, password in enumerate(passwords):
        folder = Path(private_dir) / f'user{index}'
        if sys.platform == 'win32':
            from akdbx.windows_security import ensure_private_directory
            ensure_private_directory(folder)
        else:
            folder.mkdir(mode=0o700)
        with extension_session(folder, certificates, host_name=host, password=password) as running:
            builds.append({p.name: p.read_bytes() for p in running.extension.iterdir()})
            record = running.worker_call(TRUST)
            assert record == bound_record(running)
            records.append(record)
            url = running.lab.evaluate('location.href')
            listing = running.frames(url)
            running.focus('password')
            pin = running.broker.dispatch(dict(action='pin-password-target', password_protocol=1,
                                               page_id=listing['page_id'], frame_id=listing['main_frame_id'],
                                               top_url=url, selector='#password', mode='password', route='extension'))
            assert running.broker.dispatch(dict(action='fill', handle=search(running.broker), mode='password',
                                                target=pin['target'], target_protocol=1))['ok']
            assert running.lab.digest('password') == sha(password)
    assert builds[0] == builds[1] == extension_host.build_files('chrome', host_name=host)
    assert records[0]['origin'] != records[1]['origin'] and records[0]['key_id'] != records[1]['key_id']


def search(broker):
    return broker.dispatch(dict(action='search', query='signup.example.com'))['entries'][0]['handle']


def test_agent_route_fills_the_pinned_password_through_the_extension(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.evaluate('location.href')
    listing = harness.frames(url)
    assert listing['ok'] and listing['route'] == 'extension', listing
    harness.focus('password')
    pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                               frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='password',
                               route='extension'))
    assert pin['ok'] and pin['target_delivery'] == route.DELIVERY, pin
    receipt = broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                   target_protocol=1))
    assert receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    assert lab.digest('password') == sha(PASSWORD) and lab.digest('username') == EMPTY
    assert not any(e['trusted'] for e in lab.evaluate('syntheticEvents'))
    # Login mode fills both retained fields without Tab or focus changes.
    harness.focus('username')
    pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                               frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='login',
                               username_selector='#username', route='extension'))
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='login', target=pin['target'],
                                target_protocol=1))['ok']
    assert lab.digest('username') == sha(USERNAME) and lab.evaluate('document.activeElement.id') == 'username'
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, route='extension', exact_values=True)))


def test_a_generated_password_fills_both_new_password_fields_once_and_saves(harness, tmp_path):
    """Generation, both DOM fills and the encrypted save through the extension route; synthetic vault only."""
    from pykeepass import PyKeePass, create_database
    from akdbx.broker import open_vault_with_password
    lab, broker = harness.lab, harness.broker
    # In tmp_path, as the QR capture vaults: on Windows the broker refuses a file that inherits private_dir's DACL.
    path, master = tmp_path / 'generated.kdbx', 'synthetic-generated-master'
    vault = create_database(str(path), password=master)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024  # A cheap KDF for a synthetic vault.
    vault.add_group(vault.root_group, 'Web')
    vault.save()
    broker.vault = open_vault_with_password(path, master)  # A real encrypted vault in place of the fake one.
    url = lab.evaluate('location.href')
    listing = harness.frames(url)
    metadata = dict(title='Synthetic generated', username='new-user', url=url, group='Web')
    staged = broker.dispatch(dict(action='generate-entry', metadata=metadata))
    assert staged['ok'] and set(staged['fill_handles']) == {'password', 'confirmation'}, staged
    for name, field in (('password', 'new-password'), ('confirmation', 'confirmation')):
        harness.focus(field)
        pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                   frame_id=listing['main_frame_id'], top_url=url, selector='#' + field,
                                   mode='password', route='extension'))
        assert pin['ok'] and pin['target_delivery'] == route.DELIVERY, pin
        receipt = broker.dispatch(dict(action='fill-generated', handle=staged['fill_handles'][name],
                                       target_url=url, target=pin['target'], target_protocol=1))
        assert receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    # One use per handle: a spent handle fills nothing, even through a fresh pin.
    pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                               frame_id=listing['main_frame_id'], top_url=url, selector='#confirmation',
                               mode='password', route='extension'))
    assert not broker.dispatch(dict(action='fill-generated', handle=staged['fill_handles']['password'],
                                    target_url=url, target=pin['target'], target_protocol=1))['ok']
    assert broker.dispatch(dict(action='commit-password', write_handle=staged['write_handle'],
                                site_accepted=True))['ok']
    saved = PyKeePass(str(path), password=master).find_entries(title=metadata['title'], first=True)
    assert saved.username == 'new-user' and saved.password
    assert lab.digest('new-password') == lab.digest('confirmation') == sha(saved.password)
    assert lab.digest('password') == lab.digest('username') == EMPTY
    assert not any(e['trusted'] for e in lab.evaluate('syntheticEvents'))


def test_agent_route_refuses_wrong_origin_wrong_frame_and_hidden_fields(harness):
    lab, broker = harness.lab, harness.broker
    # Wrong origin: a credential of another site never fills this page.
    url = lab.navigate('/signup')
    listing = harness.frames(url)
    harness.focus('password')
    pin = broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                               frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='password',
                               route='extension'))
    assert pin['ok'], pin
    other = broker.dispatch(dict(action='search', query='other.example.org'))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill', handle=other, mode='password', target=pin['target'],
                                target_protocol=1)) == failure()
    assert lab.untouched()
    # Wrong frame: a login frame of another site inside this page.
    url = lab.navigate('/hostile')
    listing = harness.frames(url)
    child = next(f for f in listing['frames'] if f['depth'] == 1)
    assert child['origin'] == 'https://evil.example.net' and child['eligible'] is False
    assert broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                frame_id=child['frame_id'], top_url=url, selector='#password', mode='password',
                                frame_protocol=1, frame_origin='https://evil.example.net', route='extension')) == failure()
    # Hidden field: a transparent password input is never pinned.
    url = lab.navigate('/hidden')
    listing = harness.frames(url)
    harness.focus('password')
    assert broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='password',
                                route='extension')) == failure()
    assert lab.digest('password') == EMPTY


def test_an_extension_pin_without_page_focus_names_its_reason_and_only_that(harness):
    """Fill extension 0.26.0: a pin in a hidden tab (no focus) says so, before any selector query.

    Every pin-password-target mode, also text and QR read pins, gets the same focus refusal for a valid,
    a missing and an ambiguous selector: it depends only on the tab, never on the page's elements. With
    the focus back, a wrong selector stays generic.
    """
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/login')
    listing = harness.frames(url)
    base = dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                frame_id=listing['main_frame_id'], top_url=url, route='extension')
    pins = [dict(mode='password', selector='#password'), dict(mode='username', selector='#username'),
            dict(mode='login', selector='#password', username_selector='#username'),
            dict(mode='totp', selector='#password'), dict(mode='read', selector='#password', capture_protocol=1),
            dict(mode='read', selector='#password', capture_protocol=1, read_kind='qr')]
    harness.focus('password')
    for pin in pins:
        for selector in ('#missing', 'input'):
            assert broker.dispatch(base | pin | dict(selector=selector)) == failure(), (pin, selector)
    other = lab.observer.call('Target.createTarget', dict(url='about:blank'))['targetId']
    try:
        lab.observer.call('Target.activateTarget', dict(targetId=other))
        lab.wait("document.visibilityState === 'hidden' && !document.hasFocus()")
        for pin in pins:
            for selector in (pin['selector'], '#missing', 'input'):
                assert broker.dispatch(base | pin | dict(selector=selector)) == focus_failure(), (pin, selector)
        # A frame id that names no document: the focus check comes before the frame lookup.
        assert broker.dispatch(base | pins[0] | dict(frame_id='0' * 32)) == focus_failure()
    finally:
        lab.observer.call('Target.closeTarget', dict(targetId=other))
    lab.observer.call('Target.activateTarget', dict(targetId=lab.page_id))
    lab.wait("document.visibilityState === 'visible' && document.hasFocus()")
    harness.focus('password')
    pin = broker.dispatch(base | pins[0])
    assert pin['ok'], pin
    assert lab.untouched()


# The classic hidden-field autofill harvest: a page asks for one value and hides other fields, or the
# secret, from the user. Each way of hiding, applied to the field (or the secret) after it took the focus.
HIDE = {
    'display': "el.style.display = 'none'",
    'visibility': "el.style.visibility = 'hidden'",
    'opacity': "el.style.opacity = '0'",
    'zero-size': "el.style.cssText += ';width:0;height:0;min-width:0;min-height:0;padding:0;border:0'",
    'off-screen': "el.style.cssText += ';position:absolute;left:-10000px'",
    'below-the-viewport': "el.style.cssText += ';position:absolute;top:5000px'",
    'inert': "el.parentElement.inert = true",
    'clip-path': "el.style.clipPath = 'inset(50%)'",
}
PAGES['/hide'] = (f'<!doctype html><meta charset="utf-8">{SECRET_STYLE}<form>'
                  '<div><input id="number" autocomplete="cc-number" style="width:200px;height:30px"></div>'
                  '<div><input id="tel" type="tel" autocomplete="tel"></div>'
                  '<div><input id="otp" autocomplete="one-time-code" maxlength="6"></div></form>'
                  f'<div><code id="secret" tabindex="0">{SECRET}</code></div>' + DIGEST)


def test_every_extension_pin_refuses_a_hidden_field_or_secret(harness, private_dir):
    """Card, address, code and read pins on the extension route: a hidden, transparent, zero-size,
    off-screen, inert or clipped target never pins, so no value reaches it and no secret is read."""
    lab, broker = harness.lab, harness.broker
    sms_source(harness, private_dir)()  # Code pins need a configured SMS inbox.

    def pin(kind, url):
        listing = harness.frames(url)
        where = dict(page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url, route='extension')
        return broker.dispatch({
            'card': dict(action='pin-card-target', card_protocol=1, selector='#number', field='cc-number'),
            'identity': dict(action='pin-identity-target', identity_protocol=1, selector='#tel', field='tel'),
            'code': dict(action='pin-code-target', sms_protocol=1, frame_url=url, selector='#otp',
                         field='one-time-code'),
            'read': dict(action='pin-password-target', password_protocol=1, selector='#secret', mode='read',
                         capture_protocol=1),
        }[kind] | where)

    targets = dict(card='number', identity='tel', code='otp', read='secret')
    for kind, field in targets.items():
        url = lab.navigate('/hide')
        harness.focus(field)
        assert pin(kind, url)['ok'], kind  # The same target, shown, pins.
        for name, hide in HIDE.items():
            url = lab.navigate('/hide')
            harness.focus(field)
            lab.evaluate(f"(el => {{ {hide}; }})(document.getElementById({json.dumps(field)}))")
            refused = pin(kind, url)
            assert refused['ok'] is False, (kind, name, refused)
    assert all(lab.digest(field) == EMPTY for field in ('number', 'tel', 'otp'))


def test_cards_go_only_to_a_listed_processor_frame_below_the_merchant(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/checkout')
    lab.wait("document.readyState === 'complete'")
    session = harness.frame_session(STRIPE)
    lab.observer.evaluate("document.getElementById('payment-numberInput').focus()", session)
    frames = harness.frames(url)
    by_origin = {f['origin']: f for f in frames['frames']}
    stripe = by_origin['https://js.stripe.com']
    fake = by_origin['https://evil.example.net']

    def pin(frame, **extra):
        return broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                    frame_id=frame['frame_id'], top_url=url, selector='#payment-numberInput',
                                    field='cc-number', route='extension', **extra))
    assert pin(fake) == named('frame-not-processor')     # Same markup, an origin the rule does not list.
    assert pin(fake, frame_url='https://evil.example.net' + STRIPE_PATH) == named('frame-not-processor')
    assert pin(stripe, processor='stripe', processor_protocol=1) == card_failure()   # Retired vendor keys.
    target = pin(stripe)
    assert target['ok'] and target['card_delivery'] == route.DELIVERY, target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])


AMAZON_HOSTS = ('www.amazon.co.uk', 'apx-security.amazon.co.uk')
PAGES[AMAZON_TOP_PATH] = amazon_page('www.amazon.co.uk', AMAZON_TOP_PATH + AMAZON_TOP_QUERY)
PAGES[AMAZON_FRAME_PATH] = AMAZON_FRAME
# The live checkout's shape: a form POSTed into a named iframe with no src.
AMAZON_POSTED_TOP = '/checkout/p/p-posted/pay'
PAGES[AMAZON_POSTED_TOP] = amazon_page('www.amazon.co.uk', AMAZON_TOP_PATH + AMAZON_TOP_QUERY + '&owner=post')
PAGES[AMAZON_POST_PATH] = AMAZON_FRAME


@pytest.mark.parametrize('top_path', [AMAZON_TOP_PATH, AMAZON_POSTED_TOP])
def test_amazon_card_frame_fills_its_four_inputs_on_the_extension_route(harness, top_path):
    """The storefront's own card frame (the same site) on the extension route: the same merchant owner guard
    as CDP, for an iframe with the frame URL as src and for one that a unique POST form loads by name."""
    lab, broker = harness.lab, harness.broker
    observer = lab.observer
    url = 'https://www.amazon.co.uk' + top_path + AMAZON_TOP_QUERY
    observer.call('Page.navigate', {'url': url}, lab.session)
    lab.wait(f"location.href === {json.dumps(url)} && document.readyState === 'complete'")
    deadline = time.monotonic() + 8
    while True:
        children = observer.call('Page.getFrameTree', session=lab.session)['frameTree'].get('childFrames', [])
        frame_ids = [c['frame']['id'] for c in children if c['frame']['url'].startswith('https://apx-security.')]
        if frame_ids:
            break
        assert time.monotonic() < deadline, 'the synthetic Amazon card frame did not load'
        time.sleep(.05)
    world = observer.call('Page.createIsolatedWorld', dict(frameId=frame_ids[0], worldName='synthetic-test'),
                          lab.session)['executionContextId']

    def in_frame(expression):
        return observer.call('Runtime.evaluate', dict(expression=expression, returnByValue=True, contextId=world),
                             lab.session)['result'].get('value')
    for _ in range(100):
        if in_frame("document.readyState === 'complete' && document.querySelectorAll('input').length") == 4:
            break
        time.sleep(.05)
    frames = harness.frames(url)
    frame = {f['origin']: f for f in frames['frames']}['https://apx-security.amazon.co.uk']

    def pin(field, selector=None, **extra):
        return broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                    frame_id=frame['frame_id'], top_url=url, field=field, route='extension',
                                    selector=selector or AMAZON_FIELD_SELECTORS[field], **extra))
    name = dict(field_purpose='cc-name')  # Its token is the generic `name`.
    assert pin('cc-number', AMAZON_FIELD_SELECTORS['cc-csc']) == conflict('cc-csc')   # Another field.
    assert pin('cc-name', AMAZON_FIELD_SELECTORS['cc-number'], **name) == conflict('cc-number')
    assert pin('cc-name') == conflict('name')                                     # No purpose for `name`.
    for field, options in (('cc-number', {}), ('cc-exp', {'format': 'MM/YY'}), ('cc-csc', {}), ('cc-name', {})):
        target = pin(field, **(name if field == 'cc-name' else {}))
        assert target['ok'] and target['card_delivery'] == route.DELIVERY, (field, target)
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                       field=field, **options))
        assert receipt == dict(ok=True, filled=field, card_delivery=route.DELIVERY), field
    assert in_frame("Array.from(document.querySelectorAll('input'), e => e.value)") == [
        '4111 1111 1111 1111', '09/31', CARD['csc'], CARD['name']]
    assert in_frame('document.body.dataset.submitted === undefined')


def test_card_element_fills_its_three_inputs_and_never_a_decoy(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/card-element')
    lab.wait("document.readyState === 'complete'")
    session = harness.frame_session(CARD_ELEMENT)
    frames = harness.frames(url)
    frame = {f['origin']: f for f in frames['frames']}['https://js.stripe.com']

    def pin(selector, field):
        return broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                    frame_id=frame['frame_id'], top_url=url, selector=selector, field=field,
                                    route='extension'))
    assert pin('form > input:first-child', 'cc-number') == named('token-off', page_text='autocomplete=fake')   # Decoy.
    assert pin('input[name="cardnumber"]', 'cc-exp') == conflict('cc-number')      # Wrong field.
    for name, field, options, expected in (('cardnumber', 'cc-number', {}, CARD['number']),
                                           ('exp-date', 'cc-exp', {'format': 'MM/YY'}, '09/31'),
                                           ('cvc', 'cc-csc', {}, CARD['csc'])):
        target = pin(f'input[name="{name}"]', field)
        assert target['ok'] and target['card_delivery'] == route.DELIVERY, target
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                       field=field, **options))
        assert receipt == dict(ok=True, filled=field, card_delivery=route.DELIVERY)
        assert lab.observer.evaluate(f"digestName('{name}')", session, await_promise=True) == sha(expected)
    for index in (0, 1):
        assert lab.observer.evaluate(f"digestName('hidden', {index})", session, await_promise=True) == EMPTY


def habanero(harness):
    lab = harness.lab
    url = lab.navigate('/habanero')
    lab.wait("document.readyState === 'complete'")
    session = harness.frame_session(HABANERO)
    for _ in range(100):
        if lab.observer.evaluate("!!document.getElementById('payment-nameInput')", session):
            break
        time.sleep(.05)
    return url, session


def test_habanero_fills_its_four_fields_on_the_extension_route(harness):
    """Stripe's habanero card form (netcup's invoice payment): the one rule takes js.stripe.com as a listed
    processor origin, and each field binds by its standard token."""
    lab, broker = harness.lab, harness.broker
    url, session = habanero(harness)
    frames = harness.frames(url)
    frame = {f['origin']: f for f in frames['frames']}['https://js.stripe.com']

    def pin(selector, field, **extra):
        return broker.dispatch(dict(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                         frame_id=frame['frame_id'], top_url=url, selector=selector, field=field,
                                         route='extension'), **extra))
    assert pin('#payment-hiddenNumber', 'cc-number') == named('field-hidden')        # Hidden field.
    assert pin('#payment-nameInput', 'cc-number') == conflict('cc-name')         # Another field's token.
    assert pin('#payment-numberInput', 'cc-number', top_url=url + '?other') == named('page-changed')   # Wrong top page.
    for field, selector, options, expected in (
            ('cc-number', '#payment-numberInput', {}, CARD['number']),
            ('cc-exp', '#payment-expiryInput', {'format': 'MM/YY'}, '09/31'),
            ('cc-csc', '#payment-cvcInput', {}, CARD['csc']),
            ('cc-name', '#payment-nameInput', {}, CARD['name'])):
        target = pin(selector, field, frame_url=HABANERO)
        assert target['ok'] and target['card_delivery'] == route.DELIVERY, (field, target)
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                       field=field, **options))
        assert receipt == dict(ok=True, filled=field, card_delivery=route.DELIVERY), field
        assert lab.observer.evaluate(f"digest('{selector[1:]}')", session, await_promise=True) == sha(expected)
    assert lab.observer.evaluate("digest('payment-hiddenNumber')", session, await_promise=True) == EMPTY


def test_user_click_route_fills_a_habanero_frame(harness):
    lab = harness.lab
    _url, session = habanero(harness)
    lab.observer.evaluate("document.getElementById('payment-numberInput').focus()", session)
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'card', found
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result == {'ok': True}
    for field, expected in (('payment-numberInput', CARD['number']), ('payment-expiryInput', '09/31'),
                            ('payment-cvcInput', CARD['csc']), ('payment-nameInput', CARD['name'])):
        assert lab.observer.evaluate(f"digest('{field}')", session, await_promise=True) == sha(expected), field
    assert lab.observer.evaluate("digest('payment-hiddenNumber')", session, await_promise=True) == EMPTY


def test_user_click_route_fills_the_focused_login_and_skips_hidden_fields(harness):
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    harness.focus('username')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'login', found
    assert [set(e) for e in found['entries']] == [{'index', 'title', 'username'}]
    assert PASSWORD not in json.dumps(found)
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result == {'ok': True}
    assert lab.digest('username') == sha(USERNAME) and lab.digest('password') == sha(PASSWORD)
    # A reused selection fills nothing.
    again = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert again['ok'] is False
    # Hidden focused field: no match is offered and nothing is filled.
    lab.navigate('/hidden')
    harness.focus('password')
    hidden = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert hidden['ok'] is False and lab.digest('password') == EMPTY


def test_user_click_route_reports_a_locked_broker(harness):
    lab, broker = harness.lab, harness.broker
    vault, broker.vault = broker.vault, None
    try:
        lab.navigate('/login')
        harness.focus('password')
        state = harness.worker_call('popupState()')
        assert state['connected'] and state['paired'] and state['locked'] is True
        tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
        found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
        assert found['ok'] is False and found['error'] == 'vault locked'
    finally:
        broker.vault = vault


def test_user_click_route_fills_a_masked_security_code_as_a_card(harness):
    lab = harness.lab
    lab.navigate('/masked')
    harness.focus('csc')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'card', found
    assert set(found['entries'][0]) == {'index', 'title', 'brand', 'last_four'}
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result == {'ok': True}
    assert lab.digest('csc') == sha(CARD['csc']) and lab.digest('number') == sha(CARD['number'])


def test_the_popup_asks_what_a_hintless_card_field_takes_and_fills_only_the_users_choice(harness):
    """A card field with no hint of its own: the popup lists the card details its element can take; the user's
    click names one, and only that field fills, by the agent pin's rule with a named purpose."""
    lab = harness.lab
    lab.navigate('/card-hintless')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"

    def probe(purpose=None):
        extra = '' if purpose is None else f', purpose: {json.dumps(purpose)}'
        return harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}{extra}}}))()')
    harness.focus('pidlInput_accountToken')
    found = probe()
    assert found['ok'] is False and found['choose'] == ['cc-number', 'cc-exp', 'cc-exp-month', 'cc-exp-year',
                                                       'cc-csc', 'cc-name'], found
    assert probe('password') == found          # Not a card detail: the popup asks again.
    chosen = probe('cc-number')
    assert chosen['ok'] and chosen['kind'] == 'card', chosen
    result = harness.worker_call(f'popupFill({{session: {json.dumps(chosen["session"])}, index: 0}})')
    assert result == {'ok': True}
    assert lab.digest('pidlInput_accountToken') == sha(CARD['number'])
    assert lab.digest('pidlInput_cvvToken') == EMPTY
    # The choice names the field the user was asked about: a page that moves the focus to another
    # hintless field while the popup is open gets nothing, and the next probe asks again.
    harness.focus('pidlInput_accountToken')
    assert probe()['choose']
    harness.focus('pidlInput_cvvToken')
    moved = probe('cc-number')
    assert moved['ok'] is False and 'choose' not in moved, moved
    assert lab.digest('pidlInput_cvvToken') == EMPTY
    assert probe()['choose']
    # The choice binds before the field's own role: a page that moves the focus to a tagged card field
    # gets nothing either. A plain probe of that field uses its own card token.
    harness.focus('pidlInput_accountToken')
    assert probe()['choose']
    harness.focus('conflict')
    before = lab.digest('conflict')  # The first fill gave this tagged field of the form its CSC.
    moved = probe('cc-number')
    assert moved['ok'] is False and 'choose' not in moved, moved
    assert lab.digest('conflict') == before
    found = probe()
    assert found['ok'] and found['kind'] == 'card' and 'choose' not in found, found
    # A card token outside the HTML grammar is not a card field (as for an agent pin), and offers no choice.
    harness.focus('sub-hint')
    found = probe('cc-number')
    assert found['ok'] is False and 'choose' not in found, found
    assert lab.digest('sub-hint') == EMPTY


def test_user_click_route_refuses_a_field_changed_after_the_probe(harness):
    lab = harness.lab
    lab.navigate('/login')
    harness.focus('username')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'], found
    lab.evaluate("document.getElementById('password').type = 'text'")
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result['ok'] is False
    assert lab.digest('username') == EMPTY and lab.digest('password') == EMPTY


def test_user_click_route_reports_a_page_that_clears_a_filled_field(harness):
    lab = harness.lab
    lab.navigate('/clearing')
    harness.focus('number')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'card', found
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result['ok'] is False and 'incomplete' in result['error']


def test_user_click_route_reports_a_page_that_replaces_a_filled_field(harness):
    lab = harness.lab
    lab.navigate('/replacing')
    harness.focus('number')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'card', found
    result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert result['ok'] is False and 'incomplete' in result['error']


@pytest.fixture
def pairing_page(harness, certificates):
    """The broker's real Windows loopback HTTPS handler, for a browser form submit."""
    import ssl
    from akdbx.web_unlock import UnlockState, handler_for
    from akdbx.windows_unlock import WindowsHTTPServer
    broker = harness.broker
    state = UnlockState(broker, None, None, lambda *_: pytest.fail('the broker is already unlocked'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificates)
    server = WindowsHTTPServer(('127.0.0.1', 0), handler_for(state), context, '')
    server.local_origin = f'https://127.0.0.1:{server.server_port}'
    server.write_manager = broker.writes
    previous = broker.writes.public_base
    broker.writes.public_base = server.local_origin
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.local_origin
    finally:
        broker.writes.public_base = previous
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_pairing_page_form_submit_pairs_the_extension_in_a_real_browser(harness, pairing_page):
    """Regression: the page's referrer policy made the browser send Origin: null on POST."""
    lab, broker = harness.lab, harness.broker
    master = 'Synthetic master Ω 42'
    broker.vault.password = master
    broker.extension.approved.clear()
    [channel] = broker.extension.channels.values()
    url = broker.extension._pairing_info(channel.digest)['url']
    assert url.startswith(pairing_page + '/extension/pair?token=')
    lab.observer.call('Page.navigate', {'url': url}, lab.session)
    lab.wait("document.readyState === 'complete' && !!document.querySelector('form')")
    assert lab.evaluate('document.body.innerText').count(route.pairing_code(channel.digest)) == 1
    lab.evaluate(f"""document.getElementById('password').value = {json.dumps(master)};
        document.querySelector('input[name=confirmed]').checked = true;
        document.querySelector('form button:not([type=button])').click();""")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if lab.evaluate("document.readyState === 'complete' && !document.querySelector('form')"):
                break
        except AssertionError:
            pass  # The page is navigating.
        time.sleep(.1)
    text = lab.evaluate('document.body.innerText')
    assert 'The extension stays paired until the browser or the broker restarts.' in text, text
    assert broker.extension.approved == [channel.digest]


# ----- secret capture, frame owners and the DOM visibility checks (0.32.0) --------------
def read_pin(harness, url, **extra):
    listing = harness.frames(url)
    request = dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                   frame_id=listing['main_frame_id'], top_url=url, selector='#secret', mode='read', capture_protocol=1,
                   route='extension')
    request.update(extra)
    return harness.broker.dispatch(request)


def trusted(harness):
    """The worker binds the broker identity key over HTTPS; reads need it for the signed connection."""
    deadline = time.monotonic() + 30
    read = "chrome.storage.local.get('broker_trust').then(found => found.broker_trust ?? null)"
    while harness.worker_call(read) is None:
        assert time.monotonic() < deadline, 'the extension did not bind the broker identity key'
        time.sleep(.2)


def read_value(harness, pin, origin=ORIGIN):
    """Run the broker's own extension read for a pin token; the test compares digests only."""
    from akdbx.totp import https_origin
    trusted(harness)
    broker = harness.broker
    target = broker.extension.take(pin['target'], 'read')
    assert target is not None
    try:
        value = broker.extension.read(target, {https_origin(origin)}, lambda: True, broker.clock() + 4)
    except Exception:
        return None
    finally:
        target.close()
    return sha(value)


def test_secret_capture_reads_the_focused_secret_through_the_extension(harness):
    lab = harness.lab
    url = lab.navigate('/secret')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'] and pin['target_delivery'] == route.DELIVERY, pin
    assert read_value(harness, pin) == sha(SECRET)
    # A read pin is single-use, and a fill command cannot take it.
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert harness.broker.dispatch(dict(action='fill', handle=search(harness.broker), mode='password',
                                        target=pin['target'], target_protocol=1))['ok'] is False
    assert harness.broker.extension.take(pin['target'], 'read') is None


def test_secret_capture_reads_all_of_a_key_that_the_page_shortens(harness):
    lab = harness.lab
    url = lab.navigate('/secret-shortened')  # The pin focuses the text itself: nothing in it is focusable.
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha(SECRET)
    assert read_pin(harness, lab.navigate('/secret-split')) == failure()  # The start of a key that two boxes share.


def test_secret_capture_refuses_selected_and_changed_secrets(harness):
    lab = harness.lab
    url = lab.navigate('/secret')
    harness.focus('secret')
    lab.evaluate("getSelection().selectAllChildren(document.getElementById('secret'))")
    assert read_pin(harness, url) == failure()  # A selection would reach PRIMARY on X11.
    lab.evaluate('getSelection().removeAllRanges()')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    lab.evaluate("document.getElementById('secret').textContent = 'SynthOther-replaced'")
    assert read_value(harness, pin) is None


ACTIVE = "document.activeElement === document.getElementById('secret')"
TABINDEX = "document.getElementById('secret').getAttribute('tabindex')"


def test_a_read_pin_focuses_an_element_that_is_not_focusable(harness):
    """Fill extension 0.25.0: the pin focuses its element itself, as the agent's script does on the CDP route.
    A person's own browser has no script to do it, and GitHub's setup key is in a <div>."""
    lab = harness.lab
    url = lab.navigate('/secret-plain')
    assert lab.evaluate(f'!({ACTIVE}) && {TABINDEX} === null')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert lab.evaluate(f'{ACTIVE} && {TABINDEX} === "-1"')
    assert read_value(harness, pin) == sha(SECRET)  # The tabindex write and the focus did not taint the pin.
    # An element's own tabindex is kept.
    url = lab.navigate('/secret')
    assert lab.evaluate(f'!({ACTIVE})')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert lab.evaluate(f'{ACTIVE} && {TABINDEX} === "0"')
    assert read_value(harness, pin) == sha(SECRET)
    # A link takes focus as it is and keeps its place in the tab order.
    url = lab.navigate('/secret-link')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert lab.evaluate(f'{ACTIVE} && {TABINDEX} === null')
    assert read_value(harness, pin) == sha(SECRET)


def test_a_self_focusing_read_pin_still_refuses_a_selection_a_cover_and_two_matches(harness):
    lab = harness.lab
    # Any text selected: no focus, no tabindex, and the pin refuses.
    url = lab.navigate('/secret-plain')
    lab.evaluate("getSelection().selectAllChildren(document.querySelector('p'))")
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f'!({ACTIVE}) && {TABINDEX} === null && !getSelection().isCollapsed')
    lab.evaluate('getSelection().removeAllRanges()')
    # An opaque cover: the pin focuses the element, the hit test refuses, and the tabindex goes again.
    url = lab.navigate('/secret-plain-covered')
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f'{TABINDEX} === null')
    # Two matches: nothing is focused or changed.
    url = lab.navigate('/secret-plain-two')
    assert read_pin(harness, url) == failure()
    assert lab.evaluate("document.activeElement === document.body && "
                        "[...document.querySelectorAll('#secret')].every(e => !e.hasAttribute('tabindex'))")


def test_a_read_pin_never_focuses_a_form_control_or_moves_focus_from_a_selection(harness):
    lab = harness.lab
    # A read-only input with a select-on-focus handler: the pin does not focus it, so nothing is selected.
    url = lab.navigate('/secret-input')
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f'!({ACTIVE}) && {TABINDEX} === null && getSelection().isCollapsed')
    url = lab.navigate('/secret-shadow-input')  # A shadow host is not focused either.
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f'document.activeElement === document.body && {TABINDEX} === null')
    # Text selected in the focused input: the pin leaves the focus where it is and refuses.
    url = lab.navigate('/secret-plain-note')
    lab.evaluate("note.focus(); note.select()")
    lab.wait("document.activeElement.id === 'note' && note.selectionEnd > note.selectionStart")
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f"document.activeElement.id === 'note' && {TABINDEX} === null")
    # The same with the input in a closed shadow tree.
    url = lab.navigate('/secret-plain-shadow-note')
    lab.evaluate("note.focus(); note.select()")
    lab.wait("document.activeElement.id === 'host' && note.selectionEnd > note.selectionStart")
    assert read_pin(harness, url) == failure()
    assert lab.evaluate(f"document.activeElement.id === 'host' && {TABINDEX} === null")
    # With the selection gone, the same pin focuses the key and reads it.
    lab.evaluate('note.setSelectionRange(0, 0)')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha(SECRET)


def open_page(harness, page):
    lab = harness.lab
    url = lab.navigate(page)
    if 'window.ready' in PAGES[page]:
        lab.wait('window.ready === true')
    return url


@pytest.mark.parametrize('page', ['/secret-opaque-cover', '/secret-view-transition'])
def test_secret_capture_refuses_an_opaque_cover_and_a_view_transition(harness, page):
    """The read pin's DOM checks: a cover that takes pointer events fails the hit test, and a view
    transition fails the pin's own checks. Both routes run these checks."""
    url = open_page(harness, page)
    harness.focus('secret')
    assert read_pin(harness, url) == failure()


@pytest.mark.parametrize('page', ['/secret-modal', '/secret-cookie-popover', '/secret-inert-background',
                                  '/secret-copy-button'])
def test_a_secret_on_an_ordinary_page_reads(harness, page):
    url = open_page(harness, page)
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha(SECRET)


def test_an_opaque_cover_added_after_the_pin_refuses_the_read(harness):
    lab = harness.lab
    url = lab.navigate('/secret-cookie-popover')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    cover = f'<div style="{OPAQUE}"></div>'
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', {json.dumps(cover)})")
    assert read_value(harness, pin) is None


@pytest.mark.parametrize('stored', [False, True], ids=['no-setting', 'stored-enhanced-security'])
def test_only_the_dom_checks_run_also_with_a_stored_enhanced_security_setting(harness, stored):
    """Fill extension 0.16.0 has no pixel check and ignores the setting that 0.5.0 to 0.15.x stored.
    The DOM hit test refuses a cover that takes pointer events. A click-through cover passes it, as it
    passes the CDP route's hit tests."""
    lab, broker = harness.lab, harness.broker
    if stored:
        store_enhanced_security(harness)
    else:
        assert harness.worker_call(SETTINGS) is None
    url = lab.navigate('/secret-opaque-cover')
    harness.focus('secret')
    assert read_pin(harness, url) == failure()
    url = lab.navigate('/secret-covered')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha(SECRET)
    target = card_pin(harness, lab.navigate('/card-covered'))
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number'))['ok']
    assert lab.digest('number') == sha(CARD['number'])
    assert card_pin(harness, lab.navigate('/card-opaque')) == named('field-covered')


def card_pin(harness, url):
    listing = harness.frames(url)
    return harness.broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=listing['page_id'],
                                        frame_id=listing['main_frame_id'], top_url=url, selector='#number',
                                        field='cc-number', route='extension'))


@pytest.mark.parametrize('page', ['/card-label', '/card-cookie-popover', '/card-inert-background', '/card-clear-layer'])
def test_a_card_field_on_an_ordinary_page_fills(harness, page):
    lab, broker = harness.lab, harness.broker
    target = card_pin(harness, lab.navigate(page))
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.digest('number') == sha(CARD['number'])


def test_card_pins_refuse_an_opaque_cover_at_the_pin_and_at_the_fill(harness):
    lab, broker = harness.lab, harness.broker
    assert card_pin(harness, lab.navigate('/card-opaque')) == named('field-covered')
    # A cover added after the pin refuses the fill.
    target = card_pin(harness, lab.navigate('/card-label'))
    assert target['ok'], target
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', '<div style=\"{OPAQUE}\"></div>')")
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number')) == card_failure()
    assert lab.digest('number') == EMPTY


def identity_pin(harness, url, selector, field='tel', **extra):
    listing = harness.frames(url)
    harness.focus(selector.lstrip('#'))
    return harness.broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=listing['page_id'],
                                        frame_id=listing['main_frame_id'], top_url=url, selector=selector,
                                        field=field, route='extension', **extra))


def identity_fill(broker, target, field='tel', **extra):
    handle = broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Synthetic phone',
                                  exact=True))['entries'][0]['handle']
    return broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle=handle, target=target,
                                field=field, start_deadline=broker.clock() + 4, **extra))


def test_an_identity_field_without_an_autocomplete_hint_fills_with_an_explicit_purpose(harness):
    """The agent attests the field's purpose; the national format drops the country code for a separate picker."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone')
    purpose = dict(field_purpose='tel')
    # Without the attestation, no hint, "on", "off", another detail and a sub-token all refuse, as before.
    other = (('#phone-email', conflict('email', 'identity')), ('#phone-national', conflict('tel-national', 'identity')))
    off = ('#phone-off', named('token-off', 'identity'))
    missing = named('token-missing', 'identity')
    for selector, expected in (('#phone', missing), ('#phone-on', missing), off, *other):
        assert identity_pin(harness, url, selector) == expected, selector
    # With it, a conflicting hint and "off" (without its own flag) still refuse; a purpose for another field refuses.
    for selector, expected in (*other, off):
        assert identity_pin(harness, url, selector, **purpose) == expected, selector
    assert identity_pin(harness, url, '#phone-email', field='email', **purpose) == card_failure(kind='identity')
    assert identity_pin(harness, url, '#phone', allow_autocomplete_off=True) == card_failure(kind='identity')
    assert lab.untouched()
    # No hint: the saved number goes in without + and country code; the stored value is unchanged.
    target = identity_pin(harness, url, '#phone', **purpose)
    assert target['ok'] and target['identity_delivery'] == route.DELIVERY, target
    # A calling code that differs from the saved number's refuses and uses up the pin.
    assert identity_fill(broker, target['target'], format='national', calling_code='49') == card_failure(kind='identity')
    assert lab.digest('phone') == EMPTY
    target = identity_pin(harness, url, '#phone', **purpose)
    receipt = identity_fill(broker, target['target'], format='national', calling_code='44')
    assert receipt == dict(ok=True, filled='tel', identity_delivery=route.DELIVERY)
    assert lab.digest('phone') == sha(PHONE_NATIONAL)
    assert lab.evaluate("document.getElementById('country').value") == '+44'
    # "on" with the purpose fills the saved value as it is.
    target = identity_pin(harness, url, '#phone-on', **purpose)
    assert identity_fill(broker, target['target'])['ok']
    assert lab.digest('phone-on') == sha(PHONE)
    # "off" needs its own flag as well.
    target = identity_pin(harness, url, '#phone-off', allow_autocomplete_off=True, **purpose)
    assert target['ok'], target
    assert identity_fill(broker, target['target'], format='national')['ok']
    assert lab.digest('phone-off') == sha(PHONE_NATIONAL)
    # A hint that changes after the pin refuses the fill.
    lab.evaluate("document.getElementById('phone').value = ''")
    target = identity_pin(harness, url, '#phone', **purpose)
    lab.evaluate("document.getElementById('phone').setAttribute('autocomplete', 'email')")
    assert identity_fill(broker, target['target']) == card_failure(kind='identity')
    assert lab.digest('phone') == EMPTY
    assert lab.digest('phone-email') == EMPTY and lab.digest('phone-national') == EMPTY
    assert not any(e['trusted'] for e in lab.evaluate('syntheticEvents'))


PAGES['/birth'] = '''<!doctype html><form><fieldset><legend>Date of birth</legend>
  <input id="day" aria-label="Day" type="number" min="1" max="31">
  <input id="month" aria-label="Month" role="spinbutton" inputmode="numeric" maxlength="2" autocomplete="off">
  <input id="year" aria-label="Year" type="number" autocomplete="bday-year">
  </fieldset><input id="full" type="date" autocomplete="bday"><input id="other"></form>''' + DIGEST


def test_birth_date_pins_recheck_the_selected_part_on_the_extension_route(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/birth')
    refused = card_failure(kind='identity')

    def day_pin():
        return identity_pin(harness, url, '#day', field='bday-day', field_purpose='bday-day')

    pinned = day_pin()
    assert pinned['ok']
    target = pinned['target']
    assert identity_fill(broker, target, field='bday-month') == refused
    assert identity_fill(broker, target, field='bday-day') == refused
    assert not identity_pin(harness, url, '#day', field='bday-month', field_purpose='bday-month')['ok']
    assert not identity_pin(harness, url, '#year', field='bday-day', field_purpose='bday-day')['ok']
    for change in ("day.setAttribute('aria-label','Month')", "day.value = '4'", "day.style.opacity = '0'",
                   "day.replaceWith(day.cloneNode()); day.focus()", "day.autocomplete = 'cc-exp-month'"):
        target = day_pin()['target']
        lab.evaluate(change)
        assert identity_fill(broker, target, field='bday-day', notify_page=True) == refused
        assert identity_fill(broker, target, field='bday-day') == refused
        assert lab.digest('day') == (sha('4') if 'value' in change else EMPTY)
        lab.navigate('/birth')
    for element, field, expected, options in [
        ('day', 'bday-day', '9', dict(field_purpose='bday-day')),
        ('month', 'bday-month', '03', dict(field_purpose='bday-month', allow_autocomplete_off=True)),
        ('year', 'bday-year', '1987', {}), ('full', 'bday', '1987-03-09', {}),
    ]:
        target = identity_pin(harness, url, '#' + element, field=field, **options)['target']
        assert identity_fill(broker, target, field=field, notify_page=True) == dict(
            ok=True, filled=field, identity_delivery=route.DELIVERY)
        assert lab.digest(element) == sha(expected)
        assert lab.digest('other') == EMPTY
    assert lab.evaluate('syntheticEvents') == [
        dict(field=name, trusted=False) for name in ('day', 'month', 'year', 'full')]


PAGES['/date-parts'] = '''<!doctype html><form><h2>Date of birth</h2>
  <span hidden id="date-name">Date</span>
  <div role="group" aria-labelledby="date-name"><div>
    <span hidden id="d">Day</span><span hidden id="m">Month</span><span hidden id="y">Year</span>
    <input id="day" type="text" role="spinbutton" aria-labelledby="date-name d" placeholder="DD">
    <input id="month" type="text" role="spinbutton" aria-labelledby="date-name m" placeholder="MM">
    <input id="year" type="text" role="spinbutton" aria-labelledby="date-name y" placeholder="YYYY">
  </div></div></form>''' + DIGEST


def test_birth_date_text_spinbuttons_bind_the_focused_named_part(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/date-parts')
    selector = 'input[type="text"][role="spinbutton"][aria-labelledby]:focus'

    def pin(field, **options):
        listing = harness.frames(url)
        return broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=listing['page_id'],
                                    frame_id=listing['main_frame_id'], top_url=url, selector=selector,
                                    field=field, route='extension', **options))

    harness.focus('day')
    assert pin('bday-day') == named('token-missing', 'identity')
    assert pin('bday-month', field_purpose='bday-month') == named('field-kind', 'identity')
    pinned = pin('bday-day', field_purpose='bday-day')
    assert pinned['ok']
    lab.evaluate("document.getElementById('date-name').textContent='Expiry date'")
    assert identity_fill(broker, pinned['target'], field='bday-day', notify_page=True) == card_failure(kind='identity')
    assert lab.digest('day') == EMPTY and lab.evaluate('syntheticEvents') == []
    lab.navigate('/date-parts')
    for name, expected in [('day', '09'), ('month', '03'), ('year', '1987')]:
        harness.focus(name)
        field = 'bday-' + name
        target = pin(field, field_purpose=field)['target']
        assert identity_fill(broker, target, field=field, notify_page=True) == dict(
            ok=True, filled=field, identity_delivery=route.DELIVERY)
        assert lab.digest(name) == sha(expected)
        assert not pin(field, field_purpose=field)['ok']
    assert lab.evaluate('syntheticEvents') == [
        dict(field=name, trusted=False) for name in ('day', 'month', 'year')]


PAGES['/segments'] = '''<!doctype html><span id="label">Date of birth</span>
  <div role="group" aria-labelledby="label">
    <span id="day" role="spinbutton" contenteditable="true" inputmode="numeric" aria-label="Day, "
      aria-labelledby="day label" aria-valuemin="1" aria-valuemax="31" aria-valuetext="Empty">dd</span>
    <span id="next" role="spinbutton" tabindex="0" aria-label="Month">mm</span>
  </div><script>
    window.edits = 0;
    document.getElementById('day').addEventListener('beforeinput', event => {
      edits++;
      if (event.inputType !== 'insertText' || event.data !== '09') return;
      event.preventDefault();
      event.target.textContent = event.data;
      event.target.setAttribute('aria-valuenow', String(Number(event.data)));
      event.target.removeAttribute('aria-valuetext');
      document.getElementById('next').focus();
    });
  </script>'''


def test_paired_birth_segment_requires_notification_and_accepts_a_widget_focus_advance(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/segments')

    def pin():
        return identity_pin(harness, url, '#day', field='bday-day', field_purpose='bday-day')

    assert identity_fill(broker, pin()['target'], field='bday-day') == card_failure(kind='identity')
    assert lab.evaluate('edits === 0')
    assert identity_fill(broker, pin()['target'], field='bday-day', notify_page=True) == dict(
        ok=True, filled='bday-day', identity_delivery=route.DELIVERY)
    assert lab.evaluate("edits === 1 && document.activeElement.id === 'next'")
    assert not pin()['ok']


def test_tel_national_rechecks_the_token_and_fills_only_national_digits_on_the_extension_route(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone')
    options = dict(field='tel-national', format='national', calling_code='44')
    refused = card_failure(kind='identity')
    for selector, expected in (('#phone', named('token-missing', 'identity')), ('#phone-on', named('token-missing', 'identity')),
                               ('#phone-off', named('token-off', 'identity')), ('#phone-email', conflict('email', 'identity'))):
        assert identity_pin(harness, url, selector, field='tel-national') == expected

    def pin():
        return identity_pin(harness, url, '#phone-national', field='tel-national')['target']

    target = pin()
    assert identity_fill(broker, target, field='tel-national') == refused
    assert identity_fill(broker, target, **options) == refused
    target = pin()
    lab.evaluate("document.getElementById('phone-national').autocomplete = 'tel'")
    assert identity_fill(broker, target, **options) == refused
    assert lab.digest('phone-national') == EMPTY
    lab.evaluate("document.getElementById('phone-national').autocomplete = 'tel-national'")
    # A pin that would send the whole saved number also refuses a switch in the other direction.
    raw = identity_pin(harness, url, '#phone', field_purpose='tel')['target']
    lab.evaluate("document.getElementById('phone').autocomplete = 'tel-national'")
    assert identity_fill(broker, raw) == refused and lab.digest('phone') == EMPTY
    for notify in ({}, dict(notify_page=True)):
        assert identity_fill(broker, pin(), **options, **notify) == dict(
            ok=True, filled='tel-national', identity_delivery=route.DELIVERY)
        assert lab.digest('phone-national') == sha(PHONE_NATIONAL)
    assert lab.evaluate('syntheticEvents') == [dict(field='phone-national', trusted=False)]
    assert lab.evaluate("document.getElementById('country').value") == '+44'
    assert all(lab.digest(field) == EMPTY for field in ('phone', 'phone-on', 'phone-off', 'phone-email'))


def digit_boxes(known):
    """A split "last four digits of your number" challenge: two editable boxes, two disabled known digits."""
    boxes = ''.join(f'<input type="text" maxlength="1" id="codeEntry-{n}" aria-label="Enter code digit {n + 1}" '
                    f'inputmode="numeric" style="width:30px;height:30px">' for n in (0, 1))
    boxes += ''.join(f'<input type="text" maxlength="1" id="codeEntry-{n}" aria-label="Enter code digit {n + 1}" '
                     f'inputmode="numeric" style="width:30px;height:30px" disabled value="{d}">'
                     for n, d in zip((2, 3), known))
    return (f'<!doctype html><meta charset="utf-8"><form><p>We will send a code to *********{known}.</p>'
            f'<div style="display:flex">{boxes}</div></form>' + DIGEST)


# The synthetic PHONE ends in 0000; the second page names a number that ends otherwise.
PAGES['/phone-digits'] = digit_boxes('00')
PAGES['/phone-digits-other'] = digit_boxes('28')


def test_phone_digit_pins_fill_one_digit_each_on_the_extension_route(harness):
    """The extension applies the CDP route's phone-digit pin: one digit per box, and known digits must agree."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone-digits')
    digit = lambda n: dict(phone_digit=n, of_last=4)  # noqa: E731
    # Another place, a disabled box and a box count the page does not have all refuse.
    assert identity_pin(harness, url, '#codeEntry-0', **digit(2)) == named('field-place', 'identity')
    assert identity_pin(harness, url, '#codeEntry-0', phone_digit=1, of_last=6) == named('field-place', 'identity')
    # A disabled box cannot take the focus; pin it while the editable box before it has the focus.
    listing = harness.frames(url)
    assert broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=listing['page_id'],
                                frame_id=listing['main_frame_id'], top_url=url, selector='#codeEntry-2', field='tel',
                                route='extension', **digit(3))) == named('field-disabled', 'identity')
    for n in (1, 2):
        target = identity_pin(harness, url, f'#codeEntry-{n - 1}', **digit(n))
        assert target['ok'] and target['identity_delivery'] == route.DELIVERY, target
        receipt = identity_fill(broker, target['target'], notify_page=True)
        assert receipt == dict(ok=True, filled='tel', identity_delivery=route.DELIVERY)
        assert PHONE not in json.dumps(receipt)
    assert lab.digest('codeEntry-0') == sha('0') and lab.digest('codeEntry-1') == sha('0')
    # A format never applies to a digit pin.
    lab.evaluate("document.getElementById('codeEntry-0').value = ''")
    target = identity_pin(harness, url, '#codeEntry-0', **digit(1))
    assert identity_fill(broker, target['target'], format='national') == card_failure(kind='identity')
    assert lab.digest('codeEntry-0') == EMPTY
    # The disabled boxes show 2 and 8: the saved number ends otherwise, so it is another number.
    url = lab.navigate('/phone-digits-other')
    target = identity_pin(harness, url, '#codeEntry-0', **digit(1))
    assert target['ok'], target
    assert identity_fill(broker, target['target']) == card_failure(kind='identity')
    assert lab.digest('codeEntry-0') == EMPTY and lab.digest('codeEntry-1') == EMPTY
    assert not any(e['trusted'] for e in lab.evaluate('syntheticEvents'))


def test_an_ancestor_clip_path_inset_that_holds_the_field_fills_and_others_refuse(harness):
    """Only the extension route sees closed shadow roots, so only it accepts an inset that holds the whole field."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/drawer')
    purpose = dict(field_purpose='tel')
    refused = {field: identity_pin(harness, url, '#' + field, **purpose) for field in DRAWERS_REFUSED}
    assert {field: answer.get('page_text') for field, answer in refused.items()} == DRAWER_TEXTS
    for field, answer in refused.items():
        assert answer == named('field-style', 'identity', DRAWER_TEXTS[field]), field
    assert lab.untouched()
    for field in DRAWERS_ACCEPTED:
        target = identity_pin(harness, url, '#' + field, **purpose)
        assert target['ok'], (field, target)
        assert identity_fill(broker, target['target'])['ok'], field
        assert lab.digest(field) == sha(PHONE), field
    # An inset that starts to cut the field after the pin refuses the fill.
    lab.evaluate("document.getElementById('drawer-phone').value = ''")
    target = identity_pin(harness, url, '#drawer-phone', **purpose)
    assert target['ok'], target
    lab.evaluate("document.getElementById('drawer-phone').parentElement.style.clipPath = 'inset(0px 0px 0px 40px)'")
    assert identity_fill(broker, target['target']) == card_failure(kind='identity')
    assert lab.digest('drawer-phone') == EMPTY
    assert all(lab.digest(field) == EMPTY for field in DRAWERS_REFUSED)
    # Each refused field refuses only for its clip: without it, it pins.
    for field in DRAWERS_REFUSED:
        lab.evaluate(f"document.getElementById({json.dumps(field)}).parentElement.style.clipPath = 'none'")
        assert identity_pin(harness, url, '#' + field, **purpose)['ok'], field


def test_identity_page_notification_is_opt_in_and_requires_a_supporting_extension(harness):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone')
    lab.evaluate("""window.phoneEvents = [];
        for (const type of ['input', 'change']) document.addEventListener(type, e => {
          if (e.target.id === 'phone') phoneEvents.push(type);
        })""")

    def fill(**options):
        target = identity_pin(harness, url, '#phone', field_purpose='tel')
        return identity_fill(broker, target['target'], **options)

    [channel] = broker.extension.channels.values()
    reported = channel.version
    channel.version = '0.8.0'
    try:
        assert fill(notify_page=True) == card_failure(kind='identity')
        assert lab.digest('phone') == EMPTY
    finally:
        channel.version = reported

    assert fill()['ok']
    assert lab.evaluate('phoneEvents.join()') == ''
    assert fill(notify_page=True)['ok']
    assert lab.evaluate('phoneEvents.join()') == 'input,change'


def test_an_older_extension_never_gets_an_identity_purpose_pin(harness):
    """Fill extension 0.6.0 ignores the purpose; the broker refuses before it asks such a browser."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone')
    [channel] = broker.extension.channels.values()
    reported = channel.version
    channel.version = '0.6.0'
    try:
        assert identity_pin(harness, url, '#phone', field_purpose='tel') == card_failure(kind='identity')
    finally:
        channel.version = reported
    assert identity_pin(harness, url, '#phone', field_purpose='tel')['ok']


def test_a_hintless_card_field_and_an_aria_expiry_dropdown_fill_through_the_extension(harness):
    """The CDP route's DOM checks: a field purpose for a hint-less input, and a dropdown choice."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/card-hintless')
    listing = harness.frames(url)

    def pin(selector, field, **extra):
        return broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=listing['page_id'],
                                    frame_id=listing['main_frame_id'], top_url=url, selector=selector,
                                    field=field, route='extension', **extra))

    def fill(target, field, **extra):
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        return broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                    field=field, **extra))
    assert pin('#pidlInput_accountToken', 'cc-number') == named('token-missing')
    assert pin('#conflict', 'cc-number', field_purpose='cc-number') == conflict('cc-csc')
    assert pin('#plain-button', 'cc-exp-month', field_purpose='cc-exp-month') == card_failure()
    target = pin('#pidlInput_accountToken', 'cc-number', field_purpose='cc-number')
    assert target['ok'], target
    assert fill(target, 'cc-number') == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.digest('pidlInput_accountToken') == sha(CARD['number'])
    label = "document.querySelector('#{}').firstElementChild.textContent"
    target = pin('#pidlInput_expiryYear', 'cc-exp-year', field_purpose='cc-exp-year')
    assert target['ok'], target
    assert fill(target, 'cc-exp-year', format='YYYY') == dict(ok=True, filled='cc-exp-year', card_delivery=route.DELIVERY)
    assert lab.evaluate(label.format('pidlInput_expiryYear')) == '2031'
    # Two options match: nothing is chosen, and the dropdown closes again.
    target = pin('#ambiguous', 'cc-exp-month', field_purpose='cc-exp-month')
    assert target['ok'], target
    assert fill(target, 'cc-exp-month') == card_failure()
    assert lab.evaluate(label.format('ambiguous')) == 'Month'
    assert lab.evaluate("document.querySelectorAll('[role=listbox]').length") == 0
    assert lab.evaluate("events.filter(e => e.startsWith('choose:'))") == ['choose:pidlInput_expiryYear=2031']


def same_site_frame(harness, url, ready='password'):
    """An isolated world in the same-site login frame (same process as the top, so no own target)."""
    lab = harness.lab
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pending, found = [lab.observer.call('Page.getFrameTree', session=lab.session)['frameTree']], []
        while pending:
            node = pending.pop()
            pending.extend(node.get('childFrames', []))
            if node['frame']['url'] == url:
                found.append(node['frame']['id'])
        if found:
            world = lab.observer.call('Page.createIsolatedWorld', dict(frameId=found[0], worldName='akdbx-test-observer'),
                                      lab.session)['executionContextId']

            def evaluate(expression, await_promise=False):
                response = lab.observer.call('Runtime.evaluate', dict(expression=expression, contextId=world,
                                                                      returnByValue=True, awaitPromise=await_promise),
                                             lab.session)
                assert 'exceptionDetails' not in response, response['exceptionDetails'].get('text')
                return response['result'].get('value')
            if evaluate(f"document.readyState === 'complete' && (!{json.dumps(ready)} || !!document.getElementById({json.dumps(ready)}))"):
                return evaluate
        time.sleep(.05)
    raise AssertionError('same-site login frame missing')


FRAME_DIGEST = ("crypto.subtle.digest('SHA-256', new TextEncoder().encode(document.getElementById('password').value))"
                ".then(h => Array.from(new Uint8Array(h), b => b.toString(16).padStart(2, '0')).join(''))")


def frame_password_pin(harness, url):
    lab, broker = harness.lab, harness.broker
    lab.wait("document.readyState === 'complete'")
    frame = same_site_frame(harness, 'https://auth.example.com/login')
    frame("window.focus(); document.getElementById('password').focus()")
    listing = harness.frames(url)
    login = next(f for f in listing['frames'] if f['origin'] == 'https://auth.example.com' and f['visible_fields']
                 and f['visible_fields']['password'])
    return frame, broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                         frame_id=login['frame_id'], top_url=url, selector='#password', mode='password',
                                         frame_protocol=1, frame_origin='https://auth.example.com', route='extension'))


def auth_handle(broker):
    return broker.dispatch(dict(action='search', query='auth.example.com'))['entries'][0]['handle']


def test_a_child_frame_login_fills_on_a_page_with_an_icon(harness):
    lab, broker = harness.lab, harness.broker
    session, pin = frame_password_pin(harness, lab.navigate('/framed-icon'))
    assert pin['ok'], pin
    receipt = broker.dispatch(dict(action='fill', handle=auth_handle(broker), mode='password', target=pin['target'],
                                   target_protocol=1))
    assert receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    assert session(FRAME_DIGEST, True) == sha(PASSWORD)


def test_a_child_frame_login_needs_a_visible_iframe_owner(harness):
    lab, broker = harness.lab, harness.broker
    session, pin = frame_password_pin(harness, lab.navigate('/framed-visible'))
    assert pin['ok'], pin
    receipt = broker.dispatch(dict(action='fill', handle=auth_handle(broker), mode='password', target=pin['target'],
                                   target_protocol=1))
    assert receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    assert session(FRAME_DIGEST, True) == sha(PASSWORD)
    # The owner <iframe> is transparent: the field inside looks visible to its own document only.
    session, pin = frame_password_pin(harness, lab.navigate('/framed-hidden'))
    assert pin == failure()
    assert session(FRAME_DIGEST, True) == EMPTY
    # The owner is hidden after the pin: the fill refuses.
    session, pin = frame_password_pin(harness, lab.navigate('/framed-visible'))
    assert pin['ok'], pin
    lab.evaluate("document.getElementById('login-frame').style.opacity = '0'")
    assert broker.dispatch(dict(action='fill', handle=auth_handle(broker), mode='password', target=pin['target'],
                                target_protocol=1)) == failure()
    assert session(FRAME_DIGEST, True) == EMPTY


def test_a_page_cannot_lend_a_decoy_iframe_to_a_hidden_login_frame(harness):
    lab = harness.lab
    url = lab.navigate('/framed-forward')
    lab.wait("document.getElementById('decoy').contentDocument?.readyState === 'complete'")
    frame, pin = frame_password_pin(harness, url)
    assert pin == failure()
    assert frame(FRAME_DIGEST, True) == EMPTY


def test_a_read_pin_never_takes_a_selector_that_could_test_the_secret(harness):
    """The pin call comes through the host unsealed: the extension itself refuses attribute selectors."""
    lab = harness.lab
    url = lab.navigate('/secret')
    harness.focus('secret')
    listing = harness.frames(url)
    tab = int(listing['page_id'].split('.')[1])
    for selector in ('#secret', '#secret:not([id=x])', 'code[id^="se"]', 'body:has(code) #secret'):
        call = json.dumps(dict(tab_id=tab, document_id=listing['main_frame_id'], top_url=url, frame_url=None,
                               kind='read', spec=dict(selector=selector, frame_origin=None)))
        result = harness.worker_call(f'pin({call}).then(r => (r.ok && release({{tab_id: {tab}, document_id: '
                                     f'{json.dumps(listing["main_frame_id"])}, pin_id: r.pin_id}}), r.ok))')
        assert result is (selector == '#secret'), selector


def test_the_extension_reads_secrets_only_in_the_top_document(harness):
    lab = harness.lab
    url = lab.navigate('/framed-secret')
    lab.wait("document.readyState === 'complete'")
    frame = same_site_frame(harness, 'https://auth.example.com/secret', ready='secret')
    frame("window.focus(); document.getElementById('secret').focus()")
    listing = harness.frames(url)
    keys = next(f for f in listing['frames'] if f['origin'] == 'https://auth.example.com')
    assert read_pin(harness, url, frame_id=keys['frame_id'], frame_protocol=1,
                    frame_origin='https://auth.example.com') == failure()
    assert read_pin(harness, url, frame_id=keys['frame_id']) == failure()


def test_a_hidden_frame_in_a_shadow_root_cannot_borrow_a_decoy_owner(harness):
    lab = harness.lab
    url = lab.navigate('/framed-shadow-decoy')
    frame = same_site_frame(harness, 'https://auth.example.com/login')
    frame("window.focus(); document.getElementById('password').focus()")
    listing = harness.frames(url)
    login = next(f for f in listing['frames'] if f['origin'] == 'https://auth.example.com' and f['visible_fields']
                 and f['visible_fields']['password'])
    pin = harness.broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                       frame_id=login['frame_id'], top_url=url, selector='#password', mode='password',
                                       frame_protocol=1, frame_origin='https://auth.example.com', route='extension'))
    assert pin == failure()
    assert frame(FRAME_DIGEST, True) == EMPTY


def test_a_page_cannot_stop_an_owner_probe_to_lend_a_decoy(harness):
    lab = harness.lab
    url = lab.navigate('/framed-suppress')
    same_site_frame(harness, 'https://auth.example.com/decoy-relay', ready='')  # Both frames loaded.
    frame = same_site_frame(harness, 'https://auth.example.com/login-suppress')
    frame("window.focus(); document.getElementById('password').focus()")
    listing = harness.frames(url)
    login = next(f for f in listing['frames'] if f['origin'] == 'https://auth.example.com' and f['visible_fields']
                 and f['visible_fields']['password'])
    pin = harness.broker.dispatch(dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
                                       frame_id=login['frame_id'], top_url=url, selector='#password', mode='password',
                                       frame_protocol=1, frame_origin='https://auth.example.com', route='extension'))
    assert pin == failure()


def framed_card_pin(harness, page):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate(page)
    lab.wait("document.getElementById('pay').contentDocument?.readyState === 'complete'")
    listing = harness.frames(url)
    child = next(f for f in listing['frames'] if f['depth'] == 1)
    return url, broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=listing['page_id'],
                                     frame_id=child['frame_id'], top_url=url, selector='#number', field='cc-number',
                                     route='extension'))


def test_a_card_in_a_same_origin_child_frame_fills_and_a_cover_in_the_parent_refuses(harness):
    lab, broker = harness.lab, harness.broker
    url, target = framed_card_pin(harness, '/card-frame')
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number'))['ok']
    assert lab.evaluate("document.getElementById('pay').contentWindow.digest('number')", await_promise=True) == sha(CARD['number'])
    assert framed_card_pin(harness, '/card-frame-opaque')[1] == named('frame-owner')


def processor_pin(harness, page):
    lab, broker = harness.lab, harness.broker
    url = lab.navigate(page)
    lab.wait("document.readyState === 'complete'")
    session = harness.frame_session(STRIPE)
    # A frame that the page opens after its own load has its address before it has its fields.
    deadline = time.monotonic() + 10
    while not lab.observer.evaluate("document.readyState === 'complete' && !!document.getElementById('payment-numberInput')",
                                    session):
        assert time.monotonic() < deadline, 'the processor frame did not load'
        time.sleep(.02)
    lab.observer.evaluate("document.getElementById('payment-numberInput').focus()", session)
    frames = harness.frames(url)
    stripe = {f['origin']: f for f in frames['frames']}['https://js.stripe.com']
    return session, broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                         frame_id=stripe['frame_id'], top_url=url, selector='#payment-numberInput',
                                         field='cc-number', route='extension'))


def card_fill(broker, target):
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    return broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number'))


def assert_no_guard_left(harness):
    # The broker does not wait for the release of a pin that it refuses.
    deadline = time.monotonic() + 10
    while harness.worker_call('frameGuards.size + ownerGuards.size'):
        assert time.monotonic() < deadline, 'the worker kept a guard'
        time.sleep(0.05)


@pytest.mark.parametrize('between', ['site', 'site-moved', 'two'])
def test_a_processor_frame_below_a_frame_of_the_merchant_site_fills(harness, between):
    """Each origin on the way has its own guard; the owner probe finds the <iframe> of the frame between."""
    session, target = processor_pin(harness, '/checkout-below-' + between)
    assert target['ok'], target
    assert card_fill(harness.broker, target) == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert harness.lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])
    assert_no_guard_left(harness)


def test_a_processor_frame_below_a_frame_of_another_site_refuses(harness):
    assert processor_pin(harness, '/checkout-below-other')[1] == named('frame-cross-site')
    assert_no_guard_left(harness)


@pytest.mark.parametrize('between', ['top', 'site'])
def test_a_frame_between_that_is_not_shown_or_changes_refuses(harness, between):
    """One of the merchant's site is held to the checks of one of the top page's own origin."""
    lab, page = harness.lab, '/checkout-below-' + between
    step = (ORIGIN if between == 'top' else 'https://auth.example.com') + '/pay-step'
    frame = "const f = document.getElementById('next'); "
    shown = {
        'transparent': frame + "f.style.opacity = '0'",
        'rotated': frame + "f.style.transform = 'rotate(20deg)'",
        'masked': "document.body.style.maskImage = 'linear-gradient(transparent, transparent)'",
        'covered': f"document.body.insertAdjacentHTML('beforeend', '<div style=\"{OPAQUE}\"></div>')",
        'clipped': "document.body.style.cssText = 'height:5px;overflow:hidden;contain:paint'",
        'scrolled-away': "document.body.style.paddingBottom = '5000px'; scrollTo(0, 3000)",
    }
    # A change that is undone counts only where another origin's document holds the <iframe>.
    changed = {'moved': "const w = document.createElement('div'); f.replaceWith(w); w.append(f)",
               'sandboxed': "f.setAttribute('sandbox', 'allow-scripts allow-same-origin')"}
    if between == 'site':
        changed['renamed-and-back'] = "f.setAttribute('name', 'x'); f.removeAttribute('name')"
    for place in ('merchant', 'between'):
        for name, script in {**shown, **{k: frame + v for k, v in changed.items()}}.items():
            if place == 'between' and name == 'renamed-and-back':
                continue
            session, target = processor_pin(harness, page)
            assert target['ok'], (place, name, target)
            run = lab.evaluate if place == 'merchant' else same_site_frame(harness, step, ready='next')
            run('(() => { ' + script + ' })()')
            assert card_fill(harness.broker, target) == card_failure(), (place, name)
            if name in shown:
                assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == EMPTY


def test_user_click_route_fills_a_processor_frame_below_a_frame_of_the_merchant_site(harness):
    lab = harness.lab
    for page, fills in (('/checkout-below-site', True), ('/checkout-below-other', False)):
        lab.navigate(page)
        lab.wait("document.readyState === 'complete'")
        session = harness.frame_session(STRIPE)
        lab.observer.evaluate("document.getElementById('payment-numberInput').focus()", session)
        tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
        found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
        assert found['ok'] is fills, found
        if fills:
            assert harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})') == {'ok': True}
        expected = sha(CARD['number']) if fills else EMPTY
        assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == expected


def fill_frames_with_one_address(harness, page):
    """Pin and fill both card frames of ``page``; returns the pin request of the first one."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate(page)
    lab.wait("document.readyState === 'complete'")
    harness.frame_session(STRIPE)
    frames = harness.frames(url)
    cards = [f for f in frames['frames'] if f['origin'] == 'https://js.stripe.com']
    assert len(cards) == 2
    for frame in cards:
        target = broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                      frame_id=frame['frame_id'], top_url=url, selector='#payment-numberInput',
                                      field='cc-number', route='extension'))
        assert target['ok'], target
        assert card_fill(broker, target) == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    return dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'], frame_id=cards[0]['frame_id'],
                top_url=url, selector='#payment-numberInput', field='cc-number', route='extension')


def test_processor_frames_with_one_address_fill_on_a_page_with_an_icon(harness):
    """The extension finds the frame's element by its window, and searches the page's shadow roots for it."""
    fill_frames_with_one_address(harness, '/checkout-icon')


def test_processor_frames_with_one_address_in_a_zoomed_dialog_fill(harness):
    request = fill_frames_with_one_address(harness, '/checkout-dialog')
    # A style that can hide the frame refuses, and the refusal names it.
    harness.lab.evaluate("document.querySelector('.box').style.filter = 'blur(3px)'")
    assert harness.broker.dispatch(request) == named('frame-owner', page_text='filter: blur(3px) on <div>')


def test_a_processor_field_refuses_an_opaque_cover_in_the_merchant_page(harness):
    """The merchant-side owner guard hit-tests the field's point in the merchant page."""
    assert processor_pin(harness, '/checkout-opaque')[1] == named('frame-owner', page_text='covered by <div>')


def test_a_processor_frame_that_moved_inside_its_iframe_fills(harness):
    """The iframe's src names the first URL of the processor's origin; the owner probe binds the iframe."""
    lab, broker = harness.lab, harness.broker
    session, target = processor_pin(harness, '/checkout-moved')
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])
    # A cover in the merchant page after the pin still refuses the fill.
    session, target = processor_pin(harness, '/checkout-moved')
    assert target['ok'], target
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', '<div style=\"{OPAQUE}\"></div>')")
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number')) == card_failure()
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == EMPTY


def test_a_processor_frame_that_moved_from_another_site_refuses(harness):
    """An iframe whose src names another site than the card frame's document binds no owner."""
    assert processor_pin(harness, '/checkout-moved-cross')[1] == named('frame-owner')


def test_a_processor_frame_that_moved_from_another_host_of_its_site_fills(harness):
    """An iframe whose src names another host of the card frame's registrable domain binds by the owner probe."""
    lab, broker = harness.lab, harness.broker
    session, target = processor_pin(harness, '/checkout-moved-site')
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])


@pytest.mark.parametrize('page', ['/checkout-blob', '/checkout-below-site-blob', '/checkout-below-site-padded',
                                  '/checkout-blob-beside'])
def test_a_processor_frame_opened_by_a_document_of_the_page_fills(harness, page):
    """The iframe's src is a blob: URL of the document that holds it; the owner probe binds the iframe."""
    session, target = processor_pin(harness, page)
    assert target['ok'], target
    assert card_fill(harness.broker, target) == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert harness.lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])


OTHER_ADDRESS = 'its element has another address than a card form may have, or is in a shadow root'


@pytest.mark.parametrize('page,why', [
    ('/checkout-blob-sandboxed', 'it did not get the message that finds its element'),
    ('/checkout-blob-scriptless', OTHER_ADDRESS), ('/checkout-blob-foreign', OTHER_ADDRESS),
    ('/checkout-blob-beside-moved', None),  # The broker refuses the address that the extension reports.
])
def test_a_blob_src_of_another_origin_or_of_another_iframe_binds_no_processor_frame(harness, page, why):
    assert processor_pin(harness, page)[1] == named('frame-owner', page_text=why)
    assert_no_guard_left(harness)


def test_a_long_token_wrapped_over_many_lines_reads(harness):
    lab = harness.lab
    url = lab.navigate('/secret-wrapped')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha('Synth' + 'abcdefghij' * 40)


def test_a_processor_field_fills_when_a_merchant_element_overlaps_another_part_of_the_frame(harness):
    """A merchant element over a corner of the processor frame, away from the field, does not refuse."""
    lab, broker = harness.lab, harness.broker
    session, target = processor_pin(harness, '/checkout-corner')
    assert target['ok'], target
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == sha(CARD['number'])
    # A cover in the merchant page after the pin refuses the fill.
    session, target = processor_pin(harness, '/checkout-corner')
    assert target['ok'], target
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', '<div style=\"{OPAQUE}\"></div>')")
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                field='cc-number')) == card_failure()
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == EMPTY


def test_a_grouped_authenticator_setup_key_reads_and_prose_refuses(harness):
    """capture-totp reads a setup key printed in groups; other spaced text still refuses at the pin."""
    lab = harness.lab
    url = lab.navigate('/totp-grouped')
    harness.focus('secret')
    pin = read_pin(harness, url)
    assert pin['ok'], pin
    assert read_value(harness, pin) == sha(GROUPED_KEY)
    url = lab.navigate('/totp-prose')
    harness.focus('secret')
    assert read_pin(harness, url) == failure()


# ----- a rebuild in the same folder ------------------------------------------------
REBUILT = b'\nglobalThis.AKDBX_TEST_REBUILT = true;\n'


def rebuild(monkeypatch, folder, *, keep_version=False, **options):
    """`akdbx extension build` into the same folder from other contents (one more line in background.js).

    ``keep_version``: write the old version, as two builds with other contents and one
    version did before the content stamp. Returns the version written.
    """
    old = extension_host.built_version()
    source = extension_host._source_files
    monkeypatch.setattr(extension_host, '_source_files', lambda host_name=route.HOST_NAME: {
        **source(host_name), 'background.js': source(host_name)['background.js'] + REBUILT})
    extension_host.built_version.cache_clear()
    if keep_version:
        monkeypatch.setattr(extension_host, 'built_version', lambda: old)
    try:
        extension_host.build(folder, **options)
        return extension_host.built_version()
    finally:
        monkeypatch.undo()
        extension_host.built_version.cache_clear()


def worker_value(lab, expression, timeout=30):
    """Evaluate in the extension's running service worker once its script has run; wait for one."""
    deadline = time.monotonic() + timeout
    while True:
        workers = [t for t in lab.observer.call('Target.getTargets')['targetInfos']
                   if t['type'] == 'service_worker' and t['url'].startswith(route.EXTENSION_ORIGIN)]
        try:
            if workers:
                session = lab.observer.call('Target.attachToTarget',
                                            dict(targetId=workers[0]['targetId'], flatten=True))['sessionId']
                # A worker target can appear before its script ran.
                if lab.observer.evaluate("typeof connect === 'function'", session):
                    return lab.observer.evaluate(expression, session, await_promise=True)
        except Exception:
            if time.monotonic() > deadline:
                raise
        assert time.monotonic() < deadline, 'no extension service worker runs'
        time.sleep(.2)


RUNS = '[globalThis.AKDBX_EXTENSION_VERSION, globalThis.AKDBX_TEST_REBUILT === true, typeof staleBuild]'


def test_a_rebuild_with_other_contents_runs_the_new_worker_after_a_browser_restart(private_dir, certificates,
                                                                                   monkeypatch):
    """Chrome keeps a registered worker until the manifest version changes; the content stamp changes it.

    The first rebuild keeps the version, as builds did before the stamp: the restarted
    browser usually still runs the old worker beside the new files on disk (in 3 of 4
    local Chromium 153 runs). The stamped rebuild gives another version, and after the
    next restart the new worker runs.
    """
    binary = extension_browser()
    if binary is None:
        pytest.skip('the extension route tests require Helium, Chrome or Edge')
    if sys.platform != 'win32':
        certificates[1].chmod(0o600)
    folder = Path(private_dir) / 'extension'
    extension_host.build(folder)
    first = extension_host.built_version()
    run = dict(binary=binary, extension=folder)
    with chromium_lab(private_dir, *certificates, **run) as lab:
        assert worker_value(lab, RUNS) == [first, False, 'function']
    same = rebuild(monkeypatch, folder, keep_version=True)
    assert same == first and REBUILT in (folder / 'background.js').read_bytes()
    with chromium_lab(private_dir, *certificates, restart=True, **run) as lab:
        # Usually the cached old worker beside the new files (the defect); Chromium does not always keep it.
        assert worker_value(lab, RUNS) in ([first, False, 'function'], [first, True, 'function'])
    stamped = rebuild(monkeypatch, folder)
    assert stamped != first and json.loads((folder / 'manifest.json').read_text())['version'] == stamped
    with chromium_lab(private_dir, *certificates, restart=True, **run) as lab:
        # Chromium registers the new worker at startup. Chromium or Edge can first start the worker it
        # registered on the previous launch, which then finds the newer build on disk and reloads into it.
        # That earlier worker ran either the old files or the rebuilt ones (see the restart above).
        deadline = time.monotonic() + 30
        while (runs := worker_value(lab, RUNS)) != [stamped, True, 'function']:
            assert runs in ([first, False, 'function'], [first, True, 'function']) and time.monotonic() < deadline, runs
            time.sleep(.2)


def test_a_worker_that_finds_a_newer_build_on_disk_refuses_the_pin_and_reloads_into_it(harness, monkeypatch):
    """A rebuild under a running browser: the next pin names the fix and the worker reloads itself.

    The reload ends the pairing (the worker's key lives in session storage), so the new
    worker attaches unpaired, with the new version, and needs a new pairing.
    """
    [old] = harness.hub.channels.values()
    assert harness.hub._paired_channel() == [old]
    url = harness.lab.evaluate('location.href')
    listing = harness.frames(url)
    harness.focus('password')
    pin = dict(action='pin-password-target', password_protocol=1, page_id=listing['page_id'],
               frame_id=listing['main_frame_id'], top_url=url, selector='#password', mode='password', route='extension')
    assert harness.broker.dispatch(pin)['ok'] is True
    newer = rebuild(monkeypatch, harness.extension, host_name=harness.host_name)
    assert newer != old.version
    assert harness.broker.dispatch(pin) == dict(ok=False, error=route.STALE)
    assert old.stale is True and harness.frames(url) == dict(ok=False, error=route.STALE)
    assert harness.broker.dispatch(dict(action='ping'))['extension_browsers'][0]['version_status'] == 'stale'
    deadline = time.monotonic() + 60
    while True:  # One snapshot: the old host may be gone before the new one attaches.
        channels = list(harness.hub.channels.values())
        if len(channels) == 1 and channels[0] is not old:
            break
        assert time.monotonic() < deadline, 'the extension did not reload into the new build'
        time.sleep(.2)
    [new] = channels
    assert new.version == newer and new.stale is False and new.digest != old.digest
    assert harness.hub._paired_channel() == [] and harness.broker.dispatch(dict(action='ping'))['extension_paired'] is False
    assert worker_value(harness.lab, RUNS) == [newer, True, 'function']


def test_child_frame_totp_uses_exact_frame_origin_and_retained_owner(harness):
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/framed-visible')
    lab.wait("document.readyState === 'complete'")
    evaluate = same_site_frame(harness, 'https://auth.example.com/login')
    evaluate("window.focus();password.id='otp';otp.type='text';otp.autocomplete='one-time-code';otp.focus()")
    listing = harness.frames(url)
    child = next(f for f in listing['frames'] if f['origin'] == 'https://auth.example.com')
    entry = next(e for e in broker.vault.entries if e.title == 'Auth')
    entry.otp = URI
    broker.wall_clock = lambda: 1111111111
    spec = dict(action='pin-password-target', password_protocol=1, route='extension', mode='totp',
                page_id=listing['page_id'], frame_id=child['frame_id'], frame_protocol=1,
                frame_origin='https://auth.example.com', top_url=url, selector='#otp')
    def fill(pin):
        return broker.dispatch(dict(action='fill-totp', handle=auth_handle(broker), target=pin['target'],
                                    target_protocol=1, target_url='https://auth.example.com/login'))
    pin = broker.dispatch(spec)
    assert pin['ok'], pin
    assert fill(pin) == dict(ok=True, filled='totp', target_delivery=route.DELIVERY)
    assert evaluate('otp.value === "050471" && username.value === ""')
    evaluate('otp.value=""')
    pin = broker.dispatch(spec)
    assert pin['ok'], pin
    lab.evaluate("document.getElementById('login-frame').style.opacity='0'")
    assert not fill(pin)['ok']
    assert evaluate('otp.value === ""')


def test_popup_totp_binds_the_account_field_and_single_use_selection(harness):
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    for entry in broker.vault.entries:
        if entry.url and not isinstance(entry, (CardEntry, IdentityEntry)):
            entry.otp = URI
    broker.wall_clock = lambda: 1111111111
    lab.evaluate("password.type='tel';password.autocomplete='one-time-code';password.id='otp'")
    harness.focus('otp')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    def probe():
        found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
        assert found['ok'] and found['kind'] == 'totp' and len(found['entries']) == 1, found
        return json.dumps(found['session'])
    def fill(session):
        return harness.worker_call(f'popupFill({{session: {session}, index: 0}})')
    session = probe()
    assert fill(session) == {'ok': True}
    assert lab.digest('otp') == sha('050471')
    assert fill(session)['ok'] is False
    lab.evaluate("otp.value=''")
    session = probe()
    pending_handles = set(harness.hub.selections)
    lab.evaluate("otp.maxLength=1; otp.removeAttribute('maxlength')")
    assert fill(session) == {'ok': False, 'error': 'code field changed or expired; open akdbx again'}
    assert pending_handles == set(harness.hub.selections) and lab.digest('otp') == EMPTY
    session = probe()
    lab.evaluate("otp.blur(); otp.focus()")
    assert not fill(session)['ok'] and lab.digest('otp') == EMPTY


def test_popup_totp_fills_a_pattern_that_also_takes_a_recovery_code(harness):
    """GitHub's sudo box pattern: a 6-digit code or a recovery code.

    The popup offers a code only for autocomplete=one-time-code (GitHub's own box says off;
    agents fill it with a TOTP pin), so this field keeps that token with GitHub's pattern.
    """
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    broker.wall_clock = lambda: 1111111111
    lab.evaluate("password.type='text';password.name='sudo_app_otp';password.autocomplete='one-time-code';"
                 "password.inputMode='numeric';password.pattern='([0-9]{6})|([0-9a-fA-F]{5}-?[0-9a-fA-F]{5})';"
                 "password.id='otp'")
    harness.focus('otp')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    def popup(digits):
        for entry in broker.vault.entries:
            if entry.url and not isinstance(entry, (CardEntry, IdentityEntry)):
                entry.otp = URI + f'&digits={digits}'
        found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
        assert found['ok'] and found['kind'] == 'totp' and len(found['entries']) == 1, found
        return harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: 0}})')
    assert popup(8)['ok'] is False and lab.digest('otp') == EMPTY  # Only a 6-digit branch.
    assert popup(6) == {'ok': True}
    assert lab.digest('otp') == sha('050471') and lab.evaluate('otp.checkValidity()')


@pytest.mark.parametrize('digits', [6, 8])
def test_open_toolbar_popup_checks_totp_length_before_closing(harness, digits):
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    broker.vault.entries[0].otp = URI + f'&digits={digits}'
    broker.wall_clock = lambda: 1111111111
    lab.evaluate("password.maxLength=6;password.type='tel';password.autocomplete='one-time-code';password.id='otp'")
    harness.focus('otp')
    harness.worker_call('chrome.action.openPopup()')
    observer = lab.observer
    targets = observer.call('Target.getTargets')['targetInfos']
    popup = next(t for t in targets if t['url'] == route.EXTENSION_ORIGIN + 'popup.html')
    session = observer.call('Target.attachToTarget', dict(targetId=popup['targetId'], flatten=True))['sessionId']
    deadline = time.monotonic() + 10
    while not observer.evaluate('!!document.querySelector("#entries button")', session):
        assert time.monotonic() < deadline, observer.evaluate('document.getElementById("status").textContent', session)
        time.sleep(.05)
    x, y = observer.evaluate('(() => {const r=document.querySelector("#entries button").getBoundingClientRect();'
                             'return [r.x+r.width/2, r.y+r.height/2]})()', session)
    for kind in ('mousePressed', 'mouseReleased'):
        observer.call('Input.dispatchMouseEvent', dict(type=kind, x=x, y=y, button='left', clickCount=1), session=session)
    if digits == 6:
        lab.wait('otp.value === "050471"')
    else:
        while 'cannot accept this code' not in observer.evaluate('document.getElementById("status").textContent', session):
            assert time.monotonic() < deadline
            time.sleep(.05)
        assert lab.digest('otp') == EMPTY


def test_popup_totp_fills_after_the_closing_popup_returns_focus(harness):
    """The code call can reach the page before the closing popup gives the focus back.

    Chromium fires the window's focus event before the restored field matches :focus again. A fill
    that checked inside that event refused at random (about 1 run in 28 of the toolbar popup test).
    This test holds the popup open, starts the fill while the page has no focus, then closes the
    popup as its return-focus handler does. The field must get the code once.

    Headless Edge on Windows (the Windows CI browser) keeps the page focused while the popup is open,
    and no other window takes a headless page's focus. There the call never waits, so the race cannot
    happen; the test still checks the one fill. On Linux the popup must take the focus. Headless
    Chrome for Testing on macOS is checked as Windows is: the race is forced only when the popup
    takes the focus there.
    """
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    broker.vault.entries[0].otp = URI
    broker.wall_clock = lambda: 1111111111
    lab.evaluate("password.type='tel';password.autocomplete='one-time-code';password.id='otp'")
    harness.focus('otp')
    lab.evaluate("window.codeEvents = 0; otp.addEventListener('input', () => codeEvents++)")
    harness.worker_call('chrome.action.openPopup()')
    observer = lab.observer
    targets = observer.call('Target.getTargets')['targetInfos']
    popup = next(t for t in targets if t['url'] == route.EXTENSION_ORIGIN + 'popup.html')
    session = observer.call('Target.attachToTarget', dict(targetId=popup['targetId'], flatten=True))['sessionId']
    deadline = time.monotonic() + 10
    # The popup's own probe has run, so it cannot cancel the probe below. Nobody clicks it, so it stays open.
    while not observer.evaluate('!!document.querySelector("#entries button")', session):
        assert time.monotonic() < deadline, observer.evaluate('document.getElementById("status").textContent', session)
        time.sleep(.05)
    if not sys.platform.startswith('linux'):
        lab.wait('document.activeElement === otp')
        held = not lab.evaluate('document.hasFocus()')
    else:
        lab.wait('!document.hasFocus() && document.activeElement === otp')
        held = True
    # Instrumentation only: note when the worker sends the code call to the page.
    harness.worker_call('(() => { const call = run; globalThis.codeSent = false; run = (...args) => {'
                        ' if (String(args[2]).includes("popupTotp")) globalThis.codeSent = true; return call(...args); };'
                        ' return true; })()')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'totp' and len(found['entries']) == 1, found
    harness.worker_call(f'(globalThis.codeFill = popupFill({{session: {json.dumps(found["session"])}, index: 0}}), true)')
    while not harness.worker_call('codeSent'):
        assert time.monotonic() < deadline, 'the worker did not send the code call'
        time.sleep(.02)
    if held:
        time.sleep(.3)  # The call is in the page now, waiting for focus (the fill allows 4 seconds).
        assert lab.evaluate('!document.hasFocus()') and lab.digest('otp') == EMPTY
    observer.evaluate('window.close()', session)
    assert harness.worker_call('codeFill') == {'ok': True}
    assert lab.digest('otp') == sha('050471') and lab.evaluate('codeEvents') == 1
    assert lab.evaluate('document.hasFocus() && document.activeElement === otp')


def test_popup_totp_requires_a_match_bound_to_this_probe(harness, monkeypatch):
    from totp_vectors import URI
    lab, broker = harness.lab, harness.broker
    lab.navigate('/login')
    broker.vault.entries[0].otp = URI
    lab.evaluate("password.type='tel';password.autocomplete='one-time-code';password.id='otp'")
    harness.focus('otp')
    [channel] = broker.extension.channels.values()
    seal = channel.seal

    def seal_other_probe(payload, context):
        if context == 'match':
            payload['facts']['probe_id'] = '0' * 32
        return seal(payload, context)

    monkeypatch.setattr(channel, 'seal', seal_other_probe)
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert not found['ok'] and 'entries' not in found


# ----- SMS verification codes (pin-code-target --route extension) -------------------
def sms_source(harness, private_dir):
    """A private SMS inbox with one source; each call of the result receives one synthetic text."""
    from akdbx.sms import SmsInbox
    broker = harness.broker
    broker.sms = SmsInbox(Path(private_dir) / 'sms' / 'sources.json')
    token = broker.sms.add_source('iphone', 'shortcut')

    def text():
        assert broker.sms.receive(token, 'Google', SMS_TEXT) == 'kept'
        return sms_inbox(broker)[0]
    return text


def sms_inbox(broker):
    return [m['id'] for m in broker.dispatch(dict(action='sms-wait', sms_protocol=1))['messages']]


def code_pin(harness, url, selector='#otp', field='one-time-code', *, frame_id=None, frame_url=None, top=None):
    listing = harness.frames(url)
    assert listing['ok'], listing
    return harness.broker.dispatch(dict(action='pin-code-target', sms_protocol=1, page_id=listing['page_id'],
                                        frame_id=frame_id or listing['main_frame_id'], top_url=top or url,
                                        frame_url=frame_url or url, selector=selector, field=field,
                                        route='extension'))


def fill_code(broker, message, pin):
    return broker.dispatch(dict(action='fill-sms-code', sms_protocol=1, message=message, target=pin['target'],
                                target_protocol=1, start_deadline=broker.clock() + 4))


CODE_REFUSED = card_failure(kind='code')


def test_an_sms_code_reaches_only_the_focused_pinned_field_once(harness, private_dir):
    lab, broker = harness.lab, harness.broker
    text = sms_source(harness, private_dir)
    url = lab.navigate('/sms')
    harness.focus('otp')
    pin = code_pin(harness, url)
    assert pin == dict(ok=True, target=pin['target'], expires_in=30, field='one-time-code', code_delivery=route.DELIVERY)
    message = text()
    receipt = fill_code(broker, message, pin)
    assert receipt == dict(ok=True, filled='one-time-code', code_delivery=route.DELIVERY)
    assert SMS_CODE not in json.dumps(receipt)
    assert lab.digest('otp') == sha(SMS_CODE) and lab.digest('boxes') == EMPTY and lab.digest('hook') == EMPTY
    events = lab.evaluate('syntheticEvents')
    assert {e['field'] for e in events} == {'otp'} and not any(e['trusted'] for e in events)
    # Replay: the text and the pin were each used once.
    assert fill_code(broker, message, pin) == dict(ok=False, error='unknown or expired SMS message')
    fresh = text()
    assert fill_code(broker, fresh, pin) == CODE_REFUSED and sms_inbox(broker) == [fresh]
    lab.evaluate("document.getElementById('otp').value = ''")
    # Wrong fields: unfocused, a checkbox, a URL input.
    lab.evaluate('document.activeElement.blur()')
    assert code_pin(harness, url) == named('field-focus', 'code')
    harness.focus('check')
    assert code_pin(harness, url, '#check') == named('field-kind', 'code')
    harness.focus('hook')
    assert code_pin(harness, url, '#hook') == named('field-kind', 'code')
    # A single one-digit box is no group for a code: it never takes the whole code.
    harness.focus('boxes')
    assert code_pin(harness, url, '#boxes') == named('field-box-group', 'code')
    # A webhook-URL pin never takes a code.
    harness.focus('hook')
    pin = code_pin(harness, url, '#hook', field='webhook-url')
    assert pin['ok'], pin
    assert fill_code(broker, fresh, pin) == CODE_REFUSED and sms_inbox(broker) == [fresh]
    assert all(lab.digest(field) == EMPTY for field in ('otp', 'boxes', 'hook'))
    assert not broker.extension.pins
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, route='extension', sms_code=True)))


def test_an_sms_code_goes_to_a_same_origin_frame_and_never_to_another_origin(harness, private_dir):
    lab, broker = harness.lab, harness.broker
    text = sms_source(harness, private_dir)
    url = lab.navigate('/sms-framed')
    lab.wait("document.readyState === 'complete'")
    same = same_site_frame(harness, ORIGIN + '/sms-frame', ready='otp')
    other = same_site_frame(harness, 'https://auth.example.com/sms-frame', ready='otp')
    frames = {f['origin']: f['frame_id'] for f in harness.frames(url)['frames'] if f['depth'] == 1}
    # Another origin, even of the same site: never pinned.
    other("window.focus(); document.getElementById('otp').focus()")
    assert code_pin(harness, url, frame_id=frames['https://auth.example.com'],
                    frame_url='https://auth.example.com/sms-frame') == named('frame-cross-site', 'code')
    same("window.focus(); document.getElementById('otp').focus()")
    # The exact frame URL and the exact top URL.
    assert code_pin(harness, url, frame_id=frames[ORIGIN], frame_url=url) == named('frame-changed', 'code')
    assert code_pin(harness, url, frame_id=frames[ORIGIN], frame_url=ORIGIN + '/sms-frame',
                    top=ORIGIN + '/sms') == named('page-changed', 'code')
    assert not broker.extension.pins
    pin = code_pin(harness, url, frame_id=frames[ORIGIN], frame_url=ORIGIN + '/sms-frame')
    assert pin['ok'], pin
    assert fill_code(broker, text(), pin) == dict(ok=True, filled='one-time-code', code_delivery=route.DELIVERY)
    assert same(f'document.getElementById("otp").value === "{SMS_CODE}"')
    assert other('document.getElementById("otp").value === ""')


def test_an_sms_code_is_refused_after_the_node_changes_the_page_navigates_or_the_pin_expires(harness, private_dir):
    lab, broker = harness.lab, harness.broker
    message = sms_source(harness, private_dir)()
    url = lab.navigate('/sms')

    def fresh_pin():
        harness.focus('otp')
        pin = code_pin(harness, url)
        assert pin['ok'], pin
        return pin

    def refused(pin):
        assert fill_code(broker, message, pin) == CODE_REFUSED
        assert lab.digest('otp') == EMPTY and sms_inbox(broker) == [message] and not broker.extension.pins
    # The page swaps the pinned node for a focused look-alike after the pin.
    pin = fresh_pin()
    lab.evaluate("{const old = document.getElementById('otp'), copy = old.cloneNode(); old.replaceWith(copy); "
                 "copy.focus();}")
    refused(pin)
    # A navigation to the same URL is a new document.
    pin = fresh_pin()
    lab.navigate('/sms')
    harness.focus('otp')
    refused(pin)
    # The broker's 30-second pin has expired.
    pin = fresh_pin()
    clock = broker.extension.clock
    broker.extension.clock = lambda: clock() + 31
    try:
        refused(pin)
    finally:
        broker.extension.clock = clock
    # The extension also applies the sealed maximum age itself: here the broker still
    # delivers, but it authorizes no time after the pin, so the page refuses the value.
    pin = fresh_pin()
    broker.extension.pins[pin['target']].created = broker.clock() + 30
    refused(pin)
    # The text still fills a fresh pin.
    pin = fresh_pin()
    assert fill_code(broker, message, pin) == dict(ok=True, filled='one-time-code', code_delivery=route.DELIVERY)
    assert lab.digest('otp') == sha(SMS_CODE) and sms_inbox(broker) == []


def test_an_opaque_cover_added_after_an_sms_code_pin_refuses_the_fill(harness, private_dir):
    lab, broker = harness.lab, harness.broker
    message = sms_source(harness, private_dir)()
    url = lab.navigate('/sms')
    harness.focus('otp')
    pin = code_pin(harness, url)
    assert pin['ok'], pin
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', '<div id=\"cover\" style=\"{OPAQUE}\"></div>')")
    assert fill_code(broker, message, pin) == CODE_REFUSED
    assert lab.digest('otp') == EMPTY and sms_inbox(broker) == [message]
    lab.evaluate("document.getElementById('cover').remove()")
    harness.focus('otp')
    pin = code_pin(harness, url)
    assert pin['ok'], pin
    assert fill_code(broker, message, pin) == dict(ok=True, filled='one-time-code', code_delivery=route.DELIVERY)
    assert lab.digest('otp') == sha(SMS_CODE)


# ----- the toolbar popup: addresses and texted codes (fill extension 0.15.0) -----------
def open_popup(harness):
    """Open the toolbar popup as the user's button press does; its session once it lists entries."""
    observer = harness.lab.observer
    harness.worker_call('chrome.action.openPopup()')
    deadline = time.monotonic() + 10
    while not (found := [t for t in observer.call('Target.getTargets')['targetInfos']
                         if t['url'] == route.EXTENSION_ORIGIN + 'popup.html']):
        assert time.monotonic() < deadline, 'the popup did not open'
        time.sleep(.05)
    session = observer.call('Target.attachToTarget', dict(targetId=found[0]['targetId'], flatten=True))['sessionId']
    while not observer.evaluate('!!document.querySelector("#entries button")', session):
        assert time.monotonic() < deadline, observer.evaluate('document.getElementById("status").textContent', session)
        time.sleep(.05)
    return session


def click_entry(harness, session, text):
    """A trusted mouse click, as the user's, on the popup entry that shows `text`."""
    observer = harness.lab.observer
    point = observer.evaluate('(text => { const button = [...document.querySelectorAll("#entries button")]'
                              '.find(b => b.textContent.includes(text)); if (!button) return null;'
                              ' const r = button.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })'
                              f'({json.dumps(text)})', session)
    assert point, observer.evaluate('document.body.innerText', session)
    for kind in ('mousePressed', 'mouseReleased'):
        observer.call('Input.dispatchMouseEvent', dict(type=kind, x=point[0], y=point[1], button='left', clickCount=1),
                      session=session)


def test_toolbar_popup_fills_an_address_with_the_identity_pin_rules(harness):
    """A trusted click fills the focused address field and its partners with the agent identity pin's checks
    and the input and change events of --notify-page. Another address part, a field outside the viewport, a wrong
    input type or token list and a field under a hidden ancestor stay empty: the popup before 0.15.0 filled them."""
    lab, broker = harness.lab, harness.broker
    broker.vault.entries.append(AddressEntry(uuid='address', title=ADDRESS_TITLE, path=('Root', 'Web', ADDRESS_TITLE)))
    lab.navigate('/address')
    harness.focus('given')
    session = open_popup(harness)
    listed = lab.observer.evaluate('document.body.innerText', session)
    assert ADDRESS_TITLE in listed and ADDRESS['postal-code'] not in listed and 'address and contact details' in listed
    click_entry(harness, session, ADDRESS_TITLE)
    lab.wait('addressEvents.includes("change:mail")')
    assert {field: lab.digest(field) for field in FILLED} == {field: sha(value) for field, value in FILLED.items()}
    assert {field: lab.digest(field) for field in DECOYS} == {field: EMPTY for field in DECOYS}
    assert lab.evaluate('addressEvents') == [f'{kind}:{field}' for field in FILLED for kind in ('input', 'change')]
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, popup='identity', trusted_click=True)))


def test_popup_address_fill_refuses_a_field_changed_after_the_probe(harness):
    """Each field keeps its pin's checks until the fill: a partner that the page hides refuses the whole fill."""
    lab, broker = harness.lab, harness.broker
    broker.vault.entries.append(AddressEntry(uuid='address', title=ADDRESS_TITLE, path=('Root', 'Web', ADDRESS_TITLE)))
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    for change in ("document.getElementById('postal').style.visibility = 'hidden'",
                   "document.getElementById('postal').setAttribute('autocomplete', 'postal-code')",
                   "document.body.insertAdjacentHTML('afterbegin', '<div style=\"position:fixed;inset:0;background:#fff\"></div>')"):
        lab.navigate('/address')
        harness.focus('given')
        found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
        assert found['ok'] and found['kind'] == 'identity', found
        index = next(e['index'] for e in found['entries'] if e['title'] == ADDRESS_TITLE)
        lab.evaluate(change)
        result = harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: {index}}})')
        assert result == {'ok': False, 'error': 'field changed or hidden; nothing filled'}, change
        assert all(lab.digest(field) == EMPTY for field in FILLED) and lab.evaluate('addressEvents') == []


ADDRESS_FRAME_DIGEST = ("(async id => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder()"
                ".encode(document.getElementById(id).value))), b => b.toString(16).padStart(2, '0')).join(''))")


def test_popup_address_fill_reaches_a_frame_of_the_top_origin_and_never_another_origin(harness):
    """As the agent identity pin: only frames whose documents up to the top all have the top page's origin."""
    lab, broker = harness.lab, harness.broker
    broker.vault.entries.append(AddressEntry(uuid='address', title=ADDRESS_TITLE, path=('Root', 'Web', ADDRESS_TITLE)))
    lab.navigate('/address-framed')
    lab.wait("document.readyState === 'complete'")
    same = same_site_frame(harness, ORIGIN + '/address', ready='given')
    other = same_site_frame(harness, 'https://auth.example.com/address', ready='given')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    other("window.focus(); document.getElementById('given').focus()")
    refused = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert refused['ok'] is False and 'entries' not in refused, refused
    same("window.focus(); document.getElementById('given').focus()")
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'identity' and found['origin'] == ORIGIN, found
    index = next(e['index'] for e in found['entries'] if e['title'] == ADDRESS_TITLE)
    assert harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: {index}}})') == {'ok': True}
    digest = lambda frame, field: frame(f'{ADDRESS_FRAME_DIGEST}({json.dumps(field)})', await_promise=True)  # noqa: E731
    assert {field: digest(same, field) for field in FILLED} == {field: sha(value) for field, value in FILLED.items()}
    assert all(digest(same, field) == EMPTY for field in DECOYS)
    assert all(digest(other, field) == EMPTY for field in (*FILLED, *DECOYS))


def test_popup_address_fill_pins_each_field_just_before_its_write(harness):
    """Fields without IDs: a node that the page adds next to a field, before the click or while it handles a
    field's own events or an earlier field's, moves the fields' structural paths. Each field is pinned again just
    before its write, from the element kept since the popup opened, and the popup's pin checks that element, not
    the path, so the whole address fills."""
    lab, broker = harness.lab, harness.broker
    broker.vault.entries.append(AddressEntry(uuid='address', title=ADDRESS_TITLE, path=('Root', 'Web', ADDRESS_TITLE)))
    lab.navigate('/address-shifting')
    lab.evaluate('document.getElementsByName("given")[0].focus()')
    lab.wait('document.activeElement.name === "given"')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'identity', found
    index = next(e['index'] for e in found['entries'] if e['title'] == ADDRESS_TITLE)
    lab.evaluate("document.forms[0].insertAdjacentHTML('afterbegin', '<p>All fields are required</p>')")
    assert harness.worker_call(f'popupFill({{session: {json.dumps(found["session"])}, index: {index}}})') == {'ok': True}
    expected = {'given': ADDRESS['given-name'], 'line1': ADDRESS['address-line1'], 'postal': ADDRESS['postal-code']}
    assert {name: lab.evaluate(f'digestName({json.dumps(name)})', await_promise=True) for name in expected} == {
        name: sha(value) for name, value in expected.items()}


def test_toolbar_popup_fills_a_texted_code_once_and_never_shows_it(harness, private_dir):
    """A trusted click on a text in the open popup: the popup closes, the page gets the focus back, the agent
    code pin's checks pin the field, and only then does the broker spend the text and seal its code to the page."""
    lab, broker = harness.lab, harness.broker
    sms_source(harness, private_dir)()
    lab.navigate('/sms')
    harness.focus('otp')
    lab.evaluate("window.codeEvents = 0; otp.addEventListener('input', () => codeEvents++)")
    session = open_popup(harness)
    listed = lab.observer.evaluate('document.body.innerText', session)
    assert 'Text from Google' in listed and '[code] is your Google verification code.' in listed, listed
    assert 'Fill a text only if this site sent it' in listed and SMS_CODE not in listed
    click_entry(harness, session, 'Text from Google')
    lab.wait('codeEvents === 1')
    assert lab.digest('otp') == sha(SMS_CODE) and lab.digest('boxes') == EMPTY
    assert sms_inbox(broker) == [] and not broker.extension.pins
    assert lab.evaluate('document.hasFocus() && document.activeElement === otp')
    time.sleep(.3)
    assert lab.evaluate('codeEvents') == 1
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, popup='sms', trusted_click=True)))


def popup_text_session(harness):
    harness.focus('otp')
    tab = "(await chrome.tabs.query({url: 'https://signup.example.com/*'}))[0].id"
    found = harness.worker_call(f'(async () => popupProbe({{tab_id: {tab}}}))()')
    assert found['ok'] and found['kind'] == 'totp' and [e['kind'] for e in found['entries']] == ['sms'], found
    assert set(found['entries'][0]) == {'index', 'kind', 'source', 'sender', 'preview', 'code_length', 'age_seconds'}
    assert SMS_CODE not in json.dumps(found)
    return json.dumps(found['session'])


def popup_fill(harness, session):
    return harness.worker_call(f'popupFill({{session: {session}, index: 0}})')


# The page hides the field right after the broker released the code (instrumentation in the worker).
HIDE_AFTER_RELEASE = ('(() => { const call = brokerRequest; globalThis.unhook = () => { brokerRequest = call; };'
                      ' brokerRequest = async (op, payload, timeout) => { const answer = await call(op, payload, timeout);'
                      ' if (op === "release") await chrome.scripting.executeScript({target: {tabId: payload.tab_id},'
                      ' func: () => { document.getElementById("otp").style.visibility = "hidden"; }}); return answer; };'
                      ' return true; })()')


def test_a_popup_text_is_spent_only_after_its_code_pin_holds_and_comes_back_when_nothing_filled(harness, private_dir):
    lab, broker = harness.lab, harness.broker
    message = sms_source(harness, private_dir)()
    lab.navigate('/sms')
    # A field under an opaque cover fails the code pin's hit test: the broker never releases the text.
    session = popup_text_session(harness)
    lab.evaluate("document.body.insertAdjacentHTML('beforeend', '<div id=\"cover\" style=\"position:fixed;inset:0;background:#fff\"></div>')")
    assert popup_fill(harness, session) == {'ok': False, 'error': 'field changed or hidden; nothing filled'}
    assert sms_inbox(broker) == [message] and lab.digest('otp') == EMPTY and not broker.extension.pins
    lab.evaluate("document.getElementById('cover').remove()")
    # Released, then the field changed: nothing reached it, and the sealed token put the text back once.
    session = popup_text_session(harness)
    assert harness.worker_call(HIDE_AFTER_RELEASE) is True
    try:
        assert popup_fill(harness, session) == {'ok': False, 'error': 'field changed or hidden; nothing filled'}
    finally:
        harness.worker_call('(unhook(), true)')
    # The restore spent its token.
    assert sms_inbox(broker) == [message] and lab.digest('otp') == EMPTY and not broker.extension.restores
    # The text fills once; the replayed selection fills nothing.
    lab.evaluate("document.getElementById('otp').style.visibility = ''")
    session = popup_text_session(harness)
    assert popup_fill(harness, session) == {'ok': True}
    assert lab.digest('otp') == sha(SMS_CODE) and sms_inbox(broker) == []
    assert popup_fill(harness, session) == {'ok': False, 'error': 'selection expired; open akdbx again'}


def test_a_field_too_short_for_the_listed_code_refuses_while_the_popup_is_open(harness, private_dir):
    """The popup still shows this refusal: the worker checks the listed code length before the popup closes."""
    lab, broker = harness.lab, harness.broker
    message = sms_source(harness, private_dir)()
    lab.navigate('/sms')
    lab.evaluate("document.getElementById('otp').maxLength = 4")
    session = popup_text_session(harness)
    harness.worker_call('(() => { globalThis.focusReturned = false; const send = akdbxBrowser.runtime.sendMessage;'
                        ' globalThis.unhook = () => { akdbxBrowser.runtime.sendMessage = send; };'
                        ' akdbxBrowser.runtime.sendMessage = message => { if (message.op === "return-focus")'
                        ' globalThis.focusReturned = true; return send(message); }; return true; })()')
    try:
        assert popup_fill(harness, session) == {
            'ok': False, 'error': 'code field changed or cannot take a 6-digit code; check the field'}
        assert harness.worker_call('focusReturned') is False
    finally:
        harness.worker_call('(unhook(), true)')
    assert sms_inbox(broker) == [message] and lab.digest('otp') == EMPTY and not broker.extension.restores


def test_a_covered_field_gets_no_popup_text(harness, private_dir):
    """The agent code pin's hit test runs on the popup's pin too, before the broker spends the text."""
    lab, broker = harness.lab, harness.broker
    message = sms_source(harness, private_dir)()
    lab.navigate('/sms')
    session = popup_text_session(harness)
    lab.evaluate(f"document.body.insertAdjacentHTML('beforeend', '<div id=\"cover\" style=\"{OPAQUE}\"></div>')")
    assert popup_fill(harness, session) == {'ok': False, 'error': 'field changed or hidden; nothing filled'}
    assert sms_inbox(broker) == [message] and lab.digest('otp') == EMPTY
    lab.evaluate("document.getElementById('cover').remove()")
    session = popup_text_session(harness)
    assert popup_fill(harness, session) == {'ok': True}
    assert lab.digest('otp') == sha(SMS_CODE) and sms_inbox(broker) == []


# ----- hardware key through the extension (Linux virtual USB key) -------------------------
# Defined only on Linux: other systems have no /dev/uhid, and their CI jobs refuse skips.
if sys.platform == 'linux':
    from test_hardware_key import virtual_key  # noqa: E402,F401  (fixture)
    @pytest.mark.parametrize('virtual_key', [dict(touch=True)], indirect=True)
    def test_hardware_key_on_the_browsing_computer_unlocks_through_the_extension(harness, virtual_key, monkeypatch):
        """The whole route: page script, content script, service worker, native host, USB key, broker.

        The vault has no master password, only the hardware key. The broker sees no
        key of its own here, so the page asks the extension; the native host (its
        own process) finds the virtual USB key and waits for its touch.
        """
        from akdbx import hardware_key
        from test_unlock_keys import hardware_vault
        lab, broker = harness.lab, harness.broker
        database = broker.unlock_link.database
        hardware_vault(database, password=None)
        monkeypatch.setattr(hardware_key, 'available', lambda: False)  # this process stands for the broker computer
        broker.lock()
        assert broker.locked
        lab.observer.call('Page.navigate', {'url': broker.unlock_link.url}, lab.session)
        lab.wait("document.readyState === 'complete' && !!document.querySelector('[data-hardware-key]')")
        assert lab.evaluate("document.querySelector('[data-hardware-key]').dataset.hardwareRoute") == 'extension'
        lab.evaluate("""document.querySelector('.unlock-keys summary').click();
            const key = document.querySelector('[data-hardware-key]');
            key.click();
            document.querySelector('.unlock-submit').click();""")
        deadline = time.monotonic() + 40
        text = ''
        while time.monotonic() < deadline:
            try:
                text = lab.evaluate("document.querySelector('h1').textContent + ' ' + "
                                    "(document.querySelector('#unlock-status')?.textContent || '')")
            except AssertionError:
                text = ''  # The sheet is being replaced.
            if text.startswith('Vault unlocked') or 'did not' in text or 'akdbx' in text.lower() and 'extension' in text:
                break
            time.sleep(.1)
        assert text.startswith('Vault unlocked'), text
        assert not broker.locked


# ----- passkeys and security keys (fill extension 0.22.0) ----------------------------------
# A synthetic relying party page: it parses the server's JSON options the way current sites do and keeps the
# outcome for the test. python-fido2's server checks every answer, as the website's server would.
PAGES['/webauthn'] = '''<!doctype html><meta charset="utf-8"><title>akdbx synthetic relying party</title>
<button id="add">Add security key</button>
<script>
window.outcome = null;
window.native = () => CredentialsContainer.prototype.create.toString().includes("[native code]") &&
  CredentialsContainer.prototype.get.toString().includes("[native code]");
window.run = (kind, json, abortAfter) => {
  window.outcome = null;
  const publicKey = kind === "create" ? PublicKeyCredential.parseCreationOptionsFromJSON(json)
    : PublicKeyCredential.parseRequestOptionsFromJSON(json);
  const controller = new AbortController();
  if (abortAfter) setTimeout(() => controller.abort(), abortAfter);
  navigator.credentials[kind]({publicKey, signal: controller.signal}).then(c => {
    "use strict";
    const outcome = {ok: true, json: c.toJSON(), credential: c instanceof PublicKeyCredential,
      response: c.response instanceof (kind === "create" ? AuthenticatorAttestationResponse : AuthenticatorAssertionResponse),
      rawId: c.rawId.byteLength, extensions: c.getClientExtensionResults(),
      transports: kind === "create" ? c.response.getTransports() : null,
      algorithm: kind === "create" ? c.response.getPublicKeyAlgorithm() : null};
    // As GitHub's webauthn-json: assign the credential's methods in strict mode, which throws on a read-only one.
    try {
      const toJSON = c.toJSON;
      c.toJSON = function () { return toJSON.call(this); };
      c.getClientExtensionResults = c.getClientExtensionResults;
      if (kind === "create") c.response.getTransports = c.response.getTransports;
      outcome.assigned = JSON.stringify(c) === JSON.stringify(outcome.json);
    } catch (error) {
      window.outcome = {ok: false, name: error.name, message: error.message};
      return;
    }
    window.outcome = outcome;
  }, error => { window.outcome = {ok: false, name: error.name}; });
};
</script>'''
# The same relying party behind npm-like headers: a nonce-only CSP with Trusted Types, COEP and COOP.
STRICT_NONCE = 'c3ludGhldGljLW5vbmNl'
PAGES['/webauthn-strict'] = (PAGES['/webauthn'].replace('<script>', f'<script nonce="{STRICT_NONCE}">'),
                             'text/html; charset=utf-8', {
    'Content-Security-Policy': (f"default-src 'none'; script-src 'nonce-{STRICT_NONCE}' 'unsafe-eval'; "
                                "script-src-attr 'none'; style-src 'unsafe-inline'; connect-src 'self'; "
                                "base-uri 'self'; require-trusted-types-for 'script'; trusted-types 'none'"),
    'Cross-Origin-Embedder-Policy': 'require-corp', 'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'publickey-credentials-create=(self), publickey-credentials-get=(self)'})
# A page that freezes the WebAuthn prototype (the extension wraps navigator.credentials itself), and one that also
# locks its own functions there (the extension must refuse with a reason and change nothing).
PAGES['/webauthn-frozen'] = PAGES['/webauthn'].replace('<script>', '<script>Object.freeze(CredentialsContainer.prototype);')
PAGES['/webauthn-locked'] = PAGES['/webauthn'].replace('<script>', """<script>
for (const name of ["create", "get"]) {
  const own = CredentialsContainer.prototype[name];
  Object.defineProperty(navigator.credentials, name, {value: function () { return own.apply(this, arguments); },
    writable: false, configurable: false});
}
Object.freeze(CredentialsContainer.prototype);""").replace(
    'window.native = () =>', 'window.native = () => !!navigator.credentials.create &&')
# An SPA step as on npm: the page moves to another path with history.pushState (trailing slash) after load, with a
# cross-site challenge frame in the document.
PAGES['/webauthn-spa'] = PAGES['/webauthn'].replace('<script>', """<iframe src="https://other.example.org/login"
  style="width:10px;height:10px;border:0"></iframe><script>
setTimeout(() => history.pushState({step: 2}, '', '/webauthn-spa/'), 50);""")
PASSKEY_SITE = dict(title='Synthetic passkey site', username=USERNAME, url=ORIGIN + '/login', group='Web')


@pytest.fixture
def passkey_harness(private_dir, certificates, template, request):  # noqa: F811
    """The extension session with a real KDBX vault in the private folder: a registration saves into it.

    Indirect parameter 'unconfirmed': the browser has not confirmed the broker's address (nor paired).
    """
    import io
    from pykeepass import PyKeePass
    from akdbx.broker import open_vault_with_password
    vault = PyKeePass(str(template), password=WRITE_MASTER)
    web = vault.find_groups(name='Web', first=True)
    vault.add_entry(web, PASSKEY_SITE['title'], PASSKEY_SITE['username'], 'synthetic-passkey-site-password',
                    url=PASSKEY_SITE['url'])
    buffer = io.BytesIO()
    vault.save(buffer)
    path = Path(private_dir) / 'passkeys.kdbx'
    if sys.platform == 'win32':
        from akdbx.windows_security import write_new
        write_new(path, buffer.getvalue())
    else:
        path.write_bytes(buffer.getvalue())
        path.chmod(0o600)
    with extension_session(private_dir, certificates, getattr(request, 'param', None),
                           vault=open_vault_with_password(path, WRITE_MASTER),
                           vault_path=path) as running:
        running.path = path
        yield running


def relying_party():
    from fido2.server import Fido2Server
    from fido2.webauthn import PublicKeyCredentialRpEntity
    return Fido2Server(PublicKeyCredentialRpEntity(name='Synthetic RP', id='example.com'))


def options_json(options):
    return json.dumps(dict(options.public_key), default=str)


def passkey_pin(harness, url, mode, **extra):
    broker = harness.broker
    listing = harness.frames(url)
    found = broker.dispatch(dict(action='search', query=PASSKEY_SITE['title']))['entries']
    handle = next(e['handle'] for e in found if e['title'] == PASSKEY_SITE['title'])
    request = dict(action='pin-passkey', passkey_protocol=1, route='extension', page_id=listing['page_id'],
                   frame_id=listing['main_frame_id'], top_url=url, mode=mode, handle=handle, metadata=PASSKEY_SITE)
    request.update(extra)
    return broker.dispatch(request)


def page_call(lab, kind, options, abort_after=None, timeout=30):
    lab.evaluate(f'run({json.dumps(kind)}, {options_json(options)}, {json.dumps(abort_after)})')
    lab.wait('window.outcome !== null', timeout)
    return lab.evaluate('window.outcome')


def passkey_result(broker, pin, timeout=0):
    return broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=pin['target'], timeout=timeout))


def passkey_commit(broker, **extra):
    found = broker.dispatch(dict(action='search', query=PASSKEY_SITE['title']))['entries']
    handle = next(e['handle'] for e in found if e['title'] == PASSKEY_SITE['title'])
    return broker.dispatch(dict(action='commit-passkey', passkey_protocol=1, handle=handle, metadata=PASSKEY_SITE,
                                decision='site-accepted', **extra))


def test_a_security_key_registers_and_signs_in_through_the_extension_for_a_real_relying_party(passkey_harness):
    from fido2.webauthn import PublicKeyCredentialUserEntity
    from pykeepass import PyKeePass
    from akdbx import passkeys
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    url = lab.navigate('/webauthn')
    # From fill extension 0.23.0 the wrapper is in every top HTTPS document from its start; without a pin a
    # call goes to the person's passkey window or, with nothing to offer, to the browser.
    assert lab.evaluate('native()') is False
    rp = relying_party()
    user = PublicKeyCredentialUserEntity(id=b'synthetic-user-handle', name=USERNAME, display_name='Synthetic')
    options, state = rp.register_begin(user, user_verification='required')
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'] and pin['mode'] == 'create' and pin['origin'] == ORIGIN and pin['expires_in'] == 60, pin
    assert lab.evaluate('native()') is False
    # A get call while a create pin is armed goes to the browser's own WebAuthn; the pin stays armed.
    sign_in, _ = rp.authenticate_begin([], user_verification='required')
    assert page_call(lab, 'get', sign_in, abort_after=300)['ok'] is False
    assert passkey_result(broker, pin)['state'] == 'waiting'

    outcome = page_call(lab, 'create', options)
    assert outcome['ok'] and outcome['credential'] and outcome['response'], outcome
    assert outcome['rawId'] == 32 and outcome['algorithm'] == -7 and outcome['transports'] == ['internal']
    assert outcome['assigned'] is True  # The page may replace toJSON, as GitHub's webauthn-json does (0.25.2).
    credential = rp.register_complete(state, outcome['json']).credential_data
    receipt = passkey_result(broker, pin, timeout=10)
    assert receipt == dict(ok=True, state='pending', mode='create', rp_id='example.com', origin=ORIGIN,
                           passkey_configured=False, metadata=PASSKEY_SITE, passkey_delivery=passkeys.DELIVERY)
    # The pin answered once: the next create call goes to the person's passkey window, and the page's abort
    # closes it again; nothing is saved.
    options, _ = rp.register_begin(user)
    assert page_call(lab, 'create', options, abort_after=300)['ok'] is False
    assert passkey_commit(broker) == dict(ok=True, state='saved', replaced=False, metadata=PASSKEY_SITE)
    saved = PyKeePass(str(harness.path), password=WRITE_MASTER).find_entries(title=PASSKEY_SITE['title'], first=True)
    assert saved.get_custom_property('KPEX_PASSKEY_CREDENTIAL_ID') == outcome['json']['id']
    assert saved.get_custom_property('KPEX_PASSKEY_RELYING_PARTY') == 'example.com'

    # Sign in on a new document, as a later "verify it's you" page.
    url = lab.navigate('/webauthn')
    options, state = rp.authenticate_begin([credential], user_verification='required')
    pin = passkey_pin(harness, url, 'get')
    assert pin['ok'], pin
    outcome = page_call(lab, 'get', options)
    assert outcome['ok'] and outcome['credential'] and outcome['response'], outcome
    assert rp.authenticate_complete(state, [credential], outcome['json']) == credential
    assert outcome['json']['response']['userHandle'] == passkeys.b64url(b'synthetic-user-handle')
    assert outcome['assigned'] is True
    assert passkey_result(broker, pin, timeout=10) == dict(ok=True, state='signed', mode='get', rp_id='example.com',
                                                           origin=ORIGIN, metadata=PASSKEY_SITE,
                                                           passkey_delivery=passkeys.DELIVERY)
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, route='extension', passkey='registered-and-signed')))


def test_a_passkey_pin_refuses_another_rp_id_and_ends_with_the_vault_lock(passkey_harness):
    from fido2.server import Fido2Server
    from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    url = lab.navigate('/webauthn')
    user = PublicKeyCredentialUserEntity(id=b'synthetic-user-handle', name=USERNAME, display_name='Synthetic')
    # The page asks for a relying party ID that WebAuthn does not allow for its origin: no key, nothing saved.
    other = Fido2Server(PublicKeyCredentialRpEntity(name='Other', id='other.example.org'), verify_origin=lambda _: True)
    options, _ = other.register_begin(user)
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    assert page_call(lab, 'create', options) == dict(ok=False, name='SecurityError')
    receipt = passkey_result(broker, pin, timeout=10)
    assert receipt['ok'] is False and receipt['state'] == 'refused' and 'relying party ID' in receipt['error']
    found = broker.dispatch(dict(action='search', query=PASSKEY_SITE['title']))['entries'][0]
    assert 'passkey_pending' not in found
    # A pinned --rp-id must equal the page's.
    options, _ = relying_party().register_begin(user)
    pin = passkey_pin(harness, url, 'create', rp_id='signup.example.com')
    assert page_call(lab, 'create', options) == dict(ok=False, name='SecurityError')
    # A lock ends the pin: the page's call goes to the browser's own WebAuthn.
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    broker.lock()
    assert page_call(lab, 'create', options, abort_after=500)['ok'] is False
    assert broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=pin['target']))['error'] == 'vault locked'


def test_a_security_key_registers_on_a_page_with_a_strict_csp_and_trusted_types(passkey_harness):
    """npm's settings pages send a nonce-only CSP, COEP and COOP; the pin and the answer must work there."""
    from fido2.webauthn import PublicKeyCredentialUserEntity
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    url = lab.navigate('/webauthn-strict')
    # The page's CSP does not stop the extension's own document-start wrapper.
    assert lab.evaluate('native()') is False
    rp = relying_party()
    options, state = rp.register_begin(PublicKeyCredentialUserEntity(id=b'strict-user', name=USERNAME,
                                                                     display_name='Synthetic'))
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    outcome = page_call(lab, 'create', options)
    assert outcome['ok'], outcome
    rp.register_complete(state, outcome['json'])


def test_a_frozen_webauthn_prototype_and_a_page_that_locks_its_functions_still_register(passkey_harness):
    from fido2.webauthn import PublicKeyCredentialUserEntity
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    rp = relying_party()
    user = PublicKeyCredentialUserEntity(id=b'frozen-user', name=USERNAME, display_name='Synthetic')
    url = lab.navigate('/webauthn-frozen')
    options, state = rp.register_begin(user)
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    outcome = page_call(lab, 'create', options)
    assert outcome['ok'], outcome
    rp.register_complete(state, outcome['json'])
    assert passkey_result(broker, pin, timeout=10)['state'] == 'pending'
    found = broker.dispatch(dict(action='search', query=PASSKEY_SITE['title']))['entries'][0]
    broker.dispatch(dict(action='commit-passkey', passkey_protocol=1, handle=found['handle'], metadata=PASSKEY_SITE,
                         decision='discard'))
    # A page that locks its own functions wraps the extension's document-start wrapper (0.23.0), so a pin
    # answers there too. A page loaded before the extension was installed still refuses with "page-locked".
    url = lab.navigate('/webauthn-locked')
    options, state = rp.register_begin(user)
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    outcome = page_call(lab, 'create', options)
    assert outcome['ok'], outcome
    rp.register_complete(state, outcome['json'])
    assert passkey_result(broker, pin, timeout=10)['state'] == 'pending'


# ----- passkey window (fill extension 0.23.0) ------------------------------------------------
def passkey_window(lab, timeout=15):
    """The extension's passkey window as a CDP session, once its choices show."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for target in lab.observer.call('Target.getTargets')['targetInfos']:
            if target['url'].startswith(route.EXTENSION_ORIGIN + 'passkey.html'):
                session = lab.observer.call('Target.attachToTarget', dict(targetId=target['targetId'],
                                                                          flatten=True))['sessionId']
                while time.monotonic() < deadline:
                    if lab.observer.evaluate('document.querySelectorAll("#choices button").length', session):
                        return target['targetId'], session
                    time.sleep(.05)
        time.sleep(.05)
    raise AssertionError('the passkey window did not open')


def window_text(lab, session):
    return lab.observer.evaluate('[...document.querySelectorAll("h1, #origin, #status, #account, button")]'
                                 '.map(e => e.textContent.trim())', session)


def start_call(lab, kind, options):
    lab.evaluate(f'run({json.dumps(kind)}, {options_json(options)}, null)')


def test_a_person_registers_and_signs_in_with_a_click_in_the_passkey_window(passkey_harness):
    """No agent pin: the page's call opens the extension's passkey window; a real click answers it."""
    from fido2.webauthn import PublicKeyCredentialUserEntity
    from pykeepass import PyKeePass
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    lab.navigate('/webauthn')
    rp = relying_party()
    user = PublicKeyCredentialUserEntity(id=b'window-user-handle', name=USERNAME, display_name='Synthetic')
    options, state = rp.register_begin(user, user_verification='required')
    start_call(lab, 'create', options)
    target, session = passkey_window(lab)
    shown = window_text(lab, session)
    assert shown[:2] == ['Save a passkey', ORIGIN] and 'Account: ' + USERNAME in shown, shown
    assert any(text.startswith('Add to ' + PASSKEY_SITE['title']) for text in shown), shown
    # Nothing is saved before the click.
    on_disk = PyKeePass(str(harness.path), password=WRITE_MASTER).find_entries(title=PASSKEY_SITE['title'], first=True)
    assert on_disk.get_custom_property('KPEX_PASSKEY_PRIVATE_KEY_PEM') is None
    lab.observer.evaluate('document.querySelector("#choices button").click()', session)
    lab.wait('window.outcome !== null', 30)
    outcome = lab.evaluate('window.outcome')
    assert outcome['ok'] and outcome['credential'] and outcome['response'], outcome
    credential = rp.register_complete(state, outcome['json']).credential_data
    on_disk = PyKeePass(str(harness.path), password=WRITE_MASTER).find_entries(title=PASSKEY_SITE['title'], first=True)
    assert on_disk.get_custom_property('KPEX_PASSKEY_CREDENTIAL_ID') == outcome['json']['id']
    assert on_disk.get_custom_property('akdbx.pending-passkey') is None and 'Passkey' in on_disk.tags
    # The window closed itself.
    deadline = time.monotonic() + 10
    while any(t['targetId'] == target for t in lab.observer.call('Target.getTargets')['targetInfos']):
        assert time.monotonic() < deadline, 'the passkey window stayed open'
        time.sleep(.1)

    # Sign in on a new document: the window lists the account; a click signs.
    lab.navigate('/webauthn')
    options, state = rp.authenticate_begin([credential], user_verification='required')
    start_call(lab, 'get', options)
    _, session = passkey_window(lab)
    shown = window_text(lab, session)
    assert shown[0] == 'Sign in with a passkey' and USERNAME + PASSKEY_SITE['title'] in shown, shown
    lab.observer.evaluate('document.querySelector("#choices button").click()', session)
    lab.wait('window.outcome !== null', 30)
    outcome = lab.evaluate('window.outcome')
    assert outcome['ok'], outcome
    assert rp.authenticate_complete(state, [credential], outcome['json']) == credential

    # Closing the window refuses the call: the page gets NotAllowedError.
    options, _ = rp.authenticate_begin([credential])
    start_call(lab, 'get', options)
    target, _ = passkey_window(lab)
    lab.observer.call('Target.closeTarget', dict(targetId=target))
    lab.wait('window.outcome !== null', 30)
    assert lab.evaluate('window.outcome') == dict(ok=False, name='NotAllowedError')

    # "Use another device or security key" hands the same call to the browser's own WebAuthn, unchanged.
    lab.observer.call('WebAuthn.enable', session=lab.session)
    authenticator = lab.observer.call('WebAuthn.addVirtualAuthenticator', dict(options=dict(
        protocol='ctap2', transport='usb', hasResidentKey=True, hasUserVerification=True, isUserVerified=True,
        automaticPresenceSimulation=True)), lab.session)['authenticatorId']
    options, state = rp.register_begin(PublicKeyCredentialUserEntity(id=b'fallback-user', name='fallback@example.com',
                                                                     display_name='Fallback'))
    start_call(lab, 'create', options)
    _, session = passkey_window(lab)
    lab.observer.evaluate('document.getElementById("fallback").click()', session)
    lab.wait('window.outcome !== null', 30)
    outcome = lab.evaluate('window.outcome')
    assert outcome['ok'], outcome
    rp.register_complete(state, outcome['json'])
    assert lab.observer.call('WebAuthn.getCredentials', dict(authenticatorId=authenticator), lab.session)['credentials']
    vault = PyKeePass(str(harness.path), password=WRITE_MASTER)
    assert not vault.find_entries(username='fallback@example.com')
    print(json.dumps(dict(browser=lab.version, kind=harness.kind, passkey_window='registered, signed in, closed, fallback')))


def test_a_locked_vault_leaves_the_call_to_the_browser_with_no_window(passkey_harness):
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    lab.navigate('/webauthn')
    broker.lock()
    deadline = time.monotonic() + 10
    while not harness.worker_call('state.locked'):
        assert time.monotonic() < deadline, 'the extension did not see the lock'
        time.sleep(.1)
    options, _ = relying_party().authenticate_begin([])
    assert page_call(lab, 'get', options, abort_after=1500)['ok'] is False
    assert not any(t['url'].startswith(route.EXTENSION_ORIGIN + 'passkey.html')
                   for t in lab.observer.call('Target.getTargets')['targetInfos'])


def test_a_passkey_pin_works_after_an_spa_step_to_another_path(passkey_harness):
    """npm's security-key step is a client-side route change (pushState to .../tfa/) after the page loaded."""
    from fido2.webauthn import PublicKeyCredentialUserEntity
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    trusted(harness)
    lab.observer.call('Page.navigate', {'url': ORIGIN + '/webauthn-spa'}, lab.session)
    lab.wait("location.pathname === '/webauthn-spa/' && document.readyState === 'complete'")
    url = ORIGIN + '/webauthn-spa/'
    rp = relying_party()
    options, state = rp.register_begin(PublicKeyCredentialUserEntity(id=b'spa-user', name=USERNAME, display_name='S'))
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'], pin
    outcome = page_call(lab, 'create', options)
    assert outcome['ok'], outcome
    rp.register_complete(state, outcome['json'])


@pytest.mark.parametrize('passkey_harness', ['unconfirmed'], indirect=True)
def test_a_passkey_pin_in_a_browser_that_has_not_confirmed_the_broker_says_so(passkey_harness):
    """As in a slot profile updated from a per-deployment build: paired, but no confirmed broker address.

    Before fill extension 0.23.1 the pin armed, and the page's call then failed in the browser without reaching
    the broker; now the pin itself names the missing confirmation.
    """
    harness = passkey_harness
    lab, broker = harness.lab, harness.broker
    assert broker.extension.approve(harness.token)
    url = lab.navigate('/webauthn')
    pin = passkey_pin(harness, url, 'create')
    assert pin['ok'] is False and pin['error'].startswith('passkey pin refused (untrusted): '), pin
    assert 'Trust this address' in pin['error']


SLOTTED_PHONE = ("const n=document.getElementById('phone'),host=document.createElement('div');host.id='host';"
                 "n.before(host);host.append(n);host.attachShadow({mode:'%s'}).innerHTML="
                 "'<div style=\"%s\"><slot></slot></div>';")


@pytest.mark.parametrize('mode,style,pins', [
    ('closed', 'opacity:0', False), ('closed', 'filter:opacity(0)', False),
    ('closed', 'mask-image:linear-gradient(transparent,transparent)', False),
    ('open', 'opacity:0', False), ('closed', '', True), ('open', '', True)])
def test_the_extension_checks_the_wrappers_of_a_closed_shadow_root(harness, mode, style, pins):
    """Issue #69: the extension sees closed roots (chrome.dom), so it checks their wrappers and fills a visible one."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/phone')
    lab.evaluate(SLOTTED_PHONE % (mode, style))
    target = identity_pin(harness, url, '#phone', field_purpose='tel')
    assert bool(target.get('ok')) is pins, target
    if pins:
        assert identity_fill(broker, target['target'])['ok']
        assert lab.digest('phone') != EMPTY
    else:
        assert lab.untouched()


@pytest.mark.parametrize('style,fills', [('opacity:0', False), ('', True)])
def test_the_extension_checks_a_closed_shadow_wrapper_around_a_processor_frame(harness, style, fills):
    """Issue #69 for processor frames on the extension route: the merchant's iframe owner is slotted."""
    lab, broker = harness.lab, harness.broker
    url = lab.navigate('/checkout')
    lab.wait("document.readyState === 'complete'")
    lab.evaluate("document.body.attachShadow({mode:'closed'}).innerHTML="
                 f"'<div style=\"{style}\"><slot></slot></div>'")
    session = harness.frame_session(STRIPE)
    lab.observer.evaluate("document.getElementById('payment-numberInput').focus()", session)
    frames = harness.frames(url)
    stripe = {f['origin']: f for f in frames['frames']}['https://js.stripe.com']
    for _ in range(8):  # The processor frame lays out again after the body is slotted (slower on macOS).
        target = broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=frames['page_id'],
                                      frame_id=stripe['frame_id'], top_url=url, selector='#payment-numberInput',
                                      field='cc-number', route='extension'))
        if target.get('ok') or not fills:
            break
        time.sleep(.25)
    assert bool(target.get('ok')) is fills, target
    if fills:
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        assert broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=target['target'],
                                    field='cc-number'))['ok']
    expected = sha(CARD['number']) if fills else EMPTY
    assert lab.observer.evaluate("digest('payment-numberInput')", session, await_promise=True) == expected


def test_namecheap_dashboard(harness, tmp_path, template):
    """Namecheap host mapped to the loopback fixture. Only synthetic keys and IPs."""
    import shutil
    from pykeepass import PyKeePass
    from akdbx import namecheap
    from akdbx.broker import open_vault_with_password
    from akdbx.writes import metadata

    lab, broker = harness.lab, harness.broker
    path = tmp_path / 'dashboard.kdbx'
    shutil.copyfile(template, path)
    vault = PyKeePass(str(path), password=WRITE_MASTER)
    entry = vault.find_entries(title='Synthetic site', first=True)
    entry.url = 'https://www.namecheap.com/'
    entry.set_custom_property('KP2A_URL_1', namecheap.ORIGIN)
    info = metadata(entry)
    vault.save()
    broker.vault = open_vault_with_password(path, WRITE_MASTER)
    trusted(harness)
    lab.origin = namecheap.ORIGIN
    url = lab.navigate('/settings/tools/apiaccess/')
    listing = harness.frames(url)
    page = dict(action='namecheap-page', page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url)
    controls = broker.dispatch(dict(page, client_ip='192.0.2.1'))
    assert controls['ok'] and controls['ip_listed'] and not controls['ip_entered'], controls
    assert set(controls['controls']) == namecheap.ROLES
    assert '1234abcd' not in json.dumps(controls)
    lab.evaluate('document.querySelector("input").value = "192.0.2.2"')
    controls = broker.dispatch(dict(page, client_ip='192.0.2.2'))
    assert not controls['ip_listed'] and controls['ip_entered']
    lab.evaluate('document.querySelector("input[type=password]").focus()')
    password = dict(page, action='pin-password-target', password_protocol=1, mode='password',
                    selector='input[type=password]:focus', route='extension', password_purpose='current-password')
    assert broker.dispatch(password)['ok']
    lab.evaluate('document.querySelector("input[type=password]").autocomplete = "new-password"')
    assert not broker.dispatch(password)['ok']
    lab.evaluate('document.querySelector("button").after(document.querySelector("button").cloneNode(true))')
    assert 'edit' not in broker.dispatch(dict(page, client_ip='192.0.2.1'))['controls']
    assert not broker.dispatch(dict(page, client_ip='192.0.2.1', extra=True))['ok']
    assert not broker.dispatch(dict(page, client_ip='192.0.2.1', top_url='https://example.org/'))['ok']
    assert not broker.dispatch(dict(page, pin_key=True, selector='input'))['ok']
    assert not broker.dispatch(dict(page, pin_key=True, top_url=url + '?extra'))['ok']
    assert not broker.dispatch(dict(page, pin_key=True, frame_id='f' * 32))['ok']
    pin = broker.dispatch(dict(page, pin_key=True))
    assert pin['ok'], pin
    lab.evaluate('document.querySelector("code").textContent = "abcd1234".repeat(4)')
    assert read_value(harness, pin, url) is None
    lab.evaluate('document.querySelector("code").after(document.querySelector("code").cloneNode(true))')
    assert not broker.dispatch(dict(page, pin_key=True))['ok']
    lab.evaluate('document.querySelector("code").remove()')
    pin = broker.dispatch(dict(page, pin_key=True))
    handle = broker.dispatch(dict(action='search', query='Synthetic site'))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='capture-secret', target=pin['target'], capture_protocol=1,
                                   metadata=info, handle=handle, field=namecheap.FIELD))
    assert receipt['ok'] and 'abcd1234' not in json.dumps(receipt), receipt
    saved = PyKeePass(str(path), password=WRITE_MASTER).find_entries(title=info['title'], first=True)
    assert saved.is_custom_property_protected(namecheap.FIELD)
    assert saved.get_custom_property(namecheap.FIELD) == 'abcd1234' * 4
    assert saved.is_custom_property_protected(namecheap.OWNER)
    assert saved.get_custom_property(namecheap.OWNER) == saved.username and saved.password == entry.password
    generic = read_pin(harness, url, selector='#key')
    handle = broker.dispatch(dict(action='search', query='Synthetic site'))['entries'][0]['handle']
    assert not broker.dispatch(dict(action='capture-secret', target=generic['target'], capture_protocol=1,
                                    metadata=info, handle=handle, field=namecheap.FIELD, replace=True))['ok']


def test_namecheap_unrelated_controls_and_masked_key(harness):
    from akdbx import namecheap
    lab, broker = harness.lab, harness.broker
    lab.origin = namecheap.ORIGIN
    url = lab.navigate('/settings/tools/apiaccess/')
    listing = harness.frames(url)
    page = dict(action='namecheap-page', page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url)
    lab.evaluate("""document.body.innerHTML = `<div><section><label>API Key</label><span>****</span></section>
        <section><code>${'abcd1234'.repeat(4)}</code></section>
        <form><input type=password><button>Save Changes</button></form>
        <section><h2>Whitelisted IPs</h2><form><input placeholder="IP Address"></form>
        <table><tr><th colspan=2>Description</th><th>IP Address</th></tr>
        <tr><td>A</td><td>192.0.2.1</td><td>192.0.2.2</td></tr></table></section></div>`; true""")
    controls = broker.dispatch(dict(page, client_ip='192.0.2.1'))
    assert set(controls['controls']) == {'ip'}
    assert not controls['ip_listed']
    assert not broker.dispatch(dict(page, pin_key=True))['ok']
    lab.evaluate("""document.body.insertAdjacentHTML('beforeend', `<div role="dialog"><h2>Add IP</h2>
        <form><input placeholder="IP Address"><input type=password><button>Save Changes</button></form>
        </div>`); true""")
    controls = broker.dispatch(dict(page, client_ip='192.0.2.1'))
    assert set(controls['controls']) == {'ip', 'password', 'save'}
    lab.evaluate("""const dialog = document.querySelector('[role=dialog]');
        dialog.setAttribute('aria-labelledby', 'ip-title');
        dialog.querySelector('h2').outerHTML = '<header><h2 id="ip-title">Add IP</h2></header>'; true""")
    controls = broker.dispatch(dict(page, client_ip='192.0.2.1'))
    assert set(controls['controls']) == {'ip', 'password', 'save'}
    lab.evaluate("""document.body.innerHTML = `<section><div><h2>API Key</h2><button>Edit</button></div>
        <div><h2>Whitelisted IPs</h2><button>Add IP</button><button form="other">Edit</button>
        <table><tr><th>IP Address</th><th>Description</th></tr><tr><td>192.0.2.2</td><td>
        <table><tr><th>IP Address</th></tr><tr><td>192.0.2.1</td></tr></table>
        </td></tr></table></div></section><form id="other"></form>`; true""")
    controls = broker.dispatch(dict(page, client_ip='192.0.2.1'))
    assert not controls['ip_listed']
    assert set(controls['controls']) == {'add_ip'}
    lab.evaluate('document.querySelector("button[form]").remove()')
    assert set(broker.dispatch(dict(page, client_ip='192.0.2.1'))['controls']) == {'add_ip'}
    for value in ['**** Request ID: <code>{}</code>', '<div>**** Request ID: <code>{}</code></div>']:
        html = '<div><label>API Key:</label> ' + value.format('abcd1234' * 4) + '</div>'
        lab.evaluate('document.body.innerHTML = ' + json.dumps(html) + '; true')
        assert not broker.dispatch(dict(page, pin_key=True))['ok']


def test_namecheap_nested_labels_and_separate_list(harness):
    from akdbx import namecheap

    fixtures = json.loads(Path(__file__).with_name('namecheap_pages.json').read_text())
    lab, broker = harness.lab, harness.broker
    lab.origin = namecheap.ORIGIN
    trusted(harness)

    def navigate(path):
        url = lab.navigate(path)
        listing = harness.frames(url)
        return dict(action='namecheap-page', page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url)

    def render(name):
        lab.evaluate('document.body.innerHTML = ' + json.dumps(fixtures[name]) + '; true')

    def controls(ip='192.0.2.1'):
        return broker.dispatch(dict(page, client_ip=ip))

    page = navigate('/settings/tools/apiaccess/')
    for name in ('dashboard', 'inline'):
        render(name)
        if name == 'dashboard':
            assert set(controls()['controls']) == {'edit'}
        pin = broker.dispatch(dict(page, pin_key=True))
        assert pin['ok'] and read_value(harness, pin, page['top_url']) == sha('1234abcd' * 4)
    pin = broker.dispatch(dict(page, pin_key=True))
    lab.evaluate('document.querySelector("span").textContent = "Other: " + "1234abcd".repeat(4); true')
    assert read_value(harness, pin, page['top_url']) is None
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-label-missing')
    render('masked')
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-ambiguous')
    assert controls() == dict(ok=False, reason='ip-panel-missing')

    lab.evaluate("""document.body.innerHTML = `<section><div><h2>API Key</h2><button>Edit</button></div>
        <div><h2>Whitelisted IPs</h2></div></section>`; true""")
    assert controls() == dict(ok=False, reason='ip-layout')
    render('inline')
    lab.evaluate('document.querySelector("span").style.cssText = "position:fixed;top:calc(100vh - 6px)"; true')
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-offscreen')

    render('nested')
    assert set(controls()['controls']) == {'edit'}
    pin = broker.dispatch(dict(page, pin_key=True))
    assert pin['ok'] and read_value(harness, pin, page['top_url']) == sha('1234abcd' * 4)
    pin = broker.dispatch(dict(page, pin_key=True))
    lab.evaluate('document.body.insertAdjacentHTML("beforeend", "<label>API Key</label>"); true')
    assert read_value(harness, pin, page['top_url']) is None
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-label-ambiguous')
    render('nested')
    lab.evaluate('document.querySelector("code").insertAdjacentHTML("afterend", "<code>" + "abcd1234".repeat(4) + "</code>"); true')
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-ambiguous')
    for change in [
        'key.querySelector("div").outerHTML = "<label for=other><em><span>API Key</span></em></label>"',
        'key.querySelector("span").outerHTML = "<label for=other>API Key</label>"',
        'key.querySelector("code").outerHTML = "<div><input readonly value=****>" + key.querySelector("code").outerHTML + "</div>"',
    ]:
        render('nested')
        lab.evaluate('(() => {const key = document.querySelector("section"); ' + change +
                     '; key.insertAdjacentHTML("afterend", "<input id=other readonly value=****>"); return true})()')
        assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-ambiguous')
    for change in [
        'panel.removeAttribute("aria-labelledby")',
        'panel.querySelector("h2").setAttribute("aria-label", "API Key")',
        'panel.querySelector("h2").setAttribute("aria-labelledby", "other")',
        'panel.querySelector("button").setAttribute("popovertarget", "other")',
        'panel.querySelector("button").setAttribute("commandfor", "other")',
        'panel.insertAdjacentHTML("afterend", "<div id=ips>History</div>")',
        'panel.insertAdjacentHTML("beforeend", "<button type=button>Edit</button>")',
        'panel.querySelector("button").before("Other account settings")',
        'panel.querySelector("button").setAttribute("aria-label", "Edit API key")',
        'panel.querySelector("header").append(" and API Key")',
        'panel.querySelector("button").outerHTML = "<section><button type=button>Edit</button></section>"',
    ]:
        render('nested')
        lab.evaluate('(() => {const panel = document.querySelector("[aria-labelledby]"); ' + change + '; return true})()')
        assert controls() == dict(ok=False, reason='ip-layout')

    previous = page
    page = navigate('/settings/tools/apiaccess/whitelisted-ips')
    render('list')
    assert not broker.dispatch(dict(previous, pin_key=True))['ok']
    assert not broker.dispatch(dict(page, pin_key=True))['ok']
    result = controls()
    assert set(result['controls']) == {'add_ip'} and result['ip_listed']
    assert not controls('192.0.2.2')['ip_listed']
    lab.evaluate('document.querySelector("main").append(document.querySelector("table").cloneNode(true)); true')
    assert not controls()['ip_listed']
    for change in [
        'table.outerHTML = "<section aria-label=History>" + table.outerHTML + "</section>"',
        'table.outerHTML = "<p id=other>History</p><section aria-labelledby=other>" + table.outerHTML + "</section>"',
        'table.createCaption().textContent = "History"',
        'table.rows[0].cells[0].style.visibility = "hidden"',
        'table.rows[0].cells[1].textContent = "IP Address"',
    ]:
        render('list')
        lab.evaluate('(() => {const table = document.querySelector("table"); ' + change + '; return true})()')
        assert not controls()['ip_listed']
    render('form')
    result = controls()
    assert set(result['controls']) == {'ip', 'description', 'password', 'save'}
    assert result['ip_entered'] and not result['ip_listed']
    render('wrongForm')
    assert set(controls()['controls']) == {'ip'}
    render('ambiguous')
    assert controls() == dict(ok=False, reason='ip-controls-ambiguous')


def test_namecheap_key_metadata_and_ip_diagnostics(harness):
    from akdbx import namecheap

    fixtures = json.loads(Path(__file__).with_name('namecheap_pages.json').read_text())
    lab, broker = harness.lab, harness.broker
    lab.origin = namecheap.ORIGIN
    trusted(harness)

    def navigate(path):
        url = lab.navigate(path)
        listing = harness.frames(url)
        return dict(action='namecheap-page', page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url)

    def render(name, change=''):
        lab.evaluate('document.body.innerHTML = ' + json.dumps(fixtures[name]) + ';' + change + '; true')

    page = navigate('/settings/tools/apiaccess/')
    for change in ['', 'document.querySelector("button").remove()', 'document.querySelector("small").remove()']:
        render('updated', change)
        lab.evaluate('document.body.onclick = () => document.body.dataset.clicked = "yes"; true')
        pin = broker.dispatch(dict(page, pin_key=True))
        assert pin['ok'] and read_value(harness, pin, page['top_url']) == sha('1234abcd' * 4)
        assert lab.evaluate('!document.body.dataset.clicked')
    render('updated')
    pin = broker.dispatch(dict(page, pin_key=True))
    lab.evaluate('document.querySelector("small").textContent = "Request ID"; true')
    assert read_value(harness, pin, page['top_url']) is None
    for change in [
        'document.querySelector("code").style.textTransform = "uppercase"',
        'document.querySelector("small").textContent += " Request ID"',
        'document.querySelector("small").hidden = true',
        'document.querySelector("button").textContent = "Other"',
        'document.querySelector("code").before("****")',
        'document.querySelector("button").after("****")',
    ]:
        render('updated', change)
        assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-field-layout')
    render('updated', """
        document.querySelector("div").outerHTML = '<label for="other">API Key</label>';
        document.body.insertAdjacentHTML("beforeend", "<input id=other>");
        document.querySelector("small").textContent = "Request ID"
    """)
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-ambiguous')
    render('updated', 'document.querySelector("code").insertAdjacentHTML("afterend", "<span>" + "abcd1234".repeat(4) + "</span>")')
    assert broker.dispatch(dict(page, pin_key=True)) == dict(ok=False, reason='key-ambiguous')

    page = navigate('/settings/tools/apiaccess/whitelisted-ips')
    request = dict(page, client_ip='192.0.2.1')
    render('unrecognized')
    assert broker.dispatch(request) == dict(ok=False, reason='ip-form-unrecognized')
    render('form', 'document.querySelector("form").style.cssText = "position:fixed;top:150vh"')
    assert broker.dispatch(request) == dict(ok=False, reason='ip-controls-unavailable')
    render('form', 'document.body.appendChild(document.createElement("div")).style.cssText = "position:fixed;inset:0;z-index:100"')
    assert broker.dispatch(request) == dict(ok=False, reason='ip-controls-obscured')


def test_namecheap_add_ip_overlay_without_a_dialog_role(harness):
    from akdbx import namecheap

    overlay = json.loads(Path(__file__).with_name('namecheap_pages.json').read_text())['overlay']
    lab, broker = harness.lab, harness.broker
    lab.origin = namecheap.ORIGIN
    url = lab.navigate('/settings/tools/apiaccess/whitelisted-ips')
    listing = harness.frames(url)
    request = dict(action='namecheap-page', page_id=listing['page_id'], frame_id=listing['main_frame_id'], top_url=url,
                   client_ip='192.0.2.1')

    def controls(change=''):
        lab.evaluate('(() => {document.body.innerHTML = ' + json.dumps(overlay) + ';'
                     'const [box, backdrop, ip, name] = ["box", "backdrop", "ip", "name"].map(id => document.getElementById(id));'
                     + change + '; return true})()')
        return broker.dispatch(request)

    form = {'ip', 'description', 'password', 'save'}
    result = controls()
    assert result['ok'] and set(result['controls']) == form, result
    assert result['ip_entered'] and not result['ip_listed']
    for role, selector in [('ip', '#ip'), ('description', '#name'), ('password', 'input[type=password]'), ('save', '#box button')]:
        spot = result['controls'][role]
        assert lab.evaluate(f'document.elementFromPoint({spot["x"]}, {spot["y"]}) === document.querySelector("{selector}")')
    wrap = 'box.innerHTML = "<form>" + box.innerHTML + "</form>";'
    row = '<tr><td>192.0.2.9</td><td><button>Edit</button></td></tr>'
    for change in [
        wrap,
        wrap + 'box.append(box.querySelector("button"))',
        'box.querySelector("h3").outerHTML = "<header>Add IP <button>×</button></header><p>Enter the details.</p>"',
        'box.querySelector("h3").innerHTML = "<b>Add</b> IP address <button>×</button>"',
        'box.querySelector("h3").outerHTML = "<header><a href=#>Home</a><button>×</button></header><h1>Add IP</h1>"',
        'box.querySelector("h3").insertAdjacentHTML("beforebegin", "<button><i aria-hidden=true>close</i></button>")',
        # Words in buttons and links before the title are not weighed.
        'box.querySelector("h3").insertAdjacentHTML("beforebegin", "<button>Edit IP</button>")',
        'box.querySelector("h3").insertAdjacentHTML("beforebegin", "<a href=#>Edit IP</a>")',
        'name.parentElement.previousSibling.textContent = "IP Name"',
        'name.outerHTML = "<textarea id=name>Add a server</textarea>"',
        'box.outerHTML = "<aside>" + box.outerHTML + "</aside>"',
        'backdrop.append(box)',
        'document.body.append(backdrop)',
        'document.querySelector("main").append(box.parentElement)',
        'ip.setAttribute("aria-label", "IP Address"); ip.value = "192.0.2.3"',
        'ip.placeholder = "0.0.0.0"; ip.insertAdjacentHTML("afterend", "<button>×</button>")',
        'ip.parentElement.previousSibling.id = "l"; ip.setAttribute("aria-labelledby", "l")',
        'box.append(ip.parentElement.parentElement); ip.parentElement.previousSibling.innerHTML = "<label for=ip>IP <b>Address</b></label>"',
        # Saved rows with their own buttons, also when one stays uncovered.
        f'document.querySelector("tbody").innerHTML += {json.dumps(row * 2)}',
        f'document.querySelector("tbody").innerHTML += {json.dumps(row)};'
        'document.querySelector("td button").style.cssText = "position:fixed;z-index:12;right:0;bottom:0"',
        # Page content that shares a wrapper with the overlay, and a widget above the backdrop.
        'document.querySelector("main").outerHTML = "<header><h1>Whitelisted IPs</h1><button>Add IP</button></header>";'
        'box.parentElement.insertAdjacentHTML("afterbegin", "<h2 style=margin-top:200vh>Help</h2>")',
        'document.body.insertAdjacentHTML("beforeend", "<iframe style=position:fixed;z-index:99;right:0;bottom:0;width:60px;height:60px></iframe>")',
    ]:
        result = controls(change)
        assert result['ok'] and set(result['controls']) == form, (change, result)
        assert result['ip_entered'] is ('192.0.2.3' not in change)
    assert set(controls(wrap + 'box.insertAdjacentHTML("beforeend", "<form></form>");'
                        'box.lastChild.append(box.querySelector("button"))')['controls']) == form - {'save'}

    low = 'box.style.cssText += "top:auto;bottom:-130px"; name.style.marginBottom = "80px";'
    cover_ip = ('ip.parentElement.style.position = "relative";'
                'ip.insertAdjacentHTML("afterend", "<i style=position:absolute;inset:0></i>");')
    edit = f'document.querySelector("tbody").innerHTML += {json.dumps(row * 2)};'
    # The list's own rules match the fields of this form too.
    in_list = (wrap + 'document.getElementById("ip").setAttribute("aria-label", "IP Address");'
               'document.querySelector("main").append(box.parentElement);')
    assert set(controls(in_list)['controls']) == form
    banner = ('box.remove(); backdrop.style.cssText += "inset:auto;left:0;top:0;width:100%;height:120px";'
              'document.querySelector("main").insertAdjacentHTML("beforeend", "<button style=position:fixed;bottom:0>Edit</button>");')
    password_only = 'box.innerHTML = "<h3>Add IP</h3><div>Password</div><input type=password>";'

    for reason, changes in {
        # Another form, or one that names another action.
        'ip-dialog-unsupported': ['box.querySelector("h3").textContent = "Edit IP"',
                                  'box.querySelector("h3").style.pointerEvents = "none"; box.querySelector("h3").textContent = "Edit IP"',
                                  'box.insertAdjacentHTML("beforeend", "<h4>Billing</h4>")',
                                  'box.querySelector("h3").outerHTML = "<div>Edit IP</div>"',
                                  'box.querySelector("h3").outerHTML = "<button>Edit IP</button>"',
                                  'box.querySelector("h3").remove()',
                                  'box.querySelector("h3").remove(); name.before("Edit IP"); name.placeholder = "Name"',
                                  'box.innerHTML = "<div>Edit IP</div><div><input placeholder=IP></div><input placeholder=Name>"',
                                  in_list + 'box.querySelector("h3").outerHTML = "<div>Edit IP</div>"',
                                  in_list + 'box.querySelector("h3").remove()',
                                  # The title belongs to a panel behind the one with the fields.
                                  'box.querySelector("h3").insertAdjacentHTML("afterend",'
                                  '"<b style=position:absolute;left:0;top:0;width:100%;height:60px>Edit IP</b>")',
                                  'box.querySelector("h3").innerHTML = "<b>Add</b> IP address <button>Close</button>"',
                                  'box.querySelector("h3").innerHTML = "Add IP <a href=#>range</a>"',
                                  'box.querySelector("h3").outerHTML = "<div>Edit IP</div><p>For a new address use <b>Add IP</b>.</p>"',
                                  'box.querySelector("h3").outerHTML = "<div>Add IP range</div><p>For one address use <b>Add IP</b>.</p>"',
                                  'box.querySelector("h3").outerHTML = "<div>Add IP</div><h3 aria-hidden=true>Edit IP</h3>"'],
        'ip-controls-ambiguous': ['name.parentElement.previousSibling.textContent = "IP Address"',
                                  'box.after(box.cloneNode(true)); box.nextSibling.style.top = "450px"'],
        'ip-form-unrecognized': ['ip.parentElement.previousSibling.textContent = "Address or host"',
                                 'ip.parentElement.append("Use IPv4")',
                                 'ip.insertAdjacentHTML("afterend", "<button>Use my IP</button>")',
                                 'ip.insertAdjacentHTML("afterend", "<button>to remove</button>")',
                                 'ip.insertAdjacentHTML("afterend", "<i aria-hidden=true>to remove</i>")',
                                 password_only,
                                 'ip.disabled = true',
                                 # A placeholder does not override the label or the row.
                                 'ip.placeholder = "IP Address"; ip.parentElement.previousSibling.textContent = "IP Address to remove"',
                                 'ip.placeholder = "IP Address"; ip.parentElement.previousSibling.innerHTML = "<label for=ip>IP Address to remove</label>"',
                                 # A field in a banner over Add IP, with a usable Edit button.
                                 banner + 'backdrop.innerHTML = "<input>"',
                                 banner + 'backdrop.innerHTML = "<input type=password>"',
                                 'ip.setAttribute("aria-label", "Server")',
                                 'ip.id = ""; ip.setAttribute("aria-labelledby", "a b");'
                                 'ip.parentElement.previousSibling.innerHTML = "<i id=a>IP address</i> <i id=b>to remove</i>"'],
        'ip-controls-unavailable': [low],
        # The rest of the form stays in front, or the fields of another panel do.
        'ip-controls-obscured': [cover_ip, cover_ip + edit,
                                 cover_ip + 'document.querySelector("main").append(box.parentElement)'],
        'ip-dialog-hidden': ['box.setAttribute("aria-hidden", "true")'],
        'ip-dialog-frame': ['box.innerHTML = "<iframe></iframe>"',
                            'box.outerHTML = "<iframe style=\'position:fixed;inset:0;z-index:12\'></iframe>"',
                            banner + 'backdrop.innerHTML = "<iframe style=width:100%;height:100%></iframe>"'],
        # Something else covers the list, or the form is not in front of it.
        'ip-overlay-unrecognized': ['box.remove()',
                                    'box.style.zIndex = 9',
                                    # The list's own rules match these forms, but nothing confirms the overlay.
                                    in_list + 'box.querySelector("h3").outerHTML = "<div>Edit IP</div>";'
                                    'box.style.position = "relative"; box.parentElement.style.cssText = ""',
                                    in_list + 'box.querySelector("h3").outerHTML = "<div>Edit IP</div>";'
                                    'document.body.insertAdjacentHTML("beforeend", "<i style=position:fixed;left:0;top:0;width:150px;height:140px;z-index:99></i>")',
                                    'backdrop.style.cssText += "inset:auto;left:0;top:0;width:150px;height:140px"'],
    }.items():
        for change in changes:
            assert controls(change) == dict(ok=False, reason=reason), change
    assert set(controls('backdrop.remove()')['controls']) == {'add_ip'}
    # A banner over Add IP is not a form. The list's own button stays usable.
    assert set(controls(banner)['controls']) == {'edit'}

    # A declared dialog. A label drawn over its own field passes the click on to the field.
    dialog = """document.body.innerHTML = `<main><h1>Whitelisted IPs</h1><button>Add IP</button></main>
        <div role=dialog style="position:fixed;inset:0;background:white"><h2>Add IP</h2><form><div style="position:relative">
        <input id=ip><label for=ip style="position:absolute;inset:0">IP Address</label></div></form></div>`;"""
    assert set(controls(dialog)['controls']) == {'ip'}
    assert controls(dialog + 'document.querySelector("label").innerHTML = "<span tabindex=0 style=position:absolute;inset:0></span>IP Address"') == dict(
        ok=False, reason='ip-dialog-obscured')
    assert controls(dialog + 'document.querySelector("form").insertAdjacentHTML("afterend", "<i style=position:fixed;inset:0></i>")') == dict(
        ok=False, reason='ip-dialog-obscured')
