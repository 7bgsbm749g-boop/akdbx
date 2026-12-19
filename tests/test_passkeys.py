"""Passkey data, storage and receipts, checked by a real WebAuthn relying party library.

Yubico's python-fido2 server verifies every registration and assertion that
akdbx builds (clientDataJSON, authenticatorData, the ``none`` attestation
object, the COSE key and the ES256, EdDSA and RS256 signatures), as a website
would. Storage runs against a real KDBX file: the committed attributes must be
KeePassXC's names, values and protection flags. Synthetic keys and vaults only.
"""
import base64
import hashlib
import json
import shutil

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fido2 import cbor as fido_cbor
from fido2.server import Fido2Server
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticatorData,
                            PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity)
from pykeepass import PyKeePass

from akdbx import passkeys
from akdbx.broker import Broker, open_vault_with_password
from akdbx.passkeys import (CREDENTIAL_ID, FLAG_BE, FLAG_BS, PENDING_FIELD, PRIVATE_KEY, RELYING_PARTY, TAG,
                            USER_HANDLE, USERNAME, PinRecord, Refusal)
from akdbx.web_unlock import start_unlock_server
from test_broker import RecordingTyper
from test_writes import MASTER, template  # noqa: F401  (fixture)

ORIGIN = 'https://login.example.com'
RP = 'example.com'
SITE = dict(title='Synthetic site', username='synthetic-account', url='https://login.example.com/login', group='Web')
OTHER = dict(title='Other site', username='synthetic-other', url='https://other.example.org/', group='Web')


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def tag(value):
    return {'$b64': value}


def page_create(options):
    """What the extension's page wrapper sends for PublicKeyCredentialCreationOptions (JSON form from fido2)."""
    options = json.loads(json.dumps(dict(options.public_key), default=str))
    options['challenge'] = tag(options['challenge'])
    options['user']['id'] = tag(options['user']['id'])
    for item in options.get('excludeCredentials', []):
        item['id'] = tag(item['id'])
    return options


def page_get(options):
    options = json.loads(json.dumps(dict(options.public_key), default=str))
    options['challenge'] = tag(options['challenge'])
    for item in options.get('allowCredentials', []):
        item['id'] = tag(item['id'])
    return options


def server(rp_id=RP):
    return Fido2Server(PublicKeyCredentialRpEntity(name='Synthetic RP', id=rp_id))


USER = PublicKeyCredentialUserEntity(id=b'synthetic-user-handle', name='synthetic-account', display_name='Synthetic')


# ----- data -------------------------------------------------------------------------
def test_cbor_is_canonical_and_decodes_with_a_real_decoder():
    value = {'fmt': 'none', 'attStmt': {}, 'authData': b'\x01' * 40, 1: 2, -1: 1, 3: -7, -2: b'x' * 32, 24: 'y' * 300}
    encoded = passkeys.cbor(value)
    assert fido_cbor.decode(encoded) == value
    # CTAP2 canonical order: major type, then shorter encoded keys, then bytewise.
    assert fido_cbor.encode(value) == encoded
    assert passkeys.cbor(2 ** 40) == fido_cbor.encode(2 ** 40) and passkeys.cbor(-500) == fido_cbor.encode(-500)


def test_a_registration_passes_a_real_relying_party_and_its_assertions_verify():
    rp = server()
    options, state = rp.register_begin(USER, user_verification='required')
    request = passkeys.parse_create(page_create(options), ORIGIN)
    assert request['rp_id'] == RP and request['user_handle'] == b64(b'synthetic-user-handle')
    response, credential_id, pem = passkeys.registration(RP, ORIGIN, request['challenge'], cred_props=True)
    auth = rp.register_complete(state, response)  # Origin, challenge, RP ID hash, flags, attestation 'none'.
    credential = auth.credential_data
    assert credential.credential_id == base64.urlsafe_b64decode(credential_id + '=')
    assert len(credential.credential_id) == 32 and credential.aaguid == passkeys.AAGUID
    assert str(credential.aaguid) == 'dc7e23c2-babe-49f3-a060-9b92e818e504'
    assert auth.is_user_present() and auth.is_user_verified() and auth.is_backup_eligible() and auth.is_backed_up()
    assert auth.counter == 0
    assert response['clientExtensionResults'] == {'credProps': {'rk': True}}
    attestation = AttestationObject(base64.urlsafe_b64decode(response['response']['attestationObject'] + '=='))
    assert attestation.fmt == 'none' and attestation.att_stmt == {}
    client = json.loads(base64.urlsafe_b64decode(response['response']['clientDataJSON'] + '=='))
    assert client == {'type': 'webauthn.create', 'challenge': b64(request['challenge']), 'origin': ORIGIN, 'crossOrigin': False}
    # The PEM is an unencrypted PKCS#8 P-256 key, as KeePassXC writes it.
    assert pem.startswith('-----BEGIN PRIVATE KEY-----\n') and pem.endswith('-----END PRIVATE KEY-----\n')
    key = serialization.load_pem_private_key(pem.encode(), None)
    assert isinstance(key.curve, ec.SECP256R1)
    spki = base64.urlsafe_b64decode(response['response']['publicKey'] + '==')
    assert serialization.load_der_public_key(spki).public_numbers() == key.public_key().public_numbers()

    for _ in range(2):
        options, state = rp.authenticate_begin([credential], user_verification='required')
        request = passkeys.parse_get(page_get(options), ORIGIN)
        assert request['allow'] == [credential.credential_id]
        signed = passkeys.assertion(RP, ORIGIN, request['challenge'], credential_id, pem, b64(b'synthetic-user-handle'))
        assert rp.authenticate_complete(state, [credential], signed) == credential
        assert signed['response']['userHandle'] == b64(b'synthetic-user-handle')
        data = AuthenticatorData(base64.urlsafe_b64decode(signed['response']['authenticatorData'] + '=='))
        assert data.counter == 0 and data.flags == 0x1D  # UP, UV, BE, BS: the counter stays 0, as KeePassXC.


def test_a_signature_for_another_origin_or_rp_fails_a_real_relying_party():
    rp = server()
    options, state = rp.register_begin(USER)
    response, credential_id, pem = passkeys.registration(RP, ORIGIN, passkeys.parse_create(page_create(options), ORIGIN)['challenge'])
    credential = rp.register_complete(state, response).credential_data
    options, state = rp.authenticate_begin([credential])
    challenge = passkeys.parse_get(page_get(options), ORIGIN)['challenge']
    with pytest.raises(ValueError):
        rp.authenticate_complete(state, [credential], passkeys.assertion(RP, 'https://evil.example.net', challenge,
                                                                         credential_id, pem, ''))
    with pytest.raises(ValueError):
        rp.authenticate_complete(state, [credential], passkeys.assertion('login.example.com', ORIGIN, challenge,
                                                                         credential_id, pem, ''))


@pytest.mark.parametrize('kind', ['ed25519', 'rsa'])
def test_keepassxc_ed25519_and_rsa_passkeys_sign_for_a_real_relying_party(kind):
    """KeePassXC also creates EdDSA and RS256 passkeys; a sign-in with them works too."""
    key = ed25519.Ed25519PrivateKey.generate() if kind == 'ed25519' else rsa.generate_private_key(65537, 2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    from fido2.cose import CoseKey
    credential_id = b'\x07' * 32
    credential = AttestedCredentialData.create(bytes(16), credential_id, CoseKey.for_alg(-8 if kind == 'ed25519' else -257)
                                               .from_cryptography_key(key.public_key()))
    rp = server()
    options, state = rp.authenticate_begin([credential])
    signed = passkeys.assertion(RP, ORIGIN, passkeys.parse_get(page_get(options), ORIGIN)['challenge'], b64(credential_id),
                                pem, '', be=False, bs=False)
    assert rp.authenticate_complete(state, [credential], signed) == credential
    assert AuthenticatorData(base64.urlsafe_b64decode(signed['response']['authenticatorData'] + '==')).flags == 0x05


def test_relying_party_ids_follow_the_webauthn_rule():
    assert passkeys.rp_id_valid('example.com', 'https://login.example.com')
    assert passkeys.rp_id_valid('login.example.com', 'https://login.example.com:8443')
    assert passkeys.rp_id_valid('www.npmjs.com', 'https://www.npmjs.com') and passkeys.rp_id_valid('npmjs.com', 'https://www.npmjs.com')
    assert passkeys.rp_id_valid('localhost', 'https://localhost:9443')
    for rp_id, origin in [('com', 'https://login.example.com'),            # a public suffix
                          ('github.io', 'https://user.github.io'),          # a public suffix (PSL private section)
                          ('other.example.com', 'https://login.example.com'),
                          ('ample.com', 'https://login.example.com'),       # not a label boundary
                          ('Example.com', 'https://login.example.com'),
                          ('127.0.0.1', 'https://127.0.0.1'), ('', 'https://login.example.com')]:
        assert not passkeys.rp_id_valid(rp_id, origin), rp_id


def test_page_options_refuse_strings_for_bytes_missing_es256_and_short_challenges():
    options, _ = server().register_begin(USER)
    good = page_create(options)
    assert passkeys.parse_create(good, ORIGIN)['attachment'] == 'platform'
    for change, name in [(lambda o: o.__setitem__('challenge', o['challenge']['$b64']), 'TypeError'),
                         (lambda o: o['user'].__setitem__('id', 'plain-string'), 'TypeError'),
                         (lambda o: o.__setitem__('challenge', tag(b64(b'short'))), 'TypeError'),
                         (lambda o: o.__setitem__('pubKeyCredParams', [{'type': 'public-key', 'alg': -257}]), 'NotSupportedError'),
                         (lambda o: o['rp'].__setitem__('id', 'other.example.org'), 'SecurityError')]:
        changed = json.loads(json.dumps(good))
        change(changed)
        with pytest.raises(Refusal) as refused:
            passkeys.parse_create(changed, ORIGIN)
        assert refused.value.name == name
    # An empty list means the defaults (ES256 and RS256); a cross-platform request keeps its attachment.
    changed = json.loads(json.dumps(good))
    changed['pubKeyCredParams'] = []
    changed['authenticatorSelection'] = {'authenticatorAttachment': 'cross-platform'}
    assert passkeys.parse_create(changed, ORIGIN)['attachment'] == 'cross-platform'


# ----- storage in a real KDBX ---------------------------------------------------------
@pytest.fixture
def vault_broker(tmp_path, template):  # noqa: F811
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    vault = PyKeePass(str(path), password=MASTER)
    web = vault.find_groups(name='Web', first=True)
    entry = vault.find_entries(title='Synthetic site', first=True)
    entry.url = SITE['url']
    vault.add_entry(web, OTHER['title'], OTHER['username'], 'synthetic-other-password', url=OTHER['url'])
    vault.save()
    broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    server_, _ = start_unlock_server(broker, path, None, tmp_path / 'private' / 'passkey.sock', 'https://node.example:9443')
    try:
        yield broker, path
    finally:
        server_.shutdown()
        server_.server_close()


def handle(broker, metadata=SITE):
    found = broker.dispatch(dict(action='search', query=metadata['title']))['entries']
    return next(e for e in found if e['title'] == metadata['title'])


def record(broker, mode, metadata=SITE, rp_id=None):
    item = handle(broker, metadata)
    entry = broker._resolve(item['handle'])
    return entry, PinRecord('token', '0' * 32, mode, ORIGIN, rp_id, entry.uuid, dict(metadata), broker.clock() + 60)


def commit(broker, decision='site-accepted', **extra):
    item = handle(broker)
    return broker.dispatch(dict(action='commit-passkey', passkey_protocol=1, handle=item['handle'], metadata=SITE,
                                decision=decision, **extra))


def saved(path):
    return PyKeePass(str(path), password=MASTER).find_entries(title=SITE['title'], first=True)


def test_a_registration_is_pending_until_commit_and_then_is_keepassxc_format(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, state = rp.register_begin(USER)
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        response, receipt = broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    credential = rp.register_complete(state, response).credential_data
    assert receipt == dict(ok=True, state='pending', mode='create', rp_id=RP, origin=ORIGIN, passkey_configured=False,
                           metadata=SITE, passkey_delivery=passkeys.DELIVERY)
    # Pending: one protected field; no KeePassXC attribute yet. No receipt holds a key or an ID.
    assert not any(k in json.dumps(receipt) for k in ('PRIVATE', response['id']))
    on_disk = saved(path)
    assert on_disk.is_custom_property_protected(PENDING_FIELD) and on_disk.get_custom_property(PRIVATE_KEY) is None
    found = handle(broker)
    assert found.get('passkey_pending') is True and 'passkey_configured' not in found

    assert commit(broker) == dict(ok=True, state='saved', replaced=False, metadata=SITE)
    on_disk = saved(path)
    assert on_disk.get_custom_property(PENDING_FIELD) is None and TAG in on_disk.tags
    assert on_disk.get_custom_property(RELYING_PARTY) == RP and on_disk.get_custom_property(USERNAME) == 'synthetic-account'
    assert on_disk.get_custom_property(CREDENTIAL_ID) == response['id']
    assert on_disk.get_custom_property(USER_HANDLE) == b64(b'synthetic-user-handle')
    assert on_disk.get_custom_property(FLAG_BE) == '1' and on_disk.get_custom_property(FLAG_BS) == '1'
    protected = {k: on_disk.is_custom_property_protected(k) for k in (USERNAME, CREDENTIAL_ID, PRIVATE_KEY, RELYING_PARTY,
                                                                       USER_HANDLE, FLAG_BE, FLAG_BS)}
    assert protected == {USERNAME: False, CREDENTIAL_ID: True, PRIVATE_KEY: True, RELYING_PARTY: False,
                         USER_HANDLE: True, FLAG_BE: False, FLAG_BS: False}
    assert on_disk.password == 'synthetic-old-password-only' and on_disk.history
    found = handle(broker)
    assert found.get('passkey_configured') is True and 'passkey_pending' not in found

    # The saved passkey signs for the relying party.
    options, state = rp.authenticate_begin([credential])
    entry, pin = record(broker, 'get', rp_id=RP)
    with broker._vault_lock:
        signed, receipt = broker.passkeys._sign(entry, pin, ORIGIN, page_get(options))
    assert rp.authenticate_complete(state, [credential], signed) == credential
    assert receipt == dict(ok=True, state='signed', mode='get', rp_id=RP, origin=ORIGIN, metadata=SITE,
                           passkey_delivery=passkeys.DELIVERY)


def test_a_second_registration_needs_replace_and_keeps_the_old_passkey_in_history(vault_broker):
    broker, path = vault_broker
    rp = server()
    first = []
    for _ in range(2):
        options, state = rp.register_begin(USER)
        entry, pin = record(broker, 'create')
        with broker._vault_lock:
            response, receipt = broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
        first.append(response['id'])
        if len(first) == 1:
            assert commit(broker)['state'] == 'saved'
    assert receipt['passkey_configured'] is True
    assert commit(broker)['error'] == 'passkey already configured; explicit --replace is required; pending passkey kept'
    assert commit(broker, replace=True) == dict(ok=True, state='saved', replaced=True, metadata=SITE)
    on_disk = saved(path)
    assert on_disk.get_custom_property(CREDENTIAL_ID) == first[1]
    assert first[0] in [h.get_custom_property(CREDENTIAL_ID) for h in on_disk.history]
    assert on_disk.tags.count(TAG) == 1
    # A discard removes only the pending passkey.
    options, _ = rp.register_begin(USER)
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    assert commit(broker, decision='discard') == dict(ok=True, state='discarded', metadata=SITE)
    assert saved(path).get_custom_property(CREDENTIAL_ID) == first[1] and saved(path).get_custom_property(PENDING_FIELD) is None
    assert commit(broker)['error'] == 'no pending passkey on this entry; nothing changed'


def test_the_site_excluding_the_saved_passkey_and_other_refusals_save_nothing(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, state = rp.register_begin(USER)
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        response, _ = broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    credential = rp.register_complete(state, response).credential_data
    assert commit(broker)['state'] == 'saved'
    before = saved(path).mtime
    options, _ = rp.register_begin(USER, credentials=[credential])  # excludeCredentials holds the saved one.
    entry, pin = record(broker, 'create')
    with broker._vault_lock, pytest.raises(Refusal) as refused:
        broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    assert refused.value.name == 'InvalidStateError'
    # A pinned --rp-id must equal the page's.
    options, _ = rp.register_begin(USER)
    entry, pin = record(broker, 'create', rp_id='login.example.com')
    with broker._vault_lock, pytest.raises(Refusal) as refused:
        broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    assert refused.value.name == 'SecurityError'
    # A sign-in for another credential, or for another RP ID, gets no signature.
    other = AttestedCredentialData.create(bytes(16), b'\x01' * 32, credential.public_key)
    options, _ = rp.authenticate_begin([other])
    entry, pin = record(broker, 'get', rp_id=RP)
    with broker._vault_lock, pytest.raises(Refusal):
        broker.passkeys._sign(entry, pin, ORIGIN, page_get(options))
    options, _ = server('login.example.com').authenticate_begin([credential])
    entry, pin = record(broker, 'get', rp_id=RP)
    with broker._vault_lock, pytest.raises(Refusal):
        broker.passkeys._sign(entry, pin, ORIGIN, page_get(options))
    assert saved(path).mtime == before


def pin_request(broker, metadata=SITE, **extra):
    item = handle(broker, metadata)
    request = dict(action='pin-passkey', passkey_protocol=1, route='extension', page_id='0123abcd.7', frame_id='F' * 32,
                   top_url='https://login.example.com/settings/security', mode='create', handle=item['handle'],
                   metadata=metadata)
    request.update(extra)
    return broker.dispatch(request)


def test_pins_refuse_another_origin_a_missing_passkey_no_extension_and_a_locked_vault(vault_broker):
    broker, _ = vault_broker
    assert pin_request(broker, OTHER) == dict(ok=False, error=passkeys.NOT_ON_ORIGIN)
    assert pin_request(broker, mode='get') == dict(ok=False, error=passkeys.NO_PASSKEY)
    assert pin_request(broker, rp_id='other.example.org')['error'] == 'passkey refused: --rp-id is not valid for the page origin'
    assert pin_request(broker, top_url='http://login.example.com/')['error'] == passkeys.INVALID
    assert pin_request(broker)['error'].startswith('passkey pin refused (no-browser): ')
    assert pin_request(broker, browser_slot='slot1')['error'].startswith('browser slot applies only to the cdp route')
    assert broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target='0' * 64)) == dict(
        ok=False, error='unknown or expired passkey pin')
    broker.lock()
    assert broker.dispatch(dict(action='pin-passkey', passkey_protocol=1))['error'] == 'vault locked'


def test_status_reports_the_passkey_capability(vault_broker):
    broker, _ = vault_broker
    status = broker.dispatch(dict(action='ping'))
    assert status['passkey_protocol'] == 1 and status['passkey_routes'] == ['extension']
    assert status['passkey_delivery'] == 'extension-webauthn-v1' and status['extension_passkey_min_version'] == '0.22.0'
    assert status['passkey_algorithms'] == ['ES256']
    assert status['extension_passkey_page_methods_min_version'] == '0.25.2'  # GitHub's webauthn-json (0.61.8).


def test_client_data_hash_matches_what_the_signature_covers():
    key = ec.generate_private_key(ec.SECP256R1())
    pem = passkeys.private_key_pem(key)
    challenge = b'\x05' * 32
    signed = passkeys.assertion(RP, ORIGIN, challenge, b64(b'\x09' * 32), pem, '')
    data = base64.urlsafe_b64decode(signed['response']['clientDataJSON'] + '==')
    auth = base64.urlsafe_b64decode(signed['response']['authenticatorData'] + '==')
    signature = base64.urlsafe_b64decode(signed['response']['signature'] + '==')
    key.public_key().verify(signature, auth + hashlib.sha256(data).digest(), ec.ECDSA(hashes.SHA256()))
    assert auth[:32] == hashlib.sha256(RP.encode()).digest()


class FakeChannel:
    """A paired channel whose sealing is a pass-through: the tests check the broker's logic, not AES-GCM."""

    def open(self, sealed, context):
        return sealed

    def seal(self, values, context):
        return {'sealed': context}

    def notify(self, *args, **kwargs):
        pass


def armed(broker, mode='create', rp_id=None):
    """A pin as pin-passkey publishes it, without a browser."""
    from akdbx.extension_route import ExtensionPin
    _, record_ = record(broker, mode, rp_id=rp_id)
    channel, now = FakeChannel(), broker.clock()
    pin = ExtensionPin(broker.extension, channel, 7, 'D' * 32, 'a' * 32, 'passkey', mode, ORIGIN + '/settings',
                       ORIGIN + '/settings', [dict(document_id='D' * 32, url=ORIGIN + '/settings')], now, now + 60)
    token = broker.extension._publish(pin)
    record_.token, record_.pin_id = token, pin.pin_id
    broker.passkeys.records[pin.pin_id] = record_
    return channel, pin, token


def page_message(pin, kind, options):
    return dict(type='request', id='p1', op='passkey', pin_id=pin.pin_id,
                sealed=dict(value=json.dumps(dict(kind=kind, options=options)),
                            facts=dict(tab_id=pin.tab_id, document_id=pin.document_id, pin_id=pin.pin_id, kind=kind,
                                       url=ORIGIN + '/settings')))


def test_a_result_that_waits_during_the_save_reports_the_saved_key_not_an_expired_pin(vault_broker, monkeypatch):
    import threading
    import time
    broker, _ = vault_broker
    channel, pin, token = armed(broker)
    options, state = server().register_begin(USER)
    original = broker.totp_captures._commit

    def slow_commit(*args):
        time.sleep(1)  # A real Argon2 vault takes this long or longer to save.
        return original(*args)
    monkeypatch.setattr(broker.totp_captures, '_commit', slow_commit)
    results = []
    waiter = threading.Thread(target=lambda: results.append(broker.dispatch(dict(
        action='passkey-result', passkey_protocol=1, target=token, timeout=20))))
    waiter.start()
    time.sleep(.3)
    with broker._vault_lock:
        answer = broker.passkeys.answer(channel, page_message(pin, 'create', page_create(options)))
    waiter.join(30)
    assert answer['ok'] is True
    assert results and results[0]['state'] == 'pending', results


def test_a_second_registration_is_refused_while_one_is_pending(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, _ = rp.register_begin(USER)
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    before = saved(path).get_custom_property(PENDING_FIELD)
    # At the pin, and for a pin made before the first save.
    assert pin_request(broker) == dict(ok=False, error=passkeys.PENDING)
    options, _ = rp.register_begin(USER)
    entry, pin = record(broker, 'create')
    with broker._vault_lock, pytest.raises(Refusal) as refused:
        broker.passkeys._create(entry, pin, ORIGIN, page_create(options))
    assert refused.value.name == 'InvalidStateError'
    assert saved(path).get_custom_property(PENDING_FIELD) == before
    # The documented retry: discard, then register again.
    assert commit(broker, decision='discard')['state'] == 'discarded'
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        assert broker.passkeys._create(entry, pin, ORIGIN, page_create(options))[1]['state'] == 'pending'


def test_an_empty_account_name_commits_and_a_missing_one_is_refused(vault_broker):
    broker, path = vault_broker
    options, _ = server().register_begin(USER)
    page = page_create(options)
    page['user']['name'] = ''
    entry, pin = record(broker, 'create')
    with broker._vault_lock:
        broker.passkeys._create(entry, pin, ORIGIN, page)
    assert commit(broker) == dict(ok=True, state='saved', replaced=False, metadata=SITE)
    assert saved(path).get_custom_property(RELYING_PARTY) == RP
    del page['user']['name']
    with pytest.raises(Refusal) as refused:
        passkeys.parse_create(page, ORIGIN)
    assert refused.value.name == 'TypeError'


def test_the_cli_passes_on_the_extension_build_refusal_of_a_pin():
    from types import SimpleNamespace
    from akdbx import extension_route, passkey_cli
    text = extension_route.MISMATCH.format(loaded='0.22.0.1', expected='0.23.0.2')
    assert len(text) > 300
    assert passkey_cli.valid_receipt(SimpleNamespace(command='pin-passkey'), dict(ok=False, error=text), {})


def test_the_extensions_refusal_reason_reaches_the_pin_refusal(vault_broker, monkeypatch):
    """Fill extension 0.22.1 names which arm check failed; the broker passes on only a known word, never page text."""
    from akdbx import extension_route as route
    broker, _ = vault_broker
    replies = []

    class Channel:
        browser, version, id = 'chrome', '0.22.1.1', 'abcd0123'

        def supports_capture(self):
            return True

        def supports(self, version):
            return True

        def checked_call(self, op, timeout, **payload):
            assert op == 'pin' and payload['kind'] == 'passkey' and timeout == passkeys.ARM_TIMEOUT
            return replies.pop(0)

        def notify(self, *args, **kwargs):
            pass
    monkeypatch.setattr(broker.extension, '_channels_for', lambda request: ([Channel()], 7))
    replies.append(dict(ok=False, reason='tab-url'))
    assert pin_request(broker)['error'].startswith('passkey pin refused (tab-url): the tab no longer')
    replies.append(dict(ok=False, reason='page-locked'))
    assert '(page-locked)' in pin_request(broker)['error']
    replies.append(dict(ok=False, reason='relay-no-access'))
    assert pin_request(broker)['error'].startswith('passkey pin refused (relay-no-access): the browser does not let')
    # A code made of known words that the extension never sends is the broker's own "reply".
    replies.append(dict(ok=False, reason='no-browser-access'))
    assert pin_request(broker)['error'].startswith('passkey pin refused (reply): ')
    replies.append(dict(ok=False, reason='tab-exception-typeerror'))
    assert '(tab-exception-typeerror): the extension hit an internal error (exception-typeerror) in the tab check' \
        in pin_request(broker)['error']
    replies.append(dict(ok=False, reason='stale-check'))  # No longer a code the extension sends.
    assert pin_request(broker)['error'].startswith('passkey pin refused (reply): ')
    replies.append(dict(ok=False, reason='exception-typeerror'))
    assert '(exception-typeerror): the extension hit an internal error' in pin_request(broker)['error']
    # Any other word or shape is named as the broker's own check; the extension's text never reaches the agent.
    for reply, reason in ((dict(ok=False, reason='<script>'), 'reply'), (dict(ok=False, reason='tab-url', extra=1), 'reply'),
                          (dict(ok=False), 'refused'), (dict(ok=False, reason='visit-evil-example'), 'reply'),
                          (dict(ok=True, pin_id='x'), 'reply'), (dict(ok=False, reason=['tab-url']), 'reply'),
                          (dict(ok=False, reason={'a': 1}), 'reply')):
        replies.append(reply)
        error = pin_request(broker)['error']
        assert error.startswith(f'passkey pin refused ({reason}): '), error
        assert 'script' not in error and 'evil' not in error


def test_every_broker_side_pin_refusal_names_its_check(vault_broker, monkeypatch):
    """A paired browser that is gone, an old extension, a full pin table and a closed connection each say so."""
    from akdbx import extension_route as route
    broker, _ = vault_broker
    assert pin_request(broker)['error'].startswith('passkey pin refused (no-browser): ')

    class Channel:
        browser, version, id = 'chrome', '0.21.0.1', 'abcd0123'

        def __init__(self, old=False, closes=False):
            self.old, self.closes = old, closes

        def supports_capture(self):
            return True

        def supports(self, version):
            return not self.old

        def checked_call(self, op, timeout, **payload):
            raise route.ExtensionRefusal('channel-closed')

        def notify(self, *args, **kwargs):
            pass
    monkeypatch.setattr(broker.extension, '_channels_for', lambda request: ([Channel(old=True)], 7))
    assert pin_request(broker)['error'].startswith('passkey pin refused (old-extension): ')
    monkeypatch.setattr(broker.extension, '_channels_for', lambda request: ([Channel()], 7))
    assert pin_request(broker)['error'].startswith('passkey pin refused (channel-closed): ')
    assert pin_request(broker, frame_id='bad id!')['error'].startswith('passkey pin refused (frame-id): ')
    monkeypatch.setattr(route, 'MAX_PINS', 0)
    assert pin_request(broker)['error'].startswith('passkey pin refused (pins-full): ')


def test_the_cli_waits_longer_for_a_pin_than_the_broker_waits_for_the_extension():
    from akdbx import cli, passkey_cli
    payload = dict(action='pin-passkey')
    assert cli._request_timeout(payload) == passkey_cli.request_timeout(payload) > passkeys.ARM_TIMEOUT + 5


def test_a_closed_channel_refuses_a_pin_call_with_channel_closed():
    """A browser that disconnects before the broker's send: the real Channel.call path names it."""
    import socket as socket_module
    from cryptography.hazmat.primitives import serialization
    from akdbx import extension_route as route
    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    left, right = socket_module.socketpair()
    with right:
        channel = route.Channel(None, left, 'chrome', point, '0.22.2.1')
        channel.close()
        with pytest.raises(route.ExtensionRefusal) as refused:
            channel.call('pin', 1, kind='passkey')
    assert refused.value.reason == 'channel-closed'


def test_a_pin_the_browser_consumed_without_asking_the_broker_ends_with_a_reason(vault_broker):
    """passkey-note: the extension armed and consumed the pin but could not ask the broker (fill extension 0.23.1)."""
    from akdbx.extension_route import ExtensionError
    broker, _ = vault_broker
    channel, pin, token = armed(broker)
    note = dict(type='request', id='n1', op='passkey-note', pin_id=pin.pin_id, reason='untrusted')
    with pytest.raises(ExtensionError):
        broker.passkeys.note(channel, {**note, 'reason': 'page text'})
    assert broker.passkeys.note(channel, note) == dict(ok=True)
    result = broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=token))
    assert result['ok'] is False and result['state'] == 'refused' and 'Trust this address' in result['error']
    assert token not in broker.extension.pins
    # A second note, or one for another channel's pin, changes nothing.
    assert broker.passkeys.note(channel, note) == dict(ok=True)
    assert broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=token)) == result


def test_a_noted_refusal_is_visible_while_the_pin_release_is_still_on_its_way(vault_broker):
    """note() stores the receipt in the same step as the pin's removal; the browser release comes after."""
    import threading
    broker, _ = vault_broker
    channel, pin, token = armed(broker)
    releasing, release = threading.Event(), threading.Event()

    def slow_notify(*args, **kwargs):
        releasing.set()
        release.wait(10)
    channel.notify = slow_notify
    note = dict(type='request', id='n1', op='passkey-note', pin_id=pin.pin_id, reason='no-reply')
    worker = threading.Thread(target=broker.passkeys.note, args=(channel, note))
    worker.start()
    try:
        assert releasing.wait(10)
        result = broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=token))
        assert result['state'] == 'refused', result
    finally:
        release.set()
        worker.join(10)
