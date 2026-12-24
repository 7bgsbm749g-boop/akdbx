"""Security-key quick unlock (WebAuthn PRF): setup, signed unlock, wrong answers, stale setups, forget.

Synthetic vaults, keys and secrets only. A real browser with a virtual WebAuthn
authenticator drives the page in tests/test_portal_browser.py; here a P-256 key
in the test signs the assertions, and the PRF secret is a fixed synthetic value,
as the key would give it for its salt.
"""
from __future__ import annotations

import hashlib
import html
import io
import json
import re
import struct
from urllib.parse import urlencode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pykeepass import PyKeePass, create_database

from akdbx.broker import Broker
from akdbx.quick_unlock import (MAX_RECORDS, MAX_STORED, BadAssertion, Full, Mismatch, QuickUnlock, QuickUnlockError,
                                b64u, vault_id)
from akdbx.web_unlock import start_unlock_server
from test_broker import RecordingTyper
from test_web_unlock import call, route

MASTER = 'synthetic master'
CREDENTIAL = b'synthetic-credential-id-0001'
SECRET = bytes(range(32))
ORIGIN = 'https://node.example:9443'
RP = 'node.example'


class Key:
    """A synthetic WebAuthn credential key that signs assertions like an authenticator."""

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def assertion(self, challenge: str, *, origin=ORIGIN, rp=RP, flags=0x05, kind='webauthn.get'):
        client = json.dumps({'type': kind, 'challenge': challenge, 'origin': origin, 'crossOrigin': False}).encode()
        auth = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + struct.pack('>I', 7)
        signature = self.private.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return client, auth, signature


class MemoryStore:
    def __init__(self):
        self.records, self.broken = [], False

    def load_quick_unlock(self):
        if self.broken:
            raise ValueError('invalid quick unlock state')
        return json.loads(json.dumps(self.records))

    def save_quick_unlock(self, records):
        self.records = json.loads(json.dumps(records))

    def quick_unlock_available(self):
        return True


def enrolled(store=None, key=None, vault='vault-a'):
    quick = QuickUnlock(store or MemoryStore(), vault, clock=lambda: 1000.0)
    key = key or Key()
    token, salt = quick.new_setup(RP)
    assert quick.take_setup(token, RP) == salt and quick.take_setup(token, RP) is None
    quick.enroll(RP, CREDENTIAL, SECRET, salt, key.public, -7, MASTER, b'<KeyFile>material</KeyFile>')
    return quick, key, salt


def test_a_setup_opens_only_after_a_valid_signature_for_this_page():
    quick, key, salt = enrolled()
    assert quick.credentials(RP) == [{'id': b64u(CREDENTIAL), 'salt': b64u(salt)}]
    assert quick.credentials('other.example') == []
    challenge = b64u(quick.new_challenge(RP))
    quick.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(challenge))
    assert quick.open(RP, CREDENTIAL, SECRET) == (MASTER, b'<KeyFile>material</KeyFile>')
    # The challenge works once.
    with pytest.raises(QuickUnlockError):
        quick.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(challenge))
    # A touch on another page of the same host name, or another key, opens nothing.
    for assertion in (key.assertion(b64u(quick.new_challenge(RP)), origin='http://node.example:8080'),
                      key.assertion(b64u(quick.new_challenge(RP)), origin='https://evil.example'),
                      key.assertion(b64u(quick.new_challenge(RP)), rp='evil.example'),
                      key.assertion(b64u(quick.new_challenge(RP)), flags=0x04),  # no user presence
                      key.assertion(b64u(quick.new_challenge(RP)), kind='webauthn.create'),
                      Key().assertion(b64u(quick.new_challenge(RP)))):
        with pytest.raises(BadAssertion):
            quick.verify(RP, ORIGIN, CREDENTIAL, *assertion)
    # An unknown challenge (an old page) is not an attempt.
    with pytest.raises(QuickUnlockError):
        quick.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(b64u(b'\0' * 32)))
    with pytest.raises(QuickUnlockError):
        quick.verify(RP, ORIGIN, b'another credential', *key.assertion(b64u(quick.new_challenge(RP))))
    # A wrong secret from the right key: a browser that computes PRF differently.
    with pytest.raises(Mismatch):
        quick.open(RP, CREDENTIAL, bytes(32))
    saved = json.dumps(quick.store.records)
    assert MASTER not in saved and 'material' not in saved and b64u(SECRET) not in saved
    assert quick.forget(RP) == 1 and quick.credentials(RP) == []


def test_tokens_and_challenges_expire_and_bind_the_address():
    clock = [0.0]
    quick = QuickUnlock(MemoryStore(), 'vault-a', clock=lambda: clock[0])
    key = Key()
    token, _ = quick.new_setup(RP, lifetime=60)
    assert quick.take_setup(quick.new_setup(RP)[0], 'other.example') is None
    quick.enroll(RP, CREDENTIAL, SECRET, b's' * 32, key.public, -7, MASTER, None)
    challenge = b64u(quick.new_challenge(RP, lifetime=60))
    other = b64u(quick.new_challenge('other.example'))
    clock[0] = 61
    assert quick.take_setup(token, RP) is None
    with pytest.raises(QuickUnlockError):
        quick.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(challenge))
    with pytest.raises(QuickUnlockError):
        quick.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(other))


def test_setups_belong_to_one_vault():
    store = MemoryStore()
    quick, key, _ = enrolled(store)
    other = QuickUnlock(store, 'vault-b')
    assert other.credentials(RP) == [] and other.forget(RP) == 0
    with pytest.raises(QuickUnlockError):
        other.verify(RP, ORIGIN, CREDENTIAL, *key.assertion(b64u(other.new_challenge(RP))))
    assert quick.count(RP) == 1
    assert vault_id('/a/vault.kdbx') != vault_id('/b/vault.kdbx')


def test_the_limits_refuse_a_new_key_and_keep_the_others():
    store = MemoryStore()
    quick = QuickUnlock(store, 'vault-a')
    key = Key()
    for number in range(MAX_RECORDS):
        quick.enroll(RP, b'credential-%d' % number, SECRET, b's' * 32, key.public, -7, MASTER, None)
    assert quick.full(RP)
    with pytest.raises(Full):
        quick.enroll(RP, b'credential-new', SECRET, b's' * 32, key.public, -7, MASTER, None)
    # The same credential again replaces its own setup.
    quick.enroll(RP, b'credential-0', SECRET, b't' * 32, key.public, -7, MASTER, None)
    assert quick.count(RP) == MAX_RECORDS
    # Another address (a renamed relay) has its own limit.
    assert not quick.full('new.example')
    quick.enroll('new.example', b'credential-0', SECRET, b's' * 32, key.public, -7, MASTER, None)
    # The whole broker has a larger limit; clearing it removes every setup.
    for number in range(MAX_STORED - quick.stored()):
        QuickUnlock(store, f'vault-{number}').enroll(RP, b'c', SECRET, b's' * 32, key.public, -7, MASTER, None)
    with pytest.raises(Full):
        quick.enroll('third.example', b'credential-0', SECRET, b's' * 32, key.public, -7, MASTER, None)
    assert quick.forget_all() == MAX_STORED and quick.stored() == 0


def test_an_unreadable_setup_file_is_never_overwritten():
    store = MemoryStore()
    quick, key, _ = enrolled(store)
    before = list(store.records)
    store.broken = True
    with pytest.raises(OSError):
        quick.enroll(RP, b'another', SECRET, b's' * 32, key.public, -7, MASTER, None)
    with pytest.raises(OSError):
        quick.forget(RP)
    with pytest.raises(OSError):
        quick.forget_all()
    store.broken = False
    assert store.records == before
    # A readable file with one damaged setup: setup and removal change nothing, so it is never lost.
    store.records = before + [{'v': 2, 'rp_id': RP, 'damaged': True}]
    damaged = json.dumps(store.records)
    with pytest.raises(OSError):
        quick.enroll(RP, b'another', SECRET, b's' * 32, key.public, -7, MASTER, None)
    with pytest.raises(OSError):
        quick.forget(RP)
    assert json.dumps(store.records) == damaged and quick.count(RP) == 1
    assert quick.damaged() and quick.stored() == 2
    # Clearing every setup is the user's own choice and removes the damaged one too.
    assert quick.forget_all() == 2 and store.records == [] and not quick.damaged()


def test_a_setup_never_grows_the_file_past_what_the_broker_reads():
    store = MemoryStore()
    key = Key()
    long = 'p' * 8192
    with pytest.raises(Full):
        for number in range(MAX_STORED):
            QuickUnlock(store, f'v{number // 8}').enroll(RP, b'c%d' % number, SECRET, b's' * 32, key.public, -7,
                                                         long, None)
    assert 0 < len(store.records) < MAX_STORED
    assert len(json.dumps({'records': store.records}).encode()) <= 480 * 1024


def test_setup_refuses_a_wrong_public_key():
    quick = QuickUnlock(MemoryStore(), 'vault-a')
    for public, alg in ((Key().public, -257), (b'not a key', -7), (Key().public, -99)):
        with pytest.raises(ValueError):
            quick.enroll(RP, CREDENTIAL, SECRET, b's' * 32, public, alg, MASTER, None)
    with pytest.raises(ValueError):
        quick.enroll(RP, CREDENTIAL, SECRET, b's' * 32, Key().public, -7, None, None)


def vault_file(tmp_path, password=MASTER, name='vault'):
    folder = tmp_path / name
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / 'vault.kdbx'
    vault = create_database(io.BytesIO(), password=password)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Synthetic site', 'synthetic-account', 'synthetic-site-secret')
    vault.save(str(path))
    path.chmod(0o600)
    return path


def serve(tmp_path, database, origin=ORIGIN, keyfile=None):
    state = tmp_path / 'state'
    state.mkdir(mode=0o700, exist_ok=True)
    broker = Broker(None, RecordingTyper(), notification_state_path=state / 'notifications.json')
    server, url = start_unlock_server(broker, database, keyfile, tmp_path / 'private' / 'unlock.sock', origin)
    return broker, server, tmp_path / 'private' / 'unlock.sock'


def post(socket_path, path, fields):
    return call(socket_path, 'POST', path, urlencode(fields))


def setup_button(page):
    match = re.search(rb'data-quick-setup data-token="([^"]+)" data-rp="([^"]+)" data-salt="([^"]+)"', page)
    return match.group(1).decode(), match.group(2).decode(), match.group(3).decode()


def set_up(socket_path, page, key, credential=CREDENTIAL):
    token, _, _ = setup_button(page)
    return post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token, 'credential': b64u(credential),
                                               'prf': b64u(SECRET), 'public_key': b64u(key.public), 'alg': '-7'})


def challenge_of(page):
    return re.search(rb'data-challenge="([^"]+)"', page).group(1).decode()


def quick_fields(page, key, secret=SECRET, credential=CREDENTIAL, **options):
    client, auth, signature = key.assertion(challenge_of(page), **options)
    return {'quick_credential': b64u(credential), 'quick_prf': b64u(secret), 'quick_client': b64u(client),
            'quick_auth': b64u(auth), 'quick_signature': b64u(signature)}


def test_set_up_a_security_key_then_unlock_with_it(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up a security key' in page and not broker.locked
        token, rp, salt = setup_button(page)
        assert rp == RP
        status, _, page = set_up(socket_path, page, key)
        assert status == 200 and b'Security key set up' in page and b'Set up another security key' in page
        saved = tmp_path / 'state' / 'notifications.json.quick-unlock'
        assert saved.stat().st_mode & 0o777 == 0o600 and saved.parent.stat().st_mode & 0o777 == 0o700
        assert MASTER.encode() not in saved.read_bytes()
        status, _, _ = post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token,
                                                          'credential': b64u(CREDENTIAL), 'prf': b64u(SECRET),
                                                          'public_key': b64u(key.public), 'alg': '-7'})
        assert status == 403  # the token worked once
        broker.lock()
        link = route(broker.unlock_url)
        status, _, page = call(socket_path, 'GET', link)
        assert status == 200 and b'Unlock with a security key' in page
        listed = json.loads(html.unescape(re.search(rb'data-quick-credentials="([^"]+)"', page).group(1).decode()))
        assert listed == [{'id': b64u(CREDENTIAL), 'salt': salt}]
        stale = quick_fields(page, key)
        # A touch on another page of the same host name is a failed attempt.
        status, _, page = post(socket_path, link, quick_fields(page, key, origin='https://node.example:9999'))
        assert status == 401 and b'The security key did not unlock the vault' in page
        assert broker.unlock_link.remaining() == 2 and broker.locked
        # So is another key's signature.
        status, _, page = post(socket_path, link, quick_fields(page, Key()))
        assert status == 401 and broker.unlock_link.remaining() == 1
        # The right key with a wrong secret (a browser bug) costs no attempt.
        status, _, page = post(socket_path, link, quick_fields(page, key, secret=bytes(32)))
        assert status == 409 and b'different secret' in page and broker.unlock_link.remaining() == 1
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 200 and b'Vault unlocked' in page and not broker.locked
        assert broker.vault.find_entries(title='Synthetic site', first=True) is not None
        # A held key never adds more keys: only a master-password unlock offers the setup (0.68.0).
        assert b'data-token' not in sheet(page) and b'security key' not in sheet(page).lower()
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up another security key' in page
        # An old page's challenge (from a page that was never used) costs no attempt.
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url), stale)
        assert status == 409 and b'expired' in page and broker.unlock_link.remaining() == 3
    finally:
        server.shutdown()
        server.server_close()


def test_a_stale_setup_is_removed_and_costs_no_attempt(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert set_up(socket_path, page, key)[0] == 200
        broker.lock()
        # Another app changed the master password.
        changed = PyKeePass(str(database), password=MASTER)
        changed.password = 'another synthetic master'
        changed.save()
        link = route(broker.unlock_url)
        page = call(socket_path, 'GET', link)[2]
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 409 and b'no longer opens the vault' in page and b'did not count' in page
        assert broker.unlock_link.remaining() == 3 and broker.locked
        assert b'Unlock with a security key' not in page  # the stale setup is gone
    finally:
        server.shutdown()
        server.server_close()


def test_another_vault_on_the_same_broker_keeps_the_first_vaults_setup(tmp_path):
    first, second = vault_file(tmp_path, name='first'), vault_file(tmp_path, 'second synthetic master', 'second')
    key = Key()
    broker, server, socket_path = serve(tmp_path, first)
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert set_up(socket_path, page, key)[0] == 200
    finally:
        server.shutdown()
        server.server_close()
    broker, server, socket_path = serve(tmp_path, second)
    try:
        assert b'Unlock with a security key' not in call(socket_path, 'GET', route(broker.unlock_url))[2]
    finally:
        server.shutdown()
        server.server_close()
    broker, server, socket_path = serve(tmp_path, first)
    try:
        link = route(broker.unlock_url)
        page = call(socket_path, 'GET', link)[2]
        assert b'Unlock with a security key' in page
        assert post(socket_path, link, quick_fields(page, key))[0] == 200 and not broker.locked
    finally:
        server.shutdown()
        server.server_close()


def test_remove_one_registration_keeps_the_backup_and_other_vaults_and_addresses(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key, backup = Key(), Key()
    try:
        here = QuickUnlock(broker.unlock_notifications, vault_id(database))
        other = QuickUnlock(broker.unlock_notifications, 'another-vault')
        for vault, address in [(here, 'old.example'), (other, RP)]:
            vault.enroll(address, CREDENTIAL, SECRET, b's' * 32, key.public, -7, MASTER, None)
        _, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        _, _, page = set_up(socket_path, page, key)
        _, _, page = set_up(socket_path, page, backup, b'backup')
        assert re.findall(rb'data-credential="([^"]+)"', sheet(page)) == [
            b64u(CREDENTIAL).encode(), b64u(b'backup').encode()]
        assert sheet(page).count(b'data-quick-forget="one"') == 2
        assert b'Remove all 2 security keys set up here' in page
        token = setup_button(page)[0]
        fields = {'action': 'forget-one', 'token': token}
        target = {**fields, 'credential': b64u(CREDENTIAL)}
        for invalid in (fields, {**fields, 'credential': '!'}, {**target, 'action': 'forget'},
                        {**target, 'action': 'forget-all'}, [*target.items(), ('credential', '')]):
            assert post(socket_path, '/quick-unlock', invalid)[0] == 400
        assert post(socket_path, '/quick-unlock', {**target, 'token': 'invalid'})[0] == 403
        assert here.count(RP) == 2
        status, _, page = post(socket_path, '/quick-unlock', target)
        assert status == 200 and b'Removed 1 security key.' in page
        assert post(socket_path, '/quick-unlock', target)[0] == 403
        assert post(socket_path, '/quick-unlock', {**target, 'token': setup_button(page)[0]})[0] == 409
        assert here.count(RP) == here.count('old.example') == other.count(RP) == 1
        broker.lock()
        link = route(broker.unlock_url)
        page = call(socket_path, 'GET', link)[2]
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 409 and broker.locked
        status, _, page = post(socket_path, link, quick_fields(page, backup, credential=b'backup'))
        assert status == 200 and not broker.locked and b'data-quick-forget' not in sheet(page)
    finally:
        server.shutdown()
        server.server_close()


def test_quick_unlock_forms_are_strict_and_forgetting_needs_the_unlock_token(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        link = route(broker.unlock_url)
        good = {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET), 'quick_client': 'e30',
                'quick_auth': 'AA', 'quick_signature': 'AA'}
        for fields in ({'quick_credential': b64u(CREDENTIAL)},
                       {**good, 'quick_prf': b64u(bytes(16))},
                       {**good, 'quick_credential': '!!'},
                       {**good, 'password': MASTER}):
            assert post(socket_path, link, fields)[0] == 400
        # No setup for this key here: a retry, not an attempt.
        status, _, page = post(socket_path, link, good)
        assert status == 409 and broker.unlock_link.remaining() == 3
        # Setup and forget need the one-time token from the page that unlocked.
        assert post(socket_path, '/quick-unlock', {'action': 'forget', 'token': 'guess'})[0] == 409  # locked
        status, _, page = post(socket_path, link, {'password': MASTER})
        token, _, _ = setup_button(page)
        assert post(socket_path, '/quick-unlock', {'action': 'forget', 'token': 'guess'})[0] == 403
        # A setup the broker cannot use answers with the unlocked page and a new token.
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token,
                                                             'credential': b64u(CREDENTIAL), 'prf': b64u(SECRET),
                                                             'public_key': b64u(b'not a key'), 'alg': '-7'})
        assert status == 400 and b'cannot use' in page and setup_button(page)[0] != token
        status, _, page = set_up(socket_path, page, key)
        assert status == 200 and b'Remove the security key set up here' in page
        assert post(socket_path, '/quick-unlock', {'action': 'drop', 'token': setup_button(page)[0]})[0] == 400
        assert call(socket_path, 'GET', '/quick-unlock')[0] == 404
        token, _, _ = setup_button(page)
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'forget', 'token': token})
        assert status == 200 and b'Removed 1 security key.' in page and b'Remove the security key' not in page
        broker.lock()
        assert b'Unlock with a security key' not in call(socket_path, 'GET', route(broker.unlock_url))[2]
    finally:
        server.shutdown()
        server.server_close()


def test_no_setup_offer_without_a_state_folder_or_for_an_ip_address(tmp_path):
    database = vault_file(tmp_path)
    broker = Broker(None, RecordingTyper())
    server, url = start_unlock_server(broker, database, None, tmp_path / 'private' / 'unlock.sock', ORIGIN)
    try:
        status, _, page = post(tmp_path / 'private' / 'unlock.sock', route(url), {'password': MASTER})
        assert status == 200 and b'Set up a security key' not in page
    finally:
        server.shutdown()
        server.server_close()
    other = tmp_path / 'ip'
    other.mkdir(mode=0o700)
    broker, server, socket_path = serve(other, vault_file(other), origin='https://100.64.0.1:9443')
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up a security key' not in page
    finally:
        server.shutdown()
        server.server_close()


def test_a_vault_with_the_brokers_key_file_unlocks_with_the_security_key(tmp_path):
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    keyfile = folder / 'vault.key'
    keyfile.write_bytes(bytes(range(32)))
    keyfile.chmod(0o600)
    database = folder / 'vault.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER, keyfile=str(keyfile))
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.save(str(database))
    database.chmod(0o600)
    broker, server, socket_path = serve(tmp_path, database, keyfile=keyfile)
    key = Key()
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and set_up(socket_path, page, key)[0] == 200
        broker.lock()
        link = route(broker.unlock_url)
        page = call(socket_path, 'GET', link)[2]
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 200 and b'Vault unlocked' in page and not broker.locked
    finally:
        server.shutdown()
        server.server_close()


def test_a_full_broker_offers_to_remove_setups_of_other_addresses(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        # Setups for an old relay name fill the broker.
        mine = QuickUnlock(broker.unlock_notifications, vault_id(database))
        for number in range(MAX_RECORDS):
            mine.enroll('old.akdbx.link', b'c%d' % number, SECRET, b's' * 32, key.public, -7, MASTER, None)
        for number in range(MAX_STORED - MAX_RECORDS):
            QuickUnlock(broker.unlock_notifications, f'v{number}').enroll(
                'old.akdbx.link', b'c', SECRET, b's' * 32, key.public, -7, MASTER, None)
        token, _, _ = setup_button(page)
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'forget', 'token': token})
        assert status == 200 and b'Removed 0 security keys.' in page
        assert b'data-quick-setup ' not in page and b'its limit' in page
        token = re.search(rb'data-quick-forget="all" data-token="([^"]+)"', page).group(1).decode()
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'forget-all', 'token': token})
        assert status == 200 and f'Removed {MAX_STORED} security keys.'.encode() in page
        assert set_up(socket_path, page, key)[0] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_damaged_credential_id_can_still_be_removed_for_this_address(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        store = broker.unlock_notifications
        quick = QuickUnlock(store, vault_id(database))
        quick.enroll(RP, CREDENTIAL, SECRET, b's' * 32, Key().public, -7, MASTER, None)
        record, = store.load_quick_unlock()
        store.save_quick_unlock([{**record, 'credential': '!'}, {**record, 'rp_id': 'old.example'}])
        _, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert b'Damaged key ID' in page and b'data-quick-forget="one"' not in sheet(page)
        token = re.search(rb'data-quick-forget data-token="([^"]+)"', page).group(1).decode()
        status, _, _ = post(socket_path, '/quick-unlock', {'action': 'forget', 'token': token})
        assert status == 200 and quick.count(RP) == 0 and quick.count('old.example') == 1
    finally:
        server.shutdown()
        server.server_close()


def test_a_damaged_setup_offers_only_removing_all(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        status, _, page = set_up(socket_path, page, key)
        assert status == 200
        store = broker.unlock_notifications
        store.save_quick_unlock(store.load_quick_unlock() + [{'v': 2, 'damaged': True}])
        token, _, _ = setup_button(page)
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'forget', 'token': token})
        assert status == 503 and b'is damaged' in page and b'data-quick-setup ' not in page
        token = re.search(rb'data-quick-forget="all" data-token="([^"]+)"', page).group(1).decode()
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'forget-all', 'token': token})
        assert status == 200 and b'Removed 2 security keys.' in page and b'Set up a security key' in page
    finally:
        server.shutdown()
        server.server_close()


def offer_box(page):
    """The token and the state of the "Do not show security key setup again" box."""
    match = re.search(rb'<input type="checkbox" data-quick-offer data-token="([^"]+)" data-rp="[^"]+"( checked)?>', page)
    return match.group(1).decode(), bool(match.group(2))


def choose(socket_path, page, action):
    return post(socket_path, '/quick-unlock', {'action': action, 'token': offer_box(page)[0]})


SHOW_OPTION = b'name="show_key_setup" value="on">Show security key setup after this unlock'


def sheet(page):
    """The page without its shared script, which names every page's controls."""
    return page.split(b'<script')[0]


def test_a_hidden_setup_offer_stays_hidden_after_locks_and_restarts(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        assert SHOW_OPTION not in call(socket_path, 'GET', route(broker.unlock_url))[2]
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up a security key' in page
        assert b'does not fit your threat model, hide this with the box below.</p>' in page
        assert b'>Do not show security key setup again</label>' in page and offer_box(page)[1] is False
        status, _, page = choose(socket_path, page, 'hide')
        # This page keeps the setup; only later unlocks hide it.
        assert status == 200 and b'Security key setup is hidden from now on.' in page
        assert offer_box(page)[1] is True and b'Set up a security key' in page
        saved = tmp_path / 'state' / 'notifications.json.quick-unlock-offer'
        assert saved.stat().st_mode & 0o777 == 0o600 and json.loads(saved.read_bytes()) == {'hidden': True}
        broker.lock()
        status, _, page = call(socket_path, 'GET', route(broker.unlock_url))
        assert status == 200 and SHOW_OPTION in page
        tokens = dict(broker.unlock_link.quick.pending)
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Vault unlocked' in page and not broker.locked
        # The page as it was before 0.61.0: nothing about a security key.
        assert b'security key' not in sheet(page).lower() and b'data-token' not in sheet(page)
        assert broker.unlock_link.quick.pending == tokens  # no setup token was made
    finally:
        server.shutdown()
        server.server_close()
    # A restart (a new release too) keeps the choice: it lives in the broker's state folder.
    broker, server, socket_path = serve(tmp_path, database)
    try:
        assert SHOW_OPTION in call(socket_path, 'GET', route(broker.unlock_url))[2]
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'data-quick-setup' not in sheet(page) and b'data-token' not in sheet(page)
    finally:
        server.shutdown()
        server.server_close()


def test_a_lock_ends_the_setup_tokens_of_pages_from_before_it(tmp_path):
    """A page from before a lock cannot set up a key, or change the choice, after a later unlock."""
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        status, _, before = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and setup_button(before)[0] in broker.unlock_link.quick.pending
        broker.lock()
        assert broker.unlock_link.quick.pending == {}
        status, _, after = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and not broker.locked
        # The old page's token no longer works; the new page's does.
        assert set_up(socket_path, before, key)[0] == 403
        assert choose(socket_path, before, 'hide')[0] == 403
        assert broker.unlock_notifications.load_quick_unlock() == []
        assert broker.unlock_notifications.load_key_setup_hidden() is False
        assert set_up(socket_path, after, key)[0] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_the_unlock_form_shows_a_hidden_setup_after_that_unlock(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        broker.unlock_notifications.save_key_setup_hidden(True)
        link = route(broker.unlock_url)
        assert SHOW_OPTION in call(socket_path, 'GET', link)[2]
        status, _, page = post(socket_path, link, {'password': MASTER, 'show_key_setup': 'on'})
        assert status == 200 and b'Set up a security key' in page and offer_box(page)[1] is True
        status, _, page = set_up(socket_path, page, key)
        assert status == 200 and b'Security key set up' in page and offer_box(page)[1] is True
        broker.lock()
        # Still hidden: a security-key unlock shows no setup, and its form cannot ask for one.
        link = route(broker.unlock_url)
        page = call(socket_path, 'GET', link)[2]
        assert post(socket_path, link, {**quick_fields(page, key), 'show_key_setup': 'on'})[0] == 400
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 200 and b'Vault unlocked' in page and b'data-token' not in sheet(page)
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER, 'show_key_setup': 'on'})
        assert status == 200 and b'Remove the security key set up here' in page
        # Clearing the box shows the setup after every master-password unlock again.
        status, _, page = choose(socket_path, page, 'show')
        assert status == 200 and b'Security key setup shows after each master-password unlock again.' in page
        assert offer_box(page)[1] is False and broker.unlock_notifications.load_key_setup_hidden() is False
        broker.lock()
        assert SHOW_OPTION not in call(socket_path, 'GET', route(broker.unlock_url))[2]
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up another security key' in page
    finally:
        server.shutdown()
        server.server_close()


def test_no_link_or_token_alone_reaches_a_hidden_setup(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    store = broker.unlock_notifications
    try:
        store.save_key_setup_hidden(True)
        # An agent has the unlock link. Without the master password, the box changes nothing.
        link = route(broker.unlock_url)
        for fields in ({'show_key_setup': 'on'}, {'password': '', 'show_key_setup': 'on'},
                       {'password': MASTER, 'show_key_setup': 'yes'},
                       {'password': MASTER, 'show_key_setup': ['on', 'on']}):
            assert call(socket_path, 'POST', link, urlencode(fields, doseq=True))[0] == 400 and broker.locked
        status, _, page = post(socket_path, link, {'password': 'wrong synthetic', 'show_key_setup': 'on'})
        assert status == 401 and b'data-token' not in sheet(page) and broker.unlock_link.remaining() == 2
        # The choice needs the one-time token of the page after an unlock.
        assert post(socket_path, '/quick-unlock', {'action': 'show', 'token': 'guess'})[0] == 409  # locked
        assert call(socket_path, 'GET', '/quick-unlock?action=show')[0] == 404
        # The vault opened by another route: the link's page has no setup, with or without the box.
        broker.unlock(PyKeePass(str(database), password=MASTER))
        tokens = dict(broker.unlock_link.quick.pending)
        for fields in ({'password': MASTER, 'show_key_setup': 'on'}, {'password': MASTER}):
            status, _, page = post(socket_path, link, fields)
            assert status == 200 and b'Vault unlocked' in page and b'data-token' not in sheet(page)
        assert broker.unlock_link.quick.pending == tokens
        assert post(socket_path, '/quick-unlock', {'action': 'show', 'token': 'guess'})[0] == 403
        assert store.load_key_setup_hidden() is True
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER, 'show_key_setup': 'on'})
        token = offer_box(page)[0]
        # Strict: the choice takes no other field, and its token works once.
        assert post(socket_path, '/quick-unlock', {'action': 'show', 'token': token, 'alg': '-7'})[0] == 400
        assert post(socket_path, '/quick-unlock', {'action': 'show', 'token': token})[0] == 200
        assert post(socket_path, '/quick-unlock', {'action': 'hide', 'token': token})[0] == 403
        assert store.load_key_setup_hidden() is False
    finally:
        server.shutdown()
        server.server_close()


def test_an_unreadable_choice_counts_as_hidden_and_the_page_saves_it_again(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    saved = tmp_path / 'state' / 'notifications.json.quick-unlock-offer'
    try:
        saved.write_text('{"hidden": "maybe"}')
        saved.chmod(0o600)
        with pytest.raises(ValueError):
            broker.unlock_notifications.load_key_setup_hidden()
        assert SHOW_OPTION in call(socket_path, 'GET', route(broker.unlock_url))[2]
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'data-quick-setup' not in sheet(page)
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER, 'show_key_setup': 'on'})
        assert offer_box(page)[1] is True
        assert choose(socket_path, page, 'show')[0] == 200 and json.loads(saved.read_bytes()) == {'hidden': False}
    finally:
        server.shutdown()
        server.server_close()


def test_a_choice_that_cannot_be_saved_says_so(tmp_path, monkeypatch):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})

        def refuse(hidden):
            raise OSError('synthetic disk failure')
        monkeypatch.setattr(broker.unlock_notifications, 'save_key_setup_hidden', refuse)
        status, _, page = choose(socket_path, page, 'hide')
        assert status == 503 and b'Could not save this choice. Try again.' in page
        assert offer_box(page)[1] is False
    finally:
        server.shutdown()
        server.server_close()


def test_the_default_windows_broker_keeps_the_choice_across_logon_sessions(tmp_path):
    from akdbx.cli import KEY_OFFER_DEFAULT, default_key_offer_state
    sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    session_1, session_2 = (rf'\\.\pipe\akdbx-{sid}-{n}' for n in (1, 2))
    folder = tmp_path / 'akdbx'
    # Each sign-in gets a new default pipe name, and so a new notification state file; the choice stays in one file.
    first = default_key_offer_state(session_1, windows=True, default_pipe=session_1, folder=folder)
    assert first == default_key_offer_state(session_2, windows=True, default_pipe=session_2, folder=folder)
    assert first == folder / KEY_OFFER_DEFAULT
    # Another pipe has a stable name of its own, and Linux and macOS keep the choice beside the setups.
    assert default_key_offer_state(r'\\.\pipe\akdbx-work', windows=True, default_pipe=session_1, folder=folder) is None
    assert default_key_offer_state(tmp_path / 'broker.sock', windows=False) is None
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    hidden = Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-1.json',
                    key_offer_path=state / KEY_OFFER_DEFAULT)
    hidden.unlock_notifications.save_key_setup_hidden(True)
    later = Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-2.json',
                   key_offer_path=state / KEY_OFFER_DEFAULT)
    assert later.unlock_notifications.load_key_setup_hidden() is True
    assert (state / KEY_OFFER_DEFAULT).stat().st_mode & 0o777 == 0o600
    assert not list(state.glob('*.quick-unlock-offer'))


def test_the_default_windows_broker_keeps_its_setups_across_logon_sessions(tmp_path):
    from akdbx.cli import QUICK_UNLOCK_DEFAULT, default_quick_unlock_state
    sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    session_1, session_2 = (rf'\\.\pipe\akdbx-{sid}-{n}' for n in (1, 2))
    folder = tmp_path / 'akdbx'
    first = default_quick_unlock_state(session_1, windows=True, default_pipe=session_1, folder=folder)
    assert first == default_quick_unlock_state(session_2, windows=True, default_pipe=session_2, folder=folder)
    assert first == folder / QUICK_UNLOCK_DEFAULT
    assert default_quick_unlock_state(r'\\.\pipe\akdbx-work', windows=True, default_pipe=session_1,
                                      folder=folder) is None
    assert default_quick_unlock_state(tmp_path / 'broker.sock', windows=False) is None
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    record = enrolled()[0].store.records[0]
    # A broker of 0.68.0 kept the setups beside the block, under the name of its logon session.
    old = Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-1.json')
    old.unlock_notifications.save_quick_unlock([record])
    legacy = state / f'akdbx-{sid}-1.json.quick-unlock'
    assert legacy.is_file()

    def broker(session):
        return Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-{session}.json',
                      quick_unlock_path=state / QUICK_UNLOCK_DEFAULT)

    def credentials(session):
        return [r['credential'] for r in broker(session).unlock_notifications.load_quick_unlock()]
    # The first upgraded broker may start in another logon session: the old session's setups still count
    # (crossfire S1), and a save there moves them to the one file.
    later = broker(2).unlock_notifications
    assert later.load_quick_unlock() == [record]
    later.save_quick_unlock([*later.load_quick_unlock(), {**record, 'credential': 'another'}])
    assert not legacy.exists() and (state / QUICK_UNLOCK_DEFAULT).stat().st_mode & 0o777 == 0o600
    assert credentials(1) == credentials(2) == [record['credential'], 'another']
    # Old files beside the new one (setups of sessions not read yet) are merged, never dropped by a save
    # (crossfire A1); a setup that is already in the new file counts once.
    old.unlock_notifications.save_quick_unlock([record, {**record, 'credential': 'third'}])
    Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-3.json'
           ).unlock_notifications.save_quick_unlock([{**record, 'credential': 'fourth'}])
    restarted = broker(1).unlock_notifications
    merged = restarted.load_quick_unlock()
    assert [r['credential'] for r in merged] == [record['credential'], 'another', 'third', 'fourth']
    restarted.save_quick_unlock([r for r in merged if r['credential'] != 'another'])  # the user removes one
    assert credentials(2) == [record['credential'], 'third', 'fourth']
    assert later.quick_unlock_available() and not list(state.glob('*.quick-unlock'))


def test_old_windows_setups_files_stay_readable_and_a_removed_setup_stays_removed(tmp_path, monkeypatch):
    from pathlib import Path

    from akdbx.cli import QUICK_UNLOCK_DEFAULT
    from akdbx.notifications import MAX_STATE_FILE
    sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    record = enrolled()[0].store.records[0]

    def setup(name, size=0):
        return {**record, 'credential': name, 'ciphertext': record['ciphertext'] + 'A' * size}

    def old(session, records):  # a broker of 0.68.0, beside the block under its logon session's name
        Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{sid}-{session}.json'
               ).unlock_notifications.save_quick_unlock(records)
        return state / f'akdbx-{sid}-{session}.json.quick-unlock'

    def broker(spelling=sid):
        return Broker(None, RecordingTyper(), notification_state_path=state / f'akdbx-{spelling}-2.json',
                      quick_unlock_path=state / QUICK_UNLOCK_DEFAULT).unlock_notifications

    def names(store):
        return [r['credential'] for r in store.load_quick_unlock()]
    # A setup holds the vault's key file, so two old files can be too large for one (crossfire A6): a
    # removal keeps each old file's own setups there, and every file stays readable.
    first, third = old(1, [setup('big-1', 300_000), setup('small')]), old(3, [setup('big-3', 300_000)])
    store = broker()
    assert names(store) == ['big-1', 'small', 'big-3']
    store.save_quick_unlock([r for r in store.load_quick_unlock() if r['credential'] != 'small'])
    assert names(broker()) == ['big-1', 'big-3']
    assert all(path.stat().st_size <= MAX_STATE_FILE for path in state.iterdir())
    store.save_quick_unlock([r for r in store.load_quick_unlock() if r['credential'] != 'big-3'])
    assert names(broker()) == ['big-1'] and not first.exists() and not third.exists()
    # The CLI takes the default pipe name in any case, as Windows does (crossfire A8).
    old(1, [setup('lower')])
    assert names(broker(sid.lower())) == ['big-1', 'lower']
    # An old file that cannot be deleted is emptied, so a removed setup stays removed (crossfire A7).
    real_unlink = Path.unlink

    def unlink(path, *args, **kwargs):
        if path.name.endswith('.quick-unlock'):
            raise PermissionError('in use')
        return real_unlink(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'unlink', unlink)
    old(1, [setup('kept'), setup('removed')])
    store = broker()
    store.save_quick_unlock([r for r in store.load_quick_unlock() if r['credential'] != 'removed'])
    assert names(broker()) == ['big-1', 'kept']
    # When it cannot be emptied either, the save fails and says so: the setup still works.
    old(1, [setup('again')])
    store = broker()
    write = store._write
    monkeypatch.setattr(store, '_write', lambda path, data, **kw: (_ for _ in ()).throw(PermissionError('in use'))
                        if path.name.endswith('.quick-unlock') else write(path, data, **kw))
    with pytest.raises(OSError):
        store.save_quick_unlock([r for r in store.load_quick_unlock() if r['credential'] != 'again'])
    assert names(broker()) == ['big-1', 'kept', 'again']


def test_a_failed_unlock_keeps_the_show_setup_tick(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        broker.unlock_notifications.save_key_setup_hidden(True)
        link = route(broker.unlock_url)
        status, _, page = post(socket_path, link, {'password': 'wrong synthetic', 'show_key_setup': 'on'})
        assert status == 401 and SHOW_OPTION.replace(b'value="on">', b'value="on" checked>') in page
        status, _, page = post(socket_path, link, {'password': 'wrong synthetic'})
        assert status == 401 and SHOW_OPTION in page
        status, _, page = post(socket_path, link, {'password': MASTER, 'show_key_setup': 'on'})
        assert status == 200 and b'Set up a security key' in page
    finally:
        server.shutdown()
        server.server_close()


def test_a_vault_with_no_master_password_offers_the_setup_after_its_key_file_unlock(tmp_path):
    """Its key file, brought by the page, is its master password; the link alone never unlocks it."""
    from test_unlock_keys import multipart
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    key_file = folder / 'vault.key'
    key_file.write_bytes(b'synthetic key file')
    database = folder / 'vault.kdbx'
    vault = create_database(io.BytesIO(), password=None, keyfile=str(key_file))
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Synthetic site', 'synthetic-account', 'synthetic-site-secret')
    vault.save(str(database))
    database.chmod(0o600)
    key_file.unlink()
    broker, server, socket_path = serve(tmp_path, database)
    key = Key()
    try:
        link = route(broker.unlock_url)
        status, _, page = post(socket_path, link, {'password': '', 'show_key_setup': 'on'})
        assert status == 400 and broker.locked
        body, content_type = multipart([('password', '')], [('keyfile', 'vault.key', b'synthetic key file')])
        status, _, page = call(socket_path, 'POST', link, body, content_type=content_type)
        assert status == 200 and not broker.locked and b'Set up a security key' in page
        status, _, page = set_up(socket_path, page, key)
        assert status == 200 and b'Security key set up' in page
        broker.lock()
        link = route(broker.unlock_url)
        status, _, page = call(socket_path, 'GET', link)
        status, _, page = post(socket_path, link, quick_fields(page, key))
        assert status == 200 and not broker.locked and b'data-token' not in sheet(page)
        assert broker.vault.find_entries(title='Synthetic site', first=True) is not None

        def pair(digest):
            path = route(broker.extension._pairing_info(digest)['url'])
            fields = quick_fields(call(socket_path, 'GET', path)[2], key)
            return call(socket_path, 'POST', path, urlencode(dict(fields, confirmed='yes')),
                        headers={'Origin': ORIGIN})[0]

        assert pair(b'a' * 32) == 200
        broker.vault.keyfile = io.BytesIO(b'different key material')
        assert pair(b'b' * 32) == 409
        assert broker.extension.approved == [b'a' * 32]
        assert broker.unlock_link.quick.credentials(RP) and broker.unlock_link.remaining() == 3
    finally:
        server.shutdown()
        server.server_close()


def test_pairing_requires_confirmation_and_an_assertion_for_that_request(tmp_path):
    broker, server, socket = serve(tmp_path, vault_file(tmp_path))
    key = Key()
    try:
        page = post(socket, route(broker.unlock_url), {'password': MASTER})[2]
        assert set_up(socket, page, key)[0] == 200
        broker.lock()
        link = route(broker.unlock_url)
        pair = route(broker.extension._pairing_info(b'a' * 32)['url'])
        other = route(broker.extension._pairing_info(b'b' * 32)['url'])

        def answer(path, signer=key):
            return quick_fields(call(socket, 'GET', path)[2], signer)

        def submit(fields, target=pair, origin=ORIGIN):
            return call(socket, 'POST', target, urlencode(fields), headers={'Origin': origin})[0]

        good = answer(pair)
        assert submit(good) == 400
        good['confirmed'] = 'yes'
        assert submit(good, origin='https://other.example') == 400
        assert submit(dict(good, password=MASTER)) == 400
        assert submit(dict(good, hardware='on')) == 400
        assert submit(dict(answer(link), confirmed='yes')) == 409
        assert submit(good, target=other) == 409
        assert submit(good) == 409  # A challenge can be spent only once.
        assert post(socket, link, answer(pair))[0] == 409
        assert broker.unlock_link.remaining() == 3
        assert submit(dict(answer(pair, Key()), confirmed='yes')) == 401
        assert broker.unlock_link.remaining() == 2
        assert broker.locked and not broker.extension.approved
        assert submit(dict(answer(pair), confirmed='yes')) == 200
        assert not broker.locked and broker.extension.approved == [b'a' * 32]
        # A different open vault password must fail even when the saved keys still open the file.
        broker.vault.password = 'different'
        assert submit(dict(answer(other), confirmed='yes'), target=other) == 409
        assert broker.extension.approved == [b'a' * 32]
        assert broker.unlock_link.quick.credentials(RP)
    finally:
        server.shutdown()
        server.server_close()
