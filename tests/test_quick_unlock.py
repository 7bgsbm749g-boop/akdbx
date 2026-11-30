"""Security-key quick unlock (WebAuthn PRF): setup, unlock, wrong secret, stale setup, forget.

Synthetic vaults and secrets only. A real browser with a virtual WebAuthn
authenticator drives the page in tests/test_portal_browser.py; here the PRF
secret is a fixed synthetic value, as the key would give it for its salt.
"""
from __future__ import annotations

import html
import io
import json
import re
from urllib.parse import urlencode

import pytest
from pykeepass import PyKeePass, create_database

from akdbx.broker import Broker
from akdbx.quick_unlock import QuickUnlock, QuickUnlockError, WrongKey, b64u
from akdbx.web_unlock import start_unlock_server
from test_broker import RecordingTyper
from test_web_unlock import call, route

MASTER = 'synthetic master'
CREDENTIAL = b'synthetic-credential-id-0001'
SECRET = bytes(range(32))


class MemoryStore:
    def __init__(self):
        self.records = []

    def load_quick_unlock(self):
        return json.loads(json.dumps(self.records))

    def save_quick_unlock(self, records):
        self.records = json.loads(json.dumps(records))

    def quick_unlock_available(self):
        return True


def test_records_open_only_with_the_keys_secret_and_bind_the_address():
    quick = QuickUnlock(MemoryStore(), clock=lambda: 1000.0)
    token, salt = quick.new_setup('node.example')
    assert quick.take_setup(token, 'other.example') is None  # another address
    token, salt = quick.new_setup('node.example')
    assert quick.take_setup(token, 'node.example') == salt and quick.take_setup(token, 'node.example') is None
    quick.enroll('node.example', CREDENTIAL, SECRET, salt, MASTER, b'<KeyFile>material</KeyFile>')
    assert quick.credentials('node.example') == [{'id': b64u(CREDENTIAL), 'salt': b64u(salt)}]
    assert quick.credentials('other.example') == []
    assert quick.open('node.example', CREDENTIAL, SECRET) == (MASTER, b'<KeyFile>material</KeyFile>')
    with pytest.raises(WrongKey):
        quick.open('node.example', CREDENTIAL, bytes(32))
    with pytest.raises(QuickUnlockError):
        quick.open('node.example', b'another credential', SECRET)
    with pytest.raises(QuickUnlockError):
        quick.open('other.example', CREDENTIAL, SECRET)
    # Nothing secret is stored in clear.
    saved = json.dumps(quick.store.records)
    assert MASTER not in saved and 'material' not in saved and b64u(SECRET) not in saved
    assert quick.forget('node.example') == 1 and quick.credentials('node.example') == []


def test_a_setup_token_expires():
    clock = [0.0]
    quick = QuickUnlock(MemoryStore(), clock=lambda: clock[0])
    token, _ = quick.new_setup('node.example', lifetime=60)
    clock[0] = 61
    assert quick.take_setup(token, 'node.example') is None


def vault_file(tmp_path, password=MASTER):
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / 'vault.kdbx'
    vault = create_database(io.BytesIO(), password=password)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Synthetic site', 'synthetic-account', 'synthetic-site-secret')
    vault.save(str(path))
    path.chmod(0o600)
    return path


def serve(tmp_path, database, origin='https://node.example:9443'):
    state = tmp_path / 'state'
    state.mkdir(mode=0o700, exist_ok=True)
    broker = Broker(None, RecordingTyper(), notification_state_path=state / 'notifications.json')
    server, url = start_unlock_server(broker, database, None, tmp_path / 'private' / 'unlock.sock', origin)
    return broker, server, tmp_path / 'private' / 'unlock.sock'


def post(socket_path, path, fields):
    return call(socket_path, 'POST', path, urlencode(fields))


def setup_button(page):
    match = re.search(rb'data-quick-setup data-token="([^"]+)" data-rp="([^"]+)" data-salt="([^"]+)"', page)
    return match.group(1).decode(), match.group(2).decode(), match.group(3).decode()


def test_set_up_a_security_key_then_unlock_with_it(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200 and b'Set up a security key' in page and not broker.locked
        token, rp, salt = setup_button(page)
        assert rp == 'node.example'
        # The token works once, only for this address, only with a valid answer.
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token,
                                                             'credential': b64u(CREDENTIAL), 'prf': b64u(SECRET)})
        assert status == 200 and b'Security key set up' in page
        saved = tmp_path / 'state' / 'notifications.json.quick-unlock'
        assert saved.stat().st_mode & 0o777 == 0o600 and saved.parent.stat().st_mode & 0o777 == 0o700
        assert MASTER.encode() not in saved.read_bytes()
        status, _, _ = post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token,
                                                          'credential': b64u(CREDENTIAL), 'prf': b64u(SECRET)})
        assert status == 403
        broker.lock()
        assert broker.locked
        link = route(broker.unlock_url)
        status, _, page = call(socket_path, 'GET', link)
        assert status == 200 and b'Unlock with a security key' in page
        saved = json.loads(html.unescape(re.search(rb'data-quick-credentials="([^"]+)"', page).group(1).decode()))
        assert saved == [{'id': b64u(CREDENTIAL), 'salt': salt}]
        # A wrong secret is a failed attempt; the right one unlocks with no password.
        status, _, page = post(socket_path, link, {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(bytes(32))})
        assert status == 401 and b'The security key did not unlock AKDBX' in page
        assert broker.unlock_link.remaining() == 2 and broker.locked
        status, _, page = post(socket_path, link, {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET)})
        assert status == 200 and b'Vault unlocked' in page and not broker.locked
        assert broker.vault.find_entries(title='Synthetic site', first=True) is not None
    finally:
        server.shutdown()
        server.server_close()


def test_a_stale_setup_is_removed_and_costs_no_attempt(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        token, _, _ = setup_button(page)
        assert post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token, 'credential': b64u(CREDENTIAL),
                                                    'prf': b64u(SECRET)})[0] == 200
        broker.lock()
        # Another app changed the master password.
        changed = PyKeePass(str(database), password=MASTER)
        changed.password = 'another synthetic master'
        changed.save()
        link = route(broker.unlock_url)
        status, _, page = post(socket_path, link, {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET)})
        assert status == 409 and b'no longer opens the vault' in page and b'did not count' in page
        assert broker.unlock_link.remaining() == 3 and broker.locked
        assert b'Unlock with a security key' not in page  # the stale setup is gone
    finally:
        server.shutdown()
        server.server_close()


def test_quick_unlock_forms_are_strict_and_forgetting_needs_the_unlock_token(tmp_path):
    database = vault_file(tmp_path)
    broker, server, socket_path = serve(tmp_path, database)
    try:
        link = route(broker.unlock_url)
        for fields in ({'quick_credential': b64u(CREDENTIAL)},
                       {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(bytes(16))},
                       {'quick_credential': '!!', 'quick_prf': b64u(SECRET)},
                       {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET), 'password': MASTER}):
            assert post(socket_path, link, fields)[0] == 400
        # No setup for this key here: a retry, not an attempt.
        status, _, page = post(socket_path, link, {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET)})
        assert status == 409 and broker.unlock_link.remaining() == 3
        # Setup and forget need the one-time token from the page that unlocked.
        assert post(socket_path, '/quick-unlock', {'action': 'forget', 'token': 'guess'})[0] == 409  # locked
        status, _, page = post(socket_path, link, {'password': MASTER})
        token, _, _ = setup_button(page)
        assert post(socket_path, '/quick-unlock', {'action': 'forget', 'token': 'guess'})[0] == 403
        status, _, page = post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token,
                                                             'credential': b64u(CREDENTIAL), 'prf': b64u(SECRET)})
        assert status == 200 and b'Remove the security key set up here' in page
        assert post(socket_path, '/quick-unlock', {'action': 'forget', 'token': token})[0] == 403  # spent
        assert post(socket_path, '/quick-unlock', {'action': 'drop', 'token': token})[0] == 400
        assert call(socket_path, 'GET', '/quick-unlock')[0] == 404
        # The answer page gives a new token: remove the key with it.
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
    server, url = start_unlock_server(broker, database, None, tmp_path / 'private' / 'unlock.sock',
                                      'https://node.example:9443')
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
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    broker = Broker(None, RecordingTyper(), notification_state_path=state / 'notifications.json')
    socket_path = tmp_path / 'private' / 'unlock.sock'
    server, _ = start_unlock_server(broker, database, keyfile, socket_path, 'https://node.example:9443')
    try:
        status, _, page = post(socket_path, route(broker.unlock_url), {'password': MASTER})
        assert status == 200
        token, _, _ = setup_button(page)
        assert post(socket_path, '/quick-unlock', {'action': 'setup', 'token': token, 'credential': b64u(CREDENTIAL),
                                                    'prf': b64u(SECRET)})[0] == 200
        broker.lock()
        status, _, page = post(socket_path, route(broker.unlock_url),
                               {'quick_credential': b64u(CREDENTIAL), 'quick_prf': b64u(SECRET)})
        assert status == 200 and b'Vault unlocked' in page and not broker.locked
    finally:
        server.shutdown()
        server.server_close()
