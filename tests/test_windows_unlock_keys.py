"""The Windows vault store with a key file and a hardware key response from the page."""
import io
import os

import pytest

if os.name != 'nt':
    pytest.skip('native Windows APIs required', allow_module_level=True)

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import CredentialsError

from akdbx import windows_security as security
from akdbx.persistence import SaveError, open_encrypted, serialize_encrypted
from akdbx.unlock_keys import ChallengeChanged, UnlockKeys, key_material, vault_challenge
from akdbx.windows_store import WindowsVaultStore
from test_unlock_keys import MASTER, YUBIKEY_PASSWORD, YUBIKEY_RESPONSE, YUBIKEY_SEED, YUBIKEY_VAULT
from test_windows_native import private_dir  # noqa: F401


def test_windows_store_opens_with_the_hardware_key_response(private_dir):
    path = private_dir / 'yubikey.kdbx'
    security.write_new(path, YUBIKEY_VAULT.read_bytes())
    response = bytes.fromhex(YUBIKEY_RESPONSE)
    with pytest.raises(ChallengeChanged):
        WindowsVaultStore(path).open(YUBIKEY_PASSWORD, None, UnlockKeys(challenge=b'\0' * 32, responses=(response,)))
    with pytest.raises(CredentialsError):
        WindowsVaultStore(path).open(YUBIKEY_PASSWORD, None, UnlockKeys(challenge=YUBIKEY_SEED, responses=(b'\0' * 20,)))
    vault = WindowsVaultStore(path).open(YUBIKEY_PASSWORD, None, UnlockKeys(challenge=YUBIKEY_SEED, responses=(response,)))
    assert [entry.title for entry in vault.entries] == ['Demo entry']
    saved = serialize_encrypted(vault)
    assert vault_challenge(saved) == YUBIKEY_SEED
    assert open_encrypted(saved, YUBIKEY_PASSWORD, key_material(None, response)).entries


def test_windows_store_opens_with_an_uploaded_key_file_only_when_it_has_none(private_dir):
    key = b'\x00synthetic key file\r\n' + bytes(range(256))
    vault = create_database(io.BytesIO(), password=MASTER, keyfile=io.BytesIO(key))
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    buffer = io.BytesIO()
    vault.save(buffer)
    path, keyfile = private_dir / 'keyfile.kdbx', private_dir / 'synthetic.key'
    security.write_new(path, buffer.getvalue())
    security.write_new(keyfile, key)
    with pytest.raises(CredentialsError):
        WindowsVaultStore(path).open(MASTER, None, UnlockKeys(keyfile=b'another synthetic key'))
    opened = WindowsVaultStore(path).open(MASTER, None, UnlockKeys(keyfile=key))
    assert opened.root_group is not None
    with pytest.raises(SaveError):
        WindowsVaultStore(path).open(MASTER, keyfile, UnlockKeys(keyfile=key))
    assert PyKeePass(io.BytesIO(serialize_encrypted(opened)), password=MASTER, keyfile=io.BytesIO(key)).root_group


def test_windows_lists_hid_and_smart_card_keys_without_error():
    """hid.dll, setupapi.dll and winscard.dll through ctypes: no key on the runner, and no crash."""
    from akdbx import hardware_key
    assert hardware_key.available() in (True, False)
    assert isinstance(hardware_key._windows_devices(), list)
    with pytest.raises(hardware_key.HardwareKeyError):
        hardware_key.responses(b'\x01' * 32, timeout=1)


def test_windows_quick_unlock_setup_is_private_and_opens_the_store(private_dir):
    """A security-key setup is saved beside the unlock-link block and opens the vault with its material."""
    from akdbx.notifications import UnlockNotifications
    from akdbx.quick_unlock import BadAssertion, QuickUnlock, b64u, vault_id
    import hashlib
    import json
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    ORIGIN, RP = 'https://node.example:9443', 'node.example'

    class Key:
        def __init__(self):
            self.private = ec.generate_private_key(ec.SECP256R1())
            self.public = self.private.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

        def assertion(self, challenge):
            client = json.dumps({'type': 'webauthn.get', 'challenge': challenge, 'origin': ORIGIN}).encode()
            auth = hashlib.sha256(RP.encode()).digest() + b'\x05' + b'\0\0\0\x07'
            return client, auth, self.private.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    path = private_dir / 'yubikey.kdbx'
    security.write_new(path, YUBIKEY_VAULT.read_bytes())
    response = bytes.fromhex(YUBIKEY_RESPONSE)
    material = key_material(None, response).getvalue()
    state = private_dir / 'state' / 'notifications.json'
    quick = QuickUnlock(UnlockNotifications(state_path=state), vault_id(path))
    assert quick.available()
    secret, credential, key = bytes(range(32)), b'synthetic-credential', Key()
    _, salt = quick.new_setup(RP)
    quick.enroll(RP, credential, secret, salt, key.public, -7, YUBIKEY_PASSWORD, material)
    saved = private_dir / 'state' / 'notifications.json.quick-unlock'
    assert saved.is_file() and YUBIKEY_PASSWORD.encode() not in saved.read_bytes()
    security.read_private(saved, limit=512 * 1024)  # the same private checks as the block file
    reopened = QuickUnlock(UnlockNotifications(state_path=state), vault_id(path))
    with pytest.raises(BadAssertion):
        reopened.verify(RP, ORIGIN, credential, *Key().assertion(b64u(reopened.new_challenge(RP))))
    reopened.verify(RP, ORIGIN, credential, *key.assertion(b64u(reopened.new_challenge(RP))))
    password, held = reopened.open(RP, credential, secret)
    vault = WindowsVaultStore(path).open(password, None, UnlockKeys(material=held))
    assert [entry.title for entry in vault.entries] == ['Demo entry']
    assert vault_challenge(serialize_encrypted(vault)) == YUBIKEY_SEED


def test_windows_keeps_the_security_key_choice_private_across_logon_sessions(private_dir):
    from akdbx.cli import KEY_OFFER_DEFAULT
    from akdbx.notifications import UnlockNotifications
    state = private_dir / 'state'
    offer = state / KEY_OFFER_DEFAULT
    UnlockNotifications(state_path=state / 'akdbx-s-1.unlock-notifications.json',
                        offer_path=offer).save_key_setup_hidden(True)
    security.read_private(offer, limit=512 * 1024)  # the same private checks as the block file
    later = UnlockNotifications(state_path=state / 'akdbx-s-2.unlock-notifications.json', offer_path=offer)
    assert later.load_key_setup_hidden() is True
    later.save_key_setup_hidden(False)
    assert UnlockNotifications(state_path=state / 'akdbx-s-3.unlock-notifications.json',
                               offer_path=offer).load_key_setup_hidden() is False


def test_windows_keeps_the_security_key_setups_private_across_logon_sessions(private_dir):
    from akdbx.cli import QUICK_UNLOCK_DEFAULT
    from akdbx.notifications import UnlockNotifications
    state = private_dir / 'state'
    setups = state / QUICK_UNLOCK_DEFAULT
    record = {'v': 2, 'credential': 'synthetic'}
    # 0.68.0 kept them under the name of each logon session; a broker in any session reads them and its
    # next save moves them to the one file.
    UnlockNotifications(state_path=state / 'akdbx-s-1.unlock-notifications.json').save_quick_unlock([record])
    later = UnlockNotifications(state_path=state / 'akdbx-s-2.unlock-notifications.json', quick_path=setups)
    assert later.load_quick_unlock() == [record]
    later.save_quick_unlock([record])
    security.read_private(setups, limit=512 * 1024)  # the same private checks as the block file
    assert not (state / 'akdbx-s-1.unlock-notifications.json.quick-unlock').exists()
    first = UnlockNotifications(state_path=state / 'akdbx-s-1.unlock-notifications.json', quick_path=setups)
    assert first.load_quick_unlock() == [record]
