"""Windows: a broker in its own account (serve --client-sid) keeps the vault in the desktop user's folder.

These run as one account and give another account's SID (the served desktop user) entries in the access
lists of their own folders. tests/test_windows_isolated_broker.py saves such a vault as a real second
account (GitHub Actions only).
"""
import io
import shutil
import sys
import uuid

import pytest

if sys.platform != 'win32':
    pytest.skip('native Windows APIs required', allow_module_level=True)

import pywintypes
import win32file
import win32security
from pykeepass import PyKeePass, create_database

from akdbx import runtime, windows_security as security
from akdbx.broker import Broker, open_vault_with_password
from akdbx.windows_store import WindowsVaultStore

OWN = security.current_identity()[0]
# A user account that exists on every Windows computer and is not this one (see test_windows_isolation.py).
MACHINE = OWN.rsplit('-', 1)[0]
OTHER_USER = next(MACHINE + rid for rid in ('-500', '-501') if MACHINE + rid != OWN)
SYSTEM = 'S-1-5-18'
FULL = 0x1F01FF
MASTER = 'synthetic master'


def _attributes(sddl):
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
    attributes.bInheritHandle = False
    return attributes


def _folder(path, *extra):
    """A folder of this account and SYSTEM, plus ``extra`` entries, all inherited by the files made in it."""
    entries = ''.join(f'(A;OICI;{rights};;;{sid})' for rights, sid in (('FA', OWN), ('FA', SYSTEM), *extra))
    win32file.CreateDirectory(str(path), _attributes(f'D:P{entries}'))
    return path


def _users_folder(tmp_path, *extra):
    """The served user's folder: that user has full control, as in its own profile."""
    return _folder(tmp_path / ('vault-' + uuid.uuid4().hex[:8]), ('FA', OTHER_USER), *extra)


def _quick_vault(path):
    """A small vault with a fast key function, written as an editor writes it: the folder's entries apply."""
    vault = create_database(io.BytesIO(), password=MASTER)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Saved by the editor', 'synthetic', 'synthetic-editor')
    buffer = io.BytesIO()
    vault.save(buffer)
    path.write_bytes(buffer.getvalue())
    return path


def _security(path):
    """(entries {SID: rights}, owner, protected) of a file or folder."""
    descriptor = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    dacl = descriptor.GetSecurityDescriptorDacl()
    entries = {}
    for index in range(dacl.GetAceCount()):
        ace = dacl.GetAce(index)
        entries[win32security.ConvertSidToStringSid(ace[2])] = ace[1]
    owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    protected = bool(descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED)
    return entries, owner, protected


@pytest.fixture
def serving(monkeypatch):
    """This process is a broker in its own account that serves OTHER_USER."""
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
    return OTHER_USER


@pytest.fixture
def not_serving(monkeypatch):
    monkeypatch.setattr(runtime, '_client_sid', None)


def test_the_served_user_is_trusted_only_for_vault_files(tmp_path, not_serving, monkeypatch):
    folder = _users_folder(tmp_path)
    path = folder / 'state.json'
    path.write_bytes(b'{}')
    assert OTHER_USER in _security(path)[0]
    # Without --client-sid another user's entries make a file unsafe, as before.
    with pytest.raises(PermissionError):
        security.read_private(path)
    with security.vault_files(), pytest.raises(PermissionError):
        security.read_private(path)
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
    # The broker's own files (state, TLS key, relay) stay closed to the served user.
    with pytest.raises(PermissionError):
        security.read_private(path)
    with security.vault_files():
        assert security.read_private(path)[0] == b'{}'
        with security.vault_files():
            pass
        assert security.read_private(path)[0] == b'{}'
    with pytest.raises(PermissionError):
        security.read_private(path)


def test_without_a_client_sid_a_vault_in_another_users_folder_is_refused(tmp_path, not_serving):
    vault = _quick_vault(_users_folder(tmp_path) / 'vault.kdbx')
    with pytest.raises(PermissionError):
        WindowsVaultStore(vault).open(MASTER)


def test_a_vault_saved_in_the_served_users_folder_stays_open_to_that_user(tmp_path, serving):
    folder = _users_folder(tmp_path)
    vault = _quick_vault(folder / 'vault.kdbx')
    opened = open_vault_with_password(vault, MASTER)
    store = opened._akdbx_store
    assert store.writable_path and store.shared_folder()
    assert not security._VAULT_FILES.get()
    saved = store.commit(opened, lambda c: c.add_entry(c.root_group, 'Saved by the broker', 'synthetic', 'synthetic-value'))
    assert saved.find_entries(title='Saved by the broker', first=True) is not None
    # The saved vault belongs to the broker account and gives the served user full control again.
    entries, owner, protected = _security(vault)
    assert (entries, owner, protected) == ({OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}, OWN, True)
    # The broker's own files beside it (backup, save record, lock) stay private to the broker account.
    for pattern in ('.vault.kdbx.akdbx-backup-*', '.vault.kdbx.akdbx-commit-*.json', '.vault.kdbx.akdbx.lock'):
        assert _security(next(folder.glob(pattern)))[0] == {OWN: FULL, SYSTEM: FULL}, pattern
    reopened = PyKeePass(str(vault), password=MASTER)
    assert reopened.find_entries(title='Saved by the editor', first=True).password == 'synthetic-editor'
    # The next unlock and save work on the vault as the broker saved it.
    again = open_vault_with_password(vault, MASTER)
    again._akdbx_store.commit(again, lambda c: c.add_entry(c.root_group, 'Saved again', 'synthetic', 'synthetic-value'))
    assert _security(vault)[0] == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}


def test_a_vault_in_the_brokers_own_folder_stays_private(tmp_path, serving):
    folder = _folder(tmp_path / 'own')
    vault = _quick_vault(folder / 'vault.kdbx')
    opened = open_vault_with_password(vault, MASTER)
    assert not opened._akdbx_store.shared_folder()
    opened._akdbx_store.commit(opened, lambda c: c.add_entry(c.root_group, 'Private', 'synthetic', 'synthetic-value'))
    assert _security(vault)[0] == {OWN: FULL, SYSTEM: FULL}


@pytest.mark.parametrize('where', ['folder', 'vault'])
def test_a_third_account_with_access_still_stops_the_vault(tmp_path, serving, where):
    users = 'S-1-5-32-545'
    if where == 'folder':
        # The Users group may change the vault folder.
        vault = _quick_vault(_users_folder(tmp_path, ('0x1301BF', users)) / 'vault.kdbx')
    else:
        # The Users group may read the vault file.
        folder = _users_folder(tmp_path)
        vault = folder / 'vault.kdbx'
        source = _quick_vault(tmp_path / ('source-' + uuid.uuid4().hex[:8]))
        handle = win32file.CreateFile(str(vault), 0x40000000, 0, _attributes(
            f'D:P(A;;FA;;;{OWN})(A;;FA;;;{OTHER_USER})(A;;FR;;;{users})'), win32file.CREATE_NEW, 0, None)
        try:
            win32file.WriteFile(handle, source.read_bytes())
        finally:
            handle.Close()
    with pytest.raises(PermissionError):
        WindowsVaultStore(vault).open(MASTER)


def test_a_merge_in_the_served_users_folder_keeps_the_vault_open_to_that_user(tmp_path, serving):
    folder = _users_folder(tmp_path)
    target = _quick_vault(folder / 'vault.kdbx')
    source = _folder(tmp_path / 'incoming') / 'incoming.kdbx'
    shutil.copyfile(target, source)
    incoming = PyKeePass(str(source), password=MASTER)
    incoming.add_entry(incoming.root_group, 'Incoming only', 'synthetic', 'synthetic-value')
    incoming.save()
    broker = Broker(open_vault_with_password(target, MASTER), object())
    result = broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': uuid.uuid4().hex})
    assert result['ok'] and result['state'] == 'saved', (result.get('error'), result)
    assert _security(target)[0] == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}
    assert PyKeePass(str(target), password=MASTER).find_entries(title='Incoming only', first=True) is not None
    assert not list(folder.glob('*.replace'))
    status = broker.dispatch({'action': 'merge-status', 'operation_id': result['operation_id']})
    assert status['state'] == 'saved', status


def test_only_a_broker_that_serves_another_user_shares_a_file(not_serving, monkeypatch):
    with pytest.raises(ValueError):
        security.private_attributes(shared=True)
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
    descriptor = security.private_attributes(shared=True).SECURITY_DESCRIPTOR
    dacl = descriptor.GetSecurityDescriptorDacl()
    assert {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1]
            for i in range(dacl.GetAceCount())} == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}
