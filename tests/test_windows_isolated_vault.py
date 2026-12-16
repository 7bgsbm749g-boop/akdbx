"""Windows: a broker in its own account (serve --client-sid) keeps the vault in the desktop user's folder.

These run as one account and give another account's SID (the served desktop user) entries in the access
lists of their own folders. tests/test_windows_isolated_broker.py saves such a vault as a real second
account (GitHub Actions only).
"""
from datetime import timedelta
import hashlib
import io
import json
from pathlib import Path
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


def _quick_vault(path, keyfile=None):
    """A small vault with a fast key function, written as an editor writes it: the folder's entries apply."""
    vault = create_database(io.BytesIO(), password=MASTER, keyfile=None if keyfile is None else str(keyfile))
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


def test_a_key_file_and_a_merge_source_in_other_folders_of_the_served_user_work(tmp_path, serving):
    # docs/windows.md: a key file and a merge source may be outside the vault folder, in folders of the user.
    key = _users_folder(tmp_path) / 'vault.key'
    key.write_bytes(b'synthetic key file of the served user\n')
    folder = _users_folder(tmp_path)
    target = _quick_vault(folder / 'vault.kdbx', key)
    source = _users_folder(tmp_path) / 'incoming.kdbx'
    shutil.copyfile(target, source)
    incoming = PyKeePass(str(source), password=MASTER, keyfile=str(key))
    incoming.add_entry(incoming.root_group, 'Incoming only', 'synthetic', 'synthetic-value')
    incoming.save()
    for path in (key, source):
        assert OTHER_USER in _security(path)[0] and OTHER_USER in _security(path.parent)[0], path
    assert WindowsVaultStore(target).check_location(key) is None
    opened = open_vault_with_password(target, MASTER, key)
    opened._akdbx_store.commit(opened, lambda c: c.add_entry(c.root_group, 'Saved by the broker', 'synthetic', 'synthetic-value'))
    broker = Broker(open_vault_with_password(target, MASTER, key), object())
    result = broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': uuid.uuid4().hex})
    assert result['ok'] and result['state'] == 'saved', (result.get('error'), result)
    assert result['source_sha256'] == hashlib.sha256(source.read_bytes()).hexdigest()
    merged = PyKeePass(str(target), password=MASTER, keyfile=str(key))
    for title in ('Saved by the editor', 'Saved by the broker', 'Incoming only'):
        assert merged.find_entries(title=title, first=True) is not None, title
    assert _security(target)[0] == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}


def test_only_a_broker_that_serves_another_user_shares_a_file(not_serving, monkeypatch):
    with pytest.raises(ValueError):
        security.private_attributes(shared=True)
    monkeypatch.setattr(runtime, '_client_sid', OTHER_USER)
    descriptor = security.private_attributes(shared=True).SECURITY_DESCRIPTOR
    dacl = descriptor.GetSecurityDescriptorDacl()
    assert {win32security.ConvertSidToStringSid(dacl.GetAce(i)[2]): dacl.GetAce(i)[1]
            for i in range(dacl.GetAceCount())} == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}


def test_merge_status_reports_only_records_that_the_broker_account_wrote(tmp_path, serving):
    folder = _users_folder(tmp_path)
    target = _quick_vault(folder / 'vault.kdbx')
    source = _folder(tmp_path / 'incoming') / 'incoming.kdbx'
    shutil.copyfile(target, source)
    broker = Broker(open_vault_with_password(target, MASTER), object())
    # A program of the served user makes a record that claims a saved merge; the folder's entries let it.
    operation = uuid.uuid4().hex
    bundle = folder / f'.vault.kdbx.akdbx-merge-{operation}'
    bundle.mkdir()
    (bundle / 'receipt.json').write_text(json.dumps({'operation_id': operation, 'state': 'saved', 'ok': True}))
    assert OTHER_USER in _security(bundle)[0]
    refusal = 'merge receipt not written by this broker account; do not infer success'
    assert broker.dispatch({'action': 'merge-status', 'operation_id': operation}) == {'ok': False, 'error': refusal}
    # A merge with that ID reports the same refusal, not the planted success, and leaves the vault as it was.
    before = target.read_bytes()
    result = broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': operation})
    assert not result['ok'] and result['state'] == 'failed' and result['error'] == refusal, result
    assert target.read_bytes() == before
    # The record only claims a finished merge, so it does not block saves; the broker's own records still report.
    saved = broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': uuid.uuid4().hex})
    assert saved['ok'] and saved['state'] in {'saved', 'unchanged'}, saved
    assert broker.dispatch({'action': 'merge-status', 'operation_id': saved['operation_id']})['ok']


def test_callbacks_and_pending_writes_do_not_trust_the_served_user(tmp_path, serving, monkeypatch):
    folder = _users_folder(tmp_path)
    target = _quick_vault(folder / 'vault.kdbx')
    # A file of the broker's own state that the served user could change.
    state = _users_folder(tmp_path) / 'state.json'
    state.write_bytes(b'{}')

    def trusted():
        try:
            security.read_private(state)
        except PermissionError:
            return False
        return True
    seen = []

    def mutate(candidate):
        seen.append(('mutate', trusted()))
        candidate.add_entry(candidate.root_group, 'Saved', 'synthetic', 'synthetic-value')
    opened = open_vault_with_password(target, MASTER)
    opened._akdbx_store.commit(opened, mutate, verify_candidate=lambda verified: seen.append(('verify', trusted())))
    source = _folder(tmp_path / 'incoming') / 'incoming.kdbx'
    shutil.copyfile(target, source)
    incoming = PyKeePass(str(source), password=MASTER)
    incoming.add_entry(incoming.root_group, 'Incoming only', 'synthetic', 'synthetic-value')
    incoming.save()
    broker = Broker(open_vault_with_password(target, MASTER), object())
    monkeypatch.setattr(broker.writes, 'invalidate_revision', lambda *args, **kwargs: seen.append(('pending writes', trusted())))
    result = broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': uuid.uuid4().hex})
    assert result['ok'] and result['state'] == 'saved', result
    assert seen == [('mutate', False), ('verify', False), ('pending writes', False)]


@pytest.mark.parametrize('entry, shared', [
    ('(A;OICIIO;FA;;;{client})', False),  # only for the files made in it
    ('(A;;FR;;;{client})', False),        # the served user can read the folder, not change it
    ('(A;OICI;0x1301BF;;;{client})', True),
])
def test_only_a_folder_that_the_served_user_can_change_shares_the_saved_vault(tmp_path, serving, entry, shared):
    folder = tmp_path / ('vault-' + uuid.uuid4().hex[:8])
    win32file.CreateDirectory(str(folder), _attributes(
        f'D:P(A;OICI;FA;;;{OWN})(A;OICI;FA;;;{SYSTEM})' + entry.format(client=OTHER_USER)))
    vault = _quick_vault(folder / 'vault.kdbx')
    opened = open_vault_with_password(vault, MASTER)
    assert opened._akdbx_store.shared_folder() is shared
    opened._akdbx_store.commit(opened, lambda c: c.add_entry(c.root_group, 'Saved', 'synthetic', 'synthetic-value'))
    assert (OTHER_USER in _security(vault)[0]) is shared


def test_a_failed_merge_names_no_digest_of_a_source_that_is_not_a_vault(tmp_path, serving):
    target = _quick_vault(_users_folder(tmp_path) / 'vault.kdbx')
    # A private file of the broker account, as its TLS key is.
    key = _folder(tmp_path / 'state') / 'key.pem'
    security.write_new(key, b'synthetic broker key')
    broker = Broker(open_vault_with_password(target, MASTER), object())
    result = broker.dispatch({'action': 'merge', 'source': str(key), 'operation_id': uuid.uuid4().hex})
    assert not result['ok'] and result['error'].startswith('source cannot be opened'), result
    assert 'source_sha256' not in result
    assert hashlib.sha256(b'synthetic broker key').hexdigest() not in json.dumps(result)


def test_merge_status_finds_an_admission_in_the_bound_folder_behind_a_planted_record(tmp_path, serving):
    from akdbx import admission, versions
    from test_windows_merge import BASE_TIME, MASTER as SYNTHETIC, base_vault, edited
    folder, snapshots = _users_folder(tmp_path), _folder(tmp_path / 'snapshots')
    vault = PyKeePass(io.BytesIO(base_vault()), password=SYNTHETIC)
    versions.ensure(vault, versions.collect([vault], capture=True))
    buffer = io.BytesIO()
    vault.save(buffer)
    target = folder / 'vault.kdbx'
    target.write_bytes(buffer.getvalue())

    def newer(candidate):
        entry = candidate.find_entries(title='Shared', first=True)
        entry.save_history()
        entry.password = 'synthetic newer phone value'
        entry.mtime = BASE_TIME + timedelta(days=2)
    source = _folder(tmp_path / 'incoming') / 'incoming.kdbx'
    source.write_bytes(edited(target.read_bytes(), newer))
    broker = Broker(open_vault_with_password(target, SYNTHETIC), object())
    operation = uuid.uuid4().hex
    result = broker.dispatch({'action': 'admit', 'source': str(source), 'snapshot_directory': str(snapshots),
                              'policy': admission.POLICY, 'verification': admission.VERIFICATION,
                              'operation_id': operation})
    assert result['ok'] and result['state'] == 'saved', result
    assert Path(result['receipt_path']).parent.parent == snapshots
    # The admitted vault replaced the one in the served user's folder, and that user keeps full control.
    assert target.read_bytes() == source.read_bytes()
    assert _security(target)[0] == {OWN: FULL, SYSTEM: FULL, OTHER_USER: FULL}
    # A program of the served user puts a record with the same ID in the vault folder: merge-status skips it
    # and reports the broker's own record in the bound folder.
    planted = folder / f'.vault.kdbx.akdbx-merge-{operation}'
    planted.mkdir()
    (planted / 'receipt.json').write_text(json.dumps({'operation_id': operation, 'state': 'failed', 'ok': False}))
    status = broker.dispatch({'action': 'merge-status', 'operation_id': operation})
    assert status['state'] == 'saved' and Path(status['receipt_path']).parent.parent == snapshots, status
