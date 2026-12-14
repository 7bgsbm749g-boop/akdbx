"""Linux: a broker in its own account saves the vault in the desktop user's folder.

The end-to-end test runs the save as a second system account and needs
passwordless sudo (CI sets AKDBX_TEST_ISOLATED=1). The other tests run as one
user and use POSIX ACLs on their own folders.
"""
import errno
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

if not sys.platform.startswith('linux'):
    pytest.skip('a broker in its own account is a Linux setup', allow_module_level=True)

from akdbx import persistence, runtime  # noqa: E402
from akdbx.persistence import SaveError, VaultStore  # noqa: E402

OTHER = os.getuid() + 1000
NO_ID = 0xFFFFFFFF
ACL = 'system.posix_acl_access'


def _acl(*named_users, other=0o5, group=0o5):
    """An access ACL: owner rwx, the named users rwx, group and other as given."""
    entries = [(0x01, 0o7, NO_ID), *[(0x02, 0o7, uid) for uid in named_users], (0x04, group, NO_ID)]
    if named_users:
        entries.append((0x10, 0o7, NO_ID))
    entries.append((0x20, other, NO_ID))
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def _set_acl(path, data):
    try:
        os.setxattr(path, ACL, data)
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            if os.environ.get('AKDBX_TEST_ISOLATED') == '1':
                pytest.fail('the CI file system must keep POSIX ACLs')
            pytest.skip('this file system keeps no POSIX ACL')
        raise


def _file_acl(*named_users):
    """A file access ACL: owner rw, the named users rw, group and other none."""
    entries = [(0x01, 0o6, NO_ID), *[(0x02, 0o6, uid) for uid in named_users], (0x04, 0, NO_ID),
               (0x10, 0o6, NO_ID), (0x20, 0, NO_ID)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def _default_acl(*named_users):
    """A default ACL as `setfacl -m d:u:UID:rw` makes it on a folder whose group and other have nothing."""
    entries = [(0x01, 0o7, NO_ID), *[(0x02, 0o6, uid) for uid in sorted(named_users)], (0x04, 0, NO_ID),
               (0x10, 0o6, NO_ID), (0x20, 0, NO_ID)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


@pytest.fixture
def serving_other(monkeypatch):
    monkeypatch.setattr(runtime, '_client_uid', None)
    runtime.set_client_uid(OTHER)
    yield
    runtime.set_client_uid(None)


def _folder_check(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return persistence._writable_by_others(fd, os.fstat(fd))
    finally:
        os.close(fd)


def test_an_acl_for_the_served_user_does_not_make_the_vault_folder_unsafe(tmp_path, serving_other):
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    # The broker account and the desktop user may write; the mask shows as group write.
    _set_acl(folder, _acl(OTHER, group=0))
    assert stat.S_IMODE(folder.stat().st_mode) & 0o020
    assert not _folder_check(folder)
    # A third user with write access, or a group with write, still makes it unsafe.
    _set_acl(folder, _acl(OTHER, OTHER + 1, group=0))
    assert _folder_check(folder)
    _set_acl(folder, _acl(OTHER, group=0o7))
    assert _folder_check(folder)


def test_without_a_client_uid_the_mode_bits_decide_as_before(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime, '_client_uid', None)
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    _set_acl(folder, _acl(OTHER, group=0))
    assert _folder_check(folder)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert not VaultStore.shared_folder(fd)
    finally:
        os.close(fd)


def test_the_served_user_may_own_the_vault_file(serving_other):
    info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=OTHER, st_nlink=1)
    assert VaultStore._checked_info(info) is info
    with pytest.raises(SaveError):
        VaultStore._checked_info(SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=OTHER + 1, st_nlink=1))
    # A second hard link still stops saves, also for a vault of the served user.
    with pytest.raises(SaveError):
        VaultStore._checked_info(SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=OTHER, st_nlink=2))
    runtime.set_client_uid(None)
    with pytest.raises(SaveError):
        VaultStore._checked_info(info)


def test_a_vault_saved_in_the_served_users_folder_stays_open_to_that_user(tmp_path, serving_other):
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    (folder / 'probe').write_bytes(b'')
    _set_acl(folder / 'probe', _file_acl(OTHER))
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        VaultStore._write_file(fd, 'staged', b'encrypted', shared=True)
    finally:
        os.close(fd)
    raw = os.getxattr(folder / 'staged', ACL)
    entries = {struct.unpack_from('<HHI', raw, offset) for offset in range(4, len(raw), 8)}
    assert (0x02, 0o6, OTHER) in entries and (0x20, 0, NO_ID) in entries and (0x04, 0, NO_ID) in entries
    assert stat.S_IMODE((folder / 'staged').stat().st_mode) == 0o660
    assert (folder / 'staged').read_bytes() == b'encrypted'


def test_a_file_system_without_acls_refuses_the_save_and_leaves_nothing(tmp_path, serving_other, monkeypatch):
    from pykeepass import create_database
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    vault = folder / 'vault.kdbx'
    create_database(str(vault), password='synthetic-master-password')
    vault.chmod(0o600)
    store = VaultStore(vault)
    opened = store.open('synthetic-master-password')
    before = vault.read_bytes()

    def no_acl(*args):
        raise OSError(errno.EOPNOTSUPP, 'Operation not supported')
    monkeypatch.setattr(persistence.os, 'setxattr', no_acl)
    # The staged copy of a merge or a save is removed when its ACL cannot be set.
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(SaveError, match='no file ACL'):
            VaultStore._write_file(fd, 'staged.replace', b'encrypted', shared=True)
    finally:
        os.close(fd)
    assert not (folder / 'staged.replace').exists()
    # A save in a folder of the served user: refused, the vault unchanged, no staged copy left.
    monkeypatch.setattr(VaultStore, 'shared_folder', staticmethod(lambda directory: True))
    with pytest.raises(SaveError, match='no file ACL'):
        store.commit(opened, lambda c: c.add_entry(c.root_group, 'Refused', 'synthetic', 'synthetic-value'))
    assert vault.read_bytes() == before
    assert not [name for name in os.listdir(folder) if '.akdbx-write-' in name]


def _quick_vault(path, title):
    """A small vault with a fast key function, mode 0600."""
    from pykeepass import create_database
    vault = create_database(str(path), password='synthetic-master-password')
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value = 1
    params['M'].value = 1024 * 1024
    vault.add_entry(vault.root_group, title, 'synthetic', 'synthetic-value')
    vault.save()
    path.chmod(0o600)


def test_a_merge_in_the_served_users_folder_keeps_the_vault_open_to_that_user(tmp_path, serving_other,
                                                                              monkeypatch):
    from pykeepass import PyKeePass
    from test_broker import RecordingTyper
    from akdbx.broker import Broker, open_vault_with_password
    folder = tmp_path / 'vault'
    folder.mkdir(mode=0o700)
    target, source = folder / 'vault.kdbx', tmp_path / 'incoming.kdbx'
    _quick_vault(target, 'Target only')
    shutil.copyfile(target, source)
    incoming = PyKeePass(str(source), password='synthetic-master-password')
    incoming.add_entry(incoming.root_group, 'Incoming only', 'synthetic', 'synthetic-value')
    incoming.save()
    (folder / 'probe').write_bytes(b'')
    _set_acl(folder / 'probe', _file_acl(OTHER))
    # The vault folder belongs to the served user (the test cannot chown, so it says so).
    monkeypatch.setattr(VaultStore, 'shared_folder', staticmethod(lambda directory: True))
    broker = Broker(open_vault_with_password(target, 'synthetic-master-password'), RecordingTyper())

    def merge():
        return broker.dispatch({'action': 'merge', 'source': str(source), 'operation_id': uuid.uuid4().hex})

    # Without a file ACL, the merge is refused: the vault is unchanged and no staged copy remains.
    before = target.read_bytes()
    real_setxattr = persistence.os.setxattr

    def no_acl(*args):
        raise OSError(errno.EOPNOTSUPP, 'Operation not supported')
    monkeypatch.setattr(persistence.os, 'setxattr', no_acl)
    result = merge()
    assert not result['ok'] and target.read_bytes() == before, result
    assert not list(folder.glob('*.replace'))
    # With a file ACL, the merged vault gives the served user read and write access.
    monkeypatch.setattr(persistence.os, 'setxattr', real_setxattr)
    result = merge()
    assert result['ok'] and result['state'] == 'saved', result
    raw = os.getxattr(target, ACL)
    entries = {struct.unpack_from('<HHI', raw, offset) for offset in range(4, len(raw), 8)}
    assert (0x02, 0o6, OTHER) in entries and (0x20, 0, NO_ID) in entries
    assert stat.S_IMODE(target.stat().st_mode) == 0o660
    merged = PyKeePass(str(target), password='synthetic-master-password')
    assert merged.find_entries(title='Incoming only', first=True) is not None


# A real save by a second account ---------------------------------------------------------------


def _sudo(*argv, **kwargs):
    return subprocess.run(['sudo', '-n', *argv], check=True, capture_output=True, text=True, timeout=60, **kwargs)


SAVE = '''
import sys
from pathlib import Path
from akdbx import runtime
from akdbx.persistence import SaveError, VaultStore
if sys.argv[2] != 'none':
    runtime.set_client_uid(int(sys.argv[2]))
store = VaultStore(Path(sys.argv[1]))
stage = 'open'
try:
    vault = store.open('synthetic-master-password')
    stage = 'commit'
    store.commit(vault, lambda c: c.add_entry(c.root_group, sys.argv[5], 'synthetic', 'synthetic-value'))
except (SaveError, OSError) as exc:
    print('REFUSED', stage, type(exc).__name__, exc)
else:
    print('SAVED')
'''


@pytest.fixture
def broker_account():
    if os.environ.get('AKDBX_TEST_ISOLATED') != '1':
        pytest.skip('needs passwordless sudo to add a system account (CI: AKDBX_TEST_ISOLATED=1)')
    import pwd
    account = 'akdbx-v-' + os.urandom(4).hex()
    work = Path(tempfile.mkdtemp(prefix='akdbx-keep-src-'))
    _sudo('useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', account)
    try:
        os.chmod(work, 0o755)
        shutil.copytree(Path(__file__).resolve().parents[1] / 'src', work / 'src')
        subprocess.run(['chmod', '-R', 'a+rX', str(work / 'src')], check=True)
        yield SimpleNamespace(name=account, uid=pwd.getpwnam(account).pw_uid, src=work / 'src')
    finally:
        subprocess.run(['sudo', '-n', 'pkill', '-KILL', '-u', account], capture_output=True)
        subprocess.run(['sudo', '-n', 'rm', '-rf', '--one-file-system', str(work)], capture_output=True)
        subprocess.run(['sudo', '-n', 'userdel', account], capture_output=True)


def test_a_broker_account_saves_the_vault_in_the_desktop_users_folder(broker_account, tmp_path):
    from pykeepass import PyKeePass, create_database
    # The desktop user's folders, as the README sets them up: read and search on the folder above,
    # read, write and search on the vault folder, read and write on the vault.
    home = Path(tempfile.mkdtemp(prefix='akdbx-keep-'))
    # A bound snapshot folder outside the home folder, so that its checks never decide the vault refusals.
    snapshots = Path(tempfile.mkdtemp(prefix='akdbx-keep-snapshots-'))
    try:
        folder = home / 'Sync'
        folder.mkdir(mode=0o700)
        vault = folder / 'vault.kdbx'
        create_database(str(vault), password='synthetic-master-password')
        vault.chmod(0o600)
        # The desktop user's own broker saved this vault before: its write lock and backup exist.
        store = VaultStore(vault)
        store.commit(store.open('synthetic-master-password'),
                     lambda c: c.add_entry(c.root_group, 'Saved by the desktop user', 'synthetic', 'synthetic-old'))
        assert (folder / '.vault.kdbx.akdbx.lock').exists()
        # It also bound a snapshot folder for admission recovery (`admit --snapshot-dir`).
        assert stat.S_IMODE(snapshots.stat().st_mode) == 0o700
        directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.close(store.snapshot_directory(directory, str(snapshots)))
        finally:
            os.close(directory)
        assert (folder / '.vault.kdbx.akdbx-admission.json').exists()
        # The README steps, in order.
        _set_acl(home, _acl(broker_account.uid, other=0, group=0).replace(
            struct.pack('<HHI', 0x02, 0o7, broker_account.uid), struct.pack('<HHI', 0x02, 0o5, broker_account.uid)))
        _set_acl(folder, _acl(broker_account.uid, other=0, group=0))
        os.setxattr(folder, 'system.posix_acl_default', _default_acl(broker_account.uid, os.getuid()))
        _set_acl(vault, _file_acl(broker_account.uid))
        _sudo('find', str(folder), '-maxdepth', '1', '-name', '.vault.kdbx.akdbx*',
              '-exec', 'chown', '-R', broker_account.name, '{}', '+')

        def save(client, title='Saved by the broker'):
            return subprocess.run(['sudo', '-n', '-u', broker_account.name, 'env', '-i',
                                   f'PYTHONPATH={broker_account.src}', 'HOME=/nonexistent', sys.executable, '-I', '-c',
                                   'import sys; sys.path.insert(0, sys.argv[3]); exec(sys.argv[4])',
                                   str(vault), client, str(broker_account.src), SAVE, title],
                                  capture_output=True, text=True, timeout=120)

        # The bound snapshot folder still belongs to the desktop user: the broker refuses to open the vault.
        result = save(str(os.getuid()))
        assert result.stdout.startswith('REFUSED open'), result.stdout + result.stderr
        _sudo('chown', '-R', broker_account.name, str(snapshots))
        # Without --client-uid the broker account opens the vault but refuses to save it in a folder of
        # another user, as before.
        result = save('none')
        assert result.stdout.startswith('REFUSED commit') and 'unsafe vault directory' in result.stdout, \
            result.stdout + result.stderr
        result = save(str(os.getuid()))
        assert result.stdout.strip() == 'SAVED', result.stdout + result.stderr
        # The broker account now owns the vault file, and the desktop user can still read and write it.
        assert vault.stat().st_uid == broker_account.uid
        reopened = PyKeePass(str(vault), password='synthetic-master-password')
        assert reopened.find_entries(title='Saved by the broker', first=True).password == 'synthetic-value'
        with open(vault, 'r+b'):
            pass
        assert reopened.find_entries(title='Saved by the desktop user', first=True).password == 'synthetic-old'
        # A desktop editor saves a new file and renames it over the vault. The default entries give the
        # broker account access to that file, so the broker can open and save it again.
        reopened.add_entry(reopened.root_group, 'Saved by the editor', 'synthetic', 'synthetic-editor')
        replacement = home / 'replacement.kdbx'
        reopened.save(str(replacement))
        staged = folder / 'vault.kdbx.editor-tmp'
        with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666), 'wb') as stream:
            stream.write(replacement.read_bytes())
        os.replace(staged, vault)
        assert vault.stat().st_uid == os.getuid()
        result = save(str(os.getuid()), 'Saved by the broker again')
        assert result.stdout.strip() == 'SAVED', result.stdout + result.stderr
        final = PyKeePass(str(vault), password='synthetic-master-password')
        assert final.find_entries(title='Saved by the editor', first=True).password == 'synthetic-editor'
        assert final.find_entries(title='Saved by the broker again', first=True) is not None
    finally:
        subprocess.run(['sudo', '-n', 'rm', '-rf', '--one-file-system', str(home), str(snapshots)],
                       capture_output=True)
