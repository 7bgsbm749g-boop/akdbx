"""macOS extended ACL entries on open files, as `chmod +a` and `chmod -a` change them.

`sudo akdbx isolate --vault-place keep` gives the broker account access to the
desktop user's vault in place, and a broker in its own account accepts those
entries. akdbx's checks of the folders above a private path accept an entry
that only lets one account list and search a folder. Every function works on a
file descriptor that the caller opened without following symbolic links. Entries name an account by its UUID, which
macOS maps to and from the UID (membership.h).
"""
from __future__ import annotations

import ctypes
import errno
from typing import NamedTuple

EXTENDED = 0x100  # ACL_TYPE_EXTENDED
ALLOW, DENY = 1, 2  # ACL_EXTENDED_ALLOW, ACL_EXTENDED_DENY
FIRST, NEXT = 0, -1  # ACL_FIRST_ENTRY, ACL_NEXT_ENTRY
MAX_ENTRIES = 128  # Darwin keeps at most this many entries in one ACL (KAUTH_ACL_MAX_ENTRIES)

# Permissions (sys/acl.h); a folder's list, add_file, search and add_subdirectory share the bits of a file's
# read, write, execute and append.
READ = LIST = 1 << 1
WRITE = ADD_FILE = 1 << 2
SEARCH = 1 << 3
DELETE = 1 << 4
APPEND = ADD_SUBDIRECTORY = 1 << 5
DELETE_CHILD = 1 << 6
READ_ATTRIBUTES = 1 << 7
WRITE_ATTRIBUTES = 1 << 8
READ_EXTATTRIBUTES = 1 << 9
WRITE_EXTATTRIBUTES = 1 << 10
READ_SECURITY = 1 << 11
WRITE_SECURITY = 1 << 12
CHANGE_OWNER = 1 << 13
SYNCHRONIZE = 1 << 20
PERMISSIONS = (READ, WRITE, SEARCH, DELETE, APPEND, DELETE_CHILD, READ_ATTRIBUTES, WRITE_ATTRIBUTES,
               READ_EXTATTRIBUTES, WRITE_EXTATTRIBUTES, READ_SECURITY, WRITE_SECURITY, CHANGE_OWNER, SYNCHRONIZE)

# Entry flags (sys/acl.h).
INHERITED = 1 << 4
FILE_INHERIT = 1 << 5
DIRECTORY_INHERIT = 1 << 6
LIMIT_INHERIT = 1 << 7
ONLY_INHERIT = 1 << 8
FLAGS = (INHERITED, FILE_INHERIT, DIRECTORY_INHERIT, LIMIT_INHERIT, ONLY_INHERIT)

ID_TYPE_UID = 0  # membership.h

# What a reader needs of a file or a folder: its attributes, extended attributes and ACL.
LOOK = READ_ATTRIBUTES | READ_EXTATTRIBUTES | READ_SECURITY
# The broker account in the desktop user's folders (`akdbx isolate --vault-place keep`): list and search the
# folders above the vault; list, make, rename and remove files in the vault folder; read and write the vault.
PASS = LIST | SEARCH | LOOK
FOLDER = LIST | SEARCH | ADD_FILE | ADD_SUBDIRECTORY | DELETE_CHILD | LOOK
FILE = READ | WRITE | APPEND | LOOK
# The desktop user on a vault that the broker account saved: read and write, as on the user's own files.
USER_FILE = FILE | WRITE_ATTRIBUTES | WRITE_EXTATTRIBUTES


class Entry(NamedTuple):
    kind: int  # ALLOW or DENY; another value is an entry that this module does not know
    uid: int | None  # the account that the entry names; None for a group or an unknown UUID
    permissions: int
    flags: int


_libc = None


def _library():
    global _libc
    if _libc is None:
        libc = ctypes.CDLL(None, use_errno=True)
        pointer, integer = ctypes.c_void_p, ctypes.c_int
        signatures = {
            'acl_get_fd_np': (pointer, [integer, integer]),
            'acl_set_fd_np': (integer, [integer, pointer, integer]),
            'acl_init': (pointer, [integer]),
            'acl_free': (integer, [pointer]),
            'acl_get_entry': (integer, [pointer, integer, ctypes.POINTER(pointer)]),
            'acl_create_entry_np': (integer, [ctypes.POINTER(pointer), ctypes.POINTER(pointer), integer]),
            'acl_delete_entry': (integer, [pointer, pointer]),
            'acl_get_tag_type': (integer, [pointer, ctypes.POINTER(integer)]),
            'acl_set_tag_type': (integer, [pointer, integer]),
            'acl_get_qualifier': (pointer, [pointer]),
            'acl_set_qualifier': (integer, [pointer, pointer]),
            'acl_get_permset': (integer, [pointer, ctypes.POINTER(pointer)]),
            'acl_set_permset': (integer, [pointer, pointer]),
            'acl_clear_perms': (integer, [pointer]),
            'acl_add_perm': (integer, [pointer, integer]),
            'acl_get_perm_np': (integer, [pointer, integer]),
            'acl_get_flagset_np': (integer, [pointer, ctypes.POINTER(pointer)]),
            'acl_set_flagset_np': (integer, [pointer, pointer]),
            'acl_clear_flags_np': (integer, [pointer]),
            'acl_add_flag_np': (integer, [pointer, integer]),
            'acl_get_flag_np': (integer, [pointer, integer]),
            'acl_size': (ctypes.c_ssize_t, [pointer]),
            'acl_copy_ext_native': (ctypes.c_ssize_t, [pointer, pointer, ctypes.c_ssize_t]),
            'acl_copy_int_native': (pointer, [pointer]),
            'mbr_uid_to_uuid': (integer, [ctypes.c_uint32, ctypes.POINTER(ctypes.c_ubyte * 16)]),
            'mbr_uuid_to_id': (integer, [ctypes.POINTER(ctypes.c_ubyte * 16), ctypes.POINTER(ctypes.c_uint32),
                                         ctypes.POINTER(integer)]),
        }
        for name, (result, arguments) in signatures.items():
            function = getattr(libc, name)
            function.restype, function.argtypes = result, arguments
        _libc = libc
    return _libc


def _fail(what):
    code = ctypes.get_errno() or errno.EINVAL
    raise OSError(code, f'{what}: {errno.errorcode.get(code, code)}')


def _get(fd):
    """The extended ACL of an open file (the caller frees it), or None when it has none."""
    libc = _library()
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, EXTENDED)
    if acl:
        return acl
    if ctypes.get_errno() == errno.ENOENT:
        return None
    _fail('cannot read the ACL')


def _entries(acl):
    """(entry handle, Entry) of each entry, in order."""
    libc = _library()
    found = []
    if not acl:
        return found
    entry = ctypes.c_void_p()
    for index in range(MAX_ENTRIES + 1):
        ctypes.set_errno(0)
        if libc.acl_get_entry(acl, FIRST if index == 0 else NEXT, ctypes.byref(entry)) != 0:
            if ctypes.get_errno() == errno.EINVAL:  # no further entry
                return found
            _fail('cannot read an ACL entry')
        tag = ctypes.c_int()
        if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0:
            _fail('cannot read an ACL entry type')
        uid = None
        qualifier = libc.acl_get_qualifier(entry)
        if not qualifier:
            _fail('cannot read whom an ACL entry names')
        try:
            ident, kind = ctypes.c_uint32(), ctypes.c_int()
            uuid = ctypes.cast(qualifier, ctypes.POINTER(ctypes.c_ubyte * 16))
            if libc.mbr_uuid_to_id(uuid, ctypes.byref(ident), ctypes.byref(kind)) == 0 and kind.value == ID_TYPE_UID:
                uid = ident.value
        finally:
            libc.acl_free(qualifier)
        permset, flagset = ctypes.c_void_p(), ctypes.c_void_p()
        if (libc.acl_get_permset(entry, ctypes.byref(permset)) != 0
                or libc.acl_get_flagset_np(entry, ctypes.byref(flagset)) != 0):
            _fail('cannot read the permissions of an ACL entry')
        permissions = sum(bit for bit in PERMISSIONS if libc.acl_get_perm_np(permset, bit) == 1)
        flags = sum(bit for bit in FLAGS if libc.acl_get_flag_np(flagset, bit) == 1)
        found.append((ctypes.c_void_p(entry.value), Entry(tag.value, uid, permissions, flags)))
    raise OSError(errno.E2BIG, 'the ACL has more entries than macOS keeps')


def entries(fd):
    """The entries of the extended ACL of an open file; an empty list when it has none."""
    acl = _get(fd)
    try:
        return [entry for _, entry in _entries(acl)]
    finally:
        if acl:
            _library().acl_free(acl)


def _uuid(uid):
    uuid = (ctypes.c_ubyte * 16)()
    if _library().mbr_uid_to_uuid(uid, ctypes.byref(uuid)) != 0:
        raise OSError(errno.ENOENT, f'macOS has no account UUID for UID {uid}')
    return uuid


def _set(fd, acl):
    ctypes.set_errno(0)
    if _library().acl_set_fd_np(fd, acl, EXTENDED) != 0:
        _fail('cannot change the ACL')


def add(fd, uid, permissions, flags=0):
    """Allow ``uid`` the ``permissions`` with an explicit entry, unless the same entry is there already.

    The entry goes after the explicit entries and before the inherited ones, where `chmod +a` puts an
    allow entry. True when the ACL changed.
    """
    libc = _library()
    wanted = Entry(ALLOW, uid, permissions, flags)
    acl = _get(fd)
    try:
        listed = [entry for _, entry in _entries(acl)]
        if wanted in listed:
            return False
        if acl is None:
            acl = libc.acl_init(1)
            if not acl:
                _fail('cannot make an ACL')
        position = next((index for index, entry in enumerate(listed) if entry.flags & INHERITED), len(listed))
        holder, entry = ctypes.c_void_p(acl), ctypes.c_void_p()
        failed = libc.acl_create_entry_np(ctypes.byref(holder), ctypes.byref(entry), position) != 0
        acl = holder.value  # the call can move the ACL
        if failed:
            _fail('cannot add an ACL entry')
        uuid = _uuid(uid)
        permset, flagset = ctypes.c_void_p(), ctypes.c_void_p()
        if (libc.acl_set_tag_type(entry, ALLOW) != 0 or libc.acl_set_qualifier(entry, uuid) != 0
                or libc.acl_get_permset(entry, ctypes.byref(permset)) != 0 or libc.acl_clear_perms(permset) != 0
                or libc.acl_get_flagset_np(entry, ctypes.byref(flagset)) != 0
                or libc.acl_clear_flags_np(flagset) != 0):
            _fail('cannot fill an ACL entry')
        for bit in PERMISSIONS:
            if permissions & bit and libc.acl_add_perm(permset, bit) != 0:
                _fail('cannot fill an ACL entry')
        for bit in FLAGS:
            if flags & bit and libc.acl_add_flag_np(flagset, bit) != 0:
                _fail('cannot fill an ACL entry')
        if libc.acl_set_permset(entry, permset) != 0 or libc.acl_set_flagset_np(entry, flagset) != 0:
            _fail('cannot fill an ACL entry')
        _set(fd, acl)
        return True
    finally:
        if acl:
            libc.acl_free(acl)


def remove(fd, uid, permissions, flags=0):
    """Remove the entries that allow ``uid`` exactly these ``permissions`` with exactly these ``flags``.

    Other entries, also other entries of ``uid``, stay. True when the ACL changed.
    """
    libc = _library()
    wanted = Entry(ALLOW, uid, permissions, flags)
    acl = _get(fd)
    if acl is None:
        return False
    try:
        changed = False
        while True:
            match = next((handle for handle, entry in _entries(acl) if entry == wanted), None)
            if match is None:
                break
            if libc.acl_delete_entry(acl, match) != 0:
                _fail('cannot remove an ACL entry')
            changed = True
        if changed:
            _set(fd, acl)
        return changed
    finally:
        libc.acl_free(acl)


def state(fd):
    """The extended ACL of an open file as hexadecimal text, for :func:`put_state`; None when it has none."""
    libc = _library()
    acl = _get(fd)
    if acl is None:
        return None
    try:
        size = libc.acl_size(acl)
        if size <= 0:
            _fail('cannot measure the ACL')
        buffer = ctypes.create_string_buffer(size)
        if libc.acl_copy_ext_native(buffer, acl, size) != size:
            _fail('cannot copy the ACL')
        return buffer.raw.hex()
    finally:
        libc.acl_free(acl)


def put_state(fd, value):
    """Give an open file the extended ACL that :func:`state` returned: none for None."""
    libc = _library()
    if value is None:
        acl = libc.acl_init(1)
    else:
        buffer = ctypes.create_string_buffer(bytes.fromhex(value))
        acl = libc.acl_copy_int_native(buffer)
    if not acl:
        _fail('cannot make an ACL')
    try:
        _set(fd, acl)
    finally:
        libc.acl_free(acl)


def outsider(listed, owners):
    """The first entry of ``listed`` that allows anything to an account outside ``owners`` or to a group, or None.

    Deny entries are accepted, as in :func:`akdbx.sink_helper.require_private_acl`.
    """
    for entry in listed:
        if entry.kind != DENY and (entry.kind != ALLOW or entry.uid is None or entry.uid not in owners):
            return entry
    return None


def require_owners(fd, owners):
    """Refuse an ACL that allows anything to an account outside ``owners``, or to a group."""
    try:
        listed = entries(fd)
    except OSError:
        raise PermissionError('cannot verify macOS ACL') from None
    if outsider(listed, owners) is not None:
        raise PermissionError('an extended allow ACL names another account or a group')


def require_read_only(fd):
    """Refuse an ACL that allows anything to a group, lets an account change a folder, or passes an allow entry on.

    A folder above a private path may let one account list and search it: `akdbx isolate --vault-place keep`
    gives the broker account that on the desktop user's folders above the vault.
    Deny entries are accepted, as in :func:`akdbx.sink_helper.require_private_acl`.
    """
    try:
        listed = entries(fd)
    except OSError:
        raise PermissionError('cannot verify macOS ACL') from None
    for entry in listed:
        if entry.kind == DENY:
            continue
        if (entry.kind != ALLOW or entry.uid is None or entry.permissions & ~PASS
                or entry.flags & (FILE_INHERIT | DIRECTORY_INHERIT | ONLY_INHERIT)):
            raise PermissionError('an extended allow ACL gives a group access or lets another account change a '
                                  'folder')
