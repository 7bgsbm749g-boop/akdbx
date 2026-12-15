"""Linux POSIX ACLs on open files, as `setfacl -m` changes them.

`sudo akdbx isolate` gives the broker account access to the desktop user's
vault and its folders. It works on file descriptors that it opened without
following symbolic links, so it never changes a file that a link points to.
"""
from __future__ import annotations

import errno
import os
import stat
import struct

ACCESS = 'system.posix_acl_access'
DEFAULT = 'system.posix_acl_default'
VERSION = 2
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
NO_ID = 0xFFFFFFFF
READ, WRITE, EXECUTE = 4, 2, 1


class AclError(OSError):
    """The file system keeps no POSIX ACL, or an ACL has a form this module does not write."""


def parse(raw):
    """The (tag, perm, id) entries of an ACL extended attribute."""
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack_from('<I', raw)[0] != VERSION:
        raise AclError(errno.EINVAL, 'an ACL with an unknown form')
    return [struct.unpack_from('<HHI', raw, offset) for offset in range(4, len(raw), 8)]


def pack(entries):
    """The extended attribute of these entries, in the order the kernel requires."""
    ordered = sorted(entries, key=lambda entry: (entry[0], entry[2] if entry[0] in (USER, GROUP) else 0))
    return struct.pack('<I', VERSION) + b''.join(struct.pack('<HHI', *entry) for entry in ordered)


def read(fd, name=ACCESS):
    """The entries of the ACL ``name`` of an open file, or None when it has none."""
    try:
        raw = os.getxattr(fd, name)
    except OSError as exc:
        if exc.errno == errno.ENODATA:
            return None
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            raise AclError(exc.errno, 'this file system keeps no POSIX ACL') from None
        raise
    return parse(raw)


def from_mode(mode):
    """The three base entries that the mode bits stand for."""
    return [(USER_OBJ, (mode >> 6) & 7, NO_ID), (GROUP_OBJ, (mode >> 3) & 7, NO_ID), (OTHER, mode & 7, NO_ID)]


def with_user(entries, uid, perms):
    """``entries`` with read/write/execute ``perms`` added for user ``uid``, and the mask recomputed.

    As `setfacl -m u:UID:PERMS`: an entry for that user keeps its other
    permissions, and the mask becomes the union of the group class entries
    (the owning group, named users and named groups).
    """
    named = {(tag, ident): perm for tag, perm, ident in entries if tag in (USER, GROUP)}
    named[(USER, uid)] = named.get((USER, uid), 0) | perms
    base = [(tag, perm, ident) for tag, perm, ident in entries if tag in (USER_OBJ, GROUP_OBJ, OTHER)]
    if sorted(tag for tag, _, _ in base) != [USER_OBJ, GROUP_OBJ, OTHER]:
        raise AclError(errno.EINVAL, 'an ACL without its three base entries')
    group = next(perm for tag, perm, _ in base if tag == GROUP_OBJ)
    mask = group
    for perm in named.values():
        mask |= perm
    return base + [(tag, perm, ident) for (tag, ident), perm in named.items()] + [(MASK, mask, NO_ID)]


def grant(fd, uid, perms, *, default=False):
    """Give user ``uid`` the ``perms`` on an open file (``default``: on new files in an open folder).

    A folder without a default ACL starts one from its base entries, as
    setfacl does: those of its access ACL (whose owning group entry the mode's
    group bits no longer show once a mask exists), or else its mode bits.
    Return True when the ACL changed.
    """
    name = DEFAULT if default else ACCESS
    if default and not stat.S_ISDIR(os.fstat(fd).st_mode):
        raise AclError(errno.ENOTDIR, 'a default ACL needs a folder')
    current = read(fd, name)
    base = current
    if base is None:
        access = read(fd, ACCESS) if default else None
        base = ([entry for entry in access if entry[0] in (USER_OBJ, GROUP_OBJ, OTHER)] if access is not None
                else from_mode(os.fstat(fd).st_mode))
    entries = with_user(base, uid, perms)
    if current is not None and sorted(entries) == sorted(current):
        return False
    try:
        os.setxattr(fd, name, pack(entries))
    except OSError as exc:
        if exc.errno in {errno.ENOTSUP, errno.EOPNOTSUPP}:
            raise AclError(exc.errno, 'this file system keeps no POSIX ACL') from None
        raise
    return True


def entry(fd, uid, *, default=False):
    """(whether the ACL exists, the permissions of the named entry for ``uid`` or None)."""
    current = read(fd, DEFAULT if default else ACCESS)
    if current is None:
        return False, None
    return True, next((perm for tag, perm, ident in current if tag == USER and ident == uid), None)


def mask(fd, *, default=False):
    """The mask of an ACL of an open file, or None when it has none."""
    current = read(fd, DEFAULT if default else ACCESS) or []
    return next((perm for tag, perm, _ in current if tag == MASK), None)


def _mask(entries):
    mask = 0
    for tag, perm, _ in entries:
        if tag in (GROUP_OBJ, USER, GROUP):
            mask |= perm
    return mask


def restore(fd, uid, perms, *, existed, mask=None, default=False):
    """Put the named entry for ``uid`` back as :func:`entry` saw it; return True when the ACL changed.

    ``perms`` None removes the entry. Other named entries stay; the mask
    becomes ``mask`` (the earlier one) or else the union of the group class.
    A default ACL that did not exist before (``existed`` False) is removed
    when no named entry is left. Undo several grants in reverse order.
    """
    name = DEFAULT if default else ACCESS
    current = read(fd, name)
    if current is None:
        return False
    rest = [(tag, perm, ident) for tag, perm, ident in current if not (tag == USER and ident == uid) and tag != MASK]
    if perms is not None:
        rest.append((USER, perms, uid))
    if mask is not None:
        rest.append((MASK, mask, NO_ID))
    elif any(tag in (USER, GROUP) for tag, _, _ in rest):
        rest.append((MASK, _mask(rest), NO_ID))
    elif default and not existed:
        os.removexattr(fd, name)
        return True
    if sorted(rest) == sorted(current):
        return False
    os.setxattr(fd, name, pack(rest))
    return True


def user_perms(fd, uid):
    """The effective permissions of the named entry for ``uid`` (0 when it has none)."""
    entries = read(fd) or []
    mask = next((perm for tag, perm, _ in entries if tag == MASK), 7)
    return next((perm & mask for tag, perm, ident in entries if tag == USER and ident == uid), 0)


def revoke(fd, uid, *, default=False):
    """Remove the named entry for user ``uid`` (``default``: from the default ACL); return True when it changed.

    An access ACL left with only its base entries gives the mode bits back
    their meaning; a default ACL left with only base entries is removed.
    """
    name = DEFAULT if default else ACCESS
    current = read(fd, name)
    if current is None or not any(tag == USER and ident == uid for tag, _, ident in current):
        return False
    rest = [(tag, perm, ident) for tag, perm, ident in current if not (tag == USER and ident == uid) and tag != MASK]
    named = [entry for entry in rest if entry[0] in (USER, GROUP)]
    if named:
        mask = 0
        for tag, perm, _ in rest:
            if tag in (GROUP_OBJ, USER, GROUP):
                mask |= perm
        rest.append((MASK, mask, NO_ID))
        os.setxattr(fd, name, pack(rest))
    elif default:
        os.removexattr(fd, name)
    else:
        os.setxattr(fd, name, pack(rest))
    return True
