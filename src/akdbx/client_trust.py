r"""How the CLI of a desktop user finds a broker that runs in its own account.

In the isolated setup the broker runs as a separate system user, so programs
of the desktop user cannot read its memory, change its files or replace it.
The administrator (root) writes ``/etc/akdbx/client-<UID>.json`` for the
desktop user with that UID:

    {"version": 1, "broker_uid": 990, "socket": "/run/akdbx-alice/akdbx.sock",
     "unlock_origin": "https://box.example.ts.net"}

``capture_socket`` (optional) names the socket of the authenticator capture
host; by default it is the unlock socket beside ``socket`` (on macOS, the page
socket ``u`` beside the broker socket ``s``).

The file and every folder above it must belong to root and be writable by
root only, so no program of the desktop user can point the CLI at another
broker. On macOS the file is ``/private/etc/akdbx/client-<UID>.json`` (``/etc``
is a symbolic link there), and no item on its path may have an extended
allow ACL entry. When the file is there, it decides the broker UID, the socket and the
unlock origin; only an explicit ``--socket``, ``--broker-uid`` or
``--unlock-origin`` option changes them. The CLI still checks that the peer of
the socket is the broker UID on each connection.

Windows: an administrator writes
``%ProgramFiles%\akdbx\trust\client-<SID>.json`` for the desktop user with
that SID:

    {"version": 1, "broker_sid": "S-1-5-21-...-1005", "pipe": "\\\\.\\pipe\\akdbx-alice",
     "unlock_origin": "https://box.example.ts.net"}

The file must pass the machine checks (owned by the system or administrators,
and no other account may change it or any folder above it). The capture pipe
is the pipe name plus ``-capture``. The CLI checks on each connection that the
broker account owns the pipe.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

# macOS: /etc is a symbolic link to private/etc, and the check below follows no link.
TRUST_DIR = Path('/private/etc/akdbx' if sys.platform == 'darwin' else '/etc/akdbx')
VERSION = 1
MAX_SIZE = 4096
ROOT = 0


class TrustError(PermissionError):
    """The trust file exists but is not safe or not valid: the CLI refuses to guess."""


def _macos_13_or_newer() -> bool:
    import platform
    try:
        return int(platform.mac_ver()[0].split('.')[0]) >= 13
    except ValueError:
        return False


def path_for(uid: int) -> Path:
    return TRUST_DIR / f'client-{uid}.json'


def _acl_grant(fd: int, path) -> str | None:
    """macOS: the refusal for an extended allow ACL entry, which could let another user change what its mode
    protects; else None."""
    if sys.platform != 'darwin':
        return None
    from .macos import require_private_acl
    try:
        require_private_acl(fd)
    except PermissionError:
        return f'{path} must have no ACL entry that allows access'
    return None


def _open_root_owned(path: Path) -> int:
    """Open ``path`` without following links; it and its folders must be root's and not writable by others."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open('/', flags | os.O_DIRECTORY)
    # An ACL refusal of a folder applies only when the file is there: without it, the CLI works as before.
    refusal = None
    try:
        current = Path('/')
        for index, part in enumerate(path.parts[1:]):
            info = os.fstat(fd)
            if info.st_uid != ROOT or info.st_mode & 0o022:
                raise TrustError(f'{current} must belong to root and be writable by root only')
            refusal = refusal or _acl_grant(fd, current)
            last = index == len(path.parts) - 2
            child = os.open(part, flags | (0 if last else os.O_DIRECTORY), dir_fd=fd)
            os.close(fd)
            fd = child
            current /= part
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != ROOT or info.st_mode & 0o022:
            raise TrustError(f'{path} must be a regular file of root, writable by root only')
        if info.st_size > MAX_SIZE:
            raise TrustError(f'{path} is too large')
        refusal = refusal or _acl_grant(fd, path)
        if refusal is not None:
            raise TrustError(refusal)
        result, fd = fd, None
        return result
    finally:
        if fd is not None:
            os.close(fd)


def native_host_broker_uid() -> int:
    """The broker UID for the browser native hosts: the trust file's, else this user's.

    The hosts never read AKDBX_BROKER_UID: a browser may inherit a CLI setting.
    """
    trusted = load()
    return os.getuid() if trusted is None else trusted['broker_uid']


def windows_path() -> Path:
    from .windows_security import current_identity, program_files
    return program_files() / 'akdbx' / 'trust' / f'client-{current_identity()[0]}.json'


def windows_broker_sid() -> str | None:
    """Windows: the broker account of an isolated setup, or None (a broker of this user)."""
    trusted = load()
    return None if trusted is None else trusted['broker_sid']


def _load_windows() -> dict | None:
    from . import windows_security as security
    from .windows_rpc import capture_pipe
    try:
        path, own = windows_path(), security.current_identity()[0]
    except Exception:
        # Never a fallback to a broker of this user: the trust file may exist.
        raise TrustError('cannot find the trust file of this user under Program Files') from None
    try:
        data = security.read_machine_file(path, limit=MAX_SIZE)
    except FileNotFoundError:
        return None
    except PermissionError:
        raise TrustError(f'{path} and every folder above it must belong to the system or Administrators, and no '
                         'other account may change them') from None
    except ValueError:
        raise TrustError(f'{path} is too large') from None
    except Exception:
        raise TrustError(f'cannot read {path} safely') from None
    try:
        # From bytes, json finds UTF-8 (also with a byte order mark, as Windows PowerShell 5.1 writes it),
        # UTF-16 (its redirection output) and UTF-32.
        value = json.loads(data)
    except (UnicodeError, ValueError, RecursionError):
        raise TrustError(f'{path} is not valid JSON') from None
    if (not isinstance(value, dict) or set(value) - {'version', 'broker_sid', 'pipe', 'unlock_origin'}
            or value.get('version') != VERSION):
        raise TrustError(f'{path} needs version {VERSION} and only broker_sid, pipe and unlock_origin')
    broker_sid, pipe = value.get('broker_sid'), value.get('pipe')
    try:
        security.account_sid(broker_sid)  # Canonical: the CLI compares it with the pipe owner's text.
    except ValueError:
        broker_sid = None
    if broker_sid is None or broker_sid == own:
        raise TrustError(f'{path}: broker_sid must be the SID of another user account (S-1-5-21-...)')
    try:
        capture = capture_pipe(pipe)  # It also checks the pipe name.
    except (TypeError, ValueError):
        raise TrustError(f'{path}: pipe must be a \\\\.\\pipe\\akdbx-NAME pipe') from None
    return {'broker_sid': broker_sid, 'socket': Path(pipe), 'unlock_origin': _origin(path, value),
            'capture_socket': capture}


def _origin(path, value: dict):
    origin = value.get('unlock_origin')
    if origin is not None:
        # The same rule as the CLI's check of each unlock link.
        from .cli import _validate_unlock_url
        try:
            _validate_unlock_url(origin.rstrip('/') + '/totp?token=configuration-check', origin)
        except Exception:
            raise TrustError(f'{path}: unlock_origin must be an https origin without path, query or '
                             'credentials') from None
    return origin


def load(uid: int | None = None) -> dict | None:
    """The broker that the administrator set for this user, or None when there is no trust file."""
    if os.name == 'nt':
        return _load_windows()
    if sys.platform not in {'linux', 'darwin'}:
        return None
    uid = os.getuid() if uid is None else uid
    path = path_for(uid)
    try:
        fd = _open_root_owned(path)
    except FileNotFoundError:
        return None
    except TrustError:
        raise
    except OSError as exc:
        raise TrustError(f'cannot read {path} safely: {exc.strerror or exc}') from None
    with os.fdopen(fd, 'rb') as stream:
        data = stream.read(MAX_SIZE + 1)
    if sys.platform == 'darwin' and not _macos_13_or_newer():
        # The CLI opens the broker's socket folder for search only (O_SEARCH), which macOS 13 added.
        raise TrustError(f'{path}: a broker in its own account on macOS needs macOS 13 or newer')
    try:
        value = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise TrustError(f'{path} is not valid JSON') from None
    if (not isinstance(value, dict)
            or set(value) - {'version', 'broker_uid', 'socket', 'capture_socket', 'unlock_origin'}
            or value.get('version') != VERSION):
        raise TrustError(f'{path} needs version {VERSION} and only broker_uid, socket, capture_socket and '
                         'unlock_origin')
    broker_uid, socket_path = value.get('broker_uid'), value.get('socket')
    if type(broker_uid) is not int or broker_uid <= 0 or broker_uid == uid:
        raise TrustError(f'{path}: broker_uid must be the UID of another, non-root account')
    if sys.platform == 'darwin':
        from .macos import macos_page_socket as page_socket
    else:
        from .cli import default_unlock_socket as page_socket
    capture = value.get('capture_socket', None)
    for name, item in (('socket', socket_path), ('capture_socket', capture)):
        if (item is not None or name == 'socket') and (
                not isinstance(item, str) or not item.startswith('/') or '\0' in item
                or item.rsplit('/', 1)[-1] in {'', '.', '..'}):
            raise TrustError(f'{path}: {name} must be an absolute path of a socket file')
    origin = _origin(path, value)
    return {'broker_uid': broker_uid, 'socket': Path(socket_path), 'unlock_origin': origin,
            'capture_socket': Path(capture) if capture else page_socket(Path(socket_path))}
