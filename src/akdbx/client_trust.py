"""Linux: how the CLI of a desktop user finds a broker that runs in its own account.

In the isolated setup the broker runs as a separate system user, so programs
of the desktop user cannot read its memory, change its files or replace it.
The administrator (root) writes ``/etc/akdbx/client-<UID>.json`` for the
desktop user with that UID:

    {"version": 1, "broker_uid": 990, "socket": "/run/akdbx-alice/akdbx.sock",
     "unlock_origin": "https://box.example.ts.net"}

``capture_socket`` (optional) names the socket of the authenticator capture
host; by default it is the unlock socket beside ``socket``.

The file and every folder above it must belong to root and be writable by
root only, so no program of the desktop user can point the CLI at another
broker. When the file is there, it decides the broker UID, the socket and the
unlock origin; only an explicit ``--socket``, ``--broker-uid`` or
``--unlock-origin`` option changes them. The CLI still checks that the peer of
the socket is the broker UID on each connection.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

TRUST_DIR = Path('/etc/akdbx')
VERSION = 1
MAX_SIZE = 4096
ROOT = 0


class TrustError(PermissionError):
    """The trust file exists but is not safe or not valid: the CLI refuses to guess."""


def path_for(uid: int) -> Path:
    return TRUST_DIR / f'client-{uid}.json'


def _open_root_owned(path: Path) -> int:
    """Open ``path`` without following links; it and its folders must be root's and not writable by others."""
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open('/', flags | os.O_DIRECTORY)
    try:
        current = Path('/')
        for index, part in enumerate(path.parts[1:]):
            info = os.fstat(fd)
            if info.st_uid != ROOT or info.st_mode & 0o022:
                raise TrustError(f'{current} must belong to root and be writable by root only')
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


def load(uid: int | None = None) -> dict | None:
    """The broker that the administrator set for this user, or None when there is no trust file."""
    if sys.platform != 'linux':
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
    try:
        value = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise TrustError(f'{path} is not valid JSON') from None
    if (not isinstance(value, dict)
            or set(value) - {'version', 'broker_uid', 'socket', 'capture_socket', 'unlock_origin'}
            or value.get('version') != VERSION):
        raise TrustError(f'{path} needs version {VERSION} and only broker_uid, socket, capture_socket and '
                         'unlock_origin')
    broker_uid, socket_path, origin = value.get('broker_uid'), value.get('socket'), value.get('unlock_origin')
    if type(broker_uid) is not int or broker_uid <= 0 or broker_uid == uid:
        raise TrustError(f'{path}: broker_uid must be the UID of another, non-root account')
    from .cli import default_unlock_socket
    capture = value.get('capture_socket', None)
    for name, item in (('socket', socket_path), ('capture_socket', capture)):
        if (item is not None or name == 'socket') and (
                not isinstance(item, str) or not item.startswith('/') or '\0' in item
                or item.rsplit('/', 1)[-1] in {'', '.', '..'}):
            raise TrustError(f'{path}: {name} must be an absolute path of a socket file')
    if origin is not None:
        # The same rule as the CLI's check of each unlock link.
        from .cli import _validate_unlock_url
        try:
            _validate_unlock_url(origin.rstrip('/') + '/totp?token=configuration-check', origin)
        except Exception:
            raise TrustError(f'{path}: unlock_origin must be an https origin without path, query or '
                             'credentials') from None
    return {'broker_uid': broker_uid, 'socket': Path(socket_path), 'unlock_origin': origin,
            'capture_socket': Path(capture) if capture else default_unlock_socket(Path(socket_path))}
