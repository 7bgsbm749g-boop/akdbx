"""macOS ACL, private Unix socket and window-delivery policy."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import socket

from .sink_helper import require_private_acl


def macos_page_socket(broker_socket: Path) -> Path:
    return broker_socket.with_name('u' if broker_socket.name.casefold() != 'u' else 's')


def prepare_runtime(path: Path, *, create_ancestors=False) -> None:
    from .runtime import prepare_private_runtime_directory
    _, fd = prepare_private_runtime_directory(path.parent, create_ancestors=create_ancestors)
    try:
        socket_path(fd, path.name)  # Preflight the actual Darwin path limit before opening listeners.
    finally:
        os.close(fd)


def peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    """Read this connected peer's effective UID/GID and PID from Darwin."""
    libc = ctypes.CDLL(None, use_errno=True)
    getpeereid = libc.getpeereid
    getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
    getpeereid.restype = ctypes.c_int
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
        raise OSError(ctypes.get_errno(), 'could not verify Unix peer credentials')
    # XNU sys/un.h: SOL_LOCAL=0, LOCAL_PEERPID=2. No process-table lookup or PID reuse race.
    pid = connection.getsockopt(0, 2)
    if pid <= 0:
        raise PermissionError('Unix peer PID unavailable')
    return pid, uid.value, gid.value


def directory_path(directory_fd: int) -> Path:
    """Resolve an open descriptor with Darwin F_GETPATH."""
    import fcntl
    raw = fcntl.fcntl(directory_fd, 50, bytes(1024))  # F_GETPATH, MAXPATHLEN
    path = Path(os.fsdecode(raw.split(bytes(1), 1)[0]))
    if not path.is_absolute():
        raise PermissionError('directory descriptor has no absolute path')
    return path


def socket_path(directory_fd: int, name: str) -> str:
    """Resolve an open directory with F_GETPATH and recheck its trusted ancestors.

    Darwin has no /proc descriptor paths. Its pathname remains protected by
    the same root/owner-only ancestor rules; same-user compromise is outside
    the documented broker boundary. The connected peer is independently checked.
    The caller checked the folder's owner (this user, or the account of a broker
    in its own account), so the recheck requires the same owner.
    """
    from .runtime import open_private_runtime_directory
    path = directory_path(directory_fd)
    _, check = open_private_runtime_directory(path, owner_uid=os.fstat(directory_fd).st_uid)
    try:
        before, after = os.fstat(directory_fd), os.fstat(check)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise PermissionError('runtime directory changed')
    finally:
        os.close(check)
    result = os.fspath(path / name)
    if len(os.fsencode(result)) >= 104:
        raise ValueError('macOS Unix socket path must be shorter than 104 bytes; choose a shorter --socket path')
    return result


class NoWindowDelivery:
    """macOS browser fills use DOM pins; never fall back to keyboard input."""
    def capture(self, *args, **kwargs):
        from .target import TargetError
        raise TargetError('native window fills are not supported on macOS')

    def deliver(self, *args, **kwargs):
        from .target import DeliveryError
        raise DeliveryError(False)
