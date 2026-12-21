from __future__ import annotations

import errno
import os
import socket
import stat
import struct
import sys
from contextlib import contextmanager
from pathlib import Path

if os.name != 'nt':
    import fcntl


SOCKET_PROBE_TIMEOUT = 0.2
# The desktop user that a broker in its own account serves (Linux and macOS, ``serve --client-uid``).
_client_uid: int | None = None
# Windows (``serve --client-sid``): the SID of that desktop user. Its pipes grant it read and write only.
_client_sid: str | None = None
# Windows: set while the broker runs as a Windows service (windows_service); the service stops it,
# and learns from the second when the broker's pipe listens.
_service_stop = None
_service_started = None
# A runtime folder of such a broker: other users may pass through it to the sockets, but
# not list or change it. Each socket then checks its peer's UID.
SHARED_LEAF_MODE = 0o711
# Darwin <sys/fcntl.h> (macOS 13 and newer): O_SEARCH is O_EXEC | O_DIRECTORY. Python names neither.
MACOS_O_SEARCH = 0x40000000 | 0x00100000


def set_client_uid(uid: int | None) -> None:
    """Serve another user's desktop: this process runs in the broker's own account."""
    global _client_uid
    if uid is not None and (sys.platform not in {'linux', 'darwin'} or type(uid) is not int or uid <= 0
                            or uid == os.getuid()):
        raise ValueError('the client UID must be another, non-root user (Linux or macOS)')
    _client_uid = uid


def client_uid() -> int:
    """The UID of the desktop user whose agents, browsers and sessions this broker serves."""
    return os.getuid() if _client_uid is None else _client_uid


def set_client_sid(sid: str | None) -> None:
    """Windows: serve another user's desktop; this process runs in the broker's own account."""
    global _client_sid
    if sid is not None:
        if os.name != 'nt':
            raise ValueError('the client SID is a Windows option; use --client-uid on Linux')
        from .windows_security import valid_client_sid
        sid = valid_client_sid(sid)
    _client_sid = sid


def client_sid() -> str | None:
    """Windows: the SID of the desktop user that this broker in its own account serves, or None."""
    return _client_sid


def set_service_stop(stop, started=None) -> None:
    """Windows: this broker runs as a Windows service, which sets ``stop`` (a threading.Event) to end it.

    ``started`` is called once the broker's pipe listens (windows_rpc.serve).
    """
    global _service_stop, _service_started
    _service_stop, _service_started = stop, started


def service_started() -> None:
    """Windows: tell the service that runs this broker, if any, that the broker's pipe listens."""
    if _service_started is not None:
        _service_started()


def service_stop():
    """The stop event of the Windows service that runs this broker, or None."""
    return _service_stop


def serves_another_user() -> bool:
    return _client_uid is not None or _client_sid is not None


def peer_allowed(uid: int) -> bool:
    """A socket peer that may use the broker: its own account or the desktop user."""
    return uid in {os.getuid(), client_uid()}


def listener_mode() -> int:
    """Socket mode: the desktop user of a broker in its own account must be able to connect."""
    return 0o666 if serves_another_user() else 0o600


def _own_leaf_modes() -> set[int]:
    """Modes of this process's own private folders. The socket folder of a broker that serves
    another user has mode 0711, and its state files may sit beside the sockets."""
    return {0o700, SHARED_LEAF_MODE} if serves_another_user() else {0o700}


def linux_peer_uid(connection) -> int:
    """The UID of a Unix socket peer (Linux SO_PEERCRED: signed PID, unsigned UID and GID)."""
    size = struct.calcsize('iII')
    return struct.unpack('iII', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))[1]


def peer_uid(connection) -> int:
    """The UID of a Unix socket peer, from the kernel (macOS getpeereid, Linux SO_PEERCRED)."""
    if sys.platform == 'darwin':
        from .macos import peer_credentials
        return peer_credentials(connection)[1]
    return linux_peer_uid(connection)


class UntrustedAncestor(RuntimeError):
    """A runtime ancestor fails the trust check; ``path`` names that folder."""

    def __init__(self, message: str, path: Path):
        super().__init__(f"{message}: {path}")
        self.path = path


def writable_only_by(target, writers) -> bool:
    """Linux: True when the POSIX ACL of this folder lets only its owner and the users ``writers`` change it.

    With an ACL, the group bits of the mode are the ACL mask, so a named entry of
    one user makes the folder look group-writable. A named entry of the owner
    counts as the owner (a folder made below the vault folder inherits isolate's
    default entries for the broker account and the desktop user). ``target`` is a
    path (not followed) or an open descriptor. Without writers or an ACL, False.
    """
    if sys.platform != 'linux' or not writers:
        return False
    from . import posix_acl
    try:
        if isinstance(target, int):
            owner = os.fstat(target).st_uid
            raw = os.getxattr(f'/proc/self/fd/{target}', posix_acl.ACCESS)  # also an O_PATH descriptor
        else:
            owner = os.lstat(target).st_uid
            raw = os.getxattr(target, posix_acl.ACCESS, follow_symlinks=False)
        entries = posix_acl.parse(raw)
    except OSError:
        return False
    writers = {owner, *writers}
    mask = next((perm for tag, perm, _ in entries if tag == posix_acl.MASK), 0o7)
    for tag, perm, ident in entries:
        if tag == posix_acl.OTHER and perm & posix_acl.WRITE:
            return False
        if tag in (posix_acl.GROUP_OBJ, posix_acl.GROUP) and perm & mask & posix_acl.WRITE:
            return False
        if tag == posix_acl.USER and perm & mask & posix_acl.WRITE and ident not in writers:
            return False
    return True


def _validate_trusted_ancestor(info: os.stat_result, path: Path, owner_uid: int, fd=None, writers=()) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise UntrustedAncestor("runtime ancestor is not a directory", path)
    if info.st_uid not in {0, owner_uid}:
        raise UntrustedAncestor("runtime ancestor has an untrusted owner", path)
    if sys.platform == 'darwin':
        from .macos import require_private_acl
        if fd is None:
            raise RuntimeError('macOS ancestry checks require an open descriptor')
        try:
            require_private_acl(fd)
        except PermissionError:
            # A folder above may let one account list and search it (`isolate --vault-place keep` gives the
            # broker account that); an entry for a group, or one that allows a change, still refuses.
            from .macos_acl import require_read_only
            require_read_only(fd)
    if info.st_mode & 0o022:
        # Root-owned sticky directories such as /tmp prevent another UID from
        # renaming a child it does not own. Other writable ancestors can be
        # used to replace the entire private runtime directory.
        if (info.st_uid != 0 or not (info.st_mode & stat.S_ISVTX)) and not (
                fd is not None and writable_only_by(fd, writers)):
            raise UntrustedAncestor("runtime ancestor is replaceable by another user", path)


@contextmanager
def trusted_user_directory(path, *, create_leaf=False):
    """Open an owned leaf below trusted ancestors without following symlinks."""
    path = Path(path).absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    current = Path(path.anchor)
    try:
        for part in path.parts[1:]:
            current /= part
            if create_leaf and current == path:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            _validate_trusted_ancestor(os.fstat(fd), current, os.getuid(), fd)
        if os.fstat(fd).st_uid != os.getuid():
            raise PermissionError('directory belongs to another user')
        yield fd
    finally:
        os.close(fd)


def prepare_private_runtime_directory(
    directory: Path, *, owner_uid: int | None = None, create_ancestors=False, listeners=False,
) -> tuple[Path, int]:
    """Create/verify a private leaf below trusted, non-symlinked ancestry.

    The returned descriptor anchors later lock, stat, and unlink operations to
    the verified leaf even if a pathname is concurrently changed. ``listeners``
    marks the folder of the broker's sockets: a broker that serves another user
    gives it mode 0711, so that user can reach the sockets.
    """
    shared = listeners and serves_another_user()
    return _open_private_runtime_directory(
        directory, owner_uid=owner_uid, create=True, create_ancestors=create_ancestors,
        leaf_modes={SHARED_LEAF_MODE} if shared else _own_leaf_modes(),
        set_leaf_mode=SHARED_LEAF_MODE if shared else None,
    )


def prepare_registration_directory(directory: Path, *, create_ancestors: bool):
    """Browser-owned manifest folders may be readable, but only their owner may write."""
    return _open_private_runtime_directory(directory, owner_uid=None, create=True,
                                           create_ancestors=create_ancestors, private_leaf=False)


def open_private_runtime_directory(
    directory: Path, *, owner_uid: int | None = None, writers=(),
) -> tuple[Path, int]:
    """Open an existing private runtime leaf using the server's trust policy.

    The folder of a broker in another account may also have mode 0711: no other
    user can list, add or replace its sockets. ``writers`` (Linux): users that
    an ACL entry may let write a folder above the leaf (a broker in its own account).
    """
    foreign = owner_uid is not None and owner_uid != os.getuid()
    return _open_private_runtime_directory(
        directory, owner_uid=owner_uid, create=False,
        leaf_modes={0o700, SHARED_LEAF_MODE} if foreign else _own_leaf_modes(), writers=writers,
    )


def _open_private_runtime_directory(
    directory: Path, *, owner_uid: int | None, create: bool, create_ancestors=False, private_leaf=True,
    leaf_modes=frozenset({0o700}), set_leaf_mode=None, writers=(),
) -> tuple[Path, int]:
    owner_uid = os.getuid() if owner_uid is None else owner_uid
    directory = Path(os.path.abspath(os.fspath(directory)))
    if directory == Path(directory.anchor):
        raise RuntimeError("runtime directory must not be the filesystem root")

    flags = os.O_RDONLY | os.O_CLOEXEC
    if sys.platform == 'linux' and not create and owner_uid != os.getuid():
        # The 0711 folder of a broker in another account allows search but not read:
        # open each folder only as a path. fstat, *at() calls and /proc/self/fd names still work.
        flags = os.O_PATH | os.O_CLOEXEC
    elif sys.platform == 'darwin' and not create and owner_uid != os.getuid():
        # macOS 13 and newer: open for search only (O_SEARCH), which needs search but not read access.
        flags = MACOS_O_SEARCH | os.O_CLOEXEC
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    current_path = Path(directory.anchor)
    current_fd = os.open(directory.anchor, flags)
    try:
        _validate_trusted_ancestor(os.fstat(current_fd), current_path, owner_uid, current_fd, writers)
        parts = directory.parts[1:]
        for part in parts[:-1]:
            if create and create_ancestors:
                try:
                    os.mkdir(part, 0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
            try:
                child_fd = os.open(part, flags, dir_fd=current_fd)
            except OSError as exc:
                raise RuntimeError(
                    f"unsafe or missing runtime ancestor (including symlinked path): "
                    f"{current_path / part}"
                ) from exc
            os.close(current_fd)
            current_fd = child_fd
            current_path /= part
            _validate_trusted_ancestor(os.fstat(current_fd), current_path, owner_uid, current_fd, writers)

        leaf = parts[-1]
        if create:
            try:
                os.mkdir(leaf, 0o700, dir_fd=current_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise RuntimeError("could not create private runtime directory") from exc
        try:
            leaf_fd = os.open(leaf, flags, dir_fd=current_fd)
        except OSError as exc:
            raise RuntimeError(
                "runtime path must be a real, non-symlinked directory"
            ) from exc
        info = os.fstat(leaf_fd)
        if sys.platform == 'darwin':
            from .macos import require_private_acl
            try:
                require_private_acl(leaf_fd)
            except BaseException:
                os.close(leaf_fd)
                raise
        if info.st_uid != owner_uid:
            os.close(leaf_fd)
            raise RuntimeError("runtime directory is not owned by the broker user")
        if set_leaf_mode is not None and stat.S_IMODE(info.st_mode) in {0o700, set_leaf_mode}:
            # Our own folder (checked above): open it to the served user, or keep it.
            os.fchmod(leaf_fd, set_leaf_mode)
            info = os.fstat(leaf_fd)
        if private_leaf and stat.S_IMODE(info.st_mode) not in leaf_modes:
            os.close(leaf_fd)
            raise RuntimeError("runtime directory must have mode "
                               + " or ".join(f"{mode:04o}" for mode in sorted(leaf_modes)))
        if info.st_mode & 0o022:
            os.close(leaf_fd)
            raise RuntimeError("registration directory is writable by other users")
        return directory, leaf_fd
    finally:
        os.close(current_fd)


def anchored_socket_path(directory_fd: int, socket_name: str) -> str:
    """Name a socket relative to an already verified directory descriptor."""
    if not socket_name or Path(socket_name).name != socket_name:
        raise ValueError("socket name must be a single path component")
    if sys.platform == 'darwin':
        from .macos import socket_path
        return socket_path(directory_fd, socket_name)
    return f"/proc/self/fd/{directory_fd}/{socket_name}"


def acquire_lifecycle_lock(directory_fd: int, socket_name: str) -> int:
    lock_name = f".{socket_name}.lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(lock_name, flags, 0o600, dir_fd=directory_fd)
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise RuntimeError("unsafe socket lifecycle lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("socket is already managed by another process") from exc
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def remove_stale_socket(socket_path: Path, directory_fd: int, socket_name: str) -> None:
    """Refuse live/uncertain endpoints and unlink only an unchanged stale socket."""
    try:
        before = os.stat(socket_name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(before.st_mode) or before.st_uid != os.getuid():
        raise RuntimeError(f"refusing to replace unsafe socket path: {socket_path}")

    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(SOCKET_PROBE_TIMEOUT)
    try:
        probe.connect(anchored_socket_path(directory_fd, socket_name))
    except OSError as exc:
        if exc.errno not in {errno.ECONNREFUSED, errno.ENOENT}:
            raise RuntimeError("cannot prove existing socket is stale") from exc
    else:
        raise RuntimeError("socket is already serving a live endpoint")
    finally:
        probe.close()

    try:
        after = os.stat(socket_name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid)
    if identity(after) != identity(before):
        raise RuntimeError("socket changed during stale cleanup")
    os.unlink(socket_name, dir_fd=directory_fd)


def unlink_socket_if_same(directory_fd: int, socket_name: str, identity: tuple[int, int] | None) -> None:
    try:
        info = os.stat(socket_name, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if (info.st_dev, info.st_ino) == identity:
        os.unlink(socket_name, dir_fd=directory_fd)
