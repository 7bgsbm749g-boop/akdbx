from __future__ import annotations

import array
import json
import os
import socket
import struct
import sys
import time
from typing import Any, Callable, Sequence

MAX_MESSAGE = 64 * 1024


class ProtocolError(Exception):
    pass


def send_message(sock: socket.socket, value: dict[str, Any], *, before_send: Callable[[], None] | None = None,
                 fds: Sequence[int] = ()) -> None:
    """Signal a possible send only after serialization and size validation.

    ``fds`` (Linux and macOS Unix sockets only): descriptors that go with the message (SCM_RIGHTS).
    The receiver gets its own copies; the caller still owns and closes its descriptors.
    """
    data = json.dumps(value, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_MESSAGE:
        raise ProtocolError("message too large")
    if before_send is not None:
        before_send()
    frame = struct.pack("!I", len(data)) + data
    if not fds:
        sock.sendall(frame)
        return
    # The descriptors go with the first bytes; the rest of a partial send follows without them.
    sent = sock.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', fds))])
    if sent < len(frame):
        sock.sendall(frame[sent:])


def _read_exact(sock: socket.socket, size: int, deadline: float | None = None) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        if deadline is not None:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError("message deadline exceeded")
            sock.settimeout(timeout)
        chunk = sock.recv(remaining)
        if not chunk:
            raise ProtocolError("connection closed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _decode(sock, deadline, read) -> dict[str, Any]:
    size = struct.unpack("!I", read(sock, 4, deadline))[0]
    if size > MAX_MESSAGE:
        raise ProtocolError("message too large")
    try:
        value = json.loads(read(sock, size, deadline))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("invalid JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolError("request must be an object")
    return value


def receive_message(sock: socket.socket, *, deadline: float | None = None) -> dict[str, Any]:
    """One message; any descriptor that a peer passed with it is closed."""
    # Linux closes such a descriptor in a plain read. XNU puts it in the reader's table even without a
    # control buffer, so on macOS the reader takes each one and closes it.
    if sys.platform != 'darwin':
        return _decode(sock, deadline, _read_exact)
    fds: list[int] = []
    try:
        return _decode(sock, deadline, _fd_reader(fds, None))
    finally:
        close_fds(fds)


# Linux marks received descriptors close-on-exec in the receive itself, and closes those that do not fit in
# the control buffer. macOS has no such flag: the reader marks each one at once, before it reads on. Its
# buffer there has room for every descriptor that one message can carry (XNU takes at most about 1 KiB of
# control data), so that no descriptor stays open without the reader seeing it.
RECEIVE_FLAGS = getattr(socket, 'MSG_CMSG_CLOEXEC', 0)
DARWIN_ROOM = 256


def receive_message_with_fds(sock: socket.socket, *, deadline: float | None = None,
                             max_fds: int = 1) -> tuple[dict[str, Any], list[int]]:
    """Linux and macOS: one message and at most ``max_fds`` descriptors passed with it (SCM_RIGHTS).

    The descriptors are close-on-exec, and the caller owns and closes them. More
    descriptors, a truncated control message (MSG_CTRUNC) or any other control
    message refuses the request; every descriptor received is then closed, and so
    is every one after any other error.
    """
    fds: list[int] = []
    try:
        return _decode(sock, deadline, _fd_reader(fds, max_fds)), fds
    except BaseException:
        close_fds(fds)
        raise


def _fd_reader(fds: list[int], max_fds: int | None):
    """A read that adds each passed descriptor to ``fds``; with ``max_fds`` None it refuses none of them."""
    # Room for one more descriptor than allowed: one too many is then counted, not truncated.
    room = (max_fds or 0) + 1
    room = max(room, DARWIN_ROOM) if sys.platform == 'darwin' else room
    space = socket.CMSG_SPACE(room * array.array('i').itemsize)

    def read(sock, size, deadline):
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            if deadline is not None:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    raise TimeoutError("message deadline exceeded")
                sock.settimeout(timeout)
            chunk, ancillary, flags, _ = sock.recvmsg(remaining, space, RECEIVE_FLAGS)
            refused = bool(flags & socket.MSG_CTRUNC)
            for level, kind, payload in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    items = array.array('i')
                    items.frombytes(payload[:len(payload) - len(payload) % items.itemsize])
                    fds.extend(items)
                    if not RECEIVE_FLAGS:
                        for fd in items:
                            os.set_inheritable(fd, False)
                else:
                    refused = True
            if max_fds is None:
                close_fds(fds)  # unwanted: closed at once, not when the whole message is in
            elif refused or len(fds) > max_fds:
                raise ProtocolError("passed descriptors refused")
            if not chunk:
                raise ProtocolError("connection closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    return read


def close_fds(fds: list[int]) -> None:
    """Close and forget each descriptor of the list."""
    while fds:
        try:
            os.close(fds.pop())
        except OSError:
            pass
