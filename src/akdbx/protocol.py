from __future__ import annotations

import array
import json
import os
import socket
import struct
import time
from typing import Any, Callable, Sequence

MAX_MESSAGE = 64 * 1024


class ProtocolError(Exception):
    pass


def send_message(sock: socket.socket, value: dict[str, Any], *, before_send: Callable[[], None] | None = None,
                 fds: Sequence[int] = ()) -> None:
    """Signal a possible send only after serialization and size validation.

    ``fds`` (Linux Unix sockets only): descriptors that go with the message (SCM_RIGHTS).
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
    # A plain read: the kernel closes any descriptor that a peer passed with the message.
    return _decode(sock, deadline, _read_exact)


def receive_message_with_fds(sock: socket.socket, *, deadline: float | None = None,
                             max_fds: int = 1) -> tuple[dict[str, Any], list[int]]:
    """Linux: one message and at most ``max_fds`` descriptors passed with it (SCM_RIGHTS).

    The descriptors are close-on-exec, and the caller owns and closes them. More
    descriptors, a truncated control message (MSG_CTRUNC) or any other control
    message refuses the request; every descriptor received is then closed, and so
    is every one after any other error.
    """
    fds: list[int] = []
    # Room for one more descriptor than allowed: one too many is then counted, not truncated.
    space = socket.CMSG_SPACE((max_fds + 1) * array.array('i').itemsize)

    def read(sock, size, deadline):
        chunks: list[bytes] = []
        remaining = size
        while remaining:
            if deadline is not None:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    raise TimeoutError("message deadline exceeded")
                sock.settimeout(timeout)
            chunk, ancillary, flags, _ = sock.recvmsg(remaining, space, socket.MSG_CMSG_CLOEXEC)
            refused = bool(flags & socket.MSG_CTRUNC)
            for level, kind, payload in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    items = array.array('i')
                    items.frombytes(payload[:len(payload) - len(payload) % items.itemsize])
                    fds.extend(items)
                else:
                    refused = True
            if refused or len(fds) > max_fds:
                raise ProtocolError("passed descriptors refused")
            if not chunk:
                raise ProtocolError("connection closed")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    try:
        return _decode(sock, deadline, read), fds
    except BaseException:
        close_fds(fds)
        raise


def close_fds(fds: list[int]) -> None:
    """Close and forget each descriptor of the list."""
    while fds:
        try:
            os.close(fds.pop())
        except OSError:
            pass
