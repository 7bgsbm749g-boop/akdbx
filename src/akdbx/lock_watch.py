"""macOS: the desktop user's login session tells a broker in its own account when to lock.

A broker in its own account runs outside the login session of the desktop user
that it serves, so it cannot hear that session's screen-lock, sleep and wake
notifications. ``akdbx lock-watch``, which the desktop user runs (for example
as a LaunchAgent), listens in the session and holds one connection to the
broker. It sends one byte for each event. The broker locks on each byte, and
when a watch ends (the session closed, or the watch stopped). Its status shows
the state as ``lock_event_sources.macos``: ``listening`` while a watch is
attached, else ``unavailable``.
"""
from __future__ import annotations

import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import threading
import time

from .protocol import ProtocolError, receive_message, send_message
from .runtime import serves_another_user

ACTION = 'lock-watch'
PROTOCOL = 1
SOURCE = 'macos'
EVENT = b'L'
# Each watch holds one of the broker's request workers; one is enough, a second covers a restart.
MAX_WATCHES = 2
RETRY_SECONDS = 5
# The session helper writes R once its observers are registered.
READY = b'R'
READY_SECONDS = 30
REFUSAL = 'lock watch refused: only a macOS broker in its own account takes a lock watch'
BUSY = 'lock watch refused: the broker already has two lock watches'

_lock = threading.Lock()


def applies() -> bool:
    """A macOS broker in its own account: the desktop user's lock watch is its session-lock source."""
    return sys.platform == 'darwin' and serves_another_user()


# ----- broker side ------------------------------------------------------------------------------------


def serve(connection: socket.socket, request: dict, broker) -> None:
    """Hold one watch until it closes: lock on each event byte, and at its end."""
    if (not applies() or set(request) != {'action', 'lock_watch_protocol'}
            or type(request.get('lock_watch_protocol')) is not int or request['lock_watch_protocol'] != PROTOCOL):
        send_message(connection, {'ok': False, 'error': REFUSAL})
        return
    with _lock:
        if broker.lock_watches >= MAX_WATCHES:
            busy = True
        else:
            busy = False
            broker.lock_watches += 1
            broker.lock_events[SOURCE] = 'listening'
    if busy:
        send_message(connection, {'ok': False, 'error': BUSY})
        return
    try:
        send_message(connection, {'ok': True, 'lock_watch_protocol': PROTOCOL})
        connection.settimeout(None)
        while True:
            data = connection.recv(64)
            # Any other byte ends the watch, as its close does.
            if not data or data.strip(EVENT):
                break
            for _ in data:
                broker.lock()
    except OSError:
        pass
    finally:
        with _lock:
            broker.lock_watches -= 1
            if broker.lock_watches == 0:
                broker.lock_events[SOURCE] = 'unavailable'
        broker.lock()


# ----- desktop user side --------------------------------------------------------------------------------


def _helper_command() -> list[str]:
    return [sys.executable, '-I', os.path.join(os.path.dirname(__file__), 'macos_lock_helper.py')]


def _connect(socket_path: Path, broker_uid: int) -> socket.socket:
    """A checked connection to the broker (its folder and the kernel's peer UID), with the watch accepted."""
    from .cli import _peer_credentials, _validate_socket_path
    from .runtime import anchored_socket_path
    path, directory = _validate_socket_path(socket_path, broker_uid)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.settimeout(5)
        client.connect(anchored_socket_path(directory, path.name))
        if _peer_credentials(client)[1] != broker_uid:
            raise PermissionError('broker peer UID does not match the configured broker UID')
        send_message(client, {'action': ACTION, 'lock_watch_protocol': PROTOCOL})
        reply = receive_message(client)
        if reply.get('ok') is not True or reply.get('lock_watch_protocol') != PROTOCOL:
            error = reply.get('error')
            raise PermissionError(error if isinstance(error, str) and error.startswith('lock watch refused')
                                  else 'the broker lacks lock watch protocol 1; require broker 0.87.0 or newer')
        return client
    except BaseException:
        client.close()
        raise
    finally:
        os.close(directory)


def _ready(helper: subprocess.Popen, stop: threading.Event) -> bytes:
    """Wait until the helper has registered its observers; return the events that came after its ready byte."""
    deadline = time.monotonic() + READY_SECONDS
    seen = b''
    while not stop.is_set():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError('the session notifications did not start')
        if select.select([helper.stdout], [], [], min(left, 0.5))[0]:
            data = os.read(helper.stdout.fileno(), 4096)
            if not data:
                raise ConnectionError('the session notifications ended')
            seen += data
            if READY in seen:
                return seen[seen.index(READY) + 1:]
    return b''


def _forward(helper: subprocess.Popen, client: socket.socket, stop: threading.Event, pending: bytes) -> str:
    """Send one byte to the broker for each lock event of the helper; return why the watch ended."""
    if pending.count(EVENT):
        client.sendall(EVENT * pending.count(EVENT))
    while not stop.is_set():
        ready = select.select([helper.stdout, client], [], [], 0.5)[0]
        if client in ready:
            return 'the broker closed the watch'  # It sends nothing more: a stop or a restart.
        if helper.stdout in ready:
            events = os.read(helper.stdout.fileno(), 4096)
            if not events:
                return 'the session notifications ended'
            if events.count(EVENT):
                client.sendall(EVENT * events.count(EVENT))
    return ''


def run(socket_path: Path, broker_uid: int, *, helper_command=None, stop: threading.Event | None = None) -> int:
    """Forward this login session's lock events to the broker until stopped (Ctrl-C or SIGTERM)."""
    if sys.platform != 'darwin':
        print('akdbx lock-watch is for a macOS broker in its own account', file=sys.stderr)
        return 2
    if broker_uid == os.getuid():
        print('akdbx lock-watch is for a broker in its own account: set up its trust file, or pass --broker-uid',
              file=sys.stderr)
        return 2
    stop = stop or threading.Event()
    command = helper_command or _helper_command()
    reported = None
    try:
        while not stop.is_set():
            reason = ''
            try:
                with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as helper:
                    try:
                        pending = _ready(helper, stop)
                        if stop.is_set():
                            break
                        client = _connect(socket_path, broker_uid)
                        with client:
                            if reported != 'watching':
                                print(f'akdbx: lock watch attached to {socket_path}', file=sys.stderr, flush=True)
                                reported = 'watching'
                            reason = _forward(helper, client, stop, pending)
                    finally:
                        helper.kill()
            except (OSError, ProtocolError, RuntimeError, ValueError) as exc:
                reason = str(exc) or type(exc).__name__
            if stop.is_set():
                break
            if reason and reason != reported:
                print(f'akdbx: lock watch: {reason}; retrying every {RETRY_SECONDS} seconds',
                      file=sys.stderr, flush=True)
                reported = reason
            stop.wait(RETRY_SECONDS)
    except KeyboardInterrupt:
        pass
    return 0
