"""The broker's ssh-agent endpoint: SSH clients and Git sign with vault keys.

It speaks the ssh-agent protocol (draft-ietf-sshm-ssh-agent) on a private
Unix socket beside the broker socket, or on a same-user named pipe on
Windows. It answers only two requests: list keys and sign. Adding, removing
and locking keys through the agent are refused: the vault decides which keys
exist, and the broker's lock decides when they are usable. While the vault
is locked the agent lists no keys and signs nothing.

The private keys stay in the broker. Like any ssh-agent, the endpoint signs
for every process of the same OS user that can reach it; the socket and its
folder are private to that user, and each Unix peer's UID is checked. A
broker in its own account serves its desktop user: on Windows that user gets
read and write access to the agent pipe (Windows OpenSSH asks for
GENERIC_WRITE), which also lets its programs add an instance of the agent
pipe. They can ask the agent to sign anyway, and no instance reaches a key.
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from .ssh_keys import ssh_string

PROTOCOL = 1
MAX_MESSAGE = 256 * 1024
MAX_CONNECTIONS = 16
IDLE_TIMEOUT = 300.0

FAILURE = 5
REQUEST_IDENTITIES = 11
IDENTITIES_ANSWER = 12
SIGN_REQUEST = 13
SIGN_RESPONSE = 14

UNIX_NAME = 'akdbx-ssh.sock'
MACOS_NAME = 'ssh'
WINDOWS_SUFFIX = '-ssh'


def default_endpoint(broker_socket: Path) -> Path:
    """The agent endpoint beside the broker's RPC endpoint."""
    if os.name == 'nt':
        from .windows_rpc import pipe_name
        name = pipe_name(broker_socket)
        return Path(pipe_name(name + WINDOWS_SUFFIX))
    return Path(broker_socket).with_name(MACOS_NAME if sys.platform == 'darwin' else UNIX_NAME)


def _read_exact(connection, size: int) -> bytes | None:
    data = b''
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ValueError('truncated')
    length = struct.unpack('>I', data[offset:offset + 4])[0]
    end = offset + 4 + length
    if end > len(data):
        raise ValueError('truncated')
    return data[offset + 4:end], end


def _reply(kind: int, body: bytes = b'') -> bytes:
    return struct.pack('>IB', len(body) + 1, kind) + body


def answer(broker, message: bytes) -> bytes:
    """One agent reply. Every refusal is the protocol's plain failure."""
    if not message:
        return _reply(FAILURE)
    kind, body = message[0], message[1:]
    try:
        if kind == REQUEST_IDENTITIES and not body:
            result = broker.use_vault(lambda: {'ok': True, 'keys': broker.ssh.identities()}, activity=False)
            keys = result.get('keys', []) if result.get('ok') else []
            payload = struct.pack('>I', len(keys)) + b''.join(
                ssh_string(blob) + ssh_string(comment.encode('utf-8')) for blob, comment in keys)
            return _reply(IDENTITIES_ANSWER, payload)
        if kind == SIGN_REQUEST:
            blob, offset = _string(body, 0)
            data, offset = _string(body, offset)
            if offset + 4 != len(body):
                return _reply(FAILURE)
            flags = struct.unpack('>I', body[offset:])[0]

            def sign():
                signature = broker.ssh.sign(blob, data, flags)
                return {'ok': signature is not None, 'signature': signature}

            result = broker.use_vault(sign)
            if result.get('ok'):
                return _reply(SIGN_RESPONSE, ssh_string(result['signature']))
    except Exception:
        pass
    return _reply(FAILURE)


def serve_connection(connection, broker, stop: threading.Event) -> None:
    """Answer requests on one client connection until it closes or idles out."""
    with connection:
        connection.settimeout(IDLE_TIMEOUT)
        while not stop.is_set():
            try:
                header = _read_exact(connection, 4)
                if header is None:
                    return
                length = struct.unpack('>I', header)[0]
                if length == 0 or length > MAX_MESSAGE:
                    return
                message = _read_exact(connection, length)
                if message is None:
                    return
                connection.sendall(answer(broker, message))
            except (OSError, TimeoutError, ValueError):
                return


def _peer_uid(connection: socket.socket) -> int:
    if sys.platform == 'darwin':
        from .macos import peer_credentials
        return peer_credentials(connection)[1]
    from .runtime import linux_peer_uid
    return linux_peer_uid(connection)


class AgentServer:
    """Runs the agent endpoint on a thread until ``stop``."""

    def __init__(self, endpoint: Path, broker):
        self.endpoint = Path(endpoint)
        self.broker = broker
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.error: BaseException | None = None
        self._thread: threading.Thread | None = None
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def start(self, timeout: float = 5.0) -> 'AgentServer':
        self._thread = threading.Thread(target=self._run, name='akdbx-ssh-agent', daemon=True)
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self.ready.wait(0.05):
            if not self._thread.is_alive() or time.monotonic() > deadline:
                break
        if not self.ready.is_set():
            self.stop()
            raise RuntimeError('SSH agent endpoint did not start') from self.error
        return self

    def stop(self) -> None:
        self.stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _dispatch(self, connection) -> None:
        if not self._slots.acquire(blocking=False):
            connection.close()
            return

        def run():
            try:
                serve_connection(connection, self.broker, self.stop_event)
            finally:
                self._slots.release()

        try:
            threading.Thread(target=run, daemon=True).start()
        except BaseException:
            self._slots.release()
            connection.close()
            raise

    def _run(self) -> None:
        try:
            if os.name == 'nt':
                self._run_pipe()
            else:
                self._run_unix()
        except BaseException as exc:
            self.error = exc

    def _run_pipe(self) -> None:
        from .windows_rpc import accept_connections, new_pipe, pipe_name
        from .windows_security import AGENT_CLIENT_ACCESS
        name = pipe_name(self.endpoint)
        pending = new_pipe(name, first=True, access=AGENT_CLIENT_ACCESS)
        self.ready.set()
        accept_connections(name, pending, self._dispatch, self.stop_event, access=AGENT_CLIENT_ACCESS)

    def _run_unix(self) -> None:
        from .runtime import (acquire_lifecycle_lock, anchored_socket_path, listener_mode, peer_allowed,
                              prepare_private_runtime_directory, remove_stale_socket, unlink_socket_if_same)
        path = Path(os.path.abspath(os.fspath(self.endpoint)))
        runtime_path, runtime_fd = prepare_private_runtime_directory(path.parent, listeners=True)
        name = path.name
        lock = server = identity = None
        try:
            lock = acquire_lifecycle_lock(runtime_fd, name)
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            remove_stale_socket(runtime_path / name, runtime_fd, name)
            server.bind(anchored_socket_path(runtime_fd, name))
            server.listen(8)
            os.chmod(name, listener_mode(), dir_fd=runtime_fd)
            info = os.stat(name, dir_fd=runtime_fd, follow_symlinks=False)
            identity = (info.st_dev, info.st_ino)
            server.settimeout(0.2)
            self.ready.set()
            while not self.stop_event.is_set():
                try:
                    connection, _ = server.accept()
                except (TimeoutError, socket.timeout):
                    continue
                except OSError:
                    continue
                try:
                    if not peer_allowed(_peer_uid(connection)):
                        connection.close()
                        continue
                except OSError:
                    connection.close()
                    continue
                self._dispatch(connection)
        finally:
            try:
                if server is not None:
                    server.close()
            finally:
                try:
                    unlink_socket_if_same(runtime_fd, name, identity)
                finally:
                    if lock is not None:
                        os.close(lock)
                    os.close(runtime_fd)


def capabilities(endpoint) -> dict:
    result = {'ssh_agent_protocol': PROTOCOL, 'ssh_agent': endpoint is not None}
    if endpoint is not None:
        result['ssh_auth_sock'] = str(endpoint)
    return result
