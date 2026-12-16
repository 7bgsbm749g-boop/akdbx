"""Local-only named pipes with bounded overlapped I/O.

A broker of the desktop user serves only that user in its own desktop session.
A broker in its own account (``serve --client-sid``, isolated setup) grants its
desktop user PIPE_CLIENT_ACCESS on the pipe: the access list is the identity
check, and that user's CLI checks that the broker account owns the pipe.
"""
import ctypes
from ctypes import wintypes as W
from pathlib import Path
import re
import socket
import threading
import time

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe

from .runtime import client_sid
from .windows_security import (FILE_WRITE_DATA, PIPE_CLIENT_ACCESS, PROCESS_DUP_HANDLE, current_identity,
                               pipe_attributes, pipe_owner, verify_process)

PREFIX = '\\\\.\\pipe\\'
CAPTURE_SUFFIX = '-capture'


def default_pipe():
    sid, session = current_identity()
    return Path(PREFIX + f'akdbx-{sid}-{session}')


def pipe_name(path, *, capture=False):
    value = str(path)
    # A capture pipe adds CAPTURE_SUFFIX to any valid RPC pipe name.
    limit = 160 + len(CAPTURE_SUFFIX) if capture else 160
    if not re.fullmatch(r'\\\\\.\\pipe\\akdbx-[A-Za-z0-9-]{1,%d}' % limit, value):
        raise ValueError('Windows --socket must be a local \\\\.\\pipe\\akdbx-NAME pipe')
    return value


def peer_pid(handle, *, server):
    """The process at the other end of the pipe of ``handle``, as the kernel names it."""
    api = ctypes.WinDLL('kernel32', use_last_error=True)
    function = getattr(api, 'GetNamedPipeServerProcessId' if server else 'GetNamedPipeClientProcessId')
    function.argtypes, function.restype = [W.HANDLE, ctypes.POINTER(W.ULONG)], W.BOOL
    pid = W.ULONG()
    if not function(int(handle), ctypes.byref(pid)):
        raise PermissionError('Windows pipe peer could not be verified')
    return pid.value


def verify_peer(handle, *, server):
    pid = peer_pid(handle, server=server)
    try:
        process, _ = verify_process(pid)
        return process
    except Exception:
        raise PermissionError('Windows pipe peer identity could not be verified') from None


def take_lent_handle(connection, value):
    """A broker in its own account: its own copy of the socket ``value`` of the client process.

    The desktop user's CLI lent its handles to the broker account for this request
    (windows_security.lend_handles). The kernel names the client process; a handle that is
    not a socket is closed and refused.
    """
    process = win32api.OpenProcess(PROCESS_DUP_HANDLE, False, peer_pid(connection.handle, server=False))
    try:
        copy = win32api.DuplicateHandle(process, value, win32api.GetCurrentProcess(), 0, False,
                                        win32con.DUPLICATE_SAME_ACCESS)
    finally:
        process.Close()
    try:
        socket.socket(fileno=int(copy)).detach()  # Raises for a handle that is not a socket.
    except BaseException:
        copy.Close()
        raise PermissionError('the lent handle is not a socket') from None
    return copy.Detach()


def finish_io(handle, overlapped, timeout):
    milliseconds = max(1, int(timeout * 1000))
    if win32event.WaitForSingleObject(overlapped.hEvent, milliseconds) != win32event.WAIT_OBJECT_0:
        # This thread owns the handle's sole outstanding operation. pywin32
        # exposes CancelIo (current thread), rather than CancelIoEx.
        win32file.CancelIo(handle)
        # Drain cancellation before freeing OVERLAPPED or its pinned buffer.
        try:
            win32file.GetOverlappedResult(handle, overlapped, True)
        except pywintypes.error:
            pass
        raise TimeoutError('Windows pipe operation timed out')
    return win32file.GetOverlappedResult(handle, overlapped, False)


class PipeConnection:
    def __init__(self, handle, peer=None):
        self.handle, self.peer = handle, peer
        self.timeout = 5.0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def settimeout(self, timeout):
        self.timeout = timeout

    def _io(self, value, *, writing):
        event = win32event.CreateEvent(None, True, False, None)
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = event
        try:
            if writing:
                win32file.WriteFile(self.handle, value, overlapped)
            else:
                # Explicitly keep the read buffer alive until cancellation or
                # completion; never let an overlapped call outlive its memory.
                buffer = win32file.AllocateReadBuffer(value)
                win32file.ReadFile(self.handle, buffer, overlapped)
            count = finish_io(self.handle, overlapped, self.timeout)
            return count if writing else bytes(buffer[:count])
        except pywintypes.error as exc:
            if not writing and exc.winerror in {109, 232, 233}:
                return b''
            raise OSError('Windows pipe I/O failed') from None
        finally:
            event.Close()

    def recv(self, size):
        return self._io(size, writing=False)

    def sendall(self, data):
        deadline = time.monotonic() + self.timeout
        offset = 0
        timeout = self.timeout
        try:
            while offset < len(data):
                self.timeout = deadline - time.monotonic()
                if self.timeout <= 0:
                    raise TimeoutError('Windows pipe send timed out')
                count = self._io(data[offset:], writing=True)
                if not count:
                    raise OSError('Windows pipe write incomplete')
                offset += count
        finally:
            self.timeout = timeout

    def is_alive(self):
        try:
            _, available, _ = win32pipe.PeekNamedPipe(self.handle, 0)
            return available == 0
        except pywintypes.error:
            return False

    def close(self):
        if self.handle is not None:
            self.handle.Close()
            self.handle = None
        if self.peer is not None:
            self.peer.Close()
            self.peer = None


def connect(path, *, capture=False, broker_sid=None):
    """Connect to a broker pipe of this user and desktop session, or, with ``broker_sid``
    (isolated setup), to a pipe that the broker account owns."""
    name = pipe_name(path, capture=capture)
    # A broker in its own account grants this user PIPE_CLIENT_ACCESS only: GENERIC_WRITE
    # asks for FILE_APPEND_DATA too, and that open fails.
    access = win32con.GENERIC_READ | (win32con.GENERIC_WRITE if broker_sid is None else FILE_WRITE_DATA)
    try:
        handle = win32file.CreateFile(name, access, 0,
                                     None, win32con.OPEN_EXISTING,
                                     win32con.FILE_FLAG_OVERLAPPED | 0x00100000 | 0x00010000, None)
        # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION prevents a pipe
        # squatter from impersonating the connecting user's primary token.
    except pywintypes.error as exc:
        if exc.winerror == 2:  # ERROR_FILE_NOT_FOUND: no broker serves this pipe
            raise FileNotFoundError('Windows broker pipe not found') from None
        raise OSError('Windows broker pipe busy or unavailable') from None
    try:
        if broker_sid is None:
            return PipeConnection(handle, verify_peer(handle, server=True))
        # Another account cannot open the broker process. A pipe that a program of this
        # user created while the broker was stopped is owned by this user: refuse it.
        if pipe_owner(handle) != broker_sid:
            raise PermissionError('the broker pipe does not belong to the broker account')
        return PipeConnection(handle)
    except BaseException:
        handle.Close()
        raise


def new_pipe(name, *, first=False, access=PIPE_CLIENT_ACCESS, client=None):
    """An instance of the pipe ``name``; ``access`` is what the other account gets: ``client``, else the desktop
    user of a broker in its own account."""
    return win32pipe.CreateNamedPipe(
        name, win32pipe.PIPE_ACCESS_DUPLEX | win32con.FILE_FLAG_OVERLAPPED
        | (0x00080000 if first else 0),
        win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8,
        18, 65540, 65540, 1000, pipe_attributes(client or client_sid(), access))


def capture_pipe(path):
    """The broker's authenticator-capture pipe: the RPC pipe name plus ``-capture``.

    It is a separate endpoint, so a captured key never enters the agent RPC.
    """
    name = pipe_name(path)
    if name.endswith(CAPTURE_SUFFIX):
        raise ValueError('the broker RPC pipe name must not end with ' + CAPTURE_SUFFIX)
    return Path(pipe_name(name + CAPTURE_SUFFIX, capture=True))


def accept_connections(name, pending, on_connection, stop=None, *, access=PIPE_CLIENT_ACCESS, client=None):
    """Accept verified clients on ``pending`` until ``stop``; then close the open instance.

    ``pending`` is the first instance (created with ``first=True`` by the
    caller). ``on_connection`` receives each same-user/session connection and
    owns it; a failure there closes it. A pipe with another account (``client``,
    or the desktop user of a broker in its own account) takes each client that
    the pipe's access list let in (that account and this one); ``connection.peer``
    is then None. Each new instance gets the same ``access`` and ``client``.
    """
    other = client or client_sid()
    try:
        while stop is None or not stop.is_set():
            event = win32event.CreateEvent(None, True, False, None)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            connected = False
            try:
                try:
                    status = win32pipe.ConnectNamedPipe(pending, overlapped)
                    connected = status in {0, 535}
                except pywintypes.error as exc:
                    if exc.winerror == 232:
                        # ERROR_NO_DATA: a client connected and closed before
                        # this accept. Replace the dead instance and go on.
                        fresh = new_pipe(name, access=access, client=client)
                        pending.Close()
                        pending = fresh
                        connected = True  # Nothing is pending to cancel.
                        continue
                    if exc.winerror != 535:  # ERROR_PIPE_CONNECTED: raced accept
                        raise
                    connected = True
                while not connected:
                    if stop is not None and stop.is_set():
                        break
                    if win32event.WaitForSingleObject(event, 200) == win32event.WAIT_OBJECT_0:
                        win32file.GetOverlappedResult(pending, overlapped, False)
                        connected = True
                if not connected:
                    break
                connection = PipeConnection(pending)
                # Create the next instance before releasing this one, so the
                # pipe's name cannot be taken between client connections.
                pending = new_pipe(name, access=access, client=client)
                try:
                    if other is None:
                        connection.peer = verify_peer(connection.handle, server=False)
                    on_connection(connection)
                except Exception:
                    connection.close()
            finally:
                if not connected:
                    win32file.CancelIo(pending)
                    try:
                        win32file.GetOverlappedResult(pending, overlapped, True)
                    except pywintypes.error:
                        pass
                event.Close()
    finally:
        pending.Close()


def serve(path, broker, stop=None):
    from .broker import _serve_connection, MAX_RPC_WORKERS, CONNECTION_TIMEOUT
    name = pipe_name(path)
    # Always retain an instance to pin the namespace. FIRST_PIPE_INSTANCE
    # refuses an already-running or pre-created endpoint at startup.
    pending = new_pipe(name, first=True)
    slots = threading.BoundedSemaphore(MAX_RPC_WORKERS)
    workers, lock = set(), threading.Lock()

    def run(connection):
        try:
            _serve_connection(connection, broker)
        finally:
            with lock:
                workers.discard(threading.current_thread())
            slots.release()

    def dispatch(connection):
        if not slots.acquire(blocking=False):
            connection.close()
            return
        worker = threading.Thread(target=run, args=(connection,), daemon=True)
        with lock:
            workers.add(worker)
        try:
            worker.start()
        except BaseException:
            with lock:
                workers.discard(worker)
            slots.release()
            raise

    try:
        try:
            # Restored card-save results go out only when the endpoint is ready.
            broker.resume_notifications()
            # A Windows service reports itself running only now (windows_service).
            from .runtime import service_started
            service_started()
        except BaseException:
            pending.Close()
            raise
        accept_connections(name, pending, dispatch, stop)
    finally:
        broker.extension.close()
        broker.unlock_notifications.close()
        broker.card_save_notifications.close()
        broker.write_notifications.close()
        broker.pairing_notifications.close()
        with lock:
            active = list(workers)
        deadline = time.monotonic() + CONNECTION_TIMEOUT + 0.2
        for worker in active:
            worker.join(max(0, deadline - time.monotonic()))
