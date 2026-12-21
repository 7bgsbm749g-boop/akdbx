"""Keep the open vault and the paired browsers across a restart of a broker in its own account (Linux, systemd).

A restart of the broker (a release, ``systemctl restart``) used to lock the vault and forget every paired
browser extension. A broker in its own account (``akdbx isolate``) now gives its session to the next broker
of the same unit through systemd's file descriptor store:

* At SIGTERM the broker stops taking connections, closes its socket and waits for the requests it took.
  Then, under the locks of ``Broker.lock``, it takes the open vault's unlock keys (the master password and
  the key material) and the paired extension keys, and locks. It writes them to a memfd and gives that to
  systemd (``FDSTORE=1``). Only PID 1 and the broker account can get the descriptor.
* The next broker of the unit gets it at start (``LISTEN_FDS``), removes it from the store at once
  (``FDSTOREREMOVE=1`` and a barrier, so a crash after that cannot replay it), and opens the vault again
  with those keys only when every check below passes. Otherwise it starts locked, as before.

Only a broker in its own account does this: the unit and the install belong to root, so a program of the
desktop user can neither read the store nor become the next broker. A broker of the desktop user's own
account never offers or takes a session. ``systemctl stop``, a reboot and a failed unit drop the store.

Every lock still ends the session:

* a lock before the hand-off leaves nothing to give; any lock request after it (an ``akdbx lock``, the
  idle timer, a lock event) takes the session back out of the store before the old broker exits;
* the new broker restores nothing when its lock watch is not ready within ``WINDOW`` seconds of the
  hand-off, when the computer slept since (the boot clock moved away from the monotonic clock), when any
  login session of the desktop user is locked, when a lock request came first, when the idle time ran out,
  or when the vault file or the key file differs from the one the old broker had open;
* the idle timer goes on from where it was: a restart never gives the vault more time.

One gap remains: a screen lock and unlock that both happen between the old broker's exit and the new
broker's lock watch (usually about a second, at most ``WINDOW``) are not seen. isolate names the store
(``MARKER``) only under systemd 246 or later (``BARRIER=1``); with an older one a restart locks.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

NAME = 'akdbx-handoff'
# Set by the isolate unit: a unit with a descriptor store, also under a systemd that sets no $FDSTORE.
MARKER = 'AKDBX_RESTART_HANDOFF'
# A relay check at a restart with a hand-off waits this long per request; it otherwise keeps the saved values.
RELAY_TIMEOUT = 2.5
# ...and the whole check ends after this many seconds.
RELAY_DEADLINE = 4.0
VERSION = 1
# From the old broker's capture to the new broker's ready lock watch.
WINDOW = 10.0
# A suspend moves CLOCK_BOOTTIME away from CLOCK_MONOTONIC; this bounds the reading jitter.
SLEEP_TOLERANCE = 0.5
MAX_PAYLOAD = 3 * 1024 * 1024
BARRIER_TIMEOUT = 5.0
WATCH_STATES = {'listening', 'signals-only'}
_DIGEST = re.compile(r'[0-9a-f]{64}')
_SESSION = re.compile(r"\('[^']*', (?:uint32 )?(\d+), '[^']*', '[^']*', (?:objectpath )?'([^']+)'\)")


def _boottime():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _sleep_offset():
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)


def _boot_id():
    try:
        with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as stream:
            return stream.read().strip()
    except OSError:
        return None


def _b64(data):
    return base64.b64encode(data).decode('ascii')


class Notifier:
    """The unit's notification socket (``NOTIFY_SOCKET``)."""

    def __init__(self, address):
        self.address = '\0' + address[1:] if address.startswith('@') else address

    def send(self, text, fds=()):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as stream:
            stream.connect(self.address)
            socket.send_fds(stream, [text.encode('ascii')], list(fds))

    def barrier(self, timeout=BARRIER_TIMEOUT):
        """Return once systemd has read every message sent before this one (sd_notify_barrier)."""
        read, write = os.pipe2(os.O_CLOEXEC)
        try:
            try:
                self.send('BARRIER=1', [write])
            finally:
                os.close(write)
            import select
            if not select.select([read], [], [], timeout)[0]:
                raise TimeoutError('systemd did not confirm the barrier')
        finally:
            os.close(read)

    def store(self, data):
        fd = os.memfd_create(NAME, os.MFD_CLOEXEC)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            self.send(f'FDSTORE=1\nFDNAME={NAME}', [fd])
        finally:
            os.close(fd)

    def remove(self):
        self.send(f'FDSTOREREMOVE=1\nFDNAME={NAME}')


def enabled(environ=None):
    """Whether this broker gives and takes sessions: Linux, its own account, a unit with an fd store."""
    environ = os.environ if environ is None else environ
    from .runtime import client_uid, serves_another_user
    if not sys.platform.startswith('linux') or not serves_another_user() or client_uid() == os.geteuid():
        return False
    try:
        store = int(environ.get('FDSTORE', '0')) > 0 or environ.get(MARKER) == '1'
    except ValueError:
        return False
    return store and bool(environ.get('NOTIFY_SOCKET'))


def pending(environ=None):
    """Whether systemd passed this broker a hand-off (read nothing yet)."""
    environ = os.environ if environ is None else environ
    return enabled(environ) and _ours(environ) and NAME in environ.get('LISTEN_FDNAMES', '').split(':')


def _ours(environ):
    """Whether the LISTEN_* variables name this process."""
    if environ.get('LISTEN_PID') != str(os.getpid()):
        return False
    expected = environ.get('LISTEN_PIDFDID')
    if expected:
        try:
            pidfd = os.pidfd_open(os.getpid())
        except (AttributeError, OSError):
            return False
        try:
            return str(os.fstat(pidfd).st_ino) == expected
        finally:
            os.close(pidfd)
    return True


def _read_fd(fd):
    chunks, size = [], 0
    while size <= MAX_PAYLOAD:
        chunk = os.pread(fd, 65536, size)
        if not chunk:
            return bytearray(b''.join(chunks))
        chunks.append(chunk)
        size += len(chunk)
    raise ValueError('hand-off too large')


def take(environ=None, *, first_fd=3):
    """At start: (notifier or None, the stored session or None).

    Removes the stored session from systemd before it returns (one use), and removes the variables that
    name the store, so that no child process inherits them.
    """
    environ = os.environ if environ is None else environ
    active = enabled(environ)
    address = environ.get('NOTIFY_SOCKET')
    notifier = Notifier(address) if address else None
    payload = None
    received = False
    if _ours(environ):
        try:
            count = int(environ.get('LISTEN_FDS', '0'))
        except ValueError:
            count = 0
        names = environ.get('LISTEN_FDNAMES', '').split(':')
        for index in range(max(0, min(count, 64))):
            fd = first_fd + index
            try:
                if index < len(names) and names[index] == NAME:
                    received = True
                    try:
                        data = _read_fd(fd)
                    except (OSError, ValueError):
                        data = None
                    if payload is None and active:
                        payload = data
                    elif data is not None:
                        data[:] = bytes(len(data))
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
    for name in ('LISTEN_PID', 'LISTEN_PIDFDID', 'LISTEN_FDS', 'LISTEN_FDNAMES', 'NOTIFY_SOCKET', 'FDSTORE', MARKER):
        environ.pop(name, None)
    if received and notifier is not None:
        try:
            notifier.remove()
            notifier.barrier()
        except OSError:
            # Unconfirmed removal: a crash could replay it, so take nothing.
            if payload is not None:
                payload[:] = bytes(len(payload))
            payload = None
    return (notifier if active else None), payload


def capture(broker, database, keyfile, client_uid):
    """Lock and return (the session to give, the lock count it belongs to), or None.

    None: locked, idle time over, or nothing to keep. The count is read in the critical section that takes
    the vault: every later lock request changes it.
    """
    generation = []

    def take_session(vault, remaining):
        store = getattr(vault, '_akdbx_store', None)
        expected = getattr(store, 'expected', None)
        if remaining <= 0 or store is None or not expected or getattr(store, 'recovery_required', False):
            return None
        holder = getattr(vault, 'keyfile', None)
        material = holder.getvalue() if holder is not None else None
        password = getattr(vault, 'password', None)
        if password is None and material is None:
            return None
        digest = getattr(store, 'keyfile_digest', None)
        generation.append(broker.lock_count)
        return {'v': VERSION, 'boot_id': _boot_id(), 'captured': _boottime(), 'sleep_offset': _sleep_offset(),
                'remaining': remaining, 'client_uid': client_uid, 'vault': str(database),
                'keyfile': None if keyfile is None else str(keyfile),
                'keyfile_digest': digest.hex() if digest else None, 'snapshot': expected[-1].hex(),
                'password': password, 'material': _b64(material) if material is not None else None,
                'approved': [d.hex() for d in broker.extension.approved]}
    session = broker.lock(capture=take_session)
    if session is None:
        return None
    return bytearray(json.dumps(session, separators=(',', ':')).encode('utf-8')), generation[0]


def give(broker, notifier, data, generation):
    """Give the session to systemd; take it back when a lock request came after ``generation``.

    The caller checks the lock count again just before it exits (``withdraw``).
    """
    try:
        try:
            notifier.store(data)
        finally:
            data[:] = bytes(len(data))
    except OSError:
        return False
    try:
        notifier.barrier()
    except OSError:
        # systemd may hold the descriptor already: ask it to drop it.
        withdraw(notifier)
        return False
    if broker.lock_count != generation:
        withdraw(notifier)
        return False
    return True


def withdraw(notifier):
    try:
        notifier.remove()
        notifier.barrier()
    except OSError:
        pass


def _session_locked(client_uid, runner=subprocess.run):
    """True when a login session of this user is locked, or when logind cannot say."""
    def call(path, interface, method, *args):
        result = runner(['/usr/bin/gdbus', 'call', '--system', '--dest', 'org.freedesktop.login1',
                         '--object-path', path, '--method', f'{interface}.{method}', *args],
                        capture_output=True, timeout=3, env={**os.environ, 'LC_ALL': 'C'})
        if result.returncode != 0:
            raise OSError('logind call failed')
        return result.stdout.decode('utf-8', 'replace') if isinstance(result.stdout, bytes) else result.stdout
    try:
        listing = call('/org/freedesktop/login1', 'org.freedesktop.login1.Manager', 'ListSessions')
        # GVariant text names the types of the first tuple only: "uint32 1000" there, "994" in the next ones.
        sessions = _SESSION.findall(listing)
        if len(sessions) != listing.count("('"):
            raise ValueError('logind listing not understood')
        for uid, path in sessions:
            if int(uid) != client_uid:
                continue
            value = call(path, 'org.freedesktop.DBus.Properties', 'Get', 'org.freedesktop.login1.Session',
                         'LockedHint')
            if '<false>' not in value:
                return True
        return False
    except (OSError, subprocess.SubprocessError, ValueError):
        return True


def _parse(data):
    session = json.loads(bytes(data).decode('utf-8'))
    if not isinstance(session, dict) or session.get('v') != VERSION:
        raise ValueError('unknown hand-off')
    numbers = ('captured', 'sleep_offset', 'remaining')
    if any(type(session.get(name)) not in (int, float) for name in numbers) or type(session.get('client_uid')) is not int:
        raise ValueError('invalid hand-off')
    if not isinstance(session.get('vault'), str) or not _DIGEST.fullmatch(str(session.get('snapshot'))):
        raise ValueError('invalid hand-off')
    if session.get('password') is not None and not isinstance(session['password'], str):
        raise ValueError('invalid hand-off')
    approved = session.get('approved')
    if not isinstance(approved, list) or not all(isinstance(d, str) and _DIGEST.fullmatch(d) for d in approved):
        raise ValueError('invalid hand-off')
    return session


def _refusal(broker, session, database, keyfile, client_uid, *, window=True):
    """Why the session must not come back now, or None.

    ``window``: also refuse a hand-off older than WINDOW (until this broker's lock watch is ready).
    """
    if session['boot_id'] is None or session['boot_id'] != _boot_id():
        return 'the computer restarted'
    if session['client_uid'] != client_uid or session['vault'] != str(database) or \
            session['keyfile'] != (None if keyfile is None else str(keyfile)):
        return 'the broker serves another user, vault or key file'
    elapsed = _boottime() - session['captured']
    if elapsed < 0 or (window and elapsed > WINDOW):
        return 'the restart took too long'
    if abs(_sleep_offset() - session['sleep_offset']) > SLEEP_TOLERANCE:
        return 'the computer slept'
    if session['remaining'] - elapsed <= 0:
        return 'the idle time ran out'
    if broker.lock_count:
        return 'a lock came first'
    if broker.unlock_blocked:
        return 'the unlock link is blocked'
    return None


def restore(broker, data, database, keyfile, opener, *, client_uid, runner=subprocess.run, sleep=time.sleep,
            log=None):
    """Open the vault again with the given session when every check passes. Return True when it did."""
    log = log or (lambda text: print(text, file=sys.stderr, flush=True))
    broker.restoring = True
    try:
        try:
            session = _parse(data)
        except (ValueError, UnicodeDecodeError):
            log('akdbx: the restart hand-off was not valid; the vault stays locked')
            return False
        finally:
            data[:] = bytes(len(data))
        # Lock events count only once this broker's own lock watch is ready.
        deadline = time.monotonic() + max(0.0, WINDOW - (_boottime() - session['captured']))
        while not (broker.lock_events and all(state in WATCH_STATES for state in broker.lock_events.values())):
            if time.monotonic() >= deadline or broker.lock_count:
                log('akdbx: no lock watch was ready after the restart; the vault stays locked')
                return False
            sleep(0.05)
        watch_delay = _boottime() - session['captured']
        reason = _refusal(broker, session, database, keyfile, client_uid)
        if reason is None and _session_locked(client_uid, runner):
            reason = 'a login session of the user is locked'
        if reason is not None:
            log(f'akdbx: {reason}; the vault stays locked after the restart')
            return False
        try:
            material = base64.b64decode(session['material'], validate=True) if session.get('material') else None
        except (binascii.Error, ValueError, TypeError):
            log('akdbx: the restart hand-off was not valid; the vault stays locked')
            return False
        try:
            if material is not None:
                from .unlock_keys import UnlockKeys
                vault = opener(database, session['password'], keyfile, keys=UnlockKeys(material=material))
            else:
                vault = opener(database, session['password'], keyfile)
        except Exception:
            log('akdbx: the vault did not open with the keys of the last broker; the vault stays locked')
            return False
        finally:
            session['password'] = session['material'] = material = None
        store = getattr(vault, '_akdbx_store', None)
        expected = getattr(store, 'expected', None)
        digest = getattr(store, 'keyfile_digest', None)
        if not expected or expected[-1].hex() != session['snapshot'] or \
                (digest.hex() if digest else None) != session['keyfile_digest'] or \
                getattr(store, 'recovery_required', False):
            log('akdbx: the vault or key file changed during the restart; the vault stays locked')
            return False
        # The key derivation takes time: check the clocks again. The lock watch runs now and counts every
        # lock, so the window no longer applies.
        reason = _refusal(broker, session, database, keyfile, client_uid, window=False)
        if reason is not None:
            log(f'akdbx: {reason}; the vault stays locked after the restart')
            return False
        if not broker.restore(vault, [bytes.fromhex(d) for d in session['approved']], expected_locks=0,
                              remaining=lambda: session['remaining'] - (_boottime() - session['captured'])):
            log('akdbx: a lock or a blocked unlock link came first; the vault stays locked after the restart')
            return False
        log(f'akdbx: restart capture to lock watch: {watch_delay * 1000:.0f} ms')
        log('akdbx: the vault and the paired browsers were kept across the broker restart')
        return True
    except Exception:
        log('akdbx: the restart hand-off failed; the vault stays locked')
        return False
    finally:
        broker.restoring = False


def start_restore(broker, data, database, keyfile, opener, *, client_uid):
    """Restore in the background, so the broker serves (locked) while its lock watch starts.

    Until it ends, status shows ``restoring``: a locked status then is not final.
    """
    broker.restoring = True
    thread = threading.Thread(target=restore, args=(broker, data, database, keyfile, opener),
                              kwargs={'client_uid': client_uid}, daemon=True, name='akdbx-restart-handoff')
    thread.start()
    return thread
