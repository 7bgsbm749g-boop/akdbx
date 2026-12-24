"""Bounded, one-shot unlock webhooks. No vault data crosses this boundary."""
from __future__ import annotations

import json
import hashlib
import os
import re
import stat
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


MAX_SUBSCRIPTIONS = 64
_MISSING = object()
DELIVERY_TIMEOUT = 4
MAX_ATTEMPTS = 3
MAX_DELIVERY_INPUT = 16 * 1024
MAX_STATE_FILE = 512 * 1024  # the largest state file a load accepts


def _quick_key(record):
    """One security key setup's identity, or None for a damaged record (never merged away)."""
    if not isinstance(record, dict):
        return None
    key = tuple(record.get(name) for name in ('rp_id', 'vault', 'credential'))
    return key if all(isinstance(part, str) for part in key) else None


def capabilities() -> dict:
    # unlock_notifications_blocked_event: a subscription made with
    # blocked_events: true also gets akdbx.unlock-blocked when the unlock
    # link is blocked, and stays subscribed for the later akdbx.unlocked
    # event (0.25.0+). Other subscriptions get only akdbx.unlocked.
    return {"unlock_notifications_supported": True, "unlock_notifications_protocol": 1,
            "unlock_notifications_until_unlock": True, "unlock_notifications_blocked_event": True}


def validate_webhook_url(value: object) -> str:
    try:
        if not isinstance(value, str) or not value or len(value) > 4096:
            raise ValueError
        if any(ord(c) <= 32 or ord(c) >= 127 for c in value):
            raise ValueError
        parts = urlsplit(value)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.fragment or parts.port == 0):
            raise ValueError
        return value
    except ValueError:
        raise ValueError("webhook must be an HTTPS URL without credentials or fragment") from None


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post_event(url: str, payload: dict) -> None:
    # urllib's timeout limits socket inactivity, not DNS or the total time to
    # receive headers. Isolate one attempt so even those operations can be
    # killed and reaped at the absolute deadline. No URL/token enters argv,
    # the environment, an exception receipt, or a child output stream.
    try:
        data = json.dumps({'url': url, 'payload': payload}).encode('utf-8')
        if len(data) > MAX_DELIVERY_INPUT:
            raise ValueError
        subprocess.run([sys.executable, '-I', str(Path(__file__).resolve())],
                       input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=DELIVERY_TIMEOUT, check=True)
    except Exception:
        raise OSError('notification delivery failed') from None


def _post_event(url: str, payload: dict) -> None:
    # Do not forward a private webhook token through redirects or env proxies.
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    request = Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                      headers={"Content-Type": "application/json",
                               "User-Agent": "akdbx-unlock-notifier/1"})
    with opener.open(request, timeout=DELIVERY_TIMEOUT) as response:
        if not 200 <= response.status < 300:
            raise OSError("notification delivery failed")
        # The response body is irrelevant and may contain untrusted data.


@dataclass
class Subscription:
    url: str = field(repr=False)
    expires_at: float | None
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    state: str = "subscribed"
    attempts: int = 0
    subject: str | None = None
    result: str | None = None
    # Opt-in (0.25.0+): also send akdbx.unlock-blocked before the unlock.
    blocked_events: bool = False
    url_hash: bytes = field(init=False, repr=False)

    def __post_init__(self):
        self.url_hash = hashlib.sha256(self.url.encode()).digest()


@dataclass
class Notice:
    """One extra event for a subscription that keeps waiting.

    A notice never changes its subscription's state: after it, the same
    subscription still delivers its final event. Notices live in memory only;
    the block itself is saved, and a broker that restores a saved block sends
    the notice again to waiting subscriptions that asked for it.
    """
    key: str
    item: Subscription = field(repr=False)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    state: str = "pending"
    attempts: int = 0


def _absent(path) -> bool:
    """Linux and macOS: True only when the file is known not to exist.

    Any other lookup error (for example a folder without search permission)
    returns False, so the checked load decides and refuses.
    """
    if os.name == 'nt':
        return False
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


class UnlockNotifications:
    _label = 'unlock'
    def __init__(self, *, sender=post_event, clock=time.monotonic, state_path=None, blocked_path=None,
                 offer_path=None, quick_path=None):
        self._sender = sender
        self._clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._items: dict[str, Subscription] = {}
        self._notices: list[Notice] = []
        self._worker: threading.Thread | None = None
        self._state_path = Path(state_path) if state_path is not None else None
        # Linux only: a separate, persistent file for the unlock-link block.
        # Without it the block sits next to the notification state.
        self._blocked_file = Path(blocked_path) if blocked_path is not None else None
        # Windows default broker only: its choice about the security key setup, in one file for every
        # logon session (the notification state's name changes with the session). Else beside the setups.
        self._offer_file = Path(offer_path) if offer_path is not None else None
        # Windows default broker only: its security key setups, in one file for the same reason (0.69.0).
        self._quick_file = Path(quick_path) if quick_path is not None else None
        self._restore()

    def _directory(self, path=None):
        from .runtime import prepare_private_runtime_directory
        path = self._state_path if path is None else path
        if not path.is_absolute() or path.name in {'', '.', '..'}:
            raise ValueError('invalid notification state path')
        if path == self._blocked_file or path == self._quick_path() or path == self._offer_path():
            # A persistent state folder (for example ~/.local/state) may not
            # exist yet: make each missing folder private (mode 0700).
            for folder in reversed(path.parent.parents):
                try:
                    os.mkdir(folder, 0o700)
                except FileExistsError:
                    pass
        return prepare_private_runtime_directory(path.parent)[1]

    def _windows_state(self, *, create):
        """Verify the private state folder; create it only to save a subscription.

        An existing folder is never re-permissioned. A broker without
        subscriptions leaves no folder or file behind.
        """
        from . import windows_security
        if not self._state_path.is_absolute() or self._state_path.name in {'', '.', '..'}:
            raise ValueError('invalid notification state path')
        if not create and not self._state_path.parent.exists():
            return None
        windows_security.ensure_private_directory(self._state_path.parent)
        return windows_security

    def _load(self, path=None):
        """Return the saved rows, or _MISSING when no state file exists."""
        path = self._state_path if path is None else path
        if os.name == 'nt':
            try:
                state = self._windows_state(create=False)
                raw = None if state is None else state.read_private_optional(path, limit=MAX_STATE_FILE)
            except ValueError:
                raise
            except Exception:
                raise ValueError('invalid notification state') from None
            return _MISSING if raw is None else json.loads(raw)
        directory = self._directory(path)
        try:
            try:
                fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=directory)
            except FileNotFoundError:
                return _MISSING
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_STATE_FILE):
                    raise ValueError('invalid notification state')
                return json.loads(os.read(fd, MAX_STATE_FILE + 1))
            finally:
                os.close(fd)
        finally:
            os.close(directory)

    def _restore(self):
        if self._state_path is None:
            return
        try:
            data = self._load()
            if data is _MISSING:
                return
            if not isinstance(data, list) or len(data) > MAX_SUBSCRIPTIONS:
                raise ValueError('invalid notification state')
            for row in data:
                key, event, attempts = row['id'], row['event_id'], row['attempts']
                if (not isinstance(key, str) or len(key) != 32 or any(c not in '0123456789abcdef' for c in key)
                        or not isinstance(event, str) or len(event) != 32 or any(c not in '0123456789abcdef' for c in event)
                        or type(attempts) is not int or not 0 <= attempts <= MAX_ATTEMPTS):
                    raise ValueError('invalid notification state')
                blocked_events = row.get('blocked_events', False)
                if type(blocked_events) is not bool:
                    raise ValueError('invalid notification state')
                # A row from before 0.25.0 has no field: it stays unlock-only.
                item = Subscription(validate_webhook_url(row['url']), None, event_id=event,
                                    attempts=attempts, blocked_events=blocked_events)
                self._restore_item(row, item)
                if attempts < MAX_ATTEMPTS:
                    self._items[key] = item
        except (KeyError, TypeError, json.JSONDecodeError):
            raise ValueError('invalid notification state') from None

    def _restore_item(self, row, item):
        """Unlock waits become ready only after this broker accepts the vault."""

    def _row(self, key, item):
        row = {'id': key, 'url': item.url, 'event_id': item.event_id, 'attempts': item.attempts}
        if item.blocked_events:
            row['blocked_events'] = True
        return row

    def _payload(self, key, item):
        return {"event": "akdbx.unlocked", "locked": False,
                "subscription_id": key, "event_id": item.event_id}

    def _persist(self):
        if self._state_path is None or self._stop.is_set():
            return
        # Only waiting subscriptions need durable storage. Never persist vault
        # contents, unlock tokens or credentials. Callback URLs stay mode 0600.
        rows = [self._row(key, item)
                for key, item in self._items.items() if item.expires_at is None and
                item.state in {'subscribed', 'pending', 'sending'}]
        # Windows writes nothing until a subscription is saved; Linux keeps
        # its earlier behaviour and always writes the (maybe empty) list.
        self._write(self._state_path, rows, create=bool(rows) or os.name != 'nt')

    def _write(self, path, data, *, create=True):
        """Replace one private state file. Without ``create``, a missing file stays missing."""
        if os.name == 'nt':
            # The callback URLs stay in a file that only this user and SYSTEM
            # can open. A failure keeps the previous complete state file.
            try:
                if not create and not path.exists():
                    return  # Nothing was ever saved: write nothing.
                self._windows_state(create=True).replace_private(path, json.dumps(data).encode())
            except OSError:
                raise
            except Exception:
                raise OSError('notification state could not be saved') from None
            return
        directory = self._directory(path)
        name = '.unlock-notifications-' + uuid.uuid4().hex
        try:
            if not create:
                try:
                    os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    return  # Nothing was ever saved: write nothing.
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(json.dumps(data).encode())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            try:
                os.unlink(name, dir_fd=directory)
            except FileNotFoundError:
                pass
            os.close(directory)

    def _blocked_path(self):
        if self._blocked_file is not None:
            return self._blocked_file
        return self._state_path.with_name(self._state_path.name + '.unlock-blocked')

    def load_unlock_blocked(self) -> bool:
        """Return the saved unlock-link block (0.25.0+); False without saved state.

        By default the flag sits next to the notification state; the Linux
        broker keeps it in a persistent state folder instead (``blocked_path``).
        The same private file checks apply on Linux and Windows. It holds no
        token or URL. Raise ValueError for an untrusted or malformed file.
        """
        if self._state_path is None and self._blocked_file is None:
            return False
        path = self._blocked_path()
        if _absent(path):
            # Nothing saved: no folder to trust yet (as the SMS sources). A
            # folder that fails the checks only keeps a later block in memory.
            return False
        try:
            data = self._load(path)
        except (TypeError, json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError('invalid unlock block state') from None
        if data is _MISSING:
            return False
        if not isinstance(data, dict) or set(data) != {'blocked'} or type(data['blocked']) is not bool:
            raise ValueError('invalid unlock block state')
        return data['blocked']

    def unlock_block_folder_problem(self) -> RuntimeError | None:
        """Linux: why a block could not be saved (the folder check), or None."""
        if os.name == 'nt' or (self._state_path is None and self._blocked_file is None):
            return None
        try:
            os.close(self._directory(self._blocked_path()))
        except RuntimeError as exc:
            return exc
        except OSError as exc:
            return RuntimeError(f'the folder could not be opened ({exc.strerror})')
        return None

    def save_unlock_blocked(self, blocked: bool) -> None:
        """Save or clear the unlock-link block so a restart keeps it."""
        if self._state_path is None and self._blocked_file is None:
            return
        path = self._blocked_path()
        if not blocked and _absent(path):
            return  # Never saved (a block held in memory): nothing to clear.
        with self._lock:
            self._write(path, {'blocked': bool(blocked)}, create=bool(blocked))

    def _quick_path(self):
        if self._quick_file is not None:
            return self._quick_file
        return self._beside_block()

    def _beside_block(self):
        """The setups file beside the unlock-link block (the default before 0.69.0 on every system)."""
        if self._state_path is None and self._blocked_file is None:
            return None
        blocked = self._blocked_path()
        name = blocked.name
        # Beside the block: quick-unlock-<socket> for unlock-blocked-<socket>, as the SMS sources file.
        name = (name.replace('unlock-blocked-', 'quick-unlock-', 1) if name.startswith('unlock-blocked-')
                else name.replace('.unlock-blocked', '') + '.quick-unlock')
        return blocked.with_name(name)

    def _approvals_path(self):
        """The fill budget state (fill_approvals), beside the quick-unlock setups."""
        quick = self._quick_path()
        if quick is None:
            return None
        name = quick.name
        return quick.with_name(name.replace('quick-unlock', 'fill-approvals', 1) if 'quick-unlock' in name
                               else name + '.fill-approvals')

    def fill_approvals_available(self) -> bool:
        return self._approvals_path() is not None and self.unlock_block_folder_problem() is None

    def load_fill_approvals(self):
        """The saved fill budget state; None without a file. ValueError for an untrusted or malformed file."""
        path = self._approvals_path()
        if path is None:
            return None
        data = self._load_quick(path)
        if data is _MISSING:
            return None
        if not isinstance(data, dict):
            raise ValueError('invalid fill approval state')
        return data

    def save_fill_approvals(self, data: dict) -> None:
        path = self._approvals_path()
        if path is None:
            raise OSError('fill approvals need a private state folder')
        if len(json.dumps(data).encode()) > MAX_STATE_FILE:
            raise OSError('the fill approval state does not fit in one file')
        with self._lock:
            try:
                self._write(path, data, create=True)
            except RuntimeError:
                raise OSError('the fill approval state folder cannot be trusted') from None

    def quick_unlock_available(self) -> bool:
        # A folder that cannot hold the block cannot hold the setups either.
        return self._quick_path() is not None and self.unlock_block_folder_problem() is None

    def load_quick_unlock(self) -> list:
        """The saved security-key quick unlock records (``quick_unlock``); [] without any.

        Same private file checks as the block. Raise ValueError for an untrusted or malformed file.
        """
        path = self._quick_path()
        if path is None:
            return []
        records = self._quick_records(path)
        # Before 0.69.0 the Windows default broker kept its setups beside the block, in one file per
        # logon session: every one of them still counts, so a setup of any session keeps working.
        mine = {_quick_key(record) for record in records}
        for legacy in self._legacy_quick():
            for record in self._quick_records(legacy):
                key = _quick_key(record)
                if key is None or key not in mine:
                    mine.add(key)
                    records.append(record)
        return records

    def _quick_records(self, path) -> list:
        data = self._load_quick(path)
        if data is _MISSING:
            return []
        if not isinstance(data, dict) or not isinstance(data.get('records'), list):
            raise ValueError('invalid quick unlock state')
        return list(data['records'])

    def _load_quick(self, path):
        if _absent(path):
            return _MISSING
        try:
            return self._load(path)
        except (TypeError, RuntimeError, json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError('invalid quick unlock state') from None

    def save_quick_unlock(self, records: list) -> None:
        path = self._quick_path()
        if path is None:
            raise OSError('quick unlock needs a private state folder')
        with self._lock:
            # Every save follows a load that merged the old files (load_quick_unlock), so their setups
            # are in ``records`` now, less any that the user removed: they move to the new file.
            try:
                old = [(legacy, self._quick_records(legacy)) for legacy in self._legacy_quick()]
                parts = [records] + [[] for _ in old]
                if old and len(json.dumps({'records': records}).encode()) > MAX_STATE_FILE:
                    # Too large for one file (a setup holds the key file): each old file keeps its own
                    # setups, so every file stays readable (crossfire A6).
                    mine = self._quick_records(path)
                    parts[0] = []
                    for record in records:
                        owner = 0 if record in mine else next(
                            (n for n, (_, kept) in enumerate(old, 1) if record in kept), 0)
                        parts[owner].append(record)
            except ValueError:
                raise OSError('the saved security key setups could not be read') from None
            if len(json.dumps({'records': parts[0]}).encode()) > MAX_STATE_FILE:
                raise OSError('the security key setups do not fit in one file')
            try:
                self._write(path, {'records': parts[0]}, create=True)
                for (legacy, before), after in zip(old, parts[1:]):
                    if after:
                        if after != before:
                            self._write(legacy, {'records': after}, create=False)
                        continue
                    try:
                        legacy.unlink()
                    except FileNotFoundError:
                        pass
                    except OSError:
                        # A setup the user removed must not come back from the old file (crossfire A7);
                        # when it cannot be emptied either, the save fails and says so.
                        if any(record not in records for record in before):
                            self._write(legacy, {'records': []}, create=False)
            except RuntimeError:
                raise OSError('the quick unlock state folder cannot be trusted') from None

    def _legacy_quick(self) -> list:
        """The setups files of the Windows default broker before 0.69.0: one per logon session."""
        mine = self._beside_block() if self._quick_file is not None else None
        if mine is None or mine == self._quick_file:
            return []
        # The default pipe is akdbx-<user SID>-<session ID>: the same name with any session ID.
        stem, dot, rest = mine.name.partition('.')
        prefix = re.fullmatch(r'(.+)-[0-9]+', stem)
        if prefix is None:
            return [mine]
        # Windows names ignore case, and the CLI takes the default pipe name in any case (crossfire A8).
        name = re.compile(re.escape(prefix.group(1)) + '-[0-9]+' + re.escape(dot + rest), re.IGNORECASE)
        try:
            return sorted(path for path in mine.parent.iterdir() if name.fullmatch(path.name))
        except OSError:
            return [mine]

    def _offer_path(self):
        if self._offer_file is not None:
            return self._offer_file
        quick = self._beside_block()
        if quick is None:
            return None
        # Beside the setups: quick-unlock-offer-<socket>, or <state file>.quick-unlock-offer.
        name = quick.name
        return quick.with_name(name.replace('quick-unlock-', 'quick-unlock-offer-', 1)
                               if name.startswith('quick-unlock-') else name + '-offer')

    def load_key_setup_hidden(self) -> bool:
        """True when the user hid the security key setup on the "Vault unlocked" page; False without a file.

        Same private file checks as the block. Raise ValueError for an untrusted or malformed file.
        """
        path = self._offer_path()
        if path is None or _absent(path):
            return False
        try:
            data = self._load(path)
        except (TypeError, RuntimeError, json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError('invalid security key offer state') from None
        if data is _MISSING:
            return False
        if not isinstance(data, dict) or set(data) != {'hidden'} or type(data['hidden']) is not bool:
            raise ValueError('invalid security key offer state')
        return data['hidden']

    def save_key_setup_hidden(self, hidden: bool) -> None:
        """Save the user's choice; raise OSError when it cannot be saved."""
        path = self._offer_path()
        if path is None:
            raise OSError('the security key offer needs a private state folder')
        with self._lock:
            try:
                self._write(path, {'hidden': bool(hidden)}, create=True)
            except RuntimeError:
                raise OSError('the quick unlock state folder cannot be trusted') from None

    def _prune(self):
        now = self._clock()
        for key, item in list(self._items.items()):
            if item.expires_at is not None and item.expires_at <= now and item.state != "sending":
                del self._items[key]

    @staticmethod
    def _receipt(key, item):
        return {"ok": True, "subscription_id": key, "state": item.state,
                "attempts": item.attempts}

    def subscribe(self, request: dict, *, unlocked: bool, subject=None, result=None) -> dict:
        if type(request.get("notification_protocol")) is not int or request["notification_protocol"] != 1:
            return {"ok": False, "error": "unlock notification protocol 1 required"}
        try:
            url = validate_webhook_url(request.get("webhook_url"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        ttl = request.get("ttl", 0)
        if type(ttl) is not int or not (ttl == 0 or 60 <= ttl <= 3600):
            return {"ok": False, "error": "subscription TTL must be 0 (until unlock/cancel) or 60–3600 seconds"}
        blocked_events = request.get("blocked_events", False)
        if type(blocked_events) is not bool or blocked_events and subject is not None:
            return {"ok": False, "error": "blocked_events must be true or false on an unlock subscription"}
        with self._lock:
            self._prune()
            if self._stop.is_set():
                return {"ok": False, "error": f"{self._label} notifications stopped"}
            # A retry after a lost receipt reuses the existing subscription.
            url_hash = hashlib.sha256(url.encode()).digest()
            for key, item in self._items.items():
                if item.url_hash == url_hash and item.subject == subject:
                    if blocked_events and not item.blocked_events and item.state == "subscribed":
                        # A retry from a newer consumer opts in; it never opts out.
                        item.blocked_events = True
                        try:
                            self._persist()
                        except OSError:
                            item.blocked_events = False
                            return {"ok": False, "error": "notification could not be saved; subscription not changed"}
                    remaining = None if item.expires_at is None else max(0, int(item.expires_at - self._clock()))
                    return {**self._receipt(key, item), "expires_in": remaining}
            if len(self._items) >= MAX_SUBSCRIPTIONS:
                terminal = next((key for key, item in self._items.items()
                                 if item.state in {'delivered', 'failed', 'cancelled', 'expired'}), None)
                if terminal is None:
                    return {"ok": False, "error": f"{self._label} subscription limit reached"}
                del self._items[terminal]
            key = uuid.uuid4().hex
            item = Subscription(url, self._clock() + ttl if ttl else None,
                                state="pending" if unlocked else "subscribed",
                                subject=subject, result=result, blocked_events=blocked_events)
            self._items[key] = item
            try:
                self._persist()
            except OSError:
                del self._items[key]
                return {"ok": False, "error": "notification could not be saved; subscription not registered"}
            self._start_worker()
            return {**self._receipt(key, item), "expires_in": ttl or None}

    def publish(self, *, subject=None, result=None) -> None:
        with self._lock:
            self._prune()
            for item in self._items.values():
                if item.state == "subscribed" and item.subject == subject:
                    item.state = "pending"
                    item.result = result
            try:
                self._persist()
            except (OSError, RuntimeError, ValueError):
                # A notification failure must never undo an accepted vault save.
                for item in self._items.values():
                    if item.state == 'pending':
                        item.state, item.url = 'failed', ''
            self._start_worker()

    @staticmethod
    def _blocked_payload(notice):
        # The subscription stays subscribed and later sends akdbx.unlocked.
        return {"event": "akdbx.unlock-blocked", "locked": True, "unlock_blocked": True,
                "subscription_id": notice.key, "event_id": notice.event_id,
                "subscription_state": "subscribed"}

    def publish_blocked(self) -> None:
        """Alert waiting unlock subscriptions that asked for blocked events.

        Only subscriptions still waiting for unlock and made with
        ``blocked_events: true`` get the notice: an older consumer may treat
        any event as the unlock and remove its one-shot trigger. A newer
        block replaces a notice that was not sent yet.
        """
        with self._lock:
            self._prune()
            if self._stop.is_set():
                return
            waiting = {key: item for key, item in self._items.items()
                       if item.state == "subscribed" and item.subject is None and item.blocked_events}
            self._notices = [n for n in self._notices
                             if n.state == "sending" or n.state == "pending" and n.key not in waiting]
            self._notices.extend(Notice(key, item) for key, item in waiting.items())
            self._start_worker()

    def _next_notice(self):
        """Called under _lock: the next notice that can still be sent."""
        for notice in self._notices:
            if notice.state != "pending":
                continue
            # A pending unlock waits behind its own earlier blocked notice.
            if self._items.get(notice.key) is notice.item and notice.item.state in {"subscribed", "pending"}:
                return notice
            notice.state = "cancelled"
        return None

    def _deliver_notice(self, notice):
        for attempt in range(MAX_ATTEMPTS):
            with self._lock:
                if (self._stop.is_set() or self._items.get(notice.key) is not notice.item
                        or notice.item.state not in {"subscribed", "pending"} or not notice.item.url):
                    notice.state = "cancelled"
                    return
                notice.attempts += 1
                url = notice.item.url
                payload = self._blocked_payload(notice)
            try:
                self._sender(url, payload)
            except Exception:
                # Never log the callback URL, its token, or exception text.
                if attempt + 1 < MAX_ATTEMPTS and not self._stop.wait(1 << attempt):
                    continue
                with self._lock:
                    notice.state = "failed"
                return
            with self._lock:
                notice.state = "delivered"
            return

    def status(self, key: object, *, cancel=False) -> dict:
        with self._lock:
            self._prune()
            item = self._items.get(key) if isinstance(key, str) else None
            if item is None:
                return {"ok": False, "error": f"unknown or expired {self._label} subscription"}
            if cancel and item.state in {"subscribed", "pending", "sending"}:
                item.state = "cancelled"
                item.url = ""
                self._persist()
            return self._receipt(key, item)

    def _start_worker(self):
        # Called under _lock. At most one sender, and no idle listener process.
        if self._worker is not None or not (any(i.state == "pending" for i in self._items.values())
                                            or any(n.state == "pending" for n in self._notices)):
            return
        try:
            self._worker = threading.Thread(target=self._deliver, name="akdbx-unlock-events", daemon=True)
            self._worker.start()
        except Exception:
            self._worker = None
            for item in self._items.values():
                if item.state == "pending":
                    item.state, item.url = "failed", ""
            for notice in self._notices:
                if notice.state == "pending":
                    notice.state = "failed"

    def _deliver(self):
        while not self._stop.is_set():
            with self._lock:
                self._prune()
                # Notices first: they report an older event than any unlock.
                self._notices = [n for n in self._notices if n.state in {"pending", "sending"}]
                notice = self._next_notice()
                if notice is not None:
                    notice.state = "sending"
                else:
                    next_item = next(((k, i) for k, i in self._items.items() if i.state == "pending"), None)
                    if next_item is None:
                        self._worker = None
                        return
                    key, item = next_item
                    item.state = "sending"
            if notice is not None:
                self._deliver_notice(notice)
                continue
            for attempt in range(item.attempts, MAX_ATTEMPTS):
                with self._lock:
                    if item.state == "cancelled" or self._stop.is_set():
                        break
                    if item.expires_at is not None and item.expires_at <= self._clock():
                        item.state, item.url = "expired", ""
                        break
                    item.attempts += 1
                    try:
                        self._persist()
                    except OSError:
                        item.state, item.url = "failed", ""
                        break
                    url = item.url
                try:
                    self._sender(url, self._payload(key, item))
                except Exception:
                    # Never log the callback URL, its token, or exception text.
                    if attempt + 1 < MAX_ATTEMPTS and not self._stop.wait(1 << attempt):
                        continue
                    with self._lock:
                        if item.state != "cancelled":
                            item.state, item.url = "failed", ""
                        self._persist()
                    break
                else:
                    with self._lock:
                        if item.state != "cancelled":
                            item.state, item.url = "delivered", ""
                        self._persist()
                    break
        with self._lock:
            self._worker = None

    def close(self):
        with self._lock:
            self._persist()
            self._stop.set()
            for item in self._items.values():
                if item.state in {"subscribed", "pending", "sending"}:
                    item.state, item.url = "cancelled", ""
            for notice in self._notices:
                if notice.state == "pending":
                    notice.state = "cancelled"
            worker = self._worker
        if worker is not None:
            worker.join(timeout=DELIVERY_TIMEOUT + 0.5)


if __name__ == '__main__':
    # Private one-attempt helper. Standalone execution avoids importing the
    # broker (or inheriting its decrypted vault via fork-only execution).
    try:
        raw = sys.stdin.buffer.read(MAX_DELIVERY_INPUT + 1)
        if len(raw) > MAX_DELIVERY_INPUT:
            raise ValueError
        value = json.loads(raw)
        _post_event(validate_webhook_url(value['url']), value['payload'])
    except Exception:
        sys.exit(1)
