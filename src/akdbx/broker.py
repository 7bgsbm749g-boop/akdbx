from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import select
import socket
import stat
import sys
import time
import threading
import unicodedata
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from typing import Callable, Protocol

from .native_fields import ACCESSIBILITY_ERROR, AccessibilityRequired, NativeFields, NativePin, DELIVERY as NATIVE_DELIVERY
from .target import (TargetPins, TargetError, WaylandWindowError, DeliveryError, DELIVERY, PageFocusError, FOCUS_REFUSAL_PROTOCOL,
                     Refusal, capabilities as target_capabilities, failure as target_failure, focus_failure,
                     refusal as target_refusal)
from .writes import (BLANK_ENTRY_PROTOCOL, WriteManager, WriteError, generated_capabilities, page_lifetime_capabilities, sso_capabilities, passwordless_capabilities, passwordless_identity,
                     additional_origins, additional_urls, additional_urls_capabilities, allowed_origins,
                     cross_site_url_capabilities, ANDROID_APP_SCHEME, allowed_apps, app_approval_capabilities,
                     entry_organize_capabilities, entry_edit_capabilities,
                     secret_save_capabilities)
from .merge import MergeError, create_manager as create_merge_manager
from .persistence import SaveError
from .versions import active_entries
from .totp import (MIN_VALIDITY, TotpError, capabilities as totp_capabilities,
                   configured as totp_configured, read_configuration, code_at, https_origin)
from .browser_password import BrowserPasswords, PasswordPin, DELIVERY as PASSWORD_DELIVERY, endpoint as browser_endpoint
from .vault_lock import VaultSession
from . import browser_slots, processor_list, reasons
from .page_shape import capabilities as page_shape_capabilities
from .browser_slots import BrowserSlots, SlotError
from .password_frames import PROTOCOL as PASSWORD_FRAME_PROTOCOL, POLICY as PASSWORD_FRAME_POLICY
from . import __version__
from .notifications import UnlockNotifications, capabilities as notification_capabilities
from .card_notifications import CardSaveNotifications, capabilities as card_notification_capabilities
from .write_notifications import WriteNotifications, capabilities as write_notification_capabilities
from .pairing_notifications import PairingNotifications, capabilities as pairing_notification_capabilities, is_device
from .sms_notifications import SmsNotifications, capabilities as sms_notification_capabilities
from .protocol import ProtocolError, receive_message, receive_message_with_fds, send_message
from .cards import CardManager, card_edit_capabilities, is_card
from .browser_card import BrowserCards
from .browser_identity import BrowserIdentities
from .extension_route import (ExtensionHub, ExtensionError, ExtensionPin, RoutedTargets,
                              DELIVERY as EXTENSION_DELIVERY)
from .android_route import (AndroidTargets, AndroidPin, AndroidError, AndroidMismatch, ORIGIN_MISMATCH,
                            GOOGLE_SIGN_IN_ORIGIN, GMAIL_ONLY)
from .identities import COMMANDS as IDENTITY_COMMANDS, IdentityManager, capabilities as identity_capabilities, is_identity
from .secrets_capture import SecretCaptures, captured_fields, is_secret_record
from . import sms as sms_module
from .browser_code import BrowserCodes
from .totp_capture import TotpCaptures, pending as totp_pending, read_pending
from .passkeys import PasskeyManager, configured as passkey_configured, pending as passkey_pending
from .passkey_window import PasskeyWindow
from .ssh_keys import SshKeys, capabilities as ssh_key_capabilities
from .ssh_agent import capabilities as ssh_agent_capabilities
from . import devtools_handoff, fill_approvals, fill_log, lock_watch
from .runtime import (
    acquire_lifecycle_lock,
    anchored_socket_path,
    listener_mode,
    peer_allowed,
    peer_uid,
    prepare_private_runtime_directory,
    remove_stale_socket,
    serves_another_user,
    unlink_socket_if_same,
)


CONNECTION_TIMEOUT = 1.0
MAX_RPC_WORKERS = 16
FILL_START_TIMEOUT = 4.0
MAX_CREDENTIAL_CHARACTERS = 64 * 1024
MAX_CREDENTIAL_BYTES = 64 * 1024
MAX_METADATA_BYTES = 4 * 1024
MAX_SEARCH_RESPONSE = 48 * 1024
MAX_OUTSTANDING_HANDLES = 1024
# Failed master-password attempts allowed per unlock link, in total. The
# failure that reaches it blocks the link; only new-unlock-link replaces it.
UNLOCK_LINK_MAX_FAILURES = 3
UNLOCK_LINK_PROTOCOL = 1
CONNECTION_ERROR = {"ok": False, "error": "request failed"}
# Pins bound to exact DOM, Android or native controls; only these may receive a password.

FIELD_PINS = (PasswordPin, ExtensionPin, AndroidPin, NativePin)


class EntryLike(Protocol):
    uuid: object
    title: str | None
    username: str | None
    password: str | None
    url: str | None
    path: list[str]


class VaultLike(Protocol):
    entries: list[EntryLike]


class Typer(Protocol):
    def capture(self, pid: int, window: int) -> object: ...
    def deliver(self, identity: object, steps: list[str | None], ready: Callable[[], bool], *, guard: Callable[[], bool] | None = None) -> None: ...


@dataclass
class Handle:
    entry: EntryLike
    expires_at: float


class Broker:
    """Transforms vault entries into secret-free responses and performs local fills."""

    def __init__(
        self,
        vault: VaultLike | None,
        typer: Typer,
        *,
        handle_ttl: float = 300,
        lock_timeout: int = 3600,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        card_browser_profile: Path | None = None,
        notification_state_path=None,
        unlock_block_path=None,
        key_offer_path=None,
        quick_unlock_path=None,
        password_browser_profile=None,
        secret_sinks_path=None,
        default_fill_route=None,
        browser_profile_root=None,
        sms_sources_path=None,
        android_devices_path=None,
    ) -> None:
        self.session = VaultSession(lock_timeout, unlocked=vault is not None)
        self.lock_events = {}
        # Lock requests that this broker took (restart_handoff): one after a session was given or taken cancels it.
        self.lock_count = 0
        # A restart hand-off that is opening the vault in the background (restart_handoff). Status reads it
        # before "locked": the restore opens the vault before it clears this, so no reply is locked and final
        # while a restore can still open the vault.
        self.restoring = False
        # macOS, a broker in its own account: the desktop user's lock watches that are attached (lock_watch).
        self.lock_watches = 0
        self.vault = vault
        self.typer = typer
        self.targets = TargetPins(typer, clock)
        self.native = NativeFields(clock=clock)
        # A root of agent desktop slots replaces the single profiles: each
        # pin request then names its slot, for password, card and identity.
        if browser_profile_root is not None and (password_browser_profile is not None or card_browser_profile is not None):
            raise ValueError('use either a browser profile root or single browser profiles, not both')
        self.browser_slots = BrowserSlots(browser_profile_root) if browser_profile_root is not None else None
        self.targets.slots = self.browser_slots  # pin-target --browser-slot: that slot's Chrome and X display.
        self.passwords = BrowserPasswords(password_browser_profile, clock=clock, slots=self.browser_slots)
        self.handle_ttl = handle_ttl
        self.clock = clock
        self.wall_clock = wall_clock
        # Every secret delivery, in memory only (fill_log.py); _resolve notes each entry a fill uses.
        self.fill_log = fill_log.FillLog(wall_clock)
        self._fill_note = threading.local()
        self._key = secrets.token_bytes(32)
        self._handles: dict[str, Handle] = {}
        self._state_lock = threading.Lock()
        self._keyboard_lock = threading.Lock()
        self._vault_lock = threading.RLock()
        self.writes = WriteManager(self)
        self.cards = CardManager(self)
        # The extension route sits next to CDP; the operator picks the default.
        # A Windows broker in its own account has no CDP route yet: its pins go to the extension.
        self.extension = ExtensionHub(self, default_route=default_fill_route)
        from .mobile import Mobile
        self.mobile = Mobile(self)
        self.android = AndroidTargets(android_devices_path, clock=clock)
        self.card_targets = RoutedTargets(BrowserCards(card_browser_profile, clock=clock, slots=self.browser_slots),
                                          self.extension, 'card', native=self.native, android=self.android)
        self.card_targets.approved = self.approved_processors
        self.identity_targets = RoutedTargets(
            BrowserIdentities(password_browser_profile or card_browser_profile, clock=clock, slots=self.browser_slots),
            self.extension, 'identity', native=self.native, android=self.android)
        self.identity_targets.approved = self.approved_processors
        self.identities = IdentityManager(self)
        # Phone verification texts: durable sources, codes in memory only.
        self.sms = sms_module.SmsInbox(sms_sources_path, clock=clock, wall_clock=wall_clock)
        # Code pins take the CDP route or a paired fill extension (0.13.0+), as cards do.
        self.code_targets = RoutedTargets(BrowserCodes(password_browser_profile or card_browser_profile, clock=clock,
                                                       slots=self.browser_slots), self.extension, 'code')
        self.merges = create_merge_manager(self)
        self.secrets = SecretCaptures(self, secret_sinks_path)
        self.totp_captures = TotpCaptures(self)
        # Passkeys and security-key sign-in through the paired extension (WebAuthn), in KeePassXC's format.
        self.passkeys = PasskeyManager(self)
        # The same passkeys, approved by the person in the extension's passkey window (no agent pin).
        self.passkey_window = PasskeyWindow(self)
        # SSH keys in the vault; the agent endpoint is set when serve starts one.
        self.ssh = SshKeys(self)
        self.ssh_agent_endpoint = None
        self.unlock_url: str | None = None
        # The private page's UnlockState, when this broker serves one.
        self.unlock_link = None
        # The akdbx relay client, when the private pages are reached through it.
        self.relay = None
        self.unlock_notifications = UnlockNotifications(state_path=notification_state_path,
                                                        blocked_path=unlock_block_path,
                                                        offer_path=key_offer_path,
                                                        quick_path=quick_unlock_path)
        # The fill budget, and the passkey approvals above it (fill_approvals.py).
        self.fill_approvals = fill_approvals.FillApprovals(self, self.unlock_notifications, clock=wall_clock)
        self.card_save_notifications = CardSaveNotifications(
            expire_handler=self._expire_card_save, clock=clock,
            state_path=(Path(str(notification_state_path) + '.card-saves')
                        if notification_state_path is not None else None))
        # Every private save page (0.53.0): one result event per write handle.
        self.write_notifications = WriteNotifications(
            expire_handler=self._expire_write, clock=clock,
            state_path=(Path(str(notification_state_path) + '.writes')
                        if notification_state_path is not None else None))
        self.pairing_notifications = PairingNotifications(
            clock=clock, state_path=(Path(str(notification_state_path) + '.pairings')
                                     if notification_state_path is not None else None))
        self.sms_notifications = SmsNotifications(
            clock=clock, state_path=(Path(str(notification_state_path) + '.sms')
                                     if notification_state_path is not None else None))
        self.sms.on_text = self.sms_notifications.publish_text
        self.sms.on_any_text = self.sms_notifications.publish_any

    def _expire_card_save(self, handle):
        self._expire_page(handle, self.card_save_notifications)

    def _expire_write(self, handle):
        self._expire_page(handle, self.write_notifications)

    def _expire_page(self, handle, notifications):
        """A save page's one deadline event: report its result, or expired."""
        with self._vault_lock:
            op = self.writes.operations.get(handle)
            state = op.state if op is not None and op.state != 'pending' else 'expired'
            notifications.publish_save(handle, state)

    @property
    def recovery_required(self):
        return bool(getattr(getattr(self.vault, '_akdbx_store', None), 'recovery_required', False))

    def use_vault(self, operation, *args, activity=True):
        """Admit credential use through the extension or SSH agent while the vault is usable."""
        def run():
            with self._vault_lock:
                if self.recovery_required:
                    return {"ok": False, "error": "save outcome uncertain; restart and unlock"}
                return operation(*args)
        return self.session.run(run, self._locked_response, activity=activity)

    @property
    def locked(self) -> bool:
        with self._state_lock:
            return self.vault is None

    @property
    def unlock_blocked(self) -> bool:
        """True after the current unlock link used all its failed attempts."""
        link = self.unlock_link
        return bool(link is not None and link.blocked)

    def resume_notifications(self) -> None:
        """Send restored notices; call only after the RPC endpoint listens.

        A blocked notice queued before a restart was lost with it: the waiting
        subscriptions that asked for it get it again.
        """
        self.card_save_notifications.resume()
        self.write_notifications.resume()
        if self.unlock_blocked:
            self.unlock_notifications.publish_blocked()

    def unlock_fields(self) -> dict:
        """What a locked response may say about unlocking: never a blocked link."""
        if self.unlock_blocked:
            return {"unlock_blocked": True}
        return {"unlock_url": self.unlock_url} if self.unlock_url else {}

    def _blocked_status(self) -> dict:
        """Status of a blocked link: no URL, but its non-secret origin.

        The CLI checks the origin against its configuration before it asks
        for a new link, so a wrong origin leaves the broker blocked.
        """
        origin = getattr(self.unlock_link, "origin", None)
        return {"unlock_blocked": True, **({"unlock_origin": origin} if isinstance(origin, str) else {}),
                # The block holds only until this broker stops.
                **({"unlock_block_saved": False} if getattr(self.unlock_link, "block_saved", True) is False else {})}

    def _new_unlock_link(self, request: dict) -> dict:
        # The broker cannot verify the user. The agent must first ask the user
        # whether the failed attempts were theirs and whether they want a link.
        if set(request) != {"action", "user_confirmed"} or request["user_confirmed"] is not True:
            return {"ok": False, "error": "new unlock link needs user_confirmed: true after the user "
                                          "confirms; no link created"}
        link = self.unlock_link
        if link is None:
            return {"ok": False, "error": "this broker has no private unlock page; no link created"}
        try:
            url = link.new_link()
        except OSError:
            # Fail closed: the link stays blocked until the clear is saved.
            return {"ok": False, "error": "the unlock block could not be cleared in its private saved state; "
                                          "the link stays blocked; no link created; check the broker's state "
                                          "folder, then ask again", "unlock_blocked": True}
        if url is None:
            return {"ok": False, "error": "the current unlock link is not blocked; no link created"}
        return {"ok": True, "unlock_url": url, "locked": self.locked}

    def unlock(self, vault: VaultLike) -> bool:
        with self._state_lock:
            if self.vault is not None:
                return False
            self.vault = vault
            self.session.opened()
            self.unlock_notifications.publish()
        self.extension.refresh()
        return True

    def approved_processors(self):
        """The user's approved card processor origins (the vault list); none while locked."""
        with self._state_lock:
            vault = self.vault
        return processor_list.vault_origins(vault)

    def restore(self, vault, approved, *, expected_locks, remaining):
        """Open the session that the last broker of this unit gave (restart_handoff), with its idle time left.

        ``remaining()`` gives the idle seconds left; it is read here, under the unlock lock, because an unlock
        attempt of the private page can hold that lock for a key derivation. Refused when the vault is open,
        the unlock link is blocked, the idle time is over, or a lock request came after ``expected_locks``.
        """
        link = self.unlock_link
        with (link.unlock_lock if link is not None else nullcontext()):
            with self._state_lock:
                left = remaining()
                if self.vault is not None or self.lock_count != expected_locks or left <= 0 or self.unlock_blocked:
                    return False
                self.vault = vault
                self.session.opened(left)
                self.extension.restore_approved(approved)
                self.unlock_notifications.publish()
        # A browser that attached before the restore was not paired then: wake the waits for it now.
        self.extension.announce(approved)
        self.extension.refresh()
        return True

    def lock(self, *, only_if_due=False, capture=None):
        """Drain admitted work before dropping the vault and its transient credentials.

        ``capture(vault, seconds_left)`` (restart_handoff) runs in the same critical section, just before the
        vault is dropped; the lock returns its result. Such a lock is not a lock request of its own.
        """
        link = self.unlock_link
        with (link.unlock_lock if link is not None else nullcontext()):
            with self.session.condition:
                if only_if_due and (not self.session.due() or self.session.active_work):
                    return None
                if capture is None:
                    self.lock_count += 1
                if self.session.deadline is None:
                    return None
                self.session.closing = True
                self.session.condition.notify_all()
                self.session.condition.wait_for(lambda: self.session.active == 0)
            captured = None
            try:
                with self._vault_lock:
                    # Read the rotated token from the most recent successful unlock.
                    with (link.lock if link is not None else nullcontext()):
                        with self._state_lock:
                            if capture is not None and self.vault is not None:
                                captured = capture(self.vault, self.session.deadline - time.monotonic())
                            self.vault = None
                            self._handles.clear()
                            if link is not None:
                                self.unlock_url = link.url if link.public_base else None
                    if link is not None:
                        # A security key setup belongs to the unlock that made its page (0.69.0).
                        link.quick.end_setups()
                        link.quick.end_challenges()
                    self.writes.invalidate_revision()
                    self.writes.keep_receipts()
                    self.targets.pins.clear()
                    self.native.close()
                    self.passwords.clear()
                    self.android.clear()
                    self.card_targets.close()
                    self.identity_targets.close()
                    self.code_targets.close()
                    self.extension.clear_targets()
                    self.mobile.revoke_pairings(all_devices=True)
                    self.ssh.clear()
                    self.passkey_window.clear()
                    with self.sms.condition:
                        self.sms.messages.clear()
                        self.sms.setups.clear()
            finally:
                with self.session.condition:
                    self.session.deadline = None
                    self.session.closing = False
                    self.session.condition.notify_all()
            self.extension.refresh()
            return captured

    def _locked_response(self):
        if not self.locked:
            return {"ok": False, "error": "vault busy at lock boundary; retry after the current operation"}
        return {"ok": False, "error": "vault locked", **self.unlock_fields()}

    def _new_handle(self, entry: EntryLike) -> str:
        nonce = secrets.token_bytes(16)
        tag = hmac.new(self._key, nonce + str(entry.uuid).encode(), hashlib.sha256).digest()[:16]
        handle = (nonce + tag).hex()
        now = self.clock()
        with self._state_lock:
            self._prune_expired_handles(now)
            # dicts retain insertion order, so this evicts the oldest issued
            # live authorization rather than allowing retained state to grow.
            while len(self._handles) >= MAX_OUTSTANDING_HANDLES:
                self._handles.pop(next(iter(self._handles)))
            self._handles[handle] = Handle(entry, now + self.handle_ttl)
        return handle

    def _prune_expired_handles(self, now: float) -> None:
        """Remove expired handles while the caller holds ``_state_lock``."""
        for handle, item in list(self._handles.items()):
            if item.expires_at <= now:
                self._handles.pop(handle, None)

    def _resolve(self, handle: object) -> EntryLike:
        if not isinstance(handle, str):
            raise ValueError("invalid handle")
        now = self.clock()
        with self._state_lock:
            self._prune_expired_handles(now)
            item = self._handles.pop(handle, None)  # one use, successful or not
        if item is None:
            raise ValueError("unknown or expired handle; search again")
        self.note_fill(entry=item.entry)
        return item.entry

    def _peek(self, handle):
        """The entry of a live handle without using it up (the fill budget checks it first), or None."""
        if not isinstance(handle, str):
            return None
        with self._state_lock:
            item = self._handles.get(handle)
            return item.entry if item is not None and item.expires_at > self.clock() else None

    def note_fill(self, *, entry=None, **values):
        """Tell the fill log about the fill that this thread runs (fill_log.FillLog.record)."""
        note = getattr(self._fill_note, 'value', None)
        if note is not None:
            if entry is not None:
                note.setdefault('entries', []).append(entry)
            note.update(values)

    @staticmethod
    def _validate_credential_text(*values: str) -> None:
        """Bound preflight and reject text a keyboard backend may interpret as controls."""
        for value in values:
            if not isinstance(value, str):
                raise ValueError("invalid credential text")
            # Bound both the Unicode scan and the eventual keyboard operation.
            # The byte cap also catches compact character counts with unusually
            # large UTF-8 representations.
            if (
                len(value) > MAX_CREDENTIAL_CHARACTERS
                or len(value.encode("utf-8")) > MAX_CREDENTIAL_BYTES
            ):
                raise ValueError("credential text exceeds delivery budget")
            if any(unicodedata.category(character) == "Cc" for character in value):
                raise ValueError("unsafe credential text")

    def dispatch(self, request: dict, *, delivery_ready=None) -> dict:
        if devtools_handoff.FIELD in request or devtools_handoff.HANDLE_FIELD in request:
            # Only _serve_connection takes these fields, with a passed or lent socket, and removes them.
            return dict(CONNECTION_ERROR)
        action = request.get("action")
        if action in fill_log.COMMANDS:
            return self.fill_log.dispatch(request)
        if not fill_log.logged(request):
            return self._dispatch_request(request, delivery_ready=delivery_ready)
        # A fill: the log gets one line if a secret was, or may have been, delivered.
        session = self.fill_log.begin(request)
        request = {key: value for key, value in request.items() if key != 'fill_session'}
        self._fill_note.value = note = {}
        response = hold = None
        try:
            # Above the fill budget the fill is refused before its handle or pin is used up.
            hold, response = self.fill_approvals.hold(action, self._peek(request.get('handle')))
            if response is None:
                response = self._dispatch_request(request, delivery_ready=delivery_ready)
        finally:
            self.fill_approvals.settle(hold, fill_log.delivered(response))
            self._fill_note.value = None
            self.fill_log.record(action, request, response, note, session)
        return response

    def _dispatch_request(self, request: dict, *, delivery_ready=None) -> dict:
        action = request.get("action")
        refused = devtools_handoff.refusal(action)
        if refused is not None:
            return refused
        if action == 'subscribe-card-save':
            with self._vault_lock:
                handle = request.get('write_handle')
                op = self.writes.get(handle)
                if op is None or op.kind != 'card':
                    return dict(ok=False, error='unknown or expired card write')
                state = self.writes.status(handle)['state']
                return self.card_save_notifications.subscribe_save(request, state=state, expires=op.expires)
        if action in {'card-save-subscription-status', 'unsubscribe-card-save'}:
            return self.card_save_notifications.status(
                request.get('subscription_id'), cancel=action == 'unsubscribe-card-save')
        if action == 'subscribe-write':
            with self._vault_lock:
                handle = request.get('write_handle')
                op = self.writes.get(handle)
                # A generated password has no page to wait for.
                if op is None or not op.private_page:
                    return dict(ok=False, error='unknown or expired private write')
                # One more lookup: the page can expire between the two.
                status = self.writes.status(handle)
                if not status.get('ok'):
                    return dict(ok=False, error='unknown or expired private write')
                return self.write_notifications.subscribe_save(request, state=status['state'], expires=op.expires)
        if action in {'write-subscription-status', 'unsubscribe-write'}:
            return self.write_notifications.status(
                request.get('subscription_id'), cancel=action == 'unsubscribe-write')
        if action in {'android-pair', 'android-unpair', 'android-pairing-status', 'android-remote-pair', 'android-remote'}:
            return self.mobile.control(request)
        if action in fill_approvals.CONTROL:
            return self.fill_approvals.control(request)
        if action == 'subscribe-pairing':
            if is_device(request.get('code')):
                return self.mobile.subscribe_paired(request)
            return self.extension.subscribe_paired(request)
        if action in {'pairing-subscription-status', 'unsubscribe-pairing'}:
            return self.pairing_notifications.status(
                request.get('subscription_id'), cancel=action == 'unsubscribe-pairing')
        if action == "new-unlock-link":
            return self._new_unlock_link(request)
        if action == "subscribe-unlock":
            # Share unlock's lock so registration cannot miss a racing unlock
            # or a racing block: a block either reaches this subscription as
            # an event or is reported in this receipt.
            with self._state_lock:
                receipt = self.unlock_notifications.subscribe(request, unlocked=self.vault is not None)
                if receipt.get("ok") and self.vault is None and self.unlock_blocked:
                    receipt["unlock_blocked"] = True
                return receipt
        if action in {"unlock-subscription-status", "unsubscribe-unlock"}:
            return self.unlock_notifications.status(
                request.get("subscription_id"), cancel=action == "unsubscribe-unlock",
            )
        if action == 'lock':
            if set(request) != {'action'}:
                return {'ok': False, 'error': 'invalid lock request'}
            self.lock()
            return {'ok': True, 'locked': True}
        if action in {'ping', 'relay-status', 'list-password-frames', 'capture-page-shape', 'android-devices',
                      'android-inspect', 'merge-status', 'codename'}:
            return self._dispatch_operation(request, delivery_ready)
        if action in {'sms-wait', 'passkey-result'}:
            connected = delivery_ready or (lambda: True)
            delivery_ready = lambda: not self.session.closing and connected()
        return self.session.run(lambda: self._dispatch_operation(request, delivery_ready),
                                self._locked_response, activity=action not in {
                                    'write-status', 'sms-wait', 'sms-subscription-status', 'passkey-result', 'ssh-list'})

    def _name_status(self):
        # A broker that serves its private pages names itself on them (broker_name).
        if not isinstance(getattr(self.writes, 'public_base', None), str):
            return {}
        from . import broker_name
        return {'broker_name': broker_name.status()}

    def _dispatch_operation(self, request, delivery_ready):
        action = request.get('action')
        if action in {'merge', 'admit', 'merge-status'}:
            if not self._vault_lock.acquire(blocking=False):
                return {'ok': False, 'error': 'vault busy; merge not started; check merge-status before retry'}
            try:
                if action == 'merge-status':
                    return self.merges.status(request.get('operation_id'))
                return self._dispatch(request, delivery_ready=delivery_ready)
            except (MergeError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'merge operation failed'}
            finally:
                self._vault_lock.release()
        if (action in {'fill', 'fill-generated', 'fill-totp', 'fill-card', 'fill-identity', 'capture-secret', 'capture-totp', 'fill-sms-code'}
                or action == 'sms-add-source' and 'target' in request) and delivery_ready is None and 'start_deadline' not in request:
            request = {**request, 'start_deadline': self.clock() + FILL_START_TIMEOUT}
        # Search and write operations observe a consistent vault/revision.
        if action in {"pin-target", "fill", "fill-totp", "setup-totp", "search", "create-sso-entry", "create-passwordless-entry", "create-entry", "update-password", "generate-password", "generate-entry", "write-status", "cancel-write", "commit-password", "fill-generated", "add-url", "remove-url", "request-cross-site-url", "request-processor-approval", "request-processor-submission", "processor-list", "processor-key", "android-request-app-approval", "move-entry", "delete-entry", "edit-entry", "create-group", "save-secret", "capture-secret", "capture-totp", "commit-totp", "pin-passkey", "commit-passkey", "create-card", "update-card", "edit-card", "search-cards", "pin-card-target", "fill-card", "ssh-generate"} | IDENTITY_COMMANDS:
            with self._vault_lock:
                return self._dispatch(request, delivery_ready=delivery_ready)
        return self._dispatch(request, delivery_ready=delivery_ready)

    def _android_google_sign_in(self, request, internal_dispatch, delivery_ready):
        """Fill a Google entry into Google's account sign-in on an Android device, in one run."""
        allowed = {'action', 'android_protocol', 'device', 'handle', 'code', 'start_deadline'}
        try:
            if set(request) - allowed or request.get('android_protocol') != 1 or not isinstance(request.get('code', False), bool):
                raise TargetError()
            entry = self._resolve(request.get('handle'))
            start_deadline = request.get('start_deadline')
            if start_deadline is None and internal_dispatch:
                start_deadline = self.clock() + FILL_START_TIMEOUT
            if isinstance(start_deadline, bool) or not isinstance(start_deadline, (int, float)) or not math.isfinite(start_deadline):
                raise ValueError('autofill not started: invalid deadline')
        except TargetError:
            return target_failure()
        except ValueError as exc:
            return {'ok': False, 'error': str(exc)}
        try:
            remaining = min(start_deadline - self.clock(), FILL_START_TIMEOUT)
            if remaining <= 0 or not self._keyboard_lock.acquire(timeout=remaining):
                return {'ok': False, 'error': 'autofill not started: request expired'}
            try:
                if self.clock() >= start_deadline or not delivery_ready():
                    return {'ok': False, 'error': 'autofill not started: request expired'}
                if is_identity(entry) or is_card(entry) or passwordless_identity(entry) or is_secret_record(entry):
                    return {'ok': False, 'error': 'autofill not started: Google sign-in needs a login entry; no value sent',
                            'delivery': 'not-started'}
                if GOOGLE_SIGN_IN_ORIGIN not in allowed_origins(entry):
                    return {'ok': False, 'error': ORIGIN_MISMATCH, 'delivery': 'not-started'}
                username, password = entry.username or '', entry.password or ''
                self._validate_credential_text(username, password)
                if not username or not password:
                    return {'ok': False, 'error': 'autofill not started: the entry has no username or password; no value sent',
                            'delivery': 'not-started'}
                # A consumer Google account never moves its sign-in to another site;
                # any other domain can send it to a company page akdbx cannot read.
                if username.strip().lower().rsplit('@', 1)[-1] not in {'gmail.com', 'googlemail.com'}:
                    return {'ok': False, 'error': 'autofill not started: ' + GMAIL_ONLY, 'delivery': 'not-started'}
                values = {'email': username, 'password': password}
                code_source = None
                if request.get('code'):
                    configuration = read_configuration(entry)

                    def fresh_code():
                        # Asked for only when the code field is ready: wait out a nearly spent period.
                        now = self.wall_clock()
                        left = (int(now // configuration.period) + 1) * configuration.period - now
                        if left < MIN_VALIDITY:
                            time.sleep(left + 0.2)
                        return code_at(configuration, self.wall_clock())
                    code_source = fresh_code
                ready = lambda: self.clock() < start_deadline and delivery_ready()
                try:
                    return self.android.google_sign_in(request, values, ready, code_source)
                finally:
                    values = None
            finally:
                self._keyboard_lock.release()
        except AndroidError as exc:
            return {'ok': False, 'error': 'autofill not started: ' + exc.message, 'delivery': 'not-started'}
        except DeliveryError as exc:
            return target_failure(exc.started)
        except TotpError as exc:
            return {'ok': False, 'error': 'autofill not started: ' + str(exc)}
        except Exception:
            return {'ok': False, 'error': 'autofill failed'}

    def _dispatch(
        self,
        request: dict,
        *,
        delivery_ready: Callable[[], bool] | None = None,
    ) -> dict:
        """Handle capabilities and authorized vault, target, and write actions."""
        internal_dispatch = delivery_ready is None
        if delivery_ready is None:
            delivery_ready = lambda: True
        action = request.get("action")
        if action == 'codename':
            # `akdbx codename`: the broker's own account holds the file that its pages read, also when
            # the broker runs in an account of its own. Page text only; never a check.
            from . import broker_name
            op = request.get('op')
            if (set(request) - {'action', 'op', 'name'} or op not in {'show', 'set', 'clear'}
                    or ('name' in request) != (op == 'set')):
                return {'ok': False, 'error': 'invalid codename request', 'codename_protocol': 1}
            return {**broker_name.apply(op, request.get('name')), 'codename_protocol': 1}
        if action == "relay-status":
            # For `akdbx relay status`: the relay state and the origin of the
            # running private page, and never a private URL. The CLI's own
            # origin can differ from this broker's after `relay disable`, so
            # unlike ping this response has nothing that the CLI checks
            # against its configured origin.
            origin = getattr(self.unlock_link, "origin", None)
            return {"ok": True, "version": __version__,
                    **({"relay": self.relay.status()} if self.relay is not None else {}),
                    **({"active_origin": origin} if isinstance(origin, str) else {})}
        if action == "ping":
            return devtools_handoff.restrict({"ok": True, **({"restoring": True} if self.restoring else {}), "version": __version__, "lock_timeout_seconds": self.session.timeout, "lock_event_sources": self.lock_events.copy(), **self.extension.capabilities(), **self.card_targets.capabilities(), **self.identity_targets.capabilities(), **identity_capabilities(), **page_lifetime_capabilities(), **self.merges.capabilities(), **sso_capabilities(), **passwordless_capabilities(), **additional_urls_capabilities(), **cross_site_url_capabilities(), **processor_list.capabilities(), **reasons.capabilities(), **page_shape_capabilities(), **app_approval_capabilities(), **entry_organize_capabilities(), **entry_edit_capabilities(), **card_edit_capabilities(), **secret_save_capabilities(), **target_capabilities(), **self.native.capabilities(), **totp_capabilities(), **notification_capabilities(), **card_notification_capabilities(), **write_notification_capabilities(), **pairing_notification_capabilities(), **sms_notification_capabilities(), **self.secrets.capabilities(), **self.android.capabilities(), **self.totp_captures.capabilities(), **self.passkeys.capabilities(), **self.passkey_window.capabilities(), **self.sms.capabilities(), **self.code_targets.capabilities(), **ssh_key_capabilities(), **ssh_agent_capabilities(self.ssh_agent_endpoint), "browser_totp_protocol": 1, "password_fill_protocol": 1, "pin_focus_refusal_protocol": FOCUS_REFUSAL_PROTOCOL, "password_purpose_protocol": 1, "password_autocomplete_off_protocol": 1, "password_frame_protocol": PASSWORD_FRAME_PROTOCOL, "password_frame_policy": PASSWORD_FRAME_POLICY, "password_fill_delivery": PASSWORD_DELIVERY, "password_browser_configured": self.passwords.configured, "browser_slot_protocol": browser_slots.PROTOCOL, **devtools_handoff.capabilities(self), **fill_log.capabilities(), **fill_approvals.capabilities(), **browser_slots.status(self.browser_slots, browser_endpoint), **generated_capabilities(), "blank_entry_protocol": BLANK_ENTRY_PROTOCOL, "writes_available": self.writes.available(refresh_inputs=True), "recovery_required": self.recovery_required, "unlock_link_protocol": UNLOCK_LINK_PROTOCOL, "unlock_link_max_failures": UNLOCK_LINK_MAX_FAILURES, "locked": self.locked, **({"relay": self.relay.status()} if self.relay is not None else {}), **self._name_status(), **(self._blocked_status() if self.unlock_blocked else self.unlock_fields() if self.locked else {})})
        if action == 'capture-page-shape':
            # Read-only: the structure of one field for a test fixture; no vault access, value or pin.
            from . import page_shape
            try:
                return page_shape.capture(self.card_targets.cdp, request)
            except browser_slots.SlotError as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'page shape not captured: target unavailable, changed or unsupported'}
        if action == 'list-password-frames':
            # Read-only browser discovery: no vault access, credential or pin.
            try:
                route = request.get('route', self.extension.default_route)
                if route == 'extension':
                    browser_slots.refuse_extension(request)
                    return self.extension.frames({**request, 'route': 'extension'})
                if route != 'cdp':
                    raise TargetError()
                return self.passwords.frames({k: v for k, v in request.items() if k != 'route'})
            except SlotError as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'frame list unavailable: page missing, ambiguous, changed or unsupported'}
        if action in {'android-devices', 'android-inspect'}:
            # Read-only device discovery: no vault access, credential or pin.
            try:
                return (self.android.list_devices(request) if action == 'android-devices'
                        else self.android.inspect(request))
            except AndroidError as exc:
                return {'ok': False, 'error': exc.message}
            except Exception:
                return {'ok': False, 'error': 'Android device unavailable'}
        if self.locked:
            return {"ok": False, "error": "vault locked", **self.unlock_fields()}
        if self.recovery_required:
            return {"ok": False, "error": "save outcome uncertain; restart and unlock"}
        if action == 'pin-password-target':
            try:
                route = request.get('route', self.extension.default_route)
                if 'route' not in request and request.get('mode') == 'read' and 'frame_origin' in request:
                    route = 'cdp'  # The extension reads only in the top document.
                if route == 'extension':
                    browser_slots.refuse_extension(request)
                    pin = self.extension.pin_read if request.get('mode') == 'read' else self.extension.pin_password
                    return pin({**request, 'route': 'extension'})
                if route != 'cdp':
                    raise TargetError()
                return self.passwords.pin({k: v for k, v in request.items() if k != 'route'})
            except SlotError as exc:
                return {'ok': False, 'error': str(exc)}
            except Refusal as exc:
                return target_refusal(exc.reason)  # A check before any secret names its reason.
            except Exception:
                return target_failure()
        if action == 'android-pin':
            try:
                return self.android.pin(request)
            except AndroidError as exc:
                return {'ok': False, 'error': exc.message}
            except Exception:
                return target_failure()
        if action == 'android-google-sign-in':
            return self._android_google_sign_in(request, internal_dispatch, delivery_ready)
        if action in {'list-native-fields', 'pin-native-target'}:
            try:
                return self.native.discover(request) if action == 'list-native-fields' else self.native.pin(request)
            except AccessibilityRequired:
                return dict(ok=False, error=ACCESSIBILITY_ERROR, delivery='not-started')
            except Exception:
                return target_failure()
        if action == 'pin-target':
            try:
                return self.targets.pin(request)
            except WaylandWindowError:
                return dict(ok=False, delivery='not-started', error=(
                    'autofill not started: no verified active XWayland window on the broker display; '
                    'window pins need X-Resource 1.2 and _NET_ACTIVE_WINDOW. Native Wayland has no '
                    'window-directed keyboard input; use list-native-fields for supported native apps'))
            except SlotError as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return target_failure()
        if action in ('namecheap-page', 'namecheap-domains'):
            from . import namecheap
            return namecheap.dispatch(self, request, delivery_ready)
        if action == 'capture-secret':
            try:
                return self.secrets.capture(request, delivery_ready)
            except Exception:
                return {'ok': False, 'error': 'secret capture failed; vault update not confirmed'}
        if action == 'capture-totp':
            try:
                return self.totp_captures.capture(request, delivery_ready)
            except Exception:
                return {'ok': False, 'error': 'authenticator capture failed; vault update not confirmed'}
        if action == 'commit-totp':
            try:
                return self.totp_captures.commit(request)
            except Exception:
                return {'ok': False, 'error': 'authenticator save failed; vault update not confirmed'}
        if action == 'pin-passkey':
            try:
                browser_slots.refuse_extension(request)
                return self.passkeys.pin(request)
            except SlotError as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'passkey pin refused; nothing changed'}
        if action == 'passkey-result':
            try:
                return self.passkeys.result(request, delivery_ready or (lambda: True))
            except Exception:
                return {'ok': False, 'error': 'passkey result unavailable'}
        if action == 'commit-passkey':
            try:
                return self.passkeys.commit(request)
            except Exception:
                return {'ok': False, 'error': 'passkey save failed; vault update not confirmed'}
        if action == 'deliver-secret':
            try:
                return self.secrets.deliver(request)
            except Exception:
                return {'ok': False, 'error': 'secret delivery failed; check the sink before any retry'}
        if action in {'create-card', 'update-card', 'edit-card', 'search-cards', 'pin-card-target', 'fill-card'}:
            return self.cards.dispatch(request, delivery_ready)
        if action == 'ssh-list':
            try:
                return self.ssh.list(request)
            except Exception:
                return {'ok': False, 'error': 'SSH key list failed'}
        if action == 'ssh-generate':
            return self.ssh.generate(request)
        if action in IDENTITY_COMMANDS:
            return self.identities.dispatch(request, delivery_ready)
        if action in sms_module.COMMANDS:
            return sms_module.dispatch(self, request, delivery_ready)
        if action in {'merge', 'admit'}:
            return self.merges.begin(request)
        if action in {'edit-entry', 'create-group'}:
            try:
                return (self.writes.edit_entry(request) if action == 'edit-entry'
                        else self.writes.create_group(request))
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'vault change failed; vault update not confirmed'}
        if action in {'move-entry', 'delete-entry'}:
            try:
                return self.writes.organize_entry(request)
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'entry move failed; vault update not confirmed'}
        if action in {'add-url', 'remove-url'}:
            try:
                return self.writes.change_additional_url(request)
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'additional URL save failed; vault update not confirmed'}
        if action == 'request-cross-site-url':
            try:
                return self.writes.stage_cross_site_url(request)
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'cross-site URL request failed; nothing was staged'}
        if action in {'request-processor-approval', 'request-processor-submission'}:
            try:
                return (self.writes.stage_processor(request) if action == 'request-processor-approval'
                        else self.writes.stage_processor_submission(request))
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'card processor request failed; nothing was staged'}
        if action in {'processor-list', 'processor-key'}:
            try:
                return (self.writes.processor_list(request) if action == 'processor-list'
                        else self.writes.processor_key(request))
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'card processor list unavailable'}
        if action == 'android-request-app-approval':
            try:
                return self.writes.stage_app(request, self.android.focused_app(request))
            except AndroidError as exc:
                return {'ok': False, 'error': exc.message}
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'app approval request failed; nothing was staged'}
        if action == 'save-secret':
            try:
                return self.writes.save_secret(request)
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'secret save failed; vault update not confirmed'}
        if action in {'create-sso-entry', 'create-passwordless-entry'}:
            try:
                return (self.writes.create_sso(request) if action == 'create-sso-entry'
                        else self.writes.create_passwordless(request))
            except (WriteError, SaveError) as exc:
                return {'ok': False, 'error': str(exc)}
            except Exception:
                return {'ok': False, 'error': 'passwordless save failed; vault update not confirmed'}
        if action in {"create-entry", "update-password", "generate-password", "generate-entry", "setup-totp", "write-status", "cancel-write", "commit-password", "fill-generated"}:
            try:
                if action in {"create-entry", "update-password", "generate-password", "generate-entry", "setup-totp"}:
                    return self.writes.begin(request)
                if action in {"write-status", "cancel-write"}:
                    return self.writes.status(request.get("write_handle"), cancel=action == "cancel-write")
                if action == "fill-generated":
                    return self.writes.fill(request, delivery_ready)
                return self.writes.commit_generated(request)
            except (WriteError, TotpError) as exc:
                return {"ok": False, "error": str(exc)}
            except Exception:
                return {"ok": False, "error": "password operation failed"}
        if action == "search":
            query = request.get("query", "")
            if not isinstance(query, str) or len(query) > 500:
                return {"ok": False, "error": "invalid query"}
            needle = query.casefold()
            matches = []
            try:
                with self._state_lock:
                    vault = self.vault
                assert vault is not None
                for entry in active_entries(vault):
                    try:
                        if is_card(entry) or is_identity(entry):
                            continue
                        title = entry.title or ""
                        username = entry.username or ""
                        url = entry.url or ""
                        path = entry.path
                        if (
                            not all(isinstance(value, str) for value in (title, username, url))
                            or not isinstance(path, (list, tuple))
                            or not all(isinstance(value, str) for value in path)
                        ):
                            continue
                        group = "/".join(path[:-1]) if path else ""
                        extra = additional_urls(entry)
                        # Only complete app approvals count. Keep them separate from HTTPS fill origins.
                        apps = [
                            {"origin": ANDROID_APP_SCHEME + package, "signer_sha256": signer}
                            for package, signer in sorted(allowed_apps(entry))
                        ]
                        metadata = (title, username, url, group, *extra, *(app["origin"] for app in apps))
                        is_match = not needle or any(needle in value.casefold() for value in metadata)
                    except Exception:
                        # A malformed/inaccessible entry must not disable
                        # searches for other entries.
                        continue
                    if not is_match:
                        continue
                    if any(len(value.encode("utf-8")) > MAX_METADATA_BYTES for value in metadata):
                        raise ValueError("metadata exceeds response budget")
                    candidate = {
                        "handle": "0" * 64,
                        "title": title,
                        "username": username,
                        "url": url,
                        "group": group,
                    }
                    if extra:
                        candidate["additional_urls"] = extra
                    if apps:
                        candidate["android_app_approvals"] = apps
                    identity = passwordless_identity(entry)
                    if identity:
                        candidate.update(identity)
                    if totp_configured(entry):
                        candidate['totp_configured'] = True
                    if totp_pending(entry):
                        candidate['totp_pending'] = True
                    if passkey_configured(entry):
                        candidate['passkey_configured'] = True
                    if passkey_pending(entry):
                        candidate['passkey_pending'] = True
                    if is_secret_record(entry):
                        candidate['secret_record'] = True
                    fields = captured_fields(entry)
                    if fields:
                        candidate['captured_fields'] = fields
                    projected = {
                        "ok": True,
                        "entries": [*(item for item, _entry in matches), candidate],
                    }
                    encoded_size = len(json.dumps(projected, separators=(",", ":")).encode("utf-8"))
                    if encoded_size > MAX_SEARCH_RESPONSE:
                        raise ValueError("search response exceeds budget")
                    matches.append((candidate, entry))
                    if len(matches) == 20:
                        break
            except Exception:
                return {"ok": False, "error": "search failed"}
            entries = []
            for candidate, entry in matches:
                candidate["handle"] = self._new_handle(entry)
                entries.append(candidate)
            return {"ok": True, "entries": entries}
        if action in {'fill', 'fill-totp'}:
            target = None
            try:
                entry = self._resolve(request.get("handle"))
                token = request.get('target')
                if isinstance(token, str):
                    target = self.native.take(token, 'totp' if action == 'fill-totp' else 'password')
                    if target is None:
                        target = self.android.take(token) or self.extension.take(token, 'password')
                    if target is None:
                        try:
                            target = self.passwords.consume(token)
                        except TargetError:
                            target = self.targets.consume(request)
                else:
                    target = self.targets.consume(request)
                if isinstance(target, FIELD_PINS) and (type(request.get('target_protocol')) is not int or request['target_protocol'] != 1):
                    raise TargetError()
                allowed = {'action', 'handle', 'start_deadline', 'target', 'target_protocol'}
                allowed |= {'target_url', 'pending'} if action == 'fill-totp' else {'mode'}
                if set(request) - allowed or 'pending' in request and request['pending'] is not True:
                    raise TargetError()
                mode = 'totp' if action == 'fill-totp' else request.get("mode", "login")
                if action != 'fill-totp' and mode not in ("login", "username", "password"):
                    raise ValueError("mode must be login, username, or password")
                start_deadline = request.get("start_deadline")
                if start_deadline is None and internal_dispatch:
                    start_deadline = self.clock() + FILL_START_TIMEOUT
                if (
                    isinstance(start_deadline, bool)
                    or not isinstance(start_deadline, (int, float))
                    or not math.isfinite(start_deadline)
                ):
                    raise ValueError("autofill not started: invalid deadline")
            except TargetError:
                if isinstance(target, FIELD_PINS):
                    target.close()
                return target_failure()
            except ValueError as exc:
                if isinstance(target, FIELD_PINS):
                    target.close()
                return {"ok": False, "error": str(exc)}
            # Once credentials are accessed, backend errors must never reach RPC
            # responses: exception messages can contain the text being typed.
            try:
                remaining = min(start_deadline - self.clock(), FILL_START_TIMEOUT)
                if remaining <= 0 or not self._keyboard_lock.acquire(timeout=remaining):
                    return {"ok": False, "error": "autofill not started: request expired"}
                try:
                    # This lock is the fill queue boundary. Avoid credential
                    # access for requests already known to be abandoned.
                    if self.clock() >= start_deadline:
                        return {"ok": False, "error": "autofill not started: request expired"}
                    if not delivery_ready():
                        return {"ok": False, "error": "autofill not started: caller disconnected"}

                    if is_identity(entry):
                        return {'ok': False, 'error': 'identity record requires identity fill; no keys sent'}
                    if is_card(entry):
                        return {'ok': False, 'error': 'card record requires card fill; no keys sent'}
                    if mode not in {'username', 'totp'} and passwordless_identity(entry):
                        return {'ok': False, 'error': 'passwordless record has no separate password; no keys sent'}
                    if mode not in {'username', 'totp'} and is_secret_record(entry):
                        return {'ok': False, 'error': 'captured secret record has no site password; no keys sent'}

                    # A keyboard backend cannot authorize browser password delivery.
                    # Refuse before reading the password, irrespective of its methods.
                    if mode in {"login", "password"} and not isinstance(target, FIELD_PINS):
                        raise DeliveryError(False)

                    # Materialize and validate every value needed by this mode
                    # before emitting any event. Entry access and validation
                    # may take time, so neither is itself the delivery boundary.
                    if isinstance(target, (PasswordPin, ExtensionPin)) and (target.mode != mode or mode == 'read'):
                        raise DeliveryError(False)
                    code_valid = lambda: True
                    if isinstance(target, AndroidPin):
                        # The pin verified its site; the entry must name it.
                        if 'target_url' in request:
                            raise DeliveryError(False)
                        self.android.check_entry(target, allowed_origins(entry), allowed_apps(entry))
                    if mode == 'totp':
                        if not isinstance(target, AndroidPin):
                            # Main URL or an exact KP2A_URL* origin; nothing broader.
                            target_origin = https_origin(request.get('target_url'))
                            if target_origin not in additional_origins(entry) and target_origin != https_origin(entry.url):
                                return {'ok': False, 'error': 'autofill not started: TOTP target site mismatch'}
                            if isinstance(target, (PasswordPin, ExtensionPin)):
                                pinned_url = target.frame_url if isinstance(target, ExtensionPin) else target.url
                                if request['target_url'] != pinned_url or https_origin(pinned_url) != target_origin:
                                    raise DeliveryError(False)
                        # --pending: the key a capture-totp saved for this enrollment.
                        configuration = read_pending(entry) if request.get('pending') is True else read_configuration(entry)
                        now = self.wall_clock()
                        password = code_at(configuration, now)
                        valid_from = int(now // configuration.period) * configuration.period
                        valid_until = valid_from + configuration.period
                        if valid_until - now < MIN_VALIDITY:
                            return {'ok': False, 'error': 'autofill not started: TOTP code near expiry; wait and use fresh handles',
                                    'retry_after': math.ceil(valid_until - now)}
                        code_valid = lambda: valid_from <= self.wall_clock() < valid_until - 2
                    elif mode == "login":
                        username, password = entry.username or "", entry.password or ""
                        self._validate_credential_text(username, password)
                    elif mode == "username":
                        username = entry.username or ""
                        self._validate_credential_text(username)
                    else:
                        password = entry.password or ""
                        self._validate_credential_text(password)

                    # This is the delivery boundary: re-authorize immediately
                    # before the first keyboard call, after all preflight work.
                    if self.clock() >= start_deadline:
                        return {"ok": False, "error": "autofill not started: request expired"}
                    if not delivery_ready():
                        return {"ok": False, "error": "autofill not started: caller disconnected"}
                    if not code_valid():
                        return {'ok': False, 'error': 'autofill not started: authenticator clock changed or code expired'}

                    steps = [username, None, password] if mode == 'login' else [username if mode == 'username' else password]
                    ready = lambda: self.clock() < start_deadline and delivery_ready() and code_valid()
                    if isinstance(target, NativePin):
                        if mode == 'totp':
                            if target.mode != 'totp' or target.origin != target_origin:
                                raise DeliveryError(False)
                            self.native._write(target, (password,), ready, start_deadline)
                        else:
                            self.native.deliver_password(target, mode, username if mode != 'password' else '',
                                password if mode != 'username' else '', allowed_origins(entry), ready, start_deadline)
                    elif isinstance(target, AndroidPin):
                        values = ([username, password] if mode == 'login' else [username] if mode == 'username'
                                  else [password])
                        try:
                            self.android.deliver(target, mode, values, ready, start_deadline, delivery_ready, code_valid)
                        finally:
                            values = None
                        if mode == 'totp' and not code_valid():
                            return target_failure(True)
                    elif isinstance(target, FIELD_PINS):
                        if mode == 'totp':
                            # Carry the code lifetime into the renderer's monotonic deadline.
                            # A clock change detected after dispatch is uncertain, never retried.
                            start_deadline = min(start_deadline, self.clock() + valid_until - self.wall_clock() - 2)
                        (self.extension.deliver_password if isinstance(target, ExtensionPin) else self.passwords.deliver)(target, mode, username if mode in {'login', 'username'} else '',
                                               password if mode != 'username' else '', allowed_origins(entry), ready, start_deadline)
                        if mode == 'totp' and not ready():
                            return target_failure(True)
                    elif mode == 'totp':
                        self.typer.deliver(target, steps, ready, guard=code_valid)
                        if not code_valid():
                            return target_failure(True)
                    elif mode == "username":
                        self.typer.deliver(target, steps, ready)
                    else:
                        raise DeliveryError(False)
                    return {"ok": True, "filled": mode, "target_delivery": self.android.delivery(target) if isinstance(target, AndroidPin)
                            else EXTENSION_DELIVERY if isinstance(target, ExtensionPin)
                            else NATIVE_DELIVERY if isinstance(target, NativePin)
                            else PASSWORD_DELIVERY if isinstance(target, FIELD_PINS) else DELIVERY}
                finally:
                    self._keyboard_lock.release()
            except AndroidMismatch:
                return {'ok': False, 'error': ORIGIN_MISMATCH, 'delivery': 'not-started'}
            except DeliveryError as exc:
                return target_failure(exc.started)
            except TotpError as exc:
                return {'ok': False, 'error': 'autofill not started: ' + str(exc)}
            except Exception:
                return {"ok": False, "error": "autofill failed"}
            finally:
                if isinstance(target, FIELD_PINS):
                    try:
                        target.close()
                    except Exception:
                        pass
        return {"ok": False, "error": "unknown action"}


def is_wrong_credentials(exc: BaseException) -> bool:
    """True only for a wrong master password or key file.

    Store, file and I/O errors say nothing about the password, so they never
    count toward an unlock link's failed attempts.
    """
    from pykeepass.exceptions import CredentialsError
    return isinstance(exc, CredentialsError)


def open_vault_with_password(database: Path, password: str, keyfile: Path | None = None, keys=None):
    """Open the vault; ``keys`` adds the page's key file and hardware key response."""
    if os.name == 'nt':
        from .windows_store import WindowsVaultStore as VaultStore
    else:
        from .persistence import VaultStore
    if keys is None:
        return VaultStore(database).open(password, keyfile)
    return VaultStore(database).open(password, keyfile, keys)


def _serve_connection(connection: socket.socket, broker: Broker) -> None:
    """Handle one bounded RPC without allowing its failure to stop the listener."""
    passed: list[int] = []  # descriptors that came with the request, or a lent socket (devtools_handoff)
    with connection:
        connection.settimeout(CONNECTION_TIMEOUT)
        try:
            handoff = False
            if os.name != 'nt' and (sys.platform == 'darwin' or serves_another_user()):
                # Any local user can reach the socket of a broker in its own account; only the
                # desktop user it serves (and the broker account) gets a byte read. On Windows the
                # pipe's access list admits only those accounts and SYSTEM (windows_rpc). A macOS
                # broker of the desktop user checks each peer too (only that user then).
                peer = _peer_uid(connection)
                if not peer_allowed(peer):
                    return
                # Only that user may pass a browser connection with a CDP pin request (Linux and macOS).
                handoff = devtools_handoff.accepts_from(peer)
            deadline = time.monotonic() + CONNECTION_TIMEOUT
            if handoff:
                request, received = receive_message_with_fds(connection, deadline=deadline)
                passed.extend(received)
            else:
                # Elsewhere a plain read: the kernel closes any descriptor passed with it.
                request = receive_message(connection, deadline=deadline)
            if os.name == 'nt' and serves_another_user():
                # The desktop user's CLI lends the Chrome socket of a CDP pin request (devtools_handoff).
                request = devtools_handoff.take_lent(request, connection, passed, broker.extension.default_route)
            request, devtools = devtools_handoff.accept(request, passed, broker.extension.default_route)
            devtools_handoff.close_passed(passed)
            if request.get('action') == 'extension-attach':
                # A paired browser extension's native host: one long-lived,
                # bidirectional channel instead of one request.
                broker.extension.attach(connection, request)
                return
            if request.get('action') == lock_watch.ACTION:
                # macOS: the desktop user's session reports its screen locks over one long-lived connection.
                lock_watch.serve(connection, request, broker)
                return
            with devtools_handoff.offered(devtools):
                response = broker.dispatch(
                    request,
                    delivery_ready=lambda: _connection_is_alive(connection),
                )
        except (ProtocolError, TimeoutError, OSError, devtools_handoff.HandoffRefused):
            response = CONNECTION_ERROR
        except Exception:
            response = CONNECTION_ERROR
        finally:
            # A descriptor that no pin took never outlives its request.
            devtools_handoff.close_passed(passed)
        try:
            send_message(connection, response)
        except ProtocolError:
            try:
                send_message(connection, CONNECTION_ERROR)
            except (ProtocolError, TimeoutError, OSError):
                pass
        except (TimeoutError, OSError):
            pass


def _peer_uid(connection: socket.socket) -> int:
    return peer_uid(connection)


def _connection_is_alive(connection: socket.socket) -> bool:
    """Check that a one-request RPC has neither EOF nor trailing input pending."""
    try:
        if os.name == 'nt':
            return connection.is_alive()
        readable, _, _ = select.select([connection], [], [], 0)
        # After receive_message consumed the one permitted request, readability
        # means either EOF or unexpected trailing protocol bytes. Neither state
        # is authorized to start credential delivery.
        return not readable
    except OSError:
        return False


def serve(socket_path: Path, broker: Broker, stop: Event | None = None) -> None:
    if os.name == 'nt':
        from .windows_rpc import serve as windows_serve
        return windows_serve(socket_path, broker, stop)
    socket_path = Path(os.path.abspath(os.fspath(socket_path)))
    runtime_path, runtime_fd = prepare_private_runtime_directory(socket_path.parent, listeners=True)
    socket_path = runtime_path / socket_path.name
    lifecycle_lock: int | None = None
    server: socket.socket | None = None
    socket_identity: tuple[int, int] | None = None
    workers: set[threading.Thread] = set()
    workers_lock = threading.Lock()
    try:
        lifecycle_lock = acquire_lifecycle_lock(runtime_fd, socket_path.name)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        remove_stale_socket(socket_path, runtime_fd, socket_path.name)
        server.bind(anchored_socket_path(runtime_fd, socket_path.name))
        server.listen(8)
        os.chmod(socket_path.name, listener_mode(), dir_fd=runtime_fd)
        socket_info = os.stat(socket_path.name, dir_fd=runtime_fd, follow_symlinks=False)
        socket_identity = (socket_info.st_dev, socket_info.st_ino)
        server.settimeout(0.2 if stop else None)
        admission = threading.BoundedSemaphore(MAX_RPC_WORKERS)
        broker.resume_notifications()

        def run_connection(connection: socket.socket) -> None:
            try:
                _serve_connection(connection, broker)
            finally:
                with workers_lock:
                    workers.discard(threading.current_thread())
                admission.release()

        while stop is None or not stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            if not admission.acquire(blocking=False):
                connection.close()
                continue
            worker: threading.Thread | None = None
            try:
                worker = threading.Thread(
                    target=run_connection, args=(connection,), daemon=True,
                )
                with workers_lock:
                    workers.add(worker)
                worker.start()
            except Exception:
                with workers_lock:
                    if worker is not None:
                        workers.discard(worker)
                try:
                    connection.close()
                finally:
                    admission.release()
                continue
    finally:
        try:
            if server is not None:
                server.close()
            broker.extension.close()
            broker.native.close()
            broker.unlock_notifications.close()
            broker.card_save_notifications.close()
            broker.write_notifications.close()
            broker.pairing_notifications.close()
            broker.sms_notifications.close()
            with workers_lock:
                pending = list(workers)
            join_deadline = time.monotonic() + CONNECTION_TIMEOUT + 0.2
            for worker in pending:
                worker.join(max(0, join_deadline - time.monotonic()))
        finally:
            try:
                unlink_socket_if_same(
                    runtime_fd, socket_path.name, socket_identity,
                )
            finally:
                try:
                    if lifecycle_lock is not None:
                        os.close(lifecycle_lock)
                finally:
                    os.close(runtime_fd)
