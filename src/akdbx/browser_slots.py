"""Agent desktop browser slots: one operator-selected root, one Chrome per slot.

The operator gives the broker one profile root at startup. Each slot is a
private Chrome user-data directory `<root>/<slot>/`. A pin request names a
slot; the broker never takes a path by RPC. The name selects only a direct
child of the root, and the existing profile checks (owner, mode, no symlink
component, DevToolsActivePort, TCP peer UID) then apply to that exact
directory. A pin keeps the browser connection it was created with, so a pin
made in one slot can never deliver into another.

A broker in its own account (devtools_handoff) cannot read the slot folders:
the desktop user's CLI connects to the slot's Chrome and passes the connection.
The broker then checks only the slot name, and the CLI applies the profile checks.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
import re
import stat

from . import devtools_handoff
from .runtime import serves_another_user

PROTOCOL = 1
FIELD = 'browser_slot'
NAME = re.compile(r'slot[1-9][0-9]?')
MAX_SLOTS = 99
# A broker in its own account that cannot read the slot root sends its user to `akdbx status`.
_LIST = r'(?:slot[1-9][0-9]?(?:, slot[1-9][0-9]?)*|none|run akdbx status to list them)'
# Every slot refusal is one of these exact messages, so the CLI can accept
# them without passing through any other broker text.
MESSAGES = re.compile(
    r'browser slot required: this broker fills the Chrome of one agent desktop slot; '
    r'pass --browser-slot SLOT or set AGENT_DESKTOP_SLOT \(slots: ' + _LIST + r'\)'
    r'|browser slot invalid: use a slot name such as slot1'
    r'|browser slot unknown: slot[1-9][0-9]? \(slots: ' + _LIST + r'\)'
    r'|browser slot not supported: this broker has no --browser-profile-root; omit --browser-slot'
    r'|browser slot applies only to the cdp route; omit --browser-slot with --route extension'
    r'|browser slot not running: slot[1-9][0-9]? has no verified Chrome on a local X display; start the slot and pin again'
    r'|browser slot window pins need Linux X11'
    # Not slot refusals, but the same kind of fixed text for every CDP pin (0.77.0, 0.79.0, 0.84.0, 0.87.0, 0.93.0).
    r'|' + re.escape(devtools_handoff.MISSING) + r'|' + re.escape(devtools_handoff.WINDOWS_CDP_REFUSAL)
    + r'|' + re.escape(devtools_handoff.WINDOWS_MISSING) + r'|' + re.escape(devtools_handoff.MACOS_MISSING)
    + r'|' + re.escape(devtools_handoff.MACOS_UNAVAILABLE) + r'|' + re.escape(devtools_handoff.MACOS_CDP_ONLY))


class SlotError(Exception):
    """A refused slot request; the message is safe to return over RPC."""


def valid_name(value) -> bool:
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def valid_message(value) -> bool:
    return isinstance(value, str) and MESSAGES.fullmatch(value) is not None


def _real_directory(path: Path) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode)


class BrowserSlots:
    """The configured profile root. Names only; every path check stays in the transports."""

    def __init__(self, root):
        self.root = Path(os.path.abspath(os.fspath(root)))

    def names(self) -> list[str]:
        """Slot directories under the root, in numeric order; never follows a symlink."""
        if not _real_directory(self.root):
            return []
        found = []
        try:
            with os.scandir(self.root) as entries:
                for entry in entries:
                    if valid_name(entry.name) and entry.is_dir(follow_symlinks=False):
                        found.append(entry.name)
        except OSError:
            return []
        return sorted(found, key=lambda name: int(name[4:]))[:MAX_SLOTS]

    def live(self, endpoint) -> list[str]:
        """Slots whose DevToolsActivePort passes `endpoint`'s checks; no browser connection."""
        result = []
        for name in self.names():
            try:
                endpoint(self.root / name)
            except Exception:
                continue
            result.append(name)
        return result

    def _listing(self) -> str:
        names = ', '.join(self.names())
        if not names and serves_another_user():
            # The slot folders belong to the desktop user: its `akdbx status` lists them.
            return 'run akdbx status to list them'
        return names or 'none'

    def profile(self, name) -> Path:
        if not valid_name(name):
            raise SlotError('browser slot invalid: use a slot name such as slot1')
        path = self.root / name
        if not _real_directory(path):
            raise SlotError(f'browser slot unknown: {name} (slots: {self._listing()})')
        return path

    def required(self) -> SlotError:
        return SlotError('browser slot required: this broker fills the Chrome of one agent desktop slot; '
                         f'pass --browser-slot SLOT or set AGENT_DESKTOP_SLOT (slots: {self._listing()})')

    def chrome(self, name) -> int:
        """The PID of the Chrome that runs this slot's profile, checked from that process itself.

        Chrome's profile lock (`SingletonLock`, a symlink to `HOST-PID`) names
        the browser process. That process must be ours, on this host, and run
        with exactly this profile directory. Chrome rewrites its command line
        as its process title (arguments joined by spaces), so the argument is
        matched as a whole, followed by a space or the end.
        """
        import socket as socket_module
        path = self.profile(name)
        if os.name == 'nt':
            raise SlotError('browser slot window pins need Linux X11')
        try:
            host, _, pid_text = os.readlink(path / 'SingletonLock').rpartition('-')
            if host not in {socket_module.gethostname(), os.uname().nodename} or not pid_text.isdigit():
                raise ValueError
            pid = int(pid_text)
            proc = Path('/proc') / str(pid)
            profiles = {os.fsencode(os.path.realpath(path)), os.fsencode(path)}
            if pid <= 1 or proc.stat().st_uid != os.getuid():
                raise ValueError
            title = b' ' + (proc / 'cmdline').read_bytes().rstrip(b'\0').replace(b'\0', b' ') + b' '
            if not any(b' --user-data-dir=' + profile + b' ' in title for profile in profiles):
                raise ValueError
            return pid
        except (OSError, ValueError, UnicodeError):
            raise self.not_running(name) from None

    @staticmethod
    def not_running(name) -> SlotError:
        return SlotError(f'browser slot not running: {name} has no verified Chrome on a local X display; '
                         'start the slot and pin again')


def x11_servers() -> list[str]:
    """Local X displays of this user: ':N' for each Unix socket /tmp/.X11-unix/XN that this user owns."""
    found = []
    try:
        with os.scandir('/tmp/.X11-unix') as entries:
            for entry in entries:
                match = re.fullmatch(r'X([0-9]{1,5})', entry.name)
                if match:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid():
                        found.append(int(match.group(1)))
    except OSError:
        return []
    return [':' + str(number) for number in sorted(found)]


def x11_cookie_file(server_pid: int):
    """The `-auth FILE` of this user's X server process (X servers keep their argv), or None.

    Raises ValueError for a process of another user or an unsafe file: a
    regular file of this user that others cannot write, by absolute path.
    """
    proc = Path('/proc') / str(server_pid)
    if proc.stat().st_uid != os.getuid():
        raise ValueError
    argv = (proc / 'cmdline').read_bytes().split(b'\0')
    if b'-auth' not in argv:
        return None
    index = argv.index(b'-auth')
    path = os.fsdecode(argv[index + 1]) if index + 1 < len(argv) else ''
    info = os.lstat(path)
    if not os.path.isabs(path) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError
    return path


def select(request: dict, profile, slots: BrowserSlots | None):
    """Return `(request without the slot field, profile, slot name)` for one CDP pin.

    With a root, a request must name a slot: the broker never guesses. Without
    one, a slot request is refused and the single operator profile is used.
    """
    if FIELD not in request:
        if slots is not None:
            raise slots.required()
        return request, (_passed() if profile is not None and serves_another_user() else profile), None
    name = request[FIELD]
    rest = {k: v for k, v in request.items() if k != FIELD}
    if slots is None:
        if not valid_name(name):
            raise SlotError('browser slot invalid: use a slot name such as slot1')
        raise SlotError('browser slot not supported: this broker has no --browser-profile-root; omit --browser-slot')
    if serves_another_user():
        # The CLI found and checked the slot's profile; the broker checks only the name.
        if not valid_name(name):
            raise SlotError('browser slot invalid: use a slot name such as slot1')
        return rest, _passed(), name
    return rest, slots.profile(name), name


def _passed():
    """A broker in its own account: the connection that the CLI passed with this request takes the profile's place."""
    passed = devtools_handoff.current()
    if passed is None:
        raise SlotError(devtools_handoff.WINDOWS_MISSING if os.name == 'nt' else devtools_handoff.MACOS_MISSING
                        if sys.platform == 'darwin' else devtools_handoff.MISSING)
    return passed


def refuse_extension(request: dict) -> None:
    """The extension route is paired to one browser; a slot never selects it."""
    if FIELD in request:
        raise SlotError('browser slot applies only to the cdp route; omit --browser-slot with --route extension')


def status(slots: BrowserSlots | None, endpoint) -> dict:
    if slots is None:
        return {}
    result = {'browser_profile_root': str(slots.root), 'browser_slots': slots.names()}
    if not serves_another_user():
        # A broker in its own account cannot read the slots' DevToolsActivePort files.
        result['browser_slots_live'] = slots.live(endpoint)
    return result


def client_status(caps: dict, broker_uid) -> dict:
    """CLI side, for `akdbx status` of a broker in its own account: the slots as this user sees them.

    Such a broker cannot read the desktop user's slot folders, so its own list is
    empty. This CLI lists the root that the broker names, and checks each slot's
    DevToolsActivePort as a pin would (no connection).
    """
    root = caps.get('browser_profile_root')
    # Only a broker that takes the CLI's browser connection uses the slots that this CLI checks.
    if (type(caps.get('cdp_handoff_protocol')) is not int or not isinstance(root, str)
            or not os.path.isabs(root)):
        return {}
    from .browser_password import endpoint
    slots = BrowserSlots(root)
    writers = () if broker_uid is None else (broker_uid,)
    return {'browser_slots': slots.names(), 'browser_slots_live': slots.live(lambda path: endpoint(path, writers=writers))}


# CLI side. The slot of an agent comes from --browser-slot, else from the
# AGENT_DESKTOP_SLOT variable that the agent desktop sets for its agents.
ENV = 'AGENT_DESKTOP_SLOT'
ROOT_ENV = 'AKDBX_BROWSER_PROFILE_ROOT'


def add_argument(parser) -> None:
    parser.add_argument('--browser-slot', metavar='SLOT',
                        help=f'agent desktop slot whose Chrome holds the page (cdp route), for example slot2; '
                             f'default: ${ENV}. Required when the broker runs with --browser-profile-root')


def chosen(args):
    """The slot this command names: --browser-slot, else $AGENT_DESKTOP_SLOT, else None."""
    explicit = getattr(args, 'browser_slot', None)
    return explicit if explicit is not None else (os.environ.get(ENV) or None)


def request_field(args, caps, route):
    """Return `(fields to add, None)` or `(None, refusal)` before a pin request is sent."""
    explicit = getattr(args, 'browser_slot', None)
    name = chosen(args)
    if name is None:
        return {}, None
    if route == 'extension':
        # The paired extension is bound to one browser. Only an explicit
        # option is an error; the desktop's variable does not select it.
        if explicit is None:
            return {}, None
        return None, 'browser slot applies only to the cdp route; omit --browser-slot with --route extension; request not sent'
    if explicit is None and not isinstance(caps.get('browser_profile_root'), str):
        # A broker with one profile (or an older one) keeps working in an
        # agent desktop shell; only an explicit option is refused there.
        return {}, None
    if not valid_name(name):
        source = '--browser-slot' if explicit is not None else ENV
        return None, f'{source} is not a slot name such as slot1; request not sent'
    if type(caps.get('browser_slot_protocol')) is not int or caps['browser_slot_protocol'] != PROTOCOL:
        return None, 'broker lacks browser slot protocol 1; require broker 0.30.0 or newer; request not sent'
    return {FIELD: name}, None
