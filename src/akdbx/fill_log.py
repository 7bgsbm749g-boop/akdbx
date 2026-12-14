"""A record of the broker's secret deliveries, kept only in broker memory.

Each fill that an agent asks for over the broker socket (password, TOTP, card,
identity, texted code, generated password, captured secret, Android sign-in)
adds one line: when, which entry and site, the route, and whether it was
filled. The line never holds a secret. An agent opens a fill session at the
start of a task and names it on its fills (AKDBX_FILL_SESSION); at the end it
reads the session's fills and the fills that named no session, and tells the
user about any fill it did not ask for.

The log is only in memory, which the memory block protects from other programs
of the same user (README, "Security model"). No request can change or delete a
line. A broker restart starts a new, empty log with a new log ID, so a review
can see that the earlier lines are gone.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from collections import deque

from .totp import https_origin

PROTOCOL = 1
LOGGED = frozenset({'fill', 'fill-totp', 'fill-generated', 'fill-card', 'fill-identity', 'fill-sms-code',
                    'deliver-secret', 'android-google-sign-in'})
COMMANDS = frozenset({'fill-session-start', 'fill-session-end', 'fill-log'})
MAX_LINES = 2000
MAX_SESSIONS = 200
MAX_LABEL = 80
MAX_TEXT = 100
# One reply page stays well inside the 64 KiB RPC message (protocol.MAX_MESSAGE).
PAGE_BYTES = 48 * 1024
# The mode of a fill whose request names none.
DEFAULT_MODES = {'fill': 'login', 'fill-totp': 'totp', 'fill-sms-code': 'one-time-code',
                 'sms-add-source': 'webhook-url'}
# Fixed error texts of handlers whose value may have been delivered.
UNCERTAIN = ('outcome uncertain', 'unconfirmed', 'check the sink before any retry')
SESSION_DROPPED = ('fill session dropped: more than 200 sessions were open; fills after it started '
                   'cannot all be checked')
SESSION_UNKNOWN = 'unknown fill session: the broker restarted since it started; fills before the restart cannot be checked'


def logged(request):
    """True for a request that can deliver a secret, and so gets a line."""
    action = request.get('action')
    # sms-add-source fills its webhook URL only into a pinned target.
    return action in LOGGED or action == 'sms-add-source' and 'target' in request


def capabilities():
    return {'fill_log_protocol': PROTOCOL}


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str):
        return None
    value = ''.join(character if character.isprintable() else ' ' for character in value).strip()
    return value[:limit] or None


def _origin(value):
    try:
        _, host, port = https_origin(value)
    except Exception:
        return None
    return 'https://' + (f'[{host}]' if ':' in host else host) + ('' if port == 443 else f':{port}')


def _route(action, response):
    for key, value in sorted(response.items()):
        if key.endswith('_delivery') and isinstance(value, str) and len(value) <= 60:
            return value
    if action == 'deliver-secret' and isinstance(response.get('sink'), str):
        return 'sink:' + response['sink'][:60]
    return None


def _outcome(response):
    if response.get('ok') is True:
        # An Android sign-in that stopped before its first field filled nothing.
        return None if response.get('filled') == [] else 'filled'
    error = response.get('error')
    if response.get('delivery') == 'uncertain' or isinstance(error, str) and any(text in error for text in UNCERTAIN):
        return 'uncertain'
    return None


def _mode(action, request, response, note):
    mode = note.get('mode', request.get('mode', request.get('field')))
    if mode is None:
        filled = response.get('filled')
        mode = '+'.join(filled) if isinstance(filled, list) and all(isinstance(s, str) for s in filled) else filled
    return _text(mode if mode is not None else DEFAULT_MODES.get(action), 40)


def _page(lines, after):
    """Lines with an ID above ``after``, up to one reply page, and whether more follow."""
    page, size = [], 0
    for line in lines:
        if line['id'] <= after:
            continue
        size += len(json.dumps(line, separators=(',', ':'))) + 1
        if page and size > PAGE_BYTES:
            return page, True
        page.append(dict(line))
    return page, False


class FillLog:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.log_id = secrets.token_hex(8)
        self.started = round(clock(), 3)
        self.lines = deque(maxlen=MAX_LINES)
        self.next_id = 1
        self.sessions = {}
        self.dropped = deque(maxlen=1000)
        self.lock = threading.Lock()

    def begin(self, request):
        """The open fill session that a fill request names, or None.

        A fill that names an unknown or ended session (for example after a broker
        restart) still runs, and its line counts as outside any session.
        """
        session = request.get('fill_session')
        with self.lock:
            info = self.sessions.get(session) if isinstance(session, str) else None
            if info is None or info['ended'] is not None:
                return None
            info['in_progress'] += 1
            return session

    def record(self, action, request, response, note, session):
        """Add the line of one fill; ``note`` holds what the handlers learned about it."""
        try:
            outcome = _outcome(response) if isinstance(response, dict) else None
            if outcome is None:
                return
            entries = note.get('entries') or [None]
            title = note.get('title', getattr(entries[0], 'title', None))
            site = note.get('site', getattr(entries[0], 'url', None))
            line = {'time': round(self.clock(), 3), 'action': action, 'outcome': outcome, 'session': session,
                    'mode': _mode(action, request, response, note), 'route': _route(action, response),
                    'entry': None if title is None and site is None else {'title': _text(title), 'site': _origin(site)},
                    'target_site': _origin(request.get('target_url'))}
            with self.lock:
                line['id'] = self.next_id
                self.next_id += 1
                self.lines.append(line)
        finally:
            if session is not None:
                with self.lock:
                    info = self.sessions.get(session)
                    if info is not None:
                        info['in_progress'] -= 1

    def dispatch(self, request):
        action = request.get('action')
        if action == 'fill-session-start':
            if set(request) - {'action', 'label'}:
                return {'ok': False, 'error': 'invalid fill session request'}
            label = request.get('label', '')
            if not isinstance(label, str) or len(label) > MAX_LABEL:
                return {'ok': False, 'error': f'label must be text of at most {MAX_LABEL} characters'}
            session = 'fs-' + secrets.token_hex(8)
            with self.lock:
                if len(self.sessions) >= MAX_SESSIONS:
                    # The oldest ended session goes first, then the oldest one.
                    ended = [key for key, value in self.sessions.items() if value['ended'] is not None]
                    oldest = (ended or list(self.sessions))[0]
                    self.sessions.pop(oldest)
                    self.dropped.append(oldest)
                self.sessions[session] = {'label': _text(label, MAX_LABEL), 'started': round(self.clock(), 3),
                                          'ended': None, 'first_id': self.next_id, 'last_id': None,
                                          'in_progress': 0}
            return {'ok': True, 'fill_session': session, 'log_id': self.log_id}
        if action == 'fill-session-end':
            session, after = request.get('fill_session'), request.get('after', 0)
            if set(request) - {'action', 'fill_session', 'after'} or not isinstance(session, str):
                return {'ok': False, 'error': 'invalid fill session request'}
            if type(after) is not int or after < 0:
                return {'ok': False, 'error': 'after must be a line ID'}
            with self.lock:
                info = self.sessions.get(session)
                if info is None:
                    return {'ok': False, 'error': SESSION_DROPPED if session in self.dropped else SESSION_UNKNOWN,
                            'log_id': self.log_id, 'log_started': self.started}
                if info['ended'] is None:
                    info['ended'], info['last_id'] = round(self.clock(), 3), self.next_id - 1
                return self._review(session, info, after)
        if action == 'fill-log':
            after = request.get('after', 0)
            if set(request) - {'action', 'after'}:
                return {'ok': False, 'error': 'invalid fill log request'}
            if type(after) is not int or after < 0:
                return {'ok': False, 'error': 'after must be a line ID'}
            with self.lock:
                lines, more = _page(self.lines, after)
                return {'ok': True, 'log_id': self.log_id, 'log_started': self.started,
                        'next_id': self.next_id, 'lines': lines, 'more': more}
        return {'ok': False, 'error': 'unknown action'}

    def _review(self, session, info, after):
        """One page of the session's fills and of the fills that named no session while it was open.

        A fill that started before the end and finished after it still carries the
        session, so it is in the session's lines whenever it finishes.
        """
        first, last = info['first_id'], info['last_id']
        oldest = self.lines[0]['id'] if self.lines else self.next_id
        lines, more = _page((line for line in self.lines if line['id'] >= first and (
            line['session'] == session or line['session'] is None and line['id'] <= last)), after)
        return {'ok': True, 'fill_session': session, 'label': info['label'], 'started': info['started'],
                'ended': info['ended'], 'log_id': self.log_id, 'in_progress': info['in_progress'],
                'lines': lines, 'more': more,
                # Lines of the window that a full log dropped: the review is incomplete.
                'lines_lost': max(0, min(oldest, last + 1) - first)}
