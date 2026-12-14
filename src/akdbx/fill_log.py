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
MAX_READ = 500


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
        scheme, host, port = https_origin(value)
    except Exception:
        return None
    return f'{scheme}://{host}' + ('' if port == 443 else f':{port}')


def _route(response):
    for key, value in sorted(response.items()):
        if key.endswith('_delivery') and isinstance(value, str) and len(value) <= 60:
            return value
    return None


class FillLog:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.log_id = secrets.token_hex(8)
        self.started = round(clock(), 3)
        self.lines = deque(maxlen=MAX_LINES)
        self.next_id = 1
        self.sessions = {}
        self.lock = threading.Lock()

    def session_of(self, request):
        """The open fill session that the request names, or None.

        A fill that names an unknown or ended session (for example after a broker
        restart) still runs, and its line counts as outside any session.
        """
        session = request.get('fill_session')
        with self.lock:
            info = self.sessions.get(session) if isinstance(session, str) else None
            return session if info is not None and info['ended'] is None else None

    def record(self, action, request, response, entries, session):
        if not isinstance(response, dict):
            return
        if response.get('ok') is True:
            outcome = 'filled'
        elif response.get('delivery') == 'uncertain':
            outcome = 'uncertain'
        else:
            return
        entry = entries[0] if entries else None
        mode = request.get('mode', request.get('field'))
        line = {'time': round(self.clock(), 3), 'action': action, 'outcome': outcome,
                'session': session, 'mode': _text(mode, 40), 'route': _route(response),
                'entry': None if entry is None else {
                    'title': _text(getattr(entry, 'title', None)),
                    'site': _origin(getattr(entry, 'url', None))},
                'target_site': _origin(request.get('target_url'))}
        with self.lock:
            line['id'] = self.next_id
            self.next_id += 1
            self.lines.append(line)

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
                    self.sessions.pop((ended or list(self.sessions))[0])
                self.sessions[session] = {'label': _text(label, MAX_LABEL), 'started': round(self.clock(), 3),
                                          'ended': None, 'first_id': self.next_id}
            return {'ok': True, 'fill_session': session, 'log_id': self.log_id}
        if action == 'fill-session-end':
            if set(request) != {'action', 'fill_session'}:
                return {'ok': False, 'error': 'invalid fill session request'}
            with self.lock:
                info = self.sessions.get(request['fill_session']) if isinstance(request['fill_session'], str) else None
                if info is None:
                    return {'ok': False, 'error': 'unknown fill session: the broker restarted or ended it; '
                                                  'fills before the restart cannot be checked',
                            'log_id': self.log_id, 'log_started': self.started}
                if info['ended'] is None:
                    info['ended'], info['last_id'] = round(self.clock(), 3), self.next_id - 1
                return self._review(request['fill_session'], info)
        if action == 'fill-log':
            if set(request) - {'action', 'after'}:
                return {'ok': False, 'error': 'invalid fill log request'}
            after = request.get('after', 0)
            if type(after) is not int or after < 0:
                return {'ok': False, 'error': 'after must be a line ID'}
            with self.lock:
                lines = [dict(line) for line in self.lines if line['id'] > after][:MAX_READ]
                return {'ok': True, 'log_id': self.log_id, 'log_started': self.started,
                        'next_id': self.next_id, 'lines': lines,
                        'more': bool(lines) and lines[-1]['id'] < self.next_id - 1}
        return {'ok': False, 'error': 'unknown action'}

    def _review(self, session, info):
        """The session's fills, and every fill that named no session while it was open."""
        first, last = info['first_id'], info['last_id']
        oldest = self.lines[0]['id'] if self.lines else self.next_id
        window = [line for line in self.lines if first <= line['id'] <= last]
        return {'ok': True, 'fill_session': session, 'label': info['label'], 'started': info['started'],
                'ended': info['ended'], 'log_id': self.log_id,
                'fills': [dict(line) for line in window if line['session'] == session][:MAX_READ],
                'outside_any_session': [dict(line) for line in window if line['session'] is None][:MAX_READ],
                # Lines that a full log dropped before this review: the review is incomplete.
                'lines_lost': max(0, oldest - first)}
