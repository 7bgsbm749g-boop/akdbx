"""A record of the broker's secret deliveries, kept only in broker memory.

Each fill that an agent asks for over the broker socket (password, TOTP, card,
identity, texted code, generated password, captured secret, Android sign-in)
adds one line: when, which entry and site, the route, and whether it was
filled. A delivery to a paired Android phone (mobile.py) adds a line too, with
no session. The line never holds a secret. An agent opens a fill session at the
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
                    'deliver-secret', 'namecheap-domains', 'android-google-sign-in'})
COMMANDS = frozenset({'fill-session-start', 'fill-session-end', 'fill-log'})
MAX_LINES = 2000
MAX_SESSIONS = 200
MAX_LABEL = 80
MAX_TEXT = 100
# One reply page stays well inside the 64 KiB RPC message (protocol.MAX_MESSAGE).
PAGE_BYTES = 48 * 1024
# The mode of a fill whose request names none.
DEFAULT_MODES = {'fill': 'login', 'fill-totp': 'totp', 'fill-sms-code': 'one-time-code',
                 'sms-add-source': 'webhook-url', 'android-google-sign-in': 'sign-in', 'namecheap-domains': 'domains.getList'}
# Fixed error texts of handlers whose value may have been delivered.
UNCERTAIN = ('outcome uncertain', 'unconfirmed', 'check the sink', 'nothing confirmed')
SESSION_DROPPED = ('fill session dropped at the limit of 200 sessions; the fills since it started '
                   'cannot all be checked')
SESSION_UNKNOWN = ('unknown fill session: the broker restarted, or dropped the session at its limit; '
                   'the fills since it started cannot be checked')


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
    if action == 'namecheap-domains':
        return 'https://api.namecheap.com'
    for key, value in sorted(response.items()):
        if key.endswith('_delivery') and isinstance(value, str) and len(value) <= 60:
            return value
    if action == 'deliver-secret' and isinstance(response.get('sink'), str):
        return 'sink:' + response['sink'][:64]
    return None


def _outcome(response):
    if response.get('ok') is True:
        # An Android sign-in that stopped before its first field filled nothing.
        return None if response.get('filled') == [] else 'filled'
    error = response.get('error')
    if response.get('delivery') == 'uncertain' or isinstance(error, str) and any(text in error for text in UNCERTAIN):
        return 'uncertain'
    return None


def delivered(response):
    """True when a fill's reply says that a secret was, or may have been, delivered."""
    return isinstance(response, dict) and _outcome(response) is not None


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
        # Fills that named no session, up to this line, were in a review already.
        self.reviewed_upto = 0
        self.unnamed_in_progress = 0
        # Lines without a session ever added, and how many of them were up to reviewed_upto.
        self.unnamed_total = 0
        self.reviewed_unnamed = 0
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
                self.unnamed_in_progress += 1
                return None
            info['in_progress'] += 1
            return session

    def record(self, action, request, response, note, session):
        """Add the line of one fill; ``note`` holds what the handlers learned about it."""
        line = None
        try:
            outcome = _outcome(response) if isinstance(response, dict) else None
            if outcome is not None:
                entries = note.get('entries') or [None]
                title = note.get('title', getattr(entries[0], 'title', None))
                site = note.get('site', getattr(entries[0], 'url', None))
                line = {'time': round(self.clock(), 3), 'action': action, 'outcome': outcome, 'session': session,
                        'mode': _mode(action, request, response, note), 'route': _route(action, response),
                        'entry': None if title is None and site is None else {
                            'title': _text(title), 'site': _origin(site)},
                        'target_site': _origin(request.get('target_url'))}
        finally:
            with self.lock:
                info = self.sessions.get(session) if session is not None else None
                if session is None:
                    self.unnamed_in_progress -= 1
                elif info is not None:
                    info['in_progress'] -= 1
                if line is not None:
                    line['id'] = self.next_id
                    self.next_id += 1
                    self.lines.append(line)
                    if info is not None:
                        info['named'] += 1
                    elif session is None:
                        self.unnamed_total += 1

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
                                          'ended': None, 'first_id': self.next_id, 'in_progress': 0, 'named': 0,
                                          'unnamed_at_start': self.unnamed_total}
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
                    # The review takes the fills that named no session while this session was open, and
                    # every earlier one that no review took yet, so a fill between two sessions is in one too.
                    # The line counts are monotonic in the line ID, so the smaller one is at the earlier start.
                    unnamed_before = min(info['unnamed_at_start'], self.reviewed_unnamed)
                    info.update(ended=round(self.clock(), 3), outside_to=self.next_id - 1,
                                outside_from=min(info['first_id'], self.reviewed_upto + 1),
                                unnamed=self.unnamed_total - unnamed_before, unnamed_running=self.unnamed_in_progress)
                    self.reviewed_upto, self.reviewed_unnamed = self.next_id - 1, self.unnamed_total
                    # The first page starts at the beginning: the window above is now taken from later reviews.
                    after = 0
                lines, info = list(self.lines), dict(info)
            return self._review(session, info, after, lines)
        if action == 'fill-log':
            after = request.get('after', 0)
            if set(request) - {'action', 'after'}:
                return {'ok': False, 'error': 'invalid fill log request'}
            if type(after) is not int or after < 0:
                return {'ok': False, 'error': 'after must be a line ID'}
            with self.lock:
                lines, next_id = list(self.lines), self.next_id
            lines, more = _page(lines, after)
            return {'ok': True, 'log_id': self.log_id, 'log_started': self.started,
                    'next_id': next_id, 'lines': lines, 'more': more}
        return {'ok': False, 'error': 'unknown action'}

    def _review(self, session, info, after, lines):
        """One page of the session's fills and of the fills without a session that the end took.

        A fill that started before the end and finished after it still carries the
        session, so it is in the session's lines whenever it finishes. A fill without
        a session that finishes after the end is in the next session's review.
        """
        start, end = info['outside_from'], info['outside_to']
        own = sum(1 for line in lines if line['session'] == session)
        unnamed = sum(1 for line in lines if line['session'] is None and start <= line['id'] <= end)
        page, more = _page((line for line in lines if line['session'] == session
                            or line['session'] is None and start <= line['id'] <= end), after)
        return {'ok': True, 'fill_session': session, 'label': info['label'], 'started': info['started'],
                'ended': info['ended'], 'log_id': self.log_id, 'in_progress': info['in_progress'],
                'unnamed_in_progress_at_end': info['unnamed_running'], 'lines': page, 'more': more,
                # Lines of this review that a full log dropped: the review is incomplete.
                'lines_lost': info['unnamed'] - unnamed + info['named'] - own}
