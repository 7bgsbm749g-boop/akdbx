"""One paired device's assistance sessions, without vault access.

The user allows a session once, on the phone, for one app or for the whole
device. Until it ends the agent can view the screen and act in it with no
further question. The phone decides what is in the session. The broker holds
one request and one screen at a time, in memory only.
Mobile.lock serializes the CLI and the phone.
"""
from __future__ import annotations

import base64
import json
import re
import secrets

DOMAIN = b'akdbx-android-remote-v1\0'
SESSION_SECONDS = 60 * 60
# A phone that is silent for this long has lost its session; it gives up a little earlier itself.
CONTACT_SECONDS = 30
REQUEST_SECONDS = 30
SCREEN_SECONDS = 60
MAX_RECEIPTS = 64
MAX_SCREEN_BODY = 1024 * 1024
MAX_IMAGE = 512 * 1024
MAX_ELEMENTS = 300
MAX_APPS = 1000
MAX_TEXT = 4000
# A part stays below the local socket's message limit after JSON escapes its quotes.
PART = 24_000
RESULTS = {'performed', 'unseen', 'unavailable', 'paused', 'protected'}
USAGE = ('use view, tap REF [anyway], type or add REF TEXT [anyway] (at most 4000 characters), enter REF [anyway], '
         'scroll REF forward|back, back, home, apps, open PACKAGE or status [ID]')
STATES = RESULTS | {'pending', 'expired', 'uncertain'}
# The first digits of the view's request ID, then the element's number: a reference to an older screen cannot match.
REF = re.compile('[0-9a-f]{6}-[1-9][0-9]{0,2}')
ID = re.compile('[0-9a-f]{32}')
PACKAGE = re.compile('[A-Za-z0-9_.]{1,255}')


def _refuse(error):
    return dict(ok=False, error=error)


def _package(value):
    if not isinstance(value, str) or not PACKAGE.fullmatch(value):
        raise ValueError
    return value


def _apps(apps):
    """The phone's list of apps as text for the CLI; raises for anything else."""
    if len(apps) > MAX_APPS or any(not isinstance(app['name'], str) or len(app['name']) > 100 for app in apps):
        raise ValueError
    return json.dumps(dict(apps=[dict(package=_package(app['package']), name=app['name']) for app in apps]))


def _valid(op, value, ref, text):
    """One request of the agent: what it acts on, and the only values that this action takes."""
    if op == 'open':
        return ref is text is None and isinstance(value, str) and PACKAGE.fullmatch(value)
    if op in ('view', 'apps', 'home', 'back'):
        return value is ref is text is None
    values = dict(scroll=('forward', 'back'), **dict.fromkeys(('tap', 'type', 'add', 'enter'), (None, 'anyway')))
    return (isinstance(op, str) and op in values and value in values[op] and isinstance(ref, str) and REF.fullmatch(ref)
            and (isinstance(text, str) and len(text) <= MAX_TEXT if op in ('type', 'add') else text is None))


def _screen(key, screen):
    """The phone's screen as text for the CLI, with only the known fields; raises for anything else."""
    image = base64.b64decode(screen['image'], validate=True)
    width, height = screen['width'], screen['height']
    if (len(image) > MAX_IMAGE or not image.startswith(b'\xff\xd8\xff') or type(screen['truncated']) is not bool
            or any(type(size) is not int or not 0 < size <= 4096 for size in (width, height))
            or len(screen['elements']) > MAX_ELEMENTS):
        raise ValueError
    elements = []
    for number, item in enumerate(screen['elements'], 1):
        text, box = item['text'], item['box']
        uses = {use: item[use] for use in ('tap', 'scroll', 'type', 'empty', 'cut')}
        if (any(type(use) is not bool for use in uses.values())
                or not isinstance(text, str) or len(text) > (MAX_TEXT if uses['type'] else 200)
                or len(box) != 4 or any(type(edge) is not int or not 0 <= edge <= 4096 for edge in box)):
            raise ValueError
        elements.append(dict(ref=f'{key[:6]}-{number}', text=text, box=box, **uses))
    return json.dumps(dict(app=_package(screen['app']), width=width, height=height, truncated=screen['truncated'],
                           elements=elements, image=base64.b64encode(image).decode()))


class Assistance:
    def __init__(self):
        self.session = ''
        self.expires = self.contact = self.deadline = self.screen_until = 0
        self.pending = {}
        self.sent = self.whole = False
        self.receipts = {}
        self.screen = ('', '')

    def _settle(self, state):
        self.receipts[self.pending['id']] = state
        self.pending = {}

    def _end(self):
        if self.pending:
            # The phone may have acted on a request that it received.
            self._settle('uncertain' if self.sent else 'expired')
        self.session, self.screen = '', ('', '')

    def _tick(self, now):
        if self.session and now >= min(self.expires, self.contact):
            self._end()
        if self.pending and now >= self.deadline:
            self._settle('uncertain' if self.sent else 'expired')
        if now >= self.screen_until:
            self.screen = ('', '')

    def awaits_screen(self, now):
        """Only then may the phone send a body as large as a screen, or as a long list of apps."""
        self._tick(now)
        return self.sent and self.pending.get('op') in ('view', 'apps')

    def control(self, request, now):
        """The local CLI: status, the parts of a screen, or one new request for the phone."""
        self._tick(now)
        op, value, ref, text = (request.get(name) for name in ('op', 'value', 'ref', 'text'))
        if op == 'status' and value is None:
            return dict(ok=True, online=bool(self.session), whole_device=bool(self.session) and self.whole,
                        busy=bool(self.pending),
                        seconds_left=max(0, int(self.expires - now)) if self.session else 0)
        if op == 'status':
            state = self.receipts.get(value) if isinstance(value, str) else None
            return dict(ok=True, id=value, state=state) if state else _refuse('no request with this ID')
        if op == 'screen':
            key, data = self.screen
            part, parts = request.get('part'), -(-len(data) // PART)
            if not key or value != key or type(part) is not int or not 0 <= part < parts:
                return _refuse('the screen is no longer available; view it again')
            if part == parts - 1:
                self.screen = ('', '')
            return dict(ok=True, id=key, part=part, parts=parts, data=data[part * PART:(part + 1) * PART])
        if not _valid(op, value, ref, text):
            return _refuse(USAGE)
        if not self.session:
            return _refuse('no session: ask the user to start one in AKDBX Remote and allow it')
        if op in ('home', 'open', 'apps') and not self.whole:
            return _refuse('the user allowed one app: home, apps and open need a session for the whole device')
        if self.pending:
            return _refuse('another request is in progress')
        key = secrets.token_hex(16)
        self.pending = dict(id=key, op=op, value=value, ref=ref, text=text)
        self.sent, self.screen = False, ('', '')
        self.deadline = min(self.expires, now + REQUEST_SECONDS)
        self.receipts[key] = 'pending'
        for old in list(self.receipts)[:-MAX_RECEIPTS]:
            del self.receipts[old]
        return dict(ok=True, id=key, state='pending')

    def phone(self, request, now):
        """Signed calls of the paired phone. Only the phone can start a session."""
        self._tick(now)
        kind = request.get('kind')
        if kind == 'remote-start':
            # The app holds one session: a new one means that the last one is gone.
            self._end()
            self.session, self.whole = secrets.token_hex(16), request.get('whole') is True
            self.expires, self.contact = now + SESSION_SECONDS, now + CONTACT_SECONDS
            return dict(ok=True, session=self.session, seconds=SESSION_SECONDS)
        if not self.session or request.get('session') != self.session:
            return dict(ok=False)
        self.contact = now + CONTACT_SECONDS
        if kind == 'remote-stop':
            self._end()
            return dict(ok=True)
        if kind == 'remote-next':
            self.sent = self.sent or bool(self.pending)
            return dict(ok=True, request=self.pending or None)
        key, result = request.get('id'), request.get('result')
        if kind != 'remote-result' or key not in self.receipts or result not in RESULTS:
            return dict(ok=False)
        # The phone sends a result again when it lost the reply; the first one counts.
        if self.pending.get('id') == key:
            op = self.pending['op']
            if op in ('view', 'apps') and result == 'performed':
                try:
                    data = _screen(key, request['screen']) if op == 'view' else _apps(request['apps'])
                    self.screen, self.screen_until = (key, data), now + SCREEN_SECONDS
                except (KeyError, TypeError, ValueError):
                    result = 'unavailable'
            self._settle(result)
        return dict(ok=True)
