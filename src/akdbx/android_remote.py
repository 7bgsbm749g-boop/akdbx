"""One short, attended navigation session. Mobile.lock serializes both callers."""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import secrets

DOMAIN = b'akdbx-android-remote-v1\0'
DENIED = {'ok': False}
# Commands carry public button names, never a value to type.
LABEL = re.compile(r"[\w][\w .,'&()+/?!-]{0,47}")
STATES = {'pending', 'approved', 'declined', 'performed', 'unavailable', 'expired', 'uncertain'}


@dataclass
class Assistance:
    expires: float
    session: str = ''
    online_until: float = 0
    pending: dict = field(default_factory=dict)
    receipts: dict = field(default_factory=dict)
    deadline: float = 0

    @property
    def until(self):
        return self.online_until if self.session else self.expires

    def end(self):
        """Finalize outstanding work before dropping the device grant."""
        self._expire(self.deadline)
        return self.receipts

    def _expire(self, now):
        if self.pending and now >= self.deadline:
            key = self.pending['id']
            self.receipts[key] = 'uncertain' if self.receipts[key] == 'approved' else 'expired'
            self.pending = {}

    def control(self, request, now):
        """Local broker socket. Never report the label or claim a queued tap succeeded."""
        self._expire(now)
        op, value = request.get('op'), request.get('value')
        if op == 'status':
            if value is not None:
                state = self.receipts.get(value) if isinstance(value, str) else None
                return dict(ok=True, id=value, state=state) if state else DENIED
            return dict(ok=True, online=now < self.online_until, busy=bool(self.pending))
        if now >= self.online_until or self.pending or len(self.receipts) >= 30:
            return DENIED
        if not isinstance(value, str) or not (
                (op == 'tap' and LABEL.fullmatch(value) and value == value.strip()) or
                (op == 'scroll' and value in ('up', 'down'))):
            return DENIED
        key = secrets.token_hex(16)
        self.pending = dict(id=key, op=op, value=value)
        self.receipts[key] = 'pending'
        self.deadline = min(self.expires, now + 30)
        return dict(ok=True, id=key, state='pending')

    def phone(self, request, now):
        """Only the signed phone can open a session, approve a request or report its result."""
        kind = request.get('kind')
        if kind == 'remote-start' and not self.session and now < self.expires:
            self.session = secrets.token_hex(16)
            self.expires = now + 300
            self.online_until = now + 12
            return dict(ok=True, session=self.session)
        if not self.session or request.get('session') != self.session or now >= self.online_until:
            return DENIED
        self._expire(now)
        self.online_until = min(self.expires, now + 12)
        if kind == 'remote-next':
            return dict(ok=True, request=self.pending or None)
        key = request.get('id')
        if not self.pending or key != self.pending['id']:
            return DENIED
        state = self.receipts[key]
        if kind == 'remote-approve' and state == 'pending':
            self.receipts[key] = 'approved'
            return dict(ok=True, id=key)
        if kind == 'remote-result':
            result = request.get('result')
            allowed = ('declined', 'unavailable') if state == 'pending' else ('performed', 'unavailable')
            if result in allowed:
                self.receipts[key] = result
                self.pending = {}
                return dict(ok=True)
        return DENIED
