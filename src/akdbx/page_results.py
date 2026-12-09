"""The reply to a private page's form, kept so that a page that lost it can ask again.

The shared page script sends a new random request ID with each form POST
(``X-Akdbx-Request``). The broker keeps its reply to that request for a while.
If the page does not get the reply (the network dropped, a proxy or the relay
ended the connection, or the broker's work outlasted the connection
deadline), it asks for it again: a GET of its own page URL, with its own
token, and the request ID in ``X-Akdbx-Result``. The answer's
``X-Akdbx-Result`` header says what the broker knows:

* ``done``: the kept reply, unchanged (its status and page);
* ``working``: the request still runs; the broker held the ask for up to
  ``WAIT`` seconds first, so the page asks again at once;
* ``none``: the request ended before any work, because its form did not
  arrive whole or its connection deadline ended it first; nothing changed;
* ``unknown``: the broker has no reply for this request ID, page and caller:
  it never got the request, the reply is older than ``KEEP_SECONDS``, the
  broker restarted, or the handler failed. Only then does the page say that
  the result is not confirmed.

A reply is bound to the page's path, token and caller identity, and to a
request ID that only the page knows, so another page or a caller with the same
link cannot read it. Unfinished requests are bounded by the broker's
connection slots, and at most ``KEEP`` finished replies are kept.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time

REQUEST_HEADER = 'X-Akdbx-Request'
RESULT_HEADER = 'X-Akdbx-Result'
# 128 random bits from the page, as 32 lower-case hex digits.
_REQUEST_ID = re.compile(r'[0-9a-f]{32}')
# How long one ask waits for a running request; the server also keeps it within the ask's deadline.
WAIT = 10.0
KEEP_SECONDS = 600.0
KEEP = 32


def request_id(value: object) -> str | None:
    """The request ID in a header value, or None when it is not one."""
    return value if isinstance(value, str) and _REQUEST_ID.fullmatch(value) else None


def _key(path: str, token: str, identity: str) -> bytes:
    return hashlib.sha256('\0'.join((path, token, identity)).encode('utf-8', 'surrogatepass')).digest()


class Request:
    """One form POST whose reply is kept."""

    __slots__ = ('rid', 'key', 'outcome', 'ended', 'reply', 'cut')

    def __init__(self, rid: str, key: bytes) -> None:
        self.rid = rid
        self.key = key
        self.outcome: str | None = None  # None while it runs, then 'done', 'none' or 'unknown'
        self.ended = 0.0
        self.reply: tuple[int, str, bytes] | None = None
        self.cut = False


class PageResults:
    """The kept replies of one broker's private pages, in memory only."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._changed = threading.Condition()
        self._requests: dict[str, Request] = {}

    def begin(self, rid: str, path: str, token: str, identity: str) -> Request | None:
        """Keep the reply of a new request; None when this request ID came before (it runs once)."""
        with self._changed:
            self._prune()
            if rid in self._requests:
                return None
            request = self._requests[rid] = Request(rid, _key(path, token, identity))
            return request

    def record(self, request: Request, status: int, content_type: str, body: bytes) -> None:
        """Keep the reply; called before it is written, so a closed connection does not lose it.

        The first reply is the request's result. A handler that sends an error page because the
        connection closed under that reply must not replace it (0.69.0).
        """
        with self._changed:
            if request.reply is None:
                request.reply = (int(status), content_type, bytes(body))

    def cut(self, request: Request) -> None:
        """The form did not arrive whole, so no work runs for it."""
        with self._changed:
            request.cut = True

    def finish(self, request: Request, *, raised: bool, expired: bool) -> None:
        """End a request. Without a kept reply, only a stop at the connection deadline is 'none'."""
        with self._changed:
            if request.cut or request.reply is None and expired and not raised:
                # The handlers check the deadline before any work, and a cut
                # form is refused: either way nothing changed.
                request.outcome, request.reply = 'none', None
            elif request.reply is not None:
                request.outcome = 'done'
            else:
                # The broker cannot say what this request did. The record stays, so its ID still runs once.
                request.outcome = 'unknown'
            request.ended = self._clock()
            if self._requests.get(request.rid) is request:
                # Kept in the order they end: the count limit drops the oldest to end,
                # not a long request that has just ended.
                self._requests[request.rid] = self._requests.pop(request.rid)
            self._changed.notify_all()
            self._prune()

    def answer(self, value: object, path: str, token: str, identity: str,
               wait: float | None = None) -> tuple[str, tuple[int, str, bytes] | None]:
        """What the broker knows about one request: ('done', reply), 'working', 'none' or 'unknown'."""
        rid = request_id(value)
        key = _key(path, token, identity)
        until = time.monotonic() + (WAIT if wait is None else wait)
        with self._changed:
            self._prune()
            request = self._requests.get(rid) if rid is not None else None
            if request is None or not hmac.compare_digest(request.key, key):
                return 'unknown', None
            while request.outcome is None:
                left = until - time.monotonic()
                if left <= 0:
                    return 'working', None
                self._changed.wait(left)
            return request.outcome, request.reply

    def _prune(self) -> None:
        # Called under the condition. Running requests stay: they hold a connection slot each.
        now = self._clock()
        finished = [rid for rid, request in self._requests.items() if request.outcome is not None]
        for rid in finished:
            if now - self._requests[rid].ended >= KEEP_SECONDS:
                del self._requests[rid]
        finished = [rid for rid, request in self._requests.items() if request.outcome is not None]
        for rid in finished[:max(0, len(finished) - KEEP)]:
            del self._requests[rid]
