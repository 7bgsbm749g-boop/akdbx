"""Named reasons for the checks that run before the broker reads a secret (0.67.0).

A pin refusal names its cause with one stable code from this table. Every code
here describes page or frame state that the agent can already see (focus, the
address, the frame chain, the field's own attributes, its visibility); none is
chosen after the broker resolves an entry, so no code depends on a secret.

Checks that do depend on the secret stay generic: a value that does not fit the
field, the delivery itself and every fill-time re-check answer only "target
unavailable, changed or unsupported" (target.failure). Add a code here only for
a check that runs before any entry is read.
"""
from __future__ import annotations

PROTOCOL = 1

REASONS = {
    'page-focus': 'the page does not have focus (bring the browser window to the front and show the tab)',
    'page-insecure': 'the page is not a secure (HTTPS) page',
    'page-changed': 'the page address is not the one in the request (read the page again)',
    'frame-changed': 'the frame is not the one in the request, or the frame tree changed (read the frames again)',
    'frame-cross-site': 'a frame between the page and the field is on another site',
    'frame-not-processor': ("the card frame is on another site that is not a listed payment processor "
                            "(`akdbx processors approve` asks the user to approve it)"),
    'frame-owner': "the frame's element on its parent page is hidden, covered or changed",
    'selector-none': 'the selector matches no element',
    'selector-many': 'the selector matches more than one element',
    'field-kind': 'the element cannot take this detail (for example, a password needs a masked password input)',
    'field-disabled': 'the field is disabled, read-only or inert',
    'field-hidden': 'the field is hidden (display, visibility, opacity, size or clip)',
    'field-offscreen': 'the field is outside the visible part of the page (scroll it into view)',
    'field-covered': 'another element covers the field',
    'field-style': ('a transform, clip, filter, mask or blend on the field or an element around it changes '
                    'how it is drawn'),
    'field-shadow': ('the field is drawn inside a closed shadow root, so the broker cannot check how it is '
                     'drawn'),
    'field-focus': 'the field does not have the keyboard focus (click the field first)',
    'field-form': 'the username and password fields are not in one form',
    'field-place': ('the box is not the one for this digit, or the page shows another number of boxes '
                    '(check --phone-digit and --of-last)'),
    'field-boxes': ('the page takes the code in one box for each digit, and this pin fills one field; focus the first '
                    'box and use a window pin on Linux or Windows (`akdbx pin-target --pid PID --window WINDOW`, then '
                    '`akdbx fill-sms-code MESSAGE --target WINDOW_PIN --target-url-file FILE`)'),
    'token-conflict': "the field's autocomplete token names another detail",
    'token-missing': ("the field has no autocomplete token for this detail; check the field on the page, "
                      "then name its purpose (a username field takes no purpose)"),
    'token-off': ("the field says autocomplete=off; check the field on the page, then name its purpose "
                  "and allow autocomplete=off"),
}


def code(value) -> str | None:
    """The code a page script reported, or None for anything not in the table."""
    return value if isinstance(value, str) and value in REASONS else None


def refusal(reason: str, kind: str = 'autofill') -> dict:
    """The broker's answer for one named pin refusal; nothing has been typed."""
    return {'ok': False, 'error': f'{kind} not started: {REASONS[reason]}; pin again', 'reason': reason,
            'delivery': 'not-started'}


def valid_refusal(response, kind: str) -> bool:
    """A named pin refusal for ``kind`` exactly as the broker builds it (refusal())."""
    reason = response.get('reason')
    return isinstance(reason, str) and reason in REASONS and response == refusal(reason, kind)


def explained(reasons) -> dict:
    """An --explain answer: every failed check, in order, with nothing armed."""
    found = list(dict.fromkeys(r for r in reasons if r in REASONS))
    return {'ok': True, 'explain': True, 'pinned': False, 'reasons': found,
            'messages': [REASONS[r] for r in found]}


OLD_BROKER = 'broker lacks named pin reasons and --explain; require broker 0.67.0 or newer'


def capabilities() -> dict:
    return {'pin_reason_protocol': PROTOCOL, 'pin_explain_protocol': PROTOCOL}


def supported(caps) -> bool:
    return type(caps.get('pin_explain_protocol')) is int and caps['pin_explain_protocol'] == PROTOCOL


def add_explain(parser) -> None:
    parser.add_argument('--explain', action='store_true',
                        help='run every check before the secret, arm nothing, and list each failed check by its '
                             'reason code (broker pin_explain_protocol 1)')


def valid_explained(response) -> bool:
    """An --explain answer: known codes only, nothing pinned."""
    found = response.get('reasons')
    return (set(response) == {'ok', 'explain', 'pinned', 'reasons', 'messages'} and response['explain'] is True
            and response['pinned'] is False and isinstance(found, list) and len(found) <= len(REASONS)
            and all(r in REASONS for r in found) and response['messages'] == [REASONS[r] for r in found])
