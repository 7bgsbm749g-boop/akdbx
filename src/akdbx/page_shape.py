"""A sanitized structural snapshot of one pin target, for test fixtures (0.67.0).

`akdbx capture-page-shape` records what the field rules and guards read about
one field: its tag, an allowlist of attributes, the computed styles the guards
read, geometry, its ancestors, the other controls of its form, the hit test at
its centre, and the named reasons (field_rules.DIAGNOSE) a pin would give. It
never reads a value, and the only page text it keeps is a label attribute
(``aria-label``). ARIA attributes that hold a value (``aria-valuenow``,
``aria-valuetext``) are never kept. Free text with email addresses or
numbers is redacted even on surrounding controls. It returns origins, never a full
URL: a page or frame address can hold a private token. A page or frame that
no longer shows the requested URL gives its reason and no shape. It runs on
the CDP route only, reads no vault data and works while the vault is locked.

A shape becomes a fixture under tests/page_shapes/ only after a person has
read it; raw captures belong in the evidence store, not in Git.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import browser_slots, card_hit_test, card_processor
from .field_rules import DIAGNOSE, IDENTITY_FIELDS
from .identities import BDAY_FIELDS

PROTOCOL = 1
KINDS = ('username', 'password', 'card', 'identity', 'code')
ATTRIBUTES = ('id', 'name', 'type', 'autocomplete', 'role', 'data-testid', 'maxlength', 'pattern', 'inputmode',
              'hidden', 'disabled', 'readonly', 'inert', 'tabindex',
              # Structural ARIA only: the value attributes (aria-valuenow, aria-valuetext) hold what a field shows.
              'aria-label', 'aria-labelledby', 'aria-describedby', 'aria-hidden', 'aria-disabled', 'aria-readonly',
              'aria-required', 'aria-invalid', 'aria-haspopup', 'aria-expanded', 'aria-controls', 'aria-owns',
              'aria-autocomplete', 'aria-modal')
STYLES = ('display', 'visibility', 'opacity', 'position', 'transform', 'clip-path', 'filter', 'mask-image',
          'overflow', 'pointer-events', 'z-index', 'content-visibility', 'width', 'height')

SCRIPT = r"""(selector, frameURL, birth) => {
  // The document the broker checked, in the same call that reads it: a page that navigated meanwhile is not read.
  if (location.href !== frameURL) return {changed: true, top: window === window.top};
  const ATTRIBUTES = __ATTRIBUTES__, STYLES = __STYLES__;
  function node(el) {
    const attributes = {};
    for (const a of Array.from(el.attributes).slice(0, 64)) {
      // Date widgets can repeat a short number in a label, id or other
      // attribute. Keep only fixed control vocabulary in a birth date shape.
      if (birth && !(['type','role','inputmode','autocomplete'].includes(a.name) &&
          /^(date|number|text|tel|hidden|spinbutton|textbox|group|numeric|on|off|bday(-day|-month|-year)?)$/i.test(a.value)))
        continue;
      // Truncation can remove the character that identifies a private label.
      if (ATTRIBUTES.includes(a.name)) attributes[a.name] = a.value.length > 128 ? '[redacted]' : a.value;
    }
    const s = getComputedStyle(el), r = el.getBoundingClientRect(), style = {};
    for (const p of STYLES) style[p] = s.getPropertyValue(p).slice(0, 128);
    return {tag: el.tagName.toLowerCase(), attributes, style,
            rect: [r.left, r.top, r.width, r.height].map(Math.round), shadow: el.shadowRoot ? 'open' : null};
  }
  let all;
  try {
    all = document.querySelectorAll(selector);
  } catch {
    all = [];
  }
  if (all.length !== 1) return {matches: all.length};
  const el = all[0], ancestors = [];
  for (let a = el.parentElement; a && ancestors.length < 32; a = a.parentElement) ancestors.push(node(a));
  const r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
  const form = el.form ? Array.from(el.form.elements).slice(0, 64).filter(c => c !== el).map(node) : [];
  return {matches: 1, target: node(el), ancestors, form, viewport: [innerWidth, innerHeight],
          hit: hit === el ? 'target' : hit ? node(hit) : null, focused: document.activeElement === el,
          top: window === window.top};
}""".replace('__ATTRIBUTES__', json.dumps(ATTRIBUTES)).replace('__STYLES__', json.dumps(STYLES))


class ShapeError(Exception):
    pass


def _attribute(name, value):
    # A date widget can repeat even a single day in a neighbouring control's
    # attributes. Only structural numbers and fixed field tokens survive.
    if '@' in value:
        return '[redacted]'
    if not re.search(r'\d', value) or name in ('maxlength', 'tabindex') and re.fullmatch(r'-?[0-9]{1,5}', value):
        return value
    if name == 'autocomplete':
        tokens = re.findall(r'[^\t\n\f\r ]+', value)
        if tokens[0].lower().startswith('section-') and re.search(r'\d', tokens[0]):
            tokens[0] = 'section-redacted'
        if all(not re.search(r'\d', token) or token.lower() in IDENTITY_FIELDS for token in tokens):
            return ' '.join(tokens)
    return '[redacted]'


def sanitize(shape):
    """Filter each node before returning a shape and before printing a legacy broker's reply."""
    if shape is None:
        return True
    if not isinstance(shape, dict) or any(not isinstance(shape.get(k, []), list) for k in ('ancestors', 'form')):
        return False
    for node in (shape.get('target'), shape.get('hit'), *shape.get('ancestors', []), *shape.get('form', [])):
        if node is None or node == 'target':
            continue
        if not isinstance(node, dict) or not isinstance(node.get('attributes'), dict):
            return False
        node['attributes'] = {name: _attribute(name, value) for name, value in node['attributes'].items()
                              if name in ATTRIBUTES and isinstance(value, str)}
        # A computed filter, clip or mask URL can contain a private query
        # even when none of the element's attributes contain that text.
        if 'style' in node:
            if not isinstance(node['style'], dict):
                return False
            node['style'] = {name: '[redacted]' if 'url(' in value.lower() else value
                             for name, value in node['style'].items() if name in STYLES and isinstance(value, str)}
    return True


class _Unread(Exception):
    """The requested page or frame cannot be read as named: its reason, and no shape."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


# The card pin's frame-local point of the field (browser_card PIN_SCRIPT, cross-origin
# mode), for the merchant-side check; it never reads a value.
PROBE = r"""(selector) => {
  const all = document.querySelectorAll(selector);
  if (all.length !== 1) return null;
  const el = all[0];
  return {node() { return el; }, geometry() {
    const r = el.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
    return {x, y, width: innerWidth, height: innerHeight, rootX: x + scrollX, rootY: y + scrollY};
  }};
}"""


def _origin(url):
    """The scheme, host and port only: a path or query can hold a private token (``--top-url-file``)."""
    parts = urlsplit(url)
    return f'{parts.scheme}://{parts.netloc.rpartition("@")[2]}'


def _frame_session(cdp, top, request):
    """The session that reaches the requested frame of this tab, as the card pin finds it.

    A frame in the tab's own process is in its frame tree; a frame of another
    site runs in its own process, a child target of the tab. Anything else
    (another tab's frame, a frame the tree no longer has) is not captured.
    """
    tree = cdp.call('Page.getFrameTree', session=top)['frameTree']
    if card_processor.document_url(tree['frame']) != request['top_url']:
        raise _Unread('page-changed')
    pending = [tree]
    for _ in range(256):
        if not pending:
            break
        node = pending.pop()
        if node['frame']['id'] == request['frame_id']:
            if card_processor.document_url(node['frame']) != request['frame_url']:
                raise _Unread('frame-changed')
            return top
        pending.extend(node.get('childFrames') or [])
    info = cdp.call('Target.getTargetInfo', dict(targetId=request['frame_id']))['targetInfo']
    if info.get('type') != 'iframe':
        raise ShapeError()
    if info.get('parentId') != request['page_id']:
        # Drawn by another out-of-process frame: a frame of another site is between it and the page (as the pin).
        parent = cdp.call('Target.getTargetInfo', dict(targetId=info['parentId']))['targetInfo'] \
            if isinstance(info.get('parentId'), str) else {}
        if parent.get('type') == 'iframe':
            raise _Unread('frame-cross-site')
        raise ShapeError()
    session = cdp.call('Target.attachToTarget', dict(targetId=request['frame_id'], flatten=True))['sessionId']
    frame = cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']
    if frame['id'] != request['frame_id']:
        raise ShapeError()
    if card_processor.document_url(frame) != request['frame_url']:
        raise _Unread('frame-changed')
    return session


# The document is not the one read: no shape of it, and no further check.
CHANGED = frozenset({'page-changed', 'frame-changed'})
# Reasons after which the field has no point for the merchant page's hit test. A disabled field
# is not checked further (field_rules.shown), so its point is unknown too. A style reason keeps
# the field's point: the browser's hit test still finds it there (0.69.0).
NO_POINT = frozenset({'page-focus', 'selector-none', 'selector-many', 'field-disabled', 'field-hidden',
                      'field-offscreen', 'field-covered'})
# Reasons after which there is no one field to check.
NO_FIELD = frozenset({'selector-none', 'selector-many'})


def _closed_root(cdp, session, context, selector):
    """Whether a closed shadow root draws the field: the card, identity and code pins check it over CDP."""
    result = cdp.call('Runtime.evaluate', dict(expression='(' + PROBE + ')(' + json.dumps(selector) + ')',
                                                contextId=context, silent=True), session)
    obj = result.get('result', {}).get('objectId')
    if 'exceptionDetails' in result or not obj:
        return False
    return card_hit_test.closed_root(cdp, session, obj) is True


def _merchant_reason(cdp, top, session, context, request, point=True):
    """The card pin's merchant-side checks of a card frame, read only: a reason or None.

    The proof of the frame and its <iframe> owner on the merchant page run as in
    the pin; the browser's hit test at the field's mapped point only when the
    field has a point (``point``).
    """
    from .browser_card import CardTargetError, secure_url
    try:
        proof = card_processor.prove(cdp, top, request, secure_url, CardTargetError)
        guard, owner = card_processor.merchant_guard(cdp, top, request, proof, CardTargetError, 'frame-owner')
        if not point:
            return None
        result = cdp.call('Runtime.evaluate', dict(expression='(' + PROBE + ')(' + json.dumps(request['selector']) + ')',
                                                    contextId=context, silent=True), session)
        obj = result.get('result', {}).get('objectId')
        if 'exceptionDetails' in result or not obj:
            return None
        state = dict(session=session, obj=obj, top_session=top, guard=guard, proof=proof, owner_node=owner,
                     input_node=card_hit_test.retained_node(cdp, session, obj))
        # False: the merchant side refused; None: a cause in the field's own frame stays generic.
        return 'frame-owner' if card_processor.check(cdp, state, request, secure_url, CardTargetError) is False \
            else None
    except CardTargetError as exc:
        return exc.reason
    except ValueError:
        return None  # The field's node is out of reach: no named reason.


def capture(cards, request):
    """One target's shape and the reasons a pin of ``kind``/``field`` would give; no pin, no value."""
    from .browser_card import CardTargetError, checkout_relation, relation_reason, secure_url
    request, profile, _ = browser_slots.select(request, cards.profile, cards.slots)
    allowed = {'action', 'shape_protocol', 'page_id', 'frame_id', 'top_url', 'frame_url', 'selector', 'kind', 'field'}
    allowed |= card_processor.checkout_keys(request.get('kind'), request, ShapeError)
    if (set(request) - {'field_purpose', 'allow_autocomplete_off', 'phone_digit', 'of_last'} != allowed
            or request.get('shape_protocol') != PROTOCOL
            or type(request['shape_protocol']) is not int or request.get('kind') not in KINDS or profile is None
            or any(not isinstance(request.get(k), str) or not 0 < len(request[k]) <= 4096
                   for k in ('page_id', 'frame_id', 'selector', 'field', 'top_url', 'frame_url'))
            or 'field_purpose' in request and request['field_purpose'] != request['field']
            or 'field_purpose' in request and request['kind'] == 'identity' and request['field'] == 'tel-national'
            or 'allow_autocomplete_off' in request and (request['allow_autocomplete_off'] is not True
                                                        or 'field_purpose' not in request)):
        raise ShapeError()
    kind, found, relation = request['kind'], [], None
    # A box of a split phone-digit challenge (browser_identity): the pin's own options, the box rules.
    digit = False
    if {'phone_digit', 'of_last'} & set(request):
        from .browser_identity import digit_spec
        try:
            spec = digit_spec(request) if kind == 'identity' else None
        except CardTargetError:
            spec = None
        if spec is None:
            raise ShapeError()
        digit = dict(index=spec[0], count=spec[1])
    try:
        secure_url(request['top_url'])
        secure_url(request['frame_url'])
    except CardTargetError as exc:
        if exc.reason is None:
            raise ShapeError() from None
        found.append(exc.reason)
    else:
        # The frame rule of the card, identity and code pins (password frames have their own policy).
        # While the vault is locked the user's approved processor list is empty.
        if kind in ('card', 'identity', 'code'):
            relation = checkout_relation(kind, request, cards.approved())
            reason = relation_reason(kind, relation)
            if reason:
                found.append(reason)
    shape = None
    cdp = cards.connector(profile)
    try:
        info = cdp.call('Target.getTargetInfo', dict(targetId=request['page_id']))['targetInfo']
        if info['type'] != 'page':
            raise ShapeError()
        try:
            if info['url'] != request['top_url']:
                raise _Unread('page-changed')
            top = cdp.call('Target.attachToTarget', dict(targetId=request['page_id'], flatten=True))['sessionId']
            request = card_processor.resolve_frame(cdp, top, request, _Unread)
            session = _frame_session(cdp, top, request)
            context = cdp.call('Page.createIsolatedWorld', dict(frameId=request['frame_id'],
                               worldName='akdbx-shape-v1'), session)['executionContextId']

            def run(script, arguments):
                result = cdp.call('Runtime.evaluate', dict(
                    expression='(' + script + ')(' + ','.join(map(json.dumps, arguments)) + ')', contextId=context,
                    silent=True, returnByValue=True, timeout=2000), session)
                if 'exceptionDetails' in result:
                    raise ShapeError()
                return result.get('result', {}).get('value')
            shape = run(SCRIPT, [request['selector'], request['frame_url'], request['field'] in BDAY_FIELDS])
            if not isinstance(shape, dict):
                raise ShapeError()
            if shape.get('changed') is True:
                raise _Unread('page-changed' if shape.get('top') is True else 'frame-changed')
            cross = _origin(request['frame_url']) != _origin(request['top_url'])
            diagnosed = run(DIAGNOSE, [request['selector'], kind, request['field'], request['frame_url'],
                                       request['top_url'], cross, request.get('field_purpose', False),
                                       request.get('allow_autocomplete_off', False), digit])
            if not isinstance(diagnosed, list):
                raise ShapeError()
            diagnosed = [r for r in diagnosed if isinstance(r, str)]
            # The page cannot see a closed shadow root; the pins see it over CDP (0.69.0).
            if (kind in ('card', 'identity', 'code') and not (CHANGED | NO_FIELD) & set(diagnosed)
                    and _closed_root(cdp, session, context, request['selector'])):
                diagnosed.append('field-shadow')
            if relation in ('site', 'processor', 'address') and not CHANGED & set(diagnosed):
                # The card pin's checks of the frame's owner on the merchant page, also after a reason
                # of the field itself: a capture lists every reason.
                owner = _merchant_reason(cdp, top, session, context, request,
                                         point=not NO_POINT & set(diagnosed))
                if owner:
                    diagnosed.append(owner)
            if CHANGED & set(diagnosed):
                shape = None  # The document changed after it was read.
            found.extend(diagnosed)
        except _Unread as exc:
            found.append(exc.reason)
            shape = None
    finally:
        cdp.close()
    if not sanitize(shape):
        raise ShapeError()
    return dict(ok=True, shape=shape, reasons=list(dict.fromkeys(found))[:32],
                frame_origin=_origin(request['frame_url']), top_origin=_origin(request['top_url']))


def capabilities():
    return {'page_shape_protocol': PROTOCOL}
