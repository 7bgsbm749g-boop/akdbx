"""A sanitized structural snapshot of one pin target, for test fixtures (0.65.0).

`akdbx capture-page-shape` records what the field rules and guards read about
one field: its tag, an allowlist of attributes, the computed styles the guards
read, geometry, its ancestors, the other controls of its form, the hit test at
its centre, and the named reasons (field_rules.DIAGNOSE) a pin would give. It
never reads a value, and the only page text it keeps is a label attribute
(``aria-label``). ARIA attributes that hold a value (``aria-valuenow``,
``aria-valuetext``) are never kept, and attribute values that look like an
email address or a long number are replaced. It returns origins, never a full
URL: a page or frame address can hold a private token. It runs on the CDP
route only, reads no vault data and works while the vault is locked.

A shape becomes a fixture under tests/page_shapes/ only after a person has
read it; raw captures belong in the evidence store, not in Git.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from . import browser_slots, card_processor
from .field_rules import DIAGNOSE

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

SCRIPT = r"""(selector) => {
  const ATTRIBUTES = __ATTRIBUTES__, STYLES = __STYLES__;
  // A value that may be personal (an email address, a long number) is not kept.
  const clean = value => /@|[0-9]{6,}/.test(value) ? '[redacted]' : value.slice(0, 128);
  function node(el) {
    const attributes = {};
    for (const a of Array.from(el.attributes).slice(0, 64)) {
      if (ATTRIBUTES.includes(a.name)) attributes[a.name] = clean(a.value);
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


def _origin(url):
    """The scheme, host and port only: a path or query can hold a private token (``--top-url-file``)."""
    parts = urlsplit(url)
    return f'{parts.scheme}://{parts.netloc.rpartition("@")[2]}'


def _frame_session(cdp, top, request, found):
    """The session that reaches the requested frame of this tab, as the card pin finds it.

    A frame in the tab's own process is in its frame tree; a frame of another
    site runs in its own process, a child target of the tab. Anything else
    (another tab's frame, a frame the tree no longer has) is not captured.
    """
    tree = cdp.call('Page.getFrameTree', session=top)['frameTree']
    if card_processor.document_url(tree['frame']) != request['top_url']:
        found.append('page-changed')
    pending = [tree]
    for _ in range(256):
        if not pending:
            break
        node = pending.pop()
        if node['frame']['id'] == request['frame_id']:
            if card_processor.document_url(node['frame']) != request['frame_url']:
                found.append('frame-changed')
            return top
        pending.extend(node.get('childFrames') or [])
    info = cdp.call('Target.getTargetInfo', dict(targetId=request['frame_id']))['targetInfo']
    if info.get('type') != 'iframe' or info.get('parentId') != request['page_id']:
        raise ShapeError()
    session = cdp.call('Target.attachToTarget', dict(targetId=request['frame_id'], flatten=True))['sessionId']
    frame = cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']
    if frame['id'] != request['frame_id']:
        raise ShapeError()
    if card_processor.document_url(frame) != request['frame_url']:
        found.append('frame-changed')
    return session


def capture(cards, request):
    """One target's shape and the reasons a pin of ``kind``/``field`` would give; no pin, no value."""
    from .browser_card import CardTargetError, relation_reason, secure_url
    request, profile, _ = browser_slots.select(request, cards.profile, cards.slots)
    allowed = {'action', 'shape_protocol', 'page_id', 'frame_id', 'top_url', 'frame_url', 'selector', 'kind', 'field'}
    if (set(request) - {'field_purpose', 'allow_autocomplete_off'} != allowed
            or request.get('shape_protocol') != PROTOCOL
            or type(request['shape_protocol']) is not int or request.get('kind') not in KINDS or profile is None
            or any(not isinstance(request.get(k), str) or not 0 < len(request[k]) <= 4096
                   for k in ('page_id', 'frame_id', 'selector', 'field', 'top_url', 'frame_url'))
            or 'field_purpose' in request and request['field_purpose'] != request['field']
            or 'allow_autocomplete_off' in request and (request['allow_autocomplete_off'] is not True
                                                        or 'field_purpose' not in request)):
        raise ShapeError()
    kind, found = request['kind'], []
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
            relation = card_processor.frame_kind(request['top_url'], request['frame_url'], cards.approved())
            reason = relation_reason(kind, relation)
            if reason:
                found.append(reason)
    cdp = cards.connector(profile)
    try:
        info = cdp.call('Target.getTargetInfo', dict(targetId=request['page_id']))['targetInfo']
        if info['type'] != 'page':
            raise ShapeError()
        if info['url'] != request['top_url']:
            found.append('page-changed')
        top = cdp.call('Target.attachToTarget', dict(targetId=request['page_id'], flatten=True))['sessionId']
        session = _frame_session(cdp, top, request, found)
        context = cdp.call('Page.createIsolatedWorld', dict(frameId=request['frame_id'], worldName='akdbx-shape-v1'),
                           session)['executionContextId']

        def run(script, arguments):
            result = cdp.call('Runtime.evaluate', dict(
                expression='(' + script + ')(' + ','.join(map(json.dumps, arguments)) + ')', contextId=context,
                silent=True, returnByValue=True, timeout=2000), session)
            if 'exceptionDetails' in result:
                raise ShapeError()
            return result.get('result', {}).get('value')
        shape = run(SCRIPT, [request['selector']])
        cross = _origin(request['frame_url']) != _origin(request['top_url'])
        diagnosed = run(DIAGNOSE, [request['selector'], kind, request['field'], request['frame_url'],
                                   request['top_url'], cross, request.get('field_purpose', False),
                                   request.get('allow_autocomplete_off', False)])
    finally:
        cdp.close()
    if not isinstance(shape, dict) or not isinstance(diagnosed, list):
        raise ShapeError()
    found.extend(r for r in diagnosed if isinstance(r, str))
    return dict(ok=True, shape=shape, reasons=list(dict.fromkeys(found))[:32],
                frame_origin=_origin(request['frame_url']), top_origin=_origin(request['top_url']))


def capabilities():
    return {'page_shape_protocol': PROTOCOL}
