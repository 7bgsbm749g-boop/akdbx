"""A sanitized structural snapshot of one pin target, for test fixtures (0.65.0).

`akdbx capture-page-shape` records what the field rules and guards read about
one field: its tag, an allowlist of attributes, the computed styles the guards
read, geometry, its ancestors, the other controls of its form, the hit test at
its centre, and the named reasons (field_rules.DIAGNOSE) a pin would give. It
never reads a value, and the only page text it keeps is a label attribute
(``aria-*``). Attribute values that look like an email address or a long
number are replaced. It runs on the CDP route only, reads no vault data and
works while the vault is locked.

A shape becomes a fixture under tests/page_shapes/ only after a person has
read it; raw captures belong in the evidence store, not in Git.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit, urlunsplit

from . import browser_slots
from .field_rules import DIAGNOSE

PROTOCOL = 1
KINDS = ('username', 'password', 'card', 'identity', 'code')
ATTRIBUTES = ('id', 'name', 'type', 'autocomplete', 'role', 'data-testid', 'maxlength', 'pattern', 'inputmode',
              'hidden', 'disabled', 'readonly', 'inert', 'tabindex')
STYLES = ('display', 'visibility', 'opacity', 'position', 'transform', 'clip-path', 'filter', 'mask-image',
          'overflow', 'pointer-events', 'z-index', 'content-visibility', 'width', 'height')

SCRIPT = r"""(selector) => {
  const ATTRIBUTES = __ATTRIBUTES__, STYLES = __STYLES__;
  // A value that may be personal (an email address, a long number) is not kept.
  const clean = value => /@|[0-9]{6,}/.test(value) ? '[redacted]' : value.slice(0, 128);
  function node(el) {
    const attributes = {};
    for (const a of Array.from(el.attributes).slice(0, 64)) {
      if (ATTRIBUTES.includes(a.name) || a.name.startsWith('aria-')) attributes[a.name] = clean(a.value);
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


def _bare(url):
    """The URL without its query and fragment: a fixture keeps the page's place, not its state."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, '', ''))


def capture(cards, request):
    """One target's shape and the reasons a pin of ``kind``/``field`` would give; no pin, no value."""
    from .browser_card import secure_url
    request, profile, _ = browser_slots.select(request, cards.profile, cards.slots)
    allowed = {'action', 'shape_protocol', 'page_id', 'frame_id', 'top_url', 'frame_url', 'selector', 'kind', 'field'}
    if (set(request) - {'field_purpose'} != allowed or request.get('shape_protocol') != PROTOCOL
            or type(request['shape_protocol']) is not int or request.get('kind') not in KINDS or profile is None
            or any(not isinstance(request.get(k), str) or not 0 < len(request[k]) <= 4096
                   for k in ('page_id', 'frame_id', 'selector', 'field'))
            or 'field_purpose' in request and request['field_purpose'] != request['field']):
        raise ShapeError()
    secure_url(request['top_url'])
    secure_url(request['frame_url'])
    cdp = cards.connector(profile)
    try:
        info = cdp.call('Target.getTargetInfo', dict(targetId=request['page_id']))['targetInfo']
        if info['type'] != 'page' or info['url'] != request['top_url']:
            raise ShapeError()
        session = cdp.call('Target.attachToTarget', dict(targetId=request['page_id'], flatten=True))['sessionId']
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
        cross = urlsplit(request['frame_url']).netloc != urlsplit(request['top_url']).netloc
        found = run(DIAGNOSE, [request['selector'], request['kind'], request['field'], request['frame_url'],
                               request['top_url'], cross, request.get('field_purpose', False), False])
    finally:
        cdp.close()
    if not isinstance(shape, dict) or not isinstance(found, list):
        raise ShapeError()
    return dict(ok=True, shape=shape, reasons=[r for r in found if isinstance(r, str)][:32],
                frame_url=_bare(request['frame_url']), top_url=_bare(request['top_url']))


def capabilities():
    return {'page_shape_protocol': PROTOCOL}
