"""One frame rule for card fields: the merchant's site or a listed processor origin.

No card values or keyboard here. A card field may be in a document of:

* the top page's own origin (the in-page route in ``browser_card``);
* another HTTPS origin of the top page's own site: the same registrable domain
  under the vendored Public Suffix List, as logins use (``same-site-chain-v1``).
  This covers, for example, Amazon's ``apx-security.amazon.<domain>`` card frame
  under ``www.amazon.<domain>``;
* an exact HTTPS origin of a payment processor that hosts card inputs in its
  own frame: on the built-in list (``PROCESSOR_ORIGINS``, the data file
  ``card_processors.json``, changed only by a reviewed pull request or a
  trusted user's signed submission, then a release), or on the user's own
  list in the vault (``processor_list``), where only the user's approval on a
  private page with the master password adds an origin.

Every frame between the top page and the card frame must have the top page's own
origin, or be another HTTPS document of the top page's own site under the rule of
framed passwords (``password_frames.check_chain``: one registrable domain, no
opaque origin). The merchant-side guard below reads each of those documents.
Documents of one origin read each other, so one guard maps the field's point
through all of them in one task. No document reads one of another origin, so
each change of origin starts a guard of its own there, and only the point and the
viewport size go from one guard to the next. Inside the card frame, fields bind by
their standard autocomplete token or the agent's field purpose, the same rule as
in the merchant's own page; nothing depends on a vendor, a frame path or an input
table.
"""
import hashlib
import json
import re
from contextlib import contextmanager
from importlib import resources
from urllib.parse import urlsplit

from . import card_hit_test, password_frames
from .public_suffix import registrable_domain
from .target import Refusal, TargetError


PROTOCOL = 1
RULE = 'merchant-site-or-processor-origin-v1'
BUILT_IN_FILE = 'card_processors.json'


def processor_origin(value):
    """``value`` if it is an exact serialized HTTPS origin on a registrable domain, else None.

    The one rule for every processor list (built in, vault, submission): no
    path, query, user name or trailing slash, lower case, port 443 omitted, a
    DNS host that is not an IP address and not a public suffix.
    """
    try:
        if password_frames.canonical_origin(value) != value:
            return None
    except Exception:
        return None
    host = urlsplit(value).hostname
    # DNS names only: a wildcard or any other character is no one origin.
    if not host or not re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+', host):
        return None
    return value if registrable_domain(host) is not None else None


def load_built_in(text):
    """The origins of a built-in list document (``processor_records``); refuse anything malformed."""
    from .processor_records import parse
    origins, _ = parse(text)
    return tuple(record['origin'] for record in origins)


# The trust decision is the origin that receives the card number. Any page of a
# listed origin belongs to that processor, so no path or input table narrows it.
# Keep the list short; it changes only by review or a trusted signed submission.
PROCESSOR_ORIGINS = load_built_in(resources.files('akdbx').joinpath(BUILT_IN_FILE).read_text(encoding='utf-8'))


# Shared by the merchant iframe guard and the input's isolated-world checks.
# Rectangles and elementFromPoint cannot prove visual exposure through masks or
# filters or blending. A dialog may translate a card frame without changing its
# axes (a moved dialog). The offset is already included in getBoundingClientRect().
# One clip shape is provable: an ancestor's `clip-path: inset(...)` hides nothing
# of a node whose whole border box lies inside the inset rectangle (a side drawer
# that trims only its own shadow). The caller passes `clipped` to check that, and
# must also check `flatChain()` on that ancestor and everything above it. Only
# the extension route accepts it.
STYLE_GUARD = r'''function insetContains(value, owner, rect, style) {
  // Only px and % lengths: no calc(), no round corners, no reference box keyword.
  // Only an HTML block or atomic inline with one box: its reference box is then
  // its border box.
  const n = '-?(?:\\d+(?:\\.\\d+)?|\\.\\d+)(?:px|%)';
  const m = new RegExp('^inset\\((' + n + '(?: ' + n + '){0,3})\\)$').exec(value);
  if (!m || owner.namespaceURI !== 'http://www.w3.org/1999/xhtml' || owner.getClientRects().length !== 1 ||
      !['block','flow-root','flex','grid','inline-block','inline-flex','inline-grid'].includes(style.display))
    return false;
  // A scale the DOM walk cannot see (a shadow-tree wrapper) changes the
  // rendered size against the layout size. Allow only rounding, and widen each
  // inset by that much.
  const box = owner.getBoundingClientRect(), px = k => parseFloat(style.getPropertyValue(k));
  const extra = style.boxSizing === 'border-box' ? [0, 0] :
    [px('padding-left') + px('padding-right') + px('border-left-width') + px('border-right-width'),
     px('padding-top') + px('padding-bottom') + px('border-top-width') + px('border-bottom-width')];
  const width = px('width') + extra[0], height = px('height') + extra[1], slack = 0.001;
  if (!(width > 0 && height > 0 && Math.abs(box.width - width) <= slack * width &&
        Math.abs(box.height - height) <= slack * height)) return false;
  const [top, right=top, bottom=top, left=right] = m[1].split(' ');
  const length = (v, size) => {
    const used = v.endsWith('%') ? parseFloat(v) * size / 100 : parseFloat(v);
    return used + slack * Math.abs(used);
  };
  const t = length(top, height), r = length(right, width);
  const b = length(bottom, height), l = length(left, width);
  return [t, r, b, l, rect.left, rect.right, rect.top, rect.bottom].every(Number.isFinite) &&
    rect.left >= box.left + l && rect.right <= box.right - r &&
    rect.top >= box.top + t && rect.bottom <= box.bottom - b;
}
// A translation moves an element and its clip together, and
// getBoundingClientRect() includes it; scaling, rotation, perspective, a
// motion path or zoom would make the inset lengths differ from screen pixels.
// So would an SVG viewport around a foreignObject, and a shadow tree into which
// the element is slotted: its wrappers are not in the parentElement chain. Only
// the extension can see closed shadow roots, so the CDP page script has no such accessor
// and never accepts an inset: a closed wrapper that mirrors the
// element keeps its size but swaps the edges an inset clips (issue #69).
function flatChain(element, style, shadowRootOf) {
  const transform = style.getPropertyValue('transform').trim();
  if (transform !== '' && transform !== 'none') {
    if (!transform.startsWith('matrix(')) return false;
    const m = new DOMMatrixReadOnly(transform);
    if (!(m.is2D && m.a === 1 && m.b === 0 && m.c === 0 && m.d === 1)) return false;
  }
  const parent = element.parentElement;
  return element.namespaceURI === 'http://www.w3.org/1999/xhtml' && element.assignedSlot === null &&
    typeof shadowRootOf === 'function' && (parent === null || parent.shadowRoot === null && shadowRootOf(parent) === null) &&
    ['rotate','scale','perspective','offset-path'].every(k =>
      ['', 'none'].includes(style.getPropertyValue(k).trim())) &&
    ['', '1'].includes(style.getPropertyValue('zoom').trim()) && (element.currentCSSZoom ?? 1) === 1;
}
// The element that draws `node` (issue #69): the slot it is assigned to in its parent's shadow
// root, else its parent, and at the top of a shadow tree that tree's host. The DOM getters come
// from the prototypes, so a form control named `assignedSlot` or `parentElement` cannot steer the
// walk. A closed root hides its slot (assignedSlot is null); with `shadowRootOf` (the extension
// route) the slot is found in that root, and false means no slot draws the node. The CDP route
// cannot see closed roots: card_hit_test.closed_shadow refuses them there.
const domGet = (proto, name) => Object.getOwnPropertyDescriptor(proto, name).get;
const slotOf = domGet(Element.prototype, 'assignedSlot'), parentOf = domGet(Node.prototype, 'parentElement');
const containerOf = domGet(Node.prototype, 'parentNode'), hostOf = domGet(ShadowRoot.prototype, 'host');
const namespaceOf = domGet(Element.prototype, 'namespaceURI');
function drawnBy(node, shadowRootOf=null) {
  let slot = slotOf.call(node);
  const parent = parentOf.call(node);
  // Only HTML elements host shadow roots (chrome.dom refuses an SVG element).
  const closed = !slot && parent && typeof shadowRootOf === 'function' &&
    namespaceOf.call(parent) === 'http://www.w3.org/1999/xhtml' ? shadowRootOf(parent) : null;
  if (closed) {
    slot = Array.from(closed.querySelectorAll('slot')).find(s => s.assignedNodes().includes(node));
    if (!slot) return false;
  }
  if (slot || parent) return slot || parent;
  try {
    return hostOf.call(containerOf.call(node));
  } catch {
    return null;  // The document element: its container is the document, not a shadow root.
  }
}
// The style guard on every element that draws `node`: true when no ancestor's style hides,
// moves or distorts it, false when one does, null when the walk cannot finish (a closed
// shadow root with no slot for it, or a tree deeper than 64). `note` gets the style that
// refused as text (styleText). An ancestor's clip-path inset
// that holds the node's whole border box is accepted; from that ancestor up, nothing may
// scale, rotate or reparent it. The card, identity and code pins and their diagnosis share it.
function styleChain(node, owner, forbidTransform=false, shadowRootOf=null, note=null) {
  const rect = node.getBoundingClientRect();
  let ancestor = node, flat = false;
  for (let i = 0; ancestor !== null; ++i, ancestor = drawnBy(ancestor, shadowRootOf)) {
    if (ancestor === false || i >= 64) return null;
    const style = owner.defaultView.getComputedStyle(ancestor), clipper = ancestor;
    let inset = false;
    const clipped = value => inset = insetContains(value, clipper, rect, style);
    // A frame may be in a moved dialog: a 2D translation keeps its axes, as in the card guard.
    if (!supportedStyle(style,forbidTransform,forbidTransform,clipped,note && (k => note(styleText(style,k,clipper)))))
      return false;
    flat = flat || inset;
    if (flat && !flatChain(ancestor, style, shadowRootOf)) return false;
  }
  return true;
}
// Where an <iframe> draws its page, in its own CSS pixels: inside its border and its padding.
function pageArea(frame) {
  const style = frame.ownerDocument.defaultView.getComputedStyle(frame);
  const [left, top, right, bottom] = ['left','top','right','bottom'].map(k =>
    parseFloat(style.getPropertyValue('padding-' + k)) || 0);
  return {left:frame.clientLeft + left, top:frame.clientTop + top,
    width:Math.round(frame.clientWidth - left - right), height:Math.round(frame.clientHeight - top - bottom)};
}
// Page markup for a refusal: bounded and printable (reasons.split checks it again).
const pageText = text => text.replace(/[^ -~]+/g, '?').slice(0, 100);
const tagOf = element => '<' + domGet(Element.prototype, 'localName').call(element) + '>';
// A URL in a style can hold a private query, so it is left out.
const styleText = (style, property, element) =>
  pageText(property + ': ' + style.getPropertyValue(property).trim().replace(/url\(.*/is, 'url(...)')).slice(0, 80) +
  ' on ' + pageText(tagOf(element)).slice(0, 16);
// Filters that change no pixel, and a drop shadow, which is drawn behind the element.
const FILTER = '(?:blur\\(0px\\)|(?:brightness|contrast|saturate|opacity)\\(1\\)|(?:grayscale|sepia|invert)\\(0\\)|' +
  'hue-rotate\\(0deg\\)|drop-shadow\\((?:[^()]|\\([^()]*\\))*\\))';
const PLAIN_FILTER = new RegExp('^' + FILTER + '(?: ' + FILTER + ')*$');
// Whether this style neither hides, moves nor distorts what the element draws. `note` gets the
// property that does. Not in the lists, because they cannot: `backdrop-filter` changes only what
// is behind the element, and `perspective` only moves descendants with a depth (a 3D transform
// or translation), which `mapping` refuses on every element below.
function supportedStyle(style, mapping=false, allowTranslation=false, clipped=null, note=null) {
  const get = k => style.getPropertyValue(k).trim();
  const hidden = {display:v => v === 'none', visibility:v => v !== 'visible', opacity:v => Number(v) === 0,
    'content-visibility':v => v === 'hidden', 'mix-blend-mode':v => v !== '' && v !== 'normal'};
  const visual=['filter','clip','clip-path','mask-image','-webkit-mask-image',
                '-webkit-mask-box-image-source','mask-border-source'];
  const geometry=mapping ? ['transform','rotate','translate','scale','offset-path'] : [];
  const wrong = Object.keys(hidden).find(k => hidden[k](get(k))) ?? [...visual,...geometry].find(k => !plain(k));
  if (wrong !== undefined && note) note(wrong);
  return wrong === undefined;
  function plain(k) {
    const value=get(k);
    if (k === 'filter' && PLAIN_FILTER.test(value) || k === 'scale' && value === '1' || k === 'rotate' && value === '0deg')
      return true;
    if (clipped && k === 'clip-path' && value.startsWith('inset(')) return clipped(value);
    if (allowTranslation && k === 'transform' && value.startsWith('matrix(')) {
      const m = new DOMMatrixReadOnly(value);
      return m.is2D && m.a === 1 && m.b === 0 && m.c === 0 && m.d === 1 &&
        Number.isFinite(m.e) && Number.isFinite(m.f);
    }
    if (allowTranslation && k === 'translate' && value !== '' && value !== 'none') {
      // Two lengths at most: a third one is a depth.
      const length = '(?:-?(?:\\d+(?:\\.\\d+)?|\\.\\d+)(?:px|%)|calc\\([-+*/ .\\d%px()]+\\))';
      return new RegExp('^' + length + '(?: ' + length + ')?$').test(value);
    }
    return value === '' || value === 'none' || k === 'clip' && value === 'auto';
  }
}'''


def document_url(frame):
    """CDP Frame splits hash routes from the URL; TargetInfo does not."""
    url = frame['url']
    fragment = frame.get('urlFragment', '')
    if not isinstance(url, str) or not isinstance(fragment, str):
        raise ValueError('invalid browser frame URL')
    if not fragment:
        return url
    if not fragment.startswith('#'):
        raise ValueError('invalid browser frame fragment')
    if '#' in url:
        if url[url.index('#'):] != fragment:
            raise ValueError('conflicting browser frame fragment')
        return url
    return url + fragment


def https_origin(url, *, limit=4096):
    """The exact serialized HTTPS origin of a URL (no user name, port 443 omitted), else None."""
    if (not isinstance(url, str) or not 0 < len(url) <= limit or not url.isascii() or '\\' in url
            or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        return None
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    host = parsed.hostname
    if (parsed.scheme != 'https' or not host or parsed.username is not None or parsed.password is not None
            or port == 0):
        return None
    return 'https://' + (f'[{host}]' if ':' in host else host) + ('' if port in (None, 443) else f':{port}')


def checkout_keys(kind, request, error):
    """Validate optional checkout pin fields before contacting a browser."""
    from .identities import BDAY_FIELDS
    keys = set(request) & {'address_processor', 'frame_url_sha256'}
    if 'address_processor' in keys and (
            kind != 'identity' or request['address_processor'] is not True or not request.get('frame_url')
            or 'phone_digit' in request or 'of_last' in request or request.get('field') in BDAY_FIELDS):
        raise error()
    if 'frame_url_sha256' in keys:
        digest, origin = request['frame_url_sha256'], request.get('frame_url')
        if (kind not in ('identity', 'card') or not isinstance(digest, str)
                or not re.fullmatch('[0-9a-f]{64}', digest) or not origin or https_origin(origin) != origin):
            raise error()
    return keys


def resolve_frame(cdp, session, request, error):
    """Recover a long URL only from browser facts, then use the normal exact checks throughout."""
    if 'frame_url_sha256' not in request:
        return request
    from .page_url import FRAME_LIMIT, LIMIT
    pending = [cdp.call('Page.getFrameTree', session=session)['frameTree']]
    for _ in range(256):
        if not pending:
            # An out-of-process frame. prove() then checks that it is in this tab.
            info = cdp.call('Target.getTargetInfo', {'targetId': request['frame_id']})['targetInfo']
            if info.get('type') != 'iframe':
                raise error('frame-changed')
            url = info.get('url')
            break
        node = pending.pop()
        if node['frame']['id'] == request['frame_id']:
            url = document_url(node['frame'])
            break
        pending.extend(node.get('childFrames', []))
    else:
        raise error('frame-changed')
    if (https_origin(url, limit=FRAME_LIMIT) != request['frame_url'] or len(url) <= LIMIT
            or hashlib.sha256(url.encode('ascii')).hexdigest() != request['frame_url_sha256']):
        raise error('frame-changed')
    return dict(request, frame_url=url)


def approved_covers(origin, approved):
    """True when the user's approved list covers this exact HTTPS origin.

    One approval is for the processor's whole site: an approved origin covers
    every HTTPS origin of its registrable domain on the default port (a
    processor's payment, session and card hosts). The origin itself always
    passes; an approved origin with a port covers only itself, and a host with
    no registrable domain is never covered by another. The built-in list stays
    exact: see ``PROCESSOR_ORIGINS``.
    """
    if origin in approved:
        return True
    parsed = urlsplit(origin)
    site = registrable_domain(parsed.hostname)
    if site is None or parsed.port is not None:
        return False
    for line in approved:
        other = urlsplit(line)
        if other.port is None and registrable_domain(other.hostname) == site:
            return True
    return False


def address_allowed(top_url, frame_url, approved):
    """A separate opt-in for a trusted processor origin (built-in, or covered by an approval). No grant
    to the top page's sibling sites."""
    from .page_url import FRAME_LIMIT
    origin = https_origin(frame_url, limit=FRAME_LIMIT)
    return (origin is not None and origin != https_origin(top_url)
            and (origin in PROCESSOR_ORIGINS or approved_covers(origin, approved)))


def frame_kind(top_url, frame_url, approved=()):
    """How a card frame relates to the top page.

    'merchant': the top page's own origin; 'site': another origin of the top
    page's registrable domain; 'processor': a processor origin on the built-in
    list or covered by ``approved`` (the user's vault list, ``approved_covers``); None refuses (not HTTPS,
    another site, or a host with no registrable domain such as an IP, which
    then needs the exact top origin).
    """
    top, frame = https_origin(top_url), https_origin(frame_url)
    if top is None or frame is None:
        return None
    if frame == top:
        return 'merchant'
    site = registrable_domain(urlsplit(frame).hostname)
    if site is not None and site == registrable_domain(urlsplit(top).hostname):
        return 'site'
    return 'processor' if frame in PROCESSOR_ORIGINS or approved_covers(frame, approved) else None


# Executed on the actual iframe element in its merchant parent's isolated world.
# Retain the owner element, parent, document and same-origin ancestor chain.
# Only coordinates and booleans cross contexts; no card value enters this guard.
# `documents`: 0 maps the point to the tab's top page, whose URL is topURL. A number
# maps it through that many documents of the iframe's own origin, to the outermost
# one, whose URL is then topURL: a frame of another origin of the site holds that
# document, and a guard in its parent goes on from the returned point.
# `between`: the iframe holds a frame between the top page and the card frame. The
# caller proved which iframe that is and holds the password route's OWNER_GUARD on it,
# so its src need not name the document, as for a frame of the top page's origin.
GUARD = r'''function(frameURL, topURL, shadowRootOf=null, owned=false, documents=0, between=false, proved=false) {
  __STYLE_GUARD__
  const frame = this, doc = document, parent = frame.parentElement;
  if (!(frame instanceof HTMLIFrameElement) || frame.getRootNode() !== doc) return null;
  const childWindow = frame.contentWindow;
  const source = frame.src;
  const attributes = ['src','srcdoc','sandbox','name'].map(k => frame.getAttribute(k));
  // A hosted card page may be POSTed into a named, initially blank iframe. The
  // browser ancestry/URL proof still attests the loaded document. Also retain
  // the unique merchant POST form (method post, target = the iframe's name,
  // action = the exact frame URL) rather than trusting a blank src. An iframe
  // with a src keeps the exact-src rule.
  // `owned`: the caller already proved that this iframe holds the card frame's
  // window (the extension's owner probe: a fresh nonce posted into each child
  // window, heard only by the card frame). A hosted card page that navigated
  // inside its iframe after load (a redirect to a session URL) then binds by
  // that proof, and its src need only be an HTTPS URL: the caller reports the
  // src's origin, and the broker accepts it only on the frame document's own
  // site (registrable domain).
  // `proved`: the browser itself named this iframe as the card frame's owner
  // (CDP DOM.getFrameOwner). Its src stays the exact frame URL.
  // With either proof the src may also be a blob: URL of this document's own
  // origin: a page can write a small document, show it in the iframe and let it
  // open the card page (a form post). Only a document of that origin can create
  // such a URL, so it says that this page put the frame there. A sandbox without
  // both allow-scripts and allow-same-origin refuses, as for framed logins: there
  // the page shows a document that it does not trust, and that document (a link
  // in it is enough) may have opened the card page.
  // Without a proof the src says nothing about the document in the iframe.
  // No src, or any other one, refuses here.
  // The prototype getters: a form control named action, method or target (or an
  // element named forms) must not hide the real values.
  const formGet = name => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get;
  const formMethod = formGet('method'), formTarget = formGet('target'), formAction = formGet('action');
  const docForms = Object.getOwnPropertyDescriptor(Document.prototype, 'forms').get;
  function postForms() {
    const all = docForms.call(doc);
    if (!frame.name || all.length > 64) return [];
    return Array.from(all).filter(f => formMethod.call(f) === 'post' &&
      formTarget.call(f) === frame.name && formAction.call(f) === frameURL);
  }
  function secure(a) {
    try {
      return new URL(a).protocol === 'https:';
    } catch {
      return false;
    }
  }
  function ownBlob(a) {
    try {
      const url = new URL(a);
      return url.protocol === 'blob:' && location.protocol === 'https:' && url.origin === location.origin &&
        (!frame.hasAttribute('sandbox') || ['allow-scripts','allow-same-origin'].every(t => frame.sandbox.contains(t)));
    } catch {
      return false;
    }
  }
  const posted = !owned && !between && (source === '' || source === 'about:blank');
  const forms = posted ? postForms() : [];
  if (between ? !secure(frameURL) : owned ? !secure(source) && !ownBlob(source) || !secure(frameURL) :
      posted ? forms.length !== 1 :
      source !== frameURL && !(proved && ownBlob(source) && secure(frameURL))) return null;
  const post = forms[0], postParent = post?.parentElement;
  const postAttributes = post ? ['method','target','action'].map(k=>post.getAttribute(k)) : null;
  const ancestors = [];
  let view = window;
  for (let i=0;; ++i) {
    // A document of another origin throws here: the caller then has no guard.
    if (i >= 16 || view.location.origin !== (documents ? location : window.top.location).origin) return null;
    const last=documents ? i === documents-1 : view === view.top;
    if (documents && view === view.top) return null;
    const owner=last ? null : view.frameElement;
    if (!last && !owner) return null;
    ancestors.push({view, doc:view.document, url:view.location.href,
      root:view.document.documentElement, owner, ownerParent:owner?.parentElement,
      attributes:owner ? ['src','srcdoc','sandbox','name'].map(k=>owner.getAttribute(k)) : null});
    if (last) break;
    view = view.parent;
  }
  // What the last check() refused, for the refusal of a pin: fixed words, or a style or tag of the page.
  let why = '';
  const no = text => { why = text; return false; };
  function shown(node, owner) {
    for (let e=node, i=0; e !== null; e=drawnBy(e, shadowRootOf), ++i) {
      if (e === false || i >= 64) return no('an element around it cannot be read');
      const s=owner.defaultView.getComputedStyle(e);
      if (!supportedStyle(s, true, true, null, k => no(styleText(s, k, e)))) return false;
      if (e.hasAttribute('inert')) return no('inert on ' + pageText(tagOf(e)));
    }
    return owner.visibilityState === 'visible' || no('the page is not visible');
  }
  return {node() { return frame; }, why() { return why; }, check(point) {
    why = '';
    if (!point || view.location.href !== topURL || !frame.isConnected ||
        frame.ownerDocument !== doc || frame.getRootNode() !== doc ||
        frame.parentElement !== parent || frame.contentWindow !== childWindow ||
        frame.src !== source || frame.hasAttribute('srcdoc') ||
        attributes.some((v,i) => frame.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v))
      return no('the frame element changed');
    // On a scaled screen or a zoomed page the browser rounds the box and its page to CSS pixels
    // on their own, so an unchanged frame can differ by one.
    const area = pageArea(frame);
    if (!(Math.abs(area.width - point.width) <= 1 && Math.abs(area.height - point.height) <= 1))
      return no(`its box is ${area.width}x${area.height} and its page ${Number(point.width)}x${Number(point.height)}`);
    if (!Number.isFinite(point.x) || !Number.isFinite(point.y) ||
        point.x < 0 || point.y < 0 || point.x >= point.width || point.y >= point.height)
      return no('the field is outside the frame');
    if (posted && (!post.isConnected || post.ownerDocument !== doc ||
        post.getRootNode() !== doc || post.parentElement !== postParent ||
        postAttributes.some((v,i)=>post.getAttribute(['method','target','action'][i]) !== v) ||
        postForms().length !== 1 || postForms()[0] !== post)) return no('the form that loads the frame changed');
    for (const a of ancestors) {
      if (a.view.document !== a.doc || a.doc.documentElement !== a.root ||
          a.view.location.href !== a.url || a.view !== view && a.view.frameElement !== a.owner)
        return no('a page around the frame changed');
      if (a.owner && (a.owner.parentElement !== a.ownerParent ||
          a.attributes.some((v,i)=>a.owner.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v)))
        return no('a frame element around it changed');
    }
    let ownerFrame=frame, x=point.x, y=point.y;
    for (const a of ancestors) {
      if (!ownerFrame || !shown(ownerFrame,a.doc)) return false;
      if (!ownerFrame.offsetWidth || !ownerFrame.offsetHeight) return no('the frame has no size');
      const box=ownerFrame.getBoundingClientRect(), inside=pageArea(ownerFrame);
      x=box.left+(inside.left+x)*box.width/ownerFrame.offsetWidth;
      y=box.top+(inside.top+y)*box.height/ownerFrame.offsetHeight;
      const hit=a.doc.elementFromPoint(x,y);
      if (hit !== ownerFrame) return no(hit ? 'covered by ' + pageText(tagOf(hit)) :
        'the field is outside the visible part of the page');
      if (a.view === view) return {x,y,width:view.innerWidth,height:view.innerHeight,
        rootX:x+view.scrollX,rootY:y+view.scrollY};
      ownerFrame=a.owner;
    }
    return false;
  }};
}'''.replace('__STYLE_GUARD__', STYLE_GUARD)


def _object(result, error):
    obj = result.get('result', {})
    if 'exceptionDetails' in result or obj.get('subtype') == 'null' or not obj.get('objectId'):
        raise error()
    return obj['objectId']


MAX_PARENTS = 16


@contextmanager
def _named(error, default=None):
    """A refusal of the framed password code as this route's error, with its reason or the ``default``."""
    try:
        yield
    except TargetError as exc:
        raise error(exc.reason if isinstance(exc, Refusal) else default) from None


def merchant_documents(parents, request, secure_url, error):
    """The rule for every document from the top page to the card frame's parent.

    Each has the top page's origin, or all of them are HTTPS documents of one
    registrable domain: the framed password rule, with its browser facts. A frame
    of another origin that this rule does not take is one of another site.
    """
    if not parents or len(parents) > MAX_PARENTS:
        raise error('frame-cross-site')
    top, origins = secure_url(request['top_url']), [secure_url(document_url(p['frame'])) for p in parents]
    if any(origin != top for origin in origins):
        with _named(error, 'frame-cross-site'):
            password_frames.check_chain(parents, request['top_url'], parents[-1]['frame'].get('securityOrigin'))


def _attach(cdp, request, frames, sessions):
    """Reach a card frame that the tab's own process does not draw.

    Adds its frames and sessions to the tab's own. Usually the frame is a direct
    child target of the tab. Else another out-of-process frame draws it, or holds
    the frame that does: the framed password route's walk finds those.
    """
    page, wanted = request['page_id'], request['frame_id']
    targets = cdp.call('Target.getTargets')['targetInfos']
    if any(t.get('targetId') == wanted and t.get('type') == 'iframe' and t.get('parentId') == page for t in targets):
        session = cdp.call('Target.attachToTarget', {'targetId':wanted,'flatten':True})['sessionId']
        password_frames.add_tree(frames, cdp.call('Page.getFrameTree', session=session)['frameTree'], session, wanted)
        sessions[wanted] = session
        return
    found, reached = password_frames.forest(cdp, sessions[page], page)
    used = {hop['target'] for hop in password_frames.chain(found, wanted, MAX_PARENTS)}
    for target, session in reached.items():
        if target in used:
            sessions[target] = session
        elif target != page:
            password_frames.detach(cdp, session)
    frames.clear()
    frames.update(found)


def reach(cdp, sessions, request, error):
    """The documents from the tab's top page to the requested frame: one record for each.

    Only browser facts count: the frame trees and targets, never the page. A
    record has the ``frame``, its ``session`` and the ``target`` that draws it.
    ``sessions`` maps a target to its session. It starts with the tab's own and
    gains those of the out-of-process frames on the way; a later call uses them again.

    A same-site frame is usually drawn in the merchant's own process: the tab's
    session reaches it. A frame of another site, or one whose origin asks for its
    own process, is an out-of-process target. Any frame on the way can be either.
    """
    with _named(error):
        frames, page = {}, request['page_id']
        for target, session in sessions.items():
            tree = cdp.call('Page.getFrameTree', session=session)['frameTree']
            if target == page and document_url(tree['frame']) != request['top_url']:
                raise error('page-changed')
            password_frames.add_tree(frames, tree, session, target)
        if request['frame_id'] not in frames:
            _attach(cdp, request, frames, sessions)
        path = password_frames.chain(frames, request['frame_id'], MAX_PARENTS)
    if path[0]['target'] != page or document_url(path[-1]['frame']) != request['frame_url']:
        raise error('frame-changed')
    for parent, child in zip(path, path[1:]):
        if child['target'] == parent['target']:
            continue
        info = cdp.call('Target.getTargetInfo', {'targetId':child['target']})['targetInfo']
        if (info.get('type') != 'iframe' or child['frame']['id'] != child['target']
                or info.get('url') != document_url(child['frame']) or info.get('parentId') != parent['target']
                or info.get('parentFrameId') != parent['frame']['id']):
            raise error('frame-changed')
    return path


def prove(cdp, sessions, request, secure_url, error):
    """Prove the card frame and every document above it (``reach``): ``(proof, path)``.

    A later call with the same ``sessions`` must give the same ``proof``.
    """
    path = reach(cdp, sessions, request, error)
    merchant_documents(path[:-1], request, secure_url, error)
    return tuple((hop['frame']['id'], document_url(hop['frame']), hop['frame'].get('parentId'), hop['target'])
                 for hop in path), path


def _runs(parents):
    """The documents above the card frame, split where the origin changes.

    The innermost run comes first; each run lists its outermost document first.
    """
    runs = []
    for hop in parents:
        origin = https_origin(document_url(hop['frame']))
        if not runs or runs[-1][0] != origin:
            runs.append((origin, []))
        runs[-1][1].append(hop)
    return [run for _, run in reversed(runs)]


def merchant_guards(cdp, path, request, error, reason=None, *, track=True):
    """The guards on the <iframe> elements above the card frame: ``(guards, owners)``.

    One guard for each run of documents of one origin, innermost first; a card frame
    whose parents all have the top page's origin has one. Each is in the isolated
    world of the document that holds the <iframe> of the card frame, or of the frame
    where the next inner run ends. ``owners``: the framed password route's guards on
    those latter elements. With ``track`` they notice a change that is undone
    later, and the caller must release them (``password_frames.release_guards``).
    ``reason``: the refusal when an owner is not the frame element it must be.
    """
    guards, owners, child, runs = [], [], path[-1], _runs(path[:-1])
    try:
        for run in runs:
            parent, outer = run[-1], run[0]
            session, whole, between = parent['session'], run is runs[-1], child is not path[-1]
            if between:
                try:
                    password_frames.owner_guards(cdp, (parent, child), track, owners)
                except TargetError:
                    raise error(reason) from None
            context = cdp.call('Page.createIsolatedWorld',
                {'frameId':parent['frame']['id'],'worldName':'akdbx-card-parent-v1'},session)['executionContextId']
            owner = cdp.call('DOM.getFrameOwner',{'frameId':child['frame']['id']},session)['backendNodeId']
            node = cdp.call('DOM.resolveNode',{'backendNodeId':owner,'executionContextId':context},session)['object']['objectId']
            arguments = [document_url(child['frame']), request['top_url'] if whole else document_url(outer['frame']),
                         None, False, 0 if whole else len(run), between, True]
            result = cdp.call('Runtime.callFunctionOn', {'objectId':node, 'functionDeclaration':GUARD,
                'arguments':[{'value':value} for value in arguments], 'silent':True},session)
            obj = result.get('result', {})
            if 'exceptionDetails' in result or obj.get('subtype') == 'null' or not obj.get('objectId'):
                raise error(reason)
            above = path[path.index(outer)-1] if not whole else None
            guards.append({'session':session, 'obj':obj['objectId'], 'owner':owner, 'frame':parent['frame']['id'],
                           # The browser's hit test runs in the coordinates of a target's root document.
                           'root':whole or above['target'] != outer['target']})
            child = outer
    except BaseException:
        password_frames.release_guards(cdp, owners)
        raise
    return guards, owners


def pin(cdp, top_session, request, pin_script, secure_url, error, clock, purpose=False, allow_off=False,
        diagnose=None, *, identity=False):
    sessions = {request['page_id']:top_session}
    proof, path = prove(cdp, sessions, request, secure_url, error)
    # With named reasons: the frame passed its own checks, its owner on the merchant page did not.
    owner_reason = 'frame-owner' if diagnose is not None else None
    # The tab's own session when the frame shares the tab's renderer, else that of the target that draws it.
    session = path[-1]['session']
    guards, owners = merchant_guards(cdp, path, request, error, owner_reason)
    try:
        context = cdp.call('Page.createIsolatedWorld',
            {'frameId':request['frame_id'],'worldName':'akdbx-card-frame-v1'},session)['executionContextId']
        # The pin script's cross-origin mode: the merchant guards above check the ancestors.
        arguments = [request[k] for k in ('selector','field','frame_url','top_url')] + [True, identity, purpose, allow_off]
        expression = '(' + pin_script + ')(' + ','.join(map(json.dumps, arguments)) + ')'
        result = cdp.call('Runtime.evaluate',{'expression':expression,'contextId':context,
            'silent':True,'timeout':1000},session)
        # The browser's pin clock starts just before the reply. This upper bound
        # maps its age conservatively and excludes later merchant verification.
        created = clock()
        # A refusal by the pin script itself may name its reason (``diagnose``); every other one stays generic.
        if diagnose is not None and 'exceptionDetails' not in result and result.get('result', {}).get('subtype') == 'null':
            raise error(diagnose(session, context))
        obj = _object(result,error)
        input_node = card_hit_test.retained_node(cdp,session,obj)
        state={'session':session,'obj':obj,'sessions':sessions,'guards':guards,'owners':owners,
               'proof':proof,'created':created,'input_node':input_node}
        held = check(cdp,state,request,secure_url,error)
        if not held:
            # A cause in the field's own frame: only a closed shadow root that draws the field is named (0.69.0).
            if held is None and diagnose is not None and card_hit_test.closed_root(cdp, session, obj):
                raise error('field-shadow')
            raise error(owner_reason and owner_reason + _why(cdp, state) if held is False else None)
    except BaseException:
        password_frames.release_guards(cdp, owners)
        raise
    return state


def check(cdp, state, request, secure_url, error):
    """True when the field still holds; False when the merchant side refuses, None for a cause in the field's frame."""
    proof, path = prove(cdp,state['sessions'],request,secure_url,error)
    if proof != state['proof']:
        raise error()
    session, obj = state['session'], state['obj']
    if path[-1]['target'] == request['frame_id']:
        geometry = card_hit_test.input_point(cdp,session,obj,state['input_node'],request['frame_id'])
    else:
        # The frame shares a renderer with its parent: the hit test there must land on the input itself.
        geometry = None if card_hit_test.closed_shadow(cdp,session,obj) else card_hit_test.point(cdp,session,obj)
    if geometry is None:
        return None
    if not password_frames.guards_hold(cdp,state['owners']):
        return False
    return _shown_above(cdp, state, geometry, request['frame_id'])


def _why(cdp, state):
    """``: TEXT`` with what the refusing guard noted (GUARD ``why``), or nothing for a check outside the guards."""
    for guard in state['guards']:
        noted = cdp.call('Runtime.callFunctionOn', {'objectId':guard['obj'], 'functionDeclaration':
            'function() { return this.why(); }', 'returnByValue':True, 'silent':True}, guard['session'])
        text = noted.get('result', {}).get('value')
        if 'exceptionDetails' not in noted and isinstance(text, str) and text:
            return ': ' + text
    return ''


def _shown_above(cdp, state, point, frame):
    """Follow the field's point from its frame's viewport to the tab's top page.

    Each guard maps the point through its documents: every iframe there is shown,
    keeps the style guard and is what ``elementFromPoint`` finds at the point. Where
    a guard ends at the root document of a browser target, the browser's own hit test
    must land there on the element that leads to the field: the retained input, or the
    retained <iframe> of the next target. The tab's top page is the last such root, so
    no document on the way is left out.
    """
    session, node = state['session'], state['input_node']
    for guard in state['guards']:
        if guard['session'] != session:
            # The point left a target, whose own hit test passed: its <iframe> stands for it here.
            session, node, frame = guard['session'], guard['owner'], guard['frame']
        if card_hit_test.closed_shadow(cdp,session,guard['obj']):
            return False
        checked = cdp.call('Runtime.callFunctionOn',{'objectId':guard['obj'],
            'functionDeclaration':'function(point) { return this.check(point); }',
            'arguments':[{'value':point}],'returnByValue':True,'silent':True},session)
        point = checked.get('result',{}).get('value') if 'exceptionDetails' not in checked else None
        if not isinstance(point, dict) or guard['root'] and not card_hit_test.hit(cdp,session,point,node,frame):
            return False
    return True
