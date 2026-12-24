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

Every frame between the top page and the card frame must have the top page's
own origin: the merchant-side owner guard below reads each of them. Inside the
frame, fields bind by their standard autocomplete token or the agent's field
purpose, the same rule as in the merchant's own page; nothing depends on a
vendor, a frame path or an input table.
"""
import hashlib
import json
import re
from importlib import resources
from urllib.parse import urlsplit

from . import card_hit_test
from .public_suffix import registrable_domain


PROTOCOL = 1
RULE = 'merchant-site-or-processor-origin-v1'
BUILT_IN_FILE = 'card_processors.json'


def processor_origin(value):
    """``value`` if it is an exact serialized HTTPS origin on a registrable domain, else None.

    The one rule for every processor list (built in, vault, submission): no
    path, query, user name or trailing slash, lower case, port 443 omitted, a
    DNS host that is not an IP address and not a public suffix.
    """
    from .password_frames import canonical_origin
    try:
        if canonical_origin(value) != value:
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
// shadow root with no slot for it, or a tree deeper than 64). An ancestor's clip-path inset
// that holds the node's whole border box is accepted; from that ancestor up, nothing may
// scale, rotate or reparent it. The card, identity and code pins and their diagnosis share it.
function styleChain(node, owner, forbidTransform=false, shadowRootOf=null) {
  const rect = node.getBoundingClientRect();
  let ancestor = node, flat = false;
  for (let i = 0; ancestor !== null; ++i, ancestor = drawnBy(ancestor, shadowRootOf)) {
    if (ancestor === false || i >= 64) return null;
    const style = owner.defaultView.getComputedStyle(ancestor), clipper = ancestor;
    let inset = false;
    const clipped = value => inset = insetContains(value, clipper, rect, style);
    // A frame may be in a moved dialog: a 2D translation keeps its axes, as in the card guard.
    if (!supportedStyle(style,forbidTransform,forbidTransform,clipped)) return false;
    flat = flat || inset;
    if (flat && !flatChain(ancestor, style, shadowRootOf)) return false;
  }
  return true;
}
function supportedStyle(style, mapping=false, allowTranslation=false, clipped=null) {
  if (style.display === 'none' || style.visibility !== 'visible' || Number(style.opacity) === 0 ||
      style.getPropertyValue('content-visibility') === 'hidden') return false;
  const blend = style.getPropertyValue('mix-blend-mode').trim();
  if (blend !== '' && blend !== 'normal') return false;
  const visual=['filter','backdrop-filter','clip','clip-path','mask-image','-webkit-mask-image',
                '-webkit-mask-box-image-source','mask-border-source'];
  const geometry=mapping ? ['transform','rotate','translate','scale','perspective','offset-path'] : [];
  return [...visual,...geometry].every(k => {
    const value=style.getPropertyValue(k).trim();
    if (clipped && k === 'clip-path' && value.startsWith('inset(')) return clipped(value);
    if (allowTranslation && k === 'transform' && value.startsWith('matrix(')) {
      const m = new DOMMatrixReadOnly(value);
      return m.is2D && m.a === 1 && m.b === 0 && m.c === 0 && m.d === 1 &&
        Number.isFinite(m.e) && Number.isFinite(m.f);
    }
    if (allowTranslation && k === 'translate' && value !== '' && value !== 'none') {
      return /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:px|%)(?: -?(?:\d+(?:\.\d+)?|\.\d+)(?:px|%))?$/.test(value);
    }
    return value === '' || value === 'none' || k === 'clip' && value === 'auto';
  });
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
            info = cdp.call('Target.getTargetInfo', {'targetId': request['frame_id']})['targetInfo']
            if info.get('type') != 'iframe' or info.get('parentId') != request['page_id']:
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
GUARD = r'''function(frameURL, topURL, shadowRootOf=null, owned=false) {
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
  // site (registrable domain). No src, or one that is not HTTPS, refuses here.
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
  const posted = !owned && (source === '' || source === 'about:blank');
  const forms = posted ? postForms() : [];
  if (owned ? !secure(source) || !secure(frameURL) : posted ? forms.length !== 1 : source !== frameURL) return null;
  const post = forms[0], postParent = post?.parentElement;
  const postAttributes = post ? ['method','target','action'].map(k=>post.getAttribute(k)) : null;
  const ancestors = [];
  let view = window;
  for (let i=0;; ++i) {
    if (i >= 16 || view.location.origin !== window.top.location.origin) return null;
    const owner=view.frameElement;
    ancestors.push({view, doc:view.document, url:view.location.href,
      root:view.document.documentElement, owner, ownerParent:owner?.parentElement,
      attributes:owner ? ['src','srcdoc','sandbox','name'].map(k=>owner.getAttribute(k)) : null});
    if (view === view.top) break;
    view = view.parent;
  }
  function shown(node, owner) {
    for (let e=node, i=0; e !== null; e=drawnBy(e, shadowRootOf), ++i) {
      if (e === false || i >= 64) return false;
      const s=owner.defaultView.getComputedStyle(e);
      if (!supportedStyle(s, true, true) ||
          e.hasAttribute('inert')) return false;
    }
    return owner.visibilityState === 'visible';
  }
  return {node() { return frame; }, check(point) {
    if (!point || window.top.location.href !== topURL || !frame.isConnected ||
        frame.ownerDocument !== doc || frame.getRootNode() !== doc ||
        frame.parentElement !== parent || frame.contentWindow !== childWindow ||
        frame.src !== source || frame.hasAttribute('srcdoc') ||
        attributes.some((v,i) => frame.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v) ||
        frame.clientWidth !== point.width || frame.clientHeight !== point.height ||
        !Number.isFinite(point.x) || !Number.isFinite(point.y) ||
        point.x < 0 || point.y < 0 || point.x >= point.width || point.y >= point.height) return false;
    if (posted && (!post.isConnected || post.ownerDocument !== doc ||
        post.getRootNode() !== doc || post.parentElement !== postParent ||
        postAttributes.some((v,i)=>post.getAttribute(['method','target','action'][i]) !== v) ||
        postForms().length !== 1 || postForms()[0] !== post)) return false;
    for (const a of ancestors) {
      if (a.view.document !== a.doc || a.doc.documentElement !== a.root ||
          a.view.location.href !== a.url || a.view.frameElement !== a.owner) return false;
      if (a.owner && (a.owner.parentElement !== a.ownerParent ||
          a.attributes.some((v,i)=>a.owner.getAttribute(['src','srcdoc','sandbox','name'][i]) !== v))) return false;
    }
    let ownerFrame=frame, x=point.x, y=point.y;
    for (const a of ancestors) {
      if (!ownerFrame || !shown(ownerFrame,a.doc) || !ownerFrame.offsetWidth || !ownerFrame.offsetHeight) return false;
      const box=ownerFrame.getBoundingClientRect();
      x=box.left+(ownerFrame.clientLeft+x)*box.width/ownerFrame.offsetWidth;
      y=box.top+(ownerFrame.clientTop+y)*box.height/ownerFrame.offsetHeight;
      if (a.doc.elementFromPoint(x,y) !== ownerFrame) return false;
      if (a.view === a.view.top) return {x,y,rootX:x+a.view.scrollX,rootY:y+a.view.scrollY};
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


def _merchant_chain(parents, request, secure_url, error):
    """Every frame from the top page to the card frame's parent has the top page's origin."""
    if not parents or len(parents) > 16 or any(
            secure_url(document_url(f)) != secure_url(request['top_url']) for f in parents):
        raise error('frame-cross-site')
    return [(f['id'], document_url(f)) for f in parents]


def route(cdp, top_session, request, secure_url, error):
    """Prove an out-of-process card frame belongs to this tab through merchant parents."""
    info = cdp.call('Target.getTargetInfo', {'targetId':request['frame_id']})['targetInfo']
    if info.get('type') != 'iframe' or info.get('url') != request['frame_url'] or not info.get('parentFrameId'):
        raise error('frame-changed')
    if info.get('parentId') != request['page_id']:
        # Drawn by another out-of-process frame: a frame of another site is between it and the page.
        parent = cdp.call('Target.getTargetInfo', {'targetId':info.get('parentId')})['targetInfo']
        raise error('frame-cross-site' if parent.get('type') == 'iframe' else 'frame-changed')
    tree = cdp.call('Page.getFrameTree', session=top_session)['frameTree']
    if document_url(tree['frame']) != request['top_url']:
        raise error('page-changed')
    pending = [(tree, ())]
    for _ in range(256):
        if not pending:
            break
        node, parents = pending.pop()
        frame = node['frame']
        chain = parents + (frame,)
        if frame['id'] == info['parentFrameId']:
            return {'parent_id':frame['id'], 'chain':_merchant_chain(chain, request, secure_url, error)}
        pending.extend((child,chain) for child in node.get('childFrames', []))
    raise error('frame-changed')


def prove(cdp, top_session, request, secure_url, error):
    """Prove the card frame and its merchant parents, wherever the browser draws it.

    A same-site frame is usually drawn in the merchant's own process: it is then
    in the tab's frame tree, and the tab's own session reaches it. A frame of
    another site is an out-of-process target (``route``). The frame id is the
    browser's own, so the exact frame is known either way.
    """
    tree = cdp.call('Page.getFrameTree', session=top_session)['frameTree']
    if document_url(tree['frame']) != request['top_url']:
        raise error('page-changed')
    pending, found = [(tree, ())], None
    for _ in range(256):
        if not pending:
            break
        node, parents = pending.pop()
        children = node.get('childFrames') or []
        if not isinstance(children, list):
            raise error()
        frame = node['frame']
        if frame['id'] == request['frame_id']:
            if found is not None:
                raise error()
            found = (frame, parents)
        pending.extend((child, parents + (frame,)) for child in children)
    if pending:
        raise error()  # An unfinished walk proves nothing.
    if found is None:
        return route(cdp, top_session, request, secure_url, error)
    frame, parents = found
    if document_url(frame) != request['frame_url'] or frame.get('parentId') != (parents[-1]['id'] if parents else None):
        raise error('frame-changed')
    return {'parent_id':parents[-1]['id'], 'chain':_merchant_chain(parents, request, secure_url, error),
            'in_process':True}


def merchant_guard(cdp, top_session, request, proof, error, reason=None):
    """The merchant-side guard on the card frame's <iframe> owner: ``(guard object, owner node)``.

    ``reason``: the refusal when the owner is not the frame element it must be.
    """
    parent_context = cdp.call('Page.createIsolatedWorld',
        {'frameId':proof['parent_id'],'worldName':'akdbx-card-parent-v1'},top_session)['executionContextId']
    owner = cdp.call('DOM.getFrameOwner',{'frameId':request['frame_id']},top_session)['backendNodeId']
    owner_obj = cdp.call('DOM.resolveNode',{'backendNodeId':owner,'executionContextId':parent_context},top_session)['object']['objectId']
    result = cdp.call('Runtime.callFunctionOn', {'objectId':owner_obj,
        'functionDeclaration':GUARD, 'arguments':[{'value':request['frame_url']},{'value':request['top_url']}],
        'silent':True},top_session)
    obj = result.get('result', {})
    if 'exceptionDetails' in result or obj.get('subtype') == 'null' or not obj.get('objectId'):
        raise error(reason)
    return obj['objectId'], owner


def pin(cdp, top_session, request, pin_script, secure_url, error, clock, purpose=False, allow_off=False,
        diagnose=None, *, identity=False):
    proof = prove(cdp, top_session, request, secure_url, error)
    # With named reasons: the frame passed its own checks, its owner on the merchant page did not.
    owner_reason = 'frame-owner' if diagnose is not None else None
    if proof.get('in_process'):
        # The frame shares the tab's renderer: the tab's own session reaches it.
        session = top_session
    else:
        session = cdp.call('Target.attachToTarget', {'targetId':request['frame_id'],'flatten':True})['sessionId']
        frame = cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']
        if (frame['id'] != request['frame_id'] or document_url(frame) != request['frame_url']
                or frame.get('parentId') != proof['parent_id']):
            raise error()
    guard, owner = merchant_guard(cdp, top_session, request, proof, error, owner_reason)
    context = cdp.call('Page.createIsolatedWorld',
        {'frameId':request['frame_id'],'worldName':'akdbx-card-frame-v1'},session)['executionContextId']
    # The pin script's cross-origin mode: the merchant guard above checks the ancestors.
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
    state={'session':session,'obj':obj,'top_session':top_session,'guard':guard,
           'proof':proof,'created':created,'input_node':input_node,'owner_node':owner}
    held = check(cdp,state,request,secure_url,error)
    if not held:
        # A cause in the field's own frame: only a closed shadow root that draws the field is named (0.69.0).
        if held is None and diagnose is not None and card_hit_test.closed_root(cdp, session, obj):
            raise error('field-shadow')
        raise error(owner_reason if held is False else None)
    return state


def check(cdp, state, request, secure_url, error):
    """True when the field still holds; False when the merchant side refuses, None for a cause in the field's frame."""
    if prove(cdp,state['top_session'],request,secure_url,error) != state['proof']:
        raise error()
    if state['proof'].get('in_process'):
        return _check_in_process(cdp, state, request)
    frame=cdp.call('Page.getFrameTree',session=state['session'])['frameTree']['frame']
    if (frame['id'] != request['frame_id'] or document_url(frame) != request['frame_url']
            or frame.get('parentId') != state['proof']['parent_id']):
        raise error()
    geometry=card_hit_test.input_point(cdp,state['session'],state['obj'],
        state['input_node'],request['frame_id'])
    if geometry is None:
        return None
    # The card frame cannot see the merchant page: check its owner's ancestors there.
    if card_hit_test.closed_shadow(cdp,state['top_session'],state['guard']):
        return False
    checked=cdp.call('Runtime.callFunctionOn',{'objectId':state['guard'],
        'functionDeclaration':'function(point) { return this.check(point); }',
        'arguments':[{'value':geometry}],'returnByValue':True,'silent':True},state['top_session'])
    return ('exceptionDetails' not in checked and card_hit_test.hit(cdp,state['top_session'],
        checked.get('result',{}).get('value'),state['owner_node'],state['proof']['parent_id']))


def _check_in_process(cdp, state, request):
    """An in-process card frame: one native hit test in the tab's coordinates.

    The frame's own point is in its viewport. The merchant guard maps it through
    the retained <iframe> owner to the top document, and the browser's hit test
    there must land on the retained input itself, inside this frame.
    """
    session, top = state['session'], state['top_session']
    if card_hit_test.closed_shadow(cdp,session,state['obj']):
        return None
    if card_hit_test.closed_shadow(cdp,top,state['guard']):
        return False
    geometry=card_hit_test.point(cdp,session,state['obj'])
    if geometry is None:
        return None
    checked=cdp.call('Runtime.callFunctionOn',{'objectId':state['guard'],
        'functionDeclaration':'function(point) { return this.check(point); }',
        'arguments':[{'value':geometry}],'returnByValue':True,'silent':True},top)
    return ('exceptionDetails' not in checked and card_hit_test.hit(cdp,top,
        checked.get('result',{}).get('value'),state['input_node'],request['frame_id']))
