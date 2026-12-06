"""Explicit production processor frame pins; no card values or keyboard here."""
import json
import re
from urllib.parse import urlsplit

from . import card_hit_test


PROTOCOL = 1
PROCESSORS = ('adyen', 'amazon', 'computop', 'stripe')
COMPUTOP_FIELDS = ('cc-name', 'cc-number', 'cc-exp', 'cc-csc')
# Stripe serves two card iframes under the one `stripe` processor. The broker
# tells them apart by the frame path alone; each path has its own exact inputs.
# Payment Element: inputs are bound by their (id, name) pair.
STRIPE_FIELDS = {
    'cc-number': ('payment-numberInput', 'number'),
    'cc-exp': ('payment-expiryInput', 'expiry'),
    'cc-csc': ('payment-cvcInput', 'cvc'),
}
# Classic Card Element: its inputs have no id (None: the input must have no id
# attribute), so the name must be unique in the frame. Its decoy inputs
# (name="hidden", autocomplete="fake") match no entry and are never targeted.
STRIPE_CARD_ELEMENT_FIELDS = {
    'cc-number': (None, 'cardnumber'),
    'cc-exp': (None, 'exp-date'),
    'cc-csc': (None, 'cvc'),
}
STRIPE_ELEMENTS = {
    'payment-element': (r'/v3/elements-inner-accessory-target-[0-9a-f]{32}\.html', STRIPE_FIELDS),
    'card-element': (r'/v3/elements-inner-card-[0-9a-f]{32}\.html', STRIPE_CARD_ELEMENT_FIELDS),
}
# The same table for the in-frame scripts (CDP pin script and extension).
STRIPE_ELEMENTS_JSON = json.dumps({name: {'path': '^' + path + '$', 'fields': fields}
                                   for name, (path, fields) in STRIPE_ELEMENTS.items()})


# Amazon's own card form: an `apx-security.amazon.<domain>` frame placed by the
# checkout page of the same storefront `www.amazon.<domain>`. Only these retail
# domains; never a lookalike or another Amazon host.
AMAZON_DOMAINS = (
    'amazon.ae', 'amazon.ca', 'amazon.co.jp', 'amazon.co.uk', 'amazon.com', 'amazon.com.au',
    'amazon.com.be', 'amazon.com.br', 'amazon.com.mx', 'amazon.com.tr', 'amazon.de', 'amazon.eg',
    'amazon.es', 'amazon.fr', 'amazon.ie', 'amazon.in', 'amazon.it', 'amazon.nl', 'amazon.pl',
    'amazon.sa', 'amazon.se', 'amazon.sg',
)
# Its inputs have no id or name: each is bound by its exact (data-testid,
# autocomplete) pair, both unique in the frame. The name on card has the plain
# `name` token, so only this pair and the card number beside it admit it.
AMAZON_FIELDS = {
    'cc-number': ('card-text-input', 'cc-number'),
    'cc-exp': ('date-expiration-text-input', 'cc-exp'),
    'cc-csc': ('cvv-text-input', 'cc-csc'),
    'cc-name': ('input-text-input', 'name'),
}
AMAZON_FIELDS_JSON = json.dumps(AMAZON_FIELDS)
# Amazon draws each card input's outline as a sibling `outline-inner` div over the
# input: transparent, content-free and pointer-events:none (observed on
# amazon.co.uk, 2026-12-06). The browser's own hit test (CDP DOM.getNodeForLocation)
# lands on it; the page's elementFromPoint does not. Only this decoration may stand
# in for the retained input in that hit test: run on the hit node (this) in the pin's
# isolated world, with the retained input. Anything that could hide or paint over
# the field refuses: a background, an image, text, a child, a pseudo-element, a
# shadow or effect, other opacity, or a box that is not the input's own outline.
AMAZON_OUTLINE = r'''function(input) {
  const o = this;
  if (!(o instanceof HTMLDivElement) || !(input instanceof HTMLInputElement) || o === input ||
      o.parentElement === null || o.parentElement !== input.parentElement || !o.isConnected ||
      o.getRootNode() !== input.getRootNode() || o.getAttribute('data-testid') !== 'outline-inner' ||
      o.childNodes.length !== 0 || o.shadowRoot !== null) return false;
  const view = o.ownerDocument.defaultView, s = view.getComputedStyle(o);
  const value = k => s.getPropertyValue(k).trim();
  const clear = c => c === 'transparent' || /^rgba\(\d+, \d+, \d+, 0\)$/.test(c);
  if (value('pointer-events') !== 'none' || value('position') !== 'absolute' || value('opacity') !== '1' ||
      value('visibility') !== 'visible' || !clear(value('background-color')) ||
      !['', 'none'].includes(value('border-image-source')) ||
      !['', 'normal'].includes(value('mix-blend-mode'))) return false;
  const none = ['background-image','box-shadow','filter','backdrop-filter','mask-image','-webkit-mask-image',
                'clip-path','transform','rotate','scale','translate','text-shadow'];
  if (none.some(k => !['', 'none'].includes(value(k)))) return false;
  for (const pseudo of ['::before', '::after']) {
    if (!['none', 'normal'].includes(view.getComputedStyle(o, pseudo).getPropertyValue('content').trim())) return false;
  }
  // The outline's box holds the input's and is at most 16 px larger on each side.
  const a = o.getBoundingClientRect(), b = input.getBoundingClientRect(), slack = 16;
  return b.width > 0 && b.height > 0 &&
    a.left <= b.left && a.right >= b.right && a.top <= b.top && a.bottom >= b.bottom &&
    b.left - a.left <= slack && a.right - b.right <= slack && b.top - a.top <= slack && a.bottom - b.bottom <= slack;
}'''


# Shared by the merchant iframe guard and the input's isolated-world checks.
# Rectangles and elementFromPoint cannot prove visual exposure through masks or
# filters or blending. Stripe dialogs can translate the frame without changing
# its axes. The offset is already included in getBoundingClientRect().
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


def adyen_url(url):
    """Only the production secured-field endpoint, never an arbitrary frame."""
    parsed = urlsplit(url)
    return (parsed.scheme == 'https' and parsed.hostname == 'checkoutshopper-live.adyen.com'
            and parsed.port in (None, 443) and parsed.username is None and parsed.password is None
            and not parsed.fragment and bool(re.fullmatch(
                r'/checkoutshopper/securedfields/[A-Za-z0-9_-]+/[0-9]+(?:\.[0-9]+){1,3}/securedFields\.html',
                parsed.path)))


def computop_url(url):
    """Only Computop's production hosted card page, with no URL parameters."""
    parsed = urlsplit(url)
    return (parsed.scheme == 'https' and parsed.hostname == 'www.computop-paygate.com'
            and parsed.port in (None, 443) and parsed.username is None and parsed.password is None
            and parsed.path == '/payssl.aspx' and not parsed.query and not parsed.fragment)


def stripe_element(url):
    """'payment-element' (Cloudflare) or 'card-element' (classic, Namecheap); else None.

    Only the exact production card-entry endpoints; the fragment is kept.
    """
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if not (parsed.scheme == 'https' and parsed.hostname == 'js.stripe.com'
            and port in (None, 443) and parsed.username is None and parsed.password is None
            and '?' not in url.partition('#')[0]):
        return None
    for name, (path, _fields) in STRIPE_ELEMENTS.items():
        if re.fullmatch(path, parsed.path):
            return name
    return None


def stripe_url(url):
    return stripe_element(url) is not None


def amazon_domain(url, host):
    """The retail domain of an HTTPS ``host.amazon.<domain>`` URL on port 443, else None."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if (parsed.scheme != 'https' or port not in (None, 443) or parsed.username is not None
            or parsed.password is not None or not isinstance(parsed.hostname, str)):
        return None
    name = parsed.hostname
    return next((d for d in AMAZON_DOMAINS if name == host + '.' + d), None)


def amazon_url(url):
    return amazon_domain(url, 'apx-security') is not None


def amazon_pair(top_url, frame_url):
    """An Amazon card frame under the checkout of the same storefront."""
    domain = amazon_domain(frame_url, 'apx-security')
    return domain is not None and amazon_domain(top_url, 'www') == domain


def supported_request(processor, url, field, top_url=None):
    if processor == 'adyen':
        return adyen_url(url)
    if processor == 'amazon':
        return field in AMAZON_FIELDS and isinstance(top_url, str) and amazon_pair(top_url, url)
    if processor == 'stripe':
        element = stripe_element(url)
        return element is not None and field in STRIPE_ELEMENTS[element][1]
    return processor == 'computop' and field in COMPUTOP_FIELDS and computop_url(url)


# Executed on the actual iframe element in its merchant parent's isolated world.
# Retain the owner element, parent, document and same-origin ancestor chain.
# Only coordinates and booleans cross contexts; no card value enters this guard.
GUARD = r'''function(frameURL, topURL, processor, shadowRootOf=null) {
  __STYLE_GUARD__
  const frame = this, doc = document, parent = frame.parentElement;
  if (!(frame instanceof HTMLIFrameElement) || frame.getRootNode() !== doc) return null;
  const childWindow = frame.contentWindow;
  const source = frame.src;
  const attributes = ['src','srcdoc','sandbox','name'].map(k => frame.getAttribute(k));
  // Hosted Computop pages, and Amazon's card frame, are POSTed into a named,
  // initially blank iframe. The browser ancestry/URL proof still attests the
  // loaded document. Also retain the unique merchant POST form (method post,
  // target = the iframe's name, action = the exact frame URL) rather than
  // trusting a blank src. An Amazon iframe with a src keeps the exact-src rule.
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
  const posted = ['computop', 'amazon'].includes(processor) && (source === '' || source === 'about:blank');
  const forms = posted ? postForms() : [];
  if (posted ? forms.length !== 1 : source !== frameURL) return null;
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
      if (!supportedStyle(s, true, processor === 'stripe' || processor === 'amazon') ||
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


def route(cdp, top_session, request, secure_url, error):
    """Prove the OOPIF belongs to this tab through same-origin merchant parents."""
    info = cdp.call('Target.getTargetInfo', {'targetId':request['frame_id']})['targetInfo']
    if (info.get('type') != 'iframe' or info.get('url') != request['frame_url']
            or info.get('parentId') != request['page_id'] or not info.get('parentFrameId')):
        raise error()
    tree = cdp.call('Page.getFrameTree', session=top_session)['frameTree']
    if document_url(tree['frame']) != request['top_url']:
        raise error()
    pending = [(tree, ())]
    for _ in range(256):
        if not pending:
            break
        node, parents = pending.pop()
        frame = node['frame']
        chain = parents + (frame,)
        if frame['id'] == info['parentFrameId']:
            if len(chain) > 16 or any(secure_url(document_url(f)) != secure_url(request['top_url']) for f in chain):
                raise error()
            return {'parent_id':frame['id'], 'chain':[(f['id'],document_url(f)) for f in chain]}
        pending.extend((child,chain) for child in node.get('childFrames', []))
    raise error()


def amazon_route(cdp, top_session, request, secure_url, error):
    """Prove the Amazon card frame is the tab's one such frame, a child of the main frame.

    The storefront and the card host are one site, so the browser usually draws
    the frame in the merchant's own process (it is then only in the tab's frame
    tree); with stricter site isolation it is an OOPIF target. Either way exactly
    one frame of the tab may have the frame URL: two would be ambiguous. The
    in-process count covers the whole frame tree, nested frames included.
    """
    tree = cdp.call('Page.getFrameTree', session=top_session)['frameTree']
    root = tree['frame']
    if document_url(root) != request['top_url']:
        raise error()
    local, pending = [], [tree]
    for _ in range(256):
        if not pending:
            break
        node = pending.pop()
        children = node.get('childFrames') or []
        if not isinstance(children, list):
            raise error()
        local += [c['frame'] for c in children if document_url(c['frame']) == request['frame_url']]
        pending.extend(children)
    if pending:
        raise error()
    remote = [t for t in cdp.call('Target.getTargets')['targetInfos']
              if t.get('type') == 'iframe' and t.get('url') == request['frame_url']
              and t.get('parentId') == request['page_id']]
    if len(local) + len(remote) != 1:
        raise error()
    if local:
        if local[0]['id'] != request['frame_id'] or local[0].get('parentId') != root['id']:
            raise error()
        return {'parent_id':root['id'], 'chain':[(root['id'],request['top_url'])], 'in_process':True}
    proof = route(cdp, top_session, request, secure_url, error)
    if len(proof['chain']) != 1:
        raise error()
    return proof


def prove(cdp, top_session, request, secure_url, error):
    if request['processor'] == 'amazon':
        return amazon_route(cdp, top_session, request, secure_url, error)
    return route(cdp, top_session, request, secure_url, error)


def pin(cdp, top_session, request, pin_script, secure_url, error, clock):
    proof = prove(cdp, top_session, request, secure_url, error)
    if proof.get('in_process'):
        # The frame shares the tab's renderer: the tab's own session reaches it.
        session = top_session
    else:
        session = cdp.call('Target.attachToTarget', {'targetId':request['frame_id'],'flatten':True})['sessionId']
        frame = cdp.call('Page.getFrameTree', session=session)['frameTree']['frame']
        if (frame['id'] != request['frame_id'] or document_url(frame) != request['frame_url']
                or frame.get('parentId') != proof['parent_id']):
            raise error()
    parent_context = cdp.call('Page.createIsolatedWorld',
        {'frameId':proof['parent_id'],'worldName':'akdbx-card-parent-v1'},top_session)['executionContextId']
    owner = cdp.call('DOM.getFrameOwner',{'frameId':request['frame_id']},top_session)['backendNodeId']
    owner_obj = cdp.call('DOM.resolveNode',{'backendNodeId':owner,'executionContextId':parent_context},top_session)['object']['objectId']
    guard = _object(cdp.call('Runtime.callFunctionOn', {'objectId':owner_obj,
        'functionDeclaration':GUARD, 'arguments':[{'value':request['frame_url']},{'value':request['top_url']},
                                              {'value':request['processor']}],
        'silent':True},top_session),error)
    context = cdp.call('Page.createIsolatedWorld',
        {'frameId':request['frame_id'],'worldName':'akdbx-card-processor-v1'},session)['executionContextId']
    expression='('+pin_script+')('+','.join(json.dumps(request[k]) for k in
        ('selector','field','frame_url','top_url'))+','+json.dumps(request['processor'])+')'
    result = cdp.call('Runtime.evaluate',{'expression':expression,'contextId':context,
        'silent':True,'timeout':1000},session)
    # The browser's pin clock starts just before the reply. This upper bound
    # maps its age conservatively and excludes later merchant verification.
    created = clock()
    obj = _object(result,error)
    input_node = card_hit_test.retained_node(cdp,session,obj)
    state={'session':session,'obj':obj,'top_session':top_session,'guard':guard,
           'proof':proof,'created':created,'input_node':input_node,'owner_node':owner,'context':context}
    if not check(cdp,state,request,secure_url,error):
        raise error()
    return state


def check(cdp, state, request, secure_url, error):
    if prove(cdp,state['top_session'],request,secure_url,error) != state['proof']:
        raise error()
    if state['proof'].get('in_process'):
        return _check_in_process(cdp, state, request)
    frame=cdp.call('Page.getFrameTree',session=state['session'])['frameTree']['frame']
    if (frame['id'] != request['frame_id'] or document_url(frame) != request['frame_url']
            or frame.get('parentId') != state['proof']['parent_id']):
        raise error()
    geometry=card_hit_test.input_point(cdp,state['session'],state['obj'],
        state['input_node'],request['frame_id'],part=_outline_part(cdp,state,request,state['session']))
    # The processor frame cannot see the merchant page: check its owner's ancestors there.
    if geometry is None or card_hit_test.closed_shadow(cdp,state['top_session'],state['guard']):
        return False
    checked=cdp.call('Runtime.callFunctionOn',{'objectId':state['guard'],
        'functionDeclaration':'function(point) { return this.check(point); }',
        'arguments':[{'value':geometry}],'returnByValue':True,'silent':True},state['top_session'])
    return ('exceptionDetails' not in checked and card_hit_test.hit(cdp,state['top_session'],
        checked.get('result',{}).get('value'),state['owner_node'],state['proof']['parent_id']))


def _check_in_process(cdp, state, request):
    """An in-process processor frame: one native hit test in the tab's coordinates.

    The frame's own point is in its viewport. The merchant guard maps it through
    the retained <iframe> owner to the top document, and the browser's hit test
    there must land on the retained input itself, inside this frame.
    """
    session, top = state['session'], state['top_session']
    if (card_hit_test.closed_shadow(cdp,session,state['obj'])
            or card_hit_test.closed_shadow(cdp,top,state['guard'])):
        return False
    geometry=card_hit_test.point(cdp,session,state['obj'])
    if geometry is None:
        return False
    checked=cdp.call('Runtime.callFunctionOn',{'objectId':state['guard'],
        'functionDeclaration':'function(point) { return this.check(point); }',
        'arguments':[{'value':geometry}],'returnByValue':True,'silent':True},top)
    return ('exceptionDetails' not in checked and card_hit_test.hit(cdp,top,
        checked.get('result',{}).get('value'),state['input_node'],request['frame_id'],
        _outline_part(cdp,state,request,top)))


def _outline_part(cdp, state, request, session):
    """For an Amazon pin: whether a hit node is the retained input's own outline decoration."""
    if request.get('processor') != 'amazon' or state.get('context') is None:
        return None

    def part(backend):
        resolved = cdp.call('DOM.resolveNode', {'backendNodeId':backend,'executionContextId':state['context']},
                            session)['object']
        try:
            result = cdp.call('Runtime.callFunctionOn', {'objectId':state['obj'],
                'functionDeclaration':'function(node) { return (' + AMAZON_OUTLINE + ').call(node, this.node()) === true; }',
                'arguments':[{'objectId':resolved['objectId']}],'returnByValue':True,'silent':True}, session)
            return 'exceptionDetails' not in result and result.get('result', {}).get('value') is True
        finally:
            cdp.call('Runtime.releaseObject', {'objectId':resolved['objectId']}, session)
    return part
