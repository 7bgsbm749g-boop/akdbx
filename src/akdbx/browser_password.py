"""Opt-in Chromium password delivery to retained DOM nodes; never keyboard input.

CDP is a privileged local interface. The operator selects the profile, or a
root of agent desktop slot profiles (`browser_slots`), at broker startup; an RPC
names at most a slot, never a path. Hostile pages/OS and other local debugging clients
are outside this boundary. Unsupported frames/controls fail closed. Child frames
need the explicit same-site route proof in `password_frames`. Linux, macOS and Windows
share the DOM contract; only the profile and peer checks are per platform.
"""
from __future__ import annotations

from dataclasses import dataclass
import functools
from importlib.resources import files
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import time
import threading
from urllib.parse import urlsplit

from .target import TargetError, DeliveryError, PageFocusError, Refusal
from .field_rules import FIELD_RULES
from . import reasons
from .totp import https_origin
from . import password_frames
from . import cdp_peer
from . import browser_slots
from .runtime import writable_only_by

DELIVERY = 'chromium-password-dom-v1'
PROTOCOL = 1
CAPTURE_PROTOCOL = 1
# Read pins read text, or (`read_kind: "qr"`, for capture-totp only) decode a QR code.
READ_KINDS = ('text', 'qr')
QR_PIN_TIMEOUT = 8  # The QR pin decodes in the renderer: more than a text pin's CDP call.
# Read-pin selectors: type, #id, .class and :nth-of-type(n)/:nth-child(n)
# compounds joined by descendant or child combinators. Attribute selectors
# and other pseudo-classes could test the secret (for example
# input[value^="a"]) and turn pin success into an oracle.
# Every compound is non-empty and starts with a non-space character, so the
# combinators cannot overlap and matching stays linear (no backtracking blow-up).
_SUFFIX = r'(?:[#.][A-Za-z_-][A-Za-z0-9_-]*|:nth-(?:of-type|child)\([1-9][0-9]{0,3}\))'
_COMPOUND = r'(?:(?:[A-Za-z][A-Za-z0-9-]*|\*)' + _SUFFIX + r'*|' + _SUFFIX + r'+)'
READ_SELECTOR = re.compile(_COMPOUND + r'(?:(?:[ ]*>[ ]*|[ ]+)' + _COMPOUND + r')*')
MAX_READ_SELECTOR = 512
TTL = 30
MAX_PINS = 16
MAX_MESSAGE = 256 * 1024


def frame_url(frame):
    """Reconstruct CDP's exact frame URL, without stripping or decoding anything."""
    url, fragment = frame['url'], frame.get('urlFragment', '')
    # Page.Frame.url excludes the fragment; urlFragment includes its leading #.
    if not isinstance(url, str) or not isinstance(fragment, str) or '#' in url or fragment and not fragment.startswith('#'):
        raise TargetError()
    return url + fragment


def endpoint(profile, *, writers=()):
    """``writers`` (Linux): users that an ACL entry may let write a folder above
    the profile, such as a broker in its own account that serves a vault there."""
    if profile is None:
        raise TargetError()
    # An Android device's Chrome: the Android route forwards its DevTools socket.
    devtools = getattr(profile, 'devtools_endpoint', None)
    if devtools is not None:
        return devtools()
    if os.name == 'nt':
        from . import windows_browser
        try:
            return windows_browser.endpoint(profile)
        except Exception:
            raise TargetError() from None
    path = Path(os.path.abspath(os.fspath(profile)))
    if sys.platform == 'darwin':
        from .runtime import open_private_runtime_directory
        _, directory = open_private_runtime_directory(path, writers=writers)
    else:
        # Do not follow a substituted profile or ancestor symlink.
        for item in [*reversed(path.parents), path]:
            info = item.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX) and not (item != path and writable_only_by(str(item), writers)):
                raise TargetError()
        info = path.lstat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise TargetError()
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open('DevToolsActivePort', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022 or info.st_size > 256:
                raise TargetError()
            if sys.platform == 'darwin':
                from .macos import require_private_acl
                if info.st_nlink != 1:
                    raise TargetError()
                require_private_acl(fd)
            data = os.read(fd, 257).decode('ascii')
        finally:
            os.close(fd)
    finally:
        os.close(directory)
    match = re.fullmatch(r'([1-9][0-9]{0,4})\n(/devtools/browser/[a-zA-Z0-9-]{1,80})\n?', data)
    if match is None or int(match[1]) > 65535:
        raise TargetError()
    return 'ws://127.0.0.1:' + match[1] + match[2]


def verify_peer(connection):
    try:
        cdp_peer.verify_peer(connection)
    except Exception:
        raise TargetError() from None


class CDP:
    def __init__(self, profile):
        import websocket
        url = endpoint(profile)
        open_verified = getattr(profile, 'open_verified_socket', None)
        raw = open_verified() if open_verified else socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection = None
        # A forwarded Android endpoint listens only until this connection opens.
        release = getattr(profile, 'release_endpoint', None)
        try:
            raw.settimeout(2)
            if open_verified is None:
                raw.connect(('127.0.0.1', urlsplit(url).port))
                verify_peer(raw)
            connection = websocket.create_connection(url, socket=raw, redirect_limit=0, timeout=2,
                                                      suppress_origin=True, http_no_proxy=['127.0.0.1'])
            if connection.sock is not raw or connection.getstatus() != 101:
                raise TargetError()
        except BaseException:
            try:
                if connection is not None:
                    connection.close(timeout=0.2)
            finally:
                raw.close()
            raise
        finally:
            if release is not None:
                release()
        self.socket = connection
        self.counter = 0

    def close(self):
        try:
            self.socket.close(timeout=0.2)
        except Exception:
            pass

    def call(self, method, params=None, session=None, *, timeout=3):
        self.counter += 1
        request = dict(id=self.counter, method=method, params=params or {})
        if session is not None:
            request['sessionId'] = session
        deadline = time.monotonic() + timeout
        self.socket.send(json.dumps(request))
        for _ in range(256):
            self.socket.settimeout(max(.001, deadline - time.monotonic()))
            raw = self.socket.recv()
            if time.monotonic() >= deadline or len(raw) > MAX_MESSAGE:
                raise TargetError()
            response = json.loads(raw)
            if response.get('id') == self.counter:
                if 'error' in response:
                    raise TargetError()
                return response['result']
        raise TargetError()


TOTP_FIELD = r'''(function(e, digits = null) {
  const attribute = Element.prototype.getAttribute;
  if (!(e instanceof HTMLInputElement) || !['text','tel','number','password'].includes(e.type)) return false;
  const ac = (attribute.call(e, 'autocomplete') || '').trim().toLowerCase();
  const tokens = ac.split(/[\t\n\f\r ]+/).filter(Boolean);
  if (tokens[0]?.startsWith('section-')) tokens.shift();
  if (tokens.length && !(tokens.length === 1 && ['one-time-code','on','off'].includes(tokens[0]))) return false;
  const hints = ['id','name','aria-label'].map(k => attribute.call(e, k) || '');
  if (hints.some(h => /(?:credit.?card|card[-_ ]?(?:number|holder|expir|security|verification|cvc|cvv)|cc[-_ ]?(?:name|number|csc|cvc|cvv|exp)|(?:^|[^a-z0-9])(?:cvc|cvv|csc)2?(?:$|[^a-z0-9]))/i.test(h) ||
      /password/i.test(h) && !/(?:one[-_ ]?time|totp|otp)/i.test(h))) return false;
  // Only a decimal whole-code format. Unsupported constraints fail closed.
  if (['min','max','step'].some(k => e.hasAttribute(k)) ||
      !['','numeric','decimal','tel'].includes(e.inputMode)) return false;
  if (digits === null) return true;
  if (![6,8].includes(digits)) return false;
  const pattern = attribute.call(e, 'pattern');
  if ((e.maxLength >= 0 && e.maxLength < digits) || e.minLength > digits) return false;
  if (pattern !== null) {
    // Do not evaluate arbitrary page patterns against a secret or support split codes.
    // HTML matches a pattern as ^(?:pattern)$ (v flag), so a top-level alternative
    // that is exactly a whole-code digit pattern, alone or in one group, admits the
    // code whatever the other alternatives are (GitHub: a TOTP or a recovery code).
    // The pattern is only parsed; anything this parser cannot split refuses.
    if (pattern.length > 128) return false;
    const branches = [];
    let start = 0, depth = 0, classes = 0;
    for (let i = 0; i < pattern.length; i++) {
      const c = pattern[i];
      if (c === '\\') {
        // Backreferences (\1-\9, \k<name>) outside a class refuse.
        if (++i >= pattern.length || !classes && /[1-9k]/.test(pattern[i])) return false;
      } else if (classes) {
        // v-flag classes nest: [[a-z]--[aeiou]].
        if (c === '[') classes++;
        else if (c === ']') classes--;
      } else if (c === '[') classes = 1;
      else if (c === ']') return false;
      else if (c === '(') {
        // One group level, plain or (?:...); lookarounds, named groups and modifiers refuse.
        if (depth++ || pattern[i + 1] === '?' && pattern[i + 2] !== ':') return false;
      } else if (c === ')') {
        if (!depth--) return false;
      } else if (c === '|' && !depth) {
        branches.push(pattern.slice(start, i));
        start = i + 1;
      }
    }
    if (depth || classes) return false;
    branches.push(pattern.slice(start));
    if (!branches.some(branch => {
      const group = /^\((?:\?:)?([^()]*)\)$/.exec(branch);
      const match = /^(?:\\d|\[0-9\])(?:\+|\{(6|8)(?:,(6|8))?\})$/.exec(group ? group[1] : branch);
      return match && !(match[1] && (digits < +match[1] || digits > +(match[2] || match[1])));
    })) return false;
  }
  return true;
})'''


# The boxes of a code that a page takes one digit at a time, in reading order, or null.
# ``e`` must be the first box. The nearest ancestor that holds 6 or 8 single-character
# inputs is the group; a page may nest them ("123-456" in two halves). Each box must pass
# the code field rules and be visible and editable, and the boxes must stand in one row
# in document order, so that the digits show in the order of the code.
TOTP_BOXES = r'''(function(e, totpField, shown) {
  const box = n => n instanceof HTMLInputElement && n.maxLength === 1 && ['text','tel','number','password'].includes(n.type);
  // One decimal digit only: a box that also takes letters belongs to a recovery code.
  const digit = n => {
    const pattern = Element.prototype.getAttribute.call(n, 'pattern');
    return pattern === null || /^(?:\\d|\[0-9\])(?:[*+?]|\{1\})?$/.test(pattern);
  };
  if (!box(e)) return null;
  let boxes = null;
  for (let node = e.parentElement, i = 0; node && i < 8 && !boxes; node = node.parentElement, ++i) {
    const found = [...node.querySelectorAll('input')].filter(box);
    if (found.length > 8) return null;
    if ([6,8].includes(found.length)) boxes = found;
  }
  if (!boxes || boxes[0] !== e || !boxes.every(n => totpField(n) && digit(n) && !shown(n))) return null;
  const rects = boxes.map(n => n.getBoundingClientRect());
  return rects.every((r, i) => !i || r.left >= rects[i - 1].right - 1 &&
    r.top < rects[0].bottom && r.bottom > rects[0].top) ? boxes : null;
})'''


# Both scripts run in a fresh isolated world. Retain the actual elements, native
# setter/getters and document, never resolve a replacement by selector on fill.
CAPTURE = r'''(function(selector, usernameSelector, mode, url, passwordPurpose, allowAutocompleteOff, frameOrigin, explain = false) {
  const rules = __FIELD_RULES__;
  // Each check before the secret names its reason (reasons.REASONS). Explain mode
  // notes every failed check, arms nothing and returns them.
  const found = [];
  const fail = code => { if (!explain) throw code; if (!found.includes(code)) found.push(code); };
  // A child frame must keep its exact non-opaque origin (sandboxing makes it "null").
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (!isSecureContext) fail('page-insecure');
  if (location.href !== url || !sameOrigin()) fail(frameOrigin === null ? 'page-changed' : 'frame-changed');
  if (!document.hasFocus() || document.visibilityState !== 'visible') fail('page-focus');
  const one = s => { const a = document.querySelectorAll(s); return a.length === 1 ? a[0] : null; };
  const query = s => {
    const a = document.querySelectorAll(s);
    if (a.length !== 1) fail(a.length ? 'selector-many' : 'selector-none');
    return a.length === 1 ? a[0] : null;
  };
  const password = mode === 'username' ? null : query(selector);
  const username = ['password','totp'].includes(mode) ? null : query(mode === 'username' ? selector : usernameSelector);
  const created = performance.now();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const type = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const attribute = Element.prototype.getAttribute;
  const originalPasswordAutocomplete = password ? attribute.call(password, 'autocomplete') : null;
  // Explicit OTP mode admits one whole code only, in one field or in one box per digit.
  // Retain all field metadata; changing it away and back taints the pin as well.
  // A single-character input counts only as the first box of a split code.
  const totpField = __TOTP_FIELD__;
  const totpBoxes = e => (__TOTP_BOXES__)(e, totpField, n => rules.shown(n, true, false));
  const split = mode === 'totp' && password instanceof HTMLInputElement && password.maxLength === 1;
  const boxes = split ? totpBoxes(password) : null;
  const codeFields = boxes || (password ? [password] : []);
  const otpAttributes = mode === 'totp' ? new Map(codeFields.map(e => [e, [...e.attributes].map(a => [a.name, a.value])])) : null;
  const otpMetadata = () => codeFields.every(e => otpAttributes.get(e).length === e.attributes.length &&
    otpAttributes.get(e).every(([name, value]) => attribute.call(e, name) === value));
  const sameBoxes = () => {
    if (!split) return true;
    const now = boxes && totpBoxes(password);
    return Boolean(now) && now.length === boxes.length && now.every((e, i) => e === boxes[i]);
  };
  const acceptsTotp = digits => mode === 'totp' && [6,8].includes(digits) && otpMetadata() && sameBoxes() &&
    (split ? boxes.length === digits : totpField(password, digits));
  const hasAutocomplete = (e, secret) => {
    if (mode === 'totp') return otpMetadata() && totpField(e) && sameBoxes();
    // The autocomplete IDL getter can deduplicate malformed raw token lists.
    const value = attribute.call(e, 'autocomplete') || '';
    if (value.length > 4096) return false;
    const tokens = value.split(/[\t\n\f\r ]+/).filter(Boolean).map(t => t.replace(/[A-Z]/g, c => c.toLowerCase()));
    // A caller may explicitly attest a password-only field's purpose when the
    // site supplies no semantic hint. Never infer it from a name or rewrite DOM.
    if (secret && passwordPurpose) {
      if (attribute.call(e, 'autocomplete') !== originalPasswordAutocomplete) return false;
      if (tokens.length === 0 || tokens.length === 1 && tokens[0] === 'on') return true;
      if (allowAutocompleteOff && tokens.length === 1 && tokens[0] === 'off') return true;
    }
    if (tokens[0]?.startsWith('section-')) tokens.shift();
    if (['shipping','billing'].includes(tokens[0])) tokens.shift();
    if (tokens[tokens.length - 1] === 'webauthn') tokens.pop();
    return tokens.length === 1 && (secret ? ['current-password','new-password'] : ['username']).includes(tokens[0]) &&
      (!secret || !passwordPurpose || tokens[0] === passwordPurpose);
  };
  // The shared purpose and visibility rules (field_rules); a code field keeps the whole-code rule.
  // Every failed check of the field, in order: --explain lists them all, a pin refuses on the first.
  const reasonsOf = (e, secret) => {
    if (!(e instanceof HTMLInputElement) || e.ownerDocument !== document) return ['field-kind'];
    const wrong = mode === 'totp' ?
      (['text','tel','number','password'].includes(type.call(e)) && hasAutocomplete(e, secret) ? null : 'field-kind') :
      rules.purpose(e, secret ? 'password' : 'username', null, secret && passwordPurpose || false, allowAutocompleteOff);
    return [wrong, rules.shown(e, true, false)].filter(Boolean);  // page-focus is checked above
  };
  // hasAutocomplete also holds the taint rules: a changed attested field or code field refuses.
  const valid = (e, secret) => reasonsOf(e, secret).length === 0 && hasAutocomplete(e, secret);
  for (const [e, secret] of [[password, true], [username, false]]) {
    for (const r of e ? reasonsOf(e, secret) : []) fail(r);
  }
  if (password && username && (password === username || password.form !== username.form)) fail('field-form');
  if ((username || password) && document.activeElement !== (username || password)) fail('field-focus');
  if (explain) return {explain: found};
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.type === 'childList' && [...r.removedNodes].some(n => n === username || n.contains(username) || codeFields.some(e => n.contains(e)))) dirty();
      if ((passwordPurpose || mode === 'totp') && r.type === 'attributes' && codeFields.includes(r.target)) dirty();
    }
  });
  observer.observe(document, {childList:true, subtree:true, ...((passwordPurpose || mode === 'totp') ? {attributes:true, ...(mode === 'totp' ? {} : {attributeFilter:['autocomplete','type']})} : {})});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    window.removeEventListener('blur', dirty, true);
    document.removeEventListener('visibilitychange', dirty, true);
    document.removeEventListener('focusin', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement;
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() && document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    (!password || valid(password, true) && one(selector) === password) &&
    (!username || valid(username, false) && one(mode === 'username' ? selector : usernameSelector) === username) &&
    (!password || !username || password !== username && password.form === username.form);
  if (!check() || originalFocus !== (username || password)) { dispose(); throw 0; }
  return {password, username, setter, getter:Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get, check, acceptsTotp, boxes, mode, url, dispose};
})'''.replace('__TOTP_FIELD__', TOTP_FIELD).replace('__TOTP_BOXES__', TOTP_BOXES).replace('__FIELD_RULES__', FIELD_RULES)
# Read pins (`mode: "read"`) retain one element that shows a secret. The caller
# must focus it. Text selection is not accepted: on X11, Chromium publishes any
# selected text to the PRIMARY selection, outside the broker. Pin and read both require the exact
# URL/origin, page focus, visibility, a unique selector match and one
# unchanged single-line value (one token, or a Base32 setup key in space-separated
# groups; capture-secret still refuses any space). Any mutation of the element, navigation, blur,
# focus change or value change taints the pin. The value stays in the
# renderer until the broker's own read call; the pin receipt never holds it.
READ_CAPTURE = r'''(function(selector, url, frameOrigin, extract = null) {
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (!isSecureContext || location.href !== url || !sameOrigin() || !document.hasFocus() || document.visibilityState !== 'visible') throw 0;
  const query = s => { const a = document.querySelectorAll(s); if (a.length !== 1) throw 0; return a[0]; };
  const element = query(selector);
  const created = performance.now();
  const inputValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get;
  const inputType = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
  const inputReadOnly = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'readOnly').get;
  const innerText = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'innerText').get;
  const isInput = element instanceof HTMLInputElement;
  // A read-only text input, or a leaf element that holds only text: the
  // element's own visibility check then covers every character that is read.
  const leaf = () => !element.isContentEditable && (isInput ? inputReadOnly.call(element) : element.childElementCount === 0);
  if (!(element instanceof HTMLElement) || element instanceof HTMLTextAreaElement || element instanceof HTMLSelectElement ||
      isInput && inputType.call(element) !== 'text' || element.isContentEditable || !leaf()) throw 0;
  const text = () => isInput ? inputValue.call(element) : innerText.call(element);
  // An authenticator setup key printed in groups ("abcd efgh ijkl mnop"): only
  // the Base32 alphabet (with "=" padding at the end only), one ASCII space
  // between groups, every group as long as the first (3 to 8) except a shorter
  // last one, and at least 16 characters.
  const grouped = value => {
    const groups = value.split(' '), size = groups[0].length, joined = groups.join('');
    return groups.length > 1 && size >= 3 && size <= 8 && joined.length >= 16 && /^[A-Za-z2-7]+=*$/.test(joined) &&
      groups.every((g, i) => g.length > 0 && (i < groups.length - 1 ? g.length === size : g.length <= size));
  };
  // The extension can remove a fixed site label. The full original text remains
  // subject to the pin's visibility, selection and mutation checks.
  const clean = raw => {
    if (extract) raw = extract(raw);
    if (typeof raw !== 'string') return null;
    const value = raw.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, '');
    if (!value || value.length > 4096) return null;
    if (/[\s\p{C}\p{Z}]/u.test(value) && !grouped(value)) return null;
    if (/[…•]/.test(value)) return null;  // A preview that the page itself shortened or masked. A real key can hold "..." or "***".
    return value;
  };
  const visible = () => {
    if (!element.isConnected || element.ownerDocument !== document || element.closest('[inert]')) return false;
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    return element.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) && r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 &&
      r.top < innerHeight && r.left < innerWidth && s.visibility === 'visible' && s.display !== 'none' && s.opacity !== '0' &&
      shown(r);
  };
  // The text itself must be on screen and hit-test to the element at its
  // start, centre and end, in an opaque colour: a clipped start, covers, indents
  // and pointer-transparent tricks then refuse rather than read unseen text.
  // A Range is measured only; the document selection is never changed.
  const opaque = value => !/^(?:transparent|rgba\([^)]*,\s*0(?:\.0*)?\)|.*\/\s*(?:0(?:\.0*)?|none)\))$/.test(value.trim());
  const painted = value => value !== 'none' && (value.match(/[a-z-]+\([^)]*\)/g) || [value]).some(opaque);  // A shadow list
  const ink = s => opaque(s.color) || opaque(s.webkitTextFillColor || s.color);
  // Pages show a long key shortened and lay a see-through layer with the whole
  // key over it, so that a person can select all of it. Such a layer takes the
  // hit test and proves that the element holds the whole key: it must hold
  // exactly the same text, and nothing else may lie between it and the element. It
  // and its parents up to the common ancestor must have no paint that the checks
  // below look at. A clip-path on the text under it does not show here; pages set
  // one that hides nothing, and its computed value does not tell.
  const seeThrough = box => {
    const s = getComputedStyle(box), empty = p => ['none', 'normal'].includes(getComputedStyle(box, p).content);
    return !opaque(s.backgroundColor) && s.backgroundImage === 'none' && (s.backdropFilter || 'none') === 'none' &&
      !painted(s.boxShadow) && !painted(s.textShadow) && !(s.textDecorationLine !== 'none' && opaque(s.textDecorationColor)) &&
      !(parseFloat(s.webkitTextStrokeWidth) > 0) &&
      !(s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0 && opaque(s.outlineColor)) &&
      s.borderImageSource === 'none' && !['Top', 'Right', 'Bottom', 'Left'].some(k => parseFloat(s[`border${k}Width`]) > 0 && opaque(s[`border${k}Color`])) &&
      empty('::before') && empty('::after');
  };
  const underLayer = (x, y) => {
    const stack = document.elementsFromPoint(x, y), layer = stack[0];
    if (!(layer instanceof HTMLElement) || layer instanceof HTMLInputElement || layer.childElementCount ||
        layer.contains(element) || innerText.call(layer) !== innerText.call(element)) return false;
    for (let e = layer; !e.contains(element); e = e.parentElement) {
      const text = [...e.childNodes].some(n => n.nodeType === Node.TEXT_NODE && n.data.trim());
      if (!seeThrough(e) || text && ink(getComputedStyle(e))) return false;
    }
    const under = stack.findIndex(e => e.contains(element));
    return under > 0 && stack.slice(0, under).every(e => e.contains(layer));
  };
  const hit = (x, y) => {
    const found = document.elementFromPoint(x, y);
    return found === element || !isInput && element.contains(found);
  };
  // The last whole pixel at the end of a text box. Chromium hit-tests a box only
  // up to round(right) - 1: with a fractional right edge below .5 (an inline
  // <code> or <span> whose box ends with the text), right - 1 falls outside it.
  const end = t => Math.round(t.right) - 1.5;
  // One line of left-to-right text under a see-through layer, whole or cut off
  // at its end by a box with hidden or scrolled overflow. The part on screen must
  // hold the start of the line, be at least eight font sizes wide if it is cut
  // off, end before the window's edge and lie under the layer all along. Without
  // such a layer cut-off text refuses: a page can also split one key between two
  // boxes, and the box with the start looks the same as one with the whole key.
  const layered = rects => {
    // Text nodes, and the shown part under text-overflow: ellipsis, have their own rectangles.
    const t = rects[0], start = Math.min(...rects.map(q => q.left)), stop = Math.max(...rects.map(q => q.right));
    if (!t || !rects.every(q => Math.abs(q.top - t.top) < 1 && Math.abs(q.bottom - t.bottom) < 1)) return false;
    const style = getComputedStyle(element);
    let size = 0, left = 0, top = 0, right = Infinity, bottom = innerHeight;
    for (let e = element; e && e !== document.body && e !== document.documentElement; e = e.assignedSlot || e.parentElement || e.getRootNode().host) {
      const s = getComputedStyle(e), b = e.getBoundingClientRect(), paint = /paint|strict|content/.test(s.contain) || (s.contentVisibility || 'visible') !== 'visible',
        clips = v => paint || ['hidden', 'clip', 'auto', 'scroll'].includes(v);
      if (['inline', 'contents'].includes(s.display)) continue;
      const x = b.width / e.offsetWidth || 1, y = b.height / e.offsetHeight || 1;  // CSS zoom and scale
      size = size || parseFloat(style.fontSize) * x;
      if (clips(s.overflowX)) {
        left = Math.max(left, b.left + e.clientLeft * x);
        right = Math.min(right, b.left + (e.clientLeft + e.clientWidth) * x);
      }
      if (clips(s.overflowY)) {
        top = Math.max(top, b.top + e.clientTop * y);
        bottom = Math.min(bottom, b.top + (e.clientTop + e.clientHeight) * y);
      }
      if (s.position === 'fixed' || e.matches(':modal, :popover-open')) break;  // Boxes outside do not clip, except one that a fixed box is laid out in.
    }
    const cut = stop > right + 1, edge = Math.min(stop, right), from = start + 1, to = Math.round(edge) - 1.5, y = t.top + t.height / 2;
    return style.direction === 'ltr' && style.writingMode === 'horizontal-tb' && t.height > 0 && start >= left - 1 && edge <= innerWidth &&
      t.top >= top - size / 4 && t.bottom <= bottom + size / 4 && to > from && (!cut || to - from >= 8 * size) &&
      Array.from({length: 9}, (_, i) => from + (to - from) * i / 8).every(x => underLayer(x, y));
  };
  // The rectangles of the text from its first to its last character that is not
  // blank: clean() drops blanks at the ends, such as the last newline in a <pre>.
  const lines = () => {
    if (isInput) return [element.getBoundingClientRect()];
    const nodes = [...element.childNodes].filter(n => n.nodeType === Node.TEXT_NODE && /[^\t\n\f\r ]/.test(n.data));
    if (!nodes.length) return [];
    const range = document.createRange(), last = nodes.at(-1);
    range.setStart(nodes[0], nodes[0].data.search(/[^\t\n\f\r ]/));
    range.setEnd(last, last.data.replace(/[\t\n\f\r ]+$/, '').length);
    return [...range.getClientRects()];
  };
  const shown = r => {
    const s = getComputedStyle(element);
    if (!opaque(s.color) || !opaque(s.webkitTextFillColor || s.color) || parseFloat(s.fontSize) < 4 ||
        (s.webkitTextSecurity || 'none') !== 'none') return false;  // Masked glyphs do not show the value.
    const rects = lines();
    return rects.length > 0 && rects.every(t => t.width > 0 && t.height > 0 && t.left >= 0 && t.top >= 0 &&
      t.right <= innerWidth && t.bottom <= innerHeight && t.left >= r.left - 1 && t.right <= r.right + 1 &&
      t.top >= r.top - 1 && t.bottom <= r.bottom + 1 &&
      [t.left + 1, t.left + t.width / 2, end(t)].every(x => hit(x, t.top + t.height / 2))) || !isInput && layered(rects);
  };
  // Focus only, with no active selection anywhere: on X11 a selection is
  // published to PRIMARY.
  const selectionStart = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'selectionStart').get;
  const selectionEnd = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'selectionEnd').get;
  const pointed = () => {
    const selection = getSelection();
    return document.activeElement === element && (!selection || selection.isCollapsed) &&
      (!isInput || selectionStart.call(element) === selectionEnd.call(element));
  };
  const raw = text();
  const initial = clean(raw);
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation || initial === null) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  element.addEventListener('input', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.target === element || element.contains(r.target)) dirty();
      if (r.type === 'childList' && [...r.removedNodes].some(n => n === element || n.contains(element))) dirty();
    }
  });
  observer.observe(document, {childList:true, subtree:true, characterData:true, attributes:true});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    window.removeEventListener('blur', dirty, true);
    document.removeEventListener('visibilitychange', dirty, true);
    document.removeEventListener('focusin', dirty, true);
    element.removeEventListener('input', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement;
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() &&
    document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    visible() && leaf() && query(selector) === element && pointed() && text() === raw;
  if (!check()) { dispose(); throw 0; }
  return {mode: 'read', check, dispose, lines, value: () => clean(text())};
})'''
# QR read pins (`read_kind: "qr"`, capture-totp only) retain one focused <img>,
# <canvas> or outermost inline <svg> that shows an authenticator QR code. The
# pin draws the element's own pixels into an offscreen canvas in this isolated
# world and decodes them with the vendored jsQR (passed in as `jsQR`). The
# checks of a text read pin apply, with a grid hit test over the whole element
# instead of the text boxes. An image URL must be on the page's own origin (or
# a data: URL) and load without CORS, and a source that taints the canvas
# refuses: convertToBlob rejects before any decode, also where the caller could
# read a tainted canvas (a Firefox content script with <all_urls>). No code, two
# or more codes, or a value that is not one line of text refuses the pin. The
# read draws the element again and must get the same pixels (an <svg>: the same
# shapes, transforms and paint), so a change after the pin refuses. The decoded
# value stays in the renderer until the broker's own read call; no pixel or
# value is ever returned to the caller.
QR_CAPTURE = r'''(async function(jsQR, selector, url, frameOrigin) {
  const sameOrigin = () => frameOrigin === null || (location.origin === frameOrigin && self.origin === frameOrigin);
  if (typeof jsQR !== 'function' || !isSecureContext || location.href !== url || !sameOrigin() || !document.hasFocus() ||
      document.visibilityState !== 'visible') throw 0;
  const query = s => { const a = document.querySelectorAll(s); if (a.length !== 1) throw 0; return a[0]; };
  const element = query(selector);
  const created = performance.now();
  const kind = element instanceof HTMLImageElement ? 'img' : element instanceof HTMLCanvasElement ? 'canvas' :
    element instanceof SVGSVGElement && element.ownerSVGElement === null && element.parentElement instanceof HTMLElement ? 'svg' : null;
  if (kind === null) throw 0;
  // At least one CSS pixel per module of the smallest code; at most 1024 pixels a side are decoded.
  const MIN = 21, MAX = 1024, LIMIT = 4096;
  // The whole source shows in the box: object-fit fill, or contain at the default position.
  const fitted = () => {
    const s = getComputedStyle(element);
    return kind === 'svg' || s.objectFit === 'fill' || s.objectFit === 'contain' && s.objectPosition === '50% 50%';
  };
  // Every point of a 5 x 5 grid over the code (10% to 90% of the box, clear of
  // rounded corners in the quiet zone) hit-tests to the element: clipping,
  // covers and pointer-transparent tricks then refuse rather than read a code
  // nobody sees.
  const hit = r => {
    for (let i = 0; i < 5; ++i) for (let j = 0; j < 5; ++j) {
      const found = document.elementFromPoint(r.left + r.width * (.1 + .2 * i), r.top + r.height * (.1 + .2 * j));
      if (found !== element && !(kind === 'svg' && element.contains(found))) return false;
    }
    return true;
  };
  const visible = () => {
    if (!element.isConnected || element.ownerDocument !== document || element.closest('[inert]')) return false;
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    return element.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) && r.width >= MIN && r.height >= MIN &&
      r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && s.visibility === 'visible' &&
      s.display !== 'none' && s.opacity !== '0' && hit(r);
  };
  // Focus only, with no active selection anywhere: on X11 a selection is published to PRIMARY.
  const pointed = () => {
    const selection = getSelection();
    return document.activeElement === element && (!selection || selection.isCollapsed);
  };
  // An image's own URL must be on the page's origin, or a data: URL, checked
  // before anything is drawn: a Firefox content script with <all_urls> host
  // access reads another origin's pixels even without CORS (see originClean()).
  // The image must not load in CORS mode (crossorigin): after a redirect to
  // another origin that allows the read, its canvas stays origin-clean.
  const ownImage = () => {
    let source;
    try { source = new URL(element.currentSrc); } catch { return false; }
    return source.protocol === 'data:' || source.origin === location.origin && element.crossOrigin === null;
  };
  // The source on opaque white, as on a page, at most MAX pixels a side.
  const painted = () => {
    let width, height;
    if (kind === 'img') {
      if (!ownImage() || !element.complete || !(element.naturalWidth > 0 && element.naturalHeight > 0)) return null;
      width = element.naturalWidth, height = element.naturalHeight;
    } else {
      if (!(element.width > 0 && element.height > 0)) return null;
      width = element.width, height = element.height;
    }
    const scale = Math.min(1, MAX / Math.max(width, height));
    const w = Math.max(1, Math.round(width * scale)), h = Math.max(1, Math.round(height * scale));
    const context = new OffscreenCanvas(w, h).getContext('2d', {willReadFrequently: true});
    context.fillStyle = '#fff';
    context.fillRect(0, 0, w, h);
    context.drawImage(element, 0, 0, w, h);
    return context;
  };
  const pixels = context => context && context.getImageData(0, 0, context.canvas.width, context.canvas.height);
  // Only pixels the page itself may read. A source that is not origin-clean (an
  // image of another origin without CORS, also behind a redirect from a URL on
  // the page's origin, or a canvas that drew one) taints the canvas, and
  // getImageData throws in a page or a Chromium isolated world. A Firefox content
  // script with <all_urls> host access (fill extension 0.5.0 to 0.15.x could ask
  // for it) may read a tainted canvas anyway, so the pin decodes only after
  // convertToBlob, which refuses a canvas that is not origin-clean whatever its
  // caller may read.
  const originClean = async context => {
    if (context) await context.canvas.convertToBlob();
    return context;
  };
  // An inline <svg>: its plain shapes (rect, circle, ellipse, line, polyline,
  // polygon, path), drawn into the canvas with their computed geometry, paint
  // and transform at the size the code shows (512 to 1024 pixels a side).
  // Nothing is loaded, so no page policy can block it. Anything else that could
  // paint (text, images, <use>, nested <svg>, gradients or patterns, markers,
  // clip paths, masks, filters, blend modes, dashes, vector-effect, paint-order)
  // refuses rather than draw something other than the page shows.
  const PLAIN = new Set(['g', 'title', 'desc', 'metadata', 'style']);
  const SHAPES = new Set(['rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'path']);
  const COLOUR = /^(?:none|rgba?\([0-9., ]+\))$/;
  const number = value => { const n = parseFloat(value); return Number.isFinite(n) && n >= 0 && /^[0-9.]+(?:px)?$/.test(value) ? n : NaN; };
  const shapes = () => {
    const r = element.getBoundingClientRect(), s = getComputedStyle(element);
    const width = r.width - parseFloat(s.borderLeftWidth) - parseFloat(s.borderRightWidth) - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight);
    const height = r.height - parseFloat(s.borderTopWidth) - parseFloat(s.borderBottomWidth) - parseFloat(s.paddingTop) - parseFloat(s.paddingBottom);
    if (!(width >= MIN && height >= MIN)) return null;
    const long = Math.max(width, height), scale = Math.min(MAX, Math.max(512, long * devicePixelRatio)) / long;
    const w = Math.max(1, Math.round(width * scale)), h = Math.max(1, Math.round(height * scale));
    const ops = [];
    let count = 0;
    const walk = (node, opacity) => {
      if (++count > 20000) return false;
      const style = getComputedStyle(node), name = node.localName;
      if (style.display === 'none' || name === 'defs') return true;  // Not rendered.
      if (node.namespaceURI !== 'http://www.w3.org/2000/svg' || node !== element && !PLAIN.has(name) && !SHAPES.has(name) ||
          style.clipPath !== 'none' || style.mask !== 'none' || style.filter !== 'none' ||
          (style.mixBlendMode || 'normal') !== 'normal') return false;
      const alpha = opacity * parseFloat(style.opacity);
      if (!(alpha >= 0)) return false;
      if (SHAPES.has(name)) {
        const fill = style.fill, stroke = style.stroke, lineWidth = number(style.strokeWidth);
        if (!COLOUR.test(fill) || !COLOUR.test(stroke) || style.strokeDasharray !== 'none' || style.vectorEffect !== 'none' ||
            style.paintOrder !== 'normal' || !(lineWidth >= 0) ||
            [style.markerStart, style.markerMid, style.markerEnd].some(marker => (marker || 'none') !== 'none')) return false;
        if (style.visibility !== 'visible' || alpha === 0 || fill === 'none' && stroke === 'none') return true;
        let geometry;
        if (name === 'rect') {
          // Rounded corners from the computed rx and ry (a style sheet can set them; one alone sets both).
          const radius = value => value === undefined || value === 'auto' ? null : number(value);
          let rx = radius(style.rx), ry = radius(style.ry);
          if (Number.isNaN(rx) || Number.isNaN(ry)) return false;  // A percentage or other unit.
          if (style.rx === undefined) rx = node.rx.baseVal.value, ry = node.ry.baseVal.value;
          rx = rx === null ? (ry === null ? 0 : ry) : rx;
          ry = ry === null ? rx : ry;
          const box = node.getBBox();
          geometry = [box.x, box.y, box.width, box.height, Math.min(rx, box.width / 2), Math.min(ry, box.height / 2)];
        } else if (name === 'circle' || name === 'ellipse') {
          const box = node.getBBox();
          geometry = [box.x, box.y, box.width, box.height];
        } else if (name === 'line') {
          geometry = [node.x1.baseVal.value, node.y1.baseVal.value, node.x2.baseVal.value, node.y2.baseVal.value];
        } else if (name === 'path') {
          // The computed d: a style sheet's d: path(...) overrides the attribute.
          const d = style.d;
          if (d === undefined) geometry = node.getAttribute('d') || '';
          else if (d === 'none') return true;
          else {
            const found = /^path\("([^"]*)"\)$/.exec(d);
            if (!found) return false;
            geometry = found[1];
          }
        } else {
          geometry = Array.from({length: node.points.numberOfItems}, (_, i) => node.points.getItem(i)).flatMap(p => [p.x, p.y]);
        }
        const m = node.getCTM();
        if (!m) return false;
        ops.push({name, geometry, matrix: [m.a, m.b, m.c, m.d, m.e, m.f], fill, stroke, alpha,
                  fillOpacity: parseFloat(style.fillOpacity), fillRule: style.fillRule === 'evenodd' ? 'evenodd' : 'nonzero',
                  strokeOpacity: parseFloat(style.strokeOpacity), lineWidth, lineCap: style.strokeLinecap,
                  lineJoin: style.strokeLinejoin, miterLimit: parseFloat(style.strokeMiterlimit)});
        return true;
      }
      return Array.from(node.children).every(child => walk(child, alpha));
    };
    if (!walk(element, 1) || !ops.length) return null;
    return {text: JSON.stringify([w, h, width, height, ops]), w, h, width, height, ops};
  };
  const drawn = drawing => {
    const context = new OffscreenCanvas(drawing.w, drawing.h).getContext('2d', {willReadFrequently: true});
    context.fillStyle = '#fff';
    context.fillRect(0, 0, drawing.w, drawing.h);
    const sx = drawing.w / drawing.width, sy = drawing.h / drawing.height;
    for (const op of drawing.ops) {
      const [a, b, c, d, e, f] = op.matrix, g = op.geometry, path = new Path2D();
      context.setTransform(sx * a, sy * b, sx * c, sy * d, sx * e, sy * f);
      if (op.name === 'rect') g[4] > 0 || g[5] > 0 ? path.roundRect(g[0], g[1], g[2], g[3], [{x: g[4], y: g[5]}]) : path.rect(g[0], g[1], g[2], g[3]);
      else if (op.name === 'circle' || op.name === 'ellipse') path.ellipse(g[0] + g[2] / 2, g[1] + g[3] / 2, g[2] / 2, g[3] / 2, 0, 0, 2 * Math.PI);
      else if (op.name === 'line') { path.moveTo(g[0], g[1]); path.lineTo(g[2], g[3]); }
      else if (op.name === 'path') path.addPath(new Path2D(g));
      else {
        for (let i = 0; i < g.length; i += 2) i ? path.lineTo(g[i], g[i + 1]) : path.moveTo(g[i], g[i + 1]);
        if (op.name === 'polygon') path.closePath();
      }
      if (op.fill !== 'none' && op.name !== 'line') {
        context.globalAlpha = op.alpha * op.fillOpacity;
        context.fillStyle = op.fill;
        context.fill(path, op.fillRule);
      }
      if (op.stroke !== 'none' && op.lineWidth > 0) {
        context.globalAlpha = op.alpha * op.strokeOpacity;
        context.strokeStyle = op.stroke;
        context.lineWidth = op.lineWidth;
        context.lineCap = op.lineCap;
        context.lineJoin = op.lineJoin;
        context.miterLimit = op.miterLimit;
        context.stroke(path);
      }
    }
    return context.getImageData(0, 0, drawing.w, drawing.h);
  };
  // One code only: after the first is found, blank it (quiet zone included) and
  // look again; a second code refuses. jsQR returns one code per call.
  const decode = data => {
    let found = jsQR(data.data, data.width, data.height, {inversionAttempts: 'dontInvert'}), light = 255;
    if (!found) {
      found = jsQR(data.data, data.width, data.height, {inversionAttempts: 'invertFirst'});
      light = 0;  // A light code on a dark ground.
    }
    if (!found || !found.location || typeof found.data !== 'string') return null;
    const corners = ['topLeftCorner', 'topRightCorner', 'bottomLeftCorner', 'bottomRightCorner'].map(k => found.location[k]);
    const xs = corners.map(p => p.x), ys = corners.map(p => p.y);
    const margin = Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys)) / 4;
    const left = Math.max(0, Math.floor(Math.min(...xs) - margin)), right = Math.min(data.width, Math.ceil(Math.max(...xs) + margin));
    const top = Math.max(0, Math.floor(Math.min(...ys) - margin)), bottom = Math.min(data.height, Math.ceil(Math.max(...ys) + margin));
    if (!(right > left && bottom > top)) return null;
    const rest = new Uint8ClampedArray(data.data);
    for (let y = top; y < bottom; ++y) {
      for (let x = left; x < right; ++x) {
        const i = (y * data.width + x) * 4;
        rest[i] = rest[i + 1] = rest[i + 2] = light;
        rest[i + 3] = 255;
      }
    }
    if (jsQR(rest, data.width, data.height, {inversionAttempts: 'attemptBoth'})) return null;
    const value = found.data;
    return value && value.length <= LIMIT && !/[\s\p{C}\p{Z}]/u.test(value) ? value : null;
  };
  // What identifies the source without drawing it: the image URL, the canvas size.
  const source = () => kind === 'img' ? element.currentSrc : kind === 'canvas' ? element.width + 'x' + element.height : '';
  let tainted = false;
  const dirty = () => { tainted = true; };
  if (!window.navigation) throw 0;
  window.navigation.addEventListener('navigate', dirty);
  window.addEventListener('blur', dirty, true);
  document.addEventListener('visibilitychange', dirty, true);
  document.addEventListener('focusin', dirty, true);
  element.addEventListener('load', dirty, true);
  element.addEventListener('error', dirty, true);
  const observer = new MutationObserver(records => {
    for (const r of records) {
      if (r.target === element || element.contains(r.target)) dirty();
      if (r.type === 'childList' && [...r.removedNodes].some(n => n === element || n.contains(element))) dirty();
    }
  });
  observer.observe(document, {childList:true, subtree:true, characterData:true, attributes:true});
  const dispose = () => {
    window.navigation.removeEventListener('navigate', dirty);
    window.removeEventListener('blur', dirty, true);
    document.removeEventListener('visibilitychange', dirty, true);
    document.removeEventListener('focusin', dirty, true);
    element.removeEventListener('load', dirty, true);
    element.removeEventListener('error', dirty, true);
    observer.disconnect();
  };
  const originalFocus = document.activeElement, origin = source();
  // check() holds the DOM checks; the content comparison is in same(), which the
  // read runs once through value().
  const check = () => performance.now() - created < 30000 && !tainted && isSecureContext && location.href === url && sameOrigin() &&
    document.hasFocus() && document.visibilityState === 'visible' && document.activeElement === originalFocus &&
    visible() && query(selector) === element && pointed() && source() === origin;
  let snapshot = null, drawing = null, decoded = null;
  try {
    if (!check() || !fitted()) throw 0;
    if (kind === 'svg') {
      drawing = shapes();
      decoded = drawing && decode(drawn(drawing));
    } else {
      snapshot = pixels(await originClean(painted()));
      decoded = snapshot && decode(snapshot);
    }
    if (typeof decoded !== 'string' || !check() || !fitted()) throw 0;
  } catch {
    dispose();
    throw 0;
  }
  // The same pixels as at the pin, or for an <svg> the same shapes, transforms and paint.
  const same = () => {
    try {
      if (!fitted()) return false;
      if (kind === 'svg') {
        const now = shapes();
        return now !== null && now.text === drawing.text;
      }
      // Not decoded again: any change after the pin, to another origin's pixels too, refuses here.
      const now = pixels(painted());
      if (!now || now.width !== snapshot.width || now.height !== snapshot.height) return false;
      const a = now.data, b = snapshot.data;
      for (let i = 0; i < a.length; ++i) if (a[i] !== b[i]) return false;
      return true;
    } catch {
      return false;
    }
  };
  return {mode: 'read', kind: 'qr', check, dispose, value: () => same() ? decoded : null};
})'''
# The one pin precondition whose refusal names itself (target.PageFocusError). It reads
# only the top document's focus and visibility; no selector, frame or element is involved.
# null when the top document is not the pinned page any more (a navigation after the URL check).
FOCUS_STATE = "(url => location.href === url ? document.hasFocus() && document.visibilityState === 'visible' : null)"
READ = r'''function(deadline) {
  if (this.mode !== 'read' || !this.check() || performance.now() >= deadline) return null;
  const value = this.value();
  this.dispose();
  return value;
}'''
FILL = r'''function(mode, username, password, deadline) {
  if (mode !== this.mode || !this.check() || performance.now() >= deadline) return false;
  if (mode === 'totp' && (username !== '' || typeof password !== 'string' || !/^(?:[0-9]{6}|[0-9]{8})$/.test(password) || !this.acceptsTotp(password.length))) return false;
  if (this.boxes) {
    // One digit per box, each followed by its events: a page keeps the code in its own
    // state and can redraw every box after each one, which clears digits that it was
    // not told about. A box that the page took away or closed, or a new URL, stops the
    // fill; earlier digits were delivered, so the outcome is then uncertain.
    for (const [i, e] of this.boxes.entries()) {
      if (i && (performance.now() >= deadline || location.href !== this.url || !e.isConnected || e.disabled || e.readOnly)) throw 0;
      this.setter.call(e, password[i]);
      if (this.getter.call(e) !== password[i]) throw 0;
      e.dispatchEvent(new Event('input', {bubbles:true}));
      e.dispatchEvent(new Event('change', {bubbles:true}));
    }
    if (performance.now() >= deadline) throw 0;
    return true;
  }
  // Native setters do not dispatch page handlers. No key, Tab, focus change,
  // await, or re-selection occurs between validation and assignment.
  if (this.username) this.setter.call(this.username, username);
  if (this.password) this.setter.call(this.password, password);
  if (mode === 'totp' && this.getter.call(this.password) !== password) throw 0;
  // Send compatibility notifications only after all assignments are complete.
  for (const e of [this.username, this.password]) if (e) {
    e.dispatchEvent(new Event('input', {bubbles:true}));
    e.dispatchEvent(new Event('change', {bubbles:true}));
  }
  // A challenge may consume the code and remove its field in an input handler.
  // Delivery was checked before page notification; expiry still makes it uncertain.
  if (mode === 'totp' && performance.now() >= deadline) throw 0;
  return true;
}'''


@functools.cache
def qr_decoder():
    """The vendored jsQR (import_assets) as an expression for its decode function; it defines no global."""
    source = files('akdbx').joinpath('import_assets', 'jsQR.js').read_text(encoding='utf-8')
    return ('(function() { const module = {exports: {}}; const exports = module.exports; const define = undefined;\n'
            + source + '\nreturn module.exports; })()')


@dataclass
class PasswordPin:
    connection: CDP
    session: str
    object_id: str
    page_id: str
    frame_id: str
    url: str
    mode: str
    # Child-frame pins only: the exact top URL, verified route and owner guards.
    top_url: str | None = None
    frame_origin: str | None = None
    route: dict | None = None
    guards: tuple = ()
    # The agent desktop slot whose Chrome holds this pin, or None.
    slot: str | None = None
    # Read pins only: 'text', or 'qr' for a decoded QR code (capture-totp only).
    read_kind: str = 'text'

    def close(self):
        try:
            password_frames.release_guards(self.connection, self.guards)
            self.connection.call('Runtime.callFunctionOn', {'objectId': self.object_id,
                                 'functionDeclaration': 'function() { this.dispose(); }'}, self.session, timeout=0.2)
            self.connection.call('Runtime.releaseObject', {'objectId': self.object_id}, self.session, timeout=0.2)
        except Exception:
            pass
        finally:
            self.connection.close()


class BrowserPasswords:
    """Own bounded browser pins with map synchronization separate from the vault."""
    def __init__(self, profile=None, *, clock=time.monotonic, slots=None):
        self.profile, self.clock, self.slots = profile, clock, slots
        self.pins = {}
        self._lock = threading.Lock()
        self._creating = 0
        self._closed = False

    def prune(self):
        """Remove expired pins atomically; perform their CDP cleanup outside locks."""
        now = self.clock()
        with self._lock:
            expired = [self.pins.pop(token)[1] for token, (expiry, _) in list(self.pins.items()) if expiry <= now]
        for pin in expired:
            pin.close()

    def close(self):
        """Refuse new pins and close retained pins without holding the map lock."""
        with self._lock:
            self._closed = True
        self.clear()

    def clear(self):
        with self._lock:
            pins, self.pins = self.pins, {}
        for _, pin in pins.values():
            pin.close()

    @property
    def configured(self):
        return self.profile is not None or self.slots is not None

    def pin(self, request):
        """Reserve capacity atomically and capture the DOM target outside locks."""
        self.prune()
        request, profile, slot = browser_slots.select(request, self.profile, self.slots)
        required = {'action', 'password_protocol', 'page_id', 'frame_id', 'top_url', 'selector', 'mode'}
        optional = set(request) & {'password_purpose', 'allow_autocomplete_off', 'frame_protocol', 'frame_origin', 'capture_protocol',
                                   'read_kind', 'explain'}
        reading = request.get('mode') == 'read'
        if (set(request) != required | optional | ({'username_selector'} if request.get('mode') == 'login' else set())
                or type(request.get('password_protocol')) is not int or request['password_protocol'] != PROTOCOL
                or request.get('mode') not in {'username', 'password', 'login', 'totp', 'read'}
                # Read pins need the explicit capture protocol; fill pins never carry it.
                or reading != ('capture_protocol' in request)
                or reading and (type(request['capture_protocol']) is not int or request['capture_protocol'] != CAPTURE_PROTOCOL)
                # Only an explicit QR read; a text read sends no read_kind, so an older broker refuses the field.
                or ('read_kind' in request and (not reading or request['read_kind'] != 'qr'))
                # Explain runs the fill pin's checks and arms nothing; a read pin's own checks read its value.
                or ('explain' in request and (request['explain'] is not True or reading))
                or ('password_purpose' in request and (request['mode'] != 'password' or not isinstance(request['password_purpose'], str)
                                  or request['password_purpose'] not in {'current-password', 'new-password'}))
                or ('allow_autocomplete_off' in request and (request['allow_autocomplete_off'] is not True
                        or request['mode'] != 'password' or 'password_purpose' not in request))
                # Child-frame routing is explicit: both fields or neither.
                or ('frame_protocol' in request) != ('frame_origin' in request)
                or ('frame_protocol' in request and (type(request['frame_protocol']) is not int
                        or request['frame_protocol'] != password_frames.PROTOCOL))):
            raise TargetError()
        if 'frame_origin' in request:
            password_frames.canonical_origin(request['frame_origin'])
        for key in required - {'action', 'password_protocol'} | ({'username_selector'} if request['mode'] == 'login' else set()):
            if not isinstance(request[key], str) or not 0 < len(request[key]) <= 4096:
                raise TargetError()
        https_origin(request['top_url'])
        if reading and (len(request['selector']) > MAX_READ_SELECTOR or not READ_SELECTOR.fullmatch(request['selector'])):
            raise TargetError()  # No attribute or functional selectors: pin success must not test the secret.
        with self._lock:
            if self._closed or len(self.pins) + self._creating >= MAX_PINS:
                raise TargetError()
            self._creating += 1
        try:
            return self._capture(request, profile, slot)
        finally:
            with self._lock:
                self._creating -= 1

    def _capture(self, request, profile, slot=None):
        """Do browser I/O outside the vault/map locks, then publish one pin."""
        connection = CDP(profile)
        pin, retained = None, []
        explain = request.get('explain') is True
        noted = []
        try:
            page = connection.call('Target.getTargetInfo', {'targetId': request['page_id']})['targetInfo']
            if page['type'] != 'page':
                raise TargetError()
            if page['url'] != request['top_url']:
                raise Refusal('page-changed')
            session = connection.call('Target.attachToTarget', {'targetId': request['page_id'], 'flatten': True})['sessionId']
            try:
                self._require_focus(connection, session, request['top_url'])
            except PageFocusError:
                if not explain:
                    raise
                noted.append('page-focus')  # Explain goes on: the field checks do not need the focus.
            route, guards, origin = None, (), request.get('frame_origin')
            if origin is None:
                frame = connection.call('Page.getFrameTree', session=session)['frameTree']['frame']
                if frame['id'] != request['frame_id'] or frame_url(frame) != request['top_url']:
                    raise Refusal('frame-changed')  # Child frames need the explicit frame route below.
                url, field_session = request['top_url'], session
            else:
                route = password_frames.resolve(connection, session, request['page_id'], request['top_url'],
                                                request['frame_id'], origin)
                guards = tuple(password_frames.owner_guards(connection, route['path'], guards=retained))
                frame = route['path'][-1]['frame']
                url, field_session = frame_url(frame), route['field_session']
            world = connection.call('Page.createIsolatedWorld', {'frameId': frame['id'], 'worldName': 'akdbx-password-v1'}, field_session)['executionContextId']
            read_kind = request.get('read_kind', 'text')
            if request['mode'] == 'read':
                script, args = (QR_CAPTURE if read_kind == 'qr' else READ_CAPTURE), [request['selector'], url, origin]
            else:
                script = CAPTURE
                args = [request['selector'], request.get('username_selector'), request['mode'], url, request.get('password_purpose'),
                        request.get('allow_autocomplete_off', False), origin, explain]
            arguments = [json.dumps(v) for v in args]
            evaluation = {'contextId': world, **({'returnByValue': True} if explain else {})}
            if read_kind == 'qr':
                # The decoder goes to the pin's own isolated world with the call; the pin awaits its drawing.
                arguments.insert(0, qr_decoder())
                evaluation['awaitPromise'] = True
            evaluation['expression'] = script + '(' + ','.join(arguments) + ')'
            result = connection.call('Runtime.evaluate', evaluation, field_session,
                                     timeout=QR_PIN_TIMEOUT if read_kind == 'qr' else 3)
            if 'exceptionDetails' in result:
                # A pin script throws only a code of its own table; anything else stays generic.
                found = reasons.code(result['exceptionDetails'].get('exception', {}).get('value'))
                raise Refusal(found) if found else TargetError()
            if explain:
                found = result['result'].get('value')
                if not isinstance(found, dict) or not isinstance(found.get('explain'), list):
                    raise TargetError()
                password_frames.release_guards(connection, retained)
                connection.close()  # Explain arms nothing.
                return reasons.explained(noted + found['explain'])
            if result['result'].get('type') != 'object' or 'objectId' not in result['result']:
                raise TargetError()
            pin = PasswordPin(connection, field_session, result['result']['objectId'], page['targetId'], frame['id'], url, request['mode'],
                              request['top_url'] if route else None, origin, route, guards, slot, read_kind)
            if route is not None and not password_frames.verify(connection, route, request['top_url'], origin, guards):
                raise TargetError()
            token = secrets.token_hex(32)
            with self._lock:
                if self._closed:
                    raise TargetError()
                self.pins[token] = self.clock() + TTL, pin
            return dict(ok=True, target=token, expires_in=TTL, target_delivery=DELIVERY)
        except Exception as exc:
            if pin is not None:
                pin.close()
            else:
                # Remove owner-tracking listeners from a failed child-frame pin.
                password_frames.release_guards(connection, retained)
                connection.close()
            if explain and isinstance(exc, Refusal):
                return reasons.explained(noted + [exc.reason])  # A check that the rest cannot run past.
            raise (exc if isinstance(exc, Refusal) else TargetError()) from None

    @staticmethod
    def _require_focus(connection, session, top_url):
        """Window focus and tab visibility of the page's top document, before any frame or selector.

        The one refusal that names its reason (target.PageFocusError). The top document has
        focus while the focus is anywhere in the page, also in a child frame, so the check
        reads nothing about the target, the selection or the content. A check that could
        not run leaves the reason to the pin's own checks, which refuse generically.
        """
        # Short limits: a page that does not answer must not use up the pin's own request budget.
        try:
            top = connection.call('Page.getFrameTree', session=session, timeout=1)['frameTree']['frame']
            world = connection.call('Page.createIsolatedWorld', {'frameId': top['id'], 'worldName': 'akdbx-focus-v1'},
                                    session, timeout=1)['executionContextId']
            result = connection.call('Runtime.evaluate', {'contextId': world, 'expression': FOCUS_STATE + '(' + json.dumps(top_url) + ')',
                                                          'returnByValue': True}, session, timeout=1)
            shown = None if 'exceptionDetails' in result else result.get('result', {}).get('value')
        except Exception:
            return
        if shown is False:
            raise PageFocusError()

    def frames(self, request):
        """Read-only frame discovery for one exact top-level page; no pin or value.

        The page id is optional: without it exactly one page target must have
        the exact top URL. Only origins, ids and visible field counts return.
        """
        request, profile, _ = browser_slots.select(request, self.profile, self.slots)
        allowed = {'action', 'password_protocol', 'frame_protocol', 'top_url'}
        if (set(request) - {'page_id'} != allowed or type(request.get('password_protocol')) is not int
                or request['password_protocol'] != PROTOCOL or type(request.get('frame_protocol')) is not int
                or request['frame_protocol'] != password_frames.PROTOCOL or not isinstance(request.get('top_url'), str)
                or not 0 < len(request['top_url']) <= 4096
                or 'page_id' in request and (not isinstance(request['page_id'], str) or not 0 < len(request['page_id']) <= 128)):
            raise TargetError()
        https_origin(request['top_url'])
        with self._lock:
            if self._closed or len(self.pins) + self._creating >= MAX_PINS:
                raise TargetError()
            self._creating += 1
        try:
            connection = CDP(profile)
            try:
                if 'page_id' in request:
                    page = connection.call('Target.getTargetInfo', {'targetId': request['page_id']})['targetInfo']
                    if page['type'] != 'page' or page['url'] != request['top_url']:
                        raise TargetError()
                    page_id = page['targetId']
                else:
                    pages = [t for t in connection.call('Target.getTargets')['targetInfos']
                             if t.get('type') == 'page' and t.get('url') == request['top_url']]
                    if len(pages) != 1:
                        raise TargetError()  # Missing or ambiguous: pass --page-id.
                    page_id = pages[0]['targetId']
                session = connection.call('Target.attachToTarget', {'targetId': page_id, 'flatten': True})['sessionId']
                return password_frames.listing(connection, session, page_id, request['top_url'])
            finally:
                connection.close()
        except Exception:
            raise TargetError() from None
        finally:
            with self._lock:
                self._creating -= 1

    def consume(self, token):
        """Atomically take one token; never sweep other pins during a fill."""
        with self._lock:
            found = self.pins.pop(token, None)
        if found is None:
            raise TargetError()
        if found[0] <= self.clock():
            found[1].close()
            raise TargetError()
        return found[1]

    def _recheck(self, pin, site_origins, ready, start_deadline):
        """Re-verify page, frame route and origin; return a renderer-clock deadline."""
        # The field document's origin must exactly equal the main URL's
        # origin or one KP2A_URL* origin; no suffix, site or port widening.
        if https_origin(pin.url) not in site_origins:
            raise TargetError()
        page = pin.connection.call('Target.getTargetInfo', {'targetId': pin.page_id})['targetInfo']
        if pin.route is None:
            frame = pin.connection.call('Page.getFrameTree', session=pin.session)['frameTree']['frame']
            if page['url'] != pin.url or frame_url(frame) != pin.url or frame['id'] != pin.frame_id or not ready():
                raise TargetError()
        elif (page['url'] != pin.top_url or not ready()
                or not password_frames.verify(pin.connection, pin.route, pin.top_url, pin.frame_origin, pin.guards)):
            raise TargetError()  # Any frame, owner or parent change refuses.
        # Sample renderer time without secrets. Using this older sample
        # plus the remaining host budget gives a conservative renderer
        # deadline, even if the subsequent call sits in its queue.
        sample = pin.connection.call('Runtime.callFunctionOn', {
            'objectId': pin.object_id, 'functionDeclaration': 'function() { return performance.now(); }',
            'returnByValue': True,
        }, pin.session)
        timestamp = sample['result']['value']
        remaining = min(start_deadline - self.clock(), TTL)
        if type(timestamp) not in {int, float} or remaining <= 0 or not ready():
            raise TargetError()
        return timestamp + remaining * 1000

    def read(self, pin, site_origins, ready, start_deadline):
        """Return the pinned element's checked value; the caller never returns it over RPC."""
        if pin.mode != 'read':
            raise TargetError()
        renderer_deadline = self._recheck(pin, site_origins, ready, start_deadline)
        result = pin.connection.call('Runtime.callFunctionOn', {
            'objectId': pin.object_id, 'functionDeclaration': READ,
            'arguments': [{'value': renderer_deadline}], 'returnByValue': True,
        }, pin.session)
        value = result.get('result', {}).get('value') if 'exceptionDetails' not in result else None
        if not isinstance(value, str):
            raise TargetError()
        return value

    def deliver(self, pin, mode, username, password, site_origins, ready, start_deadline):
        """site_origins: the credential's exact (scheme, host, port) origins."""
        started = False
        try:
            if mode != pin.mode or pin.mode == 'read':
                raise TargetError()
            if mode == 'totp' and (username != '' or not isinstance(password, str) or not re.fullmatch(r'(?:[0-9]{6}|[0-9]{8})', password)):
                raise TargetError()
            renderer_deadline = self._recheck(pin, site_origins, ready, start_deadline)
            if mode == 'totp':
                preflight = pin.connection.call('Runtime.callFunctionOn', {
                    'objectId': pin.object_id,
                    'functionDeclaration': 'function(digits) { return this.check() && this.acceptsTotp(digits); }',
                    'arguments': [{'value': len(password)}], 'returnByValue': True,
                }, pin.session)
                if 'exceptionDetails' in preflight or preflight['result'].get('value') is not True or not ready():
                    raise TargetError()
            started = True
            result = pin.connection.call('Runtime.callFunctionOn', {
                'objectId': pin.object_id, 'functionDeclaration': FILL,
                'arguments': [{'value': v} for v in (mode, username, password, renderer_deadline)], 'returnByValue': True,
            }, pin.session)
            if 'exceptionDetails' in result:
                raise TargetError()
            if result['result'].get('value') is not True:
                started = False
                raise TargetError()
        except Exception:
            raise DeliveryError(started) from None
