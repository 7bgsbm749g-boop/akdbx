"""DOM-bound card delivery. This module has no keyboard or clipboard backend."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import time
from urllib.parse import urlsplit

from .cards import FILL_FIELDS
from . import card_processor
from . import card_hit_test
from .runtime import open_private_runtime_directory
from . import cdp_peer
from . import browser_slots
from . import field_rules, password_frames, reasons
from .field_rules import DIAGNOSE

DELIVERY = 'cdp-card-element-v1'
CARD_PURPOSE_PROTOCOL = 1
TTL = 30
MAX_PINS = 16


class CardTargetError(Exception):
    """A refused card, identity or code pin; ``reason`` names a check before any secret, or is None.

    ``page_text``: what that check found on the page (``reasons.split``), or None.
    """

    def __init__(self, reason=None):
        super().__init__()
        self.reason, self.page_text = reasons.split(reason)


def failure(started=False, *, kind='card'):
    return dict(ok=False, delivery='uncertain' if started else 'not-started',
                error=f'{kind} fill outcome uncertain; do not retry automatically' if started else
                f'{kind} fill not started: target unavailable, changed or unsupported; pin again')


def pin_failure(exc, kind='card'):
    """A pin refusal: its named reason when it has one, else the generic answer."""
    reason = getattr(exc, 'reason', None)
    return reasons.refusal(reason, f'{kind} fill', exc.page_text) if reason else failure(kind=kind)


def named_refusal(cdp, session, context, request, kind, cross_origin, purpose, allow_off):
    """Why the pin script refused, from the shared field rules on the same page, or None.

    It runs only after the pin script refused and before any entry is read; a
    refusal these checks cannot name stays generic.
    """
    # A phone-digit pin (browser_identity, request checked by digit_spec): its box at the digit's place.
    digit = dict(index=request['phone_digit'] - 1, count=request['of_last']) if 'phone_digit' in request else False
    arguments = [request['selector'], kind, request['field'], request['frame_url'], request['top_url'],
                 cross_origin, purpose is not False, allow_off is True, digit]
    try:
        result = cdp.call('Runtime.evaluate', dict(
            expression='(' + DIAGNOSE + ')(' + ','.join(map(json.dumps, arguments)) + ')', contextId=context,
            silent=True, returnByValue=True, timeout=1000), session)
    except Exception:
        return None
    found = result.get('result', {}).get('value') if 'exceptionDetails' not in result else None
    return next((r for r in found if reasons.split(r)[0]), None) if isinstance(found, list) else None


# An app field (native or Android) has no page whose handlers could see the value.
NOTIFY_PAGE_REFUSED = dict(ok=False, delivery='not-started',
                           error='identity fill not started: --notify-page needs a web page, and an app field has none; '
                                 'pin again and fill without --notify-page')


def secure_url(value):
    if (not isinstance(value, str) or len(value) > 4096 or not value.isascii()
            or any(ord(c) <= 32 or ord(c) == 127 for c in value) or '\\' in value):
        raise CardTargetError()
    try:
        u = urlsplit(value)
        port = u.port  # A port that is not a number raises here: refuse it like any other bad URL.
    except ValueError:
        raise CardTargetError() from None
    if u.scheme != 'https' and u.scheme and u.hostname:
        raise CardTargetError('page-insecure')
    if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None or port == 0:
        raise CardTargetError()
    return u.hostname.lower(), port or 443


def checkout_relation(kind, request, approved):
    top, frame = request['top_url'], request['frame_url']
    if kind == 'identity' and request.get('address_processor'):
        return 'address' if card_processor.address_allowed(top, frame, approved) else None
    from .page_url import FRAME_LIMIT
    return card_processor.frame_kind(top, card_processor.https_origin(frame, limit=FRAME_LIMIT), approved)


def relation_reason(kind, relation):
    """Why a ``kind`` field may not be pinned in a frame of this relation to the top page, or None.

    Cards may also go to another origin of the merchant's site or to a listed or
    approved processor. Identities need a separate opt-in there. Codes stay on the top origin.
    """
    if kind == 'identity' and relation == 'address':
        return None
    if relation == 'merchant' or kind == 'card' and relation in ('site', 'processor'):
        return None
    return 'frame-not-processor' if kind == 'card' else 'frame-cross-site'


def browser_endpoint(profile, *, writers=()):
    # Reuse the broker's anchored, owned, private-directory policy. The profile
    # is local deployment configuration, never supplied by a fill RPC.
    if os.name == 'nt':
        from . import windows_browser
        try:
            return windows_browser.endpoint(profile)
        except Exception:
            raise CardTargetError() from None
    # writers: a broker in its own account may write a folder above the profile (an ACL entry).
    _, directory = open_private_runtime_directory(Path(profile), writers=writers)
    try:
        fd = os.open('DevToolsActivePort', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'r', encoding='ascii') as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o022 or info.st_size > 256 or info.st_nlink != 1):
                raise CardTargetError()
            if sys.platform == 'darwin':
                from .macos import require_private_acl
                require_private_acl(fd)
            parts = source.read(257).splitlines()
        if (len(parts) != 2 or not re.fullmatch(r'[0-9]{1,5}', parts[0])
                or not 1 <= int(parts[0]) <= 65535
                or not re.fullmatch(r'/devtools/browser/[a-zA-Z0-9-]{1,80}', parts[1])):
            raise CardTargetError()
        return 'ws://127.0.0.1:' + parts[0] + parts[1]
    finally:
        os.close(directory)


def verify_peer(connection):
    try:
        cdp_peer.verify_peer(connection)
    except Exception:
        raise CardTargetError() from None


class CDP:
    def __init__(self, profile):
        import websocket
        # A browser connection that the desktop user's CLI passed to a broker in its own
        # account (devtools_handoff) checks itself and gives its socket once.
        devtools = getattr(profile, 'devtools_endpoint', None)
        url = devtools() if devtools is not None else browser_endpoint(profile)
        open_verified = getattr(profile, 'open_verified_socket', None)
        raw = open_verified() if open_verified else socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection = None
        try:
            raw.settimeout(2)
            if open_verified is None:
                raw.connect(('127.0.0.1', urlsplit(url).port))
                verify_peer(raw)
            connection = websocket.create_connection(url, socket=raw, redirect_limit=0, timeout=2,
                                                      suppress_origin=True, http_no_proxy=['127.0.0.1'])
            if connection.sock is not raw or connection.getstatus() != 101:
                raise CardTargetError()
        except BaseException:
            try:
                if connection is not None:
                    connection.close(timeout=0)
            finally:
                raw.close()
            raise
        self.socket = connection
        self.counter = 0

    def call(self, method, params=None, session=None, *, timeout=2):
        self.counter += 1
        request = dict(id=self.counter, method=method, params=params or {})
        if session:
            request['sessionId'] = session
        deadline = time.monotonic() + timeout
        self.socket.send(json.dumps(request, separators=(',', ':')))
        for _ in range(128):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CardTargetError()
            self.socket.settimeout(remaining)
            raw = self.socket.recv()
            if not isinstance(raw, str) or len(raw) > 1024 * 1024:
                raise CardTargetError()
            result = json.loads(raw)
            if result.get('id') != self.counter:
                continue
            if 'error' in result or not isinstance(result.get('result'), dict):
                raise CardTargetError()
            return result['result']
        raise CardTargetError()

    def close(self):
        self.socket.close(timeout=0)


# All DOM methods run in a private isolated world. Page JavaScript cannot replace
# its builtins or the native value setter. Capture the actual element, not a
# selector to resolve later. Every check and the write run in one JS task.
PIN_SCRIPT = r'''(selector, field, frameURL, topURL, crossOrigin=false, identity=false, purpose=false, allowOff=false, shadowRootOf=null) => {
  __STYLE_GUARD__
  const RULES = __FIELD_RULES__;
  const matches = document.querySelectorAll(selector);
  if (matches.length !== 1) return null;
  const el = matches[0], doc = document, form = el.form, parent = el.parentElement;
  const input = el instanceof HTMLInputElement;
  const select = el instanceof HTMLSelectElement;
  const textarea = identity && field === 'street-address' && el instanceof HTMLTextAreaElement;
  // A card expiry month or year in a custom dropdown, with an explicit field
  // purpose: a type=button <button> or a role=combobox element that opens one
  // listbox, named by aria-controls or aria-owns, of role=option choices.
  function ariaList() {
    if (identity || crossOrigin || purpose !== field || !['cc-exp-month','cc-exp-year'].includes(field) ||
        input || select || !(el instanceof HTMLElement)) return null;
    const role = el.getAttribute('role'), popup = (el.getAttribute('aria-haspopup') || '').toLowerCase();
    if (el instanceof HTMLButtonElement ? el.type !== 'button' || role !== null && role !== 'combobox' :
        role !== 'combobox') return null;
    // A combobox may also say aria-haspopup="true" (Microsoft's card form). The
    // list it owns must then not be anything but a listbox (a menu refuses), and
    // the fill still accepts only a role=listbox list.
    if (role === 'combobox' ? el.hasAttribute('aria-haspopup') && popup !== 'listbox' && popup !== 'true' :
        popup !== 'listbox') return null;
    // A click must not also follow a link, submit a form or activate a label.
    if (el.parentElement?.closest('a[href],button,label,summary') ||
        el.getAttribute('aria-disabled') === 'true' || el.closest('[inert]')) return null;
    const owned = ['aria-controls','aria-owns'].filter(a => el.hasAttribute(a)).map(a => el.getAttribute(a).trim());
    if (!owned.length || owned.some(n => !/^[^\t\n\f\r ]+$/.test(n)) || new Set(owned).size !== 1) return null;
    const list = popup === 'true' ? doc.getElementById(owned[0]) : null;
    if (list && list.getAttribute('role') !== 'listbox') return null;
    return owned[0];
  }
  const listId = ariaList(), aria = listId !== null;
  const birth = identity && RULES.BDAY.includes(field);
  const segment = birth && RULES.birthSegment(el, field);
  if (!input && !select && !textarea && !aria && !segment) return null;
  const type = el.type, autocomplete = el.getAttribute('autocomplete');
  if ((purpose !== false || segment) && purpose !== field) return null;
  // The shared field rule (field_rules): the element type the detail needs, then
  // the autocomplete token in the HTML grammar, or the purpose the agent named
  // after it checked the page (no token or `on`; `off`, or a value that names
  // no detail, only with its own flag).
  // A custom dropdown's element type is checked above (ariaList).
  const kind = identity ? 'identity' : 'card';
  const wrong = aria ? RULES.token(el, kind, field, purpose === field, allowOff) :
    RULES.purpose(el, kind, field, purpose === field, allowOff);
  if (wrong) return null;
  const proto = input || segment ? HTMLInputElement.prototype :
    textarea ? HTMLTextAreaElement.prototype : HTMLSelectElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  const getter = Object.getOwnPropertyDescriptor(proto, 'value').get;
  const selectIndex = identity && select && Object.getOwnPropertyDescriptor(proto, 'selectedIndex');
  const binding = birth && RULES.birthBinding(el, field);
  // Never replace an existing or partly typed date. A number or date input
  // can have an empty value while the browser is editing an invalid number.
  const placeholder = segment && el.textContent;
  const valueText = birth && el.getAttribute('aria-valuetext');
  const hint = {'bday-day':'dd','bday-month':'mm','bday-year':'yyyy'}[field];
  const emptyHint = text => ['empty', hint].includes(text.trim().toLowerCase());
  // For a cleared native input the value attribute can still set the
  // step base. Bind that attribute only until the write starts.
  const stepBase = birth && input ? el.getAttribute('value') : null;
  function empty() {
    if (el.hasAttribute('aria-valuenow') || el.getAttribute('aria-valuetext') !== valueText ||
        valueText && !emptyHint(valueText)) return false;
    if (!segment) return getter.call(el) === '' && !el.validity.badInput && el.getAttribute('value') === stepBase;
    return el.textContent === placeholder && ['', hint].includes(placeholder.trim().toLowerCase());
  }
  if (birth && (crossOrigin || binding === null || !empty())) return null;
  function birthValue(value) {
    const pattern = {'bday-day': /^(0[1-9]|[12][0-9]|3[01])$/, 'bday-month': /^(0[1-9]|1[0-2])$/,
                     'bday-year': /^(?!0000)[0-9]{4}$/, bday: /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/}[field];
    if (typeof value !== 'string' || !pattern.test(value) || !empty()) return null;
    const actual = type === 'number' ? String(Number(value)) : value;
    // Check native calendar/range/step constraints without writing into the page.
    const probe = doc.createElement('input');
    probe.type = field === 'bday' ? 'date' : 'number';
    if (type === probe.type && stepBase !== null) probe.defaultValue = stepBase;
    probe.min = el.min || '';
    probe.max = el.max || '';
    probe.step = el.step || '';
    setter.call(probe, actual);
    if (getter.call(probe) !== actual || !probe.validity.valid || input && actual.length < el.minLength) return null;
    // ARIA bounds do not establish a native step base.
    probe.step = 'any';
    probe.min = el.getAttribute('aria-valuemin') || '';
    probe.max = el.getAttribute('aria-valuemax') || '';
    if (!probe.validity.valid) return null;
    if (el.hasAttribute('pattern') && ['tel','text'].includes(type)) {
      probe.type = type;
      probe.pattern = el.pattern;
      if (probe.validity.patternMismatch) return null;
    }
    return actual;
  }
  let segmentWritten = false;
  // A segmented editor can advance focus as it consumes the entire part.
  // The original node and selector must still match and no second write follows.
  const focused = () => doc.activeElement === el || segmentWritten &&
    doc.activeElement?.parentElement === parent && doc.activeElement.getAttribute('role') === 'spinbutton';
  async function insertSegment(value) {
    const event = new InputEvent('beforeinput', {inputType:'insertText', data:value, bubbles:true, cancelable:true});
    if (el.dispatchEvent(event)) return 'uncertain';
    segmentWritten = true;
    // The widget owns its state. Never paint the text or set an ARIA value.
    await pause();
    const shown = el.textContent.trim(), now = el.getAttribute('aria-valuenow');
    const spoken = el.getAttribute('aria-valuetext');
    if (spoken !== null && (!spoken.trim() || emptyHint(spoken))) return 'uncertain';
    const same = text => (text === value || text === String(Number(value)));
    return valid() && same(shown) && same(now) ? 'filled' : 'uncertain';
  }
  // The shared style guard (card_processor.styleChain) on the node and every element that draws it.
  function shown(node, owner, forbidTransform=false) {
    return styleChain(node, owner, forbidTransform, shadowRootOf) === true &&
      owner.visibilityState === 'visible' && !node.closest('[inert]');
  }
  function exposed(node, owner) {
    const rect = node.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0 || !shown(node, owner)) return false;
    const hit = owner.elementFromPoint(rect.left + rect.width/2, rect.top + rect.height/2);
    // A dropdown button's own text and icon are part of it.
    return hit === node || aria && node === el && ownPart(hit);
  }
  function valid() {
    if (!isSecureContext || location.href !== frameURL || (!crossOrigin && window.top.location.href !== topURL) ||
        !el.isConnected || el.ownerDocument !== doc || el.getRootNode() !== doc ||
        el.form !== form || el.parentElement !== parent ||
        el.type !== type || el.getAttribute('autocomplete') !== autocomplete ||
        (birth && RULES.birthBinding(el, field) !== binding) ||
        (aria && ariaList() !== listId) ||
        el.disabled || el.matches(':disabled') || el.readOnly || el.hidden || el.closest('[inert]') ||
        document.querySelectorAll(selector).length !== 1 || document.querySelector(selector) !== el ||
        document.visibilityState !== 'visible') return false;
    if (identity && (!doc.hasFocus() || !focused() || (select && el.multiple))) return false;
    return place(el);
  }
  // Where the element shows on the page, or false when it or a frame above it is hidden or covered there.
  function place(node) {
    if (!exposed(node, doc)) return false;
    // A cross-origin card frame cannot inspect its parents. The retained
    // merchant-side guards and browser frame ancestry supply that check.
    const rect = node.getBoundingClientRect();
    let x = rect.left + rect.width/2, y = rect.top + rect.height/2;
    const point={x,y,width:innerWidth,height:innerHeight,rootX:x+scrollX,rootY:y+scrollY};
    if (crossOrigin) return point;
    let view = window;
    for (let i = 0; view !== view.top; ++i) {
      const frame = view.frameElement, owner = view.parent.document;
      if (i >= 16 || !frame || !shown(frame, owner, true) || !frame.offsetWidth || !frame.offsetHeight) return false;
      const box = frame.getBoundingClientRect(), inside = pageArea(frame);
      x = box.left + (inside.left + x) * box.width / frame.offsetWidth;
      y = box.top + (inside.top + y) * box.height / frame.offsetHeight;
      if (owner.elementFromPoint(x,y) !== frame) return false;
      view = view.parent;
    }
    return {...point,rootX:x+window.top.scrollX,rootY:y+window.top.scrollY};
  }
  // Elements inside the dropdown button, never an embedded document.
  function ownPart(node) {
    return node instanceof Element && node !== el && el.contains(node) &&
      !node.closest('iframe,frame,object,embed') && node.getRootNode() === doc;
  }
  const text = node => (node.textContent || '').replace(/\s+/g, ' ').trim();
  const pause = () => new Promise(resolve => setTimeout(resolve, 25));
  // The open listbox's enabled choices, or null while it has none.
  function ariaOptions() {
    const list = doc.getElementById(listId);
    if (!list || list.getAttribute('role') !== 'listbox' || list.getRootNode() !== doc ||
        doc.querySelectorAll('#' + CSS.escape(listId)).length !== 1 || list.contains(el) || el.contains(list) ||
        list.closest('[hidden],[inert]')) return null;
    const options = Array.from(list.querySelectorAll('[role="option"]')).filter(o =>
      o.closest('[role="listbox"]') === list && o.getAttribute('aria-disabled') !== 'true' &&
      !o.closest('[hidden],[inert]') && !(o.disabled === true));
    return options.length ? options : null;
  }
  // An option's visible text and its value attributes.
  const names = o => [text(o), o.getAttribute('data-value'), o.getAttribute('value')]
    .filter(v => v !== null).map(v => v.trim()).filter(v => v !== '');
  const MONTHS = ['january','february','march','april','may','june','july','august','september','october',
                  'november','december'];
  // The visible text names the saved value. A value attribute counts only when
  // the text is that month's English name: a list that shows names may count
  // its values from 0, so a value alone could name another month.
  function matching(o, forms) {
    const shown = text(o);
    if (forms.includes(shown)) return true;
    const name = field === 'cc-exp-month' ? MONTHS[Number(forms[0]) - 1] : null;
    const label = shown.toLowerCase().replace(/\.$/, '');
    return name !== null && (label === name || label === name.slice(0, 3)) &&
      names(o).slice(1).some(v => forms.includes(v));
  }
  // Open the dropdown, choose the one option that names the saved month or
  // year, and confirm the choice. No keys are sent; the value is never typed.
  async function choose(value, maxAgeMs) {
    const forms = field === 'cc-exp-month' ?
      (/^(0[1-9]|1[0-2])$/.test(value) ? [value, String(Number(value))] : null) :
      /^[0-9]{4}$/.test(value) ? [value, value.slice(2)] : /^[0-9]{2}$/.test(value) ? ['20' + value, value] : null;
    if (!forms) return 'refused';
    const late = () => performance.now() - pinnedAt >= Math.min(30000, maxAgeMs);
    const opened = el.getAttribute('aria-expanded') !== 'true';
    // A refusal leaves the selection as it was: it only closes what it opened.
    const refuse = () => {
      try {
        if (opened && el.isConnected && el.getAttribute('aria-expanded') === 'true') el.click();
      } catch {
        // The selection did not change.
      }
      return 'refused';
    };
    if (opened) el.click();
    let options = null;
    for (let i = 0; i < 24 && options === null; ++i) {
      await pause();
      if (late() || !valid()) return refuse();
      options = ariaOptions();
    }
    if (options === null) return refuse();
    const matches = options.filter(o => matching(o, forms));
    if (matches.length !== 1) return refuse();
    // Confirm only with what named the saved value: the visible text, and a value
    // attribute only when it names it too (never a stale label equal to another value).
    const option = matches[0], chosen = [text(option), ...names(option).slice(1).filter(n => forms.includes(n))];
    if (option.closest('a[href],label,summary,input,select,textarea,button:not([type="button" i])') ||
        option.querySelector('a[href],input,select,textarea,button,iframe,frame,object,embed') ||
        late() || !valid() || ariaOptions()?.includes(option) !== true) return refuse();
    option.click();
    // The button (or its label inside it, beside an icon) shows the choice, or
    // the option stays selected.
    for (let i = 0; i < 24; ++i) {
      if (!el.isConnected) return 'uncertain';
      // The button's own value attributes never confirm: they may be stale.
      const shows = [el, ...el.querySelectorAll('*')].some(n => chosen.includes(text(n)));
      if (shows || option.isConnected && option.getAttribute('aria-selected') === 'true') return 'filled';
      await pause();
    }
    return 'uncertain';
  }
  if (!valid()) return null;
  const pinnedAt = performance.now();
  return {node() { return el; },geometry() { return valid() || null; },
  // A hit can land on the segment's text or the dropdown button's text or icon.
  part(node) {
    const element = node instanceof Text ? node.parentElement : node;
    return segment && node instanceof Text && element === el ||
      aria && (node instanceof Text && element === el || ownPart(element));
  },
  fill(value, maxAgeMs, notifyPage) {
    if (performance.now() - pinnedAt >= Math.min(30000, maxAgeMs) || !valid()) return 'refused';
    if (aria) return choose(value, maxAgeMs);
    if (identity && field === 'tel-national' &&
        (typeof value !== 'string' || !/^[0-9]{4,14}$/.test(value))) return 'refused';
    if (birth) {
      value = birthValue(value);
      if (value === null || performance.now() - pinnedAt >= Math.min(30000, maxAgeMs)) return 'refused';
      if (segment) return notifyPage === true ? insertSegment(value) : 'refused';
    }
    if (identity && input && value.includes('\n')) return 'refused';
    if ((input || textarea) && el.maxLength >= 0 && value.length > el.maxLength) return 'refused';
    let actual = value, option;
    if (select) {
      const options = Array.from(el.options).filter(o => !o.disabled && !o.parentElement.disabled &&
        (o.value === value || field === 'cc-exp-month' && /^[0-9]{1,2}$/.test(o.value) && Number(o.value) === Number(value)));
      if (options.length !== 1) return 'refused';
      option = options[0];
      actual = option.value;
    }
    if (performance.now() - pinnedAt >= Math.min(30000, maxAgeMs)) return 'refused';
    if (selectIndex) {
      selectIndex.set.call(el, option.index);
    } else {
      setter.call(el, actual);
    }
    if (identity) {
      const retained = () => getter.call(el) === actual && (!birth || el.validity.valid) &&
        (!selectIndex || el.options[el.selectedIndex] === option);
      if (notifyPage === true) {
        el.dispatchEvent(new Event('input', {bubbles:true}));
        if (!valid() || !retained()) return 'uncertain';
        el.dispatchEvent(new Event('change', {bubbles:true}));
        if (!valid()) return 'uncertain';
      }
      return retained() ? 'filled' : 'uncertain';
    }
    el.dispatchEvent(new Event('input', {bubbles:true}));
    el.dispatchEvent(new Event('change', {bubbles:true}));
    const accepted=getter.call(el);
    // Secured fields may format grouping spaces during their input handler.
    // Accept only an equivalent number/expiry; other edits remain uncertain.
    const equivalent=crossOrigin && ['cc-number','cc-exp'].includes(field) &&
      accepted.replace(/\s/g,'') === actual.replace(/\s/g,'');
    return accepted === actual || equivalent ? 'filled' : 'uncertain';
  }};
}'''.replace('__STYLE_GUARD__', card_processor.STYLE_GUARD)
PIN_SCRIPT = field_rules.inject(PIN_SCRIPT)


# Card fields that take an explicit purpose (pin-card-target --field-purpose).
CARD_PURPOSE_FIELDS = ('cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year', 'cc-name')


def field_purpose(kind, request):
    """The pin's explicit field purpose and autocomplete-off flag, checked.

    ``field_purpose`` must name the pinned field; ``allow_autocomplete_off``
    must be ``True`` and needs ``field_purpose``. Identity pins except tel-national take them. A
    card pin takes them for ``CARD_PURPOSE_FIELDS`` only, in any accepted frame.
    """
    purpose, allow_off = request.get('field_purpose', False), request.get('allow_autocomplete_off', False)
    card = kind == 'card' and purpose in CARD_PURPOSE_FIELDS
    if ('field_purpose' in request or 'allow_autocomplete_off' in request) and (
            kind != 'identity' and not card
            or request.get('field') == 'tel-national'
            or 'field_purpose' in request and request['field_purpose'] != request.get('field')
            or 'allow_autocomplete_off' in request and (request['allow_autocomplete_off'] is not True
                                                        or 'field_purpose' not in request)):
        raise CardTargetError()
    return purpose, allow_off


class BrowserCards:
    kind = 'card'
    delivery = DELIVERY
    fields = FILL_FIELDS
    # Verification-code pins use their own derived script (browser_code).
    pin_script = PIN_SCRIPT
    pin_extra = ()

    def _pin_variant(self, request):
        """Extra request keys, the pin script and its extra arguments for this pin request."""
        return set(), self.pin_script, self.pin_extra

    def _failure(self, started=False):
        return failure(started, kind=self.kind)

    def _receipt(self):
        return {f'{self.kind}_delivery': self.delivery}

    def __init__(self, profile=None, *, clock=time.monotonic, connector=CDP, slots=None):
        self.profile, self.clock, self.connector, self.slots = profile, clock, connector, slots
        # The user's approved processor origins (the vault list); the broker sets it.
        self.approved = lambda: ()
        self.pins = {}

    @property
    def configured(self):
        return self.profile is not None or self.slots is not None

    def capabilities(self):
        return dict(cards_supported=True, card_protocol=1, card_delivery=DELIVERY,
                    card_browser_configured=self.configured,
                    # One frame rule: the merchant's site or a listed processor origin.
                    card_frame_protocol=card_processor.PROTOCOL, card_frame_rule=card_processor.RULE,
                    card_processor_origins=list(card_processor.PROCESSOR_ORIGINS),
                    # pin-card-target --field-purpose, and ARIA expiry dropdowns.
                    card_field_purpose_protocol=CARD_PURPOSE_PROTOCOL)

    def prune(self):
        for token, pin in list(self.pins.items()):
            if pin['expires'] <= self.clock():
                self._close(self.pins.pop(token))

    @staticmethod
    def _close(pin):
        # The guards on the frames between watch for changes until they are released.
        password_frames.release_guards(pin['cdp'], pin.get('owners', ()))
        try:
            pin['cdp'].close()
        except Exception:
            pass

    def close(self):
        for pin in self.pins.values():
            self._close(pin)
        self.pins.clear()

    @staticmethod
    def _frames(cdp, session, request):
        tree = cdp.call('Page.getFrameTree', session=session)['frameTree']
        if card_processor.document_url(tree['frame']) != request['top_url']:
            raise CardTargetError('page-changed')
        pending = [tree]
        for _ in range(256):
            if not pending:
                break
            node = pending.pop()
            frame = node['frame']
            if frame['id'] == request['frame_id']:
                if card_processor.document_url(frame) != request['frame_url']:
                    raise CardTargetError('frame-changed')
                return
            pending.extend(node.get('childFrames', []))
        raise CardTargetError('frame-changed')

    def pin(self, request):
        request, profile, slot = browser_slots.select(request, self.profile, self.slots)
        protocol = f'{self.kind}_protocol'
        allowed = {'action', protocol, 'page_id', 'frame_id', 'top_url', 'frame_url', 'selector', 'field'}
        allowed |= card_processor.checkout_keys(self.kind, request, CardTargetError)
        purpose, allow_off = field_purpose(self.kind, request)
        allowed |= set(request) & {'field_purpose', 'allow_autocomplete_off'}
        variant_keys, pin_script, pin_extra = self._pin_variant(request)
        allowed |= variant_keys
        self.prune()
        if (set(request) != allowed or type(request.get(protocol)) is not int or request[protocol] != 1
                or profile is None or len(self.pins) >= MAX_PINS or request.get('field') not in self.fields
                or any(not isinstance(request.get(k), str) or not 0 < len(request[k]) <= 4096
                       for k in ('page_id', 'frame_id', 'selector'))):
            raise CardTargetError()
        secure_url(request['top_url'])
        secure_url(request['frame_url'])
        relation = checkout_relation(self.kind, request, self.approved())
        cross_origin = relation in ('site', 'processor', 'address')
        refused = relation_reason(self.kind, relation)
        if refused:
            raise CardTargetError(refused)
        cdp = self.connector(profile)
        try:
            info = cdp.call('Target.getTargetInfo', dict(targetId=request['page_id']))['targetInfo']
            if info['type'] != 'page':
                raise CardTargetError()
            if info['url'] != request['top_url']:
                raise CardTargetError('page-changed')
            session = cdp.call('Target.attachToTarget', dict(targetId=request['page_id'], flatten=True))['sessionId']
            request = card_processor.resolve_frame(cdp, session, request, CardTargetError)
            if cross_origin:
                state = card_processor.pin(cdp, session, request, PIN_SCRIPT, secure_url, CardTargetError, self.clock,
                                           purpose, allow_off, identity=self.kind == 'identity',
                                           diagnose=lambda frame, world: named_refusal(
                                               cdp, frame, world, request, self.kind, True, purpose, allow_off))
                if self.clock() >= state['created'] + TTL:
                    raise CardTargetError()
                token = secrets.token_hex(32)
                self.pins[token] = dict(cdp=cdp, **state, field=request['field'], cross_origin=True,
                    request=dict(request), expires=state['created'] + TTL, slot=slot)
                return dict(ok=True, target=token, expires_in=TTL, field=request['field'], **self._receipt())
            self._frames(cdp, session, request)
            context = cdp.call('Page.createIsolatedWorld', dict(frameId=request['frame_id'],
                               worldName=f'akdbx-{self.kind}-v1'), session)['executionContextId']
            arguments = [request[k] for k in ('selector', 'field', 'frame_url', 'top_url')]
            if self.kind == 'identity':
                arguments.extend((False, True, purpose, allow_off))
            elif self.kind == 'card' and purpose is not False:
                arguments.extend((False, False, purpose, allow_off))
            arguments.extend(pin_extra)
            expression = '(' + pin_script + ')(' + ','.join(map(json.dumps, arguments)) + ')'
            result = cdp.call('Runtime.evaluate', dict(expression=expression, contextId=context,
                              silent=True, timeout=1000), session)
            created = self.clock()
            obj = result.get('result', {})
            if 'exceptionDetails' not in result and obj.get('subtype') == 'null':
                raise CardTargetError(named_refusal(cdp, session, context, request, self.kind, False, purpose, allow_off))
            if 'exceptionDetails' in result or not obj.get('objectId'):
                raise CardTargetError()
            input_node = card_hit_test.retained_node(cdp,session,obj['objectId'])
            if card_hit_test.input_point(cdp,session,obj['objectId'],input_node,request['frame_id'],context) is None:
                # A closed shadow root that draws the field has its own reason (0.69.0); any other miss is generic.
                raise CardTargetError('field-shadow' if card_hit_test.closed_root(cdp, session, obj['objectId'])
                                      else None)
            if self.clock() >= created + TTL:
                raise CardTargetError()
            token = secrets.token_hex(32)
            self.pins[token] = dict(cdp=cdp, session=session, obj=obj['objectId'], field=request['field'],
                                    request=dict(request), created=created, expires=created + TTL,input_node=input_node,
                                    slot=slot, context=context)
            return dict(ok=True, target=token, expires_in=TTL, field=request['field'], **self._receipt())
        except BaseException:
            cdp.close()
            raise

    def consume(self, token):
        self.prune()
        pin = self.pins.pop(token, None) if isinstance(token, str) else None
        if pin is None:
            raise CardTargetError()
        return pin

    def fill(self, pin, value, field, ready, deadline=None, *, notify_page=False):
        started = False
        try:
            if field != pin['field'] or not ready() or pin['expires'] <= self.clock():
                return self._failure()
            if pin.get('cross_origin'):
                # The user may have removed the processor from the vault list since the pin.
                if (checkout_relation(self.kind, pin['request'], self.approved())
                        not in ('site', 'processor', 'address')
                        or not card_processor.check(pin['cdp'], pin, pin['request'], secure_url, CardTargetError)):
                    return self._failure()
            else:
                self._frames(pin['cdp'], pin['session'], pin['request'])
                if card_hit_test.input_point(pin['cdp'],pin['session'],pin['obj'],
                        pin['input_node'],pin['request']['frame_id'],pin.get('context')) is None:
                    return self._failure()
            if not ready() or pin['expires'] <= self.clock():
                return self._failure()
            deadline = self.clock() + 4 if deadline is None else deadline
            max_age_ms = max(0, min(30000, (deadline - pin['created']) * 1000))
            started = True  # An unanswered RPC may already have changed the field.
            # A dropdown choice (an ARIA expiry button) spans a few tasks and returns a promise.
            result = pin['cdp'].call('Runtime.callFunctionOn', dict(objectId=pin['obj'],
                functionDeclaration='function(value, maxAgeMs, notify) { return this.fill(value, maxAgeMs, notify); }',
                arguments=[dict(value=value), dict(value=max_age_ms), dict(value=notify_page)], returnByValue=True,
                awaitPromise=True, silent=True), pin['session'])
            state = result.get('result', {}).get('value') if 'exceptionDetails' not in result else None
            if state == 'refused':
                return self._failure()
            if state == 'delivered':
                # Each box of a split code took its digit. A page that takes the code can
                # remove its boxes at once, so there is no field left to check.
                return dict(ok=True, filled=field, **self._receipt())
            if state != 'filled':
                return self._failure(True)
            if pin.get('cross_origin') and not card_processor.check(
                    pin['cdp'], pin, pin['request'], secure_url, CardTargetError):
                return self._failure(True)
            if not pin.get('cross_origin') and card_hit_test.input_point(pin['cdp'],pin['session'],pin['obj'],
                    pin['input_node'],pin['request']['frame_id'],pin.get('context')) is None:
                return self._failure(True)
            return dict(ok=True, filled=field, **self._receipt())
        except Exception:
            return self._failure(started)
        finally:
            self._close(pin)
