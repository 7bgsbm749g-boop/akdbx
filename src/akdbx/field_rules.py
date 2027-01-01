"""One field-purpose rule and one visibility check for every field kind (0.67.0).

``FIELD_RULES`` is a JavaScript expression. The password, card, identity and
code pin scripts (both agent routes: CDP and the fill extension, which embeds
the same scripts) and the toolbar popup all use it, so a field shape that one
route accepts is accepted by the others, and a hide technique that one refuses
is refused by all. docs/field-rules.md is the table of which check applies to
which kind and why.

Each check answers ``null`` (passes) or a named reason from ``reasons.REASONS``:
both describe only the page and the field, never a saved value.

The purpose rule takes, in this order:

- the element type that the detail needs (a password only into a masked
  ``type=password`` input, an expiry month or year also into a ``<select>``,
  and so on): otherwise ``field-kind``;
- the standard ``autocomplete`` token, in the HTML grammar
  ``[section-*] [shipping|billing] [home|work|mobile|fax|pager] field [webauthn]``
  with the parts each kind allows: a token that names another detail refuses
  (``token-conflict``);
- else, with no token or only ``on``, the purpose that the agent named after
  it checked the page, or that the user chose in the popup (``token-missing``
  without one), and ``off``, or on a card or identity field a value that names
  no detail, only with its own flag (``token-off``).
"""
from __future__ import annotations

from .card_processor import STYLE_GUARD
from .identities import BDAY_FIELDS

PROTOCOL = 1

CARD_FIELDS = ('cc-name', 'cc-number', 'cc-exp-month', 'cc-exp-year', 'cc-exp', 'cc-csc')
IDENTITY_FIELDS = ('name', 'given-name', 'additional-name', 'family-name', 'address-line1', 'address-line2',
                   'address-line3', 'address-level2', 'address-level1', 'postal-code', 'country', 'country-name',
                   'tel', 'email', 'street-address')

# The attributes of a field that takes a one-time code: ``e`` alone, or for a code of this many digits.
CODE_FIELD = r'''(function(e, digits = null) {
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
# ``e`` must be the first box. The nearest ancestor that holds one of ``counts`` single-character
# inputs is the group; a page may nest them ("123-456" in two halves). Each box must pass
# the code field rules and be visible and editable, and the boxes must stand in one row
# in document order, so that the digits show in the order of the code.
CODE_BOXES = r'''(function(e, counts) {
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
    if (counts.includes(found.length)) boxes = found;
  }
  if (!boxes || boxes[0] !== e || !boxes.every(n => codeField(n) && digit(n) && !shown(n, true, false))) return null;
  const rects = boxes.map(n => n.getBoundingClientRect());
  return rects.every((r, i) => !i || r.left >= rects[i - 1].right - 1 &&
    r.top < rects[0].bottom && r.bottom > rects[0].top) ? boxes : null;
})'''

# The number of digits a verification text can hold (sms.py), so of boxes for them.
SMS_BOXES = (4, 5, 6, 7, 8)

FIELD_RULES = r'''(() => {
  const attribute = Element.prototype.getAttribute;
  const CARD = __CARD_FIELDS__, IDENTITY = __IDENTITY_FIELDS__, BDAY = __BDAY_FIELDS__;
  const CONTACT = ['home','work','mobile','fax','pager'];
  // The element type each detail needs. A custom dropdown (an ARIA combobox for
  // an expiry month or year) is checked by the card pin itself.
  function fits(el, kind, field) {
    const input = el instanceof HTMLInputElement, type = input ? el.type : '';
    const select = el instanceof HTMLSelectElement && !el.multiple;
    if (kind === 'username') return input && ['text','email'].includes(type);
    if (kind === 'password') return input && type === 'password';
    if (kind === 'card') return input ? ['text','tel','password'].includes(type) :
      select && ['cc-exp-month','cc-exp-year'].includes(field);
    if (kind === 'identity' && BDAY.includes(field)) return input ?
      (field === 'bday' ? ['date','text'] : ['number','text','tel']).includes(type) : birthSegment(el, field);
    if (kind === 'identity') return input ? type === 'text' || type === 'email' && field === 'email' ||
      type === 'tel' && ['tel','tel-national'].includes(field) :
      select ? ['country','country-name','address-level1'].includes(field) :
      el instanceof HTMLTextAreaElement && field === 'street-address';
    if (kind === 'code') return input &&
      (field === 'one-time-code' ? ['text','tel','number','password'] : ['text','url']).includes(type);
    return false;
  }
  // The autocomplete tokens as HTML splits them (ASCII case-insensitive), or null when too long.
  function tokens(el) {
    const raw = attribute.call(el, 'autocomplete') || '';
    if (raw.length > 4096) return null;
    return raw.replace(/[A-Z]/g, c => c.toLowerCase()).match(/[^\t\n\f\r ]+/g) || [];
  }
  // null when the field's own token names this detail; else the reason.
  function named(list, kind, field, attested) {
    const rest = list.slice();
    if (rest[0]?.startsWith('section-')) rest.shift();
    if (kind === 'card' ? rest[0] === 'billing' : ['shipping','billing'].includes(rest[0])) rest.shift();
    if (kind === 'identity' && ['tel','tel-national','email'].includes(field) && CONTACT.includes(rest[0])) rest.shift();
    if (['username','password'].includes(kind) && rest[rest.length - 1] === 'webauthn') rest.pop();
    if (rest.length !== 1) return 'token-conflict';
    const wanted = kind === 'username' ? ['username'] : kind === 'password' ?
      (attested ? [attested] : ['current-password','new-password']) : [field];
    return wanted.includes(rest[0]) ? null : 'token-conflict';
  }
  // kind: username, password, card, identity or code. attested: the purpose that
  // the agent or the user named (a password purpose names its token), or false.
  function purpose(el, kind, field, attested=false, allowOff=false) {
    if (!fits(el, kind, field)) return 'field-kind';
    // A single-character input holds a code only as the first of a whole group, one digit per box.
    if (kind === 'code' && field === 'one-time-code' && el.maxLength === 1 && !codeBoxes(el, SMS_BOXES))
      return 'field-box-group';
    if (kind === 'identity' && BDAY.includes(field) && !(el instanceof HTMLInputElement) && !attested)
      return 'token-missing';
    const wrong = token(el, kind, field, attested, allowOff);
    if (!wrong && kind === 'identity' && BDAY.includes(field) && birthBinding(el, field) === null) return 'field-kind';
    return wrong;
  }
  // A segmented editor receives one beforeinput event. An ARIA role alone
  // does not make a display, a hidden backing input or a wrapper editable.
  function birthSegment(el, field) {
    return field !== 'bday' && (el instanceof HTMLSpanElement || el instanceof HTMLDivElement) &&
      el.getAttribute('role') === 'spinbutton' && el.inputMode === 'numeric' &&
      el.hasAttribute('contenteditable') && el.isContentEditable && !el.parentElement?.isContentEditable &&
      !el.childElementCount && !el.closest('button,a[href],label');
  }
  function birthLabels(el) {
    const labels = [attribute.call(el, 'aria-label')];
    const refs = (attribute.call(el, 'aria-labelledby') || '').match(/\S+/g) || [];
    if (refs.length > 8) return null;
    for (const id of refs) {
      const matches = el.ownerDocument.querySelectorAll('#' + CSS.escape(id));
      if (matches.length !== 1) return null;
      // A segment can reference its own aria-label and the group's label.
      // Its changing text is a value and must never stand in for a label.
      const ref = matches[0];
      if (ref === el) {
        if (!labels[0]) return null;
        labels.push(labels[0]);
      } else {
        // Only a plain text label can stand on its own. An image, a form
        // control or a descendant can supply a different accessible name.
        if (ref.childElementCount || 'value' in ref || ref.isContentEditable || !ref.textContent.trim() ||
            ref.matches('[aria-label],[aria-labelledby],[alt]')) return null;
        labels.push(ref.textContent);
      }
    }
    return labels;
  }
  // Without a token the caller verifies that this is a birth date. A split
  // field must still name its own part. Never infer it from position or width.
  // Keep the evidence in the isolated world to detect a relabelled field.
  function birthBinding(el, field) {
    const attr = key => attribute.call(el, key);
    const role = attr('role');
    if (!fits(el, 'identity', field) || role && role !== 'textbox' && !(role === 'spinbutton' && field !== 'bday') ||
        el.closest('[aria-hidden="true" i],[aria-disabled="true" i],[aria-readonly="true" i],[hidden],[disabled],[readonly]'))
      return null;
    const labels = birthLabels(el);
    if (!labels || el.labels?.length > 8) return null;
    const spinRefs = el instanceof HTMLInputElement && el.type === 'text' && role === 'spinbutton' &&
      labels.length > 1 ? labels.slice(1) : null;
    // Only native inputs can take a name from a placeholder. A generic
    // editable segment needs its own accessible part label.
    if (el instanceof HTMLInputElement) {
      labels.push(...Array.from(el.labels || [], label => label.textContent));
      if (!labels.some(label => label?.trim())) labels.push(attr('title'));
      labels.push(attr('placeholder'));
    }
    // A presentation wrapper can sit between the part and the named date
    // group. Bind the nearest name without interpreting unrelated headings.
    const groups = 'fieldset,[role~=group i]';
    let context = [], dateGroup = null;
    for (let group = el.closest(groups), n = 0; group; group = group.parentElement?.closest(groups)) {
      if (++n > 8) return null;
      context = birthLabels(group);
      if (!context) return null;
      if (group instanceof HTMLFieldSetElement) context.push(group.querySelector(':scope > legend')?.textContent);
      const names = context.filter(label => label?.trim());
      if (!names.length) continue;
      // A shared "Date" label names the widget, not its purpose. Look
      // through it so it cannot hide an outer expiry or validity label.
      if (spinRefs && names.length === 1 && /^date$/i.test(names[0].trim())) {
        if (dateGroup || names[0].length > 256) return null;
        dateGroup = [context, attribute.call(group, 'aria-labelledby')];
        context = [];
        continue;
      }
      break;
    }
    // Do not guess where a period of validity starts or ends. Reject
    // the cue itself, even alongside a matching autocomplete token.
    if ([...labels, ...context].some(label => label &&
        (label.length > 256 || /\b(expir\w*|valid)\b/i.test(label)))) return null;
    const part = field === 'bday' ? 'date' : field.slice(5);
    const parts = {day:'day', dd:'day', month:'month', mm:'month', year:'year', yyyy:'year'};
    const named = el instanceof HTMLInputElement && token(el, 'identity', field) === null;
    // The token or verified purpose is still required. The references
    // themselves must name exactly one part, with an optional Date prefix.
    const words = spinRefs && spinRefs.map(label => label.trim().toLowerCase().replace(/\s+/g, ' '));
    if (words && new Set(words).size !== words.length) return null;
    const name = words && words.join(' ');
    // Keep the ordinary token rules for localized or ungrouped inputs.
    const prefixed = name === 'date ' + part;
    const shared = dateGroup ? !named || name === part || prefixed :
      prefixed && context.some(label => label?.trim());
    if (shared) {
      if (name !== part && !prefixed) return null;
      // A referenced <label for> is one source. A second label or title
      // could describe a different date even when both mention this part.
      const ids = attr('aria-labelledby').match(/\S+/g);
      if (labels[0]?.trim() || attr('title')?.trim() ||
          Array.from(el.labels).some(label => !ids.includes(label.id))) return null;
    }
    // On a segment aria-labelledby takes precedence. An aria-label must
    // agree, but it can identify the part only if the references include it.
    const referenced = !(el instanceof HTMLInputElement) && attr('aria-labelledby')?.trim();
    let identified = shared || el.type === 'date';
    const checks = shared ? [attr('placeholder')] : labels;
    for (const [index, label] of checks.entries()) {
      if (!label) continue;
      const text = label.trim().toLowerCase().replace(/\s+/g, ' ').replace(/[\s,*:]+$/, '');
      const detail = text.replace(/\b(date of birth|birth date|birthday|dob)\b/, '')
        .replace(/^birth | of birth$/g, '').replace(/^[ ,:-]+|[ ,:-]+$/g, '');
      if (!detail || detail === 'yyyy-mm-dd' && part === 'date') {
        if (part === 'date' && text) identified = true;
      } else if (Object.hasOwn(parts, detail) && parts[detail] === part) {
        if (!referenced || index > 0) identified = true;
      } else if (shared || !named || /\b(day|month|year|dd|mm|yy|yyyy)\b/.test(text)) return null;
    }
    if (!named && !identified) return null;
    if ((shared || !named) && part !== 'date' && context.some(label => label &&
        !/^(date of birth|birth date|birthday|dob)(?:\s+\(required\))?[\s:*]*$/i.test(label.trim()))) return null;
    return JSON.stringify([labels, context, dateGroup, ...['id','name','role','aria-labelledby','contenteditable','inputmode',
      'min','max','step','aria-valuemin','aria-valuemax','minlength','maxlength','pattern'].map(attr)]);
  }
  // A value that names no detail says no more than `off`: sites invent one (`nope`) to switch
  // autofill off, and on a text field some write `new-password` for that. A value with any word
  // of DETAILS may name another detail, so it still refuses; a word too many there costs a
  // refusal only. For a card `new-password` stays a password: a sign-up form can show its
  // password as text, and card data must not go there.
  const DETAILS = new RegExp('name|pass|code|user|log-?in|mail|phone|mobile|tel|fax|pager|address|street|line|city|town|' +
    'locality|suburb|district|area|state|province|region|count[ry]|zip|post|card|\\bcc|num|csc|cvc|cvv|secur|verif|ssn|tax|' +
    'exp|month|year|day|birth|dob|organi|company|title|' +
    'honorific|currency|amount|language|sex|gender|url|photo|impp|webauthn|pin|otp|token|home|work|iban|account|shipping|billing');
  function namesNothing(list, kind) {
    return kind === 'identity' && list.length === 1 && list[0] === 'new-password' ||
      ['card','identity'].includes(kind) && !DETAILS.test(list.join(' '));
  }
  // The autocomplete part of purpose(): also for a custom dropdown, whose element
  // type the card pin checks itself.
  function token(el, kind, field, attested=false, allowOff=false) {
    if (kind === 'code') return null;  // A code field takes any autocomplete value.
    const list = tokens(el);
    if (list === null) return 'token-conflict';
    // A national phone pin always needs the field's own token, even with an attested purpose.
    if (kind === 'identity' && field === 'tel-national') attested = false;
    if (list.length === 0 || list.length === 1 && list[0] === 'on') return attested ? null : 'token-missing';
    if (list.length === 1 && list[0] === 'off' || namesNothing(list, kind))
      return attested && allowOff === true ? null : 'token-off';
    // A name on card is also marked with the generic full-name token.
    if (attested && kind === 'card' && field === 'cc-name' && list.length === 1 && list[0] === 'name') return null;
    return named(list, kind, field, kind === 'password' ? attested : false);
  }
  // The field's own state. view: true for a pin (the field must be in the
  // viewport); false for the popup's fields, which may be anywhere on the page
  // (a page may scroll an inner box). page: false when the caller checks the
  // page's visibility itself and wants the field's own reasons too.
  function shown(el, view=true, page=true) {
    const doc = el.ownerDocument, win = doc.defaultView;
    if (!el.isConnected) return 'selector-none';
    if (page && doc.visibilityState !== 'visible') return 'page-focus';
    if (el.disabled || el.matches(':disabled') || el.readOnly || el.closest('[inert]')) return 'field-disabled';
    const r = el.getBoundingClientRect(), s = win.getComputedStyle(el);
    if (el.hidden || !el.checkVisibility({checkOpacity: true, checkVisibilityCSS: true}) ||
        !(r.width > 0 && r.height > 0) || s.visibility !== 'visible' || s.display === 'none' ||
        Number(s.opacity) === 0) return 'field-hidden';
    const out = view && (r.bottom <= 0 || r.right <= 0 || r.top >= win.innerHeight || r.left >= win.innerWidth);
    return out ? 'field-offscreen' : null;
  }
  // The detail a field's own token names, for the popup: {kind, field} or null.
  function detail(el) {
    const list = tokens(el);
    const last = list && list[list.length - 1] === 'webauthn' ? list[list.length - 2] : list?.[list.length - 1];
    if (!last) return null;
    if (CARD.includes(last)) return purpose(el, 'card', last) ? null : {kind: 'card', field: last};
    if (IDENTITY.includes(last)) return purpose(el, 'identity', last) ? null : {kind: 'identity', field: last};
    if (last === 'username') return purpose(el, 'username', last) ? null : {kind: 'username', field: last};
    if (['current-password','new-password'].includes(last)) {
      return purpose(el, 'password', last) ? null : {kind: 'password', field: last};
    }
    return null;
  }
  const codeField = __CODE_FIELD__;
  const codeBoxes = __CODE_BOXES__, SMS_BOXES = __SMS_BOXES__;
  // The page still shows exactly these boxes for the code.
  function sameBoxes(boxes, counts) {
    const now = boxes && codeBoxes(boxes[0], counts);
    return Boolean(now) && now.length === boxes.length && now.every((e, i) => e === boxes[i]);
  }
  // One digit per box, each followed by its events: a page keeps the code in its own
  // state and can redraw every box after each one, which clears digits that it was
  // not told about. A box that the page took away or closed, or a new URL, stops the
  // fill. True only when every box took its digit in time.
  function fillBoxes(boxes, digits, url, deadline) {
    const value = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    for (const [i, e] of boxes.entries()) {
      if (i && (performance.now() >= deadline || location.href !== url || !e.isConnected || e.disabled || e.readOnly)) return false;
      value.set.call(e, digits[i]);
      if (value.get.call(e) !== digits[i]) return false;
      e.dispatchEvent(new Event('input', {bubbles:true}));
      e.dispatchEvent(new Event('change', {bubbles:true}));
    }
    return performance.now() < deadline;
  }
  return Object.freeze({CARD, IDENTITY, BDAY, SMS_BOXES, birthBinding, birthSegment, fits, tokens, named, purpose, token, shown,
    detail, codeField, codeBoxes, sameBoxes, fillBoxes});
})()'''.replace('__CODE_FIELD__', CODE_FIELD).replace('__CODE_BOXES__', CODE_BOXES).replace(
    '__SMS_BOXES__', repr(list(SMS_BOXES))).replace('__CARD_FIELDS__', repr(list(CARD_FIELDS))).replace(
    '__IDENTITY_FIELDS__', repr(list(IDENTITY_FIELDS))).replace('__BDAY_FIELDS__', repr(list(BDAY_FIELDS)))


def inject(script: str) -> str:
    """The script with the shared rules in place of its ``__FIELD_RULES__`` marker."""
    if script.count('__FIELD_RULES__') != 1:
        raise RuntimeError('a pin script must name the field rules exactly once')
    return script.replace('__FIELD_RULES__', FIELD_RULES)


# Why a pin refused, read only after the pin script refused (and by
# capture-page-shape): the same rules and the same style guard on the same page
# state, before any entry is read. digit: a phone-digit box (browser_identity),
# which takes any autocomplete value. A refusal by a check these cannot name
# (the custom dropdown's list, a phone-digit count) stays generic.
# The group of single-character boxes around one box of a split phone-digit challenge, as the
# digit pin (browser_identity._digit_pin, also in the fill extension) finds it; a test keeps the two equal.
DIGIT_BOXES = r"""
  const digitBox = (n, doc) => n instanceof HTMLInputElement && ['text','tel','number'].includes(n.type) &&
    n.maxLength === 1 && n.getRootNode() === doc;
  function digitBoxesOf(el, doc) {
    let node = el.parentElement;
    for (let i = 0; node && i < 8; ++i, node = node.parentElement) {
      const boxes = Array.from(node.querySelectorAll('input')).filter(n => digitBox(n, doc));
      if (boxes.length > 1) return boxes;
    }
    return null;
  }
"""

# `shadowRootOf`: the fill extension's closed-root accessor, as its pin scripts take it; the CDP route passes none.
DIAGNOSE = r"""(selector, kind, field, frameURL, topURL, crossOrigin, attested, allowOff, digit=false,
              shadowRootOf=null) => {
  __STYLE_GUARD__
  __DIGIT_BOXES__
  const rules = __FIELD_RULES__, found = [];
  // Password pins have no style guard (README "Visibility checks").
  const guarded = ['card','identity','code'].includes(kind);
  // `text`: what the check found on the page (reasons.split).
  const add = (code, text='') => {
    if (!found.some(f => f.split(': ')[0] === code)) found.push(text ? code + ': ' + text : code);
  };
  const top = window === window.top;
  if (!isSecureContext) add('page-insecure');
  if (location.href !== frameURL) add(top ? 'page-changed' : 'frame-changed');
  if (!top && !crossOrigin) {
    try {
      if (window.top.location.href !== topURL) add('page-changed');
    } catch {
      add('frame-cross-site');
    }
  }
  if (document.visibilityState !== 'visible' || kind !== 'card' && !document.hasFocus()) add('page-focus');
  let all;
  try {
    all = document.querySelectorAll(selector);
  } catch {
    all = [];
  }
  if (all.length !== 1) {
    add(all.length ? 'selector-many' : 'selector-none');
    return found;
  }
  const el = all[0];
  // An expiry month or year may be a custom dropdown (a button or an ARIA combobox). It takes only a named
  // purpose, so without one its reason is the missing token, not the element type.
  const custom = kind === 'card' && ['cc-exp-month','cc-exp-year'].includes(field) &&
    (el instanceof HTMLButtonElement || el.getAttribute('role') === 'combobox');
  // A phone-digit box ({index, count}): one box at the digit's place in a group of that many boxes.
  const boxes = digit && digitBox(el, document) ? digitBoxesOf(el, document) : null;
  const wrong = digit ? (!digitBox(el, document) ? 'field-kind' :
    boxes !== null && boxes.length === digit.count && boxes[digit.index] === el ? null : 'field-place') :
    custom ? rules.token(el, kind, field, attested, allowOff) : rules.purpose(el, kind, field, attested, allowOff);
  const hint = (Element.prototype.getAttribute.call(el, 'autocomplete') || '').trim();
  if (wrong) add(wrong, wrong === 'token-conflict' || wrong === 'token-off' && !/^off$/i.test(hint) ?
    pageText('autocomplete=' + hint) : '');
  let style = '';
  const note = text => { style = text; };
  const hidden = rules.shown(el, true, false);  // page-focus is noted above
  if (hidden) add(hidden);
  else if (guarded && styleChain(el, document, false, shadowRootOf, note) === false) add('field-style', style);
  if (kind !== 'card' && document.activeElement !== el) add('field-focus');
  if (!hidden) {
    const r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    if (hit !== el && !(custom && el.contains(hit))) add('field-covered');
  }
  if (!top && !crossOrigin && !hidden) {
    // The pin's own walk (browser_card valid()): the field's centre, mapped through each frame element.
    const r = el.getBoundingClientRect();
    let x = r.left + r.width / 2, y = r.top + r.height / 2;
    for (let view = window, i = 0; view !== view.top; ++i, view = view.parent) {
      // A parent of another origin hides the frame element: the walk cannot finish (generic, as the pin).
      const frame = view.frameElement;
      if (!frame) break;
      const owner = frame.ownerDocument;
      style = '';
      let held = i < 16 && frame && !rules.shown(frame, false, false) && frame.offsetWidth && frame.offsetHeight &&
        !(guarded && styleChain(frame, owner, true, shadowRootOf, note) === false);
      if (held) {
        const box = frame.getBoundingClientRect(), inside = pageArea(frame);
        x = box.left + (inside.left + x) * box.width / frame.offsetWidth;
        y = box.top + (inside.top + y) * box.height / frame.offsetHeight;
        held = owner.elementFromPoint(x, y) === frame;
      }
      if (!held) {
        add('frame-owner', style);
        break;
      }
    }
  }
  return found;
}"""

DIAGNOSE = inject(DIAGNOSE.replace('__STYLE_GUARD__', STYLE_GUARD).replace('__DIGIT_BOXES__', DIGIT_BOXES))
