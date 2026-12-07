"""TOTP_FIELD's whole-code pattern check, run in Node.js on stub inputs (no browser, no secret)."""
import json
import shutil
import subprocess

import pytest

from akdbx.browser_password import TOTP_FIELD

GITHUB = '([0-9]{6})|([0-9a-fA-F]{5}-?[0-9a-fA-F]{5})'

# (pattern, accepts a 6-digit code, accepts an 8-digit code)
CASES = [
    # The single whole-code patterns that were supported before.
    (r'\d+', True, True), ('[0-9]+', True, True), (r'\d{6}', True, False), ('[0-9]{8}', False, True),
    (r'\d{6,8}', True, True),
    # GitHub's sudo authenticator box: a TOTP or a recovery code.
    (GITHUB, True, False),
    ('([0-9a-fA-F]{5}-?[0-9a-fA-F]{5})|([0-9]{6})', True, False),
    (r'(?:\d{6})|[a-z]{10}', True, False), (r'\d{6}|[a-z]{10}', True, False),
    (r'[a-z]{10}|\d{8}', False, True), (r'\d{8}|(\d{6})', True, True), (r'(\d{6,8})|x', True, True),
    (r'[0-9]+|[a-f]{10}', True, True), (r'\d{6}|', True, False),
    (r'[[a-z]--[aeiou]]{4}|\d{6}', True, False), (r'[\|\(]{3}|\d{6}', True, False),
    (r'\(x|\d{6}', True, False), (r'[\]\|]{2}|\d{6}', True, False),
    # Invalid with the v flag (unescaped | and ( in a class), so a browser ignores the pattern.
    (r'[|(]{3}|\d{6}', True, False),
    # No alternative is exactly a supported whole-code digit pattern.
    ('[A-Z]{6}', False, False), ('', False, False), ('[A-Z]{6}|[a-z]{6}', False, False),
    (r'\d{7}|[A-Z]{6}', False, False), (r'(\d{6})+|x', False, False), (r'(\d{6}){1}|x', False, False),
    (r'(\d{6})(x)|y', False, False), (r'\d{3}-\d{3}|x', False, False), (r'[0-9]{6}x|y', False, False),
    (r'(?:\d)+|x', False, False), (r'(\d{6}|x)', False, False), (r'x(\d{6})|y', False, False),
    (r'[|\d{6}]', False, False), (r'\\d{6}|x', False, False),
    # Anything the parser cannot split with certainty refuses.
    (r'(\d{6}|x', False, False), (r'\d{6})|(x', False, False), (r'\d{6}|x)', False, False),
    (r'\d{6}|[x', False, False), (r'\d{6}|x]', False, False), (r']|\d{6}', False, False), (r'\d{6}|x' + '\\', False, False), (r'\d{6}|[x\]', False, False),
    (r'(?=\d{6})\d{6}|x', False, False), (r'\d{6}|(?!x)y', False, False), (r'\d{6}|(?<=x)y', False, False),
    (r'\d{6}|(?<!x)y', False, False), (r'\d{6}|(?<n>x)', False, False), (r'\d{6}|(?i:x)', False, False),
    (r'\d{6}|(x)\1', False, False), (r'\d{6}|(?:x)\k<n>', False, False),
    (r'\d{6}|((x))', False, False), (r'((\d{6}))|x', False, False),
    (r'\d{6}|' + 'x' * 122, True, False), (r'\d{6}|' + 'x' * 123, False, False),  # 128-character cap
]

PROGRAM = r'''
class Element {
  getAttribute(name) { return Object.hasOwn(this.attrs, name) ? this.attrs[name] : null; }
  hasAttribute(name) { return Object.hasOwn(this.attrs, name); }
}
class HTMLInputElement extends Element {
  constructor(attrs) {
    super();
    this.attrs = attrs;
    this.type = attrs.type || 'text';
    this.inputMode = attrs.inputmode || '';
    this.maxLength = 'maxlength' in attrs ? +attrs.maxlength : -1;
    this.minLength = 'minlength' in attrs ? +attrs.minlength : -1;
  }
}
const totpField = (__TOTP_FIELD__);
const vFlag = (() => { try { new RegExp('', 'v'); return true; } catch { return false; } })();
const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(cases.map(([attrs, digits]) => {
  const e = new HTMLInputElement(attrs);
  // How a browser matches the pattern (fake codes only): ^(?:pattern)$ with the v flag.
  // Node.js 18 has no v flag: then skip only this comparison.
  let browser = vFlag ? null : 'unchecked';
  if (vFlag) try { browser = new RegExp('^(?:' + attrs.pattern + ')$', 'v').test(digits === 6 ? '012345' : '01234567'); } catch {}
  return [totpField(e), totpField(e, digits), browser];
})));
'''


def run(cases):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node.js runs the page script checks')
    program = PROGRAM.replace('__TOTP_FIELD__', TOTP_FIELD)
    result = subprocess.run([node, '-e', program], input=json.dumps(cases), capture_output=True,
                            text=True, timeout=30, check=True)
    return json.loads(result.stdout)


def test_alternation_branches_that_are_whole_code_digit_patterns():
    attrs = lambda pattern: dict(type='text', autocomplete='off', inputmode='numeric', pattern=pattern)
    requests = [[attrs(p), d] for p, *_ in CASES for d in (6, 8)]
    results = iter(run(requests))
    for pattern, six, eight in CASES:
        for digits, wanted in ((6, six), (8, eight)):
            pinned, filled, browser = next(results)
            assert pinned is True, pattern  # The pin check never reads the pattern.
            assert filled is wanted, (pattern, digits)
            if filled and browser != 'unchecked':
                # Accepted only where the browser's own pattern match admits the code
                # (None: the pattern is invalid, and a browser then ignores it).
                assert browser is not False, (pattern, digits)
                assert browser is True or pattern == r'[|(]{3}|\d{6}', (pattern, digits)


def test_githubs_exact_sudo_field():
    field = dict(type='text', name='sudo_app_otp', id='app_totp', autocomplete='off', inputmode='numeric',
                 pattern=GITHUB, **{'class': 'form-control input-block js-verification-code-input-auto-submit'})
    results = run([[field, 6], [field, 8], [dict(field, maxlength='5'), 6], [dict(field, inputmode='email'), 6]])
    assert [r[:2] for r in results] == [[True, True], [True, False], [True, False], [False, False]]
    if results[0][2] != 'unchecked':  # Node.js 20+: the browser's own match agrees.
        assert [r[2] for r in results] == [True, False, True, True]
