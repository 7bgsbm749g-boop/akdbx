"""`akdbx android`: fill a verified field on a configured Android device.

Commands take no secret argument. Fill commands print only a receipt.
"""
import argparse
import base64
import contextlib
import json
import os
import subprocess
import re
import sys
import time

from urllib.parse import urlsplit

from . import android_lifecycle, android_remote, android_setup, page_lifetime, relay
from .identities import BDAY_FIELDS, supports_tel_national
from .mobile import DEVICE, parse_code, short_code
from .android_route import (Adb, AndroidError, CHROME_DELIVERY, DELIVERY, FILL_REPLY_TIMEOUT, MODES, PROTOCOL,
                           WEBVIEW_DELIVERY, WEBVIEW_PAGES_PROTOCOL, load_devices)

DELIVERIES = {DELIVERY, CHROME_DELIVERY, WEBVIEW_DELIVERY}
APP_APPROVAL_PROTOCOL = 1


def _webview_page_arg(args, caps):
    """Validate --page and return it, or None when it was not given.

    Refuses a page value unless the running broker advertises exactly the
    web-view page-selection protocol this CLI speaks."""
    page = getattr(args, 'page', None)
    if page is None:
        return None
    version = caps.get('android_webview_pages')
    # type() excludes bool (True == 1): only this exact integer protocol is this feature.
    if type(version) is not int or version != WEBVIEW_PAGES_PROTOCOL:
        raise AndroidError('broker lacks Android web-view page selection (--page); require broker '
                           '0.86.2 or newer; request not sent')
    if not re.fullmatch('[0-9a-f]{16}', page):
        raise AndroidError('--page is a page value from android inspect')
    return page

COMMAND = 'android'
# The actions of `remote`, with the least and the most values of each.
REMOTE_VALUES = dict(status=(0, 1), view=(0, 0), tap=(1, 2), type=(2, 3), add=(2, 3), enter=(1, 2), scroll=(2, 2),
                     back=(0, 0), home=(0, 0), apps=(0, 0), open=(1, 1))
FILL_ERROR = re.compile(r"(autofill (not started|outcome uncertain|failed)|vault locked|identity record|card record"
                        r"|passwordless record|captured secret record|save outcome uncertain|request failed"
                        r"|mode must|unknown or expired handle|invalid handle|fill budget reached"
                        r"|the fill budget state cannot be read)[^\n]{0,300}")
FILLS = {'fill', 'fill-totp', 'google-sign-in'}
# Response budgets in seconds. The fill-start deadline stays 4 seconds; a fill
# that started may take the helper's whole run (android_route.FILL_REPLY_TIMEOUT).
TIMEOUTS = {'devices': 180, 'inspect': 60, 'pin': 60, 'fill': FILL_REPLY_TIMEOUT, 'fill-totp': FILL_REPLY_TIMEOUT,
            'google-sign-in': 150, 'approve-app': 60}
TOKEN = re.compile(r'[0-9a-f]{64}')


def add_parser(commands):
    android = commands.add_parser(
        COMMAND, help='Android devices: inspect the focused app, pin a verified field, fill it (no secret output)',
        description=('Pin fields for verified fills and Chrome reads in the '
                     'focused app on an Android device that the operator configured for the broker. '
                     'The value goes from the broker to an akdbx helper on the device over adb standard input; '
                     'it is never an argument, typed key, clipboard content or output.'))
    sub = android.add_subparsers(dest='android_command', required=True)
    android_setup.add_parsers(sub)
    pair = sub.add_parser('pair', help='approve an Android credential provider on a private page',
                          description='By default, request all permissions: use and create passkeys, receive '
                                      'passwords and authenticator codes. Review them on the private approval page.')
    pair.add_argument('code', help='public device code displayed by the Android app, such as ABCD-EFGH')
    pair.add_argument('--register', action=argparse.BooleanOptionalAction, default=True,
                      help='allow new passkeys (requires a writable vault)')
    pair.add_argument('--passwords', action=argparse.BooleanOptionalAction, default=True,
                      help='allow passwords and authenticator codes')
    pair.add_argument('--site', action='append', default=[], metavar='SITE',
                      help='allow only this site and its subdomains (an HTTPS origin or a host name; repeatable)')
    pair.add_argument('--group', action='append', default=[], metavar='PATH',
                      help='allow only entries in this vault group and its subgroups, e.g. Internet/Shopping '
                           '(repeatable)')
    sub.add_parser('remote-pair', help='pair AKDBX Remote, which shows a phone to the agent; no vault access'
                   ).add_argument('code', help='the 32-digit device code shown by AKDBX Remote')
    remote = sub.add_parser('remote', help='see and use an app or the whole device in a session allowed on the phone')
    remote.add_argument('code', help='the 32-digit device code shown by AKDBX Remote')
    remote.add_argument('op', choices=REMOTE_VALUES)
    # A text can start with a dash.
    remote.add_argument('values', nargs=argparse.REMAINDER, metavar='VALUE',
                        help='tap or enter: an element REF of the last view, then "anyway" if only a clock or timer '
                             'changed; type: a REF, then the plain text that replaces the content of the field, or - to '
                             'read it from standard input ("anyway" after it also replaces a text that the list shows '
                             'cut); add: the same, for a text at the end of the content; scroll: a REF, then forward or '
                             'back; open: a package name from apps; status: an optional request ID')
    sub.add_parser('unpair', help='revoke Android provider or Remote access').add_argument('code')
    sub.add_parser('pairing-status', help='check active Android provider rights and pending approval').add_argument('code')
    sub.add_parser('devices', help='list configured devices and whether each is reachable')
    inspect = sub.add_parser('inspect', help='read-only: the focused app, its verified site and its text fields')
    inspect.add_argument('--device', required=True, help='device name from android devices')
    inspect.add_argument('--page', help='page value from a several-pages inspection, to read that one web '
                                        "page's fields when an app shows several focused pages in its web view")
    pin = sub.add_parser('pin', help='pin one field (two in login mode) for 30 seconds')
    pin.add_argument('--device', required=True)
    pin.add_argument('--mode', required=True, choices=MODES)
    pin.add_argument('--field', required=True,
                     help='a field value from android inspect: the password field (login, password), the username '
                          'field (username), code field (totp or sms), or selected card, identity or read field. Tap a page field first')
    pin.add_argument('--purpose', help='card or identity field name, such as cc-number or email. '
                                      'tel-national requires a Chrome input with that autocomplete token')
    pin.add_argument('--username-field', help='field value of the username field; login mode only')
    pin.add_argument('--page', help='page value from android inspect, to choose one web page when an app '
                                    'shows several focused pages in its web view')

    pin.add_argument('--app-site', help=('exact HTTPS origin whose Digital Asset Links name this app; needed for '
                                         'native fields of apps other than Chrome and Google account sign-in'))
    approve = sub.add_parser('approve-app', help=(
        'ask the user to approve that the focused app (package and signing key) may receive one login in its '
        'web view; prints a private page link for the user, who approves there with the vault passkey or master password'))
    approve.add_argument('handle', help='fresh handle from akdbx search: the one login this app may receive')
    approve.add_argument('--device', required=True)
    page_lifetime.add_argument(approve)
    google = sub.add_parser('google-sign-in', help=(
        'open a new Google account sign-in, fill the entry\'s email, submit it, then fill the password (and with '
        '--code the authenticator code) on the pages Google shows next, in one run; @gmail.com accounts only'))
    google.add_argument('handle', help='fresh handle from akdbx search; its URL or an additional URL is https://accounts.google.com')
    google.add_argument('--device', required=True)
    google.add_argument('--code', action='store_true', help='also fill the entry\'s authenticator code if Google asks for it next')
    for name in ('fill', 'fill-totp'):
        fill = sub.add_parser(name, help=('fill the entry\'s login, username or password into the pinned field(s)'
                                          if name == 'fill' else 'fill the entry\'s current authenticator code'))
        fill.add_argument('handle', help='fresh handle from akdbx search')
        fill.add_argument('--target', required=True, help='token from android pin')
        if name == 'fill-totp':
            fill.add_argument('--pending', action='store_true', help='use the pending key to confirm enrollment')
        if name == 'fill':
            fill.add_argument('--mode', required=True, choices=('login', 'username', 'password'),
                              help='must be the mode of the pin')


def _short(value, limit=300):
    return isinstance(value, str) and 0 < len(value) <= limit and '\n' not in value


def valid(command, response):
    if not isinstance(response, dict) or not isinstance(response.get('ok'), bool):
        return False
    if response['ok'] is False:
        keys = {'ok', 'error', 'delivery', 'retry_after', 'unlock_url', 'unlock_blocked'}
        if not set(response) <= keys or not _short(response.get('error')):
            return False
        if command in FILLS:
            return (FILL_ERROR.fullmatch(response['error']) is not None
                    and response.get('delivery', 'not-started') in {'not-started', 'uncertain'})
        return 'delivery' not in response
    if command == 'devices':
        return set(response) == {'ok', 'devices'} and isinstance(response['devices'], list)
    if command == 'inspect':
        if not set(response) <= {'ok', 'device', 'app', 'speak_password', 'site', 'site_note', 'fields', 'pages'}:
            return False
        pages = response.get('pages')
        if pages is None:
            return True
        # Several focused web pages: each is {page key, origin}; the operator reads one
        # page's fields with "inspect --page", so the list stays small whatever the count.
        return (isinstance(pages, list)
                and all(isinstance(p, dict) and set(p) == {'page', 'origin'}
                        and isinstance(p.get('page'), str) and re.fullmatch('[0-9a-f]{16}', p['page']) is not None
                        and _short(p.get('origin')) for p in pages))
    if command == 'pin':
        base = {'ok', 'target', 'expires_in', 'android_delivery', 'mode', 'origin', 'site_source', 'package'}
        # A web view page pin also says how the app is trusted (0.64.0).
        proof = response.get('app_proof')
        extra = ({'app_proof'} if proof == 'asset-links' else {'app_proof', 'site_note'} if proof == 'approval'
                 else set())
        return (set(response) == base | extra and (not extra or response['site_source'] == 'webview')
                and ('site_note' not in response or _short(response['site_note'])) and isinstance(response['target'], str) and TOKEN.fullmatch(response['target']) is not None
                and response['android_delivery'] in DELIVERIES and response['expires_in'] == 30
                and response['mode'] in MODES and _short(response['origin']) and _short(response['package']))
    if command == 'approve-app':
        return _approval_receipt(response)
    if command == 'google-sign-in':
        return (set(response) - {'stopped_at'} == {'ok', 'filled', 'target_delivery'}
                and response['target_delivery'] == DELIVERY and isinstance(response['filled'], list)
                and all(step in ('email', 'password', 'code') for step in response['filled'])
                and response.get('stopped_at', 'email') in ('email', 'password', 'code', 'submit'))
    return (set(response) == {'ok', 'filled', 'target_delivery'} and response['target_delivery'] in DELIVERIES
            and response['filled'] in MODES)


def _approval_receipt(response):
    """A staged app approval: a pending private page that names one app and one login."""
    rest = {key: value for key, value in response.items() if key not in {'metadata', 'app'}}
    if set(rest) != page_lifetime.RECEIPT | page_lifetime.LIFETIME or rest['state'] != 'pending':
        return False
    page = urlsplit(rest['private_url']) if isinstance(rest['private_url'], str) else None
    meta, app = response.get('metadata'), response.get('app')
    return (isinstance(rest['write_handle'], str) and TOKEN.fullmatch(rest['write_handle']) is not None
            and page is not None and page.scheme == 'https' and page.path == '/app'
            and re.fullmatch(r'token=[A-Za-z0-9_-]{43}', page.query) is not None
            and type(rest['expires_in']) is int and isinstance(rest['expires_at'], str)
            and isinstance(meta, dict) and set(meta) == {'title', 'username', 'url', 'group'}
            and all(isinstance(value, str) for value in meta.values())
            and isinstance(app, dict) and set(app) == {'package', 'signer'}
            and _short(app['package']) and re.fullmatch('[0-9A-F]{64}', str(app['signer'])) is not None)


def pairing_status(request, code):
    result = request(dict(action='android-pairing-status', device=code))
    if not DEVICE.fullmatch(code) and isinstance(result, dict) and result.get('ok') is False:
        raise AndroidError('could not resolve the short code. Use Show full code on the phone or update the broker.')
    fields = {'paired', 'pending', 'register', 'passwords'}
    device = result.get('device') if isinstance(result, dict) else None
    if (not isinstance(device, str) or not DEVICE.fullmatch(device) or result.get('ok') is not True
            or code not in (device, short_code(device))
            or set(result) != fields | {'ok', 'device'} or not all(type(result[k]) is bool for k in fields)):
        raise AndroidError('broker did not confirm Android pairing status; update the broker and CLI')
    return result


PAIRING_URL = re.compile(r'https://[a-zA-Z0-9.\[\]:-]+/android/pair[?]token=[a-zA-Z0-9_-]{43}')
REMOTE_ERRORS = {
    'unavailable': 'the screen changed, the area is at its end, or the phone could not do this; view it again (anyway '
                   'works beside a clock, timer or progress bar, but not on an element whose own text or state changes). '
                   'add puts a text at the end; type needs anyway to replace a text that the list shows cut, and cannot '
                   'replace the text of a field with more lines that Remote cannot select as a whole. No '
                   'text goes in a password field, or in a field for which the app asks for a password keyboard, as '
                   'some apps do in a search or number field: ask the user to fill it',
    'paused': 'a screen outside the session is in front on the phone; ask the user to finish there or to return (in a '
              'session for the whole device, back and home also leave it)',
    'protected': 'the app does not allow pictures of this screen; the user must do this step',
    'expired': 'the phone did not take the request in time; check the session',
    'open': 'open needs a package from apps: Android settings, AKDBX, app stores and apps without an icon are not in the '
            'session',
    'unseen': 'Android took the text, but the field does not show it: the app can have changed, sent or dropped it. View '
              'the screen before you type again',
    'uncertain': 'the phone took the request but sent no result; view the screen before you try again',
}


def _remote_request(request, code, op, **fields):
    result = request(dict(action='android-remote', device=code, op=op, **fields))
    if not isinstance(result, dict) or result.get('ok') is not True:
        error = result.get('error') if isinstance(result, dict) else None
        raise AndroidError(error[:300] if isinstance(error, str) else 'Remote request refused')
    return result


def _remote_state(request, code, key):
    result = _remote_request(request, code, 'status', value=key)
    if result.get('id') != key or result.get('state') not in android_remote.STATES:
        raise AndroidError('invalid Remote result')
    return result['state']


class _Pictures(relay.PrivateFolder):
    error = AndroidError


def _remote_reply(request, code, key):
    """What the phone sent. The picture goes to akdbx's own private folder, in place of the last one."""
    parts, total = [], 1
    while len(parts) < total:
        result = _remote_request(request, code, 'screen', value=key, part=len(parts))
        total = result['parts']
        parts.append(result['data'])
    reply = json.loads(''.join(parts))
    if 'image' not in reply:
        return reply
    folder, name = _Pictures(relay.default_directory().with_name('remote')), f'{code}.jpg'
    try:
        folder._write(name, base64.b64decode(reply.pop('image'), validate=True))
    except OSError as exc:
        raise AndroidError(f'the picture could not be saved in {folder.directory} ({exc.strerror or exc})') from None
    return dict(image=str(folder.directory / name), **reply)


def _remote(args, request):
    code, op, values = parse_code(args.code), args.op, list(args.values)
    if '--' in values:
        # The first one only says that no option follows.
        values.remove('--')
    if code is None or not DEVICE.fullmatch(code):
        raise AndroidError('use the 32-digit device code shown by AKDBX Remote')
    least, most = REMOTE_VALUES[op]
    if not least <= len(values) <= most:
        raise AndroidError(android_remote.USAGE)
    if op == 'status':
        if values:
            print(json.dumps(dict(ok=True, id=values[0], state=_remote_state(request, code, values[0]))))
            return 0
        result = _remote_request(request, code, 'status')
        print(json.dumps({name: result[name] for name in ('ok', 'online', 'whole_device', 'busy', 'seconds_left')}))
        return 0
    text = values.pop(1) if op in ('type', 'add') else None
    if text == '-':
        try:
            # Windows PowerShell can put a byte order mark before the text.
            text = sys.stdin.buffer.read().decode('utf-8-sig').removesuffix('\n').removesuffix('\r')
        except UnicodeDecodeError:
            raise AndroidError('the text must be UTF-8') from None
    ref, value = (None, *values) if op == 'open' else (*values, None, None)[:2]
    key = _remote_request(request, code, op, value=value, ref=ref, text=text).get('id')
    if not isinstance(key, str) or not android_remote.ID.fullmatch(key):
        raise AndroidError('invalid Remote result')
    # The broker settles each request within this time, also when the phone is gone.
    deadline = time.monotonic() + android_remote.REQUEST_SECONDS + 5
    while (state := _remote_state(request, code, key)) == 'pending' and time.monotonic() < deadline:
        time.sleep(0.2)
    if state == 'unseen':
        print(json.dumps(dict(ok=True, id=key, state=state, note=REMOTE_ERRORS[state])))
        return 0
    if state != 'performed':
        error = REMOTE_ERRORS.get('open' if (op, state) == ('open', 'unavailable') else state, 'no result yet')
        print(json.dumps(dict(ok=False, id=key, state=state, error=error)))
        return 1
    reply = _remote_reply(request, code, key) if op in ('view', 'apps') else {}
    print(json.dumps(dict(ok=True, id=key, state=state, **reply)))
    return 0


def run(args, request):
    command = args.android_command
    try:
        if command == 'remote':
            return _remote(args, request)
        if command == 'remote-pair':
            code = parse_code(args.code)
            if code is None or not DEVICE.fullmatch(code):
                raise AndroidError('use the 32-digit device code shown by AKDBX Remote')
            result = request(dict(action='android-remote-pair', device=code))
            if isinstance(result, dict) and result.get('ok') is False and isinstance(result.get('error'), str):
                raise AndroidError(result['error'][:300])
            if (not isinstance(result, dict) or result.get('ok') is not True or result.get('device') != code
                    or not PAIRING_URL.fullmatch(str(result.get('pairing_url')))):
                raise AndroidError('Remote pairing request failed. Update akdbx on the broker.')
            print(json.dumps(dict(ok=True, device=code, pairing_url=result['pairing_url'])))
            return 0
        if command in ('pair', 'unpair', 'pairing-status'):
            code = parse_code(args.code)
            if code is None:
                raise AndroidError('use the device code shown by AKDBX, such as ABCD-EFGH')
            if command == 'pairing-status':
                print(json.dumps(pairing_status(request, code)))
                return 0
            short = not DEVICE.fullmatch(code)
            payload = dict(action='android-' + command, device=code,
                           register=getattr(args, 'register', False), passwords=getattr(args, 'passwords', False))
            limits = {name: values for name, values in (('sites', getattr(args, 'site', [])),
                                                         ('groups', getattr(args, 'group', []))) if values}
            expected = {}
            if limits:
                from .mobile import pairing_limits
                checked = pairing_limits(limits)
                if isinstance(checked, str):
                    raise AndroidError(checked)
                expected = dict(sites=list(checked[0]), groups=list(checked[1]))
            result = request({**payload, **limits})
            if isinstance(result, dict) and result.get('ok') is False and isinstance(result.get('error'), str):
                if short and '32 hexadecimal' in result['error']:
                    raise AndroidError('this broker takes only the 32-digit device code; update akdbx on the broker')
                raise AndroidError(result['error'][:300])
            if isinstance(result, dict) and result.get('ok') is True and any(
                    result.get(name) != expected[name] for name in limits):
                # A broker before 0.90.0 ignores the limits: the phone would get every site and group.
                raise AndroidError('this broker cannot limit a phone to sites or groups; update akdbx on the broker')
            # A short code comes back with the device hash that the broker found for it.
            if (not isinstance(result, dict) or result.get('ok') is not True
                    or (result.get('code') != code or not isinstance(result.get('device'), str)
                        or not DEVICE.fullmatch(result['device']) or short_code(result['device']) != code if short
                        else result.get('device') != code) or
                    (command == 'pair' and not PAIRING_URL.fullmatch(str(result.get('pairing_url'))))):
                raise AndroidError('Android pairing request failed. Check the broker HTTPS listener and unlock block.')
            reply = dict(ok=True, device=result['device'], **({'code': code} if short else {}))
            if command == 'pair':
                reply['pairing_url'] = result['pairing_url']
                reply.update({name: result[name] for name in limits})
            print(json.dumps(reply))
            return 0
        if command == 'setup':
            print(json.dumps(android_setup.setup(args)))
            return 0
        if command not in ('wake', 'run'):
            with contextlib.ExitStack() as leases:
                return _request(args, request, leases)
        device = load_devices(android_setup.config_path()).get(args.device)
        if device is None:
            raise AndroidError('device is not registered in the local Android configuration')
        if command == 'wake' and device.managed is None:
            raise AndroidError('attached devices remain under operator control')
        argv = getattr(args, 'argv', [])
        if argv[:1] == ['--']:
            argv = argv[1:]
        if command == 'run' and not argv:
            raise AndroidError('android run requires a program after --')
        if command == 'run' and not device.managed and not Adb(device).server_running():
            raise AndroidError('adb server not running on the configured port')
        with android_lifecycle.use(device):
            if command == 'wake':
                print(json.dumps({'ok': True, 'device': device.name, 'power_state': 'awake'}))
                return 0
            env = Adb(device)._environment()
            env.update(ANDROID_SERIAL=device.serial,
                       PATH=str(os.path.dirname(device.adb)) + os.pathsep + env.get('PATH', ''))
            return subprocess.run(argv, env=env).returncode
    except (AndroidError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({'ok': False, 'error': str(exc) if isinstance(exc, AndroidError)
                          else 'local Android setup or lifecycle command failed'}))
        return 1


def _request(args, request, leases):
    command = args.android_command
    sent = False
    try:
        caps = request({'action': 'ping'})
        if (caps.get('ok') is not True or type(caps.get('android_fill_protocol')) is not int
                or caps['android_fill_protocol'] != PROTOCOL or caps.get('android_fill_delivery') != DELIVERY):
            print(json.dumps({'ok': False, 'error': 'broker lacks Android fill protocol 1; update akdbx; request not sent'}))
            return 1
        if command == 'pin' and args.purpose == 'tel-national' and not supports_tel_national(caps):
            raise AndroidError('broker lacks tel-national identity protocol 1; request not sent')
        if command == 'pin' and args.purpose in BDAY_FIELDS:
            raise AndroidError('birth date fields require a desktop browser; request not sent')
        managed = caps.get('android_managed_devices', {}).get(getattr(args, 'device', None))
        if managed and (command == 'inspect' or not caps.get('locked')):
            device = load_devices(android_setup.config_path()).get(args.device)
            if not device or not device.managed or android_lifecycle.unit_name(device) != managed.get('unit'):
                raise AndroidError('use the broker host and its AKDBX_ANDROID_DEVICES file for managed Android')
            # Boot before starting the short fill deadline. The 30-second pin
            # and its 60-second fill fit within the minimum 120-second idle period.
            leases.enter_context(android_lifecycle.use(device))
        if command == 'fill-totp' and getattr(args, 'pending', False) and caps.get('android_pending_totp') is not True:
            raise AndroidError('broker lacks pending Android authenticator delivery; request not sent')
        if command == 'approve-app':
            if (type(caps.get('android_app_approval_protocol')) is not int
                    or caps['android_app_approval_protocol'] != APP_APPROVAL_PROTOCOL):
                raise AndroidError('broker lacks Android app approval protocol 1; require broker 0.64.0 or newer; '
                                   'request not sent')
            refused = page_lifetime.refusal(args, caps)
            if refused:
                raise AndroidError(refused)
        if command == 'devices':
            payload = {'action': 'android-devices'}
        elif command == 'inspect':
            payload = {'action': 'android-inspect', 'device': args.device}
            page = _webview_page_arg(args, caps)
            if page is not None:
                payload['page'] = page
        elif command == 'pin':
            if (args.username_field is None) == (args.mode == 'login'):
                print(json.dumps({'ok': False, 'error': '--username-field is required in login mode and only there; '
                                                        'request not sent'}))
                return 1
            payload = {'action': 'android-pin', 'android_protocol': PROTOCOL, 'device': args.device,
                       'mode': args.mode, 'field': args.field}
            if args.username_field is not None:
                payload['username_field'] = args.username_field
            if getattr(args, 'purpose', None) is not None:
                payload['purpose'] = args.purpose
            if args.app_site is not None:
                payload['app_site'] = args.app_site
            page = _webview_page_arg(args, caps)
            if page is not None:
                payload['page'] = page

        elif command == 'approve-app':
            payload = {'action': 'android-request-app-approval', 'android_protocol': PROTOCOL, 'device': args.device,
                       'handle': args.handle, 'android_app_approval_protocol': APP_APPROVAL_PROTOCOL}
            if args.valid_minutes is not None:
                payload['valid_minutes'] = args.valid_minutes
        elif command == 'google-sign-in':
            payload = {'action': 'android-google-sign-in', 'android_protocol': PROTOCOL, 'device': args.device,
                       'handle': args.handle, 'code': args.code, 'start_deadline': time.monotonic() + 4}
        else:
            payload = {'action': command, 'handle': args.handle, 'target': args.target, 'target_protocol': 1,
                       'start_deadline': time.monotonic() + 4}
            if command == 'fill-totp' and getattr(args, 'pending', False):
                payload['pending'] = True
            if command == 'fill':
                payload['mode'] = args.mode
        sent = True
        response = request(payload, timeout=TIMEOUTS[command])
        if command == 'inspect' and isinstance(response, dict) and response.get('ok') is True:
            response.pop('page_url', None)  # Older protocol-1 brokers included the full URL.
        if not valid(command, response):
            raise ValueError
    except AndroidError:
        raise
    except Exception:
        if not sent:
            print(json.dumps({'ok': False, 'error': 'Android preparation failed; request not sent'}))
            return 1
        if command in FILLS:
            print('autofill outcome unconfirmed: broker response rejected; do not retry automatically', file=sys.stderr)
        else:
            print('Android request failed; response withheld', file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2))
    return 0 if response['ok'] else 1
