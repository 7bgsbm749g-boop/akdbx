"""Fixed Namecheap API Access pages and a count-only domains.getList client."""
import http.client
import ipaddress
import json
import re
import ssl
from urllib.parse import urlencode
from xml.etree import ElementTree

ORIGIN = 'https://ap.www.namecheap.com'
DASHBOARD = ORIGIN + '/settings/tools/apiaccess/'
PAGES = (DASHBOARD, DASHBOARD.rstrip('/'), DASHBOARD + 'whitelisted-ips', DASHBOARD + 'whitelisted-ips/')
FIELD = 'namecheap_api_key'
OWNER = 'akdbx.namecheap-user'
KEY = re.compile('[0-9a-fA-F]{32}')
COMMAND = 'namecheap.domains.getList'
COMMANDS = ('namecheap-page', 'namecheap-domains')
ROLES = {'edit', 'add_ip', 'ip', 'description', 'password', 'save'}
MAX_BODY = 256 * 1024
PAGE_REASONS = {'page-inactive', 'page-reload', 'page-unavailable'}
KEY_REASONS = PAGE_REASONS | {'key-label-missing', 'key-label-ambiguous', 'key-layout', 'key-ambiguous', 'key-input-unfocused',
                              'key-offscreen', 'key-pin-refused', 'key-field-layout'}
IP_REASONS = PAGE_REASONS | {'ip-panel-ambiguous', 'ip-dialog-unsupported', 'ip-dialog-hidden', 'ip-dialog-frame',
                             'ip-dialog-obscured', 'ip-overlay-unrecognized',
                             'ip-controls-ambiguous', 'ip-controls-unavailable', 'ip-controls-obscured', 'ip-form-unrecognized',
                             'ip-layout', 'ip-panel-missing'}


def valid_ip(value):
    return isinstance(value, str) and str(ipaddress.IPv4Address(value)) == value


def valid_user(value):
    return isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', value) is not None


def _total(raw):
    # Only UTF-8, without DTDs or entities declared by the server.
    if len(raw) > MAX_BODY or b'<!' in raw or b'\0' in raw:
        raise ValueError
    root = ElementTree.fromstring(raw.decode('utf-8-sig'))
    ns = '{http://api.namecheap.com/xml.response}'
    result = root.findall(ns + 'CommandResponse')
    if (root.tag != ns + 'ApiResponse' or root.get('Status') != 'OK' or root.find('.//' + ns + 'Error') is not None
            or root.findtext(ns + 'RequestedCommand') != COMMAND or len(result) != 1
            or result[0].get('Type') != COMMAND or len(result[0].findall(ns + 'DomainGetListResult')) != 1):
        raise ValueError
    totals = result[0].findall(ns + 'Paging/' + ns + 'TotalItems')
    if len(totals) != 1 or not re.fullmatch('[0-9]{1,9}', totals[0].text or ''):
        raise ValueError
    return int(totals[0].text)


def _domains(broker, request, ready):
    from .secrets_capture import _protected_value
    from .totp import https_origin
    from .writes import allowed_origins

    with broker._vault_lock:
        entry = broker._resolve(request['handle'])
        if (set(request) != {'action', 'client_ip', 'handle'} or not valid_ip(request['client_ip'])
                or https_origin(ORIGIN) not in allowed_origins(entry) or not valid_user(entry.username)
                or not entry.is_custom_property_protected(OWNER) or entry.get_custom_property(OWNER) != entry.username):
            raise ValueError
        user = entry.username
        key = _protected_value(entry, FIELD)
        if not key or not KEY.fullmatch(key):
            raise ValueError
    # Direct TLS, no proxy, redirects, query string, environment key log or debug output.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    conn = http.client.HTTPSConnection('api.namecheap.com', timeout=6, context=context, source_address=('0.0.0.0', 0))
    if not ready():
        raise ValueError
    try:
        body = urlencode(dict(ApiUser=user, ApiKey=key, UserName=user, Command=COMMAND,
                              ClientIp=request['client_ip'], PageSize=10))
        conn.request('POST', '/xml.response', body, {'Content-Type': 'application/x-www-form-urlencoded'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError
        return dict(ok=True, total=_total(response.read(MAX_BODY + 1)))
    except Exception:
        return dict(ok=False, error='Namecheap request unconfirmed', delivery='uncertain')
    finally:
        conn.close()


def valid_controls(data):
    return (isinstance(data, dict) and set(data) == {'controls', 'ip_listed', 'ip_entered'}
            and type(data['ip_listed']) is bool and type(data['ip_entered']) is bool
            and isinstance(data['controls'], dict) and data['controls'].keys() <= ROLES
            and all(isinstance(c, dict) and set(c) == {'x', 'y', 'focused'} and type(c['focused']) is bool
                    and all(type(c[k]) is int and 0 <= c[k] <= 32767 for k in ('x', 'y'))
                    for c in data['controls'].values()))


def _page(extension, request, ready):
    from .extension_route import ExtensionRefusal
    from .target import PageFocusError

    fields = {'action', 'page_id', 'frame_id', 'top_url'}
    if request.get('top_url') not in PAGES or not ready():
        raise ValueError
    pin = set(request) == fields | {'pin_key'} and request['pin_key'] is True
    if pin and request['top_url'] in PAGES[:2]:
        try:
            return extension.pin_namecheap(request)
        except PageFocusError:
            return dict(ok=False, reason='page-inactive')
        except ExtensionRefusal as exc:
            # Only a failed DOM match warrants a fresh, sealed layout check.
            if exc.reason != 'refused' or not ready():
                raise
    elif set(request) != fields | {'client_ip'} or not valid_ip(request['client_ip']):
        raise ValueError
    data = extension.namecheap_controls(request)
    if not pin and valid_controls(data):
        return dict(ok=True, **data)
    if isinstance(data, dict) and set(data) == {'reason'} and data['reason'] in (KEY_REASONS if pin else IP_REASONS):
        return dict(ok=False, reason=data['reason'])
    raise ValueError


def dispatch(broker, request, ready):
    try:
        if request['action'] == 'namecheap-domains':
            return _domains(broker, request, ready)
        return _page(broker.extension, request, ready)
    except Exception:
        # Transport exceptions may contain the form body or response.
        if request['action'] == 'namecheap-page':
            return dict(ok=False, reason='page-unavailable')
        return dict(ok=False, error='Namecheap request refused or unavailable')


def add_parsers(commands):
    page = commands.add_parser('namecheap-page', help='inspect IP controls or pin the existing API key in a paired extension')
    page.add_argument('--page-id', required=True)
    page.add_argument('--frame-id', required=True, help='main_frame_id from list-password-frames')
    page.add_argument('--top-url', choices=PAGES, default=DASHBOARD)
    mode = page.add_mutually_exclusive_group(required=True)
    mode.add_argument('--pin-key', action='store_true', help='make a single-use read pin for capture-secret')
    mode.add_argument('--client-ip', help='check this IPv4 address and return visible controls in viewport CSS pixels')
    domains = commands.add_parser('namecheap-domains', help='call production domains.getList once and return only the total')
    domains.add_argument('--client-ip', required=True, help='approved IPv4 address of the broker')
    domains.add_argument('handle', help='fresh search handle of the login with the captured key')


def run(args, request):
    payload = dict(action=args.command)
    if args.command == 'namecheap-page':
        payload.update(page_id=args.page_id, frame_id=args.frame_id, top_url=args.top_url)
        if args.pin_key:
            payload.update(pin_key=True)
    else:
        payload.update(handle=args.handle)
    if args.client_ip is not None:
        payload.update(client_ip=args.client_ip)
    try:
        from .fill_approvals import REFUSALS
        result = dict(request(payload))
        if (args.command == 'namecheap-page' and set(result) == {'ok', 'reason'} and result['ok'] is False
                and result['reason'] in (KEY_REASONS if args.pin_key else IP_REASONS)):
            print(json.dumps(result))
            return 1
        if result in REFUSALS:
            print(json.dumps(result))
            return 1
        if result.pop('ok') is not True:
            raise ValueError
        if args.command == 'namecheap-domains':
            valid = set(result) == {'total'} and type(result['total']) is int and 0 <= result['total'] < 10**9
        elif args.pin_key:
            from .extension_route import DELIVERY, TTL
            valid = (set(result) == {'target', 'target_delivery', 'expires_in'} and result['target_delivery'] == DELIVERY
                     and result['expires_in'] == TTL and re.fullmatch('[0-9a-f]{64}', result['target']))
        else:
            valid = valid_controls(result)
        if valid:
            print(json.dumps(dict(ok=True, **result)))
            return 0
    except Exception:
        pass
    print(json.dumps(dict(ok=False, error='Namecheap request unconfirmed; check status and fresh handles or page IDs')))
    return 1
