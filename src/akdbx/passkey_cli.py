"""CLI for pin-passkey, passkey-result and commit-passkey: receipts only, never a key or a signature."""
import json
import sys

from . import page_url
from .passkeys import ARM_TIMEOUT, DELIVERY, MAX_RESULT_WAIT, OLD_BROKER, PIN_TTL, PROTOCOL

COMMANDS = ('pin-passkey', 'passkey-result', 'commit-passkey')
UNCONFIRMED = {
    'pin-passkey': 'Passkey pin outcome unconfirmed; response withheld. Pin again before you click the site\'s button.',
    'passkey-result': 'Passkey result unconfirmed; response withheld. Run passkey-result again, then search the entry '
                      '(passkey_pending, passkey_configured) before any retry.',
    'commit-passkey': 'Passkey save outcome unconfirmed; response withheld. Search the entry (passkey_configured, '
                      'passkey_pending) before any retry.',
}
STATES = {'waiting', 'pending', 'signed', 'refused', 'expired'}


def add_parsers(commands):
    p = commands.add_parser('pin-passkey', help='arm one browser tab document for the next WebAuthn (passkey or '
                            'security key) request of the website, answered from the selected entry; returns a target')
    p.add_argument('--mode', required=True, choices=('create', 'get'),
                   help='create: register a new passkey or security key (saved as pending); get: sign in or confirm '
                        'with the entry\'s saved passkey')
    for flag in ('page-id', 'frame-id'):
        p.add_argument('--' + flag, required=True, help='from list-password-frames --route extension (main frame only)')
    page_url.add(p, 'top-url', required=True, help='exact observed top-level page URL')
    p.add_argument('--rp-id', help='exact relying party ID the site must ask for; default for create: any ID that '
                                   'WebAuthn allows for the page origin; get always uses the ID saved with the passkey')
    p.add_argument('--handle', required=True, help='fresh search handle of the site entry')
    for name in ('title', 'username', 'url', 'group'):
        p.add_argument('--' + name, required=True, help='exact verified entry metadata')
    p.add_argument('--route', choices=('extension',), default='extension', help='only the paired extension answers WebAuthn')
    p = commands.add_parser('passkey-result', help='the receipt of a passkey pin after the page asked: pending, signed, '
                            'refused, expired, or waiting')
    p.add_argument('--target', required=True, help='target from pin-passkey')
    p.add_argument('--timeout', type=int, default=30, help=f'seconds to wait for the page (0 to {MAX_RESULT_WAIT}; default 30)')
    p = commands.add_parser('commit-passkey', help='save the pending passkey in the entry (KeePassXC format) after the '
                            'website accepted it, or discard it; returns only a receipt')
    p.add_argument('--handle', required=True, help='fresh search handle of the entry')
    for name in ('title', 'username', 'url', 'group'):
        p.add_argument('--' + name, required=True, help='exact verified entry metadata')
    decision = p.add_mutually_exclusive_group(required=True)
    decision.add_argument('--site-accepted', action='store_true', help='the website shows the new key as added')
    decision.add_argument('--discard', action='store_true', help='remove the pending passkey; saved passkeys are unchanged')
    p.add_argument('--replace', action='store_true', help='explicitly replace the entry\'s passkey (kept in history)')


def request_timeout(payload):
    if payload.get('action') == 'passkey-result':
        timeout = payload.get('timeout', 0)
        return (timeout if type(timeout) is int and 0 <= timeout <= MAX_RESULT_WAIT else 0) + 10
    if payload.get('action') == 'commit-passkey':
        return 240
    # pin-passkey: the broker's wait for the extension, a wait for the vault lock, and a margin.
    return ARM_TIMEOUT + 15


def _metadata(response, payload):
    return response.get('metadata') == payload.get('metadata')


def valid_receipt(args, response, payload):
    if not isinstance(response, dict):
        return False
    if args.command == 'passkey-result':
        state = response.get('state')
        if response.get('ok') is False and state in {'refused', 'expired'}:
            return (set(response) == {'ok', 'state', 'mode', 'error'} and response['mode'] in {'create', 'get'}
                    and isinstance(response['error'], str) and len(response['error']) <= 600)
        if response.get('ok') is True and state == 'waiting':
            return (set(response) == {'ok', 'state', 'mode', 'expires_in'} and response['mode'] in {'create', 'get'}
                    and type(response['expires_in']) is int)
        if response.get('ok') is True and state == 'pending':
            return (set(response) == {'ok', 'state', 'mode', 'rp_id', 'origin', 'passkey_configured', 'metadata',
                                      'passkey_delivery'} and response['mode'] == 'create'
                    and type(response['passkey_configured']) is bool and response['passkey_delivery'] == DELIVERY)
        if response.get('ok') is True and state == 'signed':
            return (set(response) == {'ok', 'state', 'mode', 'rp_id', 'origin', 'metadata', 'passkey_delivery'}
                    and response['mode'] == 'get' and response['passkey_delivery'] == DELIVERY)
    if response.get('ok') is False:
        error = response.get('error')
        allowed = {'ok', 'error', 'unlock_url', 'unlock_blocked'} if error == 'vault locked' else {'ok', 'error'}
        # pin-passkey can pass on the extension's stale or other-build refusal, which names its fix (about 410 characters).
        limit = 600 if args.command == 'pin-passkey' else 300
        return isinstance(error, str) and len(error) <= limit and set(response) <= allowed
    if response.get('ok') is not True:
        return False
    if args.command == 'pin-passkey':
        return (set(response) == {'ok', 'target', 'mode', 'origin', 'expires_in', 'passkey_delivery'}
                and isinstance(response['target'], str) and response['mode'] == args.mode
                and response['expires_in'] == PIN_TTL and response['passkey_delivery'] == DELIVERY)
    if args.command == 'commit-passkey':
        if args.discard:
            return set(response) == {'ok', 'state', 'metadata'} and response['state'] == 'discarded' and _metadata(response, payload)
        return (set(response) == {'ok', 'state', 'replaced', 'metadata'} and response['state'] == 'saved'
                and type(response['replaced']) is bool and (args.replace or response['replaced'] is False)
                and _metadata(response, payload))
    return False


def run(args, request):
    if args.command == 'commit-passkey' and args.discard and args.replace:
        print('--replace applies only with --site-accepted; request not sent', file=sys.stderr)
        return 2
    if args.command == 'passkey-result' and not 0 <= args.timeout <= MAX_RESULT_WAIT:
        print(f'--timeout must be 0 to {MAX_RESULT_WAIT}; request not sent', file=sys.stderr)
        return 2
    try:
        caps = request({'action': 'ping'})
        if caps.get('ok') is not True or type(caps.get('passkey_protocol')) is not int or caps['passkey_protocol'] != PROTOCOL:
            print(json.dumps(dict(ok=False, error=OLD_BROKER + '; request not sent')))
            return 1
        if args.command == 'pin-passkey':
            payload = dict(action='pin-passkey', passkey_protocol=PROTOCOL, route=args.route, page_id=args.page_id,
                           frame_id=args.frame_id, top_url=args.top_url, mode=args.mode, handle=args.handle,
                           metadata=dict(title=args.title, username=args.username, url=args.url, group=args.group))
            if args.rp_id is not None:
                payload['rp_id'] = args.rp_id
        elif args.command == 'passkey-result':
            payload = dict(action='passkey-result', passkey_protocol=PROTOCOL, target=args.target, timeout=args.timeout)
        else:
            payload = dict(action='commit-passkey', passkey_protocol=PROTOCOL, handle=args.handle,
                           metadata=dict(title=args.title, username=args.username, url=args.url, group=args.group),
                           decision='site-accepted' if args.site_accepted else 'discard')
            if args.replace:
                payload['replace'] = True
        response = request(payload)
        if not valid_receipt(args, response, payload):
            raise ValueError
    except (FileNotFoundError, ConnectionRefusedError):
        print('broker is not running', file=sys.stderr)
        return 2
    except Exception:
        print(UNCONFIRMED[args.command], file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2))
    return 0 if response['ok'] else 1
