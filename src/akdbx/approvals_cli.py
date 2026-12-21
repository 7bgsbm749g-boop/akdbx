"""`akdbx approver` and `akdbx approve`: the passkey that approves fills above the fill budget (fill_approvals)."""
import json
from urllib.parse import urlsplit

from . import fill_approvals

COMMANDS = {'approver', 'approve'}
FAILED = {'ok', 'error', 'unlock_url', 'unlock_blocked'}
STATUS = {'ok', 'enrolled', 'approvers', 'approvers_here', 'recent_days', 'new_per_day', 'new_today', 'approvals_total',
          'approvals'}


def add_parsers(commands):
    p = commands.add_parser(
        'approver', help='set up, remove or show the passkey that approves fills above the fill budget',
        description=('With an approval passkey set up, a fill of an entry that was not filled in the last 30 days '
                     'needs the user\'s approval after 3 new entries in a day. enroll and remove print a private '
                     'link: the user confirms with a vault passkey or master password. Give the link only to the user.'))
    actions = p.add_subparsers(dest='approver_command', required=True)
    actions.add_parser('enroll', help='print a private link to set up the passkey of a phone or a security key')
    actions.add_parser('remove', help='print a private link to remove every approval passkey (fills then have no '
                                      'budget)')
    actions.add_parser('status', help='show the fill budget and the open approvals (no secret)')
    p = commands.add_parser(
        'approve', help='print a private link where the user approves fills of these entries with the passkey',
        description=('Run this after a fill was refused because of the fill budget, with the same handle. Give the '
                     'private link to the user, then fill again after they approve.'))
    p.add_argument('--handle', action='append', required=True,
                   help=f'an entry handle from a search; repeat for up to {fill_approvals.MAX_ENTRIES} entries')
    p.add_argument('--minutes', type=int, default=fill_approvals.DEFAULT_MINUTES,
                   help=f'how long the approval lasts (1 to {fill_approvals.MAX_MINUTES}; default '
                        f'{fill_approvals.DEFAULT_MINUTES})')
    p.add_argument('--label', default='', help=f'what the task is (at most {fill_approvals.MAX_LABEL} characters); '
                                               'no secret')


def _valid(action, response):
    if not isinstance(response, dict) or type(response.get('ok')) is not bool:
        return False
    if not response['ok']:
        return isinstance(response.get('error'), str) and set(response) <= FAILED
    if action == 'approver-status':
        return (set(response) == STATUS and type(response['enrolled']) is bool
                and all(type(response[key]) is int for key in STATUS - {'ok', 'enrolled', 'approvals'})
                and isinstance(response['approvals'], list))
    route = fill_approvals.APPROVE_ROUTE if action == 'approve' else fill_approvals.APPROVER_ROUTE
    fields = {'ok', 'private_url', 'entries', 'minutes'} if action == 'approve' else {'ok', 'private_url'}
    return (set(response) == fields and isinstance(response['private_url'], str)
            and urlsplit(response['private_url']).path == route
            and all(type(response[key]) is int for key in fields - {'ok', 'private_url'}))


def run(args, request):
    if args.command == 'approver':
        payload = {'action': 'approver-' + args.approver_command}
    else:
        payload = {'action': 'approve', 'handles': args.handle, 'minutes': args.minutes, 'label': args.label}
    try:
        caps = request({'action': 'ping'})
        if caps.get('ok') is not True or caps.get('fill_budget_protocol') != 1:
            print(json.dumps({'ok': False, 'error': 'broker has no fill budget; require broker 0.91.0 or newer'}))
            return 1
        response = request(payload)
        if not _valid(payload['action'], response):
            raise ValueError
    except Exception:
        print(json.dumps({'ok': False, 'error': 'approval request failed or its reply was rejected'}))
        return 1
    print(json.dumps(response))
    return 0 if response['ok'] else 1
