"""Fill sessions and the fill log: which secrets the broker delivered (fill_log.py)."""
import json
import os
import re
import sys

from . import fill_log

COMMANDS = {'fill-session', 'fill-log'}
ENVIRONMENT = 'AKDBX_FILL_SESSION'
SESSION = re.compile('fs-[0-9a-f]{16}')


def add_parsers(commands):
    p = commands.add_parser(
        'fill-session', help='open or close a fill session: the fills of one task, for review at its end',
        description=('start prints a session ID. Name it on every fill of the task with the environment variable '
                     f'{ENVIRONMENT}=ID. end closes the session and prints its fills, and the fills that named no '
                     'session while it was open or since the previous review. Tell the user about any fill that you '
                     'did not ask for.'))
    actions = p.add_subparsers(dest='fill_session_command', required=True)
    start = actions.add_parser('start', help='open a session and print its ID')
    start.add_argument('--label', default='', help=f'short text that says what the task is (at most {fill_log.MAX_LABEL} '
                                                  'characters); no secret')
    end = actions.add_parser('end', help='close a session and print its review')
    end.add_argument('session', help='the ID that start printed')
    p = commands.add_parser('fill-log', help="print the broker's log of secret deliveries (no secret values)")
    p.add_argument('--after', type=int, default=0, help='print only lines after this line ID')


def session_for(payload):
    """The payload with the fill session from the environment, for a request that fills."""
    session = os.environ.get(ENVIRONMENT, '').strip()
    if session and 'fill_session' not in payload and fill_log.logged(payload):
        return {**payload, 'fill_session': session}
    return payload


def _pages(request, payload):
    """Every page of a paged reply, merged into the first page's fields."""
    response = request(payload)
    lines, log_id = [], None
    while True:
        if (not isinstance(response, dict) or type(response.get('ok')) is not bool
                or response['ok'] and not isinstance(response.get('lines'), list)):
            raise ValueError
        if not response['ok']:
            return response
        # Line IDs start again after a broker restart: pages of two logs do not merge.
        if log_id is not None and response.get('log_id') != log_id:
            return {'ok': False, 'error': 'the broker restarted during the read; the earlier lines are gone',
                    'log_id': response.get('log_id')}
        log_id = response.get('log_id')
        lines += response['lines']
        if response.get('more') is not True:
            break
        if not response['lines'] or not all(type(line.get('id')) is int for line in response['lines']):
            raise ValueError
        response = request({**payload, 'after': response['lines'][-1]['id']})
    response = {**response, 'lines': lines}
    response.pop('more', None)
    return response


def review(request, session):
    """Close a session; its own fills, and the fills without a session that its review took."""
    response = _pages(request, {'action': 'fill-session-end', 'fill_session': session})
    if response['ok']:
        lines = response.pop('lines')
        response['fills'] = [line for line in lines if line.get('session') == session]
        response['outside_any_session'] = [line for line in lines if line.get('session') is None]
    return response


def run(args, request):
    if args.command == 'fill-session' and args.fill_session_command == 'end' and not SESSION.fullmatch(args.session):
        print(json.dumps({'ok': False, 'error': 'not a fill session ID; nothing sent'}))
        return 2
    try:
        caps = request({'action': 'ping'})
        if caps.get('ok') is not True or caps.get('fill_log_protocol') != fill_log.PROTOCOL:
            print(json.dumps({'ok': False, 'error': 'broker has no fill log; require broker 0.72.0 or newer'}))
            return 1
        if args.command == 'fill-log':
            response = _pages(request, {'action': 'fill-log', 'after': args.after})
        elif args.fill_session_command == 'start':
            response = request({'action': 'fill-session-start', 'label': args.label})
            if not isinstance(response, dict) or type(response.get('ok')) is not bool:
                raise ValueError
        else:
            response = review(request, args.session)
    except Exception:
        print(json.dumps({'ok': False, 'error': 'fill log request failed'}))
        return 1
    # ASCII escapes: a redirected Windows console code page cannot fail on a title.
    print(json.dumps(response))
    if response['ok'] and args.command == 'fill-session' and args.fill_session_command == 'start':
        print(f'Name this session on each fill: {ENVIRONMENT}={response.get("fill_session")} akdbx fill ...',
              file=sys.stderr)
    return 0 if response['ok'] else 1
