"""`akdbx processors`: the card processor lists.

A card frame on another site may take card fields when its exact HTTPS origin
is on akdbx's built-in list or on the user's own list in the vault. Only the
user adds to the vault list, on a private page with the vault passkey or master password; the
agent asks with ``approve`` and gives the user the link. A trusted user can
also send an origin to the built-in list (``send``, or the box on the approval
page); ``open-pr`` then opens the signed pull request with ``gh``. Every
command prints public data only: origins, links, public keys and signatures.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import subprocess
import sys
import time
from urllib.parse import urlsplit

from . import page_lifetime
from .processor_records import PATH, RecordError, apply

COMMAND = 'processors'
APPROVAL_PROTOCOL = 1
SUBMISSION_PROTOCOL = 1
REPOSITORY = '7bgsbm749g-boop/akdbx'
HANDLE = re.compile(r'[0-9a-f]{64}')
TOKEN = re.compile(r'token=[A-Za-z0-9_-]{43}')
TIMEOUTS = {'list': 15, 'key': 240, 'approve': 60, 'send': 60, 'open-pr': 15}


def add_parser(commands):
    processors = commands.add_parser(
        COMMAND, help='card payment processors: the built-in list and your own approved list in the vault',
        description=('A card frame on another site takes card fields only when its exact HTTPS origin is on '
                     "akdbx's built-in list or on your approved list in the vault. Only you approve an origin, "
                     'on a private page with the vault passkey or master password.'))
    sub = processors.add_subparsers(dest='processors_command', required=True)
    sub.add_parser('list', help='show the built-in list, your approved list and your submission key (public data)')
    approve = sub.add_parser('approve', help=(
        'ask the user to approve one processor origin for every card and shop; prints a private page link '
        'for the user, who approves there with the vault passkey or master password'))
    approve.add_argument('--origin', required=True, help='exact HTTPS origin of the card frame, such as '
                                                         'https://pay.example.com')
    approve.add_argument('--shop', required=True, help='HTTPS checkout page where the card frame was met')
    page_lifetime.add_argument(approve)
    sub.add_parser('key', help=('make your submission key in the vault once and print its public key; a '
                                "maintainer adds it to akdbx's card_processor_submitters file to trust it"))
    send = sub.add_parser('send', help=(
        'ask the user to sign a submission of one origin from the approved list to the built-in list '
        '(or, with --remove, a removal); prints a private page link'))
    send.add_argument('--origin', required=True)
    send.add_argument('--remove', action='store_true', help='ask to remove this origin from the built-in list')
    page_lifetime.add_argument(send)
    pull = sub.add_parser('open-pr', help=('open the pull request for a signed submission with gh; it holds the '
                                           'origin, the date and the signature only'))
    pull.add_argument('write_handle', help='write handle from processors approve or send, after the user approved')
    pull.add_argument('--repo', default=REPOSITORY, help=f'GitHub repository (default {REPOSITORY})')


def _emit(value):
    print(json.dumps(value, indent=2))


def _receipt(response, args, path, extra):
    """A staged approval: a pending private page for exactly the requested origin."""
    rest = {key: value for key, value in response.items() if key not in extra}
    if not page_lifetime.valid_receipt(args, rest) or rest.get('state') != 'pending':
        return False
    page = urlsplit(rest['private_url']) if isinstance(rest['private_url'], str) else None
    return (isinstance(rest['write_handle'], str) and HANDLE.fullmatch(rest['write_handle']) is not None
            and page is not None and page.scheme == 'https' and page.path == path
            and TOKEN.fullmatch(page.query) is not None and set(response) - set(rest) == set(extra)
            and response.get('origin') == args.origin)


def run(args, request):
    command = args.processors_command
    try:
        caps = request({'action': 'ping'})
        if caps.get('ok') is not True:
            _emit({'ok': False, 'error': 'broker unavailable; request not sent'})
            return 1
        if (command in ('approve', 'list', 'key')
                and caps.get('card_processor_approval_protocol') != APPROVAL_PROTOCOL
                or command == 'send' and caps.get('card_processor_submission_protocol') != SUBMISSION_PROTOCOL):
            _emit({'ok': False, 'error': 'broker lacks the card processor lists; require broker 0.64.0 or newer; '
                                         'request not sent'})
            return 1
        if command in ('approve', 'send'):
            refused = page_lifetime.refusal(args, caps)
            if refused:
                _emit({'ok': False, 'error': refused + '; request not sent'})
                return 1
        if command == 'open-pr':
            return open_pr(args, request)
        if command == 'list':
            payload = {'action': 'processor-list'}
        elif command == 'key':
            payload = {'action': 'processor-key'}
        elif command == 'approve':
            payload = {'action': 'request-processor-approval', 'origin': args.origin, 'shop': args.shop,
                       'card_processor_approval_protocol': APPROVAL_PROTOCOL}
        else:
            payload = {'action': 'request-processor-submission', 'origin': args.origin, 'remove': args.remove,
                       'card_processor_submission_protocol': SUBMISSION_PROTOCOL}
        page_lifetime.add_request(args, payload)
        response = request(payload, timeout=TIMEOUTS[command])
    except Exception:
        print('card processor request failed; response withheld', file=sys.stderr)
        return 2
    if not isinstance(response, dict) or not isinstance(response.get('ok'), bool):
        print('card processor request failed; response withheld', file=sys.stderr)
        return 2
    if response['ok'] and command == 'approve' and not _receipt(response, args, '/processor', ('origin', 'shop')):
        print('processor approval receipt rejected: unexpected broker response', file=sys.stderr)
        return 2
    if response['ok'] and command == 'send' and not _receipt(response, args, '/processor',
                                                             ('origin', 'submission_action')):
        print('processor submission receipt rejected: unexpected broker response', file=sys.stderr)
        return 2
    _emit(response)
    return 0 if response['ok'] else 1


# ----- the pull request ------------------------------------------------

def _gh(*args, data=None):
    """Run ``gh api``; return its JSON answer."""
    command = ['gh', 'api', *args]
    if data is not None:
        command += ['--input', '-']
    done = subprocess.run(command, input=json.dumps(data) if data is not None else None, capture_output=True,
                          text=True, timeout=60)
    if done.returncode != 0:
        raise RecordError('GitHub refused: ' + (done.stderr.strip().splitlines() or ['gh api failed'])[-1][:300])
    return json.loads(done.stdout) if done.stdout.strip() else {}


def _fork(repository):
    """The user's fork of the repository, made if missing; ready to take a branch."""
    fork = _gh('-X', 'POST', f'repos/{repository}/forks', data={'default_branch_only': True})
    name = fork['full_name']
    for _ in range(30):
        try:
            _gh(f'repos/{name}/git/refs/heads/{fork["default_branch"]}')
            return name
        except RecordError:
            time.sleep(2)
    raise RecordError('the fork is not ready yet; run open-pr again in a minute')


def open_pr(args, request):
    status = request({'action': 'write-status', 'write_handle': args.write_handle})
    submission = status.get('submission') if isinstance(status, dict) else None
    if not isinstance(submission, dict):
        error = status.get('submission_error') if isinstance(status, dict) else None
        _emit({'ok': False, 'error': error or 'no signed submission for this write handle; the user approves '
                                              'it on its private page first'})
        return 1
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', args.repo):
        _emit({'ok': False, 'error': 'invalid --repo'})
        return 1
    try:
        repository = _gh(f'repos/{args.repo}')
        base = repository['default_branch']
        head_sha = _gh(f'repos/{args.repo}/git/refs/heads/{base}')['object']['sha']
        current = _gh(f'repos/{args.repo}/contents/{PATH}?ref={head_sha}')
        text = base64.b64decode(current['content']).decode('utf-8')
        changed = apply(text, submission)
        action, origin = submission['action'], submission['origin']
        stamp = submission['added' if action == 'add' else 'removed']
        host = urlsplit(origin).hostname
        # A retry after a failed attempt must not meet the branch that attempt left behind.
        branch = f'processor/{action}-{host}-{stamp[:10]}-{secrets.token_hex(3)}'
        target = args.repo if repository.get('permissions', {}).get('push') else _fork(args.repo)
        _gh('-X', 'POST', f'repos/{target}/git/refs', data={'ref': 'refs/heads/' + branch, 'sha': head_sha})
        title = (f'feat(cards): add {origin} to the built-in card processor list' if action == 'add'
                 else f'fix(cards): remove {origin} from the built-in card processor list')
        _gh('-X', 'PUT', f'repos/{target}/contents/{PATH}', data={
            'message': title, 'branch': branch, 'sha': current['sha'],
            'content': base64.b64encode(changed.encode('utf-8')).decode('ascii')})
        body = ('A signed card processor list submission (docs/card-processors.md). The checks verify the '
                'signature against card_processor_submitters and merge it automatically.\n\n'
                f'- Action: {action}\n- Origin: {origin}\n- Signed at: {stamp}\n\n'
                f'```\n{submission["signature"]}\n```\n')
        head = branch if target == args.repo else target.split('/')[0] + ':' + branch
        pull = _gh('-X', 'POST', f'repos/{args.repo}/pulls',
                   data={'title': title, 'head': head, 'base': base, 'body': body})
    except (RecordError, KeyError, ValueError, subprocess.SubprocessError, OSError) as exc:
        _emit({'ok': False, 'error': str(exc) if isinstance(exc, RecordError) else 'pull request not opened'})
        return 1
    _emit({'ok': True, 'pull_request': pull.get('html_url'), 'action': action, 'origin': origin})
    return 0
