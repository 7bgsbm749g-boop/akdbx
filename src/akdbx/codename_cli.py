"""``akdbx codename``: the name that the broker's pages show instead of the computer name.

The running broker saves and reads the codename in its own account (``codename``
request), so the name the command reports is the one the pages show, also for a
broker in its own account (``akdbx isolate``). With no broker running, the command
saves this account's file, which the broker reads at its next page.
"""
from __future__ import annotations

import json

from . import broker_name

COMMAND = 'codename'
# The broker marks its codename answers, so an older broker's answer (for example "vault locked")
# is never taken for one.
PROTOCOL = 1


def add_parser(commands):
    parser = commands.add_parser(COMMAND, help="name this broker on its pairing, approval and unlock pages "
                                 "(default: the computer name)")
    sub = parser.add_subparsers(dest='codename_command', required=True)
    sub.add_parser('show', help='print the shown name, the codename and the computer name')
    set_name = sub.add_parser('set', help=f'set the codename (1 to {broker_name.MAX_LENGTH} characters); '
                              'pages show it at once')
    set_name.add_argument('name')
    sub.add_parser('clear', help='remove the codename; pages show the computer name again')


def _print(value):
    print(json.dumps(value, indent=2, sort_keys=True))


def _not_running(exc):
    # Linux and macOS: no socket or nobody listening; Windows: no pipe.
    return isinstance(exc, (FileNotFoundError, ConnectionRefusedError))


def _exit(result):
    return 0 if result.get('ok') else 2 if result.pop('invalid', False) else 1


def run(args, broker, *, store=None):
    """``broker(payload)`` sends one peer-verified request to the configured broker."""
    from . import client_trust
    try:
        isolated = client_trust.load() is not None
    except client_trust.TrustError as exc:
        _print({'ok': False, 'error': f'isolated setup: {exc}'})
        return 2
    op = args.codename_command
    payload = {'action': 'codename', 'op': op, **({'name': args.name} if op == 'set' else {})}
    try:
        answer = broker(payload)
    except Exception as exc:
        if not _not_running(exc):
            # The broker may run, and may have saved the name before its answer failed a check.
            detail = f'{type(exc).__name__}: {exc}' if isinstance(exc, (ValueError, PermissionError)) and str(exc) \
                else type(exc).__name__
            advice = '' if op == 'show' else "; run 'akdbx codename show' to see the shown name"
            _print({'ok': False, 'error': f'the broker did not answer as expected ({detail}){advice}'})
            return 1
        answer = None
    if isinstance(answer, dict) and answer.get('codename_protocol') == PROTOCOL:
        result = {key: value for key, value in answer.items() if key not in {'version', 'codename_protocol'}}
        code = _exit(result)
        _print(result)
        return code
    if isolated:
        # Only the broker account can write its file; it is not running, or too old for this request.
        _print({'ok': False, 'running': answer is not None,
                'error': 'the broker in its own account (isolated setup) did not answer this request; '
                         'start it (akdbx 0.94.0 or later) and run the command again'})
        return 1
    result = broker_name.apply(op, getattr(args, 'name', None), store)
    code = _exit(result)
    if answer is not None and result.get('ok'):
        # A broker older than the codename request runs: its pages show no name until it restarts.
        result['note'] = 'the running broker is older than akdbx 0.94.0 and shows no name; restart it to show the name'
    _print({**result, 'running': answer is not None})
    return code
