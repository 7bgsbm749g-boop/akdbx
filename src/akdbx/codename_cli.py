"""``akdbx codename``: the name that this account's broker pages show instead of the computer name."""
from __future__ import annotations

import json

from . import broker_name

COMMAND = 'codename'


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


def _fail(message, code=1):
    _print({'ok': False, 'error': message})
    return code


def run(args, *, store=None, broker_status=None):
    """``broker_status`` returns the running broker's ping, for an isolated setup."""
    from . import client_trust
    try:
        trusted = client_trust.load()
    except client_trust.TrustError as exc:
        return _fail(f'isolated setup: {exc}', 2)
    if trusted is not None:
        # Isolated setup: the broker reads the codename of its own account, not this user's.
        if args.codename_command != 'show':
            return _fail('the broker runs in its own account (isolated setup): run '
                         f"'akdbx codename {args.codename_command}' as that account", 2)
        shown = (broker_status() if broker_status else {}).get('broker_name')
        if not isinstance(shown, dict):
            return _fail('the running broker did not report its name; is it running and serving its pages?', 1)
        _print({'ok': True, 'isolated': True, **shown})
        return 0
    try:
        store = store or broker_name.CodenameStore()
        if args.codename_command == 'set':
            try:
                store.save(args.name)
            except ValueError as exc:
                return _fail(str(exc), 2)
        elif args.codename_command == 'clear':
            store.clear()
    except broker_name.CodenameError as exc:
        return _fail(str(exc), 2)
    except OSError as exc:
        return _fail(f'the codename could not be saved ({exc.strerror or exc})', 1)
    result = broker_name.status(store)
    _print({'ok': 'error' not in result, **result})
    return 0 if 'error' not in result else 1

