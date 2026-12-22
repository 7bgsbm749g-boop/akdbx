"""`akdbx site-access ...`: look up and contribute to the shared site-access database.

Before a sign-in, sign-up or checkout, an agent looks the site up
(`lookup`). Sign-in recommendations prefer completed logins.
The agent records each attempt (`submit`) as the
user's contribution preference allows (`contribute`: always, never or ask).
`reset` removes all traces of a site and its check vendor from a stopped
browser profile before a retry. `withdraw` removes records that this install
sent, so a corrected record can replace one.

Everything prints JSON. Nothing here needs the broker or the vault.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from http.client import HTTPException
from pathlib import Path

from . import __version__
from . import site_access as schema

COMMAND = 'site-access'
PREFERENCES = ('ask', 'always', 'never')
DEFAULT_PREFERENCE = 'ask'
SERVICE_ENV = 'AKDBX_SITE_ACCESS_URL'
CONFIG_NAME = 'site-access.json'
KEY_NAME = 'site-access-key.pem'
SIGNATURE_DOMAIN = b'akdbx-site-access-v1\n'
WITHDRAW_DOMAIN = b'akdbx-site-access-withdraw-v1\n'
TIMEOUT = 20


def config_dir():
    if os.name == 'nt':
        return Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local') / 'akdbx'
    return Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'akdbx'


def _write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(f'.{path.name}.{secrets.token_hex(4)}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def load_config(folder=None):
    path = (folder or config_dir()) / CONFIG_NAME
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise SystemExit(f'akdbx site-access: cannot read {path}: {error}') from None
    return data if isinstance(data, dict) else {}


def save_config(config, folder=None):
    path = (folder or config_dir()) / CONFIG_NAME
    _write_private(path, (json.dumps(config, indent=2, sort_keys=True) + '\n').encode('utf-8'))
    return path


def preference(config):
    value = config.get('contribute')
    return value if value in PREFERENCES else DEFAULT_PREFERENCE


def load_key(folder=None, *, create=True):
    """This install's Ed25519 signing key (made on first use, 0600)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    path = (folder or config_dir()) / KEY_NAME
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError:
        if not create:
            return None
        key = Ed25519PrivateKey.generate()
        _write_private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return key
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f'akdbx site-access: {path} is not an Ed25519 key')
    return key


def public_bytes(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(key):
    return hashlib.sha256(public_bytes(key)).hexdigest()[:16]


def sign(record, key, *, now=None, nonce=None):
    payload = {'v': 1, 'record': record, 'nonce': nonce or secrets.token_hex(16),
               'submitted_at': int(now if now is not None else time.time())}
    signature = key.sign(SIGNATURE_DOMAIN + schema.canonical_json(payload))
    return {'payload': payload, 'public_key': schema.b64(public_bytes(key)), 'signature': schema.b64(signature)}


def sign_withdrawal(record_ids, key, *, now=None, nonce=None):
    payload = {'v': 1, 'withdraw': list(record_ids), 'nonce': nonce or secrets.token_hex(16),
               'submitted_at': int(now if now is not None else time.time())}
    signature = key.sign(WITHDRAW_DOMAIN + schema.canonical_json(payload))
    return {'payload': payload, 'public_key': schema.b64(public_bytes(key)), 'signature': schema.b64(signature)}


def service_url(args, config):
    url = getattr(args, 'service', None) or os.environ.get(SERVICE_ENV) or config.get('service') or schema.DEFAULT_SERVICE
    url = url.rstrip('/')
    if not (url.startswith('https://') or url.startswith('http://127.0.0.1') or url.startswith('http://localhost')):
        raise SystemExit('akdbx site-access: the service URL must be https:// (or http://127.0.0.1 for tests)')
    return url


def http(method, url, body=None):
    data = None if body is None else json.dumps(body).encode('utf-8')
    request = urllib.request.Request(url, data=data, method=method, headers={
        'Accept': 'application/json', 'User-Agent': f'akdbx/{__version__}',
        **({'Content-Type': 'application/json'} if data is not None else {})})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.status, json.loads(response.read(4 * 1024 * 1024) or b'{}')
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read(65536) or b'{}')
        except (ValueError, OSError, HTTPException):  # A broken error body still has its status.
            return error.code, {'ok': False, 'error': f'HTTP {error.code}'}
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, HTTPException) as error:
        # HTTPException: the answer broke off (for example IncompleteRead); what the service did is unknown.
        return None, {'ok': False, 'error': f'site-access service unreachable: {getattr(error, "reason", error)}'}


def _print(value):
    print(json.dumps(value, indent=2))


def _fail(message, code=1, **extra):
    _print({'ok': False, 'error': message, **extra})
    return code


def _read_json_file(path):
    text = sys.stdin.read() if path == '-' else Path(path).read_text(encoding='utf-8')
    text = text.strip()
    if not text:
        raise schema.RecordError('the file is empty')
    try:
        return [json.loads(text)]
    except ValueError:
        pass
    items = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip():
            try:
                items.append(json.loads(line))
            except ValueError as error:
                raise schema.RecordError(f'line {number} is not JSON') from error
    return items


def complete(record):
    """Fill schema, client and date when the agent left them out."""
    if isinstance(record, dict):
        record.setdefault('schema', schema.SCHEMA_VERSION)
        record.setdefault('client', {'akdbx': __version__})
        record.setdefault('date', datetime.datetime.now(datetime.timezone.utc).date().isoformat())
    return record


def template(config):
    default = config.get('default_setup') or {}
    setup = {}
    for group, fields in schema.SETUP_FIELDS.items():
        setup[group] = {}
        for name, rule in fields.items():
            if name in default.get(group, {}):
                setup[group][name] = default[group][name]
            elif (group, name) in schema.LIST_FIELDS:
                setup[group][name] = []
            elif callable(rule):
                setup[group][name] = f'<{rule.describe}>'
            else:
                setup[group][name] = 'unknown' if 'unknown' in rule else f'<one of {list(rule)}>'
    return {'schema': schema.SCHEMA_VERSION, 'site': '<example.com>', 'action': f'<one of {list(schema.ACTIONS)}>',
            'date': datetime.datetime.now(datetime.timezone.utc).date().isoformat(),
            'check': {'vendors': [], 'challenge': 'none', 'message': 'none', 'stage': '<one of %s>' % list(schema.STAGES)},
            'outcome': {'result': f'<one of {list(schema.RESULTS)}>', 'task_completed': 'unknown',
                        'task_blocker': 'none'},
            'sign_in': {'route': f'<one of {list(schema.SIGN_IN_ROUTES)}>',
                        'provider': f'<none when the route is direct, else one of {list(schema.PROVIDERS[1:])}>',
                        'provider_session': '<not_applicable when the route is direct, else one of '
                                            f'{[v for v in schema.PROVIDER_SESSIONS if v != "not_applicable"]}>'},
            'setup': setup, 'client': {'akdbx': __version__}}


class _OneAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('give --action exactly once')
        setattr(namespace, self.dest, values)


def add_parser(commands):
    command = commands.add_parser(
        COMMAND, help='look up a website in the shared site-access database before sign-in, sign-up or checkout, and '
                      'record attempts',
        description='The shared site-access database records how automated sign-ins, sign-ups and checkouts went on each '
                    'website: the bot check, the result and the exact setup. Records are anonymized and hold no '
                    'free text. See the akdbx skill, "Website checks".')
    actions = command.add_subparsers(dest='site_access_command', required=True)

    lookup = actions.add_parser('lookup', help='show the setups that passed and failed on a site')
    lookup.add_argument('site', help='domain or URL, for example npmjs.com')
    lookup.add_argument('--action', choices=schema.ACTIONS, required=True, action=_OneAction, help=schema.ACTION_HELP)
    lookup.add_argument('--default-setup', metavar='FILE', help='rank against this setup instead of the saved one')
    lookup.add_argument('--attempts', type=int, default=0, metavar='N',
                        help='also show the N most recent attempts (at most 50)')
    lookup.add_argument('--service', help=f'service URL (default {schema.DEFAULT_SERVICE}, or ${SERVICE_ENV})')

    submit = actions.add_parser('submit', help='sign and send attempt records (one JSON object, or JSON lines)')
    submit.add_argument('file', help="record file, or '-' for stdin")
    submit.add_argument('--user-approved', action='store_true',
                        help='the user said yes to sharing these records now (needed when the preference is "ask")')
    submit.add_argument('--check', action='store_true', help='only check the records; send nothing')
    submit.add_argument('--service')

    withdraw = actions.add_parser(
        'withdraw', help='remove records that this install sent (by record_id), for example to send a corrected '
                         'record instead',
        description='Only the install that sent a record can withdraw it: the request is signed with the same key. '
                    'All ids or none are removed. The answer holds the removed records, so a corrected copy can be '
                    'sent with `submit`.')
    withdraw.add_argument('record_ids', nargs='+', metavar='RECORD_ID', help='a record_id that submit printed')
    withdraw.add_argument('--save', metavar='FILE', type=Path,
                          help='also write the removed records to this new file, one JSON object per line')
    withdraw.add_argument('--service')

    contribute = actions.add_parser('contribute', help='show or set whether attempts are shared: always, never or ask')
    contribute.add_argument('value', nargs='?', choices=PREFERENCES)

    default = actions.add_parser('default-setup', help="show or save this host's default setup (partial is fine)")
    group = default.add_mutually_exclusive_group()
    group.add_argument('--set', metavar='FILE', help="save the setup in FILE ('-' for stdin)")
    group.add_argument('--clear', action='store_true')

    actions.add_parser('template', help='print an attempt record to fill in, with the default setup filled')
    actions.add_parser('schema', help='print every field and its allowed values')
    actions.add_parser('key', help="show this install's public signing-key fingerprint (no secret)")

    reset = actions.add_parser(
        'reset', help='remove all traces of sites and their check vendors from a stopped browser profile, then '
                      'prove it with a raw scan',
        description='The browser that uses the profile must be stopped. Works on Chromium-family user-data '
                    'folders (Chrome, Chromium, Helium, Edge, Brave) and Firefox profiles. Prints names and counts '
                    'only, never values. Ends with clean: true only when the raw scan of every file and every '
                    'LevelDB record (live and deleted) finds nothing.')
    reset.add_argument('sites', nargs='+', metavar='SITE')
    reset.add_argument('--profile', required=True, type=Path, help='the browser user-data folder or Firefox profile')
    reset.add_argument('--profile-directory', metavar='NAME',
                       help='the Chromium profile folder the attempt used (Default, Profile 1, ...); required when '
                            'the user-data folder holds several, so the others are not changed')
    reset.add_argument('--vendor', action='append', choices=[v for v in schema.VENDORS], dest='vendors',
                       help='a check vendor whose traces go everywhere in the profile (repeat; default: datadome '
                            'and cloudflare)')
    reset.add_argument('--no-vendors', action='store_true', help='remove only the sites')
    reset.add_argument('--extra-dir', action='append', type=Path, default=[],
                       help="also clear this cache folder (Firefox's disk cache lives outside the profile)")
    reset.add_argument('--dry-run', action='store_true')
    reset.add_argument('--force-unlocked', action='store_true',
                       help='go on when the profile lock cannot be checked (not Linux) and you stopped the browser')


def run(args, *, folder=None):
    config = load_config(folder)
    action = args.site_access_command
    try:
        if action == 'contribute':
            if args.value:
                config['contribute'] = args.value
                save_config(config, folder)
            return _print({'ok': True, 'contribute': preference(config), 'default': DEFAULT_PREFERENCE}) or 0
        if action == 'default-setup':
            if args.clear:
                config.pop('default_setup', None)
                save_config(config, folder)
            elif args.set:
                items = _read_json_file(args.set)
                if len(items) != 1:
                    return _fail('the file must hold one setup object', 2)
                config['default_setup'] = schema.validate_setup(items[0], partial=True)
                save_config(config, folder)
            return _print({'ok': True, 'default_setup': config.get('default_setup')}) or 0
        if action == 'template':
            return _print(template(config)) or 0
        if action == 'schema':
            return _print(schema.schema_description()) or 0
        if action == 'key':
            key = load_key(folder, create=False)
            return _print({'ok': True, 'fingerprint': fingerprint(key) if key else None,
                           'note': 'made on the first submit' if key is None else 'public key fingerprint'}) or 0
        if action == 'lookup':
            return _lookup(args, config)
        if action == 'submit':
            return _submit(args, config, folder)
        if action == 'withdraw':
            return _withdraw(args, config, folder)
        if action == 'reset':
            return _reset(args)
    except schema.RecordError as error:
        return _fail(str(error), 2)
    except OSError as error:
        return _fail(f'{type(error).__name__}: {error}', 2)
    return _fail(f'unknown command {action}', 2)


def _lookup(args, config):
    default = config.get('default_setup')
    if args.default_setup:
        items = _read_json_file(args.default_setup)
        default = schema.validate_setup(items[0], partial=True)
    body = {'site': schema.normalize_site(args.site), 'action': args.action}
    if default:
        body['default_setup'] = default
    if args.attempts:
        body['attempts'] = args.attempts
    status, answer = http('POST', service_url(args, config) + '/v1/lookup', body)
    if status != 200:
        return _fail(answer.get('error', f'HTTP {status}'), 1, site=body['site'])
    if not isinstance(answer, dict) or answer.get('site') != body['site'] or answer.get('action') != args.action:
        return _fail('lookup response does not match the requested site and action',
                     site=body['site'], action=args.action)
    answer['ok'] = True
    if not default:
        answer['default_setup_note'] = (
            'No default setup was supplied. See task_completed and last_completed_day for each entry in setups. '
            'For a personalized recommendation, pass --default-setup FILE or save a setup with '
            '`akdbx site-access default-setup --set FILE`.')
    if not answer.get('setups'):
        answer['meaning'] = schema.empty_lookup_message(args.action)
    _print(answer)
    return 0


def _submit(args, config, folder):
    # Only the current schema: an agent always says how the attempt reached the account (sign_in).
    records = [schema.validate_record(complete(item), schemas=(schema.SCHEMA_VERSION,))
               for item in _read_json_file(args.file)]
    if args.check:
        return _print({'ok': True, 'checked': len(records), 'sites': sorted({r['site'] for r in records})}) or 0
    choice = preference(config)
    if choice == 'never':
        return _fail('the contribution preference is "never": nothing was sent. The user can change it with '
                     '`akdbx site-access contribute ask` or `always`.', 3, contribute=choice, sent=0)
    if choice == 'ask' and not args.user_approved:
        return _fail('the contribution preference is "ask": ask the user first, then run again with '
                     '--user-approved (or set `contribute always` / `never` if the user chooses that).', 3,
                     contribute=choice, sent=0, records=len(records))
    key = load_key(folder)
    url = service_url(args, config) + '/v1/attempts'
    results = []
    for record in records:
        status, answer = http('POST', url, sign(record, key))
        results.append({'site': record['site'], 'action': record['action'], 'status': status,
                        **{k: answer[k] for k in ('added', 'record_id', 'setup_id', 'error', 'note') if k in answer}})
        if status is None:
            break
    sent = sum(1 for r in results if r['status'] == 200)
    _print({'ok': sent == len(records), 'sent': sent, 'of': len(records), 'install': fingerprint(key),
            'results': results})
    return 0 if sent == len(records) else 1


def _withdraw(args, config, folder):
    ids = list(dict.fromkeys(args.record_ids))
    bad = [i for i in ids if not (len(i) == 16 and all(c in '0123456789abcdef' for c in i))]
    if bad:
        return _fail(f'a record_id is 16 lower-case hex characters: {bad}', 2)
    if len(ids) > 20:
        return _fail('withdraw at most 20 records at a time', 2)
    if args.save is not None and args.save.exists():
        return _fail(f'{args.save} exists; name a new file', 2)
    key = load_key(folder, create=False)
    if key is None:
        return _fail('this install has no signing key, so it has sent no records', 1)
    status, answer = http('POST', service_url(args, config) + '/v1/withdraw', sign_withdrawal(ids, key))
    records = answer.get('records')
    if status is None or status >= 500 or (status == 200 and (
            answer.get('withdrawn') != ids or not isinstance(records, list) or len(records) < len(ids))):
        # The service may have withdrawn them before the answer was lost; it gives them again on a retry.
        return _fail(answer.get('error', f'HTTP {status}: the answer did not hold the withdrawn records'), 1,
                     outcome='unknown', install=fingerprint(key),
                     next='Run the same command again: a retry gets the records this install already withdrew.')
    if status != 200:
        return _fail(answer.get('error', f'HTTP {status}'), 1, withdrawn=[], install=fingerprint(key))
    result = {'ok': True, 'withdrawn': ids, 'install': fingerprint(key), 'records': records}
    if args.save is not None:
        try:  # The records are already gone from the service: print them whatever happens to the file.
            _write_private(args.save, ''.join(json.dumps(r) + '\n' for r in records).encode('utf-8'))
            result['saved'] = str(args.save)
        except OSError as error:
            result.update(ok=False, save_error=f'{type(error).__name__}: {error}')
    _print(result)
    return 0 if result['ok'] else 1


def _reset(args):
    from . import profile_reset

    vendors = [] if args.no_vendors else args.vendors
    sites = [schema.normalize_site(site) for site in args.sites]
    emit = lambda item: print(json.dumps(item), flush=True)  # noqa: E731
    try:
        result = profile_reset.reset_profile(args.profile, sites, vendors, dry_run=args.dry_run,
                                             extra_dirs=args.extra_dir, emit=emit,
                                             force_unlocked=args.force_unlocked,
                                             profile_directory=args.profile_directory)
    except ValueError as error:
        return _fail(str(error), 2)
    return 0 if result.get('ok') else 1
