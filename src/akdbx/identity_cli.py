"""Identity CLI accepts labels and targets, never personal values."""
import json
import re
import sys
import time
from urllib.parse import urlsplit

from .browser_card import NOTIFY_PAGE_REFUSED, TTL, failure
from .browser_identity import DELIVERY
from . import browser_slots, devtools_handoff, fill_approvals, page_lifetime, page_url, reasons
from .identities import (BDAY_FIELDS, BDAY_PROTOCOL, COMMANDS, FAILED, FIELD_PURPOSE_PROTOCOL, FIELDS_PROTOCOL,
                         FILL_FIELDS, PHONE_DIGIT_BOXES, PHONE_DIGIT_PROTOCOL, REFUSED, SAVE_FIELDS, TEL_FORMATS, UPDATE_PROTOCOL,
                         WEB_FILL_FIELDS, label_matches, supports_tel_national)
from .extension_route import DELIVERY as EXTENSION_DELIVERY, ROUTES
from .android_route import CHROME_DELIVERY as ANDROID_CHROME_DELIVERY, DELIVERY as ANDROID_DELIVERY, fill_reply
from .native_fields import DELIVERY as NATIVE_DELIVERY

PIN_ARGS = ('page_id', 'frame_id', 'top_url', 'frame_url', 'selector', 'field')
ERRORS = {'vault locked', 'save outcome uncertain; restart and unlock', 'request failed', REFUSED, FAILED}
TARGET_REFUSED = failure(kind='identity')
TARGET_UNCERTAIN = failure(True, kind='identity')


def add_parsers(commands):
    p = commands.add_parser('create-identity', help='prepare a private identity and address save page')
    p.add_argument('--title', required=True, help='non-secret label')
    p.add_argument('--group', required=True, help='existing group path')
    p.add_argument('--fields', type=field_list, metavar='FIELD[,FIELD...]',
                   help='show only these fields on the private page. The default excludes bday (date of birth). '
                        'Fields: ' + ', '.join(SAVE_FIELDS))
    page_lifetime.add_argument(p)
    p = commands.add_parser('update-identity', help='prepare a private page that adds or changes chosen fields of one identity')
    p.add_argument('handle', help='fresh handle from search-identities')
    p.add_argument('--title', required=True, help='exact title of the selected identity')
    p.add_argument('--group', required=True, help='exact group path of the selected identity')
    p.add_argument('--fields', required=True, type=field_list, metavar='FIELD[,FIELD...]',
                   help='the fields to add or change, for example bday. Fields: ' + ', '.join(SAVE_FIELDS))
    page_lifetime.add_argument(p)
    p = commands.add_parser('search-identities', help='find identities by non-secret label')
    p.add_argument('query')
    p.add_argument('--group', help='limit matches to this exact group path')
    p.add_argument('--exact', action='store_true', help='match the entire label, including case')
    p = commands.add_parser('pin-identity-target', help='pin one focused HTTPS identity field')
    for key in ('page_id', 'frame_id', 'selector'):
        p.add_argument('--' + key.replace('_', '-'), required=True)
    page_url.add(p, 'top-url', required=True, help='exact observed top-level page URL, query and fragment included')
    p.add_argument('--address-processor', action='store_true',
                   help='allow this identity field in the exact checkout frame of a listed or approved processor')
    page_url.add(p, 'frame-url', required=False,
                 help='exact frame URL; required on the cdp route, optional on the extension route')
    p.add_argument('--field', required=True, choices=WEB_FILL_FIELDS,
                   help='use bday for a whole date or bday-day, bday-month or bday-year for one part. '
                        'Use tel-national only for an input marked autocomplete="tel-national"')
    p.add_argument('--field-purpose', choices=(*FILL_FIELDS, *BDAY_FIELDS), metavar='FIELD',
                   help='you verified on the page that the field takes this detail (the same value as --field); '
                        'accepts a field with no autocomplete token or only "on"; a token for another detail still refuses')
    p.add_argument('--allow-autocomplete-off', action='store_true',
                   help='with --field-purpose: also accept autocomplete="off"')
    p.add_argument('--phone-digit', type=int, metavar='N',
                   help='with --field tel and --of-last: pin one single-character box (maxlength 1) of a split '
                        '"last digits of your number" challenge; the fill writes only digit N, counted from 1, '
                        'of the last --of-last digits of the saved number')
    p.add_argument('--of-last', type=int, metavar='M',
                   help=f'with --phone-digit: how many last digits the page names ({PHONE_DIGIT_BOXES[0]} to '
                        f'{PHONE_DIGIT_BOXES[1]}); the page must have one single-character box for each of them, '
                        'the known digits included; never the count of empty boxes alone')
    p.add_argument('--route', choices=ROUTES, help="cdp (debugging port) or extension (paired browser extension); default: the broker's")
    browser_slots.add_argument(p)
    p = commands.add_parser('fill-identity', help='fill the pinned identity field')
    p.add_argument('handle')
    p.add_argument('--target', required=True)
    p.add_argument('--field', required=True, choices=WEB_FILL_FIELDS,
                   help='match the pin; tel-national needs --format national and --calling-code')
    p.add_argument('--notify-page', action='store_true',
                   help='send input and change events after filling, or one beforeinput event for an editable '
                        'date segment. A page handler may submit the form')
    p.add_argument('--format', choices=TEL_FORMATS,
                   help='for tel and tel-national: national fills the national significant number (digits only: no +, calling code '
                        'or trunk 0); international fills + calling code and that number; the saved value stays as it is')
    p.add_argument('--calling-code', metavar='DIGITS',
                   help='with --format: the country calling code the page\'s country picker shows, for example 44 '
                        'for +44; required for tel-national and for a saved number with a trunk 0 (07...). '
                        'A saved international number must have that code')


def field_list(text):
    """Comma-separated identity field keys, each once."""
    import argparse
    fields = [part.strip() for part in text.split(',')]
    unknown = [f for f in fields if f not in SAVE_FIELDS]
    if not text.strip() or unknown or len(set(fields)) != len(fields):
        raise argparse.ArgumentTypeError('use comma-separated fields from: ' + ', '.join(SAVE_FIELDS))
    return fields


def _option_refusal(args, caps):
    """Why the CLI refuses the pin or fill options before sending, or None."""
    if getattr(args, 'field', None) in BDAY_FIELDS or 'bday' in (getattr(args, 'fields', None) or ()):
        version = caps.get('identity_bday_protocol')
        if type(version) is not int or version != BDAY_PROTOCOL:
            return 'broker lacks birth date identity protocol 1'
        if getattr(args, 'address_processor', False):
            return '--address-processor cannot be used for a birth date'
    if getattr(args, 'field', None) == 'tel-national':
        if not supports_tel_national(caps):
            return 'broker lacks tel-national identity protocol 1'
        if args.command == 'fill-identity' and (args.format != 'national' or args.calling_code is None):
            return '--field tel-national needs --format national and --calling-code'
    if args.command == 'pin-identity-target':
        if args.address_processor and (not args.frame_url or args.phone_digit is not None):
            return '--address-processor needs an exact frame URL and cannot fill a phone digit'
        if args.allow_autocomplete_off and args.field_purpose is None:
            return '--allow-autocomplete-off needs --field-purpose'
        if args.field_purpose is not None and args.field_purpose != args.field:
            return '--field-purpose must name the same detail as --field'
        if (args.phone_digit is None) != (args.of_last is None):
            return '--phone-digit and --of-last go together'
        if args.phone_digit is not None:
            if args.field != 'tel':
                return '--phone-digit applies only to --field tel'
            if args.field_purpose is not None or args.allow_autocomplete_off:
                return '--phone-digit does not combine with --field-purpose'
            if not PHONE_DIGIT_BOXES[0] <= args.of_last <= PHONE_DIGIT_BOXES[1] or not 1 <= args.phone_digit <= args.of_last:
                return (f'--of-last must be {PHONE_DIGIT_BOXES[0]} to {PHONE_DIGIT_BOXES[1]} '
                        'and --phone-digit 1 to --of-last')
            if (type(caps.get('identity_phone_digit_protocol')) is not int
                    or caps['identity_phone_digit_protocol'] != PHONE_DIGIT_PROTOCOL):
                return 'broker lacks identity phone digit protocol 1'
        if args.field_purpose is not None and (type(caps.get('identity_field_purpose_protocol')) is not int
                                               or caps['identity_field_purpose_protocol'] != FIELD_PURPOSE_PROTOCOL):
            return 'broker lacks identity field purpose protocol 1'
    if args.command == 'fill-identity':
        if args.notify_page and caps.get('identity_notify_page') is not True:
            return 'broker lacks identity page notification support'
        if args.calling_code is not None and (args.format is None or not re.fullmatch('[1-9][0-9]{0,2}', args.calling_code)):
            return '--calling-code needs --format and 1 to 3 digits without +'
        if args.format is not None and args.field not in ('tel', 'tel-national'):
            return '--format applies only to --field tel or tel-national'
        formats = caps.get('identity_tel_formats')
        if args.format is not None and (not isinstance(formats, list) or args.format not in formats):
            return f'broker lacks the {args.format} tel format'
    return None


def _token(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value) is not None


def valid_receipt(args, response):
    if response.get('ok') is not True:
        if response.get('ok') is not False:
            return False
        if args.command in {'pin-identity-target', 'fill-identity'} and response == TARGET_REFUSED:
            return True
        if args.command == 'fill-identity' and response in fill_approvals.REFUSALS:
            return True
        if args.command == 'pin-identity-target' and reasons.valid_refusal(response, 'identity fill'):
            return True
        if (args.command == 'pin-identity-target' and set(response) == {'ok', 'error'}
                and browser_slots.valid_message(response['error'])):
            return True
        if args.command == 'fill-identity' and response in (TARGET_UNCERTAIN, NOTIFY_PAGE_REFUSED):
            return True
        error = response.get('error')
        allowed = {'ok', 'error', 'unlock_url', 'unlock_blocked'} if error == 'vault locked' else {'ok', 'error'}
        return error in ERRORS and set(response) <= allowed
    if args.command in {'create-identity', 'update-identity'}:
        if not page_lifetime.valid_receipt(args, response):
            return False
        url = urlsplit(response['private_url'])
        return (response['state'] == 'pending' and _token(response['write_handle'])
                and url.path == '/identity' and re.fullmatch(r'token=[A-Za-z0-9_-]{43}', url.query) is not None)
    if args.command == 'pin-identity-target':
        return (set(response) == {'ok', 'field', 'target', 'expires_in', 'identity_delivery'}
                and response['field'] == args.field and _token(response['target'])
                and type(response['expires_in']) is int and response['expires_in'] == TTL
                and response['identity_delivery'] == (EXTENSION_DELIVERY if getattr(args, 'resolved_route', 'cdp') == 'extension'
                                                      else DELIVERY))
    if args.command == 'fill-identity':
        if args.field in BDAY_FIELDS and response.get('identity_delivery') not in (DELIVERY, EXTENSION_DELIVERY):
            return False
        if args.field == 'tel-national' and response.get('identity_delivery') in (NATIVE_DELIVERY, ANDROID_DELIVERY):
            return False
        return response in (dict(ok=True, filled=args.field, identity_delivery=DELIVERY),
                            dict(ok=True, filled=args.field, identity_delivery=EXTENSION_DELIVERY),
                            dict(ok=True, filled=args.field, identity_delivery=NATIVE_DELIVERY),
                            dict(ok=True, filled=args.field, identity_delivery=ANDROID_DELIVERY),
                            dict(ok=True, filled=args.field, identity_delivery=ANDROID_CHROME_DELIVERY))
    if set(response) != {'ok', 'entries'} or not isinstance(response['entries'], list) or len(response['entries']) > 20:
        return False
    labels = set()
    handles = set()
    for entry in response['entries']:
        if (not isinstance(entry, dict) or set(entry) != {'handle', 'title', 'group'}
                or not _token(entry['handle'])
                or any(not isinstance(entry[k], str) or len(entry[k].encode()) > 4096 for k in ('title', 'group'))):
            return False
        label = (entry['title'], entry['group'])
        if (label in labels or entry['handle'] in handles
                or args.group is not None and entry['group'] != args.group
                or not label_matches(entry['title'], args.query, args.exact)):
            return False
        labels.add(label)
        handles.add(entry['handle'])
    return True


def run(args, request):
    try:
        caps = request({'action': 'ping'})
        if (caps.get('ok') is not True or type(caps.get('identity_protocol')) is not int
                or caps['identity_protocol'] != 1 or caps.get('identity_delivery') != DELIVERY):
            print(json.dumps(dict(ok=False, error='broker lacks identity protocol 1; request not sent')))
            return 1
        if getattr(args, 'fields', None) is not None and (
                type(caps.get('identity_fields_protocol')) is not int or caps['identity_fields_protocol'] != FIELDS_PROTOCOL):
            print(json.dumps(dict(ok=False, error='broker lacks identity fields protocol 1; request not sent')))
            return 1
        if args.command == 'update-identity' and (
                type(caps.get('identity_update_protocol')) is not int or caps['identity_update_protocol'] != UPDATE_PROTOCOL):
            print(json.dumps(dict(ok=False, error='broker lacks identity update protocol 1; request not sent')))
            return 1
        refusal = _option_refusal(args, caps) or page_lifetime.refusal(args, caps)
        if refusal is not None:
            print(json.dumps(dict(ok=False, error=refusal + '; request not sent')))
            return 1
        if args.command == 'pin-identity-target':
            args.resolved_route = args.route or caps.get('default_fill_route') or 'cdp'
            if args.resolved_route == 'extension' and (type(caps.get('extension_protocol')) is not int
                                                       or caps['extension_protocol'] != 1):
                print(json.dumps(dict(ok=False, error='broker lacks extension route protocol 1; request not sent')))
                return 1
            if args.resolved_route == 'cdp' and not args.frame_url:
                print(json.dumps(dict(ok=False, error='--frame-url or --frame-url-file is required on the cdp route; request not sent')))
                return 1
        extension_ready = (getattr(args, 'resolved_route', None) == 'extension' if args.command == 'pin-identity-target'
                           else caps.get('extension_paired') is True)
        if (caps.get('locked') is False and args.command in {'pin-identity-target', 'fill-identity'}
                and caps.get('identity_browser_configured') is not True and not extension_ready
                and not devtools_handoff.broker_refuses_cdp(caps)
                and not (args.command == 'fill-identity' and args.field not in BDAY_FIELDS
                         and caps.get('android_devices_configured') is True
                         and 'identity' in caps.get('android_fill_modes', []))
                and not (args.command == 'fill-identity' and args.field in FILL_FIELDS
                         and type(caps.get('native_field_protocol')) is int
                         and caps['native_field_protocol'] == 1 and caps.get('native_field_supported') is True)):
            print(json.dumps(dict(ok=False, error='broker has no identity browser profile; request not sent')))
            return 1
        payload = dict(action=args.command, identity_protocol=1)
        if args.command in {'create-identity', 'update-identity'}:
            payload['metadata'] = dict(title=args.title, group=args.group)
            if args.fields is not None:
                payload['fields'] = args.fields
            if args.command == 'update-identity':
                payload['handle'] = args.handle
            page_lifetime.add_request(args, payload)
        elif args.command == 'search-identities':
            payload['query'] = args.query
            if args.group is not None:
                payload['group'] = args.group
            if args.exact:
                payload['exact'] = True
        elif args.command == 'pin-identity-target':
            payload.update({key: getattr(args, key) for key in PIN_ARGS if getattr(args, key) is not None})
            page_url.checkout_options(args, payload)
            if args.route is not None:
                payload['route'] = args.route
            if args.field_purpose is not None:
                payload['field_purpose'] = args.field_purpose
            if args.allow_autocomplete_off:
                payload['allow_autocomplete_off'] = True
            if args.phone_digit is not None:
                payload.update(phone_digit=args.phone_digit, of_last=args.of_last)
            slot, refusal = browser_slots.request_field(args, caps, args.resolved_route)
            if refusal is not None:
                print(json.dumps(dict(ok=False, error=refusal)))
                return 1
            payload.update(slot)
        else:
            payload.update(handle=args.handle, target=args.target, field=args.field, start_deadline=time.monotonic() + 4)
            if args.notify_page:
                payload['notify_page'] = True
            if args.format is not None:
                payload['format'] = args.format
            if args.calling_code is not None:
                payload['calling_code'] = args.calling_code
        handoff = {}
        if args.command == 'pin-identity-target':
            try:
                # A broker in its own account: this CLI connects to Chrome and passes the connection.
                handoff = devtools_handoff.client_handoff(getattr(args, 'broker_uid', None), caps, payload,
                                                          args.resolved_route)
            except devtools_handoff.Unavailable as exc:
                print(json.dumps(dict(ok=False, error=str(exc))))
                return 1
        response = request(payload, **(fill_reply(caps) if args.command == 'fill-identity' else {}), **handoff)
        if not valid_receipt(args, response):
            raise ValueError
    except Exception:
        print('Identity operation outcome unconfirmed; response withheld. Do not retry a fill automatically.', file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2))
    return 0 if response['ok'] else 1
