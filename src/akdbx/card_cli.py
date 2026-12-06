"""Strict, receipt-only CLI for card operations; no secret arguments."""
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from .browser_card import CARD_PURPOSE_FIELDS, CARD_PURPOSE_PROTOCOL, DELIVERY, failure
from .cards import CARD_EDIT_PROTOCOL, EDIT_ERRORS, FILL_FIELDS
from .card_notifications import RESULTS
from . import browser_slots, card_processor, page_lifetime, page_url
from .extension_route import DELIVERY as EXTENSION_DELIVERY, ROUTES
from .android_route import CHROME_DELIVERY as ANDROID_CHROME_DELIVERY, DELIVERY as ANDROID_DELIVERY, fill_reply
from .native_fields import DELIVERY as NATIVE_DELIVERY

NOTIFICATIONS = {'subscribe-card-save', 'card-save-subscription-status', 'unsubscribe-card-save'}
CARD_BROWSER_REFUSAL = ('broker has no card browser profile (card_browser_configured is false); '
                        'the operator starts it with --card-browser-profile; card request not sent')
COMMANDS = {'create-card', 'update-card', 'edit-card', 'search-cards', 'pin-card-target', 'fill-card'} | NOTIFICATIONS
ERRORS = {'vault locked', 'save outcome uncertain; restart and unlock', 'request failed',
          'card operation refused; check selection and destination', 'card operation failed',
          failure()['error'], failure(True)['error']}
ERRORS |= {'unknown or expired card write', 'unknown or expired card-save subscription',
           'card-save notification protocol 1 and exact write handle required',
           'webhook must be an HTTPS URL without credentials or fragment',
           'card-save notifications stopped', 'card-save subscription limit reached',
           'notification could not be saved; subscription not registered'}
ERRORS |= set(EDIT_ERRORS.values())


def add_parsers(commands):
    p = commands.add_parser('subscribe-card-save', help='resume through a one-shot HTTPS webhook after a private card save result')
    p.add_argument('write_handle')
    p.add_argument('--webhook-url-file', required=True, type=Path)
    for name in ('card-save-subscription-status', 'unsubscribe-card-save'):
        p = commands.add_parser(name, help='inspect/cancel a one-shot card-save subscription')
        p.add_argument('subscription_id')
    for name in ('create-card', 'update-card'):
        p = commands.add_parser(name, help='prepare a private card save page')
        if name == 'update-card':
            p.add_argument('handle')
        p.add_argument('--title', required=True)
        p.add_argument('--group', required=True)
        page_lifetime.add_argument(p)
    p = commands.add_parser('edit-card', help="change only a saved card's cardholder name; never the number, expiry or code",
                            description="Change only the cardholder name of the card that a fresh search-cards handle selects. "
                                        'The number, expiry and security code are never read into output or changed. '
                                        'The receipt never repeats the name.')
    p.add_argument('handle')
    p.add_argument('--title', required=True, help="the card's exact title from search-cards")
    p.add_argument('--group', required=True, help="the card's exact group from search-cards")
    p.add_argument('--name', required=True, help='the new cardholder name, as printed on the card')
    p = commands.add_parser('search-cards', help='find cards by non-secret label, brand or last four digits')
    p.add_argument('query', nargs='?', default='')
    p = commands.add_parser('pin-card-target', help='pin one exact HTTPS DOM payment field; no keyboard delivery')
    for name in ('page-id', 'frame-id', 'selector'):
        p.add_argument('--' + name, required=True)
    page_url.add(p, 'top-url', required=True, help='exact observed top-level page URL, query and fragment included')
    page_url.add(p, 'frame-url', required=False,
                 help='exact frame URL; required on the cdp route, optional on the extension route')
    p.add_argument('--field', required=True, choices=FILL_FIELDS)
    p.add_argument('--processor', choices=card_processor.PROCESSORS,
                   help='explicitly pin an attested supported production card processor iframe')
    p.add_argument('--field-purpose', choices=CARD_PURPOSE_FIELDS, metavar='FIELD',
                   help='you verified on the page that the field takes this card detail (the same value as --field); '
                        'accepts a field with no autocomplete token or only "on", and an expiry month or year '
                        'dropdown button; a token for another detail still refuses. Not with --processor')
    p.add_argument('--allow-autocomplete-off', action='store_true',
                   help='with --field-purpose: also accept autocomplete="off"')
    p.add_argument('--route', choices=ROUTES, help="cdp (debugging port) or extension (paired browser extension); default: the broker's")
    browser_slots.add_argument(p)
    p = commands.add_parser('fill-card', help='fill only the pinned card field; never types keys or submits')
    p.add_argument('handle')
    p.add_argument('--target', required=True)
    p.add_argument('--field', required=True, choices=FILL_FIELDS)
    p.add_argument('--format', choices=('MM/YY', 'MM/YYYY', 'YY', 'YYYY'))


def purpose_refusal(args, caps):
    """Why the CLI refuses the pin's field purpose options before sending, or None."""
    if args.allow_autocomplete_off and args.field_purpose is None:
        return '--allow-autocomplete-off needs --field-purpose'
    if args.field_purpose is None:
        return None
    if args.field_purpose != args.field:
        return '--field-purpose must name the same detail as --field'
    if args.processor is not None:
        return '--field-purpose does not apply to a --processor frame'
    if (type(caps.get('card_field_purpose_protocol')) is not int
            or caps['card_field_purpose_protocol'] != CARD_PURPOSE_PROTOCOL):
        return 'broker lacks card field purpose protocol 1'
    return None


def valid_receipt(command, response, args):
    if response.get('ok') is not True:
        if command == 'pin-card-target' and set(response) == {'ok', 'error'} and browser_slots.valid_message(response['error']):
            return response['ok'] is False
        return (response.get('ok') is False and response.get('error') in ERRORS
                and set(response) <= {'ok', 'error', 'unlock_url', 'unlock_blocked', 'delivery'}
                and response.get('delivery', 'not-started') in {'not-started', 'uncertain'})
    if command in NOTIFICATIONS:
        keys = {'ok', 'subscription_id', 'state', 'attempts', 'result'}
        if command == 'subscribe-card-save':
            keys.add('expires_in')
        return (set(response) == keys
                and isinstance(response.get('subscription_id'), str)
                and re.fullmatch('[a-f0-9]{32}', response['subscription_id'])
                and response.get('state') in {'subscribed', 'pending', 'sending', 'delivered', 'failed', 'cancelled', 'expired'}
                and type(response.get('attempts')) is int and 0 <= response['attempts'] <= 3
                and (response.get('result') is None or response['result'] in RESULTS)
                and response.get('expires_in') is None)
    if command in {'create-card', 'update-card'}:
        return (page_lifetime.valid_receipt(args, response) and response.get('state') == 'pending'
                and isinstance(response.get('write_handle'), str) and re.fullmatch('[a-f0-9]{64}', response['write_handle'])
                and urlsplit(response.get('private_url', '')).path == '/card')
    if command == 'edit-card':
        return (set(response) == {'ok', 'state', 'title', 'group', 'name_changed'} and response['state'] == 'saved'
                and response['name_changed'] is True and response['title'] == args.title and response['group'] == args.group)
    if command == 'fill-card':
        return (set(response) == {'ok', 'filled', 'card_delivery'}
                and response.get('card_delivery') in {DELIVERY, EXTENSION_DELIVERY, NATIVE_DELIVERY, ANDROID_DELIVERY, ANDROID_CHROME_DELIVERY} and response.get('filled') == args.field)
    if command == 'pin-card-target':
        expected = EXTENSION_DELIVERY if getattr(args, 'resolved_route', 'cdp') == 'extension' else DELIVERY
        return (set(response) == {'ok', 'target', 'expires_in', 'field', 'card_delivery'}
                and isinstance(response.get('target'), str) and re.fullmatch('[a-f0-9]{64}', response['target'])
                and type(response.get('expires_in')) is int and response['expires_in'] == 30
                and response.get('field') == args.field and response.get('card_delivery') == expected)
    if set(response) != {'ok', 'entries'} or not isinstance(response['entries'], list) or len(response['entries']) > 20:
        return False
    for entry in response['entries']:
        if (not isinstance(entry, dict) or set(entry) != {'handle', 'title', 'group', 'brand', 'last_four'}
                or any(not isinstance(v, str) or len(v.encode()) > 4096 for v in entry.values())
                or not re.fullmatch('[a-f0-9]{64}', entry['handle'])
                or not re.fullmatch('[0-9]{4}', entry['last_four']) or entry['brand'] not in {'visa', 'mastercard', 'amex', 'other'}):
            return False
    return True


def run(args, request):
    try:
        caps = request({'action': 'ping'})
        if args.command in NOTIFICATIONS:
            if (caps.get('ok') is not True or caps.get('card_save_notifications_supported') is not True
                    or type(caps.get('card_save_notifications_protocol')) is not int
                    or caps['card_save_notifications_protocol'] != 1
                    or caps.get('card_save_notifications_until_result') is not True):
                print(json.dumps(dict(ok=False, error='broker lacks card-save notification protocol 1; subscription request not sent')))
                return 1
            payload = dict(action=args.command)
            if args.command == 'subscribe-card-save':
                from .cli import _read_webhook_url
                payload.update(write_handle=args.write_handle, notification_protocol=1,
                               webhook_url=_read_webhook_url(args.webhook_url_file))
            else:
                payload['subscription_id'] = args.subscription_id
            response = request(payload)
            if not valid_receipt(args.command, response, args):
                raise ValueError
            print(json.dumps(response, indent=2))
            return 0 if response['ok'] else 1
        if (caps.get('ok') is not True or caps.get('cards_supported') is not True
                or type(caps.get('card_protocol')) is not int or caps['card_protocol'] != 1
                or caps.get('card_delivery') != DELIVERY):
            print(json.dumps(dict(ok=False, error='broker lacks card protocol 1; card request not sent')))
            return 1
        if args.command == 'edit-card' and (type(caps.get('card_edit_protocol')) is not int
                                            or caps['card_edit_protocol'] != CARD_EDIT_PROTOCOL):
            print(json.dumps(dict(ok=False, error='broker lacks card edit protocol 1 (akdbx 0.61.5+); card request not sent')))
            return 1
        refusal = page_lifetime.refusal(args, caps)
        if refusal is not None:
            print(json.dumps(dict(ok=False, error=refusal + '; card request not sent')))
            return 1
        if args.command == 'pin-card-target':
            refusal = purpose_refusal(args, caps)
            if refusal is not None:
                print(json.dumps(dict(ok=False, error=refusal + '; pin request not sent')))
                return 1
            args.resolved_route = args.route or caps.get('default_fill_route') or 'cdp'
            if args.resolved_route == 'extension' and (type(caps.get('extension_protocol')) is not int
                                                       or caps['extension_protocol'] != 1):
                print(json.dumps(dict(ok=False, error='broker lacks extension route protocol 1; pin request not sent')))
                return 1
            if args.resolved_route == 'cdp' and not args.frame_url:
                print(json.dumps(dict(ok=False, error='--frame-url or --frame-url-file is required on the cdp route; pin request not sent')))
                return 1
        extension_ready = (getattr(args, 'resolved_route', None) == 'extension' if args.command == 'pin-card-target'
                           else caps.get('extension_paired') is True)
        if (os.name == 'nt' and args.command in {'pin-card-target', 'fill-card'}
                and caps.get('card_browser_configured') is False and not extension_ready
                and not (args.command == 'fill-card' and caps.get('android_devices_configured') is True
                         and 'card' in caps.get('android_fill_modes', []))
                and not (args.command == 'fill-card' and type(caps.get('native_field_protocol')) is int
                         and caps['native_field_protocol'] == 1 and caps.get('native_field_supported') is True)):
            # Windows only: refuse before dispatch what this broker cannot deliver.
            print(json.dumps(dict(ok=False, error=CARD_BROWSER_REFUSAL)))
            return 1
        payload = dict(action=args.command, card_protocol=1)
        if args.command in {'create-card', 'update-card'}:
            payload['metadata'] = dict(title=args.title, group=args.group)
            if args.command == 'update-card':
                payload['handle'] = args.handle
            page_lifetime.add_request(args, payload)
        elif args.command == 'edit-card':
            payload.update(card_edit_protocol=CARD_EDIT_PROTOCOL, handle=args.handle,
                           metadata=dict(title=args.title, group=args.group), name=args.name)
        elif args.command == 'search-cards':
            payload['query'] = args.query
        elif args.command == 'pin-card-target':
            payload.update({k: getattr(args, k) for k in ('page_id', 'frame_id', 'top_url', 'selector', 'field')})
            if args.frame_url:
                payload['frame_url'] = args.frame_url
            if args.route is not None:
                payload['route'] = args.route
            if args.field_purpose is not None:
                payload['field_purpose'] = args.field_purpose
            if args.allow_autocomplete_off:
                payload['allow_autocomplete_off'] = True
            slot, refusal = browser_slots.request_field(args, caps, args.resolved_route)
            if refusal is not None:
                print(json.dumps(dict(ok=False, error=refusal)))
                return 1
            payload.update(slot)
            if args.processor is not None:
                if (type(caps.get('card_processor_frames_protocol')) is not int
                        or caps['card_processor_frames_protocol'] != card_processor.PROTOCOL
                        or not isinstance(caps.get('card_processors'), list)
                        or args.processor not in caps.get('card_processors', [])):
                    print(json.dumps(dict(ok=False, error='broker lacks requested card processor frame protocol; pin request not sent')))
                    return 1
                if args.processor == 'stripe' and caps.get('stripe_card_element') is not True:
                    # An older broker refuses a Card Element pin only with a
                    # generic error. Without the frame URL (optional on the
                    # extension route) the CLI cannot tell the two frames apart.
                    if not args.frame_url:
                        print(json.dumps(dict(ok=False, error=(
                            'broker lacks Stripe Card Element support; give the exact Stripe frame URL with '
                            '--frame-url or --frame-url-file so akdbx can check it; pin request not sent'))))
                        return 1
                    if card_processor.stripe_element(args.frame_url) == 'card-element':
                        print(json.dumps(dict(ok=False, error='broker lacks Stripe Card Element support; pin request not sent')))
                        return 1
                payload.update(processor=args.processor, processor_protocol=card_processor.PROTOCOL)
        else:
            payload.update(handle=args.handle, target=args.target, field=args.field, start_deadline=time.monotonic() + 4)
            if args.format is not None:
                payload['format'] = args.format
        response = request(payload, **(fill_reply(caps) if args.command == 'fill-card' else {}))
        if not valid_receipt(args.command, response, args):
            raise ValueError
    except Exception:
        print('Card operation outcome unconfirmed; response withheld. Do not retry a fill automatically.', file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2))
    return 0 if response['ok'] else 1
