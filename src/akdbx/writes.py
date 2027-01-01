"""Private password writes and explicit metadata-only passwordless identities."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
import string
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import monotonic, sleep
from types import SimpleNamespace
from urllib.parse import quote, urlsplit

import idna

from .persistence import SaveError
from .versions import active_entries, entry_signature, is_archive_group
from .totp import TotpError, configured as totp_configured, https_origin, parse_setup

MAX_WRITES = 64
BLANK_ENTRY_PROTOCOL = 1
ENTRY_METADATA_FIELDS = ('title', 'username', 'url', 'group')
# Private identity and card save pages: an optional lifetime in whole minutes
# (``valid_minutes``). The page stays single use and revision bound.
PAGE_LIFETIME_PROTOCOL = 1
PAGE_MINUTES_DEFAULT = 5
PAGE_MINUTES_MAX = 30
# A person types a whole login on this page, often on a phone: it stays open longer.
BLANK_ENTRY_MINUTES_DEFAULT = 15
SSO_AUTH_METHODS = ('google', 'github', 'apple')
# Notes text create-sso-entry writes; edit-entry --auth-method rewrites it only while it is unchanged.
SSO_LABELS = {'google': 'Google SSO', 'github': 'GitHub SSO', 'apple': 'Apple SSO'}
SSO_MARKER = 'akdbx.passwordless-sso'
# passkey (0.96.0): the site's only sign-in is a WebAuthn passkey that pin-passkey registers into this entry.
PASSWORDLESS_AUTH_METHODS = ('email_code', 'passkey')
PASSWORDLESS_LABELS = {'email_code': 'Email code', 'passkey': 'Passkey'}
PASSWORDLESS_MARKER = 'akdbx.passwordless'
AUTH_METHOD = 'akdbx.auth-method'


class WriteError(ValueError):
    """Only fixed, non-secret messages may cross RPC."""


class WriteConflict(WriteError):
    """The destination of a generated password is not the one it was staged on."""


def _entry_write_clock(entry, wall_clock, *, latest=None):
    """Refuse known future versions without waiting; reuse history during a save wait."""
    try:
        if latest is None:
            latest = max([entry.mtime, *(version.mtime for version in entry.history)]).replace(microsecond=0)
    except (ValueError, TypeError, OverflowError):
        raise WriteError('entry timestamps could not be verified; entry not saved') from None
    try:
        timestamp = wall_clock()
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)):
            raise ValueError
        now = datetime.fromtimestamp(timestamp, timezone.utc).replace(microsecond=0)
        future = latest > now
    except (ValueError, TypeError, OverflowError):
        raise WriteError('invalid write clock; entry not saved') from None
    if future:
        raise WriteError('entry or history is future-dated; synchronize the clock before updating the entry')
    return latest, now


def _entry_changed_at(entry, wall_clock, *, latest=None):
    """Use a real, strictly newer KDBX second without inventing future dates."""
    latest, now = _entry_write_clock(entry, wall_clock, latest=latest)
    deadline = monotonic() + 1.25
    while latest == now:
        # Ordinary same-second saves can wait for a real clock boundary. A
        # frozen/backward clock must refuse instead of creating a merge tie or
        # letting remote edits lose to an artificially future-dated version.
        if monotonic() >= deadline:
            raise WriteError('clock did not advance beyond the entry timestamp; retry the update later')
        sleep(0.05)
        _, now = _entry_write_clock(entry, wall_clock, latest=latest)
    return now


def _generated_origin(url):
    try:
        return https_origin(url)
    except TotpError:
        raise WriteError('generated resets require a verified ASCII HTTPS site URL without credentials') from None


GENERATED_MODES = ('password', 'confirmation')
GENERATED_SINGLE_MODES = ('password',)


def generated_capabilities():
    """Generated writes may be staged for a form with one new-password field.

    generated_additional_urls: a generated fill accepts the selected entry's
    exact KP2A_URL* origins as well as its main URL origin (0.31.2+).
    generated_as_new_entry: a generated password outlives the save of another
    entry, and commit-password saves it as a new entry after a conflict (0.106.0+).
    """
    return dict(generated_entry_protocol=1, generated_single_field=True, generated_additional_urls=True,
                generated_as_new_entry=True)


GENERATED_CONFLICT = ('the entry or its group changed after the password was generated, or the same account was added; '
                      'nothing was saved. The filled password is kept for a few minutes: save it as a new entry in '
                      'the same group with commit-password --site-accepted --as-new-entry')
AS_NEW_ENTRY_NOTE = ('This password was already set on the site, but the entry of this account had changed before it '
                     'could be saved there. Check which entry signs in, then delete the other one.')


def _generated_basis(vault, uuid, values):
    """What a generated password is staged on: the group's UUID and, for an existing entry, a digest of it.

    Raises when the destination cannot take the password. The digest covers every field
    and time of the entry except its last access and use count. It is None for an entry
    that has no canonical form, so a caller cannot tell whether that entry changed.
    """
    if uuid is None:
        if duplicate(vault, values):
            raise WriteError('duplicate site/account; select an existing entry')
        return group_for(vault, values['group']).uuid, b''
    same = [entry for entry in active_entries(vault) if metadata(entry) == values]
    if len(same) != 1 or same[0].uuid != uuid:
        raise WriteError('entry changed; search again')
    try:
        digest = hashlib.sha256(entry_signature(same[0])).digest()
    except Exception:
        digest = None
    return same[0].group.uuid, digest


def _check_basis(vault, op):
    """Refuse a generated write whose entry or group is not exactly the staged one."""
    try:
        unchanged = _generated_basis(vault, op.uuid, op.values) == op.basis
    except WriteError:
        unchanged = False
    if not unchanged:
        raise WriteConflict(GENERATED_CONFLICT)


def _free_title(vault, title):
    """The title for a password saved beside its changed entry; it differs from every other title."""
    taken = {(entry.title or '').casefold() for entry in active_entries(vault)}
    number = 1
    while True:
        candidate = f'{title} (new password{"" if number == 1 else f" {number}"})'
        if candidate.casefold() not in taken:
            return candidate
        number += 1


SSO_AUTH_METHOD_EDIT_PROTOCOL = 1


def sso_capabilities():
    """sso_auth_method_edit_protocol: edit-entry --auth-method moves an SSO entry to another SSO method (0.61.9+)."""
    return dict(sso_identity_supported=True, sso_identity_protocol=1,
                sso_auth_methods=list(SSO_AUTH_METHODS), sso_auth_method_edit_protocol=SSO_AUTH_METHOD_EDIT_PROTOCOL)


def _choices(methods):
    return ', '.join(methods[:-1]) + ' or ' + methods[-1] if len(methods) > 1 else methods[0]


def sso_note(method):
    return f'Sign-in method: {SSO_LABELS[method]}. No separate site password.'


SECRET_SAVE_PROTOCOL = 1
SECRET_SAVE_FIELD = 'password'


def secret_save_capabilities():
    """Operator secrets piped to the CLI are saved to the protected Password field."""
    return dict(secret_save_protocol=SECRET_SAVE_PROTOCOL, secret_save_field=SECRET_SAVE_FIELD)


def passwordless_capabilities():
    return dict(passwordless_identity_supported=True, passwordless_identity_protocol=1,
                passwordless_auth_methods=list(PASSWORDLESS_AUTH_METHODS))


def passwordless_identity(entry):
    """Read only our non-secret markers; fail closed on incomplete markers."""
    getter = getattr(entry, 'get_custom_property', None)
    if getter is None:
        return None
    markers = (SSO_MARKER, PASSWORDLESS_MARKER, AUTH_METHOD)
    method = getter(AUTH_METHOD)
    if all(getter(key) is None for key in markers):
        # PyKeePass returns None for both absent and empty Value elements.
        # An empty/corrupt marker must not re-enable password delivery.
        element = getattr(entry, '_element', None)
        if element is None or all(element.find('./String[Key="' + key + '"]') is None
                                  for key in markers):
            return None
    return dict(passwordless=True, auth_method=method if method in SSO_AUTH_METHODS + PASSWORDLESS_AUTH_METHODS else 'unknown')


def _sso_method(entry):
    """The SSO method of an entry that create-sso-entry saved, else None (also for email-code entries)."""
    getter = getattr(entry, 'get_custom_property', None)
    if getter is None or getter(SSO_MARKER) != 'v1' or getter(PASSWORDLESS_MARKER) is not None:
        return None
    method = getter(AUTH_METHOD)
    return method if method in SSO_AUTH_METHODS else None


ADDITIONAL_URLS_PROTOCOL = 1
ADDITIONAL_URLS_POLICY = 'kp2a-exact-origin-v1'
ADDITIONAL_URL_KEY = re.compile(r'KP2A_URL(?:_[1-9][0-9]{0,3})?')
MAX_ADDITIONAL_URLS = 32


def additional_urls_capabilities():
    return dict(additional_urls_protocol=ADDITIONAL_URLS_PROTOCOL, additional_urls_policy=ADDITIONAL_URLS_POLICY)


# Cross-site additional URLs (0.62.0). An agent stages one exact HTTPS origin
# on another site; only the user's approval on a private page writes it. The
# agent holds the page link, so the approval needs the master password: a click
# alone could come from the agent.
CROSS_SITE_URL_PROTOCOL = 1
CROSS_SITE_URL_APPROVAL = 'private-page-master-password-v1'
CROSS_SITE_DECLINED = 'declined on the approval page'
# Every private page that widens trust: approve with the master password, or decline.
APPROVAL_KINDS = ('url', 'processor', 'app')


def cross_site_url_capabilities():
    return dict(cross_site_url_protocol=CROSS_SITE_URL_PROTOCOL, cross_site_url_approval=CROSS_SITE_URL_APPROVAL)


# Android app approvals (0.64.0). The user approves on a private page, with the
# master password, that one Android app (package and exact signing
# certificate) may receive one login, for sign-in pages shown in that app's
# web view. The approval follows Keepass2Android's convention for app
# bindings, an ``androidapp://PACKAGE`` additional URL (KP2A_URL*), plus
# akdbx's record of the app's signing certificate, which that convention lacks.
# A fill needs both, so deleting either line in KeePassXC withdraws it.
ANDROID_APP_SCHEME = 'androidapp://'
ANDROID_APP_SIGNER = 'akdbx.android-app-signer.'
ANDROID_PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')
ANDROID_SIGNER = re.compile(r'[0-9A-F]{64}')
APP_APPROVAL_PROTOCOL = 1
# A signed submission stays readable (write-status) this long after the approval.
SUBMISSION_KEEP = 30 * 60


def android_package(value):
    return isinstance(value, str) and len(value) <= 255 and ANDROID_PACKAGE.fullmatch(value) is not None


def allowed_apps(entry):
    """(package, signer) pairs approved for this login: an androidapp:// URL and akdbx's signer record."""
    apps = set()
    getter = getattr(entry, 'get_custom_property', None)
    if getter is None:
        return apps
    for _, value in _additional_fields(entry)[:MAX_ADDITIONAL_URLS]:
        package = value[len(ANDROID_APP_SCHEME):] if value.startswith(ANDROID_APP_SCHEME) else None
        if package is not None and android_package(package):
            signer = getter(ANDROID_APP_SIGNER + package)
            if isinstance(signer, str) and ANDROID_SIGNER.fullmatch(signer):
                apps.add((package, signer))
    return apps


def app_approval_capabilities():
    return dict(android_app_approval_protocol=APP_APPROVAL_PROTOCOL,
                android_app_approval='private-page-master-password-v1')


ENTRY_ORGANIZE_PROTOCOL = 1
# akdbx's own trust records (processor_list.is_trust_entry) widen what may receive a
# secret, so an agent can never move, restore or edit them.
TRUST_ENTRY_REFUSAL = ("this is akdbx's approved-processor list or submission key: only the private approval "
                       'page or KeePassXC changes it')
ORGANIZE_ACTIONS = ('move-entry', 'delete-entry')


def entry_organize_capabilities():
    """move-entry: into an existing group; delete-entry: into the vault's existing recycle bin only."""
    return dict(entry_organize_protocol=ENTRY_ORGANIZE_PROTOCOL)


ENTRY_EDIT_PROTOCOL = 1
GROUP_CREATE_PROTOCOL = 1
MAX_TITLE_BYTES = 256


def entry_edit_capabilities():
    """edit-entry: title, username or same-site main URL. create-group: one empty group."""
    return dict(entry_edit_protocol=ENTRY_EDIT_PROTOCOL, group_create_protocol=GROUP_CREATE_PROTOCOL)


def _recycle_bin(vault):
    """The vault's configured recycle bin group and whether recycling is on."""
    try:
        enabled = vault._xpath('/KeePassFile/Meta/RecycleBinEnabled', first=True)
        enabled = enabled is not None and (enabled.text or '').strip().casefold() == 'true'
        group = vault.recyclebin_group
    except Exception:
        return None, False
    if group is None or group.is_root_group:
        return None, False
    return group, enabled


def _inside(entry, group):
    ancestor = getattr(entry, 'group', None)
    while ancestor is not None:
        if ancestor.uuid == group.uuid:
            return True
        ancestor = getattr(ancestor, 'parentgroup', None)
    return False


def _recycle_destination(group, recycle_bin):
    return recycle_bin is not None and (group.uuid == recycle_bin.uuid or _inside(group, recycle_bin))


def _location_changed(entry):
    try:
        value = entry._get_times_property('LocationChanged')
    except Exception:
        value = None
    return None if value is None else value.replace(microsecond=0)


def _set_location(entry, group, changed_at):
    """Record a move as KeePassXC does: new LocationChanged and, on KDBX 4.1, the previous parent."""
    from lxml import etree
    times = entry._element.find('Times')
    if times is None:
        times = etree.SubElement(entry._element, 'Times')
    node = times.find('LocationChanged')
    if node is None:
        node = etree.SubElement(times, 'LocationChanged')
    node.text = entry._kp._encode_time(changed_at)
    if tuple(entry._kp.version) >= (4, 1):
        node = entry._element.find('PreviousParentGroup')
        if node is None:
            node = etree.SubElement(entry._element, 'PreviousParentGroup')
        node.text = base64.b64encode(group.uuid.bytes).decode('ascii')


def _serialize_origin(origin):
    _, host, port = origin
    return 'https://' + (f'[{host}]' if ':' in host else host) + ('' if port == 443 else f':{port}')


def _additional_fields(entry):
    """Return [(key, value)] of KeePassXC/KP2A additional URL strings, in key order."""
    element = getattr(entry, '_element', None)
    if element is None:
        return []
    fields = []
    for string_element in element.findall('./String'):
        key = string_element.findtext('Key')
        if isinstance(key, str) and ADDITIONAL_URL_KEY.fullmatch(key):
            fields.append((key, string_element.findtext('Value') or ''))
    fields.sort(key=lambda item: -1 if item[0] == 'KP2A_URL' else int(item[0][9:]))
    return fields


def _optional_origin(url):
    try:
        origin = https_origin(url)
    except Exception:
        return None
    # KeePassXC-Browser reads '*' as a wildcard; never treat it as a literal host.
    return None if '*' in origin[1] else origin


def additional_origins(entry):
    """Exact HTTPS origins from KP2A_URL* fields; invalid, http or wildcard values grant nothing."""
    origins = []
    for _, value in _additional_fields(entry)[:MAX_ADDITIONAL_URLS]:
        origin = _optional_origin(value)
        if origin is not None and origin not in origins:
            origins.append(origin)
    return origins


def additional_urls(entry):
    """Non-secret search metadata: canonical additional origins."""
    return [_serialize_origin(origin) for origin in additional_origins(entry)]


def allowed_origins(entry):
    """The exact HTTPS origins a credential may be delivered to: main URL plus KP2A_URL*."""
    main = _optional_origin(getattr(entry, 'url', None) or '')
    return {*([main] if main is not None else []), *additional_origins(entry)}


def _additional_origin_input(value):
    """Accept only an exact HTTPS origin, optionally with one trailing '/'."""
    from .password_frames import canonical_origin
    if not isinstance(value, str) or not 0 < len(value) <= 512:
        raise WriteError('additional URL must be an exact HTTPS origin such as https://login.example.com/')
    try:
        serialized = canonical_origin(value[:-1] if value.endswith('/') else value)
        if '*' in serialized:
            raise ValueError
    except Exception:
        raise WriteError('additional URL must be an exact HTTPS origin such as https://login.example.com/') from None
    return serialized, https_origin(serialized)


def _same_owner_host(main, new):
    """Agent-added origins stay on the saved URL's site (same registrable domain).

    The registrable domain comes from the vendored Public Suffix List,
    including private suffixes such as github.io, so another user's subdomain
    is never the same site. A saved host that is itself a public suffix, or an
    IP literal, permits only its own exact host. Other origins must be added
    by the user in KeePassXC.
    """
    from .public_suffix import registrable_domain
    main_host, new_host = main[1], new[1]
    if main_host == new_host:
        return True
    site = registrable_domain(main_host)
    try:
        ipaddress.ip_address(main_host)
        site = None
    except ValueError:
        pass
    return site is not None and registrable_domain(new_host) == site


def _site_host(host):
    """True for a DNS host with a registrable domain: not an IP address, not a public suffix."""
    from .public_suffix import registrable_domain
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    # Browsers read a host whose last label is a number (127.1, 0x7f.1) as IPv4.
    if re.fullmatch(r'(?:0x[0-9a-f]*|[0-9]+)', host.rsplit('.', 1)[-1]):
        return False
    return registrable_domain(host) is not None


def _ip_literal(host):
    """True for a full IPv4 or IPv6 address (not a short form such as 127.1)."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _unique_metadata(vault, values):
    """The approval page names the entry by its four fields; they must pick one entry."""
    if sum(metadata(e) == values for e in active_entries(vault)) != 1:
        raise WriteError('another entry has the same title, username, URL and group; '
                         'make them different before a cross-site request')


def _check_url_change(selected, origin, *, adding, cross_site=False):
    """The additional URL rules for one entry; return the keys that hold the origin."""
    main = _optional_origin(selected.url or '')
    if main is None:
        if adding and cross_site and not (selected.url or '').strip():
            # An entry saved without a site: the user's approval sets its first one. That may be
            # an address (a router, a firewall page), as the new-entry page also accepts.
            if not (_site_host(origin[1]) or _ip_literal(origin[1])):
                raise WriteError('the site must be an IP address or a DNS host on a registrable domain, '
                                 'not a public suffix')
            return []
        raise WriteError('entry needs an HTTPS site URL before additional URLs can be changed')
    present = [key for key, value in _additional_fields(selected) if _optional_origin(value) == origin]
    if adding:
        if origin == main or present:
            raise WriteError('duplicate URL; origin already allowed for this entry')
        same_site = _same_owner_host(main, origin)
        if cross_site and same_site:
            raise WriteError('origin is on the same site as the saved URL; use add-url without --cross-site')
        if not cross_site and not same_site:
            raise WriteError('additional URL must be on the same site as the saved URL; '
                             'for another site use add-url --cross-site, which asks the user to approve')
        if cross_site and not _site_host(origin[1]):
            raise WriteError('cross-site URL must have a DNS host on a registrable domain, '
                             'not an IP address or a public suffix')
        if len(_additional_fields(selected)) >= MAX_ADDITIONAL_URLS:
            raise WriteError('too many additional URLs on this entry')
    elif not present:
        raise WriteError('additional URL not found on this entry')
    return present


def validate_identity_metadata(values, kind):
    try:
        if not isinstance(values, dict) or any(
            not isinstance(value, str) or any(unicodedata.category(c).startswith('C') for c in value)
            for value in values.values()
        ):
            raise ValueError
        validate_metadata(values)
        if values['username'] != values['username'].strip() or any(c.isspace() for c in values['username']):
            raise ValueError
        url = values['url']
        if not url.isascii() or any(c.isspace() for c in url) or '\\' in url:
            raise ValueError
        parsed = urlsplit(url)
        if parsed.scheme != 'https' or '?' in url or '#' in url or re.search(r'%(?![0-9a-fA-F]{2})', url):
            raise ValueError
        host = parsed.hostname
        authority = '[' + host + ']' if ':' in host else host
        if not re.fullmatch(re.escape(authority) + r'(?::[0-9]+)?', parsed.netloc.lower()):
            raise ValueError
        if ':' in host:
            ipaddress.IPv6Address(host)
            if '%' in host:
                raise ValueError
        elif host.rsplit('.', 1)[-1].isdigit() or re.fullmatch(r'0x[0-9a-f]+', host.rsplit('.', 1)[-1]):
            # URL parsers disagree on abbreviated/hex/octal IPv4 spellings.
            # Accept only the unambiguous dotted decimal form for new records.
            ipaddress.IPv4Address(host)
        elif len(host) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
            raise ValueError
    except (ValueError, TypeError, UnicodeError):
        raise WriteError(f'invalid {kind} metadata; require title, account, existing group and an ASCII HTTPS site URL without query or fragment') from None


def metadata(entry):
    return dict(title=entry.title or '', username=entry.username or '', url=entry.url or '', group='/'.join(entry.path[:-1]))


def _site_label(label):
    """Check joiners in Unicode and A-label forms without excluding emoji or underscores."""
    try:
        contextual = label[4:].encode('ascii').decode('punycode') if label.startswith('xn--') else label
        valid = all(c not in '\u200c\u200d' or idna.valid_contextj(contextual, i)
                    for i, c in enumerate(contextual))
    except ValueError:
        raise WriteError('invalid site URL') from None
    if not valid:
        raise WriteError('invalid site URL')
    return label.encode('ascii') if label.isascii() else b'xn--' + label.encode('punycode')


def site_origin(url):
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {'http', 'https'} or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.port == 0
    ):
        raise WriteError('invalid site URL')
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
    host = parsed.hostname
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        # Keep IDNA2008 deviations distinct while preserving accepted ASCII
        # labels (including local underscores) and Unicode compatibility maps.
        mapped = idna.uts46_remap(host, std3_rules=False, transitional=False)
        labels = [_site_label(label) for label in mapped.split('.')]
        checked = labels[:-1] if labels[-1] == b'' else labels
        if not checked or any(not label or len(label) > 63 for label in checked):
            raise WriteError('invalid site URL')
        host = b'.'.join(labels).decode('ascii').lower()
    return parsed.scheme, host, port


NON_WEB_SCHEMES = frozenset('about blob chrome data file ftp javascript magnet mailto sftp sms ssh tel vbscript'.split())
URL_SAFE = string.punctuation.replace('\\', '')


def normalize_site_url(text):
    """The saved site URL for what a person typed on the new-entry page.

    ``x.com``, ``www.x.com/login``, ``https://X.com`` and ``http://x.com`` all
    become an exact ``https://`` URL (fills need HTTPS) with a lower-case host
    and a path; the path, query and fragment stay as typed. The result is ASCII, the spelling that a fill accepts: a
    host such as ``bücher.de`` becomes punycode. Empty stays empty (the site
    URL is optional there). Anything that is not a plain web address still
    refuses: ``javascript:``, a user name or password in the address, a number
    that browsers read as an IP address but that is not a full dotted address
    (``127.1``).
    """
    value = text.strip()
    if not value:
        return ''
    if not re.match(r'[a-z][a-z0-9+.-]*://', value, re.IGNORECASE):  # not '://' inside a query
        # ``javascript:1`` would otherwise read as the host "javascript" with port 1.
        if value.partition(':')[0].lower() in NON_WEB_SCHEMES and ':' in value:
            raise WriteError('invalid site URL')
        value = 'https:' + value if value.startswith('//') else 'https://' + value
    try:
        parts = urlsplit(value)
        scheme, host = parts.scheme.lower(), parts.hostname
        port = parts.port
    except ValueError:
        raise WriteError('invalid site URL') from None
    if scheme not in {'http', 'https'} or not host or parts.username is not None or parts.password is not None:
        raise WriteError('invalid site URL')
    if scheme == 'http' and port == 80:
        port = None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if '%' in host:  # a browser decodes it into another spelling
            raise WriteError('invalid site URL') from None
        if not host.isascii():
            try:
                host = site_origin('https://' + host)[1]
            except ValueError:
                raise WriteError('invalid site URL') from None
        # Browsers read a host whose last label is a number (127.1, 0x7f.1) as an IPv4 address, but the
        # saved text would not match it: only a name or a full dotted address is a site.
        if re.fullmatch(r'(?:0x[0-9a-f]*|[0-9]+)', host.rsplit('.', 1)[-1]):
            raise WriteError('invalid site URL') from None
    authority = '[' + host + ']' if ':' in host else host
    # Percent-encode anything outside ASCII, as a browser does; existing escapes stay.
    # Cut from the typed text: the split parts would lose an empty '?' or '#'.
    rest = value[value.index('://') + 3 + len(parts.netloc):]
    if not rest.startswith('/'):
        rest = '/' + rest
    return f'https://{authority}{"" if port is None else ":" + str(port)}{quote(rest, safe=URL_SAFE)}'


def validate_metadata(values, *, optional_url=False):
    from lxml import etree
    try:
        if set(values) != set(ENTRY_METADATA_FIELDS) or any(
            not isinstance(v, str) or len(v.encode('utf-8')) > 4096
            or any(ord(c) < 32 or ord(c) == 127 for c in v)
            for v in values.values()
        ):
            raise ValueError
        if any(unicodedata.category(c) == 'Cc' for c in values['username']):
            raise ValueError
        for value in values.values():
            etree.Element('Value').text = value
    except (ValueError, TypeError):
        raise WriteError('invalid destination metadata') from None
    if not values['title'].strip() or not values['username'].strip():
        raise WriteError('title and account are required' if optional_url else 'title, account and a site URL are required')
    if optional_url and not values['url']:
        return
    site_origin(values['url'])


def _group_path(group):
    """Slash-joined path of a writable group, or None for archive/unnamed paths."""
    parts = []
    ancestor = group
    while ancestor is not None:
        if is_archive_group(ancestor):
            return None
        if not ancestor.is_root_group:
            name = ancestor.name
            # The dependency's path drops unnamed ancestors. Do not let a
            # child of an unnamed group alias a different named path.
            if not isinstance(name, str) or not name:
                return None
            parts.append(name)
        ancestor = getattr(ancestor, 'parentgroup', None)
    return '/'.join(reversed(parts))


def group_for(vault, path, *, exclude_recycle_bin=False):
    groups = [group for group in vault.groups if _group_path(group) == path]
    if len(groups) != 1:
        raise WriteError('destination group is missing or ambiguous')
    group = groups[0]
    if exclude_recycle_bin and _recycle_destination(group, _recycle_bin(vault)[0]):
        raise WriteError('choose a destination outside the recycle bin')
    return group


def group_by_uuid(vault, uuid):
    """The group with this uuid, if it is still a writable group outside the recycle bin."""
    groups = vault.find_groups(uuid=uuid)
    if len(groups) != 1 or _group_path(groups[0]) is None or _recycle_destination(groups[0], _recycle_bin(vault)[0]):
        raise WriteError('destination group is missing or in the recycle bin')
    return groups[0]


def group_paths(vault, *, exclude_recycle_bin=False):
    """Existing groups that group_for resolves, in vault order. '' is the top level."""
    paths = [(_group_path(group), group) for group in vault.groups]
    counts = Counter(path for path, _ in paths)
    recycle_bin = _recycle_bin(vault)[0] if exclude_recycle_bin else None
    return [path for path, group in paths
            if path is not None and counts[path] == 1 and not _recycle_destination(group, recycle_bin)]


def duplicate(vault, values):
    # Conservative: same account on an origin anywhere in the vault is a
    # duplicate even if title, URL path or group differs.
    for entry in active_entries(vault):
        if (entry.username or '').casefold() != values['username'].casefold():
            continue
        if not values['url']:
            # No site to compare: the same account under the same title, also without a site.
            if not (entry.url or '') and (entry.title or '').casefold() == values['title'].casefold():
                return True
            continue
        try:
            if site_origin(entry.url or '') == site_origin(values['url']):
                return True
        except (ValueError, TypeError):
            # An unusable URL cannot be an origin match. Exact valid metadata
            # is still required for selecting that entry for an update.
            continue
    return False


def _append_entry(vault, group, values, password, *, notes=None):
    """Append broker-validated metadata without the dependency's label/XPath preflight."""
    from pykeepass.entry import Entry
    entry = Entry(title=values['title'], username=values['username'], password=password,
                  url=values['url'], notes=notes, kp=vault)
    group.append(entry)
    return entry


@dataclass
class Write:
    token: str
    expires: float
    revision: int
    values: dict
    uuid: object = None
    state: str = 'pending'
    error: str | None = None
    password: str | None = field(default=None, repr=False)
    filled: set = field(default_factory=set)
    fill_refs: dict = field(default_factory=dict, repr=False)
    kind: str = 'password'
    replace: bool = False
    import_candidates: tuple = field(default=(), repr=False)
    import_nonce: str | None = field(default=None, repr=False)
    import_source: str = ''
    # Identity saves: the fields the private page shows and accepts.
    fields: tuple = ()
    # Generated writes: set once at staging for a form with one new-password
    # field and no confirmation field. It never changes afterwards.
    single_field: bool = False
    # Generated writes: the group's UUID and the entry's digest at staging. A
    # write that has it is checked against them before each fill and at the
    # commit, so the save of another entry does not end it.
    basis: tuple | None = field(default=None, repr=False)
    # A commit found a changed destination: only then may it save a new entry.
    conflict: bool = False
    # Identity and card save pages: the wall-clock expiry the page shows.
    expires_at: float | None = None
    # False for a generated password: it has no page, and the agent commits
    # it. Only page writes take write-result subscriptions.
    private_page: bool = True
    # Cross-site URL approvals: the staged origin ('https://host[:port]/') and
    # the unlock link generation at staging (a block or a new link ends the page).
    url: str | None = None
    link_generation: int = 0
    # Android app approvals: the app the page names (package, signer, label).
    app: dict | None = None
    # Card processor pages: the signed submission record (public data) and why signing failed.
    submission: dict | None = None
    submission_error: str | None = None

    @property
    def needs_destination(self):
        """A blank password entry receives its metadata only from the private form."""
        return self.kind == 'password' and self.uuid is None and not self.values


def page_lifetime_capabilities():
    return dict(save_page_lifetime_protocol=PAGE_LIFETIME_PROTOCOL, save_page_max_minutes=PAGE_MINUTES_MAX)


def page_lifetime(request, lock_timeout, default_minutes=PAGE_MINUTES_DEFAULT):
    """Seconds that a prepared identity or card save page stays valid.

    ``valid_minutes`` is optional: a whole number from 1 to PAGE_MINUTES_MAX.
    Without it the page stays valid for ``default_minutes`` (PAGE_MINUTES_DEFAULT,
    BLANK_ENTRY_MINUTES_DEFAULT for the new-entry page). A page
    stops when the vault locks, and opening it is not vault activity, so the
    lifetime never exceeds the idle lock timeout: a longer ``valid_minutes``
    refuses, and the default is cut to the timeout. The reported expiry is
    then the latest time the page can work.
    """
    if 'valid_minutes' not in request:
        return min(default_minutes * 60, lock_timeout)
    minutes = request['valid_minutes']
    if type(minutes) is not int or not 1 <= minutes <= PAGE_MINUTES_MAX:
        raise WriteError('valid_minutes must be a whole number from 1 to %d' % PAGE_MINUTES_MAX)
    if minutes * 60 > lock_timeout:
        raise WriteError('valid_minutes is longer than the vault lock timeout')
    return minutes * 60


def expiry_text(timestamp):
    """An ISO 8601 UTC time to the second, for example 2026-11-26T12:30:00Z."""
    return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def prepared_page(broker, kind, request, values, **extra):
    """Stage a pending identity or card save page and return its receipt."""
    lifetime = page_lifetime(request, broker.session.timeout)
    writes = broker.writes
    writes._prune()
    if len(writes.operations) >= MAX_WRITES:
        raise WriteError('too many pending writes')
    handle = secrets.token_hex(32)
    op = Write(secrets.token_urlsafe(32), broker.clock() + lifetime, writes.revision, dict(values), kind=kind,
               expires_at=broker.wall_clock() + lifetime, **extra)
    writes.operations[handle] = op
    return dict(ok=True, state='pending', write_handle=handle,
                private_url=writes.public_base.rstrip('/') + '/' + kind + '?token=' + op.token,
                expires_in=lifetime, expires_at=expiry_text(op.expires_at))


class WriteManager:
    # All methods run under the broker's vault lock.
    def __init__(self, broker):
        self.broker = broker
        self.operations = {}
        self.revision = 0
        self.public_base = None

    def available(self, *, refresh_inputs=False):
        """Refresh changed key contents for discovery, keeping delivery checks metadata-only."""
        store = getattr(self.broker.vault, '_akdbx_store', None)
        if not (self.public_base and store and not store.recovery_required):
            return False
        try:
            return bool(store.check_write_inputs() if refresh_inputs else store.writable_path)
        except (OSError, SaveError):
            return False

    def _require_available(self):
        store = getattr(self.broker.vault, '_akdbx_store', None)
        try:
            ready = bool(self.public_base and store and not store.recovery_required
                         and store.check_write_inputs())
        except (OSError, SaveError):
            ready = False
        if not ready:
            raise WriteError('private writes unavailable; check activation, vault/key changes and path safety')

    def _publish(self, handle, op, state):
        """Wake the subscriptions that wait for this write's page result."""
        if op.kind == 'card':
            self.broker.card_save_notifications.publish_save(handle, state)
        if op.private_page:
            self.broker.write_notifications.publish_save(handle, state)

    def notify_result(self, op):
        """Publish a finished write's result: saved, failed or cancelled."""
        if op.state != 'pending':
            for handle, candidate in self.operations.items():
                if candidate is op:
                    self._publish(handle, op, op.state)
                    break

    def entry_saved(self, current=None):
        """Start a new revision after this broker saved an entry.

        The private pages of the other pending writes end. A generated password
        may already be set on its site, so it stays: its commit checks again
        that its own entry and group are the staged ones.
        """
        self.invalidate_revision(current, keep_generated=True)

    def invalidate_revision(self, current=None, *, keep_generated=False):
        """Start a new revision and end the other pending writes: the vault was locked, merged or replaced."""
        self.revision += 1
        self.broker.extension.clear_selections()
        for other in self.operations.values():
            if other is not current:
                other.import_candidates = ()
                other.import_nonce = None
            if keep_generated and other.state == 'pending' and other.basis is not None:
                other.revision = self.revision
                continue
            # Every other pending write is now stale: a page token needs the
            # current revision. Fail them at once, so a waiting page
            # subscription gets its result now.
            if other is not current and other.state == 'pending':
                other.state = 'failed'
                other.error = 'stale write; search and start again'
                other.password = None
                other.fill_refs.clear()
                self.notify_result(other)
        with self.broker._state_lock:
            self.broker._handles.clear()

    def keep_receipts(self):
        """Keep only the fields needed by write-status after the session locks."""
        for op in self.operations.values():
            op.token = secrets.token_urlsafe(32)
            op.values = ({key: op.values[key] for key in ('title', 'group')}
                         if op.kind in {'card', 'identity'} and op.state == 'saved' else {})
            op.uuid = op.password = op.import_nonce = op.basis = None
            op.filled.clear()
            op.fill_refs.clear()
            op.import_candidates = ()
            op.import_source = ''

    def _prune(self):
        now = self.broker.clock()
        for handle, op in list(self.operations.items()):
            if op.expires <= now:
                if op.state == 'pending':
                    self._publish(handle, op, 'expired')
                op.password = None
                op.import_candidates = ()
                op.import_nonce = None
                del self.operations[handle]

    def get(self, handle):
        self._prune()
        return self.operations.get(handle) if isinstance(handle, str) else None

    def issued(self, token, kind):
        """Whether a private page of this kind has this token and its save can still run (page_results, 0.69.0).

        A saved, failed or cancelled save does no more work, so its token keeps no
        new reply (its page still gets the reply it kept). It reads a snapshot
        without the vault lock, which a save holds while it works: a form must not
        wait here. CPython builds the tuple in one step.
        """
        if not isinstance(token, str):
            return False
        given = token.encode('utf-8', 'surrogatepass')
        return any(op.kind == kind and op.state == 'pending' and secrets.compare_digest(op.token.encode(), given)
                   for op in tuple(self.operations.values()))

    def by_token(self, token, kind='password'):
        """Return a pending private operation for the current vault revision."""
        if self.broker.session.closing or self.broker.session.due():
            return None
        self._prune()
        return next((op for op in self.operations.values()
                     if op.revision == self.revision and secrets.compare_digest(op.token, token)
                     and op.state == 'pending' and op.password is None and op.kind == kind), None)

    def create_sso(self, request):
        return self._create_identity(request, SSO_AUTH_METHODS, SSO_MARKER, 'SSO')

    def create_passwordless(self, request):
        return self._create_identity(request, PASSWORDLESS_AUTH_METHODS, PASSWORDLESS_MARKER, 'passwordless')

    def _create_identity(self, request, methods, marker, kind):
        # This explicit action accepts metadata only. It cannot accept a secret
        # or silently reinterpret an ordinary create-entry/password request.
        if set(request) != {'action', 'metadata', 'auth_method'}:
            raise WriteError(f'{kind} creation accepts only destination metadata and auth_method')
        method = request.get('auth_method')
        if not isinstance(method, str) or method not in methods:
            raise WriteError(f'{kind} auth_method must be ' + _choices(methods))
        values = request.get('metadata')
        validate_identity_metadata(values, kind)
        self._require_available()
        vault = self.broker.vault
        group_for(vault, values['group'])
        if duplicate(vault, values):
            raise WriteError('duplicate site/account; select an existing entry')

        def mutate(candidate):
            group = group_for(candidate, values['group'])
            if duplicate(candidate, values):
                raise WriteError('duplicate site/account; select an existing entry')
            entry = _append_entry(candidate, group, values, '',
                                  notes=sso_note(method) if method in SSO_LABELS else
                                  f'Sign-in method: {PASSWORDLESS_LABELS[method]}. No separate site password.')
            entry.set_custom_property(marker, 'v1')
            entry.set_custom_property(AUTH_METHOD, method)

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        self.entry_saved()
        return dict(ok=True, state='saved', metadata=dict(values), auth_method=method, passwordless=True)

    def save_secret(self, request):
        """Save an operator-supplied secret into a new or selected entry's Password field.

        The secret arrives only over the private broker socket. It is never
        returned, logged or placed in an error message: every message below
        is fixed text.
        """
        updating = 'handle' in request
        if (set(request) - {'handle'} != {'action', 'metadata', 'secret', 'secret_save_protocol'}
                or type(request.get('secret_save_protocol')) is not int
                or request['secret_save_protocol'] != SECRET_SAVE_PROTOCOL):
            raise WriteError('secret save accepts only destination metadata, one secret and protocol 1')
        secret = request.get('secret')
        try:
            if not isinstance(secret, str) or not secret or secret.startswith('\ufeff'):
                raise ValueError
            self.broker._validate_credential_text(secret)
            if any(unicodedata.category(c) in {'Zl', 'Zp'} for c in secret):
                raise ValueError
        except Exception:
            raise WriteError('secret must be nonempty UTF-8 text of at most 64 KiB without control characters, line separators or a byte order mark') from None
        values = request.get('metadata')
        if not isinstance(values, dict):
            raise WriteError('invalid destination metadata')
        validate_metadata(values)
        entry = None
        if updating:
            try:
                entry = self.broker._resolve(request.get('handle'))
            except ValueError:
                raise WriteError('unknown or expired handle; search again') from None
            from .cards import is_card
            from .identities import is_identity
            if is_identity(entry):
                raise WriteError('identity record cannot be used for login writes')
            if is_card(entry):
                raise WriteError('card record requires card save')
            if passwordless_identity(entry):
                raise WriteError('passwordless record has no separate password; use its sign-in method')
        self._require_available()
        vault = self.broker.vault
        if entry is not None:
            if (metadata(entry) != values
                    or sum(metadata(e) == values for e in active_entries(vault)) != 1
                    or not any(e.uuid == entry.uuid for e in active_entries(vault))):
                raise WriteError('entry metadata mismatch; search again')
            _entry_write_clock(entry, self.broker.wall_clock)
            uuid = entry.uuid
        else:
            group_for(vault, values['group'])
            if duplicate(vault, values):
                raise WriteError('duplicate site/account; select an existing entry')
            uuid = None

        def selected(candidate):
            if uuid is not None:
                entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            else:
                entries = [e for e in active_entries(candidate) if metadata(e) == values]
            if len(entries) != 1 or metadata(entries[0]) != values:
                raise WriteError('entry changed; search again')
            return entries[0]

        def mutate(candidate):
            if uuid is not None:
                target = selected(candidate)
                if passwordless_identity(target):
                    raise WriteError('passwordless record has no separate password; use its sign-in method')
                changed_at = _entry_changed_at(target, self.broker.wall_clock)
                target.save_history()
                target.password = secret
                target.mtime = changed_at
            else:
                if duplicate(candidate, values):
                    raise WriteError('duplicate site/account; select an existing entry')
                target = _append_entry(candidate, group_for(candidate, values['group']), values, secret)
            target._element.find('./String[Key="Password"]/Value').set('Protected', 'True')

        def verify_saved(candidate):
            target = selected(candidate)
            value = target._element.find('./String[Key="Password"]/Value')
            if target.password != secret or value is None or value.get('Protected') != 'True':
                raise WriteError('secret save verification failed; vault update not confirmed')

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        finally:
            secret = None
        self.entry_saved()
        return dict(ok=True, state='saved', saved='updated' if updating else 'created', metadata=dict(values))

    def change_additional_url(self, request):
        """Metadata-only add/remove of one KP2A_URL* origin; never reads or changes the password."""
        adding = request.get('action') == 'add-url'
        if (set(request) != {'action', 'handle', 'url', 'additional_urls_protocol'}
                or type(request.get('additional_urls_protocol')) is not int
                or request['additional_urls_protocol'] != ADDITIONAL_URLS_PROTOCOL):
            raise WriteError('additional URL changes accept only a fresh handle and one HTTPS origin')
        serialized, origin = _additional_origin_input(request.get('url'))
        entry = self._url_entry(request.get('handle'))
        uuid, values = entry.uuid, metadata(entry)
        _check_url_change(entry, origin, adding=adding)
        _entry_write_clock(entry, self.broker.wall_clock)
        saved = self._save_url_change(uuid, values, origin, serialized, adding=adding)
        self.entry_saved()
        return dict(ok=True, state='saved', metadata=values, additional_urls=additional_urls(saved),
                    changed='added' if adding else 'removed', url=serialized + '/')

    def _url_entry(self, handle):
        """The login entry a URL change selects, checked for a write."""
        try:
            entry = self.broker._resolve(handle)
        except ValueError:
            raise WriteError('unknown or expired handle; search again') from None
        from .cards import is_card
        from .identities import is_identity
        if is_identity(entry):
            raise WriteError('identity record has no site URLs')
        if is_card(entry):
            raise WriteError('card record has no site URLs')
        from .processor_list import is_trust_entry
        if is_trust_entry(entry):
            raise WriteError(TRUST_ENTRY_REFUSAL)
        self._require_available()
        if sum(e.uuid == entry.uuid for e in active_entries(self.broker.vault)) != 1:
            raise WriteError('entry metadata mismatch; search again')
        return entry

    def _save_url_change(self, uuid, values, origin, serialized, *, adding, cross_site=False):
        """Add or remove one origin with the verified encrypted save; return the saved entry."""
        vault = self.broker.vault

        def selected(candidate, expected=values):
            entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            if len(entries) != 1 or metadata(entries[0]) != expected:
                raise WriteError('entry changed; search again')
            return entries[0]

        password = selected(vault).password
        # An approved first site goes into the entry's URL, not into an additional URL.
        first_site = adding and cross_site and not (selected(vault).url or '').strip()
        after = {**values, 'url': serialized + '/'} if first_site else values

        def mutate(candidate):
            target = selected(candidate)
            present = _check_url_change(target, origin, adding=adding, cross_site=cross_site)
            changed_at = _entry_changed_at(target, self.broker.wall_clock)
            target.save_history()
            if first_site:
                if any(e.uuid != uuid and metadata(e) == after for e in active_entries(candidate)):
                    raise WriteError('another entry already has that title, username, URL and group')
                target.url = serialized + '/'
            elif adding:
                used = {key for key, _ in _additional_fields(target)}
                key = next(k for k in ('KP2A_URL', *(f'KP2A_URL_{n}' for n in range(1, MAX_ADDITIONAL_URLS + 1)))
                           if k not in used)
                target.set_custom_property(key, serialized + '/')
            else:
                for key in present:
                    target.delete_custom_property(key)
            target.mtime = changed_at

        def verify_saved(candidate):
            target = selected(candidate, after)
            saved = (_optional_origin(target.url or '') == origin if first_site
                     else (origin in additional_origins(target)) == adding)
            if target.password != password or not saved:
                raise WriteError('additional URL save verification failed; vault update not confirmed')

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        finally:
            password = None
        return selected(self.broker.vault, after)

    def stage_cross_site_url(self, request):
        """Stage one exact HTTPS origin on another site for the user's approval.

        Nothing is written here. The receipt's private page shows the entry and
        the origin; only the user's approval there, with the master password,
        saves it (``approve_cross_site_url``).
        """
        base = {'action', 'handle', 'url', 'cross_site_url_protocol'}
        if (not base <= set(request) <= base | {'valid_minutes'}
                or type(request.get('cross_site_url_protocol')) is not int
                or request['cross_site_url_protocol'] != CROSS_SITE_URL_PROTOCOL):
            raise WriteError('cross-site URL requests accept only a fresh handle, one HTTPS origin and valid_minutes')
        serialized, origin = _additional_origin_input(request.get('url'))
        entry = self._url_entry(request.get('handle'))
        _check_url_change(entry, origin, adding=True, cross_site=True)
        _unique_metadata(self.broker.vault, metadata(entry))
        _entry_write_clock(entry, self.broker.wall_clock)
        link = getattr(self.broker, 'unlock_link', None)
        receipt = prepared_page(self.broker, 'url', request, metadata(entry), uuid=entry.uuid,
                                url=serialized + '/', link_generation=getattr(link, 'generation', 0))
        return dict(receipt, url=serialized + '/', metadata=metadata(entry))

    def approve_cross_site_url(self, op):
        """Save a staged cross-site origin after the user approved it on its page."""
        if op.kind != 'url' or op.state != 'pending' or op.expires <= self.broker.clock():
            return {'ok': False, 'error': 'unknown or expired request; start again'}
        # One approval attempt consumes the page, including a failure.
        op.state = 'failed'
        try:
            if op.revision != self.revision:
                raise WriteError('stale write; search and start again')
            self._require_available()
            serialized = op.url[:-1]
            origin = https_origin(serialized)
            current = [e for e in active_entries(self.broker.vault) if e.uuid == op.uuid]
            if len(current) != 1 or metadata(current[0]) != op.values:
                raise WriteError('entry changed; search again')
            _check_url_change(current[0], origin, adding=True, cross_site=True)
            _unique_metadata(self.broker.vault, op.values)
            self._save_url_change(op.uuid, op.values, origin, serialized, adding=True, cross_site=True)
            self.entry_saved(op)
            op.state = 'saved'
            self.notify_result(op)
            return {'ok': True, 'state': 'saved'}
        except (SaveError, WriteError) as exc:
            op.error = str(exc)
        except Exception:
            op.error = 'save failed; vault update not confirmed'
        self.notify_result(op)
        return {'ok': False, 'error': op.error}

    def decline_cross_site_url(self, op):
        """The user declined: nothing is written, and the page is used up."""
        return self.decline_approval(op)

    def decline_approval(self, op):
        """The user declined an approval page: nothing is written, and the page is used up."""
        if op.kind not in APPROVAL_KINDS or op.state != 'pending':
            return False
        op.state = 'cancelled'
        op.error = CROSS_SITE_DECLINED
        self.notify_result(op)
        return True

    def _link_generation(self):
        link = getattr(self.broker, 'unlock_link', None)
        return getattr(link, 'generation', 0)

    def _require_pages(self):
        if not self.public_base:
            raise WriteError('private pages unavailable; check activation')

    # ----- card processors (the user's vault list and signed submissions) -----

    def stage_processor(self, request):
        """Stage one processor origin for the user's approval; nothing is written here."""
        from . import processor_list
        from .card_processor import PROCESSOR_ORIGINS, approved_covers, https_origin as page_origin, processor_origin
        from .public_suffix import registrable_domain
        base = {'action', 'origin', 'shop', 'card_processor_approval_protocol'}
        if (not base <= set(request) <= base | {'valid_minutes'}
                or type(request.get('card_processor_approval_protocol')) is not int
                or request['card_processor_approval_protocol'] != processor_list.APPROVAL_PROTOCOL):
            raise WriteError('processor approvals accept only one origin, the shop page and valid_minutes')
        origin = processor_origin(request.get('origin'))
        if origin is None:
            raise WriteError('processor must be an exact HTTPS origin on a registrable domain, '
                             'such as https://pay.example.com (no path, no IP address)')
        shop = page_origin(request.get('shop')) if isinstance(request.get('shop'), str) else None
        shop_site = registrable_domain(urlsplit(shop).hostname) if shop else None
        if shop_site is None:
            raise WriteError('shop must be the HTTPS checkout page where the card frame was met')
        if registrable_domain(urlsplit(origin).hostname) == shop_site:
            raise WriteError("processor is on the shop's own site; card frames there need no approval")
        if origin in PROCESSOR_ORIGINS:
            raise WriteError('processor is already on the built-in list; no approval needed')
        self._require_available()
        try:
            approved = processor_list.vault_origins(self.broker.vault)
        except processor_list.ListError as exc:
            raise WriteError(str(exc)) from None
        if origin in approved:
            raise WriteError('processor is already on your approved list')
        if approved_covers(origin, approved):
            raise WriteError("processor's site is already on your approved list; no approval needed")
        receipt = prepared_page(self.broker, 'processor', request,
                                {'origin': origin, 'shop': shop, 'mode': 'approve'},
                                link_generation=self._link_generation())
        return dict(receipt, origin=origin, shop=shop)

    def stage_processor_submission(self, request):
        """Stage a signed submission of one origin to the built-in list; the user approves it."""
        from . import processor_list
        base = {'action', 'origin', 'remove', 'card_processor_submission_protocol'}
        if (not base <= set(request) <= base | {'valid_minutes'}
                or type(request.get('card_processor_submission_protocol')) is not int
                or request['card_processor_submission_protocol'] != processor_list.SUBMISSION_PROTOCOL
                or type(request.get('remove')) is not bool):
            raise WriteError('processor submissions accept only one origin, remove and valid_minutes')
        self._require_pages()
        try:
            action = processor_list.submission_state(self.broker.vault, request.get('origin'), request['remove'])
        except processor_list.ListError as exc:
            raise WriteError(str(exc)) from None
        origin = request['origin']
        receipt = prepared_page(self.broker, 'processor', request, {'origin': origin, 'mode': 'send-' + action},
                                link_generation=self._link_generation())
        return dict(receipt, origin=origin, submission_action=action)

    def approve_processor(self, op, send=False):
        """After the user's master-password approval: add to the vault list and/or sign a submission."""
        from . import processor_list
        from .card_processor import PROCESSOR_ORIGINS
        if op.kind != 'processor' or op.state != 'pending' or op.expires <= self.broker.clock():
            return {'ok': False, 'error': 'unknown or expired request; start again'}
        op.state = 'failed'
        mode, origin = op.values.get('mode'), op.values.get('origin')
        try:
            if op.revision != self.revision:
                raise WriteError('stale write; search and start again')
            vault = self.broker.vault
            if mode == 'approve':
                self._require_available()
                if origin in PROCESSOR_ORIGINS:
                    raise WriteError('processor is already on the built-in list; no approval needed')
                when = processor_list.now_text(self.broker.wall_clock())
                # An update is a new version: a strictly newer time, so merges keep it.
                current = processor_list.list_entry(vault)
                changed_at = (_entry_changed_at(current, self.broker.wall_clock)
                              if current is not None else None)

                def mutate(candidate):
                    entry = processor_list.append_origin(candidate, origin, op.values['shop'], when)
                    if changed_at is not None and current is not None and entry.uuid == current.uuid:
                        entry.mtime = changed_at

                def verify_saved(candidate):
                    if origin not in processor_list.vault_origins(candidate):
                        raise WriteError('processor list save verification failed; vault update not confirmed')
                    if changed_at is not None and not any(
                            e.uuid == current.uuid and e.mtime == changed_at
                            for e in processor_list.list_entries(candidate)):
                        raise WriteError('processor list save verification failed; vault update not confirmed')

                self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
                self.entry_saved(op)
                op.state = 'saved'
                if send:
                    try:
                        if not processor_list.trusted(self.broker.vault):
                            raise processor_list.ListError('this vault has no trusted submission key')
                        op.submission = processor_list.sign_submission(self.broker.vault, 'add', origin,
                                                                       self.broker.wall_clock())
                    except processor_list.ListError as exc:
                        op.submission_error = str(exc)
                    except Exception:
                        op.submission_error = 'the submission could not be signed'
            elif mode in ('send-add', 'send-remove'):
                action = processor_list.submission_state(vault, origin, mode == 'send-remove')
                op.submission = processor_list.sign_submission(vault, action, origin, self.broker.wall_clock())
                op.state = 'saved'
            else:
                raise WriteError('unknown or expired request; start again')
            if op.submission is not None:
                op.expires = max(op.expires, self.broker.clock() + SUBMISSION_KEEP)
            self.notify_result(op)
            return {'ok': True, 'state': 'saved'}
        except (SaveError, WriteError, processor_list.ListError) as exc:
            op.error = str(exc)
        except Exception:
            op.error = 'save failed; vault update not confirmed' if mode == 'approve' else 'the submission could not be signed'
        self.notify_result(op)
        return {'ok': False, 'error': op.error}

    def processor_list(self, request):
        """The built-in list, the user's vault list and the submission key's public line (no secrets)."""
        from . import processor_list
        from .card_processor import PROCESSOR_ORIGINS
        if set(request) != {'action'}:
            raise WriteError('processor-list takes no options')
        vault = self.broker.vault
        try:
            # Every list entry counts for card fills (two after a sync), so the list shows them all.
            entry = processor_list.list_entry(vault)
            approved = list(processor_list.vault_origins(vault))
            public = processor_list.public_line(vault)
        except processor_list.ListError as exc:
            raise WriteError(str(exc)) from None
        return {'ok': True, 'built_in': list(PROCESSOR_ORIGINS), 'approved': approved,
                'list_entry': processor_list.LIST_TITLE if entry is not None else None,
                'submission_key': public, 'submission_key_trusted': processor_list.trusted(vault)}

    def processor_key(self, request):
        """Make the vault's submission key once; return only its public line.

        The key signs nothing here: akdbx uses it only inside a master-password
        approval, and the repository trusts it only after a reviewed change to
        its submitters file.
        """
        from . import processor_list
        if set(request) != {'action'}:
            raise WriteError('processor-key takes no options')
        self._require_available()
        vault = self.broker.vault
        try:
            existing = processor_list.public_line(vault)
        except processor_list.ListError as exc:
            raise WriteError(str(exc)) from None
        if existing is None:
            def mutate(candidate):
                processor_list.create_key(candidate)

            def verify_saved(candidate):
                if processor_list.public_line(candidate) is None:
                    raise WriteError('submission key save verification failed; vault update not confirmed')

            try:
                self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
            except (SaveError, WriteError):
                raise
            except Exception:
                raise WriteError('save failed; vault update not confirmed') from None
            self.entry_saved()
            existing = processor_list.public_line(self.broker.vault)
        return {'ok': True, 'created': existing is not None and vault is not self.broker.vault,
                'submission_key': existing, 'submission_key_trusted': processor_list.trusted(self.broker.vault),
                'list_file': processor_list.SUBMITTERS_FILE}

    # ----- Android app approvals -----

    def stage_app(self, request, app):
        """Stage the approval that one Android app may receive one login.

        ``app`` comes from the device helper's focused-app facts, checked by the
        Android route: package, signer (SHA-256 of the signing certificate) and label.
        """
        base = {'action', 'device', 'handle', 'android_protocol', 'android_app_approval_protocol'}
        if (not base <= set(request) <= base | {'valid_minutes'}
                or type(request.get('android_app_approval_protocol')) is not int
                or request['android_app_approval_protocol'] != APP_APPROVAL_PROTOCOL):
            raise WriteError('app approvals accept only a device, a fresh handle and valid_minutes')
        package, signer = app.get('package'), app.get('signer')
        if not android_package(package) or not isinstance(signer, str) or not ANDROID_SIGNER.fullmatch(signer):
            raise WriteError('the focused app could not be identified')
        entry = self._url_entry(request.get('handle'))
        values = metadata(entry)
        known = entry.get_custom_property(ANDROID_APP_SIGNER + package)
        if (package, signer) in allowed_apps(entry):
            raise WriteError('this app is already approved for this login')
        if known is not None and known != signer:
            raise WriteError('this app is approved for this login with another signing key; '
                             'remove that approval in KeePassXC first')
        if (ANDROID_APP_SCHEME + package not in [v for _, v in _additional_fields(entry)]
                and len(_additional_fields(entry)) >= MAX_ADDITIONAL_URLS):
            raise WriteError('too many additional URLs on this entry')
        _unique_metadata(self.broker.vault, values)
        _entry_write_clock(entry, self.broker.wall_clock)
        label = app.get('label') if isinstance(app.get('label'), str) else ''
        receipt = prepared_page(self.broker, 'app', request, values, uuid=entry.uuid,
                                app={'package': package, 'signer': signer, 'label': label[:200]},
                                link_generation=self._link_generation())
        return dict(receipt, metadata=values, app={'package': package, 'signer': signer})

    def approve_app(self, op):
        """Save the app approval on the login after the user approved it on its page."""
        if op.kind != 'app' or op.state != 'pending' or op.expires <= self.broker.clock():
            return {'ok': False, 'error': 'unknown or expired request; start again'}
        op.state = 'failed'
        try:
            if op.revision != self.revision:
                raise WriteError('stale write; search and start again')
            self._require_available()
            package, signer = op.app['package'], op.app['signer']
            vault = self.broker.vault
            current = [e for e in active_entries(vault) if e.uuid == op.uuid]
            if len(current) != 1 or metadata(current[0]) != op.values:
                raise WriteError('entry changed; search again')
            _unique_metadata(vault, op.values)
            url = ANDROID_APP_SCHEME + package

            def selected(candidate):
                entries = [e for e in active_entries(candidate) if e.uuid == op.uuid]
                if len(entries) != 1 or metadata(entries[0]) != op.values:
                    raise WriteError('entry changed; search again')
                return entries[0]

            password = selected(vault).password

            def mutate(candidate):
                target = selected(candidate)
                known = target.get_custom_property(ANDROID_APP_SIGNER + package)
                if known is not None and known != signer:
                    raise WriteError('this app is approved for this login with another signing key; '
                                     'remove that approval in KeePassXC first')
                changed_at = _entry_changed_at(target, self.broker.wall_clock)
                target.save_history()
                fields = _additional_fields(target)
                if url not in [value for _, value in fields]:
                    if len(fields) >= MAX_ADDITIONAL_URLS:
                        raise WriteError('too many additional URLs on this entry')
                    used = {key for key, _ in fields}
                    key = next(k for k in ('KP2A_URL', *(f'KP2A_URL_{n}' for n in range(1, MAX_ADDITIONAL_URLS + 1)))
                               if k not in used)
                    target.set_custom_property(key, url)
                target.set_custom_property(ANDROID_APP_SIGNER + package, signer)
                target.mtime = changed_at

            def verify_saved(candidate):
                target = selected(candidate)
                if target.password != password or (package, signer) not in allowed_apps(target):
                    raise WriteError('app approval save verification failed; vault update not confirmed')

            try:
                self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
            finally:
                password = None
            self.entry_saved(op)
            op.state = 'saved'
            self.notify_result(op)
            return {'ok': True, 'state': 'saved'}
        except (SaveError, WriteError) as exc:
            op.error = str(exc)
        except Exception:
            op.error = 'save failed; vault update not confirmed'
        self.notify_result(op)
        return {'ok': False, 'error': op.error}

    def edit_entry(self, request):
        """Change one selected login entry's title, username or main URL; never the password.

        A new URL must stay on the same site (registrable domain) as the saved
        HTTPS URL, the add-url rule, because fills trust the entry's origins.
        ``auth_method`` (``sso_auth_method_edit_protocol`` 1) moves an entry that
        create-sso-entry made to another SSO method. It never makes an SSO entry
        of another entry, or an email-code entry of an SSO entry. The entry's
        notes follow only while they are the text create-sso-entry wrote.
        """
        method = request.get('auth_method')
        if (set(request) - {'auth_method'} != {'action', 'handle', 'changes', 'entry_edit_protocol'}
                or type(request.get('entry_edit_protocol')) is not int
                or request['entry_edit_protocol'] != ENTRY_EDIT_PROTOCOL
                or not isinstance(request.get('changes'), dict) or not (request['changes'] or 'auth_method' in request)
                or not set(request['changes']) <= {'title', 'username', 'url'}
                or not all(isinstance(value, str) for value in request['changes'].values())):
            raise WriteError('entry edits accept only a fresh handle and a new title, username, URL or SSO auth_method')
        if 'auth_method' in request and (not isinstance(method, str) or method not in SSO_AUTH_METHODS):
            raise WriteError('SSO auth_method must be ' + _choices(SSO_AUTH_METHODS))
        changes = dict(request['changes'])
        try:
            entry = self.broker._resolve(request.get('handle'))
        except ValueError:
            raise WriteError('unknown or expired handle; search again') from None
        from .cards import is_card
        from .identities import is_identity
        from .processor_list import is_trust_entry
        if is_card(entry) or is_identity(entry):
            raise WriteError('only login entries can be edited here; use KeePassXC for cards and identities')
        if is_trust_entry(entry):
            raise WriteError(TRUST_ENTRY_REFUSAL)
        values = metadata(entry)
        updated = {**values, **changes}
        previous_method = None
        if method is not None:
            previous_method = _sso_method(entry)
            if previous_method is None:
                raise WriteError('only an SSO entry saved by create-sso-entry can change its SSO method')
        if updated == values and method == previous_method:
            raise WriteError('entry already has those values')
        from lxml import etree
        for key, value in changes.items():
            try:
                # Check only the supplied values: saved fields stay as they are.
                if (not value or value != value.strip()
                        or len(value.encode('utf-8')) > (MAX_TITLE_BYTES if key == 'title' else 4096)
                        or any(unicodedata.category(c) == 'Cc' for c in value)):
                    raise ValueError
                etree.Element('Value').text = value
            except (ValueError, TypeError):
                raise WriteError('invalid title, username or URL') from None
        if 'url' in changes and changes['url'] != values['url']:
            old = _optional_origin(values['url'])
            new = _optional_origin(changes['url'])
            if old is None:
                raise WriteError('entry has no HTTPS site URL to keep; change its URL in KeePassXC')
            if new is None or not _same_owner_host(old, new):
                raise WriteError('new URL must be HTTPS on the same site as the saved URL; change other sites in KeePassXC')
        self._require_available()
        vault = self.broker.vault
        uuid = entry.uuid
        if sum(e.uuid == uuid for e in active_entries(vault)) != 1:
            raise WriteError('entry metadata mismatch; search again')

        def unique(candidate):
            # Password writes select an entry by these four fields; keep them distinct. A provider-only
            # edit changes none of them, so it does not need (or check) that they are distinct.
            if updated != values and any(e.uuid != uuid and metadata(e) == updated for e in active_entries(candidate)):
                raise WriteError('another entry already has that title, username, URL and group')

        unique(vault)
        changed_at = _entry_changed_at(entry, self.broker.wall_clock)

        def selected(candidate):
            entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            if (len(entries) != 1 or metadata(entries[0]) != values
                    or method is not None and _sso_method(entries[0]) != previous_method):
                raise WriteError('entry changed; search again')
            return entries[0]

        password = entry.password

        def mutate(candidate):
            current = selected(candidate)
            unique(candidate)
            current.save_history()
            for key, value in changes.items():
                setattr(current, key, value)
            if method is not None and method != previous_method:
                current.set_custom_property(AUTH_METHOD, method)
                if current.notes == sso_note(previous_method):
                    current.notes = sso_note(method)
            current.mtime = changed_at

        def verify_saved(candidate):
            entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            if (len(entries) != 1 or entries[0].password != password or entries[0].mtime != changed_at
                    or metadata(entries[0]) != updated
                    or method is not None and _sso_method(entries[0]) != method):
                raise WriteError('entry edit verification failed; vault update not confirmed')

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        finally:
            password = None
        self.entry_saved()
        return dict(ok=True, state='saved', changed='edited', previous=values, metadata=updated,
                    **({} if method is None else dict(previous_auth_method=previous_method, auth_method=method)))

    def create_group(self, request):
        """Create one empty group under an existing group."""
        if (set(request) != {'action', 'parent', 'name', 'group_create_protocol'}
                or type(request.get('group_create_protocol')) is not int
                or request['group_create_protocol'] != GROUP_CREATE_PROTOCOL
                or not isinstance(request.get('parent'), str) or not isinstance(request.get('name'), str)):
            raise WriteError('group creation accepts only an existing parent path and a new name')
        name = request['name']
        if (not name.strip() or name != name.strip() or '/' in name or len(name.encode('utf-8')) > MAX_TITLE_BYTES
                or any(unicodedata.category(c) == 'Cc' for c in name)):
            raise WriteError('invalid group name')
        self._require_available()
        vault = self.broker.vault
        path = f"{request['parent']}/{name}" if request['parent'] else name

        def parent(candidate):
            group = group_for(candidate, request['parent'])
            bin_group, _ = _recycle_bin(candidate)
            if bin_group is not None and (group.uuid == bin_group.uuid or _inside(group, bin_group)):
                raise WriteError('cannot create a group inside the recycle bin')
            if any(_group_path(g) == path or (g.name or '').casefold() == name.casefold()
                   for g in group.subgroups):
                raise WriteError('a group with that name already exists there')
            return group

        parent(vault)

        def mutate(candidate):
            candidate.add_group(parent(candidate), name)

        def verify_saved(candidate):
            group_for(candidate, path)

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        self.entry_saved()
        return dict(ok=True, state='saved', changed='created', group=path)

    def organize_entry(self, request):
        """Move one selected entry to an existing group, or into the existing recycle bin.

        Metadata-only: the password, fields and history stay as they are. Only
        the entry's parent group and its LocationChanged time change, so a later
        merge keeps the newer location.
        """
        action = request.get('action')
        moving = action == 'move-entry'
        keys = {'action', 'handle', 'entry_organize_protocol', *(('to_group',) if moving else ())}
        if (action not in ORGANIZE_ACTIONS or set(request) != keys
                or type(request.get('entry_organize_protocol')) is not int
                or request['entry_organize_protocol'] != ENTRY_ORGANIZE_PROTOCOL
                or (moving and not isinstance(request.get('to_group'), str))):
            raise WriteError('entry moves accept only a fresh handle and a destination')
        try:
            entry = self.broker._resolve(request.get('handle'))
        except ValueError:
            raise WriteError('unknown or expired handle; search again') from None
        from .cards import is_card
        from .identities import is_identity
        from .processor_list import is_trust_entry
        if is_card(entry) or is_identity(entry):
            raise WriteError('only login entries can be moved or deleted here; use KeePassXC for cards and identities')
        if is_trust_entry(entry):
            raise WriteError(TRUST_ENTRY_REFUSAL)
        values = metadata(entry)
        self._require_available()
        vault = self.broker.vault
        uuid = entry.uuid
        if sum(e.uuid == uuid for e in active_entries(vault)) != 1:
            raise WriteError('entry metadata mismatch; search again')

        def destination(candidate, current):
            bin_group, recycling = _recycle_bin(candidate)
            if moving:
                group = group_for(candidate, request['to_group'])
                if _recycle_destination(group, bin_group):
                    raise WriteError('use delete-entry to move an entry into the recycle bin')
                if current.group is not None and current.group.uuid == group.uuid:
                    raise WriteError('entry is already in that group')
                return group
            if bin_group is None or not recycling:
                raise WriteError('vault recycle bin is off or not created yet; delete this entry in KeePassXC')
            if _inside(current, bin_group):
                raise WriteError('entry is already in the recycle bin; empty it in KeePassXC')
            return bin_group

        target_group = destination(vault, entry)
        # A move is a new version: merges key versions by modification time.
        latest, _ = _entry_write_clock(entry, self.broker.wall_clock)
        moved = _location_changed(entry)
        changed_at = _entry_changed_at(entry, self.broker.wall_clock,
                                       latest=latest if moved is None else max(latest, moved))
        expected = '/'.join(target_group.path) if target_group.path else ''

        def selected(candidate):
            entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            if len(entries) != 1 or metadata(entries[0]) != values:
                raise WriteError('entry changed; search again')
            return entries[0]

        password = entry.password

        def mutate(candidate):
            current = selected(candidate)
            group = destination(candidate, current)
            previous = current.group
            current.save_history()
            candidate.move_entry(current, group)
            _set_location(current, previous, changed_at)
            current.mtime = changed_at

        def verify_saved(candidate):
            entries = [e for e in active_entries(candidate) if e.uuid == uuid]
            if (len(entries) != 1 or entries[0].password != password
                    or metadata(entries[0]) != {**values, 'group': expected}
                    or _location_changed(entries[0]) != changed_at or entries[0].mtime != changed_at):
                raise WriteError('entry move verification failed; vault update not confirmed')

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError):
            raise
        except Exception:
            raise WriteError('save failed; vault update not confirmed') from None
        finally:
            password = None
        self.entry_saved()
        return dict(ok=True, state='saved', changed='moved' if moving else 'deleted',
                    metadata=values, group=expected)

    def begin(self, request):
        entry = None
        # ``valid_minutes`` sets how long the private page works; it is no other part of the request.
        if 'valid_minutes' in request and request.get('action') not in {'create-entry', 'update-password'}:
            raise WriteError('valid_minutes applies to create-entry and update-password only')
        valid = {key: request[key] for key in ('valid_minutes',) if key in request}
        request = {key: value for key, value in request.items() if key != 'valid_minutes'}
        is_totp = request['action'] == 'setup-totp'
        if is_totp and (set(request) - {'action', 'handle', 'metadata', 'replace'} or type(request.get('replace', False)) is not bool):
            raise WriteError('TOTP setup accepts only selected entry metadata and an explicit replace flag')
        if request['action'] == 'generate-entry' and set(request) - {'action', 'metadata', 'length', 'symbols', 'single_field'}:
            raise WriteError('generated entry accepts only destination metadata and generation policy')
        single_field = request.get('single_field', False)
        if 'single_field' in request and (request['action'] not in {'generate-password', 'generate-entry'}
                                          or type(single_field) is not bool):
            raise WriteError('single_field is a boolean generation option for generate-password and generate-entry only')
        if request['action'] in {'update-password', 'generate-password', 'setup-totp'}:
            try:
                entry = self.broker._resolve(request.get('handle'))
            except ValueError:
                raise WriteError('unknown or expired handle; search again') from None
            from .cards import is_card
            from .identities import is_identity
            if is_identity(entry):
                raise WriteError('identity record cannot be used for login writes')
            if is_card(entry):
                raise WriteError('card record requires card save')
            if not is_totp and passwordless_identity(entry):
                raise WriteError('passwordless record has no separate password; use its sign-in method')
        self._require_available()
        blank_entry = request['action'] == 'create-entry' and 'metadata' not in request
        if blank_entry:
            if set(request) != {'action'}:
                raise WriteError('blank entry accepts no destination metadata or password in the request')
            values = {}
        else:
            values = request.get('metadata')
            if not isinstance(values, dict):
                raise WriteError('invalid destination metadata')
            # A login saved without a site can still have its password updated.
            validate_metadata(values, optional_url=request['action'] == 'update-password')
        if entry is not None:
            if metadata(entry) != values or sum(metadata(e) == values for e in active_entries(self.broker.vault)) != 1 or not any(e.uuid == entry.uuid for e in active_entries(self.broker.vault)):
                raise WriteError('entry metadata mismatch; search again')
            if request['action'] == 'generate-password':
                _entry_write_clock(entry, self.broker.wall_clock)
            if is_totp:
                https_origin(values['url'])
                if totp_configured(entry) and not request.get('replace', False):
                    raise WriteError('TOTP already configured; explicit --replace is required')
        elif not blank_entry:
            group_for(self.broker.vault, values['group'])
            if duplicate(self.broker.vault, values):
                raise WriteError('duplicate site/account; select an existing entry')
        # A page the user types on has its own lifetime; the other writes keep the handle's.
        lifetime = (page_lifetime(valid, self.broker.session.timeout, BLANK_ENTRY_MINUTES_DEFAULT)
                    if valid or blank_entry else None)
        self._prune()
        if len(self.operations) >= MAX_WRITES:
            raise WriteError('too many recent write requests; wait for earlier requests to expire, then start again')
        # These references are CLI positionals. URL-safe randomness can begin
        # with '-' and be parsed as an option; hex keeps all 256 random bits.
        handle = secrets.token_hex(32)
        op = Write(secrets.token_urlsafe(32), self.broker.clock() + self.broker.handle_ttl, self.revision, dict(values), entry.uuid if entry else None)
        if lifetime is not None:
            # The page shows when it stops.
            op.expires = self.broker.clock() + lifetime
            op.expires_at = self.broker.wall_clock() + lifetime
        if is_totp:
            op.kind = 'totp'
            op.replace = request.get('replace', False)
        if request['action'] in {'generate-password', 'generate-entry'}:
            _generated_origin(values['url'])
            length = request.get('length', 24)
            symbols = request.get('symbols', '!@#$%*-_+=?')
            if type(length) is not int or not 16 <= length <= 128 or not isinstance(symbols, str) or len(symbols) > 32 or any(c not in string.punctuation for c in symbols):
                raise WriteError('generation policy requires length 16..128 and at most 32 ASCII punctuation symbols')
            symbols = ''.join(dict.fromkeys(symbols))
            alphabet = string.ascii_letters + string.digits + symbols
            # Rejection sampling avoids biased forced positions. Require each
            # selected class; all characters come from the requested alphabet.
            while True:
                password = ''.join(secrets.choice(alphabet) for _ in range(length))
                if all(any(c in group for c in password) for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits, *([symbols] if symbols else []))):
                    break
            op.password = password
            basis = _generated_basis(self.broker.vault, op.uuid, op.values)
            op.basis = basis if basis[1] is not None else None
            op.private_page = False
            op.single_field = single_field
            modes = GENERATED_SINGLE_MODES if single_field else GENERATED_MODES
            op.fill_refs = {secrets.token_hex(32): mode for mode in modes}
        self.operations[handle] = op
        if op.password is not None:
            return {'ok': True, 'write_handle': handle, 'state': op.state,
                    'fill_handles': {mode: ref for ref, mode in op.fill_refs.items()},
                    **({'single_field': True} if op.single_field else {})}
        route = '/totp' if is_totp else '/write'
        receipt = {'ok': True, 'write_handle': handle, 'private_url': self.public_base.rstrip('/') + route + '?token=' + op.token, 'state': op.state}
        if valid:
            # Only a caller that asked for a lifetime gets the new receipt keys: a CLI from before this
            # change rejects a blank-entry receipt with keys it does not know (the page still shows its expiry).
            receipt.update(expires_in=lifetime, expires_at=expiry_text(op.expires_at))
        return receipt

    def status(self, handle, cancel=False):
        """Report stale pending writes as failed before applying cancellation."""
        op = self.get(handle)
        if op is None:
            return {'ok': False, 'error': 'unknown or expired write; start again'}
        if op.state == 'pending' and op.revision != self.revision:
            op.state = 'failed'
            op.error = 'stale write; search and start again'
            op.password = None
            op.fill_refs.clear()
            op.import_candidates = ()
            op.import_nonce = None
        if cancel and op.state == 'pending':
            op.state = 'cancelled'
            op.password = None
            op.fill_refs.clear()
            op.import_candidates = ()
            op.import_nonce = None
        self.notify_result(op)
        result = {'ok': True, 'state': op.state, **({'error': op.error} if op.error else {})}
        if op.kind in {'card', 'identity'} and op.state == 'saved':
            # The page can change the title (and a card's group); report what was saved.
            result.update(title=op.values['title'], group=op.values['group'])
        if op.submission is not None:
            result['submission'] = dict(op.submission)
        if op.submission_error is not None:
            result['submission_error'] = op.submission_error
        return result

    def page_state(self, token, kind='card'):
        """Why a save page token no longer opens a form: saved, cancelled, stale,
        failed or expired, and the failure text of a failed save."""
        self._prune()
        for op in self.operations.values():
            if (op.kind == kind and isinstance(token, str)
                    and secrets.compare_digest(op.token.encode(), token.encode())):
                if op.state == 'saved':
                    return 'saved', None
                if op.state == 'cancelled':
                    return 'cancelled', None
                if op.revision != self.revision or op.error == 'stale write; search and start again':
                    return 'stale', None
                return ('failed', op.error) if op.state == 'failed' else ('expired', None)
        return 'expired', None

    def submit(self, op, password, confirmation, confirmed, *, destination=None, as_new_entry=False):
        if op.kind != 'password' or op.state != 'pending' or op.expires <= self.broker.clock():
            return {'ok': False, 'error': 'unknown or expired write; start again'}
        blank_entry = op.needs_destination
        try:
            self.broker._validate_credential_text(password)
            # The new-entry page asks for the password once; a second value, if one is sent, must match.
            repeated = blank_entry and confirmation is None
            # The new-entry page has no confirmation box: pressing save is the confirmation (None).
            if confirmed is False or (confirmed is None and not blank_entry) or not password or (not repeated and password != confirmation):
                raise WriteError('confirm destination and matching nonempty passwords')
        except Exception:
            return {'ok': False, 'error': ('confirm the destination and a safe nonempty password' if blank_entry
                                           else 'confirm destination and matching safe nonempty passwords')}
        values = op.values
        if blank_entry:
            try:
                destination = dict(destination)
                if isinstance(destination.get('url'), str):
                    # A person types the site as they know it: x.com is enough, and an empty site is fine.
                    typed = destination['url'].strip()
                    if any(character.isspace() for character in typed):
                        raise WriteError('use a site URL without spaces')
                    destination['url'] = normalize_site_url(typed)
                validate_metadata(destination, optional_url=True)
                group_for(self.broker.vault, destination['group'], exclude_recycle_bin=True)
                if duplicate(self.broker.vault, destination):
                    raise WriteError('duplicate site/account; correct the account details or select an existing entry')
            except WriteError as exc:
                return {'ok': False, 'error': str(exc)}
            except ValueError:
                return {'ok': False, 'error': 'invalid destination metadata'}
            values = destination
        # One save attempt consumes the private authorization, including failure.
        op.state = 'failed'
        try:
            if op.revision != self.revision:
                raise WriteError('stale write; search and start again')
            vault = self.broker.vault
            created = {}
            def mutate(candidate):
                if as_new_entry:
                    group = next((group for group in candidate.groups if group.uuid == op.basis[0]), candidate.root_group)
                    created.update(op.values, title=_free_title(candidate, op.values['title']), group=_group_path(group))
                    _append_entry(candidate, group, created, password, notes=AS_NEW_ENTRY_NOTE)
                    return
                if op.basis is not None:
                    _check_basis(candidate, op)
                if op.uuid is not None:
                    entries = [e for e in active_entries(candidate) if e.uuid == op.uuid]
                    if len(entries) != 1 or metadata(entries[0]) != op.values:
                        raise WriteError('entry changed; search again')
                    if passwordless_identity(entries[0]):
                        raise WriteError('passwordless record has no separate password; use its sign-in method')
                    entry = entries[0]
                    changed_at = _entry_changed_at(entry, self.broker.wall_clock)
                    entry.save_history()
                    entry.password = password
                    entry.mtime = changed_at
                else:
                    if duplicate(candidate, values):
                        raise WriteError('duplicate site/account; select an existing entry')
                    group = group_for(candidate, values['group'], exclude_recycle_bin=blank_entry)
                    _append_entry(candidate, group, values, password)
            self.broker.vault = vault._akdbx_store.commit(vault, mutate)
            self.entry_saved(op)
            op.state = 'saved'
            op.error = None
            op.password = None
            op.fill_refs.clear()
            self.notify_result(op)
            return {'ok': True, 'state': 'saved', **({'metadata': created} if created else {})}
        except WriteConflict as exc:
            # The site already uses this password: keep it, so that it can still be saved.
            if not op.conflict:
                op.conflict = True
                op.expires = self.broker.clock() + self.broker.handle_ttl
            op.state = 'pending'
            op.error = str(exc)
            return {'ok': False, 'state': 'pending', 'error': op.error}
        except (SaveError, WriteError) as exc:
            op.error = str(exc)
        except ValueError:
            op.error = 'stale or conflicting destination; search and start again'
        except Exception:
            op.error = 'save failed; vault update not confirmed'
        op.password = None
        op.fill_refs.clear()
        self.notify_result(op)
        return {'ok': False, 'error': op.error}

    def stage_totp_import(self, op, payloads, source=''):
        """Private HTTP/native ingestion only. No secret-bearing RPC action."""
        from .import_totp import parse_import
        if (op.kind != 'totp' or op.state != 'pending' or op.expires <= self.broker.clock()
                or op.revision != self.revision or not self.available() or op.import_candidates):
            raise WriteError('stale or already captured import; start again')
        if source and https_origin(source) != https_origin(op.values['url']):
            raise WriteError('capture site does not match selected vault entry')
        configs = parse_import(payloads, label=op.values['username'])
        if source and len(configs) != 1:
            raise WriteError('browser capture requires one TOTP setup')
        op.import_candidates = configs
        op.import_nonce = secrets.token_urlsafe(32)
        # Store origin only, never a page path/query that may itself carry keys.
        op.import_source = ('https://' + urlsplit(source).netloc) if source else 'Private QR/key import'

    def confirm_totp_import(self, op, choice, nonce, confirmed):
        candidates = op.import_candidates
        if (not candidates or not isinstance(nonce, str) or not op.import_nonce
                or not secrets.compare_digest(nonce, op.import_nonce)
                or type(choice) is not int or not 0 <= choice < len(candidates)):
            return {'ok': False, 'error': 'invalid import selection; start again'}
        if confirmed is not True:
            return {'ok': False, 'error': 'confirm the destination and imported account'}
        # submit_totp rechecks revision, destination, replacement and persistence.
        return self.submit_totp(op, candidates[choice].uri(), True)

    def submit_totp(self, op, setup, confirmed):
        if op.kind != 'totp' or op.state != 'pending' or op.expires <= self.broker.clock():
            return {'ok': False, 'error': 'unknown or expired TOTP setup; start again'}
        # Validation errors allow correction on the same private page, but no
        # submitted value or parser diagnostic is ever reflected to the client.
        try:
            if confirmed is not True:
                raise ValueError
            configuration = parse_setup(setup, label=op.values['username'])
            uri = configuration.uri()
        except Exception:
            return {'ok': False, 'error': 'confirm the account and enter a supported TOTP setup key or URI'}
        op.state = 'failed'
        op.import_candidates = ()
        op.import_nonce = None
        try:
            if op.revision != self.revision or not self.available():
                raise WriteError('stale TOTP setup; search and start again')
            vault = self.broker.vault

            def selected(candidate):
                entries = [e for e in active_entries(candidate) if e.uuid == op.uuid]
                if len(entries) != 1 or metadata(entries[0]) != op.values:
                    raise WriteError('entry changed; search again')
                return entries[0]

            def mutate(candidate):
                entry = selected(candidate)
                if totp_configured(entry) and not op.replace:
                    raise WriteError('TOTP already configured; explicit --replace is required')
                # KDBX/native merge selects versions at second precision.
                # A field assignment and save_history() do not advance mtime.
                # Wait only for ordinary same-second collisions; a future
                # current/history version must not advance the active clock.
                changed_at = _entry_changed_at(entry, self.broker.wall_clock)
                entry.save_history()
                entry.otp = uri
                entry.mtime = changed_at
                # PyKeePass reserves otp as a standard field. Its setter keeps
                # an existing field's protection flag, so force protection for
                # imported/replaced keys, including formerly unprotected OTPs.
                entry._element.find('./String[Key="otp"]/Value').set('Protected', 'True')

            def verify_saved(candidate):
                entry = selected(candidate)
                if (entry.otp != uri
                        or entry._element.find('./String[Key="otp"]/Value').get('Protected') != 'True'):
                    raise WriteError('TOTP encrypted save verification failed; target not replaced')

            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
            self.entry_saved(op)
            op.state = 'saved'
            self.notify_result(op)
            return {'ok': True, 'state': 'saved'}
        except SaveError as exc:
            op.error = str(exc)
        except WriteError as exc:
            op.error = str(exc)
        except ValueError:
            op.error = 'stale or conflicting TOTP destination; search and start again'
        except Exception:
            op.error = 'TOTP save failed; vault update not confirmed'
        self.notify_result(op)
        return {'ok': False, 'error': op.error}

    def fill(self, request, delivery_ready):
        self._prune()
        ref = request.get('handle')
        found = next(((op, op.fill_refs.pop(ref)) for op in self.operations.values() if isinstance(ref, str) and ref in op.fill_refs), None)
        if found is None:
            raise WriteError('unknown or expired generated fill handle; start again')
        op, mode = found
        # The fill log names the staged entry, not the proxy below.
        getattr(self.broker, 'note_fill', lambda **_: None)(title=op.values.get('title'),
                                                            site=op.values.get('url'), mode=mode)
        if op.state != 'pending' or op.password is None or op.revision != self.revision:
            raise WriteError('stale generated password; start again')
        self._require_available()
        preflight_error = None
        entry, latest = None, None
        if op.uuid is not None:
            entries = [entry for entry in active_entries(self.broker.vault) if entry.uuid == op.uuid]
            if len(entries) != 1 or metadata(entries[0]) != op.values:
                raise WriteError('entry changed; search again')
            entry = entries[0]
            latest, _ = _entry_write_clock(entry, self.broker.wall_clock)
        if op.basis is not None:
            try:
                _check_basis(self.broker.vault, op)
            except WriteConflict:
                raise WriteError('entry or group changed, or the same account was added; '
                                 'no password filled; search and start again') from None

        def checked_ready():
            nonlocal preflight_error
            if delivery_ready is not None and not delivery_ready():
                return False
            try:
                # Only metadata and the cached entry time are checked at the
                # keyboard boundary; changed key contents are read beforehand.
                if not self.available():
                    raise WriteError('private writes unavailable; check activation, vault/key changes and path safety')
                if entry is not None:
                    _entry_write_clock(entry, self.broker.wall_clock, latest=latest)
            except WriteError as exc:
                preflight_error = str(exc)
                raise
            return True
        if set(request) - {'action', 'handle', 'target_url', 'start_deadline', 'target', 'target_protocol'}:
            raise WriteError('autofill not started: unsupported target request')
        target = request.get('target_url')
        if not isinstance(target, str):
            raise WriteError('verified target URL required')
        target_origin = _generated_origin(target)
        # Same origins as a login fill: the main URL or one exact KP2A_URL*
        # origin of the entry as it is now. A new entry has only its main URL.
        if target_origin not in {_generated_origin(op.values['url']),
                                 *(additional_origins(entry) if entry is not None else ())}:
            raise WriteError('target site mismatch; no password filled')
        # Reuse the existing keyboard preflight/deadline/dispatch boundary.
        # The proxy has only the asserted target origin, so the delivery
        # route also requires the pinned document to have exactly that origin.
        proxy = SimpleNamespace(uuid=secrets.token_hex(16), password=op.password, username='',
                                url=_serialize_origin(target_origin) + '/')
        handle = self.broker._new_handle(proxy)
        response = self.broker._dispatch({'action': 'fill', 'handle': handle, 'mode': 'password', 'start_deadline': request.get('start_deadline'), 'target': request.get('target'), 'target_protocol': request.get('target_protocol')}, delivery_ready=checked_ready)
        if preflight_error is not None and response.get('delivery') != 'uncertain':
            # Forward only our fixed preflight reason, never a backend exception.
            raise WriteError(preflight_error) from None
        if response.get('ok'):
            op.filled.add(mode)
        return response

    def commit_generated(self, request):
        # The fill count is fixed when the write is staged. A commit cannot
        # carry generation options, so it cannot switch a write to single-field mode.
        as_new_entry = request.get('as_new_entry', False)
        if set(request) - {'action', 'write_handle', 'site_accepted', 'as_new_entry'} or type(as_new_entry) is not bool:
            raise WriteError('commit accepts only a write handle, explicit site acceptance and as_new_entry')
        op = self.get(request.get('write_handle'))
        if op is None or op.state != 'pending' or op.password is None:
            raise WriteError('unknown or expired generated password; start again')
        if op.single_field:
            if request.get('site_accepted') is not True or op.filled != set(GENERATED_SINGLE_MODES):
                raise WriteError('the password fill and explicit site acceptance are required')
        elif request.get('site_accepted') is not True or op.filled != set(GENERATED_MODES):
            raise WriteError('both fills and explicit site acceptance are required')
        if as_new_entry and not op.conflict:
            raise WriteError('as_new_entry is only for a commit that was refused because the entry changed; '
                             'commit without it first')
        return self.submit(op, op.password, op.password, True, as_new_entry=as_new_entry)
