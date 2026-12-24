"""The user's own card processor list in the vault, and signed submissions to the built-in list.

A card frame on another site may take card fields when its exact HTTPS origin
is on the built-in list (``card_processor.PROCESSOR_ORIGINS``) or on this
vault list. The vault list is one dedicated entry ("akdbx: approved payment
processors"): its Notes hold one origin per line, so the user can read and
delete them in KeePassXC, and it syncs and stays encrypted with the vault. It
is never a settings file on disk. Only the user's approval on a private page,
with the vault passkey or master password, adds a line (``approval_web``), so an agent can
never approve its own request. One approval is for the processor's whole site:
the approved origin covers every HTTPS origin of its registrable domain on the
default port (``card_processor.approved_covers``), for every card and every
shop; each fill stays bound to the checkout page that the agent verified.

A trusted user can also send an origin to the built-in list. The submission
is signed with a dedicated key in the vault ("akdbx: card processor
submission key"). akdbx uses that key only inside a master-password approval:
it is not a KeeAgent SSH key, so the SSH agent never offers it, and no other
command reads it. The signature is an OpenSSH signature (``ssh-keygen -Y``,
namespace ``akdbx-card-processor``) over a fixed text that names only the
action, the origin and the time: never the shop or anything about a purchase.
The repository's ``card_processor_submitters`` file (OpenSSH allowed signers)
lists the trusted keys; a new trusted user is a reviewed pull request.
"""
from __future__ import annotations

import base64
import hashlib
import re
import struct
from datetime import datetime, timezone
from importlib import resources

from .card_processor import PROCESSOR_ORIGINS, approved_covers, processor_origin
from .processor_records import ACTIONS, MESSAGE_HEADER, NAMESPACE, TIME, RecordError, message as _message
from .versions import live_entries

LIST_TITLE = 'akdbx: approved payment processors'
LIST_MARKER = 'akdbx.approved-processors'
# The header of lists that releases before 0.98.0 created; an approval replaces it with LIST_HEADER.
OLD_HEADER_LINE = 'One address per line. Delete a line to withdraw an approval.'
LIST_HEADER = ('Payment processor addresses that akdbx may fill card fields into, on any shop.\n'
               'One address per line; each covers its company\'s whole site (an address with a port covers only '
               'itself). To withdraw a site, delete every line of that site.')
KEY_TITLE = 'akdbx: card processor submission key'
KEY_MARKER = 'akdbx.submission-key'
KEY_PRIVATE = 'akdbx.submission-key.private'
KEY_PUBLIC = 'akdbx.submission-key.public'
KEY_NOTES = ('Signs submissions to akdbx\'s built-in card processor list. akdbx uses it only after you '
             'approve on a private page with the vault passkey or master password. It is not an SSH key for logins.')
MAX_VAULT_ORIGINS = 256
SUBMITTERS_FILE = 'card_processor_submitters'
APPROVAL_PROTOCOL = 1
SUBMISSION_PROTOCOL = 1


class ListError(ValueError):
    """A fixed, non-secret reason."""


def capabilities():
    return dict(card_processor_approval_protocol=APPROVAL_PROTOCOL,
                card_processor_approval='private-page-master-password-v1',
                card_processor_submission_protocol=SUBMISSION_PROTOCOL)


def _marked(vault, marker):
    found = []
    for entry in live_entries(vault):
        getter = getattr(entry, 'get_custom_property', None)
        if getter is not None and (getter(marker) or '') == 'v1':
            found.append(entry)
    return found


def is_trust_entry(entry):
    """akdbx's own trust records: the approved-processor list and the submission key.

    Agent operations never move, delete, restore or edit them: only the private
    approval page (master password) or the user in KeePassXC changes them.
    """
    getter = getattr(entry, 'get_custom_property', None)
    return getter is not None and any((getter(marker) or '') == 'v1' for marker in (LIST_MARKER, KEY_MARKER))


def list_entries(vault):
    """Every live list entry, oldest first. Two can exist when two brokers approved before a sync."""
    def created(entry):
        try:
            return entry.ctime.timestamp()
        except Exception:
            return 0.0
    return sorted(_marked(vault, LIST_MARKER), key=lambda e: (created(e), str(e.uuid)))


def list_entry(vault):
    """The list entry that new approvals extend (the oldest), or None."""
    entries = list_entries(vault)
    return entries[0] if entries else None


def parse_notes(notes):
    """The origins in a list entry's Notes: the first word of each line, when it is an exact origin."""
    origins = []
    for line in (notes or '').splitlines()[:4 * MAX_VAULT_ORIGINS]:
        words = line.split()
        origin = processor_origin(words[0]) if words else None
        if origin is not None and origin not in origins and len(origins) < MAX_VAULT_ORIGINS:
            origins.append(origin)
    return tuple(origins)


def vault_origins(vault):
    """The user's approved processor origins, from every list entry; none while the vault is locked.

    Every line of every list entry was approved on the private page or written
    by the user in KeePassXC (agents never change these entries), so two
    entries after a sync both count.
    """
    if vault is None:
        return ()
    found = []
    for entry in list_entries(vault):
        found.extend(origin for origin in parse_notes(entry.notes) if origin not in found)
    return tuple(found)


def site_of(origin):
    """The registrable domain the approval page shows in large type."""
    from urllib.parse import urlsplit

    from .public_suffix import registrable_domain
    return registrable_domain(urlsplit(origin).hostname)


def add_line(origin, shop, when):
    day = when[:10]
    return f'{origin}  (approved {day}, first seen on {shop})'


def append_origin(vault, origin, shop, when):
    """Add one origin line to the vault list, creating the list entry if needed; for a commit mutate."""
    from .writes import _append_entry
    if origin in vault_origins(vault):
        raise ListError('this processor is already on your approved list')
    entry = list_entry(vault)
    if entry is None:
        entry = _append_entry(vault, vault.root_group, {'title': LIST_TITLE, 'username': '', 'url': ''}, '',
                              notes=LIST_HEADER)
        entry.set_custom_property(LIST_MARKER, 'v1')
    elif len(parse_notes(entry.notes)) >= MAX_VAULT_ORIGINS:
        raise ListError('your approved processor list is full')
    else:
        entry.save_history()
    lines = (entry.notes or '').rstrip('\n').split('\n')
    # Only akdbx's own old header line changes; every other line stays as the user left it.
    lines = [LIST_HEADER.split('\n')[1] if line == OLD_HEADER_LINE else line for line in lines]
    notes = '\n'.join(lines)
    entry.notes = (notes + '\n' if notes else '') + add_line(origin, shop, when)
    return entry


# ----- the submission key ------------------------------------------------

def key_entry(vault):
    entries = _marked(vault, KEY_MARKER)
    if len(entries) > 1:
        raise ListError(f'the vault has two "{KEY_TITLE}" entries; keep one in KeePassXC')
    return entries[0] if entries else None


def _private_key(entry):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    text = entry.get_custom_property(KEY_PRIVATE) or ''
    try:
        key = serialization.load_ssh_private_key(text.encode('ascii'), password=None)
    except Exception:
        raise ListError('the submission key in the vault cannot be read') from None
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ListError('the submission key in the vault is not an Ed25519 key')
    return key


def public_line(vault):
    """The OpenSSH public key of the vault's submission key, or None."""
    from .ssh_keys import public_line as line
    entry = key_entry(vault)
    if entry is None:
        return None
    return line(_private_key(entry))


def trusted_keys(text=None):
    """The (type, base64) keys that the submitters file allows for the namespace."""
    if text is None:
        text = resources.files('akdbx').joinpath(SUBMITTERS_FILE).read_text(encoding='utf-8')
    keys = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        words = line.split()
        # principal, then options or the key; options hold no spaces in our file.
        rest = words[1:]
        if rest and not rest[0].startswith(('ssh-', 'ecdsa-', 'sk-')):
            options, rest = rest[0], rest[1:]
            namespaces = re.search(r'(?:^|,)namespaces="([^"]*)"', options)
            if namespaces and NAMESPACE not in namespaces.group(1).split(','):
                continue
        if len(rest) >= 2:
            keys.add((rest[0], rest[1]))
    return keys


def trusted(vault):
    """True when the vault holds a submission key that this release's submitters file trusts."""
    try:
        line = public_line(vault)
    except ListError:
        return False
    if line is None:
        return False
    kind, blob = line.split()[:2]
    return (kind, blob) in trusted_keys()


def create_key(vault):
    """Make the submission key entry (for a commit mutate); return its public line."""
    from .ssh_keys import generate, public_line as line
    from .writes import _append_entry
    if key_entry(vault) is not None:
        raise ListError('the vault already has a submission key')
    key, data = generate('ed25519')
    entry = _append_entry(vault, vault.root_group, {'title': KEY_TITLE, 'username': '', 'url': ''}, '',
                          notes=KEY_NOTES)
    entry.set_custom_property(KEY_MARKER, 'v1')
    entry.set_custom_property(KEY_PRIVATE, data.decode('ascii'), protect=True)
    public = line(key) + ' akdbx card processor submission key'
    entry.set_custom_property(KEY_PUBLIC, public)
    return public


# ----- signatures ------------------------------------------------------

def _string(value: bytes) -> bytes:
    return struct.pack('>I', len(value)) + value


def message(action, origin, when):
    """The exact signed text (``processor_records.message``)."""
    try:
        return _message(action, origin, when)
    except RecordError:
        raise ListError('invalid submission') from None


def sshsig(key, data: bytes) -> str:
    """An armored OpenSSH signature (PROTOCOL.sshsig) of ``data`` in our namespace, SHA-512."""
    from .ssh_keys import public_blob
    namespace = NAMESPACE.encode('ascii')
    signed = (b'SSHSIG' + _string(namespace) + _string(b'') + _string(b'sha512')
              + _string(hashlib.sha512(data).digest()))
    signature = _string(b'ssh-ed25519') + _string(key.sign(signed))
    blob = (b'SSHSIG' + struct.pack('>I', 1) + _string(public_blob(key)) + _string(namespace) + _string(b'')
            + _string(b'sha512') + _string(signature))
    text = base64.b64encode(blob).decode('ascii')
    body = '\n'.join(text[i:i + 70] for i in range(0, len(text), 70))
    return f'-----BEGIN SSH SIGNATURE-----\n{body}\n-----END SSH SIGNATURE-----'


def now_text(timestamp):
    return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def sign_submission(vault, action, origin, timestamp):
    """A signed submission record; call only after the user's master-password approval."""
    entry = key_entry(vault)
    if entry is None:
        raise ListError('the vault has no submission key')
    when = now_text(timestamp)
    key = _private_key(entry)
    try:
        signature = sshsig(key, message(action, origin, when))
    finally:
        key = None
    stamp = 'added' if action == 'add' else 'removed'
    return {'action': action, 'origin': origin, stamp: when, 'signature': signature}


def submission_state(vault, origin, remove):
    """Refuse a submission that cannot pass the repository's checks; return the action."""
    if processor_origin(origin) != origin:
        raise ListError('processor must be an exact HTTPS origin on a registrable domain, '
                        'such as https://pay.example.com')
    if not trusted(vault):
        raise ListError('this vault has no trusted submission key; '
                        'a trusted user\'s key must be in akdbx\'s card_processor_submitters file')
    if remove:
        # The repository's list decides (its CI refuses a removal of an origin it does not list): an
        # addition merged after this release can be withdrawn before it ships.
        return 'remove'
    if origin in PROCESSOR_ORIGINS:
        raise ListError('this processor is already on the built-in list')
    # The built-in list stays exact; any origin that the user's list covers (its site) may be sent.
    if not approved_covers(origin, vault_origins(vault)):
        raise ListError('send only a processor that is on your approved list in the vault')
    return 'add'
