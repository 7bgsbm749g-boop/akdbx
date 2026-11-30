"""SSH keys held in the vault: KeeAgent-compatible records, signing and generation.

A key is an entry with a ``KeeAgent.settings`` attachment, the format that
KeePassXC and KeeAgent use. The settings name a second attachment that holds
the private key (OpenSSH or PEM). An encrypted key opens with the entry's
password, as in KeePassXC. The broker offers a key to SSH clients only when
its settings allow agent use and it has no constraint that the broker cannot
enforce (confirmation or destination constraints).

The private key never leaves the broker: callers get the public key, the
fingerprint and signatures, never the key or its passphrase.
"""
from __future__ import annotations

import base64
import hashlib
import struct
import threading
from dataclasses import dataclass, field

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .versions import active_entries, binary_pool

SSH_PROTOCOL = 1
SETTINGS_NAME = 'KeeAgent.settings'
MAX_SETTINGS_BYTES = 16 * 1024
MAX_KEY_BYTES = 64 * 1024
MAX_KEYS = 64
MIN_RSA_BITS = 2048
KEY_TYPES = ('ed25519', 'ecdsa-p256', 'rsa-4096')
DEFAULT_ATTACHMENT = {'ed25519': 'id_ed25519', 'ecdsa-p256': 'id_ecdsa', 'rsa-4096': 'id_rsa'}

# Agent sign-request flags (draft-ietf-sshm-ssh-agent).
RSA_SHA2_256 = 2
RSA_SHA2_512 = 4

_CURVES = {'secp256r1': ('nistp256', hashes.SHA256), 'secp384r1': ('nistp384', hashes.SHA384),
           'secp521r1': ('nistp521', hashes.SHA512)}


class SshKeyError(ValueError):
    """A fixed, secret-free reason why a key is not usable."""


def ssh_string(value: bytes) -> bytes:
    return struct.pack('>I', len(value)) + value


def _mpint(value: int) -> bytes:
    if value == 0:
        return ssh_string(b'')
    raw = value.to_bytes((value.bit_length() + 8) // 8, 'big')
    return ssh_string(raw)


def capabilities() -> dict:
    return {'ssh_key_protocol': SSH_PROTOCOL, 'ssh_key_types': list(KEY_TYPES)}


def _text(element, name):
    found = element.find(name)
    return (found.text or '').strip() if found is not None else ''


def _flag(element, name, default=False):
    value = _text(element, name).casefold()
    if not value:
        return default
    if value in {'true', '1'}:
        return True
    if value in {'false', '0'}:
        return False
    raise SshKeyError('KeeAgent settings are invalid')


def parse_settings(data: bytes) -> dict:
    """Read the KeeAgent settings that decide whether and how a key is offered.

    KeePassXC writes UTF-16 with a byte order mark; other tools write UTF-8.
    The parser resolves no entities and loads no external documents.
    """
    if not isinstance(data, bytes) or not data or len(data) > MAX_SETTINGS_BYTES:
        raise SshKeyError('KeeAgent settings are missing or too large')
    from lxml import etree
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                             remove_comments=True)
    try:
        root = etree.fromstring(data, parser)
    except etree.XMLSyntaxError:
        raise SshKeyError('KeeAgent settings are invalid') from None
    # KeeAgent settings never have a document type; refuse any, with its entities.
    if root is None or root.tag != 'EntrySettings' or root.getroottree().docinfo.doctype:
        raise SshKeyError('KeeAgent settings are invalid')
    location = root.find('Location')
    return {
        'allow': _flag(root, 'AllowUseOfSshKey'),
        'confirm': _flag(root, 'UseConfirmConstraintWhenAdding'),
        'destination': _flag(root, 'UseDestinationConstraintWhenAdding'),
        'lifetime': _flag(root, 'UseLifetimeConstraintWhenAdding'),
        # KeeAgent's default is on; KeePassXC writes the value explicitly.
        'at_open': _flag(root, 'AddAtDatabaseOpen', default=True),
        'location': (_text(location, 'SelectedType') if location is not None else '') or 'attachment',
        'attachment': _text(location, 'AttachmentName') if location is not None else '',
    }


def settings_xml(attachment_name: str) -> bytes:
    """KeeAgent settings for a broker-generated key: agent use on, no constraints."""
    from xml.sax.saxutils import escape
    text = ('<?xml version="1.0" encoding="UTF-16"?>\n'
            '<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
            '  <AllowUseOfSshKey>true</AllowUseOfSshKey>\n'
            '  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>\n'
            '  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>\n'
            '  <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\n'
            '  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\n'
            '  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>\n'
            '  <Location>\n'
            '    <SelectedType>attachment</SelectedType>\n'
            f'    <AttachmentName>{escape(attachment_name)}</AttachmentName>\n'
            '    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>\n'
            '    <FileName />\n'
            '  </Location>\n'
            '</EntrySettings>\n')
    return text.encode('utf-16')


def _attachments(entry, pool) -> dict:
    """Map attachment names to bytes; a repeated name makes that name unusable."""
    found, repeated = {}, set()
    for node in entry._element.findall('Binary'):
        name = node.findtext('Key')
        value = node.find('Value')
        if not isinstance(name, str) or value is None:
            continue
        try:
            data = pool[int(value.get('Ref'))]
        except (KeyError, TypeError, ValueError):
            continue
        if name in found:
            repeated.add(name)
        found[name] = data
    for name in repeated:
        found.pop(name)
    return found


def is_ssh_key(entry) -> bool:
    return any(node.findtext('Key') == SETTINGS_NAME for node in entry._element.findall('Binary'))


def load_private_key(data: bytes, passphrase: str | None):
    """Open an OpenSSH or PEM private key; refuse unsupported or weak keys."""
    if not data or len(data) > MAX_KEY_BYTES:
        raise SshKeyError('private key attachment is missing or too large')
    secret = passphrase.encode('utf-8') if passphrase else None
    key = None
    for loader in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        for password in ((None, secret) if secret else (None,)):
            try:
                key = loader(data, password=password)
                break
            except TypeError:
                # Encrypted key without a password, or a password for a plain key.
                continue
            except UnsupportedAlgorithm:
                raise SshKeyError('private key uses an unsupported algorithm or encryption '
                                  '(encrypted OpenSSH keys need the bcrypt package)') from None
            except ValueError:
                continue
        if key is not None:
            break
    if key is None:
        raise SshKeyError('private key could not be opened with the entry password')
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size < MIN_RSA_BITS:
        raise SshKeyError(f'RSA keys shorter than {MIN_RSA_BITS} bits are refused')
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name not in _CURVES:
        raise SshKeyError('ECDSA curve is not supported')
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey)):
        raise SshKeyError('key type is not supported; use Ed25519, ECDSA or RSA')
    return key


def public_line(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                         serialization.PublicFormat.OpenSSH).decode('ascii')


def public_blob(key) -> bytes:
    return base64.b64decode(public_line(key).split()[1])


def fingerprint(blob: bytes) -> str:
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode('ascii').rstrip('=')


def key_type(key) -> str:
    return public_line(key).split()[0]


def sign(key, data: bytes, flags: int) -> bytes:
    """An agent signature blob: string(algorithm) string(signature)."""
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return ssh_string(b'ssh-ed25519') + ssh_string(key.sign(data))
    if isinstance(key, ec.EllipticCurvePrivateKey):
        name, digest = _CURVES[key.curve.name]
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(digest())))
        return ssh_string(b'ecdsa-sha2-' + name.encode()) + ssh_string(_mpint(r) + _mpint(s))
    if isinstance(key, rsa.RSAPrivateKey):
        if flags & RSA_SHA2_512:
            algorithm, digest = b'rsa-sha2-512', hashes.SHA512()
        elif flags & RSA_SHA2_256:
            algorithm, digest = b'rsa-sha2-256', hashes.SHA256()
        else:
            algorithm, digest = b'ssh-rsa', hashes.SHA1()
        return ssh_string(algorithm) + ssh_string(key.sign(data, padding.PKCS1v15(), digest))
    raise SshKeyError('key type is not supported')


def generate(kind: str):
    """A new private key and its OpenSSH private-key file (unencrypted; the vault encrypts it)."""
    if kind == 'ed25519':
        key = ed25519.Ed25519PrivateKey.generate()
    elif kind == 'ecdsa-p256':
        key = ec.generate_private_key(ec.SECP256R1())
    elif kind == 'rsa-4096':
        key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    else:
        raise SshKeyError('key type must be ' + ', '.join(KEY_TYPES))
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption())
    return key, data


@dataclass(frozen=True)
class VaultKey:
    """One SSH-key entry: public metadata, and the private key when it is offered."""
    uuid: object
    title: str
    group: str
    attachment: str
    offered: bool
    reason: str = ''
    blob: bytes = b''
    public_key: str = ''
    private: object = field(default=None, repr=False, compare=False)

    def describe(self) -> dict:
        result = {'title': self.title, 'group': self.group, 'attachment': self.attachment,
                  'agent': self.offered}
        if self.blob:
            result.update(type=self.public_key.split()[0], fingerprint=fingerprint(self.blob),
                          public_key=self.public_key)
        if self.reason:
            result['reason'] = self.reason
        return result


def _read_entry(entry, pool) -> VaultKey:
    path = list(entry.path) if isinstance(entry.path, (list, tuple)) else []
    title = entry.title if isinstance(entry.title, str) else ''
    group = '/'.join(p for p in path[:-1] if isinstance(p, str))
    attachments = _attachments(entry, pool)
    base = dict(uuid=entry.uuid, title=title, group=group, attachment='')
    try:
        settings = parse_settings(attachments.get(SETTINGS_NAME, b''))
    except SshKeyError as exc:
        return VaultKey(**base, offered=False, reason=str(exc))
    base['attachment'] = settings['attachment']
    if settings['location'] != 'attachment':
        return VaultKey(**base, offered=False, reason='key file outside the vault; only attachments are used')
    data = attachments.get(settings['attachment']) if settings['attachment'] else None
    if not data:
        return VaultKey(**base, offered=False, reason='private key attachment is missing or repeated')
    try:
        private = load_private_key(data, entry.password if isinstance(entry.password, str) else None)
    except SshKeyError as exc:
        return VaultKey(**base, offered=False, reason=str(exc))
    blob, line = public_blob(private), public_line(private)
    reason = ''
    if not settings['allow']:
        reason = 'agent use is off in the KeeAgent settings'
    elif settings['confirm']:
        reason = 'the key asks for a confirmation on each use, which the broker cannot show'
    elif settings['destination']:
        reason = 'the key has destination constraints, which the broker does not enforce'
    elif settings['lifetime']:
        reason = 'the key has a lifetime limit in the agent, which the broker does not enforce'
    elif not settings['at_open']:
        reason = ('the key is added to the agent only by hand; turn on "Add key to agent when database is '
                  'opened" to use it through akdbx')
    return VaultKey(**base, offered=not reason, reason=reason, blob=blob, public_key=line,
                    private=private if not reason else None)


def _recycle_bin_uuid(vault):
    """The vault's recycle bin group UUID, or None."""
    try:
        group = vault.recyclebin_group
    except Exception:
        return None
    return group.uuid if group is not None and not group.is_root_group else None


def _in_group(entry, uuid) -> bool:
    group = getattr(entry, 'group', None)
    while uuid is not None and group is not None:
        if group.uuid == uuid:
            return True
        group = getattr(group, 'parentgroup', None)
    return False


class SshKeys:
    """The broker's SSH keys, read once per unlocked vault revision."""

    def __init__(self, broker):
        self.broker = broker
        self._lock = threading.Lock()
        self._vault = None
        self._keys: tuple[VaultKey, ...] = ()

    def clear(self) -> None:
        with self._lock:
            self._vault = None
            self._keys = ()

    def keys(self) -> tuple[VaultKey, ...]:
        with self.broker._state_lock:
            vault = self.broker.vault
        if vault is None:
            return ()
        with self._lock:
            if self._vault is vault:
                return self._keys
        pool = binary_pool(vault)
        # Deleted entries stay in the recycle bin; KeePassXC 2.7.8+ offers none of them either.
        recycle_bin = _recycle_bin_uuid(vault)
        found = []
        for entry in active_entries(vault):
            try:
                if not is_ssh_key(entry) or _in_group(entry, recycle_bin):
                    continue
                found.append(_read_entry(entry, pool))
            except Exception:
                continue
            if len(found) >= MAX_KEYS:
                break
        keys = tuple(found)
        with self._lock:
            # A lock or a save while reading replaced the vault: keep nothing.
            with self.broker._state_lock:
                current = self.broker.vault
            if current is vault:
                self._vault, self._keys = vault, keys
        return keys

    def offered(self) -> list[VaultKey]:
        seen, result = set(), []
        for key in self.keys():
            if key.offered and key.blob not in seen:
                seen.add(key.blob)
                result.append(key)
        return result

    def identities(self) -> list[tuple[bytes, str]]:
        return [(key.blob, key.title or fingerprint(key.blob)) for key in self.offered()]

    def sign(self, blob: bytes, data: bytes, flags: int) -> bytes | None:
        for key in self.offered():
            if key.blob == blob:
                return sign(key.private, data, flags)
        return None

    def list(self, request) -> dict:
        if set(request) != {'action'}:
            return {'ok': False, 'error': 'ssh-list takes no arguments'}
        from .ssh_agent import capabilities as agent_capabilities
        keys = [key.describe() for key in self.keys()]
        return {'ok': True, 'keys': keys, **agent_capabilities(self.broker.ssh_agent_endpoint)}

    def generate(self, request) -> dict:
        """Create a new key entry; return only its public key and fingerprint.

        The key is saved as KeeAgent attachments, so KeePassXC shows and uses
        it too. The private key file is unencrypted inside the encrypted vault.
        """
        import unicodedata
        from .persistence import SaveError
        from .writes import MAX_TITLE_BYTES, WriteError, _append_entry, group_for
        allowed = {'action', 'ssh_key_protocol', 'title', 'group', 'username', 'key_type'}
        if (set(request) - {'username'} != allowed - {'username'}
                or type(request.get('ssh_key_protocol')) is not int or request['ssh_key_protocol'] != SSH_PROTOCOL):
            return {'ok': False, 'error': 'ssh-generate takes title, group, key_type, optional username and protocol 1'}
        title, group, username = request.get('title'), request.get('group'), request.get('username', '')
        kind = request.get('key_type')

        def text(value, limit):
            return (isinstance(value, str) and len(value.encode('utf-8')) <= limit
                    and not any(unicodedata.category(c) in {'Cc', 'Zl', 'Zp'} for c in value))

        if not text(title, MAX_TITLE_BYTES) or not title.strip() or title != title.strip():
            return {'ok': False, 'error': 'invalid title'}
        if not text(group, 4096) or not text(username, 4096):
            return {'ok': False, 'error': 'invalid group or username'}
        if kind not in KEY_TYPES:
            return {'ok': False, 'error': 'key_type must be ' + ', '.join(KEY_TYPES)}
        writes = self.broker.writes
        try:
            writes._require_available()
        except WriteError as exc:
            return {'ok': False, 'error': str(exc)}
        if len(self.keys()) >= MAX_KEYS:
            return {'ok': False, 'error': f'the vault already has {MAX_KEYS} SSH-key entries, the most akdbx reads'}
        vault = self.broker.vault
        attachment = DEFAULT_ATTACHMENT[kind]

        def destination(candidate):
            target = group_for(candidate, group)
            if any((e.title or '') == title and getattr(e, 'group', None) is not None and e.group.uuid == target.uuid
                   for e in active_entries(candidate)):
                raise WriteError('an entry with this title already exists in that group')
            return target

        try:
            destination(vault)
        except WriteError as exc:
            return {'ok': False, 'error': str(exc)}
        private, data = generate(kind)
        blob = public_blob(private)
        created = {}

        def mutate(candidate):
            entry = _append_entry(candidate, destination(candidate),
                                  {'title': title, 'username': username, 'url': ''}, '')
            entry.add_attachment(candidate.add_binary(data, compressed=True, protected=True), attachment)
            entry.add_attachment(candidate.add_binary(settings_xml(attachment), compressed=True, protected=False),
                                 SETTINGS_NAME)
            created['uuid'] = entry.uuid

        def verify_saved(candidate):
            entries = [e for e in active_entries(candidate) if e.uuid == created.get('uuid')]
            if len(entries) != 1:
                raise WriteError('SSH key save verification failed; vault update not confirmed')
            saved = _read_entry(entries[0], binary_pool(candidate))
            if not saved.offered or saved.blob != blob:
                raise WriteError('SSH key save verification failed; vault update not confirmed')

        try:
            self.broker.vault = vault._akdbx_store.commit(vault, mutate, verify_candidate=verify_saved)
        except (SaveError, WriteError) as exc:
            return {'ok': False, 'error': str(exc)}
        except Exception:
            return {'ok': False, 'error': 'save failed; vault update not confirmed'}
        finally:
            data = private = None
        writes.invalidate_revision()
        line = line_from_blob(blob)
        return {'ok': True, 'state': 'saved', 'title': title, 'group': group, 'attachment': attachment,
                'type': line.split()[0], 'fingerprint': fingerprint(blob), 'public_key': line}


def line_from_blob(blob: bytes) -> str:
    """The OpenSSH public-key line of a wire-format key blob."""
    length = struct.unpack('>I', blob[:4])[0]
    return blob[4:4 + length].decode('ascii') + ' ' + base64.b64encode(blob).decode('ascii')
