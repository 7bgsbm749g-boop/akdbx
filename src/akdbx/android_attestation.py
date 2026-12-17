"""The attestation of the Android app's signing key.

The AKDBX app makes its signing key in the phone's secure hardware (a TEE or StrongBox), with a rule that each
use needs the user's biometric or screen lock, and sends the key's attestation: a certificate chain from one of
Google's attestation roots whose first certificate describes the key. The broker checks it once per pairing,
before the paired key can sign an operation. A paired key is then one that only the official AKDBX app on that
phone can use, and only after the user unlocks it there.

It does not prove that the phone's system is intact: a rooted phone with a leaked attestation key can describe a
key falsely. The broker does not fetch Google's revocation list for such leaked keys.
"""
from __future__ import annotations

import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import serialization

EXTENSION = x509.ObjectIdentifier('1.3.6.1.4.1.11129.2.1.17')
# SHA-256 of the public key (SubjectPublicKeyInfo) of each of Google's attestation roots, as
# https://android.googleapis.com/attestation/root lists them: the RSA root (every certificate of it has this key),
# the ECDSA P-384 root of 2025 and the ML-DSA-87 root of 2026.
ROOTS = frozenset({
    'feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae',
    '3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec',
    '448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1',
})
# The official app: its package name and the SHA-256 of its signing certificate (docs/android-provider.md).
APPS = {'org.akdbx.provider': bytes.fromhex('3b523259efe1de5602c5849b16e9418bcad6809b63265c7bab8ca71764f70c64')}
MAX_CHAIN = 8
MAX_AUTH_SECONDS = 120
LEVELS = {1: 'TEE', 2: 'StrongBox'}
BOOT = {0: 'verified', 1: 'self-signed', 2: 'unverified', 3: 'failed'}
# KeyMint authorization tags (keymaster_tag_t without its type bits) and values.
PURPOSE, ALGORITHM, EC_CURVE = 1, 2, 10
NO_AUTH_REQUIRED, USER_AUTH_TYPE, AUTH_TIMEOUT = 503, 504, 505
ROOT_OF_TRUST, APPLICATION_ID = 704, 709
SIGN, EC, P_256 = 2, 3, 1
PASSWORD, BIOMETRIC = 1, 2
UNIVERSAL, CONTEXT = 0x00, 0x80
INTEGER, OCTETS, NULL, ENUMERATED, SEQUENCE, SET, BOOLEAN = 2, 4, 5, 10, 16, 17, 1


class Refused(ValueError):
    """The chain does not show a key that the broker accepts; the text says why."""


def _read(data, start):
    """One DER element at ``start``: (class, constructed, tag number, content, end)."""
    try:
        first = data[start]
        number, at = first & 0x1f, start + 1
        if number == 0x1f:
            number = 0
            while True:
                byte = data[at]
                at += 1
                number = number << 7 | byte & 0x7f
                if not byte & 0x80:
                    break
                if number > 1 << 21:
                    raise Refused('the attestation has a tag that is too large')
        length = data[at]
        at += 1
        if length & 0x80:
            size = length & 0x7f
            if not 1 <= size <= 4:
                raise Refused('the attestation has a length that is not DER')
            length = int.from_bytes(data[at:at + size], 'big')
            at += size
    except IndexError:
        raise Refused('the attestation ends inside an element') from None
    end = at + length
    if end > len(data):
        raise Refused('the attestation ends inside an element')
    return first & 0xc0, bool(first & 0x20), number, data[at:end], end


def _items(data):
    items, at = [], 0
    while at < len(data):
        *item, at = _read(data, at)
        items.append(tuple(item))
    return items


def _one(data):
    items = _items(data)
    if len(items) != 1:
        raise Refused('the attestation has an unexpected structure')
    return items[0]


def _value(item, number):
    """The content of a universal element with tag ``number``."""
    kind, constructed, found, content = item
    if kind != UNIVERSAL or found != number or constructed != (number in (SEQUENCE, SET)):
        raise Refused('the attestation has an unexpected structure')
    return content


def _int(item, number=INTEGER):
    content = _value(item, number)
    if not content:
        raise Refused('the attestation has an empty number')
    return int.from_bytes(content, 'big', signed=True)


def _authorizations(content):
    """An AuthorizationList: each tag once, explicitly tagged in the context class."""
    found = {}
    for kind, constructed, number, inner in _items(content):
        if kind != CONTEXT or not constructed or number in found:
            raise Refused('the attestation has an unexpected authorization list')
        found[number] = _one(inner)
    return found


def _application(item):
    """(package names, signing certificate digests) of an AttestationApplicationId."""
    packages_item, digests_item = _items(_value(_one(_value(item, OCTETS)), SEQUENCE))
    packages = set()
    for package in _items(_value(packages_item, SET)):
        name, _version = _items(_value(package, SEQUENCE))
        packages.add(bytes(_value(name, OCTETS)).decode('utf-8', 'strict'))
    return packages, {bytes(_value(digest, OCTETS)) for digest in _items(_value(digests_item, SET))}


def key_description(certificate):
    """The fields of a certificate's KeyDescription that the check uses."""
    try:
        extension = certificate.extensions.get_extension_for_oid(EXTENSION)
    except x509.ExtensionNotFound:
        raise Refused('the first certificate has no key attestation') from None
    fields = _items(_value(_one(extension.value.value), SEQUENCE))
    if len(fields) < 8:
        raise Refused('the key attestation has too few fields')
    return {'level': _int(fields[1], ENUMERATED), 'keymint_level': _int(fields[3], ENUMERATED),
            'challenge': bytes(_value(fields[4], OCTETS)),
            'software': _authorizations(_value(fields[6], SEQUENCE)),
            'hardware': _authorizations(_value(fields[7], SEQUENCE))}


def _spki(certificate):
    return certificate.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)


def describe(chain, public, challenge, *, roots=ROOTS, apps=APPS, need_user=True, levels=LEVELS):
    """Check the attestation ``chain`` (DER certificates, the key's first) of the public key ``public``.

    Returns what the broker shows of the key; raises Refused with the reason otherwise. The keyword
    arguments are for tests: the defaults are the broker's rules.
    """
    try:
        return _describe(chain, public, challenge, roots, apps, need_user, levels)
    except Refused:
        raise
    except (ValueError, IndexError, KeyError, TypeError):
        raise Refused('the key attestation cannot be read') from None


def _describe(chain, public, challenge, roots, apps, need_user, levels):
    if not isinstance(chain, list) or not 2 <= len(chain) <= MAX_CHAIN:
        raise Refused(f'the attestation must have 2 to {MAX_CHAIN} certificates')
    try:
        certificates = [x509.load_der_x509_certificate(bytes(item)) for item in chain]
    except (TypeError, ValueError):
        raise Refused('a certificate of the attestation cannot be read') from None
    if _spki(certificates[0]) != public:
        raise Refused('the attestation describes another key')
    try:
        for child, parent in zip(certificates, certificates[1:]):
            child.verify_directly_issued_by(parent)
        certificates[-1].verify_directly_issued_by(certificates[-1])
    except Exception:
        raise Refused('the attestation chain is not signed in order') from None
    if hashlib.sha256(_spki(certificates[-1])).hexdigest() not in roots:
        raise Refused("the attestation does not come from Google's attestation roots")
    for certificate in certificates[1:]:
        try:
            certificate.extensions.get_extension_for_oid(EXTENSION)
        except x509.ExtensionNotFound:
            continue
        raise Refused('a certificate above the first describes a key of its own')
    description = key_description(certificates[0])
    level = levels.get(description['level'])
    if level is None or description['keymint_level'] != description['level']:
        raise Refused('the key is not in secure hardware (a TEE or StrongBox)')
    if description['challenge'] != challenge:
        raise Refused('the key was made for another broker')
    hardware, software = description['hardware'], description['software']
    purposes = {_int(item) for item in _items(_value(hardware[PURPOSE], SET))} if PURPOSE in hardware else set()
    if (SIGN not in purposes or ALGORITHM not in hardware or _int(hardware[ALGORITHM]) != EC
            or EC_CURVE not in hardware or _int(hardware[EC_CURVE]) != P_256):
        raise Refused('the key is not a P-256 signing key held by the secure hardware')
    if need_user:
        if NO_AUTH_REQUIRED in hardware or NO_AUTH_REQUIRED in software or USER_AUTH_TYPE not in hardware:
            raise Refused("the key can be used without the user's unlock")
        if not _int(hardware[USER_AUTH_TYPE]) & (PASSWORD | BIOMETRIC):
            raise Refused("the key can be used without the user's unlock")
        if AUTH_TIMEOUT in hardware and not 0 <= _int(hardware[AUTH_TIMEOUT]) <= MAX_AUTH_SECONDS:
            raise Refused(f"one unlock lets the key sign for more than {MAX_AUTH_SECONDS} seconds")
    application = hardware.get(APPLICATION_ID) or software.get(APPLICATION_ID)
    if apps is not None:
        if application is None:
            raise Refused('the attestation does not name the app')
        packages, digests = _application(application)
        if len(packages) != 1 or apps.get(next(iter(packages))) is None or digests != {apps[next(iter(packages))]}:
            raise Refused('the key belongs to another app or another signing certificate')
    boot = locked = None
    if ROOT_OF_TRUST in hardware:
        fields = _items(_value(hardware[ROOT_OF_TRUST], SEQUENCE))
        if len(fields) >= 3:
            locked = _value(fields[1], BOOLEAN) == b'\xff'
            boot = BOOT.get(_int(fields[2], ENUMERATED))
    return {'level': level, 'boot': boot, 'locked': locked}
