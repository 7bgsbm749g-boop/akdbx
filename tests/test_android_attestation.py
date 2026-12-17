"""The attestation check of the Android device key: a real phone's chain, and synthetic chains for each rule."""
import datetime
import hashlib
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from akdbx import android_attestation as att

FIXTURES = Path(__file__).parent / 'fixtures'
APP = 'org.akdbx.provider'
DIGEST = hashlib.sha256(b'synthetic signing certificate').digest()


# ----- DER for synthetic KeyDescriptions ------------------------------------------------------------------------------

def tlv(kind, constructed, number, content):
    first = kind | (0x20 if constructed else 0)
    if number < 31:
        head = bytes([first | number])
    else:
        parts = [number & 0x7f]
        number >>= 7
        while number:
            parts.append(0x80 | number & 0x7f)
            number >>= 7
        head = bytes([first | 0x1f, *reversed(parts)])
    size = len(content)
    head += bytes([size]) if size < 0x80 else bytes([0x80 | 2]) + size.to_bytes(2, 'big')
    return head + content


def integer(value, number=2):
    return tlv(0, False, number, value.to_bytes(max(1, (value.bit_length() + 8) // 8), 'big', signed=True))


def octets(value):
    return tlv(0, False, 4, value)


def sequence(*items):
    return tlv(0, True, 16, b''.join(items))


def set_of(*items):
    return tlv(0, True, 17, b''.join(items))


def tagged(number, inner):
    return tlv(0x80, True, number, inner)


def description(challenge, *, level=1, purposes=(2,), user=True, timeout=60, no_auth=False, package=APP,
                digests=(DIGEST,)):
    hardware = [tagged(1, set_of(*(integer(p) for p in purposes))), tagged(2, integer(3)), tagged(10, integer(1))]
    if no_auth:
        hardware.append(tagged(503, tlv(0, False, 5, b'')))
    if user:
        hardware.append(tagged(504, integer(3)))
    if timeout is not None:
        hardware.append(tagged(505, integer(timeout)))
    hardware.append(tagged(704, sequence(octets(bytes(32)), tlv(0, False, 1, b'\xff'), integer(0, 10),
                                         octets(bytes(32)))))
    application = sequence(set_of(sequence(octets(package.encode()), integer(1))),
                           set_of(*(octets(d) for d in digests)))
    software = [tagged(709, octets(application))]
    return sequence(integer(300), integer(level, 10), integer(300), integer(level, 10), octets(challenge),
                    octets(b''), sequence(*software), sequence(*hardware))


def _name(text):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def certificate(subject_key, issuer_key, subject, issuer, extension=None):
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer))
               .public_key(subject_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650)))
    if extension is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(att.EXTENSION, extension), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def spki(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class Phone:
    """A synthetic attestation root, a batch key under it, and the attested device keys of a phone."""

    def __init__(self):
        self.root = ec.generate_private_key(ec.SECP256R1())
        self.batch = ec.generate_private_key(ec.SECP256R1())
        self.roots = {hashlib.sha256(spki(self.root)).hexdigest()}
        self.apps = {APP: DIGEST}

    def chain(self, key, challenge, *, batch_extension=None, **values):
        return [certificate(key, self.batch, 'Android Keystore Key', 'batch', description(challenge, **values)),
                certificate(self.batch, self.root, 'batch', 'root', batch_extension),
                certificate(self.root, self.root, 'root', 'root')]

    def check(self, chain, key, challenge):
        return att.describe(chain, spki(key), challenge, roots=self.roots, apps=self.apps)


@pytest.fixture
def phone():
    return Phone()


# ----- a real phone ---------------------------------------------------------------------------------------------------

def _real_chain():
    text = (FIXTURES / 'android-attestation-tee.pem').read_bytes()
    return [x509.load_pem_x509_certificate(b'-----BEGIN CERTIFICATE-----' + part)
            for part in text.split(b'-----BEGIN CERTIFICATE-----')[1:]]


def test_the_pinned_roots_are_the_keys_of_googles_published_roots():
    roots = [x509.load_pem_x509_certificate(pem.encode())
             for pem in json.loads((FIXTURES / 'android-attestation-roots.json').read_text())]
    assert {hashlib.sha256(att._spki(root)).hexdigest() for root in roots} == att.ROOTS


def test_a_real_tee_chain_is_read_and_its_key_without_user_unlock_is_refused():
    certificates = _real_chain()
    chain = [c.public_bytes(serialization.Encoding.DER) for c in certificates]
    public = att._spki(certificates[0])
    # The phone's key works without a user unlock (noAuthRequired), and belongs to system packages.
    with pytest.raises(att.Refused, match="without the user's unlock"):
        att.describe(chain, public, b'abc')
    with pytest.raises(att.Refused, match='another app'):
        att.describe(chain, public, b'abc', need_user=False)
    # Its root certificate expired in 2026, but its key is Google's RSA root key: older phones keep such chains.
    assert att.describe(chain, public, b'abc', apps=None, need_user=False) == {
        'level': 'TEE', 'boot': 'unverified', 'locked': False}
    with pytest.raises(att.Refused, match='another broker'):
        att.describe(chain, public, b'abd', apps=None, need_user=False)


# ----- each rule ------------------------------------------------------------------------------------------------------

def test_a_key_of_the_app_in_secure_hardware_that_needs_the_user_is_accepted(phone):
    key = ec.generate_private_key(ec.SECP256R1())
    assert phone.check(phone.chain(key, b'challenge'), key, b'challenge') == {
        'level': 'TEE', 'boot': 'verified', 'locked': True}
    assert phone.check(phone.chain(key, b'challenge', level=2, timeout=None), key, b'challenge')['level'] == 'StrongBox'


@pytest.mark.parametrize('values, reason', [
    (dict(level=0), 'not in secure hardware'),
    (dict(user=False, timeout=None), "without the user's unlock"),
    (dict(no_auth=True), "without the user's unlock"),
    (dict(timeout=3600), 'more than 120 seconds'),
    (dict(purposes=(0,)), 'not a P-256 signing key'),
    (dict(package='org.example.other'), 'another app'),
    (dict(digests=(hashlib.sha256(b'other').digest(),)), 'another app'),
    (dict(digests=(DIGEST, hashlib.sha256(b'other').digest())), 'another app'),
])
def test_a_key_that_breaks_a_rule_is_refused(phone, values, reason):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(att.Refused, match=reason):
        phone.check(phone.chain(key, b'challenge', **values), key, b'challenge')


def test_a_chain_of_another_key_root_or_order_is_refused(phone):
    key, other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    chain = phone.chain(key, b'challenge')
    with pytest.raises(att.Refused, match='another key'):
        phone.check(chain, other, b'challenge')
    with pytest.raises(att.Refused, match='another broker'):
        phone.check(chain, key, b'other challenge')
    with pytest.raises(att.Refused, match="Google's attestation roots"):
        att.describe(chain, spki(key), b'challenge')
    with pytest.raises(att.Refused, match='not signed in order'):
        phone.check([chain[0], chain[2], chain[1]], key, b'challenge')
    with pytest.raises(att.Refused, match='2 to 8'):
        phone.check(chain[:1], key, b'challenge')
    with pytest.raises(att.Refused, match='cannot be read'):
        phone.check([chain[0], b'not a certificate', chain[2]], key, b'challenge')
    # A batch certificate that describes a key of its own (a key that attests other keys) is refused.
    attesting = phone.chain(key, b'challenge', batch_extension=description(b'challenge'))
    with pytest.raises(att.Refused, match='describes a key of its own'):
        phone.check(attesting, key, b'challenge')


def test_a_damaged_key_description_is_refused_without_an_error_of_another_kind(phone):
    key = ec.generate_private_key(ec.SECP256R1())
    good = description(b'challenge')
    for cut in (1, 5, len(good) // 2, len(good) - 1):
        chain = [certificate(key, phone.batch, 'k', 'batch', good[:cut]), *phone.chain(key, b'challenge')[1:]]
        with pytest.raises(att.Refused):
            phone.check(chain, key, b'challenge')
