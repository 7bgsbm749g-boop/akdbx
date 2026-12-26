"""Real loopback TLS and KDBX, synthetic device and relying party."""
import base64
import functools
import hashlib
from http.client import HTTPSConnection
import io
import json
import os
import shutil
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlsplit, urlencode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
from pykeepass import PyKeePass

from akdbx import android_attestation, android_remote, mobile, passkeys as pk
from akdbx.broker import Broker
from akdbx.broker_identity import Identity
from akdbx.local_https import start_local_unlock_server
from akdbx.pairing_notifications import PairingNotifications
from akdbx.versions import live_entries
from test_android_attestation import Phone
from test_broker import RecordingTyper
from test_local_https import free_port, get, post
from test_web_unlock import wait_for
from test_windows_unlock import certificates  # noqa: F401
from test_writes import MASTER, template  # noqa: F401

RP = 'example.com'
WEB = 'https://login.example.com'
APP = 'android:apk-key-hash:' + pk.b64url(hashlib.sha256(b'test certificate').digest())


KEY = {'level': 'TEE', 'boot': 'verified', 'locked': True}


class Device:
    def __init__(self, broker, server, cert):
        self.broker, self.server, self.cert = broker, server, cert
        self.key = pk.new_key()
        public = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public = pk.b64url(public)
        self.code = hashlib.sha256(mobile.DOMAIN + server.context.mobile_tls_key + public).hexdigest()[:32]
        # The key's attestation from a synthetic root that the broker trusts in these tests.
        self.phone = Phone()
        challenge = hashlib.sha256(mobile.DOMAIN + server.context.mobile_tls_key).digest()
        self.chain = [pk.b64url(c) for c in self.phone.chain(self.key, challenge)]
        broker.mobile.attest = functools.partial(android_attestation.describe, roots=self.phone.roots,
                                                 apps=self.phone.apps)

    def pair(self, **rights):
        receipt = self.broker.dispatch(dict(action='android-pair', device=self.code, **rights))
        url = urlsplit(receipt['pairing_url'])
        return url.path + '?' + url.query

    def approve(self, path, password=MASTER, attest=True):
        code, self.page = post(self.server.server_port, self.cert, path,
                               urlencode(dict(password=password, confirmed='yes')),
                               urlsplit(self.server.local_origin).netloc, self.server.local_origin)
        if code == 200 and attest:
            # The app's first call after an approval: the status with the key's attestation.
            assert self.call(kind='status', attestation=self.chain)['key'] == KEY
        return code

    def send(self, body, headers=None):
        conn = HTTPSConnection('localhost', self.server.server_port,
                               context=ssl.create_default_context(cafile=str(self.cert)), timeout=15)
        try:
            conn.request('POST', mobile.API, json.dumps(body), {'Content-Type': 'application/json', **(headers or {})})
            response = conn.getresponse()
            # OkHttp must not pool a connection after the broker closed it.
            assert response.getheader('Connection') == 'close'
            assert response.getheader('Cache-Control') == 'no-store'
            return json.loads(response.read())
        finally:
            conn.close()

    def signed(self, request):
        nonce = self.send(dict(public=self.public))['nonce']
        message = json.dumps(dict(request, nonce=nonce))
        sig = self.key.sign(mobile.DOMAIN + message.encode(), ec.ECDSA(hashes.SHA256()))
        return dict(public=self.public, message=message, signature=pk.b64url(sig))

    def call(self, **request):
        return self.send(self.signed(request))


@pytest.fixture
def device(tmp_path, certificates, template):  # noqa: F811
    cert, key = certificates
    key.chmod(0o600)
    database = tmp_path / 'test.kdbx'
    shutil.copyfile(template, database)
    vault = PyKeePass(str(database), password=MASTER)
    entry = vault.add_entry(vault.root_group, 'Mobile test', 'mobile-test', 'test-password', url=WEB)
    entry.otp = 'otpauth://totp/Mobile?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'  # RFC 6238 test key
    vault.save()
    broker = Broker(None, RecordingTyper())
    server, _ = start_local_unlock_server(broker, database, None, f'https://localhost:{free_port()}', cert, key)
    try:
        d = Device(broker, server, cert)
        d.database = database
        yield d
    finally:
        server.shutdown()
        server.server_close()
        broker.pairing_notifications.close()


def test_android_pairing_resumes_only_the_matching_device(device, tmp_path, capsys):
    from akdbx import android_cli, cli, pairing_cli
    d = device
    sent = []
    callback = tmp_path / 'callback'
    url = 'https://callback.example/one-shot'
    callback.write_text(url)
    callback.chmod(0o600)
    d.broker.pairing_notifications.close()
    d.broker.pairing_notifications = PairingNotifications(sender=lambda *args: sent.append(args))
    parser = cli.parser()
    code = '-'.join(d.code[i:i+4] for i in range(0, 32, 4)).upper()

    def run(*argv):
        args = parser.parse_args(argv)
        command = android_cli if args.command == 'android' else pairing_cli
        assert command.run(args, d.broker.dispatch) == 0
        output = capsys.readouterr().out
        assert url not in output
        return json.loads(output)

    def status():
        return run('android', 'pairing-status', code)

    def subscribe(*flags):
        return run('subscribe-pairing', '--webhook-url-file', str(callback), *flags)

    def delivered(key):
        wait_for(lambda: d.broker.pairing_notifications.status(key)['state'] == 'delivered')
        assert run('pairing-subscription-status', key)['browser'] is None
        dest, payload = sent[-1]
        assert dest == url
        assert payload == dict(event='akdbx.android-paired', event_id=payload['event_id'], subscription_id=key)

    path = d.pair(register=False, passwords=False)
    assert status() == dict(ok=True, device=d.code, pending=True, paired=False, register=False, passwords=False)
    browser = subscribe()
    other = subscribe('--code', 'ab' * 16)
    first = subscribe('--code', code)
    assert first['state'] == 'subscribed' and first['code'] == d.code and first['expires_in'] is None
    assert d.approve(path, 'wrong') == 401
    assert not sent
    assert d.approve(path) == 200
    delivered(first['subscription_id'])
    for receipt in (browser, other):
        assert run('unsubscribe-pairing', receipt['subscription_id'])['state'] == 'cancelled'

    # Already unlocked, with an older approval still active.
    short = d.broker.mobile.announce(d.code)['code']
    receipt = run('android', 'pair', short)
    assert receipt['device'] == d.code and receipt['code'] == short
    page = urlsplit(receipt['pairing_url'])
    path = page.path + '?' + page.query
    url += '/replacement'
    callback.write_text(url)
    replacement = subscribe('--code', receipt['device'])
    assert replacement['state'] == 'subscribed'
    assert status() == dict(ok=True, device=d.code, pending=True, paired=True, register=False, passwords=False)
    assert run('android', 'pairing-status', short) == status()
    assert d.approve(path) == 200
    delivered(replacement['subscription_id'])
    assert status() == dict(ok=True, device=d.code, pending=False, paired=True, register=True, passwords=True)

    # The user approved before a fresh subscription arrived.
    url += '/late'
    callback.write_text(url)
    late = subscribe('--code', code)
    delivered(late['subscription_id'])
    assert len(sent) == 3
    d.broker.lock()
    assert status() == dict(ok=True, device=d.code, pending=False, paired=False, register=False, passwords=False)


def test_android_pairing_wait_survives_restart_and_concurrent_approval(device, tmp_path):
    d = device
    state = tmp_path / 'private' / 'pairings'
    state.parent.mkdir(mode=0o700)
    sent = []
    request = dict(action='subscribe-pairing', code=d.code, notification_protocol=1,
                   webhook_url='https://callback.example/first')
    d.broker.pairing_notifications.close()

    def manager():
        return PairingNotifications(state_path=state, sender=lambda url, body: sent.append(body))

    d.broker.pairing_notifications = manager()
    first = d.broker.dispatch(request)
    d.broker.pairing_notifications.close()
    restored = d.broker.pairing_notifications = manager()
    assert restored.status(first['subscription_id'])['state'] == 'subscribed'
    restored.publish_paired('ABCD-EFGH', 'chrome')
    # Unlock and approve another device. Neither event satisfies this wait.
    other = Device(d.broker, d.server, d.cert)
    assert other.approve(other.pair()) == 200
    assert restored.status(first['subscription_id'])['state'] == 'subscribed'
    token = d.pair().split('?token=')[1]
    barrier = threading.Barrier(2, timeout=5)

    def subscribe():
        barrier.wait()
        return d.broker.dispatch(dict(request, webhook_url='https://callback.example/second'))

    with ThreadPoolExecutor(max_workers=1) as pool:
        second = pool.submit(subscribe)
        barrier.wait()
        assert d.broker.mobile.approve(token)
        keys = {first['subscription_id'], second.result(timeout=5)['subscription_id']}
    wait_for(lambda: all(restored.status(key)['state'] == 'delivered' for key in keys))
    assert len(sent) == 2 and {body['subscription_id'] for body in sent} == keys
    assert all(body['event'] == 'akdbx.android-paired' for body in sent)


def test_lock_stops_reporting_approval_before_grants_are_removed(device, monkeypatch):
    broker = device.broker
    assert device.approve(device.pair()) == 200
    sent = []
    broker.pairing_notifications.close()
    broker.pairing_notifications = PairingNotifications(sender=lambda *args: sent.append(args))
    revoke = broker.mobile.revoke_pairings
    observed = {}

    def during_lock(*, all_devices):
        assert broker.locked and device.code in broker.mobile.grants
        observed['status'] = broker.dispatch(dict(action='android-pairing-status', device=device.code))
        observed['wait'] = broker.dispatch(dict(action='subscribe-pairing', code=device.code,
                                                notification_protocol=1, webhook_url='https://callback.example/lock'))
        revoke(all_devices=all_devices)

    monkeypatch.setattr(broker.mobile, 'revoke_pairings', during_lock)
    broker.lock()
    assert observed['status'] == dict(ok=True, device=device.code, paired=False, pending=False,
                                      register=False, passwords=False)
    assert observed['wait']['state'] == 'subscribed' and not sent


def test_late_pairing_wait_during_work_that_renews_the_idle_deadline(device):
    broker = device.broker
    assert device.approve(device.pair()) == 200
    sent = []
    broker.pairing_notifications.close()
    broker.pairing_notifications = PairingNotifications(sender=lambda url, body: sent.append(body))

    def work():
        with broker.session.condition:
            broker.session.deadline = 0
        return broker.dispatch(dict(action='subscribe-pairing', code=device.code, notification_protocol=1,
                                    webhook_url='https://callback.example/late'))

    receipt = broker.session.run(work, pytest.fail)
    assert not broker.session.due()
    wait_for(lambda: broker.pairing_notifications.status(receipt['subscription_id'])['state'] == 'delivered')
    assert [event['event'] for event in sent] == ['akdbx.android-paired']


def test_browser_only_broker_refused_before_reading_android_callback(capsys):
    from akdbx import cli, pairing_cli
    from akdbx.pairing_notifications import capabilities
    calls = []

    def old_broker(request):
        calls.append(request['action'])
        return dict(ok=True, **capabilities()) if request['action'] == 'ping' else dict(ok=False)

    args = cli.parser().parse_args(['subscribe-pairing', '--code', 'ab' * 16, '--webhook-url-file', '/absent'])
    assert pairing_cli.run(args, old_broker) == 1
    assert 'subscription not sent' in capsys.readouterr().out
    assert calls == ['ping', 'android-pairing-status']


def test_enrollment_grants_replay_and_lock(device):
    d = device
    assert d.send(dict(public=d.public)) == mobile.DENIED
    path = d.pair(register=False, passwords=False)
    assert d.approve(path, 'wrong') == 401
    assert d.approve(path) == 200 and d.approve(path) == 404
    assert d.call(kind='status') == dict(ok=True, register=False, passwords=False, key=KEY)
    assert d.call(kind='password', origin=WEB) == mobile.DENIED
    path = d.pair()
    code, page = get(d.server.server_port, d.cert, path, urlsplit(d.server.local_origin).netloc)
    assert code == 200 and (b'<li>Sign in with passkeys</li><li>Create passkeys</li>'
                            b'<li>Receive passwords and authenticator codes</li>') in page
    assert d.call(kind='status') == dict(ok=True, register=False, passwords=False, key=KEY)
    assert d.approve(path) == 200
    assert d.call(kind='status') == dict(ok=True, register=True, passwords=True, key=KEY)
    body = d.signed(dict(kind='password', origin=WEB))
    assert d.send(body, {'Origin': 'https://other.example'}) == mobile.DENIED
    assert d.send(dict(body, message=body['message'] + ' ')) == mobile.DENIED
    reply = d.send(body)
    assert 'test-password' not in json.dumps(reply)
    selection = next(c['selection'] for c in reply['choices'] if c['username'] == 'mobile-test')
    assert d.send(body) == mobile.DENIED
    assert d.call(kind='password', origin='https://other.example', selection=selection) == mobile.DENIED
    assert d.call(kind='password', origin=WEB, selection=selection)['password'] == 'test-password'
    assert d.call(kind='password', origin=WEB, selection=selection) == mobile.DENIED
    pending = d.signed(dict(kind='password', origin=WEB, selection=selection))
    assert d.broker.dispatch(dict(action='android-unpair', device=d.code))['ok']
    assert d.send(pending) == mobile.DENIED
    assert d.approve(d.pair()) == 200
    d.broker.lock()
    assert d.send(dict(public=d.public)) == mobile.DENIED


def test_native_registration_and_browser_assertion(device):
    d = device
    assert d.approve(d.pair()) == 200
    rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name='Test'), verify_origin={APP, WEB}.__contains__)
    opts, state = rp.register_begin(PublicKeyCredentialUserEntity(id=b'1234', name='Alice'))
    create = dict(kind='create', origin=APP, options=json.dumps(dict(opts.public_key)))
    result = d.call(**create)
    assert 'PRIVATE KEY' not in json.dumps(result)
    cred = rp.register_complete(state, result['credential']).credential_data
    assert not d.broker.fill_log.lines  # a registration delivers no secret
    assert d.call(**create) == mobile.DENIED
    opts, state = rp.authenticate_begin([cred])
    data = pk.client_data_json('webauthn.get', opts.public_key.challenge, WEB) + b' '
    request = dict(kind='get', origin=WEB, options=json.dumps(dict(opts.public_key)),
                   hash=pk.b64url(hashlib.sha256(data).digest()))
    assert d.call(**dict(request, origin='https://unrelated.test')) == mobile.DENIED
    ref = d.call(**request)['choices'][0]['selection']
    assert d.call(**dict(request, hash=pk.b64url(bytes(32))), selection=ref) == mobile.DENIED
    reply = d.call(**request, selection=ref)['credential']
    line = dict(d.broker.fill_log.lines[-1])
    assert line['mode'] == 'passkey' and line['route'] == mobile.PHONE_ROUTE and line['outcome'] == 'filled'
    assert reply['response']['signature'] not in json.dumps(line)
    reply['response']['clientDataJSON'] = pk.b64url(data)
    assert rp.authenticate_complete(state, [cred], reply) == cred


def test_unpair_waits_for_a_registration_that_already_runs(device, monkeypatch):
    d = device
    assert d.approve(d.pair(register=True)) == 200
    rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name='Test'), verify_origin=APP.__eq__)
    opts, _ = rp.register_begin(PublicKeyCredentialUserEntity(id=b'1234', name='Alice'))
    save, saving, resume = d.broker.passkey_window._save, threading.Event(), threading.Event()

    def slow(*args, **options):
        saving.set()
        assert resume.wait(10)
        return save(*args, **options)
    monkeypatch.setattr(d.broker.passkey_window, '_save', slow)
    with ThreadPoolExecutor(2) as pool:
        created = pool.submit(d.call, kind='create', origin=APP, options=json.dumps(dict(opts.public_key)))
        assert saving.wait(10)
        unpaired = pool.submit(d.broker.dispatch, dict(action='android-unpair', device=d.code))
        assert not wait([unpaired], timeout=0.5).done
        resume.set()
        assert created.result(10)['ok'] and unpaired.result(10)['ok']
    assert d.send(dict(public=d.public)) == mobile.DENIED


def test_webview_host_assertion_for_a_browser_passkey(device):
    # WebView FOR_APP is an Android origin after the provider verifies Digital Asset Links.
    d = device
    assert d.approve(d.pair(register=True)) == 200
    rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name='Test'), verify_origin={APP, WEB}.__contains__)
    opts, state = rp.register_begin(PublicKeyCredentialUserEntity(id=b'1234', name='Alice'))
    data = pk.client_data_json('webauthn.create', opts.public_key.challenge, WEB)
    result = d.call(kind='create', origin=WEB, options=json.dumps(dict(opts.public_key)),
                    hash=pk.b64url(hashlib.sha256(data).digest()))
    created = result['credential']
    assert created['response']['clientDataJSON'] == ''
    created['response']['clientDataJSON'] = pk.b64url(data)
    cred = rp.register_complete(state, created).credential_data

    opts, state = rp.authenticate_begin([cred])
    request = dict(kind='get', origin=APP, app='org.example.hybrid', options=json.dumps(dict(opts.public_key)))
    assert d.call(**request, hash=pk.b64url(bytes(32))) == mobile.DENIED
    ref = d.call(**request)['choices'][0]['selection']
    assert d.call(**dict(request, app='org.example.other'), selection=ref) == mobile.DENIED
    reply = d.call(**request, selection=ref)['credential']
    assert pk.unb64url(reply['response']['clientDataJSON']) == pk.client_data_json(
        'webauthn.get', opts.public_key.challenge, APP)
    assert rp.authenticate_complete(state, [cred], reply) == cred


def test_pairing_link_only_on_configured_origin():
    from akdbx import cli
    from akdbx.protocol import ProtocolError

    response = dict(ok=True, pairing_url=WEB + mobile.PAIR + '?token=' + 'a' * 43)
    assert cli._validate_response(response, WEB) == response
    with pytest.raises(ProtocolError):
        cli._validate_response(response, 'https://unrelated.example')


@pytest.mark.parametrize('command,flags,register,passwords', [
    ('pair', [], True, True),
    ('pair', ['--register', '--passwords'], True, True),
    ('pair', ['--no-register'], False, True),
    ('pair', ['--no-passwords'], True, False),
    ('pair', ['--no-register', '--no-passwords'], False, False),
    ('unpair', [], False, False),
])
def test_cli_pairing_permissions_and_receipt(capsys, command, flags, register, passwords):
    from akdbx import android_cli, cli
    code = '1234abcd' * 4
    actions = []

    def request(payload):
        actions.append(payload)
        return dict(ok=True, device=code, pairing_url=WEB + mobile.PAIR + '?token=' + 'A' * 43,
                    password='ignored')

    args = cli.parser().parse_args(['android', command, code, *flags])
    assert android_cli.run(args, request) == 0
    result = json.loads(capsys.readouterr().out)
    assert set(result) == ({'device', 'ok', 'pairing_url'} if command == 'pair' else {'device', 'ok'})
    assert actions == [dict(action='android-' + command, device=code, passwords=passwords, register=register)]


def test_a_phone_that_announced_its_key_pairs_by_its_short_code(device):
    d = device
    short = mobile.short_code(d.code)
    assert d.broker.dispatch(dict(action='android-pair', device=short))['ok'] is False
    # The announcement gives the phone its code and grants nothing.
    assert d.send(dict(public=d.public, announce=True)) == dict(ok=True, code=short)
    assert d.send(dict(public=d.public)) == mobile.DENIED
    receipt = d.broker.dispatch(dict(action='android-pair', device=short, register=False, passwords=True))
    assert receipt['ok'] and receipt['device'] == d.code and receipt['code'] == short
    url = urlsplit(receipt['pairing_url'])
    status, page = get(d.server.server_port, d.cert, url.path + '?' + url.query, urlsplit(d.server.local_origin).netloc)
    assert status == 200 and f'<p class="pairing-code">{short}</p>'.encode() in page
    assert b'<li>Sign in with passkeys</li><li>Receive passwords and authenticator codes</li>' in page
    assert b'<li>Every site and entry in your vault</li>' in page and d.code.encode() not in page
    assert d.approve(url.path + '?' + url.query) == 200
    assert d.call(kind='status')['passwords'] is True
    assert d.broker.dispatch(dict(action='android-unpair', device=short)) == dict(ok=True, device=d.code, code=short)
    assert d.send(dict(public=d.public)) == mobile.DENIED
    # The code ends after 30 minutes; two phones with one code, or a full table, pair nobody by that code.
    hub = d.broker.mobile
    assert d.broker.dispatch(dict(action='android-pair', device=short))['ok']
    hub.announced[d.code] = 0
    assert d.broker.dispatch(dict(action='android-pair', device=short))['ok']
    # A pairing link that expired does not keep the code alive.
    for item in hub.pending.values():
        item.until = 0
    assert 'no phone shows this code' in d.broker.dispatch(dict(action='android-pair', device=short))['error']
    hub.announced = {d.code: 1e18, d.code[:10] + '0' * 22: 1e18}
    assert 'more than one phone' in d.broker.dispatch(dict(action='android-pair', device=short))['error']
    hub.announced = {f'{n:032x}': 1e18 for n in range(mobile.MAX_ANNOUNCED)}
    assert d.send(dict(public=d.public, announce=True)) == mobile.DENIED
    assert d.send(dict(public=d.public, announce='yes')) == mobile.DENIED
    # The full code still pairs a phone of an older version.
    assert d.broker.dispatch(dict(action='android-pair', device=d.code))['ok']


def test_cli_pairs_by_short_code_and_checks_the_device_hash(capsys):
    from akdbx import android_cli, cli
    device = '0123456789abcdef' * 2
    reply = dict(ok=True, device=device, code='AETW-L36K', pairing_url=WEB + mobile.PAIR + '?token=' + 'A' * 43)
    sent = []
    args = cli.parser().parse_args(['android', 'pair', 'aetw l36k'])
    assert android_cli.run(args, lambda payload: sent.append(payload) or reply) == 0
    assert sent[-1]['device'] == 'AETW-L36K'
    assert json.loads(capsys.readouterr().out) == dict(ok=True, device=device, code='AETW-L36K',
                                                       pairing_url=reply['pairing_url'])
    for bad in (dict(reply, code='AAAA-AAAA'), dict(reply, device='AETW-L36K'), dict(reply, device='f' * 32),
                dict(reply, device=None)):
        assert android_cli.run(args, lambda payload: bad) != 0
        assert 'pairing request failed' in capsys.readouterr().out
    old = dict(ok=False, error='use the 32 hexadecimal digits shown by AKDBX')
    assert android_cli.run(args, lambda payload: old) != 0 and 'update akdbx on the broker' in capsys.readouterr().out
    for typo in ('AETW-L36', 'AETW-L361', '0123'):
        assert android_cli.run(cli.parser().parse_args(['android', 'pair', typo]), sent.append) != 0
        assert 'such as ABCD-EFGH' in capsys.readouterr().out


def _add_groups(d, *names):
    """Groups made in the vault file before its first unlock: a path of names, '/' between them."""
    vault = PyKeePass(str(d.database), password=MASTER)
    made = {}
    for name in names:
        parent = vault.root_group
        for depth, part in enumerate(name, 1):
            parent = next((g for g in parent.subgroups if g.name == part), None) or vault.add_group(parent, part)
            made[name[:depth]] = parent
    return vault, made


def test_a_phone_limited_to_sites_and_groups_gets_nothing_else(device):
    d = device
    vault, made = _add_groups(d, ('Internet', 'Shopping'), ('Internet/Shopping',))
    vault.add_entry(made[('Internet',)], 'Mail', 'mail-test', 'mail-password', url=WEB)
    vault.add_entry(made[('Internet', 'Shopping')], 'Shop', 'shop-test', 'shop-password', url=WEB)
    vault.save()

    def names(kind='password', **limits):
        assert d.approve(d.pair(passwords=True, **limits)) == 200
        reply = d.call(kind=kind, origin=WEB)
        return reply if reply == mobile.DENIED else sorted(c['username'] for c in reply['choices'])

    # A path that names two groups (a group name with a slash) is refused on the page of a locked vault, and by
    # the pair command once the vault is open.
    assert d.approve(d.pair(groups=['Internet/Shopping'])) == 409 and b'exactly one vault group' in d.page
    for groups in (['Internet/Shopping'], ['Missing']):
        assert d.broker.dispatch(dict(action='android-pair', device=d.code, groups=groups))['ok'] is False
    # A named host covers its subdomains; another site gets nothing.
    assert names(sites=['https://example.com']) == ['mail-test', 'mobile-test', 'shop-test']
    assert d.call(kind='password', origin='https://other.example') == mobile.DENIED
    assert names(sites=['other.example']) == mobile.DENIED
    # A group covers its own entries and its subgroups; the top-level entry is outside it.
    assert names(groups=['Internet']) == names(groups=['Internet/']) == ['mail-test', 'shop-test']
    # An authenticator code follows the same limits.
    assert names('totp', sites=['example.com']) == ['mobile-test']
    assert names('totp', groups=['Internet']) == [] and names('totp', sites=['example.net']) == mobile.DENIED
    # The private page names the limits in the order given; bad limits are refused before a link exists.
    receipt = d.broker.dispatch(dict(action='android-pair', device=d.code, sites=['example.com', 'b.example.net/'],
                                     groups=['Internet']))
    assert receipt['sites'] == ['example.com', 'b.example.net'] and receipt['groups'] == ['Internet']
    path = urlsplit(receipt['pairing_url'])
    code, page = get(d.server.server_port, d.cert, path.path + '?' + path.query,
                     urlsplit(d.server.local_origin).netloc)
    assert code == 200 and b'<li>example.com and its subdomains</li><li>b.example.net and its subdomains</li>' in page
    assert b'Every site and entry' not in page and b'<p class="pairing-code is-long">' in page
    assert ('Entries in the group "Internet" and its subgroups'
            in d.broker.mobile.pairing_view(path.query.split('=')[1])[2])
    for bad in (dict(sites=['http://example.com']), dict(sites=['a b']), dict(groups=['']), dict(groups=['/']),
                dict(sites=['x.test'] * 33), dict(sites='example.com'), dict(sites=['https://example.com/login']),
                dict(sites=['example.com?a=b']), dict(sites=['example.com#top'])):
        assert d.broker.dispatch(dict(action='android-pair', device=d.code, **bad))['ok'] is False


def test_a_phone_limited_to_groups_saves_its_passkeys_in_the_first_and_uses_them(device):
    d = device
    vault, made = _add_groups(d, ('Zeta',), ('Alpha',), ('Other',))
    vault.save()
    assert d.approve(d.pair(register=True, sites=['example.com'], groups=['Zeta', 'Alpha'])) == 200
    assert 'New passkeys go to the group "Zeta"' in d.broker.mobile.pairing_code(
        urlsplit(d.broker.dispatch(dict(action='android-pair', device=d.code, register=True,
                                        groups=['Zeta', 'Alpha']))['pairing_url']).query.split('=')[1])
    # The grant holds the groups themselves: a rename and a move after the approval keep them.
    live = d.broker.vault
    zeta = live.find_groups(name='Zeta', first=True)
    zeta.name = 'Renamed'
    live.move_group(zeta, live.find_groups(name='Other', first=True))
    rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name='Test'), verify_origin={APP, WEB}.__contains__)
    user = PublicKeyCredentialUserEntity(id=b'1234', name='Alice')

    def register(**extra):
        opts, state = rp.register_begin(user, **extra)
        result = d.call(kind='create', origin=APP, options=json.dumps(dict(opts.public_key)))
        return result if result == mobile.DENIED else rp.register_complete(state, result['credential']).credential_data

    cred = register()
    assert [e.group.uuid for e in live_entries(d.broker.vault) if pk.stored(e)] == [zeta.uuid]
    # A site outside the limit gets no new passkey.
    other = Fido2Server(PublicKeyCredentialRpEntity(id='example.net', name='Other'), verify_origin=APP.__eq__)
    opts, _ = other.register_begin(user)
    assert d.call(kind='create', origin=APP, options=json.dumps(dict(opts.public_key))) == mobile.DENIED

    def sign_in():
        opts, state = rp.authenticate_begin([cred])
        data = pk.client_data_json('webauthn.get', opts.public_key.challenge, WEB)
        request = dict(kind='get', origin=WEB, options=json.dumps(dict(opts.public_key)),
                       hash=pk.b64url(hashlib.sha256(data).digest()))
        choices = d.call(**request)['choices']
        if not choices:
            return None
        reply = d.call(**request, selection=choices[0]['selection'])['credential']
        reply['response']['clientDataJSON'] = pk.b64url(data)
        return rp.authenticate_complete(state, [cred], reply)

    # The same phone signs in with the passkey it saved. A phone limited to another group does not see it, and
    # the site's exclusion of that passkey does not stop this phone from making its own.
    assert sign_in() == cred
    assert d.approve(d.pair(register=True, groups=['Alpha'])) == 200
    assert sign_in() is None
    assert register(credentials=[cred]) != mobile.DENIED
    assert sorted(e.group.name for e in live_entries(d.broker.vault) if pk.stored(e)) == ['Alpha', 'Renamed']
    # A phone with no limit holds every passkey, so the exclusion stops it.
    assert d.approve(d.pair(register=True)) == 200
    assert register(credentials=[cred]) == mobile.DENIED
    # A destination group that is gone after the approval saves nothing.
    assert d.approve(d.pair(register=True, groups=['Other/Renamed'])) == 200
    live = d.broker.vault
    live.delete_group(live.find_groups(uuid=zeta.uuid, first=True))
    assert register() == mobile.DENIED


def test_the_pair_command_refuses_a_broker_that_ignores_limits(capsys):
    from akdbx import android_cli, cli
    code = 'ab' * 16
    replies = [dict(ok=True, device=code, pairing_url=WEB + mobile.PAIR + '?token=' + 'A' * 43)]
    args = cli.parser().parse_args(['android', 'pair', code, '--site', 'https://example.com/', '--group', 'Internet'])
    assert android_cli.run(args, lambda payload: replies[-1]) != 0
    assert 'cannot limit a phone' in capsys.readouterr().out
    # The broker must echo the limits as the CLI reads them.
    replies.append(dict(replies[0], sites=['other.example'], groups=['Internet']))
    assert android_cli.run(args, lambda payload: replies[-1]) != 0
    assert 'cannot limit a phone' in capsys.readouterr().out
    sent = []
    replies.append(dict(replies[0], sites=['example.com'], groups=['Internet']))
    assert android_cli.run(args, lambda payload: sent.append(payload) or replies[-1]) == 0
    assert sent[-1]['sites'] == ['https://example.com/'] and sent[-1]['groups'] == ['Internet']
    assert json.loads(capsys.readouterr().out)['groups'] == ['Internet']
    # A bad limit is refused before the broker is asked; the broker's own refusal is shown as it is.
    bad = cli.parser().parse_args(['android', 'pair', code, '--site', 'example.com/login'])
    assert android_cli.run(bad, lambda payload: sent.append(payload)) != 0 and len(sent) == 1
    assert 'HTTPS origin or a host name' in capsys.readouterr().out
    assert android_cli.run(args, lambda payload: dict(ok=False, error='each group must name one group')) != 0
    assert 'each group must name one group' in capsys.readouterr().out


def test_challenges_and_selections_do_not_survive_reapproval(device):
    d = device
    assert d.approve(d.pair(passwords=True)) == 200
    request = dict(kind='password', origin=WEB)
    selection = d.call(**request)['choices'][0]['selection']
    pending = d.signed(request)
    assert d.approve(d.pair(passwords=True)) == 200
    assert d.send(pending) == mobile.DENIED
    assert d.call(**request, selection=selection) == mobile.DENIED


@pytest.mark.skipif(not os.getenv('AKDBX_PROVIDER_LAB_ADB'), reason='requires an isolated Android provider lab')
def test_android_keystore_to_loopback_broker(device):
    """Run only against the preinstalled lab APK via a device-specific adb wrapper."""
    d = device
    d.broker.extension.set_identity(Identity(pk.new_key(), d.server.local_origin, 1))
    cert = pk.b64url(ssl.PEM_cert_to_DER_cert(d.cert.read_text()))
    adb = os.environ['AKDBX_PROVIDER_LAB_ADB']
    port = str(d.server.server_port)
    endpoint = 'tcp:' + port

    def run(*args):
        subprocess.run([adb, *args], timeout=15, check=True, stdout=subprocess.DEVNULL)

    # The lab's key needs no unlock (instrumentation cannot unlock it) and the emulator's attestation has its own
    # root: the broker side accepts both here, and checks the rest of the chain.
    def lab(chain, public, challenge):
        top = android_attestation.x509.load_der_x509_certificate(chain[-1])
        return android_attestation.describe(chain, public, challenge, apps=None, need_user=False,
                                            roots={hashlib.sha256(android_attestation._spki(top)).hexdigest()},
                                            levels={0: 'software', **android_attestation.LEVELS})
    d.broker.mobile.attest = lab
    run('reverse', '--no-rebind', endpoint, endpoint)
    try:
        with subprocess.Popen([adb, 'shell', 'am', 'instrument', '-w', '-e', 'case', 'broker',
                               '-e', 'port', port, '-e', 'cert', cert,
                               'org.akdbx.provider.debug.test/org.akdbx.provider.Lab'],
                              text=True, stdout=subprocess.PIPE) as process:
            for line in process.stdout:
                if line.startswith('INSTRUMENTATION_STATUS: code='):
                    d.code = line.strip().split('=')[-1]
                    # The lab's own call after the approval sends the attestation of the emulator's key.
                    assert d.approve(d.pair(passwords=True), attest=False) == 200
                    run('shell', 'run-as', 'org.akdbx.provider.debug', 'touch', 'cache/broker-approved')
                if line.strip() == 'INSTRUMENTATION_CODE: -1':
                    assert process.wait(timeout=10) == 0
                    return
        pytest.fail('Android lab did not confirm the selected synthetic login')
    finally:
        run('reverse', '--remove', endpoint)


def test_a_grant_answers_only_after_the_attestation_of_its_key(device):
    d = device
    assert d.approve(d.pair(register=False, passwords=True), attest=False) == 200
    # The page names the step that is left on the phone.
    assert b'Android approval granted' in d.page and b'Check approval' in d.page
    # Nothing runs before the attestation: no lookup, and no status without it.
    assert d.call(kind='password', origin=WEB) == mobile.DENIED
    assert d.call(kind='password', origin=WEB, attestation=d.chain) == mobile.DENIED
    assert d.call(kind='status') == mobile.DENIED
    # A chain of another key, or a key that works without the user's unlock, gets the reason.
    other = pk.new_key()
    challenge = hashlib.sha256(mobile.DOMAIN + d.server.context.mobile_tls_key).digest()
    reply = d.call(kind='status', attestation=[pk.b64url(c) for c in d.phone.chain(other, challenge)])
    assert reply == dict(ok=False, error='attestation: the attestation describes another key')
    weak = [pk.b64url(c) for c in d.phone.chain(d.key, challenge, user=False, timeout=None)]
    assert d.call(kind='status', attestation=weak)['error'] == "attestation: the key can be used without the user's unlock"
    assert d.call(kind='status', attestation=d.chain) == dict(ok=True, register=False, passwords=True, key=KEY)
    assert d.call(kind='password', origin=WEB)['choices']
    # A new approval of the same device needs a new attestation.
    assert d.approve(d.pair(passwords=True), attest=False) == 200
    assert d.call(kind='password', origin=WEB) == mobile.DENIED


def test_each_delivery_to_the_phone_adds_a_fill_log_line(device):
    d = device
    assert d.approve(d.pair(passwords=True)) == 200
    request = dict(kind='password', origin=WEB)
    selection = next(c['selection'] for c in d.call(**request)['choices'] if c['username'] == 'mobile-test')
    assert not d.broker.fill_log.lines  # the account list delivers nothing
    assert d.call(**request, selection=selection)['password'] == 'test-password'
    line = dict(d.broker.fill_log.lines[-1])
    assert 'test-password' not in json.dumps(line)
    assert line['action'] == 'android-phone' and line['route'] == mobile.PHONE_ROUTE
    assert line['outcome'] == 'filled' and line['mode'] == 'password' and line['session'] is None
    assert line['entry'] == {'title': 'Mobile test', 'site': WEB} and line['target_site'] == WEB
    # An authenticator code too.
    request = dict(kind='totp', origin=WEB)
    selection = next(c['selection'] for c in d.call(**request)['choices'] if c['username'] == 'mobile-test')
    assert d.call(**request, selection=selection)['code'].isdigit()
    assert len(d.broker.fill_log.lines) == 2
    line = dict(d.broker.fill_log.lines[-1])
    assert line['mode'] == 'totp' and line['route'] == mobile.PHONE_ROUTE and line['outcome'] == 'filled'
    # The review of fills that named no session shows it.
    review = d.broker.dispatch({'action': 'fill-session-start', 'label': 'check'})
    ended = d.broker.dispatch({'action': 'fill-session-end', 'fill_session': review['fill_session']})
    assert any(item['route'] == mobile.PHONE_ROUTE and item['session'] is None for item in ended['lines'])


def test_selection_invalid_after_same_metadata_revision(device):
    d = device
    assert d.approve(d.pair(passwords=True)) == 200
    request = dict(kind='password', origin=WEB)
    selection = d.call(**request)['choices'][0]['selection']
    d.broker.writes.invalidate_revision()
    assert d.call(**request, selection=selection) == mobile.DENIED


class RemotePhone(Device):
    """AKDBX Remote: its own signing domain and no attestation."""
    def __init__(self, other):
        self.broker, self.server, self.cert = other.broker, other.server, other.cert
        self.key = pk.new_key()
        public = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public = pk.b64url(public)
        self.code = hashlib.sha256(android_remote.DOMAIN + self.server.context.mobile_tls_key + public).hexdigest()[:32]

    def link(self, action='android-remote-pair', code=None):
        url = urlsplit(self.broker.dispatch(dict(action=action, device=code or self.code))['pairing_url'])
        return url.path + '?' + url.query

    def signed(self, request):
        nonce = self.send(dict(public=self.public, remote=True))['nonce']
        message = json.dumps(dict(request, nonce=nonce))
        sig = self.key.sign(android_remote.DOMAIN + message.encode(), ec.ECDSA(hashes.SHA256()))
        return dict(public=self.public, remote=True, message=message, signature=pk.b64url(sig))

    def ask(self, op, **fields):
        return self.broker.dispatch(dict(action='android-remote', device=self.code, op=op, **fields))

    def start(self, whole=True):
        self.session = self.call(kind='remote-start', whole=whole)['session']

    def next(self):
        return self.call(kind='remote-next', session=self.session)['request']

    def finish(self, key, result='performed', **fields):
        return self.call(kind='remote-result', session=self.session, id=key, result=result, **fields)


@pytest.fixture
def remote(device):
    phone = RemotePhone(device)
    assert phone.approve(phone.link(), attest=False) == 200
    return phone


def screen(size=200_000, **changes):
    image = b'\xff\xd8\xff' + os.urandom(size)
    return dict(dict(app='org.example.mail', width=720, height=1600, truncated=False, image=base64.b64encode(image).decode(),
                     elements=[dict(text='Next "é\u4e2d', box=[1, 2, 30, 40], tap=True, scroll=False, type=False, empty=False,
                                    cut=False),
                               dict(text='x' * 4000, box=[1, 50, 30, 90], tap=True, scroll=False, type=True, empty=False,
                                    cut=True)]),
                **changes)


APPS = [dict(package='org.example.mail', name='Mail "é\u4e2d'), dict(package='org.example.maps', name='Maps')]


def test_remote_session_needs_one_approval_and_shows_the_screen(remote, tmp_path, capsys, monkeypatch):
    from akdbx import android_cli, cli
    d = remote
    assert b'Start a session in AKDBX Remote' in d.page
    monkeypatch.setenv('LOCALAPPDATA' if os.name == 'nt' else 'XDG_STATE_HOME', str(tmp_path))
    if os.name == 'nt':
        # Other users can read a new file in this folder.
        subprocess.run(['icacls', str(tmp_path), '/grant', '*S-1-5-32-545:(OI)(CI)R'], check=True, capture_output=True)

    def run(*argv, code=0, act=None):
        """One command, answered by a phone that polls as the app does; no approval step exists."""
        seen, stop = [], threading.Event()
        sent = dict(view=dict(screen=shown), apps=dict(apps=APPS))

        def phone():
            while not stop.is_set():
                request = d.next()
                if request and request not in seen:
                    seen.append(request)
                    d.finish(request['id'], *(act or ()), **sent.get(request['op'], {}))
        worker = threading.Thread(target=phone)
        worker.start()
        try:
            args = cli.parser().parse_args(['android', 'remote', d.code, *argv])
            assert android_cli.run(args, d.broker.dispatch) == code
        finally:
            stop.set()
            worker.join()
        return json.loads(capsys.readouterr().out), seen

    d.start()
    output = tmp_path / 'akdbx' / 'remote' / f'{d.code}.jpg'
    for _ in range(2):
        shown = screen()
        reply, seen = run('view')
        assert output.read_bytes() == base64.b64decode(shown['image'])
    assert os.listdir(output.parent) == [output.name]
    ref = seen[0]['id'][:6] + '-1'
    assert reply['image'] == str(output) and (reply['width'], reply['height']) == (720, 1600)
    assert reply['app'] == 'org.example.mail'
    assert reply['elements'] == [dict(shown['elements'][0], ref=ref), dict(shown['elements'][1], ref=ref[:-1] + '2')]
    if os.name == 'posix':
        assert output.stat().st_mode & 0o777 == 0o600
        # As on a disk that keeps no file modes.
        output.parent.chmod(0o755)
        kept, shown = output.read_bytes(), screen()
        reply, _ = run('view', code=1)
        assert str(output.parent) in reply['error'] and output.read_bytes() == kept
        output.parent.chmod(0o700)
    else:
        from akdbx import windows_security
        windows_security.read_private(output)
    monkeypatch.setattr('sys.stdin', io.TextIOWrapper(io.BytesIO('\ufeff-private "é\u4e2d\nline 2\r\n'.encode())))
    for argv, value, target, text in (
            (('tap', ref), None, ref, None), (('tap', ref, 'anyway'), 'anyway', ref, None),
            (('type', ref, 'Hello'), None, ref, 'Hello'), (('type', ref, '', 'anyway'), 'anyway', ref, ''),
            (('add', ref, ' more'), None, ref, ' more'), (('add', ref, 'x', 'anyway'), 'anyway', ref, 'x'),
            (('type', ref, '-'), None, ref, '-private "é\u4e2d\nline 2'), (('type', ref, 'x' * 4000), None, ref, 'x' * 4000),
            (('type', ref, '-hello'), None, ref, '-hello'), (('add', ref, '-h', 'anyway'), 'anyway', ref, '-h'),
            (('type', '--', ref, '--help'), None, ref, '--help'), (('type', ref, '--', '-x'), None, ref, '-x'),
            (('enter', ref), None, ref, None), (('enter', ref, 'anyway'), 'anyway', ref, None),
            (('scroll', ref, 'forward'), 'forward', ref, None), (('scroll', ref, 'back'), 'back', ref, None),
            (('back',), None, None, None), (('home',), None, None, None),
            (('open', 'org.example.maps'), 'org.example.maps', None, None)):
        reply, seen = run(*argv)
        assert reply == dict(ok=True, id=seen[0]['id'], state='performed')
        assert seen == [dict(id=reply['id'], op=argv[0], value=value, ref=target, text=text)]
    assert run('apps')[0]['apps'] == APPS
    # Android took the text, and the agent must look before it types again.
    reply, _ = run('add', ref, 'Hello', act=('unseen',))
    assert reply['ok'] and reply['state'] == 'unseen' and 'View the screen' in reply['note']
    reply, _ = run('open', 'com.android.settings', code=1, act=('unavailable',))
    assert 'not in the session' in reply['error']
    for state in ('unavailable', 'paused', 'protected'):
        reply, _ = run('tap', ref, code=1, act=(state,))
        assert reply['state'] == state and reply['error']
    for argv in (('tap',), ('tap', 'Next'), ('tap', ref, 'now'), ('scroll', 'forward'), ('scroll', ref),
                 ('scroll', ref, 'down'), ('view', 'screen.jpg'), ('type', ref), ('type', 'Next', 'Hello'),
                 ('type', ref, 'Hello', 'now'), ('type', ref, 'x' * 4001), ('add', ref), ('add', ref, 'x' * 4001),
                 ('enter',), ('enter', ref, 'now'),
                 ('home', ref), ('open',), ('open', 'Maps app'), ('apps', 'Maps')):
        assert run(*argv, code=1)[1] == []


def test_remote_pairing_outlives_its_sessions(remote):
    d = remote
    for _ in range(2):
        assert 'start one in AKDBX Remote' in d.ask('view')['error']
        d.start()
        assert d.ask('status')['online'] and d.ask('status')['whole_device'] and d.ask('status')['seconds_left'] > 3500
        key = d.ask('view')['id']
        assert d.finish(key)['ok']
        assert d.call(kind='remote-stop', session=d.session)['ok']
        assert d.call(kind='remote-next', session=d.session) == mobile.DENIED
        assert not d.ask('status')['online'] and not d.ask('status')['whole_device']
    old = d.session
    d.start()
    assert d.call(kind='remote-next', session=old) == mobile.DENIED
    d.broker.lock()
    assert 'not paired' in d.ask('status')['error']
    assert d.send(dict(public=d.public, remote=True)) == mobile.DENIED


def test_remote_session_for_one_app_does_not_leave_it(remote):
    d = remote
    d.start(whole=False)
    assert d.ask('status')['online'] and not d.ask('status')['whole_device']
    for op, value in (('home', None), ('apps', None), ('open', 'org.example.maps')):
        assert 'the user allowed one app' in d.ask(op, value=value)['error']
    assert d.next() is None and d.ask('back')['ok']


def test_remote_works_while_the_vault_is_busy_and_does_not_keep_it_open(remote):
    d = remote
    d.start()
    idle = d.broker.session.deadline
    with d.broker._vault_lock:
        d.ask('scroll', value='forward', ref='abcdef-1')
        assert d.finish(d.next()['id'])['ok']
    assert d.broker.session.deadline == idle


def test_remote_unpairs_while_the_vault_is_busy(remote):
    with ThreadPoolExecutor(1) as pool, remote.broker._vault_lock:
        assert pool.submit(remote.broker.dispatch, dict(action='android-unpair', device=remote.code)).result(5)['ok']
    assert 'not paired' in remote.ask('status')['error']


@pytest.mark.parametrize('kind', ['get', 'create', 'password', 'totp', 'status'])
def test_remote_has_no_vault_access(remote, kind):
    remote.start()
    assert remote.call(kind=kind, origin=WEB, session=remote.session) == mobile.DENIED


def test_an_approval_works_only_for_the_app_that_the_page_named(device):
    phone = RemotePhone(device)
    # The password manager's code, approved on the page of Remote, and the reverse.
    path = phone.link(code=device.code)
    page = device.broker.mobile.pairing_code(path.split('token=')[1])
    assert all(text in page for text in ('Nothing in your vault', 'tap, scroll and type', 'One app or the whole device'))
    assert device.approve(path, attest=False) == 200
    assert device.send(dict(public=device.public)) == mobile.DENIED
    assert phone.approve(phone.link('android-pair'), attest=False) == 200
    assert phone.send(dict(public=phone.public, remote=True)) == mobile.DENIED
    assert 'not paired' in phone.ask('status')['error']


def test_remote_large_body_only_for_a_requested_screen(remote):
    d = remote
    d.start()

    def refused(key):
        """The broker does not read the large body that it refuses, so the phone can also see a closed connection."""
        try:
            return d.finish(key, screen=screen()) == mobile.DENIED
        except (ConnectionError, ssl.SSLError):
            return True
    assert refused('0' * 32)
    key = d.ask('tap', ref='abcdef-1')['id']
    assert d.next()['id'] == key
    assert refused(key)
    assert d.finish(key)['ok']
    key = d.ask('view')['id']
    assert refused(key)  # The phone has not taken the request.
    assert d.next()['id'] == key
    assert d.finish(key, screen=screen())['ok']
    assert d.ask('status', value=key)['state'] == 'performed'
    # The list of a phone with very many apps, each with a long name.
    many = [dict(package=f'org.example.{"x" * 200}{number}', name='\u4e2d' * 100) for number in range(android_remote.MAX_APPS)]
    apps = d.ask('apps')['id']
    assert d.next()['id'] == apps
    assert d.finish(apps, apps=many)['ok'] and d.ask('status', value=apps)['state'] == 'performed'
    parts = d.ask('screen', value=apps, part=0)['parts']
    data = d.ask('screen', value=apps, part=0)['data'] + ''.join(d.ask('screen', value=apps, part=part)['data'] for part in range(1, parts))
    assert json.loads(data)['apps'] == many
    key = d.ask('view')['id']
    assert d.next()['id'] == key and d.finish(key, screen=screen())['ok']
    # A new request drops the screen that nobody read.
    assert d.ask('screen', value=key, part=0)['ok']
    d.ask('scroll', value='back', ref='abcdef-1')
    assert 'no longer available' in d.ask('screen', value=key, part=0)['error']


@pytest.mark.parametrize('changes', [
    dict(image=base64.b64encode(b'<html>').decode()), dict(image='?'), dict(width=0), dict(truncated='no'),
    dict(elements=[dict(text='x' * 201, box=[0, 0, 1, 1], tap=True, scroll=False, type=False, empty=False, cut=False)]),
    dict(elements=[dict(text='x' * 4001, box=[0, 0, 1, 1], tap=True, scroll=False, type=True, empty=False, cut=True)]),
    dict(elements=[dict(text='x', box=[0, 0, 1], tap=True, scroll=False, type=False, empty=False, cut=False)]),
    dict(elements=[dict(text='x', box=[0, 0, 1, 1], tap=True, scroll=False, type=1, empty=False, cut=False)]), dict(elements=[{}] * 301),
    dict(app='Mail app')])
def test_remote_refuses_a_malformed_screen(changes):
    room = android_remote.Assistance()
    session = room.phone(dict(kind='remote-start'), 0)['session']
    key = room.control(dict(op='view'), 0)['id']
    room.phone(dict(kind='remote-next', session=session), 0)
    assert room.phone(dict(kind='remote-result', session=session, id=key, result='performed',
                           screen=screen(9, **changes)), 1) == dict(ok=True)
    assert room.control(dict(op='status', value=key), 1)['state'] == 'unavailable'
    assert not room.control(dict(op='screen', value=key, part=0), 1)['ok']


@pytest.mark.parametrize('apps', [None, [{}], [dict(package='a/b', name='x')], [dict(package='a.b', name='x' * 101)],
                                  [dict(package='a.b', name=1)], [dict(package='a.b', name='x')] * 1001])
def test_remote_refuses_a_malformed_list_of_apps(apps):
    room = android_remote.Assistance()
    session = room.phone(dict(kind='remote-start', whole=True), 0)['session']
    key = room.control(dict(op='apps'), 0)['id']
    room.phone(dict(kind='remote-next', session=session), 0)
    assert room.phone(dict(kind='remote-result', session=session, id=key, result='performed', apps=apps), 1) == dict(ok=True)
    assert room.control(dict(op='status', value=key), 1)['state'] == 'unavailable'


def test_remote_request_outcomes_and_session_end():
    room = android_remote.Assistance()
    session = room.phone(dict(kind='remote-start'), 0)['session']
    poll = dict(kind='remote-next', session=session)
    scroll = dict(op='scroll', value='back', ref='abcdef-1')

    def state(key, now):
        return room.control(dict(op='status', value=key), now)['state']
    # The phone never took the first request. It took the second one and gave no result.
    first = room.control(scroll, 0)['id']
    assert not room.control(scroll, 1)['ok']
    assert state(first, 29) == 'pending' and state(first, 30) == 'expired'
    room.phone(dict(kind='remote-start'), 30)
    session = room.phone(dict(kind='remote-start'), 30)['session']
    poll = dict(kind='remote-next', session=session)
    second = room.control(scroll, 30)['id']
    assert room.phone(poll, 31)['request'] == room.phone(poll, 32)['request'] is not None
    room.phone(poll, 50)
    assert state(second, 60) == 'uncertain'
    # A late or repeated result neither ends the session nor changes the outcome.
    late = dict(kind='remote-result', session=session, id=second, result='performed')
    assert room.phone(late, 61) == dict(ok=True) and state(second, 61) == 'uncertain'
    # A silent phone loses its session, and so does one at the time limit.
    assert room.control(dict(op='status'), 90)['online'] and not room.control(dict(op='status'), 91)['online']
    assert room.phone(poll, 91) == dict(ok=False)
    session = room.phone(dict(kind='remote-start'), 100)['session']
    for now in range(100, 100 + android_remote.SESSION_SECONDS, 20):
        assert room.phone(dict(kind='remote-next', session=session), now)['ok']
    assert room.phone(dict(kind='remote-next', session=session), 100 + android_remote.SESSION_SECONDS) == dict(ok=False)
    for now in range(2 * android_remote.MAX_RECEIPTS):
        session = room.phone(dict(kind='remote-start'), 5000 + now)['session']
        room.control(scroll, 5000 + now)
    assert len(room.receipts) == android_remote.MAX_RECEIPTS
