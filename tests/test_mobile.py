"""Real loopback TLS and KDBX, synthetic device and relying party."""
import hashlib
from http.client import HTTPSConnection
import json
import os
import shutil
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, urlencode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
from pykeepass import PyKeePass

from akdbx import mobile, passkeys as pk
from akdbx.broker import Broker
from akdbx.broker_identity import Identity
from akdbx.local_https import start_local_unlock_server
from akdbx.pairing_notifications import PairingNotifications
from test_broker import RecordingTyper
from test_local_https import free_port, get, post
from test_web_unlock import wait_for
from test_windows_unlock import certificates  # noqa: F401
from test_writes import MASTER, template  # noqa: F401

RP = 'example.com'
WEB = 'https://login.example.com'
APP = 'android:apk-key-hash:' + pk.b64url(hashlib.sha256(b'test certificate').digest())


class Device:
    def __init__(self, broker, server, cert):
        self.broker, self.server, self.cert = broker, server, cert
        self.key = pk.new_key()
        public = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public = pk.b64url(public)
        self.code = hashlib.sha256(mobile.DOMAIN + server.context.mobile_tls_key + public).hexdigest()[:32]

    def pair(self, **rights):
        receipt = self.broker.dispatch(dict(action='android-pair', device=self.code, **rights))
        url = urlsplit(receipt['pairing_url'])
        return url.path + '?' + url.query

    def approve(self, path, password=MASTER):
        return post(self.server.server_port, self.cert, path, urlencode(dict(password=password, confirmed='yes')),
                    urlsplit(self.server.local_origin).netloc, self.server.local_origin)[0]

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
    vault.add_entry(vault.root_group, 'Mobile test', 'mobile-test', 'test-password', url=WEB)
    vault.save()
    broker = Broker(None, RecordingTyper())
    server, _ = start_local_unlock_server(broker, database, None, f'https://localhost:{free_port()}', cert, key)
    try:
        yield Device(broker, server, cert)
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
    path = d.pair()
    url += '/replacement'
    callback.write_text(url)
    replacement = subscribe('--code', code)
    assert replacement['state'] == 'subscribed'
    assert status() == dict(ok=True, device=d.code, pending=True, paired=True, register=False, passwords=False)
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
    assert d.call(kind='status') == dict(ok=True, register=False, passwords=False)
    assert d.call(kind='password', origin=WEB) == mobile.DENIED
    path = d.pair()
    code, page = get(d.server.server_port, d.cert, path, urlsplit(d.server.local_origin).netloc)
    assert code == 200 and b'use passkeys, create passkeys, receive passwords and authenticator codes' in page
    assert d.call(kind='status') == dict(ok=True, register=False, passwords=False)
    assert d.approve(path) == 200
    assert d.call(kind='status') == dict(ok=True, register=True, passwords=True)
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
    assert d.call(**create) == mobile.DENIED
    opts, state = rp.authenticate_begin([cred])
    data = pk.client_data_json('webauthn.get', opts.public_key.challenge, WEB) + b' '
    request = dict(kind='get', origin=WEB, options=json.dumps(dict(opts.public_key)),
                   hash=pk.b64url(hashlib.sha256(data).digest()))
    assert d.call(**dict(request, origin='https://unrelated.test')) == mobile.DENIED
    ref = d.call(**request)['choices'][0]['selection']
    assert d.call(**dict(request, hash=pk.b64url(bytes(32))), selection=ref) == mobile.DENIED
    reply = d.call(**request, selection=ref)['credential']
    reply['response']['clientDataJSON'] = pk.b64url(data)
    assert rp.authenticate_complete(state, [cred], reply) == cred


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

    run('reverse', '--no-rebind', endpoint, endpoint)
    try:
        with subprocess.Popen([adb, 'shell', 'am', 'instrument', '-w', '-e', 'case', 'broker',
                               '-e', 'port', port, '-e', 'cert', cert,
                               'org.akdbx.provider.debug.test/org.akdbx.provider.Lab'],
                              text=True, stdout=subprocess.PIPE) as process:
            for line in process.stdout:
                if line.startswith('INSTRUMENTATION_STATUS: code='):
                    d.code = line.strip().split('=')[-1]
                    assert d.approve(d.pair(passwords=True)) == 200
                    run('shell', 'run-as', 'org.akdbx.provider.debug', 'touch', 'cache/broker-approved')
                if line.strip() == 'INSTRUMENTATION_CODE: -1':
                    assert process.wait(timeout=10) == 0
                    return
        pytest.fail('Android lab did not confirm the selected synthetic login')
    finally:
        run('reverse', '--remove', endpoint)


def test_selection_invalid_after_same_metadata_revision(device):
    d = device
    assert d.approve(d.pair(passwords=True)) == 200
    request = dict(kind='password', origin=WEB)
    selection = d.call(**request)['choices'][0]['selection']
    d.broker.writes.invalidate_revision()
    assert d.call(**request, selection=selection) == mobile.DENIED
