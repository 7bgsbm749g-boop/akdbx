"""Real loopback TLS and KDBX, synthetic device and relying party."""
import hashlib
from http.client import HTTPSConnection
import json
import os
import shutil
import ssl
import subprocess
from urllib.parse import urlsplit, urlencode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity
from pykeepass import PyKeePass

from akdbx import android_remote, mobile, passkeys as pk
from akdbx.broker import Broker
from akdbx.broker_identity import Identity
from akdbx.local_https import start_local_unlock_server
from test_broker import RecordingTyper
from test_local_https import free_port, post
from test_windows_unlock import certificates  # noqa: F401
from test_writes import MASTER, template  # noqa: F401

RP = 'example.com'
WEB = 'https://login.example.com'
APP = 'android:apk-key-hash:' + pk.b64url(hashlib.sha256(b'test certificate').digest())


class Device:
    def __init__(self, broker, server, cert, *, remote=False):
        self.remote = remote
        self.domain = android_remote.DOMAIN if remote else mobile.DOMAIN
        self.broker, self.server, self.cert = broker, server, cert
        self.key = pk.new_key()
        public = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        self.public = pk.b64url(public)
        self.code = hashlib.sha256(self.domain + server.context.mobile_tls_key + public).hexdigest()[:32]

    def pair(self, *, register=False, passwords=False):
        receipt = self.broker.dispatch(dict(action='android-remote-pair' if self.remote else 'android-pair',
                                            device=self.code,
                                            register=register, passwords=passwords))
        url = urlsplit(receipt['pairing_url'])
        return url.path + '?' + url.query

    def approve(self, path, password=MASTER):
        return post(self.server.server_port, self.cert, path, urlencode(dict(password=password, confirmed='yes')),
                    urlsplit(self.server.local_origin).netloc, self.server.local_origin)[0]

    def send(self, body, headers=None):
        if self.remote:
            body = dict(body, remote=True)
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
        sig = self.key.sign(self.domain + message.encode(), ec.ECDSA(hashes.SHA256()))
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


def test_enrollment_grants_replay_and_lock(device):
    d = device
    assert d.send(dict(public=d.public)) == mobile.DENIED
    path = d.pair()
    assert d.approve(path, 'wrong') == 401
    assert d.approve(path) == 200 and d.approve(path) == 404
    assert d.call(kind='status') == dict(ok=True, register=False, passwords=False)
    assert d.call(kind='password', origin=WEB) == mobile.DENIED
    assert d.approve(d.pair(passwords=True)) == 200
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
    assert d.approve(d.pair(register=True)) == 200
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


def test_cli_pairing_is_opt_in_and_restricts_output(capsys):
    from akdbx import android_cli, cli
    code = '1234abcd' * 4
    actions = []

    def request(payload):
        actions.append(payload)
        return dict(ok=True, device=code, pairing_url=WEB + mobile.PAIR + '?token=' + 'A' * 43,
                    password='ignored')

    for command in ('pair', 'remote-pair', 'unpair'):
        args = cli.parser().parse_args(['android', command, code])
        assert android_cli.run(args, request) == 0
        result = json.loads(capsys.readouterr().out)
        assert set(result) == ({'device', 'ok', 'pairing_url'} if command != 'unpair' else {'device', 'ok'})
        assert actions[-1] == dict(action='android-' + command, device=code, passwords=False, register=False)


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


def test_attended_remote_is_separate_and_single_use(device, capsys):
    from akdbx import android_cli, cli

    d = Device(device.broker, device.server, device.cert, remote=True)
    assert device.approve(device.pair(passwords=True, register=True)) == 200
    assert device.call(kind='remote-start') == mobile.DENIED
    assert d.broker.dispatch(dict(action='android-remote-pair', device=d.code, passwords=True)) == mobile.DENIED
    url = d.pair()
    token = url.split('token=')[1]
    assert 'remote assistance only' in d.broker.mobile.pairing_code(token)
    assert d.approve(url) == 200
    idle = d.broker.session.deadline
    for kind in ('get', 'create', 'password', 'totp', 'status'):
        assert d.call(kind=kind, origin=WEB) == mobile.DENIED

    def command(op, value=None, code=0):
        args = cli.parser().parse_args(['android', 'remote', d.code, op] + ([value] if value else []))
        assert android_cli.run(args, d.broker.dispatch) == code
        return json.loads(capsys.readouterr().out)

    assert command('status') == dict(ok=True, online=False, busy=False)
    command('tap', 'Next', code=1)
    session = d.call(kind='remote-start')['session']
    assert d.call(kind='remote-start') == mobile.DENIED
    assert command('status')['online']
    command('scroll', 'sideways', code=1)
    tap = command('tap', 'Next')
    assert tap['state'] == 'pending' and 'Next' not in str(tap)
    command('tap', 'Next', code=1)
    assert d.call(kind='remote-next', session='stale') == mobile.DENIED
    key = tap['id']
    assert d.call(kind='remote-next', session=session)['request'] == dict(id=key, op='tap', value='Next')
    receipt = dict(kind='remote-result', session=session, id=key, result='performed')
    assert d.call(**receipt) == mobile.DENIED
    approval = d.signed(dict(kind='remote-approve', session=session, id=key))
    assert d.send(approval) == dict(ok=True, id=key)
    assert d.send(approval) == mobile.DENIED
    assert d.call(kind='remote-approve', session=session, id=key) == mobile.DENIED
    assert d.call(**receipt)['ok']
    assert d.call(**receipt) == mobile.DENIED
    assert command('status', key)['state'] == 'performed'
    key = command('scroll', 'down')['id']
    assert d.call(kind='remote-result', session=session, id=key, result='declined')['ok']
    assert command('status', key)['state'] == 'declined'
    assert d.broker.session.deadline == idle
    d.broker.lock()
    command('status', code=1)
    assert d.send(dict(public=d.public)) == mobile.DENIED


def test_remote_disconnect_and_expiry():
    room = android_remote.Assistance(300)
    session = room.phone(dict(kind='remote-start'), 0)['session']
    poll = dict(kind='remote-next', session=session)
    scroll = dict(op='scroll', value='up')
    for state, start in (('expired', 0), ('uncertain', 40)):
        key = room.control(scroll, start)['id']
        if state == 'uncertain':
            assert room.phone(dict(kind='remote-approve', id=key, session=session), start)['ok']
        for i in range(start + 10, start + 41, 10):
            assert room.phone(poll, i)['ok']
        assert room.control(dict(op='status', value=key), start + 40)['state'] == state
        assert room.phone(dict(kind='remote-approve', id=key, session=session), start + 40) == mobile.DENIED
    assert room.phone(poll, 92) == mobile.DENIED
    assert room.control(scroll, 92) == mobile.DENIED
    assert room.phone(dict(kind='remote-start'), 93) == mobile.DENIED
    assert android_remote.Assistance(300).phone(dict(kind='remote-start'), 300) == mobile.DENIED


def test_remote_stop_only_ends_the_current_session(device):
    d = Device(device.broker, device.server, device.cert, remote=True)
    assert d.approve(d.pair()) == 200
    session = d.call(kind='remote-start')['session']
    assert d.call(kind='remote-stop', session='unrelated') == mobile.DENIED
    assert d.call(kind='remote-stop', session=session) == dict(ok=True)
    assert d.send(dict(public=d.public)) == mobile.DENIED


def test_remote_receipts_and_pairing_pages_after_stop(device):
    d = Device(device.broker, device.server, device.cert, remote=True)

    def approve_page(path):
        origin = d.server.local_origin
        return post(d.server.server_port, d.cert, path, urlencode(dict(password=MASTER, confirmed='yes')),
                    urlsplit(origin).netloc, origin)

    def command(op, value=None):
        return d.broker.dispatch(dict(action='android-remote', device=d.code, op=op, value=value))

    path = d.pair()
    status, body = approve_page(path)
    assert status == 200 and b'one session' in body and b'five minutes' in body
    status, body = approve_page(path)
    assert status == 404 and b'android remote-pair CODE' in body and b'android pair CODE' in body
    assert b'Android is paired until the vault locks' in approve_page(device.pair())[1]

    session = d.call(kind='remote-start')['session']
    done = command('tap', 'Next')['id']
    assert d.call(kind='remote-approve', session=session, id=done)['ok']
    assert d.call(kind='remote-result', session=session, id=done, result='performed')['ok']
    last = command('scroll', 'up')['id']
    assert d.call(kind='remote-approve', session=session, id=last)['ok']
    assert d.call(kind='remote-stop', session=session)['ok']
    assert command('tap', 'Next') == command('status') == mobile.DENIED
    assert d.send(dict(public=d.public)) == mobile.DENIED
    assert command('status', done) == dict(ok=True, id=done, state='performed')
    assert command('status', last) == dict(ok=True, id=last, state='uncertain')
    assert d.approve(d.pair()) == 200
    session = d.call(kind='remote-start')['session']
    waiting = command('tap', 'Next')['id']
    assert d.call(kind='remote-stop', session=session)['ok']
    assert command('status', waiting)['state'] == 'expired'
    assert command('status', done)['state'] == 'performed'
    clock = d.broker.clock
    d.broker.clock = lambda: clock() + 61
    assert command('status', done) == mobile.DENIED
