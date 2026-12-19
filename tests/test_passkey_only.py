"""Passkey-only accounts: a passwordless entry that pin-passkey registers into.

Synthetic encrypted vaults, a recording typer, a pass-through extension channel
and Yubico's python-fido2 relying party only. No browser and no real vault.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from akdbx import cli, writes
from akdbx.broker import Broker, open_vault_with_password
from test_broker import RecordingTyper, running_broker, x11_target_request as target_request
from test_passkeys import USER, page_create, page_get, server
from test_writes import MASTER, OLD, CHOSEN, deployed, reopened, template  # noqa: F401  (fixtures)

ORIGIN = 'https://passkey-only.example.com'
RP = 'passkey-only.example.com'
TOP_URL = ORIGIN + '/settings/security'
VALUES = dict(title='Synthetic passkey-only site', username='synthetic-passkey-owner',
              url=ORIGIN + '/login', group='Web')
NOTE = 'Sign-in method: Passkey. No separate site password.'


def create(broker, **changes):
    return broker.dispatch(dict(dict(action='create-passwordless-entry', metadata=VALUES,
                                     auth_method='passkey'), **changes))


def cli_args():
    return ['create-passwordless-entry',
            *[arg for key, value in VALUES.items() for arg in ('--' + key, value)],
            '--auth-method', 'passkey']


def selected(broker):
    return broker.dispatch(dict(action='search', query=VALUES['title']))['entries'][0]


class Channel:
    """A paired channel whose sealing is a pass-through: the tests check the broker, not AES-GCM."""

    def open(self, sealed, context):
        return sealed

    def seal(self, values, context):
        return values

    def notify(self, *args, **kwargs):
        pass


def pin(broker, monkeypatch, mode):
    """pin-passkey through dispatch, with the browser's arm reply replaced by fixed facts."""
    channel, pin_id = Channel(), os.urandom(16).hex()

    def arm(kind, request, spec, *args, **kwargs):
        assert kind == 'passkey' and spec['mode'] == mode
        return channel, 7, pin_id, [dict(document_id='D' * 32, url=request['top_url'])], broker.clock()
    monkeypatch.setattr(broker.extension, '_pin', arm)
    item = selected(broker)
    result = broker.dispatch(dict(action='pin-passkey', passkey_protocol=1, route='extension', page_id='0123abcd.7',
                                  frame_id='F' * 32, top_url=TOP_URL, mode=mode, handle=item['handle'],
                                  metadata=VALUES))
    assert result['ok'] is True and result['mode'] == mode and result['origin'] == ORIGIN, result
    return channel, pin_id, result['target']


def page_asks(broker, channel, pin_id, kind, options):
    message = dict(type='request', id='p1', op='passkey', pin_id=pin_id,
                   sealed=dict(value=json.dumps(dict(kind=kind, options=options)),
                               facts=dict(tab_id=7, document_id='F' * 32, pin_id=pin_id, kind=kind, url=TOP_URL)))
    with broker._vault_lock:
        answer = broker.passkeys.answer(channel, message)
    assert answer['ok'] is True, answer
    return answer['sealed']['values']  # The WebAuthn response the page receives.


def result(broker, target):
    return broker.dispatch(dict(action='passkey-result', passkey_protocol=1, target=target, timeout=5))


def commit(broker, **extra):
    return broker.dispatch(dict(action='commit-passkey', passkey_protocol=1, handle=selected(broker)['handle'],
                                metadata=VALUES, decision='site-accepted', **extra))


def test_status_names_passkey_and_the_cli_keeps_the_broker_list():
    assert writes.passwordless_capabilities() == dict(passwordless_identity_supported=True,
                                                      passwordless_identity_protocol=1,
                                                      passwordless_auth_methods=['email_code', 'passkey'])
    assert cli.PASSWORDLESS_AUTH_METHODS == writes.PASSWORDLESS_AUTH_METHODS == ('email_code', 'passkey')


def test_save_is_marked_passwordless_and_survives_restart(deployed, capsys, caplog):
    broker, typer, path, _ = deployed
    assert create(broker) == dict(ok=True, state='saved', metadata=VALUES, auth_method='passkey', passwordless=True)
    entry = reopened(path).find_entries(title=VALUES['title'], first=True)
    assert not entry.password and entry.notes == NOTE
    assert entry.get_custom_property('akdbx.passwordless') == 'v1'
    assert entry.get_custom_property('akdbx.auth-method') == 'passkey'
    assert entry.get_custom_property('akdbx.passwordless-sso') is None
    restarted = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    for instance in (broker, restarted):
        item = selected(instance)
        assert item['passwordless'] is True and item['auth_method'] == 'passkey'
        assert set(item) == {'handle', *VALUES, 'passwordless', 'auth_method'}
    assert not typer.events
    assert capsys.readouterr() == ('', '') and not caplog.records


@pytest.mark.parametrize('mode', ['login', 'password', 'username'])
def test_only_username_fill_works(deployed, mode):
    broker, typer, _, _ = deployed
    assert create(broker)['ok']
    response = broker.dispatch(dict(action='fill', mode=mode, handle=selected(broker)['handle'], **target_request(broker)))
    assert response['ok'] is (mode == 'username')
    assert typer.events == ([('type', VALUES['username'])] if mode == 'username' else [])


@pytest.mark.parametrize('action', ['update-password', 'generate-password'])
def test_password_writes_refuse(deployed, action):
    broker, typer, path, _ = deployed
    assert create(broker)['ok']
    before = path.read_bytes()
    response = broker.dispatch(dict(action=action, handle=selected(broker)['handle'], metadata=VALUES))
    assert not response['ok'] and 'no separate password' in response['error']
    assert path.read_bytes() == before and not typer.events and not broker.writes.operations


def test_duplicate_of_an_email_code_entry_is_refused(deployed):
    broker, _, path, _ = deployed
    assert create(broker, auth_method='email_code')['ok']
    before = path.read_bytes()
    response = create(broker)
    assert not response['ok'] and 'duplicate site/account' in response['error']
    assert path.read_bytes() == before


def test_register_commit_without_replace_and_sign_in(deployed, monkeypatch):
    broker, typer, path, _ = deployed
    assert create(broker)['ok']
    rp = server(RP)

    options, state = rp.register_begin(USER)
    channel, pin_id, target = pin(broker, monkeypatch, 'create')
    registration = page_asks(broker, channel, pin_id, 'create', page_create(options))
    credential = rp.register_complete(state, registration).credential_data
    assert result(broker, target) == dict(ok=True, state='pending', mode='create', rp_id=RP, origin=ORIGIN,
                                          passkey_configured=False, metadata=VALUES,
                                          passkey_delivery='extension-webauthn-v1')
    assert selected(broker)['passkey_pending'] is True

    # The first registration of a passkey-only entry needs no --replace.
    assert commit(broker) == dict(ok=True, state='saved', replaced=False, metadata=VALUES)
    item = selected(broker)
    assert item['passkey_configured'] is True and 'passkey_pending' not in item
    assert item['passwordless'] is True and item['auth_method'] == 'passkey'
    on_disk = reopened(path).find_entries(title=VALUES['title'], first=True)
    assert not on_disk.password and on_disk.notes == NOTE
    assert on_disk.get_custom_property('KPEX_PASSKEY_RELYING_PARTY') == RP

    # The site's sign-in: the saved passkey signs and the relying party accepts it.
    options, state = rp.authenticate_begin([credential])
    channel, pin_id, target = pin(broker, monkeypatch, 'get')
    assertion = page_asks(broker, channel, pin_id, 'get', page_get(options))
    assert rp.authenticate_complete(state, [credential], assertion) == credential
    assert result(broker, target) == dict(ok=True, state='signed', mode='get', rp_id=RP, origin=ORIGIN,
                                          metadata=VALUES, passkey_delivery='extension-webauthn-v1')

    # A second registration replaces the first only with --replace.
    options, _ = rp.register_begin(USER)
    channel, pin_id, target = pin(broker, monkeypatch, 'create')
    page_asks(broker, channel, pin_id, 'create', page_create(options))
    assert 'explicit --replace is required' in commit(broker)['error']
    assert commit(broker, replace=True)['replaced'] is True
    assert selected(broker)['passwordless'] is True and not typer.events


@pytest.mark.parametrize('methods', [['email_code'], [], None])
def test_cli_checks_the_broker_list_before_dispatch(monkeypatch, capsys, methods):
    calls = []

    def request(path, payload, **kwargs):
        calls.append(payload)
        status = dict(ok=True, passwordless_identity_supported=True, passwordless_identity_protocol=1)
        if methods is not None:
            status['passwordless_auth_methods'] = methods
        return status
    monkeypatch.setattr(cli, 'request', request)
    assert cli.main(cli_args()) == 1
    error = json.loads(capsys.readouterr().out)['error']
    assert 'require broker 0.96.0 or newer' in error and 'passwordless creation not sent' in error
    assert calls == [dict(action='ping')]


def test_installed_cli_saves_and_help_names_the_method(deployed):
    broker, typer, path, socket = deployed
    executable = str(Path(sys.executable).with_name('akdbx'))
    socket = socket.with_name('cli.sock')
    with running_broker(socket, broker):
        completed = subprocess.run([executable, '--socket', str(socket), *cli_args()],
                                   capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0 and not completed.stderr
    assert json.loads(completed.stdout) == dict(ok=True, state='saved', metadata=VALUES,
                                               auth_method='passkey', passwordless=True)
    assert not typer.events
    help_result = subprocess.run([executable, 'create-passwordless-entry', '--help'], capture_output=True, text=True,
                                 timeout=10, env={**os.environ, 'COLUMNS': '400'})
    assert help_result.returncode == 0 and 'pin-passkey --mode create' in help_result.stdout


def test_released_095_broker_refuses_the_method_and_the_cli_never_sends_it(deployed, tmp_path):
    """The last release without the method: its list lacks passkey, and its broker names the methods it has."""
    broker, _, path, _ = deployed
    assert create(broker)['ok']
    legacy = tmp_path / 'legacy'
    legacy.mkdir()
    archive = subprocess.run(['git', 'archive', '1c68d05ef209c8b373e17891b185963a5bf754d3', 'src/akdbx'],
                             capture_output=True, check=True, timeout=30).stdout
    subprocess.run(['tar', '-x', '-C', str(legacy)], input=archive, check=True, timeout=30)
    socket = tmp_path / 'legacy-runtime' / 'broker.sock'
    script = '''import signal,sys,threading
from pathlib import Path
from akdbx.broker import Broker,open_vault_with_password,serve
from test_writes import MASTER
from test_broker import RecordingTyper
class Audited(Broker):
    creates = 0
    def dispatch(self, request, **kwargs):
        if request.get('action') == 'create-passwordless-entry':
            self.creates += 1
        result = super().dispatch(request, **kwargs)
        if request.get('action') == 'ping':
            result['synthetic_creation_requests'] = self.creates
        return result
stop=threading.Event()
signal.signal(signal.SIGTERM,lambda *_:stop.set())
serve(Path(sys.argv[2]),Audited(open_vault_with_password(Path(sys.argv[1]),MASTER),RecordingTyper()),stop)
'''
    environment = {**os.environ, 'PYTHONPATH': str(legacy / 'src') + os.pathsep + str(Path(__file__).parent)}
    process = subprocess.Popen([sys.executable, '-c', script, str(path), str(socket)], env=environment,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        deadline = time.monotonic() + 20
        while not socket.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert socket.exists()
        status = cli.request(socket, dict(action='ping'))
        assert status['version'] == '0.95.0' and status['passwordless_auth_methods'] == ['email_code']
        executable = str(Path(sys.executable).with_name('akdbx'))
        completed = subprocess.run([executable, '--socket', str(socket), *cli_args()],
                                   capture_output=True, text=True, timeout=20)
        assert completed.returncode == 1
        error = json.loads(completed.stdout)['error']
        assert 'require broker 0.96.0 or newer' in error and 'passwordless creation not sent' in error
        assert cli.request(socket, dict(action='ping'))['synthetic_creation_requests'] == 0
        # Sent directly, the old broker refuses the method by name and saves nothing.
        before = path.read_bytes()
        direct = cli.request(socket, dict(action='create-passwordless-entry', auth_method='passkey',
                                          metadata={**VALUES, 'title': 'Another synthetic site'}))
        assert direct == dict(ok=False, error='passwordless auth_method must be email_code')
        assert path.read_bytes() == before
        # The old broker still treats a passkey-only entry as passwordless: no password goes out.
        item = cli.request(socket, dict(action='search', query=VALUES['title']))['entries'][0]
        assert item['passwordless'] is True and item['auth_method'] == 'unknown'
    finally:
        process.terminate()
        output, errors = process.communicate(timeout=10)
        assert all(secret.encode() not in output + errors for secret in (MASTER, OLD, CHOSEN))
