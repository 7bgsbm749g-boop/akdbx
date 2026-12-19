"""The fill budget and passkey approvals: real loopback TLS pages and KDBX, a synthetic passkey."""
import hashlib
import json
import os
import re
import shutil
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pykeepass import PyKeePass

from akdbx import android_cli, approvals_cli, fill_approvals, identity_cli, passkeys as pk
from akdbx.broker import Broker
from akdbx.fill_approvals import REFUSED, SETUP_ROUTE, b64u
from akdbx.local_https import start_local_unlock_server
from test_broker import RecordingTyper
from test_local_https import free_port, get, post
from test_windows_unlock import certificates  # noqa: F401
from test_writes import MASTER, template  # noqa: F401

DAY = 86400


class Passkey:
    """A phone's passkey for the broker's address: ES256, user verification by default."""

    def __init__(self, rp='localhost'):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id, self.rp, self.count = os.urandom(16), rp, 0

    def public(self):
        return self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    def answer(self, challenge, origin, *, flags=0x05, count=None):
        self.count += 1
        auth = (hashlib.sha256(self.rp.encode()).digest() + bytes([flags])
                + (self.count if count is None else count).to_bytes(4, 'big'))
        client = json.dumps({'type': 'webauthn.get', 'challenge': challenge, 'origin': origin}).encode()
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return dict(credential=b64u(self.id), client=b64u(client), auth=b64u(auth), signature=b64u(signature))


class Lab:
    def __init__(self, broker, server, cert, now):
        self.broker, self.server, self.cert, self.now = broker, server, cert, now
        self.host = urlsplit(server.local_origin).netloc
        self.delivered, self.stub = True, True
        real = broker._dispatch_request

        def dispatch(request, delivery_ready=None):
            # A fill route that delivers (or not), so the budget is all that this test checks.
            if self.stub and request.get('action') in fill_approvals.ACTIONS:
                self.broker._resolve(request['handle'])
                return {'ok': True, 'filled': 'totp'} if self.delivered else {'ok': False, 'error': 'no target'}
            return real(request, delivery_ready=delivery_ready)
        broker._dispatch_request = dispatch

    def page(self, path, form=None):
        if form is None:
            return get(self.server.server_port, self.cert, path, self.host)
        return post(self.server.server_port, self.cert, path, urlencode(form), self.host, self.server.local_origin)

    def link(self, **request):
        url = urlsplit(self.broker.dispatch(request)['private_url'])
        return url.path + '?' + url.query

    def unlock_for_setup(self):
        """The enroll link's master password page; it also unlocks the vault. Returns the setup token."""
        code, page = self.page(self.link(action='approver-enroll'), dict(password=MASTER, confirmed='yes'))
        assert code == 200 and b'Create the approval passkey' in page
        return re.search(rb'data-token="([^"]+)"', page).group(1).decode()

    def setup(self, token, passkey):
        return self.page(SETUP_ROUTE + '?token=' + token, dict(token=token, credential=b64u(passkey.id),
                                                                public_key=b64u(passkey.public()), alg='-7'))

    def entry(self, n):
        return self.broker.vault.find_entries(title=f'Entry {n}', first=True)

    def fill(self, entry, handle=None):
        handle = handle or self.broker._new_handle(entry)
        return handle, self.broker.dispatch(dict(action='fill-totp', handle=handle, target_url='https://example.com'))


@pytest.fixture
def lab(tmp_path, certificates, template):  # noqa: F811
    cert, key = certificates
    key.chmod(0o600)
    database = tmp_path / 'test.kdbx'
    shutil.copyfile(template, database)
    vault = PyKeePass(str(database), password=MASTER)
    for n in range(8):
        vault.add_entry(vault.root_group, f'Entry {n}', f'user{n}', 'test-password', url=f'https://site{n}.example')
    vault.save()
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    now = [1_800_000_000.0]
    broker = Broker(None, RecordingTyper(), wall_clock=lambda: now[0],
                    notification_state_path=state / 'notifications.json')
    server, _ = start_local_unlock_server(broker, database, None, f'https://localhost:{free_port()}', cert, key)
    try:
        yield Lab(broker, server, cert, now)
    finally:
        server.shutdown()
        server.server_close()


def test_the_budget_limits_new_entries_after_a_passkey_is_set_up(lab):
    setup = lab.unlock_for_setup()
    entries = [lab.entry(n) for n in range(8)]
    # Without an approval passkey, fills have no budget.
    for entry in entries[:5]:
        assert lab.fill(entry)[1]['ok'] is True
    code, page = lab.setup(setup, Passkey())
    assert code == 200 and b'Approval passkey set up' in page
    # Three new entries in 24 hours; a fill that delivered nothing gives its place back.
    assert lab.fill(entries[5])[1]['ok'] and lab.fill(entries[6])[1]['ok']
    lab.delivered = False
    assert lab.fill(entries[7])[1] == {'ok': False, 'error': 'no target'}
    lab.delivered = True
    assert lab.fill(entries[7])[1]['ok']
    handle, reply = lab.fill(entries[0])
    assert reply == REFUSED and lab.broker._peek(handle) is entries[0]
    assert lab.broker.dispatch({'action': 'approver-status'})['new_today'] == 3
    # An entry filled in the last 30 days fills again; a phone delivery counts as a use but takes no place.
    assert lab.fill(entries[5])[1]['ok']
    lab.broker.fill_approvals.note_use(entries[1])
    assert lab.fill(entries[1])[1]['ok'] and lab.fill(entries[2])[1] == REFUSED
    # A day later there are new places; after 30 days an entry is new again.
    lab.now[0] += DAY + 1
    assert lab.fill(entries[0], handle)[1]['ok']
    lab.now[0] += 31 * DAY
    for entry in entries[5:]:
        assert lab.fill(entry)[1]['ok']
    assert lab.fill(entries[1])[1] == REFUSED
    # The state is saved: a new broker process keeps the passkey and the uses.
    again = fill_approvals.FillApprovals(lab.broker, lab.broker.unlock_notifications, clock=lambda: lab.now[0])
    again.vault = lab.broker.fill_approvals.vault
    assert again.vault and again.hold('fill', entries[1]) == (None, REFUSED)
    assert again.hold('fill', entries[5])[0].kind == 'recent'
    # The budget belongs to the vault file: a broker started with another vault has none.
    again.vault = 'another vault'
    assert again.hold('fill', entries[1]) == (None, None)
    # All vaults together keep at most MAX_USED uses, so the file always fits: the oldest go first.
    state = {'vaults': {f'vault {n}': {'approvers': [], 'used': {f'{n}-{k}': k for k in range(3000)}, 'new': []}
                        for n in range(3)}}
    fill_approvals._use(state, state['vaults']['vault 0'], 'now', 5000)
    assert sum(len(item['used']) for item in state['vaults'].values()) == fill_approvals.MAX_USED
    kept = state['vaults']['vault 2']['used']
    assert state['vaults']['vault 0']['used']['now'] == 5000 and '2-1000' not in kept and '2-2999' in kept
    # Two fills of one new entry at the same time take one place, whichever of them delivers.
    lab.now[0] += DAY + 1
    approvals = lab.broker.fill_approvals
    first, second = approvals.hold('fill', entries[2])[0], approvals.hold('fill', entries[2])[0]
    assert first.kind == second.kind == 'new'
    approvals.settle(first, False)
    approvals.settle(second, True)
    assert approvals.hold('fill', entries[2])[0].kind == 'recent'
    first, second = approvals.hold('fill', entries[3])[0], approvals.hold('fill', entries[3])[0]
    approvals.settle(first, True)
    # Two entries took places, so a third new entry still fills while the second fill runs.
    third, refusal = approvals.hold('fill', entries[4])
    assert refusal is None and third.kind == 'new'
    approvals.settle(second, True)
    approvals.settle(third, False)
    assert lab.broker.dispatch({'action': 'approver-status'})['new_today'] == 2


def test_an_approval_page_names_the_entries_and_needs_the_passkey(lab):
    setup = lab.unlock_for_setup()
    passkey = Passkey()
    assert lab.setup(setup, passkey)[0] == 200
    entries = [lab.entry(n) for n in range(5)]
    for entry in entries[:3]:
        assert lab.fill(entry)[1]['ok']
    handle, reply = lab.fill(entries[3])
    assert reply == REFUSED
    receipt = lab.broker.dispatch(dict(action='approve', handles=[handle], minutes=30, label='sign in to site3'))
    assert receipt['ok'] and receipt['entries'] == 1 and receipt['minutes'] == 30
    path = urlsplit(receipt['private_url'])
    path = path.path + '?' + path.query
    code, page = lab.page(path)
    assert code == 200 and b'Entry 3' in page and b'sign in to site3' in page and b'30 minutes' in page
    assert b'Login <strong>Entry 3</strong>, user3 https://site3.example' in page
    assert b'class="portal-broker">akdbx on <strong>' in page
    # A made-up token with a malformed answer is rejected before the token check, with no name.
    made_up = '/approve?token=made-up'
    refused = lab.page(made_up, dict(token='made-up', credential='AAAA', client='!', auth='AAAA', signature='AAAA'))
    assert refused[0] == 400 and b'class="portal-broker"' not in refused[1]
    challenge = re.search(rb'data-challenge="([^"]+)"', page).group(1).decode()
    token = path.split('token=')[1]
    origin = lab.server.local_origin
    # Without user verification, or for another address, the answer approves nothing.
    for answer in (passkey.answer(challenge, origin, flags=0x01), passkey.answer(challenge, 'https://localhost:1')):
        code, page = lab.page(path, dict(token=token, **answer))
        assert code == 409 and b'Not approved' in page
    assert lab.fill(entries[3], handle)[1] == REFUSED
    good = passkey.answer(challenge, origin)
    code, page = lab.page(path, dict(token=token, **good))
    assert code == 200 and b'Approved' in page
    # The approved entry fills with the same handle; another new entry is still refused.
    assert lab.fill(entries[3], handle)[1]['ok'] and lab.fill(entries[4])[1] == REFUSED
    assert lab.broker.dispatch({'action': 'approver-status'})['approvals'][0]['label'] == 'sign in to site3'
    # The link works once.
    assert lab.page(path, dict(token=token, **good))[0] == 409
    # A sign count that goes back (a copied passkey) approves nothing.
    receipt = lab.broker.dispatch(dict(action='approve', handles=[lab.broker._new_handle(entries[4])]))
    path = urlsplit(receipt['private_url'])
    path = path.path + '?' + path.query
    challenge = re.search(rb'data-challenge="([^"]+)"', lab.page(path)[1]).group(1).decode()
    code, page = lab.page(path, dict(token=path.split('token=')[1], **passkey.answer(challenge, origin, count=1)))
    assert code == 409
    # Three bad answers end the link.
    for _ in range(2):
        lab.page(path, dict(token=path.split('token=')[1], **passkey.answer(challenge, 'https://localhost:1')))
    assert lab.page(path)[0] == 404
    # An approval covers the entry as its page showed it: after a change it covers nothing.
    path = lab.link(action='approve', handles=[lab.broker._new_handle(entries[4])])
    challenge = re.search(rb'data-challenge="([^"]+)"', lab.page(path)[1]).group(1).decode()
    assert lab.page(path, dict(token=path.split('token=')[1], **passkey.answer(challenge, origin)))[0] == 200
    entries[4].url = 'https://other.example'
    assert lab.fill(entries[4])[1] == REFUSED
    entries[4].url = 'https://site4.example'
    assert lab.fill(entries[4])[1]['ok']


def test_a_real_password_fill_keeps_its_pin_when_refused_and_fills_once_approved(lab, monkeypatch):
    import test_broker
    passkey = Passkey()
    assert lab.setup(lab.unlock_for_setup(), passkey)[0] == 200
    entries = [lab.entry(n) for n in range(6)]
    for entry in entries[:3]:
        assert lab.fill(entry)[1]['ok']
    # The real password route from here on, with a pin of the entry's page.
    lab.stub = False
    monkeypatch.setattr(test_broker.Entry, 'url', 'https://site4.example')
    pin = test_broker.target_request(lab.broker, 'password')
    handle = lab.broker._new_handle(entries[4])
    request = dict(action='fill', handle=handle, mode='password', **pin)
    assert lab.broker.dispatch(dict(request)) == REFUSED and lab.broker.typer.events == []
    # One approval names two entries; the agent fills one of them with the same handle and pin.
    receipt = lab.broker.dispatch(dict(action='approve', handles=[handle, lab.broker._new_handle(entries[5])],
                                       minutes=5))
    path = urlsplit(receipt['private_url'])
    path = path.path + '?' + path.query
    challenge = re.search(rb'data-challenge="([^"]+)"', lab.page(path)[1]).group(1).decode()
    answer = passkey.answer(challenge, lab.server.local_origin)
    assert lab.page(path, dict(token=path.split('token=')[1], **answer))[0] == 200
    reply = lab.broker.dispatch(dict(request))
    assert reply['ok'] and reply['filled'] == 'password'
    assert lab.broker.typer.events == [('type', 'test-password')]
    assert lab.broker.dispatch({'action': 'approver-status'})['new_today'] == 3
    # The approval covers the second entry too; when it ends, that entry, still not filled, needs a new one.
    hold, _ = lab.broker.fill_approvals.hold('fill', entries[5])
    assert hold.kind == 'approved'
    lab.broker.fill_approvals.settle(hold, False)
    lab.now[0] += 5 * 60 + 1
    lab.stub = True
    assert lab.fill(entries[5])[1] == REFUSED and lab.fill(entries[4])[1]['ok']


def test_the_setup_refuses_a_passkey_that_the_vault_holds_and_removal_needs_the_password(lab):
    setup = lab.unlock_for_setup()
    passkey = Passkey()
    # The akdbx extension or the Android app saved the passkey in the vault: the broker could sign with it.
    entry = lab.entry(7)
    for key, value in ((pk.CREDENTIAL_ID, b64u(passkey.id)), (pk.PRIVATE_KEY, 'test-key'),
                       (pk.RELYING_PARTY, 'localhost')):
        entry.set_custom_property(key, value)
    code, page = lab.setup(setup, passkey)
    assert code == 409 and b'saved in the vault' in page
    assert lab.broker.dispatch({'action': 'approver-status'})['enrolled'] is False
    assert lab.setup(lab.unlock_for_setup(), Passkey())[0] == 200
    for n in range(4):
        lab.fill(lab.entry(n))
    assert lab.fill(lab.entry(4))[1] == REFUSED
    # Removal needs the master password on its private page.
    path = lab.link(action='approver-remove')
    assert lab.page(path, dict(password='wrong', confirmed='yes'))[0] == 401
    code, page = lab.page(path, dict(password=MASTER, confirmed='yes'))
    assert code == 200 and b'Fills have no budget now' in page
    assert lab.fill(lab.entry(4))[1]['ok'] and lab.fill(lab.entry(5))[1]['ok']


def test_the_commands_accept_the_budget_refusal_and_check_the_replies(capsys):
    assert identity_cli.valid_receipt(SimpleNamespace(command='fill-identity'), dict(REFUSED))
    assert android_cli.FILL_ERROR.fullmatch(REFUSED['error'])
    from akdbx import cli
    sent = []

    def broker(reply):
        def request(payload):
            sent.append(payload)
            return {'ok': True, 'fill_budget_protocol': 1} if payload['action'] == 'ping' else reply
        return request

    args = cli.parser().parse_args(['approve', '--handle', 'a' * 64, '--label', 'task', '--minutes', '5'])
    url = 'https://localhost:9443/approve?token=' + 'A' * 43
    assert approvals_cli.run(args, broker(dict(ok=True, private_url=url, entries=1, minutes=5))) == 0
    assert sent[-1] == dict(action='approve', handles=['a' * 64], minutes=5, label='task')
    assert json.loads(capsys.readouterr().out)['private_url'] == url
    # A reply with another page, or an older broker, is refused.
    assert approvals_cli.run(args, broker(dict(ok=True, private_url=url.replace('/approve', '/write'),
                                                entries=1, minutes=5))) == 1
    assert 'rejected' in capsys.readouterr().out
    assert approvals_cli.run(args, lambda payload: {'ok': True}) == 1
    assert '0.91.0' in capsys.readouterr().out
    status = cli.parser().parse_args(['approver', 'status'])
    reply = dict(ok=True, enrolled=True, approvers=1, approvers_here=1, recent_days=30, new_per_day=3, new_today=0,
                 approvals_total=0, approvals=[])
    assert approvals_cli.run(status, broker(reply)) == 0 and sent[-1] == {'action': 'approver-status'}
