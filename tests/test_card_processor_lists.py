"""Card processor lists (0.64.0): the built-in list, the user's vault list and signed submissions.

The vault list grows only by the user's approval on a private page with the
master password. All vaults, keys, origins and shops are synthetic.
"""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime, timedelta, timezone
from importlib import resources

import pytest

from akdbx import card_processor, processor_list, processor_records
from akdbx.card_processor import address_allowed, frame_kind
from conftest import TEST_PROCESSORS as PROCESSOR_ORIGINS
from akdbx.extension_route import ExtensionError, card_route
from akdbx.processor_records import RecordError
from akdbx.writes import CROSS_SITE_DECLINED
from test_cross_site_urls import call, page
from test_writes import MASTER, OLD, deployed, reopened, template  # noqa: F401  (fixtures)

PROCESSOR = 'https://pay.processor.test'
SHOP = 'https://shop.example.test/checkout?cart=synthetic'
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
needs_ssh_keygen = pytest.mark.skipif(shutil.which('ssh-keygen') is None, reason='needs ssh-keygen')


def stage(broker, origin=PROCESSOR, shop=SHOP, **extra):
    return broker.dispatch({'action': 'request-processor-approval', 'origin': origin, 'shop': shop,
                            'card_processor_approval_protocol': 1, **extra})


def send(broker, origin=PROCESSOR, remove=False):
    return broker.dispatch({'action': 'request-processor-submission', 'origin': origin, 'remove': remove,
                            'card_processor_submission_protocol': 1})


def approve(socket, result, password=MASTER, **fields):
    return call(socket, 'POST', page(result), {'decision': 'approve', 'password': password, **fields})


def status(broker, result):
    return broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']})


def listed(path):
    vault = reopened(path)
    return processor_list.vault_origins(vault)


def trust_vault_key(broker, monkeypatch):
    """Create the vault's submission key and make this release trust it; return its public line."""
    public = broker.dispatch({'action': 'processor-key'})['submission_key']
    kind, blob = public.split()[:2]
    monkeypatch.setattr(processor_list, 'trusted_keys', lambda text=None: {(kind, blob)})
    return public


def submitters(public):
    return f'owner namespaces="{processor_records.NAMESPACE}" {" ".join(public.split()[:2])}\n'


# ----- the built-in list file ---------------------------------------------

def test_the_bundled_list_is_canonical_and_loads():
    text = resources.files('akdbx').joinpath('card_processors.json').read_text(encoding='utf-8')
    origins, removed = processor_records.parse(text)
    assert processor_records.dumps(origins, removed) == text
    assert card_processor.load_built_in(text) == tuple(r['origin'] for r in origins)
    assert all(card_processor.processor_origin(r['origin']) == r['origin'] for r in origins)


@pytest.mark.parametrize('value', [
    'http://pay.processor.test', 'https://pay.processor.test/', 'https://pay.processor.test/path',
    'https://PAY.processor.test', 'https://192.0.2.10', 'https://[2001:db8::1]', 'https://github.io',
    'https://user@pay.processor.test', 'https://pay.processor.test:443', 'https://*.processor.test', '', None, 7])
def test_processor_origins_are_exact_https_origins_on_a_registrable_domain(value):
    assert card_processor.processor_origin(value) is None


def test_frame_kind_takes_the_vault_list_as_well_as_the_built_in_list():
    top = 'https://shop.example.test/checkout'
    assert frame_kind(top, PROCESSOR + '/card') is None
    assert frame_kind(top, PROCESSOR + '/card', (PROCESSOR,)) == 'processor'
    assert frame_kind(top, PROCESSOR_ORIGINS[0] + '/x') == 'processor'


def test_one_approval_covers_every_host_of_the_processors_site():
    top = 'https://shop.example.test/checkout'
    approved = (PROCESSOR,)
    for frame in ('https://other.processor.test/card', 'https://processor.test/x', 'https://a.b.processor.test/'):
        assert frame_kind(top, frame, approved) == 'processor', frame
        assert address_allowed(top, frame, approved), frame
    # Another site, a look-alike, another port, a public suffix's sibling or an IP: no cover.
    for frame in ('https://processor.test.evil.example/x', 'https://evilprocessor.test/x',
                  'https://other.processor.test:8443/x', 'https://203.0.113.9/x'):
        assert frame_kind(top, frame, approved) is None, frame
        assert not address_allowed(top, frame, approved), frame
    assert frame_kind(top, 'https://b.github.io/x', ('https://a.github.io',)) is None
    assert frame_kind(top, 'https://pay.example.co.uk/x', ('https://cards.example.co.uk',)) == 'processor'
    assert frame_kind(top, 'https://pay.other.co.uk/x', ('https://cards.example.co.uk',)) is None
    # An approval with a port covers only itself.
    assert frame_kind(top, 'https://pay.processor.test:8443/x', ('https://pay.processor.test:8443',)) == 'processor'
    assert frame_kind(top, 'https://other.processor.test/x', ('https://pay.processor.test:8443',)) is None
    # The built-in list stays exact.
    assert frame_kind(top, 'https://m.stripe.com/x') is None


def test_both_routes_take_another_host_of_an_approved_site():
    from akdbx.browser_card import checkout_relation
    from akdbx.extension_route import address_route
    top, frame = 'https://shop.example.test/checkout', 'https://hpp.processor.test/card'
    approved = (PROCESSOR,)
    chain = [{'url': top}, {'url': frame}]
    card_route(chain, approved)
    address_route(chain, approved)
    request = dict(top_url=top, frame_url=frame)
    assert checkout_relation('card', request, approved) == 'processor'
    assert checkout_relation('identity', dict(request, address_processor=True), approved) == 'address'
    other = [{'url': top}, {'url': 'https://hpp.other-processor.test/card'}]
    for check in (card_route, address_route):
        with pytest.raises(ExtensionError):
            check(other, approved)
    assert checkout_relation('card', dict(request, frame_url=other[1]['url']), approved) is None


def test_an_approval_replaces_only_the_old_list_header(monkeypatch):
    from types import SimpleNamespace
    old = 'Payment processor addresses that akdbx may fill card fields into, on any shop.\n' + processor_list.OLD_HEADER_LINE
    entry = SimpleNamespace(notes=old + '\nhttps://pay.processor.test  (my note)\nOne address per line. Mine.',
                            save_history=lambda: None)
    monkeypatch.setattr(processor_list, 'list_entry', lambda vault: entry)
    monkeypatch.setattr(processor_list, 'vault_origins', lambda vault: ())
    processor_list.append_origin(object(), 'https://cards.other.test', 'https://shop.example.test', '2026-12-21T00:00')
    assert entry.notes.split('\n')[:4] == processor_list.LIST_HEADER.split('\n') + [
        'https://pay.processor.test  (my note)', 'One address per line. Mine.']
    assert entry.notes.endswith('https://cards.other.test  (approved 2026-12-21, first seen on https://shop.example.test)')


def test_frame_kind_and_card_route_take_the_vault_list():
    top = 'https://shop.example.test/checkout'
    chain = [{'url': top}, {'url': PROCESSOR + '/card'}]
    with pytest.raises(ExtensionError):
        card_route(chain)
    card_route(chain, (PROCESSOR,))


def test_the_vault_list_reads_every_list_entry_and_only_origins():
    # Two brokers on one synced vault can each make a list entry before the sync:
    # every line of both was approved on the private page, so both count.
    class Entry:
        def __init__(self, notes):
            self.notes = notes
            self.uuid = id(self)

        def get_custom_property(self, name):
            return 'v1' if name == processor_list.LIST_MARKER else None

    notes = (processor_list.LIST_HEADER + '\n' + PROCESSOR + '  (approved 2026-12-08, first seen on '
             'https://shop.example.test)\nnot an origin\nhttp://plain.processor.test\n')
    assert processor_list.parse_notes(notes) == (PROCESSOR,)

    class Vault:
        def __init__(self, entries):
            self.entries = entries

    import akdbx.processor_list as module
    original = module.live_entries
    try:
        module.live_entries = lambda vault: vault.entries
        assert processor_list.vault_origins(Vault([Entry(notes)])) == (PROCESSOR,)
        older, other = Entry(notes), Entry('https://cards.second-processor.test  (approved 2026-12-08)\n' + PROCESSOR)
        older.ctime, other.ctime = NOW, NOW.replace(hour=13)
        # The oldest entry first, each origin once.
        assert processor_list.vault_origins(Vault([other, older])) == (
            PROCESSOR, 'https://cards.second-processor.test')
        assert processor_list.list_entry(Vault([other, older])) is older
        assert processor_list.vault_origins(None) == ()
    finally:
        module.live_entries = original


# ----- the approval page ----------------------------------------------------

def test_stage_writes_nothing_and_the_page_shows_the_processor_and_the_shop(deployed):
    broker, typer, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    assert result['ok'] and result['state'] == 'pending' and result['origin'] == PROCESSOR
    assert result['shop'] == 'https://shop.example.test'
    assert set(result) == {'ok', 'state', 'write_handle', 'private_url', 'expires_in', 'expires_at', 'origin', 'shop'}
    assert path.read_bytes() == before
    code, body = call(socket, 'GET', page(result))
    assert code == 200
    for shown in ('Approve a payment processor', '<strong>processor.test</strong>', PROCESSOR,
                  'https://shop.example.test', 'Approve', 'Decline', 'name="password"', 'KeePassXC',
                  'every HTTPS address of <strong>processor.test</strong>', 'delete every line of that site'):
        assert shown in body
    # No trusted submission key in this vault: no box to send it on.
    assert 'name="send"' not in body
    assert OLD not in body and MASTER not in body and typer.events == []


def test_approval_with_the_master_password_adds_one_line_for_every_card_and_shop(deployed):
    broker, _, path, socket = deployed
    result = stage(broker)
    code, body = approve(socket, result)
    assert code == 200 and 'Approved' in body and MASTER not in body
    assert listed(path) == (PROCESSOR,)
    entry = reopened(path).find_entries(title=processor_list.LIST_TITLE, first=True)
    assert re.search(r'  \(approved \d{4}-\d\d-\d\d, first seen on https://shop\.example\.test\)', entry.notes)
    assert 'cart=synthetic' not in entry.notes and not entry.password
    assert status(broker, result) == {'ok': True, 'state': 'saved'}
    assert broker.approved_processors() == (PROCESSOR,)
    assert frame_kind('https://another-shop.example.test/pay', PROCESSOR + '/frame',
                      broker.approved_processors()) == 'processor'
    # Single use; and a second approval of the same origin is refused before any page.
    assert approve(socket, result)[0] == 404
    assert 'already on your approved list' in stage(broker)['error']
    # Another host of an approved processor's site is already covered: no second approval.
    assert 'site is already on your approved list' in stage(broker, origin='https://cards.processor.test')['error']
    # An origin with a port needs, and gets, an exact approval: the page names only that origin.
    ported = stage(broker, origin='https://cards.processor.test:8443')
    code, body = call(socket, 'GET', page(ported))
    assert code == 200 and 'https://cards.processor.test:8443</strong> only' in body and 'every HTTPS address' not in body
    code, body = approve(socket, ported)
    assert code == 200 and 'frames from https://cards.processor.test:8443.' in body and 'processor.test addresses' not in body
    first = reopened(path).find_entries(title=processor_list.LIST_TITLE, first=True)
    second = stage(broker, origin='https://cards.second-processor.test')
    assert approve(socket, second)[0] == 200
    assert listed(path) == (PROCESSOR, 'https://cards.processor.test:8443', 'https://cards.second-processor.test')
    # The update is a new version: strictly newer than the copy in its history,
    # so a vault merge keeps it and finds no same-second conflict.
    from akdbx import merge
    vault = reopened(path)
    entry = vault.find_entries(title=processor_list.LIST_TITLE, first=True)
    assert entry.mtime > first.mtime and entry.history[-1].mtime == first.mtime
    merge._check_ambiguity(vault)
    assert broker.dispatch({'action': 'processor-list'})['approved'] == [
        PROCESSOR, 'https://cards.processor.test:8443', 'https://cards.second-processor.test']


def test_a_second_list_entry_after_a_sync_shows_in_the_list_and_is_not_asked_again(deployed):
    # Two brokers approved before their vaults synced: both entries count for card
    # fills, so the list shows both and the second origin needs no new approval.
    broker, _, _, socket = deployed
    assert approve(socket, stage(broker))[0] == 200
    second = 'https://cards.second-processor.test'
    vault = broker.vault
    entry = vault.add_entry(vault.root_group, processor_list.LIST_TITLE, '', '',
                            notes=processor_list.LIST_HEADER + '\n' + second + '  (approved 2026-12-08)\n')
    entry.set_custom_property(processor_list.LIST_MARKER, 'v1')
    assert set(broker.approved_processors()) == {PROCESSOR, second}
    shown = broker.dispatch({'action': 'processor-list'})['approved']
    assert sorted(shown) == sorted([PROCESSOR, second]) and len(shown) == 2
    refused = stage(broker, origin=second)
    assert refused['ok'] is False and 'already on your approved list' in refused['error']


def test_decline_writes_nothing(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    code, body = call(socket, 'POST', page(result), {'decision': 'decline'})
    assert code == 200 and 'Declined' in body
    assert path.read_bytes() == before
    assert status(broker, result) == {'ok': True, 'state': 'cancelled', 'error': CROSS_SITE_DECLINED}
    assert approve(socket, result)[0] == 404 and path.read_bytes() == before


def test_agent_cannot_approve_its_own_request(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    assert call(socket, 'POST', page(result), {'decision': 'approve'})[0] == 400
    assert approve(socket, result, password='')[0] == 400
    assert call(socket, 'POST', page(result), {'decision': 'approve', 'password': MASTER},
                origin='https://evil.example')[0] == 400
    assert approve(socket, result, password='synthetic-wrong-guess')[0] == 401
    # Without a trusted key, the page offers no box, so a 'send' field is refused.
    assert approve(socket, result, send='yes')[0] == 400
    assert broker.dispatch({'action': 'approve-processor', 'write_handle': result['write_handle']})['ok'] is False
    assert path.read_bytes() == before


def test_expired_page_writes_nothing(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    broker.writes.operations[result['write_handle']].expires = broker.clock() - 1
    assert approve(socket, result)[0] == 404
    assert path.read_bytes() == before and listed(path) == ()


@pytest.mark.parametrize('origin, shop, error', [
    ('https://pay.processor.test/', SHOP, 'exact HTTPS origin'),
    ('https://192.0.2.10', SHOP, 'exact HTTPS origin'),
    (PROCESSOR, 'http://shop.example.test', 'shop must be'),
    ('https://pay.shop.example.test', SHOP, "shop's own site"),
    (PROCESSOR_ORIGINS[0], SHOP, 'built-in list'),
])
def test_requests_that_need_no_approval_or_cannot_be_approved_are_refused(deployed, origin, shop, error):
    broker, _, path, _ = deployed
    before = path.read_bytes()
    result = stage(broker, origin=origin, shop=shop)
    assert result['ok'] is False and error in result['error']
    assert path.read_bytes() == before


def test_the_list_command_shows_no_secret(deployed):
    broker, _, _, _ = deployed
    shown = broker.dispatch({'action': 'processor-list'})
    assert shown == {'ok': True, 'built_in': list(PROCESSOR_ORIGINS), 'approved': [], 'list_entry': None,
                     'submission_key': None, 'submission_key_trusted': False}
    made = broker.dispatch({'action': 'processor-key'})
    assert made['ok'] and made['created'] is True and made['submission_key'].startswith('ssh-ed25519 ')
    again = broker.dispatch({'action': 'processor-key'})
    assert again['created'] is False and again['submission_key'] == made['submission_key']
    assert 'PRIVATE' not in json.dumps(again) and 'PRIVATE' not in json.dumps(
        broker.dispatch({'action': 'processor-list'}))


# ----- signed submissions -----------------------------------------------------

@needs_ssh_keygen
def test_trusted_user_sends_with_the_box_and_the_signature_verifies(deployed, monkeypatch):
    broker, _, path, socket = deployed
    public = trust_vault_key(broker, monkeypatch)
    result = stage(broker)
    code, body = call(socket, 'GET', page(result))
    assert code == 200 and 'name="send"' in body and 'never the shop' in body
    code, body = approve(socket, result, send='yes')
    assert code == 200 and listed(path) == (PROCESSOR,)
    record = status(broker, result)['submission']
    assert set(record) == {'action', 'origin', 'added', 'signature'} and record['action'] == 'add'
    assert 'shop' not in json.dumps(record)
    data = processor_records.message('add', PROCESSOR, record['added'])
    assert processor_records.ssh_verify(submitters(public), data, record['signature']) == 'owner'
    # The record turns the built-in list into a list that the repository's check accepts.
    base = resources.files('akdbx').joinpath('card_processors.json').read_text(encoding='utf-8')
    head = processor_records.apply(base, record)
    when = datetime.strptime(record['added'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    submission, signer = processor_records.check(base, head, submitters(public), when)
    assert submission == record and signer == 'owner'


@needs_ssh_keygen
def test_send_command_signs_only_an_origin_from_the_vault_list(deployed, monkeypatch):
    broker, _, path, socket = deployed
    assert 'no trusted submission key' in send(broker)['error']
    trust_vault_key(broker, monkeypatch)
    assert 'approved list in the vault' in send(broker)['error']
    assert approve(socket, stage(broker))[0] == 200
    result = send(broker)
    assert result['ok'] and result['submission_action'] == 'add'
    code, body = call(socket, 'GET', page(result))
    assert 'Submit a payment processor to the built-in list' in body and 'name="send"' not in body
    assert status(broker, result)['state'] == 'pending' and 'submission' not in status(broker, result)
    assert approve(socket, result)[0] == 200
    assert status(broker, result)['submission']['origin'] == PROCESSOR
    # Another host of the approved site is covered, so it may be sent; the submission names it exactly.
    sibling = send(broker, origin='https://cards.processor.test')
    assert sibling['ok'] and sibling['submission_action'] == 'add'
    assert approve(socket, sibling)[0] == 200
    assert status(broker, sibling)['submission']['origin'] == 'https://cards.processor.test'
    assert 'approved list in the vault' in send(broker, origin='https://cards.other-processor.test')['error']
    removal = send(broker, origin=PROCESSOR_ORIGINS[0], remove=True)
    assert approve(socket, removal)[0] == 200
    assert set(status(broker, removal)['submission']) == {'action', 'origin', 'removed', 'signature'}
    # A removal is the repository's to check: an addition merged after this release can be withdrawn.
    assert send(broker, remove=True)['submission_action'] == 'remove'


def test_agents_cannot_move_delete_restore_or_edit_akdbx_trust_entries(deployed):
    broker, _, path, socket = deployed
    assert approve(socket, stage(broker))[0] == 200
    broker.dispatch({'action': 'processor-key'})
    before = path.read_bytes()
    for title in (processor_list.LIST_TITLE, processor_list.KEY_TITLE):
        for request in ({'action': 'move-entry', 'to_group': 'Web', 'entry_organize_protocol': 1},
                        {'action': 'delete-entry', 'entry_organize_protocol': 1},
                        {'action': 'edit-entry', 'changes': {'title': 'Renamed'}, 'entry_edit_protocol': 1},
                        {'action': 'add-url', 'url': 'https://pay.processor.test', 'additional_urls_protocol': 1}):
            found = broker.dispatch({'action': 'search', 'query': title})['entries']
            [handle] = [e['handle'] for e in found if e['title'] == title]
            response = broker.dispatch({**request, 'handle': handle})
            assert response['ok'] is False and 'only the private approval page or KeePassXC' in response['error'], (
                title, request, response)
    assert path.read_bytes() == before and listed(path) == (PROCESSOR,)


def test_a_wrong_password_signs_nothing(deployed, monkeypatch):
    broker, _, _, socket = deployed
    trust_vault_key(broker, monkeypatch)
    assert approve(socket, stage(broker))[0] == 200
    result = send(broker)
    assert approve(socket, result, password='synthetic-wrong-guess')[0] == 401
    assert 'submission' not in status(broker, result)


# ----- the repository's check -------------------------------------------------

class Signer:
    """A synthetic trusted key outside any vault, for the check's own rules."""

    def __init__(self):
        from akdbx.ssh_keys import generate, public_line
        self.key, _ = generate('ed25519')
        self.public = public_line(self.key)

    def record(self, action, origin, when):
        signature = processor_list.sshsig(self.key, processor_records.message(action, origin, when))
        stamp = 'added' if action == 'add' else 'removed'
        return {'action': action, 'origin': origin, stamp: when, 'signature': signature}


def stamp(when):
    return when.strftime('%Y-%m-%dT%H:%M:%SZ')


# A list in the bundled file's format, of the fixed test origins (the real file is data).
BASE = processor_records.dumps([{'origin': origin} for origin in PROCESSOR_ORIGINS], [])


@needs_ssh_keygen
def test_the_check_accepts_one_signed_addition_and_one_signed_removal():
    signer = Signer()
    added = processor_records.apply(BASE, signer.record('add', PROCESSOR, stamp(NOW)))
    submission, who = processor_records.check(BASE, added, submitters(signer.public), NOW)
    assert submission['origin'] == PROCESSOR and who == 'owner'
    removed = processor_records.apply(added, signer.record('remove', PROCESSOR, stamp(NOW + timedelta(hours=1))))
    submission, _ = processor_records.check(added, removed, submitters(signer.public), NOW + timedelta(hours=1))
    assert submission['action'] == 'remove'
    assert PROCESSOR not in [r['origin'] for r in processor_records.parse(removed)[0]]


@needs_ssh_keygen
@pytest.mark.parametrize('case', ['untrusted', 'namespace', 'future', 'old', 'extra-edit', 'two-origins',
                                  'tampered-origin', 'already-listed', 'replayed-removal'])
def test_the_check_refuses(case):
    signer, other = Signer(), Signer()
    trusted = submitters(signer.public)
    base, now = BASE, NOW
    if case == 'untrusted':
        head = processor_records.apply(base, other.record('add', PROCESSOR, stamp(now)))
    elif case == 'namespace':
        trusted = f'owner namespaces="git" {signer.public}\n'
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now)))
    elif case == 'future':
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now + timedelta(hours=2))))
    elif case == 'old':
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now - timedelta(days=31))))
    elif case == 'extra-edit':
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now))).replace('"version": 1,',
                                                                                                    '"version": 1, ')
    elif case == 'two-origins':
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now)))
        head = processor_records.apply(head, signer.record('add', 'https://b.processor.test', stamp(now)))
    elif case == 'tampered-origin':
        head = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now))).replace(
            PROCESSOR, 'https://pay.attacker.test')
    elif case == 'already-listed':
        with pytest.raises(RecordError):
            processor_records.apply(base, signer.record('add', PROCESSOR_ORIGINS[0], stamp(now)))
        return
    else:
        added = processor_records.apply(base, signer.record('add', PROCESSOR, stamp(now)))
        removal = signer.record('remove', PROCESSOR, stamp(now + timedelta(minutes=1)))
        removed = processor_records.apply(added, removal)
        readded = processor_records.apply(removed, signer.record('add', PROCESSOR, stamp(now + timedelta(minutes=2))))
        # The old removal, sent again, is older than the new addition.
        with pytest.raises(RecordError):
            processor_records.apply(readded, removal)
        return
    with pytest.raises(RecordError):
        processor_records.check(base, head, trusted, now)


def test_the_bump_tool_raises_the_patch_version_everywhere(tmp_path):
    import importlib.util
    from pathlib import Path
    tool = Path(__file__).resolve().parents[1] / 'tools' / 'processor_submission.py'
    spec = importlib.util.spec_from_file_location('processor_submission', tool)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (tmp_path / 'src' / 'akdbx').mkdir(parents=True)
    (tmp_path / 'tests').mkdir()
    (tmp_path / 'pyproject.toml').write_text('[project]\nversion = "1.2.3"\n', encoding='utf-8')
    (tmp_path / 'src' / 'akdbx' / '__init__.py').write_text('__version__ = "1.2.3"\n', encoding='utf-8')
    (tmp_path / 'tests' / 'test_x.py').write_text("A = '1.2.3'\nB = \"1.2.3\"\nC = '11.2.3'\n", encoding='utf-8')
    assert module.bump(tmp_path) == '1.2.4'
    assert 'version = "1.2.4"' in (tmp_path / 'pyproject.toml').read_text()
    assert (tmp_path / 'tests' / 'test_x.py').read_text() == "A = '1.2.4'\nB = \"1.2.4\"\nC = '11.2.3'\n"


def test_an_extension_card_pin_stops_when_the_user_withdraws_its_processor(monkeypatch):
    # The pin was made while the processor was approved; the fill checks the list again first.
    from types import SimpleNamespace

    from akdbx.extension_route import ExtensionHub
    hub = object.__new__(ExtensionHub)
    hub.clock = lambda: 100.0
    hub.broker = SimpleNamespace(vault=object())
    sealed = []

    class Channel:
        def seal(self, payload, label):
            sealed.append(label)
            return 'sealed'

        def call(self, *args, **kwargs):
            return {'state': 'filled'}
    pin = SimpleNamespace(closed=False, expires=130.0, created=99.0, kind='card', tab_id=1, document_id='D',
                          chain=[{'url': 'https://shop.example.test/checkout'}, {'url': PROCESSOR + '/frame'}],
                          pin_id='P', spec={}, channel=Channel(), top_url='https://shop.example.test/checkout')
    monkeypatch.setattr(processor_list, 'vault_origins', lambda vault: ('https://cards.processor.test',))
    assert hub._deliver(pin, ['synthetic-value'], lambda: True, 120.0) == 'filled' and sealed == ['fill:P']
    monkeypatch.setattr(processor_list, 'vault_origins', lambda vault: ())
    assert hub._deliver(pin, ['synthetic-value'], lambda: True, 120.0) == 'refused' and sealed == ['fill:P']


@needs_ssh_keygen
def test_open_pr_retries_on_a_new_branch(monkeypatch):
    # A failed attempt can leave its branch behind; the next attempt must not collide with it.
    import base64
    from types import SimpleNamespace

    from akdbx import processor_cli
    signer = Signer()
    submission = signer.record('add', PROCESSOR, stamp(NOW))
    branches = []

    def gh(*args, data=None):
        path = args[-1]
        if path == 'repos/owner/repo':
            return {'default_branch': 'main', 'permissions': {'push': True}}
        if path == 'repos/owner/repo/git/refs/heads/main':
            return {'object': {'sha': 'a' * 40}}
        if path.startswith('repos/owner/repo/contents/'):
            return {'content': base64.b64encode(BASE.encode()).decode(), 'sha': 'b' * 40}
        if path == 'repos/owner/repo/git/refs':
            if data['ref'] in branches:
                raise RecordError('GitHub refused: Reference already exists')
            branches.append(data['ref'])
            return {}
        if path == 'repos/owner/repo/pulls':
            return {'html_url': 'https://github.example.test/owner/repo/pull/1'}
        raise AssertionError(path)
    monkeypatch.setattr(processor_cli, '_gh', gh)
    monkeypatch.setattr(processor_cli, '_emit', lambda value: None)
    args = SimpleNamespace(write_handle='W', repo='owner/repo')

    def request(payload):
        return {'ok': True, 'submission': submission}
    assert processor_cli.open_pr(args, request) == 0
    assert processor_cli.open_pr(args, request) == 0
    prefix = 'refs/heads/processor/add-' + PROCESSOR.split('//')[1] + '-' + stamp(NOW)[:10] + '-'
    assert len(set(branches)) == 2 and all(branch.startswith(prefix) for branch in branches)


def test_the_branch_check_takes_only_the_list_and_a_base_list_that_did_not_move():
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location(
        'processor_submission', Path(__file__).resolve().parents[1] / 'tools' / 'processor_submission.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    only = {'files': [{'filename': module.LIST, 'status': 'modified'}]}
    line = lambda mode, blob, kind='blob': f'{mode} {kind} {blob}\t{module.LIST}'
    old, new = line('100644', 'a' * 40), line('100644', 'b' * 40)
    # The default branch moved (any number of other files), but not its list: the merged list is the head's.
    module.branch(only, old, old, new)
    refused = [
        ({'files': [{'filename': module.LIST, 'status': 'modified'}, {'filename': 'x.py', 'status': 'added'}]}, old, old, new),
        ({'files': [{'filename': module.LIST, 'status': 'renamed', 'previous_filename': 'old.json'}]}, old, old, new),
        (only, old, line('100644', 'c' * 40), new),        # the list changed on the default branch
        (only, old, line('100755', 'a' * 40), new),        # same content, other mode
        (only, old, old, line('120000', 'b' * 40)),        # the head made it a link
        (only, old, '', new),                              # the list is gone from the base
    ]
    for case in refused:
        with pytest.raises(RecordError):
            module.branch(*case)
