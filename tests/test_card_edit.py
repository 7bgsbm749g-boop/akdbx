"""edit-card: change only a saved card's cardholder name. Synthetic cards only."""
import json

import pytest

from akdbx import cli
from akdbx.broker import Broker
from akdbx.browser_card import DELIVERY
from akdbx.cards import FIELDS, read_card
from test_broker import RecordingTyper, Vault, running_broker
from test_cards import CARD, post, save, search
from test_writes import deployed, template, reopened, MASTER  # noqa: F401  (fixtures)

NEW = 'Synthetic Card Holder'


def edit(broker, selected, name=NEW, **changes):
    request = dict(action='edit-card', card_protocol=1, card_edit_protocol=1, handle=selected['handle'],
                   metadata=dict(title=selected['title'], group=selected['group']), name=name)
    request.update(changes)
    return broker.dispatch({k: v for k, v in request.items() if v is not None})


def stored(path):
    return reopened(path).find_entries(title='Synthetic Visa', first=True)


def test_status_reports_the_card_edit_protocol():
    assert Broker(Vault([]), RecordingTyper()).dispatch({'action': 'ping'})['card_edit_protocol'] == 1


def test_changes_only_the_name_keeps_history_protection_and_never_repeats_values(deployed, capsys, caplog):
    selected = save(deployed)
    broker, typer, path, _ = deployed
    before = stored(path)
    history, mtime, uuid = len(before.history), before.mtime, before.uuid
    result = edit(broker, selected)
    assert result == dict(ok=True, state='saved', title='Synthetic Visa', group='Web', name_changed=True)
    entry = stored(path)
    assert entry.uuid == uuid and read_card(entry) == dict(CARD, name=NEW)
    assert read_card(entry.history[-1]) == CARD and len(entry.history) == history + 1
    assert entry.mtime > mtime
    for field in FIELDS.values():
        assert entry._element.find('./String[Key="' + field + '"]/Value').get('Protected') == 'True'
    assert reopened(path).find_entries(title='Synthetic site', first=True).username == 'synthetic-account'
    shown = json.dumps(result) + json.dumps(search(broker))
    output = capsys.readouterr()
    for value in (NEW, CARD['name'], CARD['number'], CARD['csc'], MASTER):
        assert value not in shown + output.out + output.err + caplog.text
    assert typer.events == []
    # The handle is spent.
    assert edit(broker, selected, name='Another Synthetic Name')['error'] == 'unknown or expired handle; search again'


@pytest.mark.parametrize('changes,error', [
    (dict(metadata=dict(title='Other Visa', group='Web')), 'card metadata mismatch; search again'),
    (dict(metadata=dict(title='Synthetic Visa', group='Personal')), 'card metadata mismatch; search again'),
    (dict(metadata=dict(title='Synthetic Visa')), 'edit-card accepts only'),
    (dict(name='bad\tname'), 'invalid cardholder name'),
    (dict(name='new\nname'), 'invalid cardholder name'),
    (dict(name='zero​width'), 'invalid cardholder name'),
    (dict(name='x' * 129), 'invalid cardholder name'),
    (dict(name='   '), 'invalid cardholder name'),
    (dict(name=''), 'invalid cardholder name'),
    (dict(name=7), 'invalid cardholder name'),
    (dict(name=CARD['name']), 'card already has that cardholder name'),
    (dict(number='4111111111111111'), 'edit-card accepts only'),
    (dict(csc='999'), 'edit-card accepts only'),
    (dict(year='2033'), 'edit-card accepts only'),
    (dict(card_edit_protocol=2), 'edit-card accepts only'),
    (dict(card_protocol=None), 'edit-card accepts only'),
])
def test_refusals_change_nothing_spend_the_handle_and_never_echo(deployed, changes, error):
    selected = save(deployed)
    broker, _, path, _ = deployed
    before = path.read_bytes()
    result = edit(broker, selected, **changes)
    assert result['ok'] is False and set(result) == {'ok', 'error'} and error in result['error'], result
    supplied = changes.get('name')
    for value in ([supplied] if isinstance(supplied, str) and supplied.strip() else []) + [CARD['name'], CARD['number']]:
        assert value not in result['error']
    assert path.read_bytes() == before
    assert edit(broker, selected)['error'] == 'unknown or expired handle; search again'


def test_an_expired_handle_refuses(deployed):
    selected = save(deployed)
    broker, _, path, _ = deployed
    before, now = path.read_bytes(), broker.clock()
    broker.clock = lambda: now + 301
    assert edit(broker, selected)['error'] == 'unknown or expired handle; search again'
    assert path.read_bytes() == before


def test_a_login_handle_is_not_a_card(deployed):
    save(deployed)
    broker, _, path, _ = deployed
    login = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
    before = path.read_bytes()
    result = edit(broker, dict(login, group=login['group']))
    assert result == dict(ok=False, error='card metadata mismatch; search again')
    assert path.read_bytes() == before


def test_locked_vault_and_unavailable_writes_refuse(deployed):
    selected = save(deployed)
    broker, _, path, _ = deployed
    before = path.read_bytes()
    broker.writes.public_base = None
    assert edit(broker, selected)['error'] == 'private writes unavailable; check activation, vault/key changes and path safety'
    selected = search(broker)['entries'][0]
    broker.lock()
    result = edit(broker, selected)
    assert result['ok'] is False and result['error'] == 'vault locked'
    assert path.read_bytes() == before


def test_a_card_changed_since_the_search_refuses(deployed):
    """Another save (here a private update page) between the search and the edit spends every handle."""
    selected = save(deployed)
    broker, _, path, socket = deployed
    other = search(broker)['entries'][0]
    prepared = broker.dispatch(dict(action='update-card', card_protocol=1, handle=other['handle'],
                                    metadata=dict(title=other['title'], group=other['group'])))
    assert post(socket, prepared, dict(CARD, csc='456'))[0] == 200
    assert edit(broker, selected) == dict(ok=False, error='unknown or expired handle; search again')
    assert read_card(stored(path)) == dict(CARD, csc='456')


def test_cli_edit_card_wire_flow(deployed, capsys):
    save(deployed)
    broker, _, path, socket = deployed
    sock = socket.with_name('cli.sock')
    prefix = ['--socket', str(sock), '--unlock-origin', 'https://node.example:9443']

    def command(*args, expected=0):
        assert cli.main([*prefix, *args]) == expected
        captured = capsys.readouterr()
        for value in (NEW, CARD['name'], CARD['number'], MASTER):
            assert value not in captured.out + captured.err
        return json.loads(captured.out)

    with running_broker(sock, broker):
        assert command('status')['card_edit_protocol'] == 1
        handle = command('search-cards')['entries'][0]['handle']
        assert command('edit-card', handle, '--title', 'Synthetic Visa', '--group', 'Web', '--name', NEW) == dict(
            ok=True, state='saved', title='Synthetic Visa', group='Web', name_changed=True)
        handle = command('search-cards')['entries'][0]['handle']
        assert command('edit-card', handle, '--title', 'Synthetic Visa', '--group', 'Web', '--name', NEW,
                       expected=1) == dict(ok=False, error='card already has that cardholder name')
    assert read_card(stored(path)) == dict(CARD, name=NEW)


def test_cli_refuses_a_broker_without_the_protocol(monkeypatch, capsys):
    sent = []

    def fake(_socket, payload, **kwargs):
        sent.append(payload['action'])
        return dict(ok=True, cards_supported=True, card_protocol=1, card_delivery=DELIVERY)
    monkeypatch.setattr(cli, 'request', fake)
    assert cli.main(['edit-card', 'a' * 64, '--title', 'Synthetic Visa', '--group', 'Web', '--name', NEW]) == 1
    output = capsys.readouterr().out
    assert sent == ['ping'] and 'card edit protocol 1' in output and NEW not in output


def test_cli_withholds_a_receipt_that_repeats_the_name(monkeypatch, capsys):
    def fake(_socket, payload, **kwargs):
        if payload['action'] == 'ping':
            return dict(ok=True, cards_supported=True, card_protocol=1, card_delivery=DELIVERY, card_edit_protocol=1)
        return dict(ok=True, state='saved', title='Synthetic Visa', group='Web', name_changed=True, name=payload['name'])
    monkeypatch.setattr(cli, 'request', fake)
    assert cli.main(['edit-card', 'a' * 64, '--title', 'Synthetic Visa', '--group', 'Web', '--name', NEW]) == 2
    output = capsys.readouterr()
    assert NEW not in output.out + output.err


def test_the_cli_waits_as_long_as_for_other_vault_edits():
    """Encrypting and reopening a vault with a slow key derivation takes longer than five seconds."""
    assert cli._request_timeout({'action': 'edit-card'}) == cli._request_timeout({'action': 'edit-entry'}) == 240


def change_stored_card(broker, change):
    def mutate(candidate):
        change(next(e for e in candidate.entries if e.title == 'Synthetic Visa'))
    broker.vault = broker.vault._akdbx_store.commit(broker.vault, mutate)


def test_a_card_without_the_optional_security_code_field_keeps_it_absent(deployed):
    """Another client may save a card with no akdbx.card.csc string at all."""
    save(deployed)
    broker, _, path, _ = deployed
    change_stored_card(broker, lambda e: e._element.remove(
        e._element.find('./String[Key="' + FIELDS['csc'] + '"]')))
    result = edit(broker, search(broker)['entries'][0])
    assert result == dict(ok=True, state='saved', title='Synthetic Visa', group='Web', name_changed=True)
    entry = stored(path)
    assert read_card(entry) == dict(CARD, name=NEW, csc='')
    assert entry._element.find('./String[Key="' + FIELDS['csc'] + '"]') is None


def test_an_unprotected_card_field_refuses_before_any_write(deployed):
    save(deployed)
    broker, _, path, _ = deployed
    change_stored_card(broker, lambda e: e._element.find(
        './String[Key="' + FIELDS['month'] + '"]/Value').attrib.pop('Protected'))
    before = path.read_bytes()
    assert edit(broker, search(broker)['entries'][0]) == dict(ok=False, error='invalid or unsupported card record')
    assert path.read_bytes() == before


def test_a_future_dated_card_reports_the_clock_and_writes_nothing(deployed):
    from datetime import timedelta
    save(deployed)
    broker, _, path, _ = deployed
    live = next(e for e in broker.vault.entries if e.title == 'Synthetic Visa')
    live.mtime += timedelta(days=2)
    before = path.read_bytes()
    assert edit(broker, search(broker)['entries'][0]) == dict(
        ok=False, error='entry or history is future-dated; synchronize the clock before updating the entry')
    assert path.read_bytes() == before
