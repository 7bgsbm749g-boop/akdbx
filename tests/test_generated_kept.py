"""A generated password that is already set on its site survives other saves.

All vaults, credentials and keyboard targets here are synthetic.
"""
from __future__ import annotations

import json
import time

import pytest

from akdbx import cli, writes
from test_broker import running_broker, target_request
from test_writes import MASTER, OLD, begin, commit, deployed, fills, private_post, reopened, template  # noqa: F401

NEW = {'title': 'New site', 'username': 'new-account', 'url': 'https://new.test/login', 'group': 'Web'}
OTHER = {'title': 'Second new site', 'username': 'second-account', 'url': 'https://second.test/login', 'group': 'Web'}
SET = 'synthetic-value-of-another-agent'
ORIGIN = 'https://node.example:9443'


def handle(broker, title):
    return next(entry['handle'] for entry in broker.dispatch({'action': 'search', 'query': title})['entries']
                if entry['title'] == title)


def generate(broker, kind='generate-password', values=NEW):
    result = begin(broker, kind) if kind == 'generate-password' else broker.dispatch({'action': kind, 'metadata': values})
    assert result['ok'], result
    return result


def fill(broker, result, mode, target=None):
    return broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'),
                            'handle': result['fill_handles'][mode], 'target_url': target})


def filled(broker, typer, kind='generate-password', values=NEW):
    """A generated password in both fields of its site; returns the write and the typed value."""
    result, start = generate(broker, kind, values), len(typer.events)
    target = 'https://example.test/reset' if kind == 'generate-password' else values['url']
    assert all(reply['ok'] for reply in fills(broker, result, target=target))
    typed = {text for _, text in typer.events[start:]}
    assert len(typed) == 1
    return result, typed.pop()


def saved(broker, request):
    reply = broker.dispatch(request)
    assert reply['ok'] and reply['state'] == 'saved', reply


def as_new(broker, result, **extra):
    return broker.dispatch({'action': 'commit-password', 'write_handle': result['write_handle'],
                            'site_accepted': True, 'as_new_entry': True, **extra})


def titled(path, title):
    entries = reopened(path).find_entries(title=title)
    assert len(entries) == 1
    return entries[0]


def save_secret(broker, values, **selected):
    saved(broker, dict(action='save-secret', secret_save_protocol=1, metadata=values, secret=SET, **selected))


OTHER_SAVES = {
    'a new secret': lambda broker, socket: save_secret(broker, OTHER),
    'a private page': lambda broker, socket: private_post(
        socket, broker.dispatch({'action': 'create-entry', 'metadata': OTHER}))[0] == 200 or pytest.fail('page not saved'),
    'an edited title': lambda broker, socket: saved(broker, dict(
        action='edit-entry', handle=handle(broker, 'Unrelated'), changes={'title': 'Renamed'}, entry_edit_protocol=1)),
    'an additional URL': lambda broker, socket: saved(broker, dict(
        action='add-url', handle=handle(broker, 'Unrelated'), url='https://app.other.test/', additional_urls_protocol=1)),
    'a moved entry': lambda broker, socket: saved(broker, dict(
        action='move-entry', handle=handle(broker, 'Root entry'), to_group='Web', entry_organize_protocol=1)),
    'a new group': lambda broker, socket: saved(broker, dict(
        action='create-group', parent='Web', name='Team', group_create_protocol=1)),
}


@pytest.mark.parametrize('kind', ['generate-password', 'generate-entry'])
@pytest.mark.parametrize('other', OTHER_SAVES)
def test_a_filled_password_survives_the_save_of_another_entry(deployed, kind, other):
    broker, typer, path, socket = deployed
    result, typed = filled(broker, typer, kind)
    OTHER_SAVES[other](broker, socket)
    assert broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']}) == {'ok': True, 'state': 'pending'}
    assert commit(broker, result) == {'ok': True, 'state': 'saved'}
    entry = titled(path, 'Synthetic site' if kind == 'generate-password' else NEW['title'])
    assert entry.password == typed
    if kind == 'generate-password':
        assert [version.password for version in entry.history] == [OLD] and entry.notes == 'preserve notes'
    assert broker.writes.get(result['write_handle']).password is None


@pytest.mark.parametrize('kind', ['generate-password', 'generate-entry'])
def test_another_save_before_or_between_the_fills_does_not_end_the_write(deployed, kind):
    broker, typer, path, _ = deployed
    result = generate(broker, kind)
    target = 'https://example.test/reset' if kind == 'generate-password' else NEW['url']
    save_secret(broker, OTHER)
    assert fill(broker, result, 'password', target)['ok']
    save_secret(broker, {**OTHER, 'username': 'third-account', 'title': 'Third new site'})
    assert fill(broker, result, 'confirmation', target)['ok']
    assert commit(broker, result)['ok']
    assert len({text for _, text in typer.events}) == 1
    assert titled(path, 'Synthetic site' if kind == 'generate-password' else NEW['title']).password == typer.events[0][1]


@pytest.mark.parametrize('order', [(0, 1), (1, 0)])
@pytest.mark.parametrize('kinds', [('generate-entry', 'generate-entry'), ('generate-password', 'generate-entry')])
def test_two_agents_save_their_filled_passwords_in_each_order(deployed, kinds, order):
    broker, typer, path, _ = deployed
    staged = [filled(broker, typer, kind, values) for kind, values in zip(kinds, (NEW, OTHER))]
    assert staged[0][1] != staged[1][1]
    for index in order:
        assert commit(broker, staged[index][0]) == {'ok': True, 'state': 'saved'}
    first = NEW['title'] if kinds[0] == 'generate-entry' else 'Synthetic site'
    assert titled(path, first).password == staged[0][1]
    assert titled(path, OTHER['title']).password == staged[1][1]


def selected_values(broker):
    entry = next(e for e in broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'])
    return {key: entry[key] for key in ('title', 'username', 'url', 'group')}


SAME_ENTRY = {
    'its password': lambda broker: save_secret(broker, selected_values(broker), handle=handle(broker, 'Synthetic site')),
    'its title': lambda broker: saved(broker, dict(action='edit-entry', handle=handle(broker, 'Synthetic site'),
                                                   changes={'title': 'Synthetic site 2'}, entry_edit_protocol=1)),
    'its URLs': lambda broker: saved(broker, dict(action='add-url', handle=handle(broker, 'Synthetic site'),
                                                  url='https://app.example.test/', additional_urls_protocol=1)),
    'its group': lambda broker: saved(broker, dict(action='move-entry', handle=handle(broker, 'Synthetic site'),
                                                   to_group='', entry_organize_protocol=1)),
    'its place, to the recycle bin': lambda broker: saved(broker, dict(
        action='delete-entry', handle=handle(broker, 'Synthetic site'), entry_organize_protocol=1)),
}


@pytest.mark.parametrize('change', SAME_ENTRY)
def test_a_changed_entry_refuses_and_the_password_is_saved_as_a_new_entry(deployed, change):
    broker, typer, path, _ = deployed
    broker.vault = broker.vault._akdbx_store.commit(broker.vault, lambda vault: vault._create_or_get_recyclebin_group())
    result, typed = filled(broker, typer)
    SAME_ENTRY[change](broker)
    before = path.read_bytes()
    refused = commit(broker, result)
    assert refused['ok'] is False and refused['state'] == 'pending' and '--as-new-entry' in refused['error']
    assert path.read_bytes() == before
    status = broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']})
    assert status == {'ok': True, 'state': 'pending', 'error': refused['error']}
    receipt = as_new(broker, result)
    assert receipt == {'ok': True, 'state': 'saved', 'metadata': {
        'title': 'Synthetic site (new password)', 'username': 'synthetic-account', 'url': 'https://example.test/login', 'group': 'Web'}}
    assert typed not in json.dumps([refused, status, receipt])
    entry = titled(path, 'Synthetic site (new password)')
    assert entry.password == typed and entry.group.name == 'Web' and 'delete the other one' in entry.notes
    # The other agent's version stays as it was saved.
    kept = titled(path, 'Synthetic site 2' if change == 'its title' else 'Synthetic site')
    assert kept.password == (SET if change == 'its password' else OLD)
    assert broker.writes.get(result['write_handle']).password is None and not as_new(broker, result)['ok']
    # The saved entry can sign in at once.
    typer.events.clear()
    assert broker.dispatch({'action': 'fill', **target_request(broker, 'password'), 'mode': 'password',
                            'handle': handle(broker, 'Synthetic site (new password)')})['ok']
    assert typer.events == [('type', typed)]


def test_the_same_account_added_by_another_agent_refuses_and_both_passwords_stay(deployed):
    broker, typer, path, _ = deployed
    (first, one), (second, two), (third, three) = [filled(broker, typer, 'generate-entry') for _ in range(3)]
    assert commit(broker, first)['ok']
    for result in (second, third):
        assert commit(broker, result)['state'] == 'pending'
        assert as_new(broker, result)['ok']
    assert titled(path, 'New site').password == one
    assert titled(path, 'New site (new password)').password == two
    assert titled(path, 'New site (new password 2)').password == three


def test_a_group_that_is_gone_saves_the_new_entry_at_the_top_level(deployed):
    broker, typer, path, _ = deployed
    saved(broker, dict(action='create-group', parent='Web', name='Team', group_create_protocol=1))
    result, typed = filled(broker, typer, 'generate-entry', {**NEW, 'group': 'Web/Team'})
    store = broker.vault._akdbx_store
    broker.vault = store.commit(broker.vault, lambda vault: vault.delete_group(vault.find_groups(name='Team', first=True)))
    broker.writes.entry_saved()
    assert commit(broker, result)['state'] == 'pending'
    assert as_new(broker, result)['metadata']['group'] == ''
    entry = titled(path, 'New site (new password)')
    assert entry.password == typed and entry.group.is_root_group


def test_a_new_entry_is_only_for_a_refused_commit(deployed):
    broker, typer, path, _ = deployed
    before = path.read_bytes()
    result = generate(broker)
    assert not as_new(broker, result)['ok']
    assert all(reply['ok'] for reply in fills(broker, result))
    for extra in ({}, {'as_new_entry': 1}, {'as_new_entry': 'yes'}, {'site_accepted': False}, {'title': 'Chosen title'}):
        assert not as_new(broker, result, **extra)['ok']
    assert path.read_bytes() == before
    # None of these requests used up the password.
    assert commit(broker, result)['ok']


@pytest.mark.parametrize('kind', ['generate-password', 'generate-entry'])
def test_a_changed_destination_gets_no_password_on_its_site(deployed, kind):
    broker, typer, path, _ = deployed
    result = generate(broker, kind)
    target = 'https://example.test/reset' if kind == 'generate-password' else NEW['url']
    if kind == 'generate-password':
        SAME_ENTRY['its password'](broker)
    else:
        save_secret(broker, NEW)
    reply = fill(broker, result, 'password', target)
    assert reply['ok'] is False and 'no password filled' in reply['error'] and typer.events == []
    assert not commit(broker, result)['ok'] and not as_new(broker, result)['ok']
    assert titled(path, 'Synthetic site' if kind == 'generate-password' else NEW['title']).password == SET


def test_a_private_page_still_ends_with_another_save(deployed):
    broker, typer, path, socket = deployed
    page = begin(broker)
    result, typed = filled(broker, typer, 'generate-entry')
    save_secret(broker, OTHER)
    assert broker.dispatch({'action': 'write-status', 'write_handle': page['write_handle']}) == {
        'ok': True, 'state': 'failed', 'error': 'stale write; search and start again'}
    assert private_post(socket, page)[0] == 404
    assert commit(broker, result)['ok']
    assert titled(path, 'Synthetic site').password == OLD and titled(path, NEW['title']).password == typed


def test_a_lock_and_a_replaced_vault_still_end_a_filled_password(deployed):
    broker, typer, path, _ = deployed
    (first, _), (second, _) = filled(broker, typer), filled(broker, typer, 'generate-entry')
    with broker._vault_lock:
        broker.writes.invalidate_revision()  # as a merge does
    op = broker.writes.get(first['write_handle'])
    assert op.state == 'failed' and op.password is None and not commit(broker, first)['ok']
    third, _ = filled(broker, typer, 'generate-entry')
    assert broker.dispatch({'action': 'lock'})['ok']
    assert all(op.password is None and op.basis is None for op in broker.writes.operations.values())
    assert not commit(broker, third)['ok'] and not as_new(broker, third)['ok']
    assert titled(path, 'Synthetic site').password == OLD and not reopened(path).find_entries(title=NEW['title'])


@pytest.mark.parametrize('refused_first', [False, True])
def test_a_save_by_another_program_is_never_overwritten(deployed, refused_first):
    broker, typer, path, _ = deployed
    result, _ = filled(broker, typer)
    save_secret(broker, OTHER)
    if refused_first:
        SAME_ENTRY['its password'](broker)
        assert commit(broker, result)['state'] == 'pending'
    external = reopened(path)
    external.find_entries(title='Unrelated', first=True).notes = 'change by another program'
    external.save()
    original = path.read_bytes()
    reply = as_new(broker, result) if refused_first else commit(broker, result)
    assert not reply['ok'] and 'changed on disk' in reply['error']
    assert path.read_bytes() == original
    assert broker.writes.get(result['write_handle']).password is None


def test_a_kept_password_ends_after_one_more_lifetime_or_a_cancel(deployed):
    broker, typer, _, _ = deployed
    kept, cancelled = [filled(broker, typer)[0] for _ in range(2)]
    SAME_ENTRY['its password'](broker)
    now = time.monotonic()
    broker.clock = lambda: now + broker.handle_ttl - 5
    assert commit(broker, kept)['state'] == commit(broker, cancelled)['state'] == 'pending'
    broker.clock = lambda: now + broker.handle_ttl + 60
    # A second refusal does not extend the lifetime again.
    assert commit(broker, kept)['state'] == 'pending'
    assert broker.dispatch({'action': 'cancel-write', 'write_handle': cancelled['write_handle']})['state'] == 'cancelled'
    assert broker.writes.get(cancelled['write_handle']).password is None and not as_new(broker, cancelled)['ok']
    op = broker.writes.get(kept['write_handle'])
    broker.clock = lambda: now + 2 * broker.handle_ttl
    assert not as_new(broker, kept)['ok'] and op.password is None


def test_an_entry_that_cannot_be_compared_ends_with_another_save(deployed, monkeypatch):
    broker, typer, path, _ = deployed
    def unreadable(entry):
        raise ValueError('synthetic malformed time')
    monkeypatch.setattr(writes, 'entry_signature', unreadable)
    first, typed = filled(broker, typer)
    assert commit(broker, first)['ok'] and titled(path, 'Synthetic site').password == typed
    second, _ = filled(broker, typer)
    save_secret(broker, OTHER)
    assert not commit(broker, second)['ok'] and titled(path, 'Synthetic site').password == typed


def test_the_command_line_saves_a_new_entry_only_with_a_broker_that_can(deployed, capsys, caplog, monkeypatch):
    broker, typer, path, socket = deployed
    prefix = ['--socket', str(socket.with_name('cli.sock')), '--unlock-origin', ORIGIN]
    result, typed = filled(broker, typer)
    SAME_ENTRY['its password'](broker)
    def command(*args, expected=0):
        assert cli.main([*prefix, *args]) == expected
        captured = capsys.readouterr()
        assert not any(value in captured.out + captured.err for value in (typed, SET, OLD, MASTER))
        return json.loads(captured.out)
    with running_broker(socket.with_name('cli.sock'), broker):
        assert command('status')['generated_as_new_entry'] is True
        refused = command('commit-password', '--site-accepted', '--', result['write_handle'], expected=1)
        assert refused['state'] == 'pending'
        assert command('write-status', '--', result['write_handle'])['error'] == refused['error']
        receipt = command('commit-password', '--site-accepted', '--as-new-entry', '--', result['write_handle'])
        assert receipt['metadata']['title'] == 'Synthetic site (new password)'
    assert titled(path, 'Synthetic site (new password)').password == typed and typed not in caplog.text
    sent = []
    def older_broker(_socket, payload, **kwargs):
        sent.append(payload)
        return {'ok': True, 'version': '0.104.0', 'generated_single_field': True}
    monkeypatch.setattr(cli, 'request', older_broker)
    assert cli.main([*prefix, 'commit-password', '--site-accepted', '--as-new-entry', '--', 'w']) == 1
    assert 'broker lacks --as-new-entry' in capsys.readouterr().out and [p['action'] for p in sent] == ['ping']
    assert cli.main([*prefix, 'commit-password', '--site-accepted', '--', 'w']) == 0
    assert sent[-1] == {'action': 'commit-password', 'write_handle': 'w', 'site_accepted': True}
