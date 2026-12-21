"""All vaults, credentials, HTTP submissions and keyboard targets here are synthetic."""
from __future__ import annotations

import io
import importlib
import json
import os
import shutil
import stat
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

import pytest
from pykeepass import PyKeePass, create_database

from akdbx import cli
from akdbx.broker import Broker, open_vault_with_password
from akdbx.persistence import VaultStore
from akdbx.web_unlock import start_unlock_server
from akdbx.writes import metadata
from test_broker import target_request, RecordingTyper, running_broker
from test_web_unlock import call

MASTER = 'synthetic-write-master-only'
OLD = 'synthetic-old-password-only'
CHOSEN = 'synthetic-chosen-password-only'


@pytest.fixture(scope='module')
def template(tmp_path_factory):
    path = tmp_path_factory.mktemp('write-template') / 'synthetic.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER)
    # Reduce KDF cost only in these newly generated synthetic test databases.
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value = 1
    params['M'].value = 1024 * 1024
    web = vault.add_group(vault.root_group, 'Web')
    e = vault.add_entry(web, 'Synthetic site', 'synthetic-account', OLD, url='https://example.test/login', notes='preserve notes')
    e.set_custom_property('custom', 'preserve property')
    vault.add_entry(web, 'Unrelated', 'another-account', 'synthetic-unrelated-secret', url='https://other.test')
    vault.add_entry(vault.root_group, 'Root entry', 'root-user', OLD, url='https://root.test')
    buffer = io.BytesIO()
    vault.save(buffer)
    path.write_bytes(buffer.getvalue())
    return path


@pytest.fixture
def deployed(tmp_path, template):
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    vault = open_vault_with_password(path, MASTER)
    typer = RecordingTyper()
    broker = Broker(vault, typer)
    socket = tmp_path / 'private' / 'write-web.sock'
    server, _ = start_unlock_server(broker, path, None, socket, 'https://node.example:9443')
    try:
        yield broker, typer, path, socket
    finally:
        server.shutdown()
        server.server_close()


def begin(broker, action='update-password', **changes):
    selected = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
    values = {key: selected[key] for key in ('title', 'username', 'url', 'group')}
    values.update(changes.pop('metadata', {}))
    return broker.dispatch({'action': action, 'handle': selected['handle'], 'metadata': values, **changes})


def private_post(socket, result, password=CHOSEN, confirmation=CHOSEN, confirmed='yes', **kwargs):
    parts = urlsplit(result['private_url'])
    path = parts.path + '?' + parts.query
    return call(socket, 'POST', path, urlencode({'password': password, 'confirmation': confirmation, 'confirmed': confirmed}), **kwargs)


def fills(broker, result, target='https://example.test/reset'):
    return [broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'), 'handle': ref, 'target_url': target}) for ref in result['fill_handles'].values()]


def commit(broker, result, accepted=True):
    return broker.dispatch({'action': 'commit-password', 'write_handle': result['write_handle'], 'site_accepted': accepted})


def reopened(path):
    return PyKeePass(str(path), password=MASTER)


def test_private_update_preserves_vault_and_is_immediately_fillable(deployed, capsys, caplog):
    broker, typer, path, socket = deployed
    stale = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]['handle']
    prepared = begin(broker)
    old_deadline = broker.session.deadline
    parts = urlsplit(prepared['private_url'])
    pagepath = parts.path + '?' + parts.query
    code, headers, page = call(socket, 'GET', pagepath)
    assert code == 200 and headers['Cache-Control'] == 'no-store'
    assert b'synthetic-account' in page and CHOSEN.encode() not in page
    assert call(socket, 'GET', pagepath, identity=False)[0] == 404
    assert private_post(socket, prepared, confirmation='mismatch')[0] == 409
    assert private_post(socket, prepared, confirmed='no')[0] == 409
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD
    assert broker.session.deadline == old_deadline
    code, _, page = private_post(socket, prepared)
    assert broker.session.deadline > old_deadline
    assert code == 200 and CHOSEN.encode() not in page and MASTER.encode() not in page
    assert private_post(socket, prepared)[0] == 404
    assert broker.dispatch({'action': 'write-status', 'write_handle': prepared['write_handle']}) == {'ok': True, 'state': 'saved'}
    assert not broker.dispatch({'action': 'fill', **target_request(broker, 'password'), 'handle': stale})['ok']
    vault = reopened(path)
    entry = vault.find_entries(title='Synthetic site', first=True)
    assert entry.password == CHOSEN and entry.notes == 'preserve notes'
    assert entry.get_custom_property('custom') == 'preserve property'
    assert entry.history[-1].password == OLD
    assert vault.find_entries(title='Unrelated', first=True).password == 'synthetic-unrelated-secret'
    fresh = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]['handle']
    assert broker.dispatch({'action': 'fill', **target_request(broker, 'password'), 'handle': fresh, 'mode': 'password'})['ok']
    assert typer.events == [('type', CHOSEN)]
    broker.lock()
    assert broker.unlock(open_vault_with_password(path, MASTER))
    assert broker.dispatch({'action': 'write-status', 'write_handle': prepared['write_handle']}) == {'ok': True, 'state': 'saved'}
    backups = list(path.parent.glob('.*.akdbx-backup-*'))
    assert len(backups) == 1
    assert reopened(backups[0]).find_entries(title='Synthetic site', first=True).password == OLD
    for item in [path, *backups]:
        assert stat.S_IMODE(item.stat().st_mode) == 0o600
        assert all(secret.encode() not in item.read_bytes() for secret in (MASTER, OLD, CHOSEN))
    assert not list(path.parent.glob('.*.akdbx-write-*'))
    captured = capsys.readouterr()
    assert all(secret not in captured.out + captured.err + caplog.text + json.dumps(prepared) for secret in (MASTER, OLD, CHOSEN))


def test_create_user_confirmation_duplicates_and_group_safety(deployed):
    broker, _, path, socket = deployed
    values = {'title': 'New synthetic', 'username': 'new-account', 'url': 'https://new.test/login', 'group': 'Web'}
    prepared = broker.dispatch({'action': 'create-entry', 'metadata': values})
    assert prepared['ok'] and private_post(socket, prepared)[0] == 200
    assert reopened(path).find_entries(title='New synthetic', first=True).password == CHOSEN
    assert broker.dispatch({'action': 'search', 'query': 'New synthetic'})['entries']
    assert not broker.dispatch({'action': 'create-entry', 'metadata': {**values, 'title': 'Different title', 'group': '', 'url': 'https://new.test/different'}})['ok']
    assert not broker.dispatch({'action': 'create-entry', 'metadata': {**values, 'url': 'https://missing.test', 'group': 'missing'}})['ok']
    assert len(reopened(path).entries) == 4


def blank_entry_post(socket, prepared, **fields):
    # The new-entry page asks for the password once and has no confirmation box.
    values = dict(title='New synthetic', username='new-account', url='https://new.test/login',
                  group='Web', password=CHOSEN)
    values.update(fields)
    parts = urlsplit(prepared['private_url'])
    return call(socket, 'POST', parts.path + '?' + parts.query, urlencode(values))


@pytest.mark.parametrize('group', ['Web', ''])
def test_blank_entry_cli_and_private_save(deployed, capsys, caplog, group):
    broker, _, path, socket = deployed
    for fields in (dict(metadata={}), dict(metadata=None), dict(password=CHOSEN)):
        assert not broker.dispatch(dict(action='create-entry', **fields))['ok']
    assert not broker.writes.operations
    rpc = socket.with_name('cli.sock')
    command = ['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', 'create-entry']
    with running_broker(rpc, broker):
        assert cli.main(command) == 0
        prepared = json.loads(capsys.readouterr().out)
    # The receipt keeps its old keys unless a lifetime was asked for: an older CLI rejects extra keys.
    assert set(prepared) == {'ok', 'state', 'write_handle', 'private_url'}
    assert prepared['ok'] and prepared['state'] == 'pending'
    op = broker.writes.get(prepared['write_handle'])
    assert 15 * 60 - 5 < op.expires - broker.clock() <= 15 * 60
    parts = urlsplit(prepared['private_url'])
    pagepath = parts.path + '?' + parts.query
    code, headers, page = call(socket, 'GET', pagepath)
    assert code == 200 and headers['Cache-Control'] == 'no-store'
    assert all(f'name="{key}"'.encode() in page for key in ('title', 'username', 'url', 'group', 'password'))
    # Typed once, and the phone's password manager may fill the account.
    assert b'name="confirmation"' not in page and b'Repeat password' not in page and b'new-password' not in page
    assert b'autocomplete="username"' in page and b'autocomplete="current-password"' in page
    # The title leads the page, then the group; the site is optional and carries no hint.
    assert page.index(b'name="title"') < page.index(b'name="group"') < page.index(b'name="username"') < page.index(b'name="url"')
    assert b'name="url" type="text" autocomplete="off" maxlength="4096" inputmode="url"' in page and b'Site URL (optional)' in page
    assert b'url-hint' not in page and b'A name like' not in page
    # No confirmation box and no expiry paragraph; the page is named New Credential.
    assert b'name="confirmed"' not in page and b'id="page-expiry"' not in page and b'<title>AKDBX: New Credential</title>' in page
    # The top level is the default group, so a save needs no extra tap.
    assert b'<option value="" selected>Top level (no folder)</option>' in page and b'Choose a group' not in page
    assert b'<option value="Web">Web</option>' in page
    assert b'synthetic-account' not in page and CHOSEN.encode() not in page
    assert call(socket, 'GET', pagepath, identity=False)[0] == 404

    before = path.read_bytes()
    status = dict(action='write-status', write_handle=prepared['write_handle'])
    for invalid in (dict(confirmed='no'), dict(confirmation='mismatch'), dict(username=''),
                    dict(url='https://user:pass@new.test'), dict(url='https://new .test/login'), dict(url='javascript:alert(1)'),
                    dict(url='ftp://new.test'), dict(url='javascript:1'), dict(url='DATA:8080'), dict(url='fa%C3%9F.example'), dict(url='127.1'), dict(url='0x7f.1'), dict(url='https://10.1/'), dict(group='missing'),
                    dict(username='synthetic-account', url='https://example.test/other')):
        code, _, body = blank_entry_post(socket, prepared, **invalid)
        assert code == 409 and b'data-save-result="rejected"' in body
        assert all(value not in body for value in (CHOSEN.encode(), b'user:pass', b'new-account'))
        assert broker.dispatch(status) == {'ok': True, 'state': 'pending'}
    assert path.read_bytes() == before

    code, _, body = blank_entry_post(socket, prepared, group=group)
    assert code == 200 and CHOSEN.encode() not in body and b'new-account' not in body
    assert blank_entry_post(socket, prepared, group=group)[0] == 404
    assert broker.dispatch(status) == {'ok': True, 'state': 'saved'}
    entry = reopened(path).find_entries(title='New synthetic', first=True)
    assert metadata(entry) == dict(title='New synthetic', username='new-account',
                                   url='https://new.test/login', group=group)
    assert entry.password == CHOSEN
    assert entry._element.find('String[Key="Password"]/Value').get('Protected') == 'True'
    assert CHOSEN.encode() not in path.read_bytes()
    captured = capsys.readouterr()
    assert all(value not in captured.out + captured.err + caplog.text
               for value in (CHOSEN, prepared['private_url'], prepared['write_handle']))


def test_blank_entry_refuses_the_configured_recycle_bin_and_its_children(deployed):
    broker, _, path, socket = deployed

    def add_recycle_bin(vault):
        recycle_bin = vault._create_or_get_recyclebin_group()
        recycle_bin.name = 'Deleted synthetic entries'
        vault.add_group(recycle_bin, 'Nested')
        vault.add_group(vault.root_group, 'Recycle Bin')  # An ordinary group with this name.

    broker.vault = broker.vault._akdbx_store.commit(broker.vault, add_recycle_bin)
    before = path.read_bytes()
    prepared = broker.dispatch(dict(action='create-entry'))
    parts = urlsplit(prepared['private_url'])
    code, _, page = call(socket, 'GET', parts.path + '?' + parts.query)
    assert code == 200 and b'Deleted synthetic entries' not in page
    assert b'<option value="Recycle Bin">Recycle Bin</option>' in page
    for group in ('Deleted synthetic entries', 'Deleted synthetic entries/Nested'):
        code, _, body = blank_entry_post(socket, prepared, group=group)
        assert code == 409 and b'data-save-result="rejected"' in body
    assert path.read_bytes() == before
    assert blank_entry_post(socket, prepared, group='Recycle Bin')[0] == 200


@pytest.mark.parametrize('typed,saved', [
    ('x.com', 'https://x.com/'), ('X.COM', 'https://x.com/'), ('www.x.com/login', 'https://www.x.com/login'),
    ('  https://X.com  ', 'https://x.com/'), ('https://x.com?ref=1#top', 'https://x.com/?ref=1#top'),
    ('merchant.test/#/checkout', 'https://merchant.test/#/checkout'),
    ('Bücher.de/café?q=ß#é', 'https://xn--bcher-kva.de/caf%C3%A9?q=%C3%9F#%C3%A9'), ('faß.test', 'https://xn--fa-hia.test/'),
    ('http://x.com', 'https://x.com/'), ('HTTP://x.com:80/a', 'https://x.com/a'), ('http://x.com:8080', 'https://x.com:8080/'),
    ('x.com/login#', 'https://x.com/login#'), ('x.com?#top', 'https://x.com/?#top'), ('https://x.com/?', 'https://x.com/?'),
    ('x.com/login?next=https://x.com/home', 'https://x.com/login?next=https://x.com/home'),
    ('x.com/a%20b', 'https://x.com/a%20b'), ('x.com:8443/a', 'https://x.com:8443/a'), ('//x.com', 'https://x.com/'), ('', '')])
def test_blank_entry_site_is_optional_and_typed_sites_become_exact_urls(deployed, typed, saved):
    broker, _, path, socket = deployed
    prepared = broker.dispatch(dict(action='create-entry'))
    code, _, body = blank_entry_post(socket, prepared, title='My X', username='me', url=typed)
    assert code == 200, body
    entry = reopened(path).find_entries(title='My X', first=True)
    assert metadata(entry) == dict(title='My X', username='me', url=saved, group='Web')
    assert entry.password == CHOSEN
    # An entry without a site is saved and found, and nothing can fill it until a site is added.
    found = broker.dispatch({'action': 'search', 'query': 'My X'})
    assert found['ok'] and [e['url'] for e in found['entries']] == [saved]
    if saved:
        # Whatever was saved is a spelling that a fill accepts. Imported here: tests of old releases
        # import this module, and those releases lack these names.
        from akdbx.totp import https_origin
        from akdbx.writes import allowed_origins
        assert allowed_origins(entry) == {https_origin(saved)}


def test_blank_entry_without_a_site_refuses_a_second_entry_with_the_same_title_and_account(deployed):
    broker, _, path, socket = deployed
    first = broker.dispatch(dict(action='create-entry'))
    assert blank_entry_post(socket, first, title='My X', username='me', url='')[0] == 200
    second = broker.dispatch(dict(action='create-entry'))
    code, _, body = blank_entry_post(socket, second, title='My X', username='me', url='')
    assert code == 409 and b'duplicate' in body
    assert blank_entry_post(socket, second, title='My other X', username='me', url='')[0] == 200


def test_blank_entry_still_needs_title_account_and_a_matching_repeat_when_one_is_sent(deployed):
    broker, _, path, socket = deployed
    prepared = broker.dispatch(dict(action='create-entry'))
    before = path.read_bytes()
    for invalid in (dict(title=''), dict(username=''), dict(password=''), dict(confirmation='other')):
        assert blank_entry_post(socket, prepared, **invalid)[0] == 409
    assert path.read_bytes() == before
    assert blank_entry_post(socket, prepared, confirmation=CHOSEN)[0] == 200


@pytest.mark.parametrize('minutes,seconds', [(None, 15 * 60), (1, 60), (30, 30 * 60)])
def test_blank_entry_page_lifetime_is_configurable(deployed, minutes, seconds):
    broker, _, _, _ = deployed
    request = dict(action='create-entry', **({} if minutes is None else dict(valid_minutes=minutes)))
    prepared = broker.dispatch(request)
    assert prepared['ok'] and prepared.get('expires_in') == (None if minutes is None else seconds)
    op = broker.writes.get(prepared['write_handle'])
    assert op.expires - broker.clock() <= seconds and op.expires - broker.clock() > seconds - 5
    assert op.expires_at is not None


@pytest.mark.parametrize('minutes', [0, 31, True, '5', 5.0])
def test_blank_entry_page_lifetime_refuses_bad_values(deployed, minutes):
    broker, _, _, _ = deployed
    assert not broker.dispatch(dict(action='create-entry', valid_minutes=minutes))['ok']
    assert not broker.writes.operations


def test_page_lifetime_applies_only_to_pages_the_user_types_on(deployed):
    broker, _, _, _ = deployed
    selected = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
    values = {key: selected[key] for key in ('title', 'username', 'url', 'group')}
    assert not broker.dispatch(dict(action='generate-password', handle=selected['handle'], metadata=values, valid_minutes=5))['ok']
    prepared = broker.dispatch(dict(action='update-password', handle=selected['handle'], metadata=values, valid_minutes=20))
    assert prepared['ok'] and prepared['expires_in'] == 20 * 60


def test_blank_entry_cli_valid_minutes(deployed, capsys):
    broker, _, _, socket = deployed
    rpc = socket.with_name('cli.sock')
    command = ['--socket', str(rpc), '--unlock-origin', 'https://node.example:9443', 'create-entry']
    with running_broker(rpc, broker):
        assert cli.main([*command, '--valid-minutes', '25']) == 0
        prepared = json.loads(capsys.readouterr().out)
        assert prepared['expires_in'] == 25 * 60
    with pytest.raises(SystemExit):
        cli.main([*command, '--valid-minutes', '31'])


def test_blank_entry_requires_broker_support_and_preserves_prefilled_cli(monkeypatch, capsys):
    requests = []

    def older_broker(_socket, payload, **_kwargs):
        requests.append(payload)
        return {'ok': True}

    monkeypatch.setattr(cli, 'request', older_broker)
    command = ['--socket', 'synthetic.sock', 'create-entry']
    with pytest.raises(SystemExit) as error:
        cli.main([*command, '--title', 'Incomplete'])
    assert error.value.code == 2 and not requests
    assert cli.main(command) == 1
    assert requests == [{'action': 'ping'}]
    assert 'request not sent' in capsys.readouterr().out
    assert cli.main([*command, '--title', 'Full', '--username', 'account',
                     '--url', 'https://new.test', '--group', '']) == 0
    assert requests[-1] == dict(action='create-entry', metadata=dict(
        title='Full', username='account', url='https://new.test', group=''))


@pytest.mark.parametrize('field,value', [('title', 'Wrong entry'), ('username', 'wrong-account'), ('url', 'https://wrong.test'), ('group', '')])
def test_wrong_entry_metadata_rejected_and_handle_consumed(deployed, field, value):
    broker, _, path, _ = deployed
    selected = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
    values = {key: selected[key] for key in ('title', 'username', 'url', 'group')}
    result = broker.dispatch({'action': 'update-password', 'handle': selected['handle'], 'metadata': {**values, field: value}})
    assert not result['ok'] and 'mismatch' in result['error']
    assert not broker.dispatch({'action': 'fill', **target_request(broker, 'password'), 'handle': selected['handle']})['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


def test_generation_two_fills_site_acceptance_and_same_persisted_secret(deployed, capsys, caplog):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password', length=32, symbols='-_!')
    assert result['ok'] and 'private_url' not in result
    assert not commit(broker, result)['ok']
    assert all(r['ok'] for r in fills(broker, result))
    generated = typer.events[0][1]  # Only a recording synthetic keyboard sees it.
    assert len(generated) == 32 and typer.events == [('type', generated)] * 2
    assert set(generated) <= set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_!')
    assert all(any(c in group for c in generated) for group in ('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789', '-_!'))
    assert not commit(broker, result, accepted=False)['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD
    assert commit(broker, result) == {'ok': True, 'state': 'saved'}
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == generated
    assert not commit(broker, result)['ok']
    assert not any(r['ok'] for r in fills(broker, result))
    assert all(op.password is None for op in broker.writes.operations.values())
    captured = capsys.readouterr()
    assert generated not in captured.out + captured.err + caplog.text + json.dumps(result)


def test_generated_new_entry_requires_both_fills_and_acceptance(deployed, capsys, caplog):
    broker, typer, path, _ = deployed
    values = {'title': 'New generated', 'username': 'new-account', 'url': 'https://new.test/login', 'group': 'Web'}
    result = broker.dispatch({'action': 'generate-entry', 'metadata': values})
    assert result['ok'] and 'private_url' not in result
    assert broker.writes.by_token(broker.writes.get(result['write_handle']).token) is None
    assert not commit(broker, result)['ok']
    assert reopened(path).find_entries(title=values['title'], first=True) is None
    assert all(r['ok'] for r in fills(broker, result, target='https://new.test/reset'))
    secret = typer.events[0][1]
    assert typer.events == [('type', secret)] * 2
    assert not commit(broker, result, accepted=False)['ok']
    assert commit(broker, result) == {'ok': True, 'state': 'saved'}
    assert reopened(path).find_entries(title=values['title'], first=True).password == secret
    assert not broker.dispatch({'action': 'generate-entry', 'metadata': values})['ok']
    assert secret not in json.dumps(result) + capsys.readouterr().out + caplog.text


def test_generated_new_entry_rechecks_duplicate_and_rejects_wrong_target(deployed):
    broker, typer, path, socket = deployed
    values = {'title': 'New generated', 'username': 'new-account', 'url': 'https://new.test/login', 'group': 'Web'}
    wrong = broker.dispatch({'action': 'generate-entry', 'metadata': values})
    assert not any(r['ok'] for r in fills(broker, wrong, target='https://other.test/reset'))
    assert not commit(broker, wrong)['ok'] and typer.events == []
    generated = broker.dispatch({'action': 'generate-entry', 'metadata': values})
    assert all(r['ok'] for r in fills(broker, generated, target='https://new.test/reset'))
    other = broker.dispatch({'action': 'create-entry', 'metadata': values})
    assert private_post(socket, other)[0] == 200
    assert not commit(broker, generated)['ok']
    assert reopened(path).find_entries(title=values['title'], first=True).password == CHOSEN


def test_single_field_generated_entry_needs_one_fill_then_acceptance(deployed, capsys, caplog):
    broker, typer, path, _ = deployed
    assert broker.dispatch({'action': 'ping'})['generated_single_field'] is True
    values = {'title': 'Single field', 'username': 'single-account', 'url': 'https://single.test/signup', 'group': 'Web'}
    result = broker.dispatch({'action': 'generate-entry', 'metadata': values, 'single_field': True})
    assert result['ok'] and result['single_field'] is True and set(result['fill_handles']) == {'password'}
    # The commit refuses before the one fill, and with site acceptance missing.
    assert not commit(broker, result)['ok']
    assert reopened(path).find_entries(title=values['title'], first=True) is None
    assert all(r['ok'] for r in fills(broker, result, target='https://single.test/signup'))
    secret = typer.events[0][1]
    assert typer.events == [('type', secret)]
    assert not commit(broker, result, accepted=False)['ok']
    assert commit(broker, result) == {'ok': True, 'state': 'saved'}
    assert reopened(path).find_entries(title=values['title'], first=True).password == secret
    assert not commit(broker, result)['ok']
    assert not any(r['ok'] for r in fills(broker, result, target='https://single.test/signup'))
    assert not broker.dispatch({'action': 'generate-entry', 'metadata': values, 'single_field': True})['ok']
    assert all(op.password is None for op in broker.writes.operations.values())
    assert secret not in json.dumps(result) + capsys.readouterr().out + caplog.text


def test_single_field_generated_password_has_no_confirmation_reference(deployed):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password', single_field=True)
    assert result['ok'] and set(result['fill_handles']) == {'password'}
    assert len(broker.writes.get(result['write_handle']).fill_refs) == 1
    # A reference from another write's confirmation mode cannot count here.
    other = broker.dispatch({'action': 'generate-entry', 'metadata': {
        'title': 'Other', 'username': 'other-account', 'url': 'https://example.test/x', 'group': 'Web'}})
    confirmation = other['fill_handles']['confirmation']
    assert broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'),
                            'handle': confirmation, 'target_url': 'https://example.test/x'})['ok']
    assert not commit(broker, result)['ok']
    # Wrong origin consumes the only reference; the write cannot commit.
    assert not fills(broker, result, target='https://attacker.test/reset')[0]['ok']
    assert not any(r['ok'] for r in fills(broker, result))
    assert not commit(broker, result)['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


def test_single_field_cannot_be_added_to_a_staged_write(deployed):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password')
    assert set(result['fill_handles']) == {'password', 'confirmation'} and 'single_field' not in result
    [password] = [r for mode, r in result['fill_handles'].items() if mode == 'password']
    assert broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'), 'handle': password,
                            'target_url': 'https://example.test/reset'})['ok']
    refused = broker.dispatch({'action': 'commit-password', 'write_handle': result['write_handle'],
                               'site_accepted': True, 'single_field': True})
    assert refused['ok'] is False and 'commit accepts only' in refused['error']
    assert not commit(broker, result)['ok']
    assert broker.writes.get(result['write_handle']).single_field is False
    confirmation = result['fill_handles']['confirmation']
    assert not broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'), 'handle': confirmation,
                                'target_url': 'https://example.test/reset', 'single_field': True})['ok']
    assert not commit(broker, result)['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


@pytest.mark.parametrize('action,value', [('generate-password', 'yes'), ('generate-password', 1),
                                          ('generate-entry', None), ('update-password', True), ('create-entry', True)])
def test_single_field_option_is_a_boolean_for_generated_writes_only(deployed, action, value):
    broker, typer, _, _ = deployed
    if action in {'create-entry', 'generate-entry'}:
        result = broker.dispatch({'action': action, 'single_field': value, 'metadata': {
            'title': 'New', 'username': 'new-account', 'url': 'https://new.test/login', 'group': 'Web'}})
    else:
        result = begin(broker, action, single_field=value)
    assert result['ok'] is False and 'single_field' in result['error']
    assert broker.writes.operations == {} and typer.events == []


def test_explicit_false_single_field_keeps_two_fills(deployed):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password', single_field=False)
    assert set(result['fill_handles']) == {'password', 'confirmation'} and 'single_field' not in result
    assert broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'),
                            'handle': result['fill_handles']['password'], 'target_url': 'https://example.test/reset'})['ok']
    assert not commit(broker, result)['ok']
    assert broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'),
                            'handle': result['fill_handles']['confirmation'], 'target_url': 'https://example.test/reset'})['ok']
    assert commit(broker, result) == {'ok': True, 'state': 'saved'}


def test_cli_single_field_flow_and_old_broker_refusal(deployed, capsys, caplog, monkeypatch):
    broker, typer, path, socket = deployed
    prefix = ['--socket', str(socket.with_name('cli.sock')), '--unlock-origin', 'https://node.example:9443']
    def command(*args, expected=0):
        if args[0] == 'fill-generated':
            args = (args[0], *args[2:], '--target', target_request(broker, 'password')['target'], '--', args[1])
        elif args[0] == 'commit-password':
            args = (args[0], *args[2:], '--', args[1])
        assert cli.main([*prefix, *args]) == expected
        captured = capsys.readouterr()
        assert MASTER not in captured.out + captured.err and OLD not in captured.out + captured.err
        return json.loads(captured.out) if captured.out else captured.err
    meta = ['--title', 'CLI single', '--username', 'cli-single', '--url', 'https://single.test/signup', '--group', 'Web']
    with running_broker(socket.with_name('cli.sock'), broker):
        assert command('status')['generated_single_field'] is True
        generated = command('generate-entry', *meta, '--single-field')
        assert set(generated['fill_handles']) == {'password'} and generated['single_field'] is True
        assert command('commit-password', generated['write_handle'], '--site-accepted', expected=1)['ok'] is False
        assert command('fill-generated', generated['fill_handles']['password'], '--target-url', 'https://single.test/signup')['ok']
        assert command('commit-password', generated['write_handle'], '--site-accepted')['state'] == 'saved'
    secret = typer.events[0][1]
    assert typer.events == [('type', secret)] and secret not in caplog.text
    assert reopened(path).find_entries(title='CLI single', first=True).password == secret
    # A broker without the capability never receives the option.
    sent = []
    def old_broker(_socket, payload, **kwargs):
        sent.append(payload['action'])
        return {'ok': True, 'version': '0.30.0', 'generated_entry_protocol': 1}
    monkeypatch.setattr(cli, 'request', old_broker)
    for name, extra in (('generate-entry', ()), ('generate-password', ('selected-handle',))):
        sent.clear()
        assert cli.main([*prefix, name, *extra, *meta, '--single-field']) == 1
        out = capsys.readouterr().out
        assert 'lacks generated single-field support' in out and sent == ['ping'] * (2 if name == 'generate-entry' else 1)
    # A receipt with a different fill count is refused before any fill.
    monkeypatch.setattr(cli, 'request', lambda _s, payload, **k: (
        {'ok': True, 'generated_entry_protocol': 1, 'generated_single_field': True} if payload['action'] == 'ping'
        else {'ok': True, 'write_handle': 'w', 'state': 'pending', 'fill_handles': {'password': 'a', 'confirmation': 'b'}}))
    assert cli.main([*prefix, 'generate-entry', *meta, '--single-field']) == 2
    assert 'unexpected fill references' in capsys.readouterr().err
    for receipt in ({'write_handle': '', 'fill_handles': {'password': 'a'}},
                    {'write_handle': 'w', 'fill_handles': {'password': None}},
                    {'write_handle': 'w', 'fill_handles': {'password': ''}}):
        monkeypatch.setattr(cli, 'request', lambda _s, payload, receipt=receipt, **k: (
            {'ok': True, 'generated_entry_protocol': 1, 'generated_single_field': True} if payload['action'] == 'ping'
            else {'ok': True, 'state': 'pending', 'single_field': True, **receipt}))
        assert cli.main([*prefix, 'generate-entry', *meta, '--single-field']) == 2
        assert 'unexpected fill references' in capsys.readouterr().err
    monkeypatch.setattr(cli, 'request', lambda _s, payload, **k: (
        {'ok': True, 'generated_entry_protocol': 1} if payload['action'] == 'ping'
        else {'ok': True, 'write_handle': 'w', 'state': 'pending', 'fill_handles': {'password': 'a', 'confirmation': 'a'}}))
    assert cli.main([*prefix, 'generate-entry', *meta]) == 2
    assert 'unexpected fill references' in capsys.readouterr().err


@pytest.mark.parametrize('policy', [{'length': 8}, {'length': True}, {'length': 129}, {'symbols': '\n'}, {'symbols': 'abc'}])
def test_unsafe_generation_policy_rejected(deployed, policy):
    broker, typer, _, _ = deployed
    assert not begin(broker, 'generate-password', **policy)['ok']
    assert typer.events == []


def test_target_mismatch_and_consumed_generated_references(deployed):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password', symbols='')
    assert not any(r['ok'] for r in fills(broker, result, target='https://attacker.test/reset'))
    assert not any(r['ok'] for r in fills(broker, result))
    assert not commit(broker, result)['ok'] and typer.events == []
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


@pytest.mark.parametrize('reason', ['cancel', 'expire', 'restart'])
def test_rejection_cancel_expiry_restart_discard_staged_secret(deployed, reason):
    broker, typer, path, _ = deployed
    result = begin(broker, 'generate-password')
    assert all(r['ok'] for r in fills(broker, result))
    if reason == 'cancel':
        assert broker.dispatch({'action': 'cancel-write', 'write_handle': result['write_handle']})['state'] == 'cancelled'
        assert broker.writes.get(result['write_handle']).password is None
    elif reason == 'expire':
        broker.clock = lambda: time.monotonic() + 600
    else:
        broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    assert not commit(broker, result)['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD
    broker.writes._prune()
    assert all(op.password is None for op in broker.writes.operations.values())


def test_stale_parallel_updates_do_not_overwrite(deployed):
    broker, _, path, socket = deployed
    first, second = begin(broker), begin(broker)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda result: private_post(socket, result)[0], [first, second]))
    assert sorted(outcomes) == [200, 404]
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == CHOSEN


def test_external_vault_change_is_preserved(deployed):
    broker, _, path, socket = deployed
    prepared = begin(broker)
    external = reopened(path)
    external.find_entries(title='Unrelated', first=True).notes = 'external change'
    external.save()
    original = path.read_bytes()
    code, _, page = private_post(socket, prepared)
    assert code == 409 and b'changed on disk' in page
    assert path.read_bytes() == original
    assert broker.vault.find_entries(title='Synthetic site', first=True).password == OLD
    assert reopened(path).find_entries(title='Unrelated', first=True).notes == 'external change'


@pytest.mark.parametrize('failure', ['serialize', 'backup', 'replace', 'durability'])
def test_save_failure_no_false_success_and_no_disclosure(deployed, monkeypatch, caplog, capsys, failure):
    broker, _, path, socket = deployed
    prepared = begin(broker)
    original = path.read_bytes()
    def fail(*args, **kwargs):
        raise OSError(CHOSEN + MASTER)
    if failure == 'serialize':
        monkeypatch.setattr(PyKeePass, 'save', fail)
    elif failure == 'backup':
        monkeypatch.setattr(VaultStore, '_write_file', fail)
    elif failure == 'replace':
        monkeypatch.setattr(os, 'replace', fail)
    else:
        real_replace = os.replace
        def replace_then_fail(*args, **kwargs):
            real_replace(*args, **kwargs)
            monkeypatch.setattr(os, 'fsync', fail)
        monkeypatch.setattr(os, 'replace', replace_then_fail)
    code, _, page = private_post(socket, prepared)
    assert code == 409
    assert all(secret.encode() not in page for secret in (CHOSEN, MASTER))
    if failure != 'durability':
        assert path.read_bytes() == original
        assert broker.vault.find_entries(title='Synthetic site', first=True).password == OLD
    else:
        assert b'uncertain' in page and broker.dispatch({'action': 'ping'})['recovery_required']
        assert not broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['ok']
        assert list(path.parent.glob('.*.akdbx-backup-*'))
    assert not list(path.parent.glob('.*.akdbx-write-*'))
    captured = capsys.readouterr()
    assert all(secret not in captured.out + captured.err + caplog.text for secret in (CHOSEN, MASTER))


def test_generated_save_failure_discards_stage_preserves_old_vault(deployed, monkeypatch):
    broker, _, path, _ = deployed
    result = begin(broker, 'generate-password')
    assert all(r['ok'] for r in fills(broker, result))
    monkeypatch.setattr(os, 'replace', lambda *a, **kw: (_ for _ in ()).throw(OSError('synthetic failure')))
    assert not commit(broker, result)['ok']
    assert broker.writes.get(result['write_handle']).password is None
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


@pytest.mark.parametrize('unreadable', [False, True])
def test_ambiguous_rename_blocks_old_credentials_and_preserves_backup(deployed, monkeypatch, unreadable):
    broker, typer, path, socket = deployed
    prepared = begin(broker)
    original = path.read_bytes()
    selected = broker.dispatch(dict(action='search', query='Synthetic site'))['entries'][0]
    pin = target_request(broker, 'password')
    real_replace = os.replace
    store = broker.vault._akdbx_store

    def fail(*args, **kwargs):
        raise OSError(CHOSEN + MASTER)

    def renamed_then_error(*args, **kwargs):
        real_replace(*args, **kwargs)
        if unreadable:
            monkeypatch.setattr(store, '_read', fail)
        fail()

    monkeypatch.setattr(os, 'replace', renamed_then_error)
    code, _, page = private_post(socket, prepared)
    assert code == 409 and b'uncertain' in page
    assert CHOSEN.encode() not in page and MASTER.encode() not in page
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == CHOSEN
    assert broker.vault.find_entries(title='Synthetic site', first=True).password == OLD
    assert broker.dispatch(dict(action='ping'))['recovery_required'] is True
    assert not broker.dispatch(dict(action='search', query='Synthetic site'))['ok']
    assert not broker.dispatch(dict(action='fill', handle=selected['handle'], mode='password', **pin))['ok']
    assert not broker.dispatch(dict(action='update-password', handle=selected['handle'],
                                    metadata={key: selected[key] for key in ('title', 'username', 'url', 'group')}))['ok']
    assert not typer.events
    assert any(backup.read_bytes() == original for backup in path.parent.glob('.*.akdbx-backup-*'))
    assert not list(path.parent.glob('.*.akdbx-write-*'))


@pytest.mark.parametrize('action', ['update-password', 'generate-password'])
def test_repeated_password_updates_advance_history_clocks(deployed, monkeypatch, action):
    import akdbx.writes as writes
    from akdbx.merge import _check_ambiguity
    broker, _, path, socket = deployed
    original = reopened(path).find_entries(title='Synthetic site', first=True).mtime
    now = [original.timestamp() + 1]
    broker.wall_clock = lambda: now[0]
    waited = []

    def advance_clock(delay):
        waited.append(delay)
        now[0] += 1

    monkeypatch.setattr(writes, 'sleep', advance_clock)
    previous = original
    for index in range(2):
        prepared = begin(broker, action)
        if action == 'generate-password':
            assert all(result['ok'] for result in fills(broker, prepared))
            assert commit(broker, prepared)['ok']
        else:
            assert private_post(socket, prepared, password=CHOSEN + str(index), confirmation=CHOSEN + str(index))[0] == 200
        current = reopened(path).find_entries(title='Synthetic site', first=True)
        assert current.mtime > previous and current.history[-1].mtime == previous
        assert current.mtime.timestamp() <= now[0]
        assert len(current.history) == index + 1
        _check_ambiguity(broker.vault)
        previous = current.mtime
    assert waited == [0.05]


@pytest.mark.parametrize('action', ['update-password', 'generate-password'])
@pytest.mark.parametrize('preserve', [False, True])
def test_password_update_survives_merge_with_older_branch(deployed, tmp_path, action, preserve):
    broker, _, path, socket = deployed
    source_path = tmp_path / 'older-branch.kdbx'
    source = reopened(path)
    older = source.find_entries(title='Synthetic site', first=True)
    original = older.mtime
    older.mtime = original + timedelta(seconds=1)
    source.add_entry(source.root_group, 'Source only', 'other', 'synthetic-source-only')
    source.save(source_path)
    broker.wall_clock = lambda: original.timestamp() + 10
    prepared = begin(broker, action)
    if action == 'generate-password':
        password = broker.writes.get(prepared['write_handle']).password
        assert all(result['ok'] for result in fills(broker, prepared))
        assert commit(broker, prepared)['ok']
    else:
        password = CHOSEN
        assert private_post(socket, prepared)[0] == 200
    options = dict(preserve_conflicts=True, active_verification='semantic-v1') if preserve else {}
    result = broker.dispatch(dict(action='merge', source=str(source_path), operation_id=uuid.uuid4().hex, **options))
    assert result['ok'] and result['state'] == 'saved', result
    current = reopened(path).find_entries(title='Synthetic site', first=True)
    assert current.password == password and current.mtime == original + timedelta(seconds=10)
    assert any(version.password == OLD for version in current.history)


@pytest.mark.parametrize('future_in', ['active', 'history'])
def test_future_entry_clock_refuses_password_update(deployed, future_in):
    broker, typer, path, socket = deployed
    vault = reopened(path)
    entry = vault.find_entries(title='Synthetic site', first=True)
    now = entry.mtime
    entry.mtime = now + timedelta(days=365)
    if future_in == 'history':
        entry.save_history()
        entry.mtime = now - timedelta(days=1)
    vault.save()
    broker.vault = open_vault_with_password(path, MASTER)
    broker.wall_clock = lambda: now.timestamp()
    before = path.read_bytes()
    code, _, page = private_post(socket, begin(broker))
    assert code == 409 and b'future-dated' in page and CHOSEN.encode() not in page
    assert path.read_bytes() == before and not typer.events


@pytest.mark.parametrize('namespace', ['akdbx', 'agentic_kdbx'])
@pytest.mark.parametrize('future_in', ['active', 'history', 'rollback'])
def test_future_clock_blocks_generated_preparation_and_delivery(template, tmp_path, namespace, future_in):
    module = importlib.import_module(namespace + '.broker')
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    vault = reopened(path)
    entry = vault.find_entries(title='Synthetic site', first=True)
    now = entry.mtime.timestamp()
    if future_in != 'rollback':
        entry.mtime += timedelta(days=365)
        if future_in == 'history':
            entry.save_history()
            entry.mtime -= timedelta(days=366)
        vault.save()
    broker = module.Broker(module.open_vault_with_password(path, MASTER), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    broker.wall_clock = lambda: now
    before = path.read_bytes()
    try:
        prepared = begin(broker, 'generate-password')
        if future_in == 'rollback':
            assert prepared['ok'], prepared  # Same-second preparation must not wait for a newer second.
            broker.wall_clock = lambda: now - 1
            result = broker.dispatch(dict(action='fill-generated',
                handle=prepared['fill_handles']['password'], target_url='https://example.test/reset',
                **target_request(broker)))
        else:
            result = prepared
            assert not broker.writes.operations
        assert not result['ok'] and 'future-dated' in result['error'], result
        assert not broker.typer.events and path.read_bytes() == before
        assert not list(path.parent.glob('.*.akdbx-backup-*'))
    finally:
        broker.unlock_notifications.close()


@pytest.mark.parametrize('bad,other', [('%FF', '%FE'), ('%C3', '%C2')])
def test_private_form_rejects_lossy_percent_utf8_without_consuming_write(deployed, bad, other):
    broker, typer, path, socket = deployed
    prepared = begin(broker)
    parts = urlsplit(prepared['private_url'])
    route = parts.path + '?' + parts.query
    before = path.read_bytes()
    body = f'password=synthetic-{bad}-tail&confirmation=synthetic-{other}-tail&confirmed=yes'
    status, _, page = call(socket, 'POST', route, body)
    assert status == 400 and b'synthetic-' not in page
    assert broker.writes.get(prepared['write_handle']).state == 'pending'
    assert path.read_bytes() == before and not typer.events
    assert not list(path.parent.glob('.*.akdbx-backup-*'))
    valid = 'synthetic-\ufffd-tail'
    assert private_post(socket, prepared, password=valid, confirmation=valid)[0] == 200
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == valid


@pytest.mark.parametrize('clock', ['frozen', 'backward', 'invalid'])
def test_nonadvancing_clock_refuses_password_update(deployed, monkeypatch, clock):
    import akdbx.writes as writes
    broker, typer, path, socket = deployed
    stamp = broker.vault.find_entries(title='Synthetic site', first=True).mtime.timestamp()
    now = [float('nan') if clock == 'invalid' else stamp]
    broker.wall_clock = lambda: now[0]
    ticks = iter([0, 0, 2])
    monkeypatch.setattr(writes, 'monotonic', lambda: next(ticks))
    monkeypatch.setattr(writes, 'sleep', lambda _: now.__setitem__(0, stamp - (clock == 'backward')))
    before = path.read_bytes()
    code, _, page = private_post(socket, begin(broker))
    assert code == 409 and CHOSEN.encode() not in page
    assert path.read_bytes() == before and not typer.events


@pytest.mark.parametrize('namespace', ['akdbx', 'agentic_kdbx'])
@pytest.mark.parametrize('latest_in', ['active', 'history'])
@pytest.mark.parametrize('hook', ['caller', 'backend'])
@pytest.mark.parametrize('change', ['rollback', 'invalid', 'stable'])
def test_generated_delivery_rechecks_clock_after_preflight(template, tmp_path, namespace, latest_in, hook, change):
    """A ready callback must refuse a changed clock before the first key is sent."""
    module = importlib.import_module(namespace + '.broker')
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    vault = reopened(path)
    entry = vault.find_entries(title='Synthetic site', first=True)
    latest = entry.mtime
    if latest_in == 'history':
        entry.save_history()
        entry.mtime = latest - timedelta(days=1)
        vault.save()
    wall = [latest.timestamp() + 1]

    def change_clock():
        if change != 'stable':
            wall[0] = latest.timestamp() - 1 if change == 'rollback' else float('nan')

    class StepTyper(RecordingTyper):
        def deliver(self, identity, steps, ready, *, guard=None):
            if hook == 'backend':
                change_clock()
            return super().deliver(identity, steps, ready, guard=guard)

    def caller_ready():
        if hook == 'caller':
            change_clock()
        return True

    broker = module.Broker(module.open_vault_with_password(path, MASTER), StepTyper(), wall_clock=lambda: wall[0])
    broker.writes.public_base = 'https://node.example:9443'
    before = path.read_bytes()
    try:
        assert broker.dispatch(dict(action='ping'))['writes_available'] is True
        prepared = begin(broker, 'generate-password')
        assert prepared['ok'], prepared
        results = []
        for reference in prepared['fill_handles'].values():
            wall[0] = latest.timestamp() + 1
            results.append(broker.dispatch(dict(action='fill-generated', handle=reference,
                target_url='https://example.test/reset', start_deadline=broker.clock() + module.FILL_START_TIMEOUT,
                **target_request(broker, 'password')), delivery_ready=caller_ready))
        if change != 'stable':
            assert all(not result['ok'] for result in results), results
            reason = 'future-dated' if change == 'rollback' else 'write clock'
            assert all(reason in result['error'] for result in results), results
            assert len(broker.typer.events) == 0
            assert path.read_bytes() == before
            assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD
            assert not commit(broker, prepared)['ok']
            assert not list(path.parent.glob('.*.akdbx-backup-*'))
            assert not list(path.parent.glob('.*.akdbx-write-*'))
        else:
            assert all(result['ok'] for result in results), results
            assert len(broker.typer.events) == 2
            assert commit(broker, prepared)['ok']
            current = reopened(path).find_entries(title='Synthetic site', first=True)
            assert current.password == broker.typer.events[0][1] and current.mtime > latest
    finally:
        broker.unlock_notifications.close()


@pytest.mark.parametrize('namespace', ['akdbx', 'agentic_kdbx'])
@pytest.mark.parametrize('caller', ['disconnected', 'exception'])
def test_generated_delivery_keeps_caller_refusal_and_error_privacy(template, tmp_path, namespace, caller):
    module = importlib.import_module(namespace + '.broker')
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    broker = module.Broker(module.open_vault_with_password(path, MASTER), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    latest = broker.vault.find_entries(title='Synthetic site', first=True).mtime.timestamp()
    wall = [latest + 1]
    broker.wall_clock = lambda: wall[0]
    before = path.read_bytes()

    def caller_ready():
        wall[0] = float('nan')
        if caller == 'exception':
            raise ValueError('synthetic-private-callback-text')
        return False

    try:
        prepared = begin(broker, 'generate-password')
        assert prepared['ok'], prepared
        result = broker.dispatch(dict(action='fill-generated', handle=prepared['fill_handles']['password'],
            target_url='https://example.test/reset', start_deadline=broker.clock() + module.FILL_START_TIMEOUT,
            **target_request(broker)), delivery_ready=caller_ready)
        assert not result['ok'] and len(broker.typer.events) == 0
        assert 'synthetic-private-callback-text' not in json.dumps(result)
        if caller == 'disconnected':
            assert 'caller disconnected' in result['error']
        assert path.read_bytes() == before
    finally:
        broker.unlock_notifications.close()


@pytest.mark.parametrize('namespace', ['akdbx', 'agentic_kdbx'])
def test_generated_clock_guard_preserves_backend_uncertainty(template, tmp_path, namespace):
    module = importlib.import_module(namespace + '.broker')
    target = importlib.import_module(namespace + '.target')
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    latest = reopened(path).find_entries(title='Synthetic site', first=True).mtime.timestamp()
    wall = [latest + 1]
    refused = []

    class UncertainTyper(RecordingTyper):
        def deliver(self, identity, steps, ready, *, guard=None):
            wall[0] = latest - 1
            try:
                ready()
            except Exception:
                refused.append(True)
            raise target.DeliveryError(True)

    broker = module.Broker(module.open_vault_with_password(path, MASTER), UncertainTyper(), wall_clock=lambda: wall[0])
    broker.writes.public_base = 'https://node.example:9443'
    before = path.read_bytes()
    try:
        prepared = begin(broker, 'generate-password')
        assert prepared['ok'], prepared
        result = broker.dispatch(dict(action='fill-generated', handle=prepared['fill_handles']['password'],
            target_url='https://example.test/reset', **target_request(broker, 'password')))
        assert refused == [True]
        assert not result['ok'] and result['delivery'] == 'uncertain'
        assert 'do not retry automatically' in result['error']
        assert path.read_bytes() == before
    finally:
        broker.unlock_notifications.close()


def test_two_independent_brokers_serialized_against_same_file(tmp_path, template):
    path = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    brokers = [Broker(open_vault_with_password(path, MASTER), RecordingTyper()) for _ in range(2)]
    for broker in brokers:
        broker.writes.public_base = 'https://node.example:9443'
    results = [begin(b) for b in brokers]
    def submit(pair):
        b, result = pair
        with b._vault_lock:
            return b.writes.submit(b.writes.get(result['write_handle']), CHOSEN, CHOSEN, True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(submit, zip(brokers, results)))
    assert sum(r['ok'] for r in outcomes) == 1
    assert any('changed on disk' in r.get('error', '') for r in outcomes)
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == CHOSEN


def test_deployed_cli_wire_flow_and_origin_validation(deployed, capsys, caplog, monkeypatch):
    import secrets
    original = secrets.token_urlsafe
    # Exercise real generated-fill, commit/status and cancellation commands even
    # when URL-safe randomness would produce an option-looking CLI handle.
    monkeypatch.setattr(secrets, 'token_urlsafe', lambda size: '-test-' + original(size))
    broker, typer, path, socket = deployed
    prefix = ['--socket', str(socket.with_name('cli.sock')), '--unlock-origin', 'https://node.example:9443']
    def command(*args, expected=0):
        if args[0] == "fill-generated":
            args = (args[0], *args[2:], "--target", target_request(broker, 'password')["target"], "--", args[1])
        elif args[0] in {'commit-password', 'write-status', 'cancel-write'}:
            args = (args[0], *args[2:], '--', args[1])
        assert cli.main([*prefix, *args]) == expected
        captured = capsys.readouterr()
        assert not captured.err
        assert MASTER not in captured.out and OLD not in captured.out
        return json.loads(captured.out)
    with running_broker(socket.with_name('cli.sock'), broker):
        status = command('status')
        assert status['version'] == '0.100.1' and status['writes_available']
        selected = command('search', 'Synthetic site')['entries'][0]
        args = [arg for field in ('title', 'username', 'url', 'group') for arg in ('--' + field, selected[field])]
        generated = command('generate-password', selected['handle'], *args, '--length', '28', '--symbols', '')
        for ref in generated['fill_handles'].values():
            assert command('fill-generated', ref, '--target-url', 'https://example.test/reset')['ok']
        assert command('commit-password', generated['write_handle'], '--site-accepted')['state'] == 'saved'
        assert command('write-status', generated['write_handle'])['state'] == 'saved'
        fresh = command('search', 'Synthetic site')['entries'][0]
        prepared = command('update-password', fresh['handle'], *args)
        cli._validate_response(prepared, 'https://node.example:9443')
        with pytest.raises(cli.ProtocolError):
            cli._validate_response(prepared, 'https://different.test:9443')
        assert command('cancel-write', prepared['write_handle'])['state'] == 'cancelled'
        assert private_post(socket, prepared)[0] == 404
    generated_secret = typer.events[0][1]
    assert generated_secret not in caplog.text
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == generated_secret


def test_commit_returns_saved_receipt_after_a_slow_save(deployed, capsys, monkeypatch):
    """A durable reset commit can exceed the metadata RPC budget without a retry."""
    broker, typer, path, web_socket = deployed
    prepared = begin(broker, 'generate-password')
    assert prepared['ok'] and all(result['ok'] for result in fills(broker, prepared))
    store = broker.vault._akdbx_store
    real_commit = store.commit
    calls = []

    def delayed_commit(*args, **kwargs):
        calls.append(True)
        time.sleep(5.2)
        return real_commit(*args, **kwargs)

    monkeypatch.setattr(store, 'commit', delayed_commit)
    rpc_socket = web_socket.with_name('slow-commit.sock')
    prefix = ['--socket', str(rpc_socket), '--unlock-origin', 'https://node.example:9443']
    with running_broker(rpc_socket, broker):
        assert cli.main([*prefix, 'commit-password', '--site-accepted',
                         '--', prepared['write_handle']]) == 0
        captured = capsys.readouterr()
        assert not captured.err and json.loads(captured.out)['state'] == 'saved'
    assert len(calls) == 1
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == typer.events[0][1]


def test_actual_installed_executable_against_running_synthetic_broker(deployed, capsys, monkeypatch):
    import secrets
    original = secrets.token_urlsafe
    monkeypatch.setattr(secrets, 'token_urlsafe', lambda size: '-test-' + original(size))
    import subprocess
    import sys
    from pathlib import Path
    broker, typer, path, socket = deployed
    executable = Path(sys.executable).parent / 'akdbx'
    prefix = [str(executable), '--socket', str(socket.with_name('installed-cli.sock')), '--unlock-origin', 'https://node.example:9443']
    def command(*args):
        if args[0] == "fill-generated":
            args = (args[0], *args[2:], "--target", target_request(broker, 'password')["target"], "--", args[1])
        elif args[0] in {'commit-password', 'write-status', 'cancel-write'}:
            args = (args[0], *args[2:], '--', args[1])
        result = subprocess.run([*prefix, *args], text=True, capture_output=True, timeout=30)
        assert result.returncode == 0 and not result.stderr
        assert all(secret not in result.stdout for secret in (MASTER, OLD, CHOSEN))
        return json.loads(result.stdout)
    version = subprocess.run([str(executable), '--version'], text=True, capture_output=True, check=True)
    assert version.stdout.strip() == '0.100.1'
    with running_broker(socket.with_name('installed-cli.sock'), broker):
        assert command('status')['writes_available']
        selected = command('search', 'Synthetic site')['entries'][0]
        arguments = [arg for key in ('title', 'username', 'url', 'group') for arg in ('--' + key, selected[key])]
        generated = command('generate-password', selected['handle'], *arguments)
        for ref in generated['fill_handles'].values():
            assert command('fill-generated', ref, '--target-url', 'https://example.test/reset')['ok']
        assert command('commit-password', generated['write_handle'], '--site-accepted')['state'] == 'saved'
        assert command('write-status', generated['write_handle'])['state'] == 'saved'
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == typer.events[0][1]


def test_identical_entry_metadata_is_ambiguous(deployed):
    broker, _, _, _ = deployed
    original = broker.vault.find_entries(title='Synthetic site', first=True)
    broker.vault.add_entry(original.group, original.title, original.username, OLD, url=original.url, force_creation=True)
    assert not begin(broker, 'generate-password')['ok']


def test_unsafe_write_ancestry_preserves_read_only_unlock(tmp_path, template):
    unsafe = tmp_path / 'replaceable'
    unsafe.mkdir(mode=0o777)
    unsafe.chmod(0o777)
    path = unsafe / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    assert not broker.dispatch({'action': 'ping'})['writes_available']
    selected = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
    assert broker.dispatch({'action': 'fill', **target_request(broker, 'password'), 'handle': selected['handle'], 'mode': 'password'})['ok']
    assert not begin(broker)['ok']


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() == 0, reason='requires POSIX directory permission denial')
def test_peer_prepared_merge_receipt_blocks_generated_reset_before_any_fill(deployed):
    """Another broker's interrupted merge is found before a site password changes."""
    broker, typer, path, _ = deployed
    assert broker.dispatch({'action': 'ping'})['writes_available'] is True
    operation = 'd' * 32
    bundle = path.parent / ('.' + path.name + '.akdbx-merge-' + operation)
    bundle.mkdir(mode=0o700)
    fd = os.open(bundle / 'receipt.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump({'operation_id': operation, 'state': 'prepared'}, stream)
    prepared = begin(broker, 'generate-password')
    assert prepared['ok'] is False and 'fill_handles' not in prepared
    status = broker.dispatch({'action': 'ping'})
    assert status['writes_available'] is False and status['recovery_required'] is True
    assert not typer.events


def test_live_peer_save_makes_writes_busy_without_latching_recovery(deployed):
    import fcntl
    broker, typer, path, _ = deployed
    fd = os.open(path.parent / ('.' + path.name + '.akdbx.lock'), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        status = broker.dispatch({'action': 'ping'})
        assert status['writes_available'] is False and status['recovery_required'] is False
        assert begin(broker, 'generate-password')['ok'] is False
    finally:
        os.close(fd)
    status = broker.dispatch({'action': 'ping'})
    assert status['writes_available'] is True and status['recovery_required'] is False
    assert begin(broker, 'generate-password')['ok'] is True


def test_read_only_target_directory_disables_resets_but_preserves_fill(tmp_path, template):
    """Readiness must reject a stable denial before exposing a generated reset."""
    directory = tmp_path / 'read-only'
    directory.mkdir(mode=0o700)
    path = directory / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    path.chmod(0o600)
    before = path.read_bytes()
    directory.chmod(0o500)
    try:
        assert not os.access(directory, os.W_OK)
        broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
        broker.writes.public_base = 'https://node.example:9443'
        status = broker.dispatch({'action': 'ping'})
        assert status['locked'] is False and status['recovery_required'] is False
        assert status['writes_available'] is False and status['merge_available'] is False
        generated = begin(broker, 'generate-password')
        created = broker.dispatch({'action': 'generate-entry', 'metadata': {
            'title': 'Synthetic new entry', 'username': 'new-user',
            'url': 'https://example.test/login', 'group': 'Web',
        }})
        for result in (generated, created):
            assert result['ok'] is False and 'fill_handles' not in result
        assert not broker.writes.operations
        selected = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]
        assert broker.dispatch({'action': 'fill', **target_request(broker, 'password'),
                                'handle': selected['handle'], 'mode': 'password'})['ok']
        assert broker.typer.events == [('type', OLD)]
        assert path.read_bytes() == before and list(directory.iterdir()) == [path]
    finally:
        directory.chmod(0o700)


def test_read_only_vault_file_can_be_atomically_replaced(tmp_path, template):
    directory = tmp_path / 'writable'
    directory.mkdir(mode=0o700)
    path = directory / 'synthetic.kdbx'
    shutil.copyfile(template, path)
    path.chmod(0o400)
    broker = Broker(open_vault_with_password(path, MASTER), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    assert broker.dispatch({'action': 'ping'})['writes_available'] is True
    prepared = begin(broker, 'generate-password')
    assert prepared['ok'] and all(result['ok'] for result in fills(broker, prepared))
    assert commit(broker, prepared)['state'] == 'saved'
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == broker.typer.events[0][1]


def test_generated_deadline_disconnect_and_typing_failure_prevent_commit(deployed, monkeypatch):
    broker, typer, path, _ = deployed
    prepared = begin(broker, 'generate-password')
    password_ref = prepared['fill_handles']['password']
    assert not broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'), 'handle': password_ref, 'target_url': 'https://example.test/reset', 'start_deadline': time.monotonic() - 1})['ok']
    assert typer.events == []
    assert not commit(broker, prepared)['ok']
    prepared = begin(broker, 'generate-password')
    assert not broker.dispatch({'action': 'fill-generated', **target_request(broker, 'password'), 'handle': prepared['fill_handles']['password'], 'target_url': 'https://example.test/reset', 'start_deadline': time.monotonic() + 1}, delivery_ready=lambda: False)['ok']
    assert typer.events == []
    prepared = begin(broker, 'generate-password')
    def failure(text):
        raise RuntimeError(text)
    monkeypatch.setattr(typer, 'type_text', failure)
    response = fills(broker, prepared)
    assert all(r == {'ok': False, 'error': 'autofill failed'} for r in response)
    assert not commit(broker, prepared)['ok']
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


def test_idle_expiry_cleanup_discards_generated_secret(deployed):
    broker, _, _, _ = deployed
    result = begin(broker, 'generate-password')
    op = broker.writes.get(result['write_handle'])
    broker.clock = lambda: time.monotonic() + 600
    deadline = time.monotonic() + 2
    while op.password is not None and time.monotonic() < deadline:
        time.sleep(0.01)
    assert op.password is None


def test_private_cancellation_expiry_controls_and_duplicate_race(deployed):
    broker, _, path, socket = deployed
    prepared = begin(broker)
    assert private_post(socket, prepared, password='unsafe\nvalue', confirmation='unsafe\nvalue')[0] == 409
    assert broker.dispatch({'action': 'cancel-write', 'write_handle': prepared['write_handle']})['state'] == 'cancelled'
    assert private_post(socket, prepared)[0] == 404
    values = {'title': 'Race entry', 'username': 'race-user', 'url': 'https://race.test', 'group': ''}
    first, second = [broker.dispatch({'action': 'create-entry', 'metadata': values}) for _ in range(2)]
    assert private_post(socket, first)[0] == 200
    assert private_post(socket, second)[0] == 404
    assert len(reopened(path).find_entries(username='race-user')) == 1
    prepared = begin(broker)
    broker.clock = lambda: time.monotonic() + 600
    assert private_post(socket, prepared)[0] == 404


def test_disk_change_during_serialization_is_detected(deployed, monkeypatch):
    broker, _, path, socket = deployed
    prepared = begin(broker)
    external_bytes = None
    real_save = PyKeePass.save
    def concurrent_save(vault, *args, **kwargs):
        nonlocal external_bytes
        real_save(vault, *args, **kwargs)
        if isinstance(args[0], io.BytesIO):
            external = reopened(path)
            external.find_entries(title='Unrelated', first=True).notes = 'racing writer'
            real_save(external)
            external_bytes = path.read_bytes()
    monkeypatch.setattr(PyKeePass, 'save', concurrent_save)
    assert private_post(socket, prepared)[0] == 409
    assert path.read_bytes() == external_bytes
    assert reopened(path).find_entries(title='Synthetic site', first=True).password == OLD


def test_save_keeps_keyfile_and_attachments(tmp_path):
    keyfile = tmp_path / 'synthetic.key'
    keyfile.write_bytes(bytes(range(32)))
    path = tmp_path / 'keyed.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER, keyfile=str(keyfile))
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    entry = vault.add_entry(vault.root_group, 'Synthetic site', 'synthetic-account', OLD, url='https://example.test/login')
    entry.add_attachment(vault.add_binary(b'synthetic attachment'), 'attachment.txt')
    vault.save(str(path))
    broker = Broker(open_vault_with_password(path, MASTER, keyfile), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    result = begin(broker)
    op = broker.writes.get(result['write_handle'])
    with broker._vault_lock:
        assert broker.writes.submit(op, CHOSEN, CHOSEN, True)['ok']
    saved = PyKeePass(str(path), password=MASTER, keyfile=str(keyfile))
    entry = saved.find_entries(title='Synthetic site', first=True)
    assert entry.password == CHOSEN and entry.attachments[0].data == b'synthetic attachment'


def test_generated_origin_port_zero_and_insecure_site_rejected(deployed):
    broker, typer, _, _ = deployed
    generated = begin(broker, 'generate-password')
    assert not any(r['ok'] for r in fills(broker, generated, target='https://example.test:0/reset'))
    entry = broker.vault.find_entries(title='Synthetic site', first=True)
    entry.url = 'http://example.test/login'
    assert not begin(broker, 'generate-password')['ok']
    assert typer.events == []


@pytest.mark.parametrize('target', ['https://faß.test/reset', 'https://xn--fa-hia.test/reset',
                                  'https://fass.test/\nreset', 'https://fass.test/with space',
                                  'https://fass.test/\\reset'])
def test_generated_fill_refuses_ambiguous_or_distinct_origin(deployed, target):
    broker, typer, _, _ = deployed
    broker.vault.find_entries(title='Synthetic site', first=True).url = 'https://fass.test/login'
    prepared = begin(broker, 'generate-password')
    results = fills(broker, prepared, target=target)
    assert all(not result['ok'] for result in results)
    assert not commit(broker, prepared)['ok'] and not typer.events


@pytest.mark.parametrize('action', ['generate-password', 'generate-entry'])
def test_generated_password_requires_ascii_site_before_staging(deployed, action):
    broker, typer, _, _ = deployed
    if action == 'generate-password':
        broker.vault.find_entries(title='Synthetic site', first=True).url = 'https://faß.test/login'
        result = begin(broker, action)
    else:
        result = broker.dispatch(dict(action=action, metadata=dict(
            title='New generated', username='new-account', url='https://faß.test/login', group='Web')))
    assert not result['ok'] and 'ASCII HTTPS' in result['error']
    assert not broker.writes.operations and not typer.events


def test_generated_fill_accepts_verified_punycode_spelling(deployed):
    broker, _, _, _ = deployed
    broker.vault.find_entries(title='Synthetic site', first=True).url = 'https://xn--fa-hia.test/login'
    prepared = begin(broker, 'generate-password')
    assert all(result['ok'] for result in fills(broker, prepared, target='https://xn--fa-hia.test/reset'))


def test_legacy_broker_capability_and_secret_free_timeout_reports(monkeypatch, capsys):
    cli._validate_response({'ok': True, 'locked': False}, 'https://node.example:9443')
    for field in ('writes_available', 'recovery_required', 'locked'):
        with pytest.raises(cli.ProtocolError):
            cli._validate_response({'ok': True, field: 'false'}, 'https://node.example:9443')
    def timed_out(*args, **kwargs):
        if kwargs.get('before_send') is not None:
            kwargs['before_send']()
        raise TimeoutError

    monkeypatch.setattr(cli, 'request', timed_out)
    assert cli.main(['commit-password', 'synthetic-opaque-reference', '--site-accepted']) == 2
    output = capsys.readouterr()
    assert output.out == '' and 'uncertain' in output.err and 'write-status' in output.err
    assert cli.main(['fill-generated', 'synthetic-opaque-reference', '--target-url', 'https://example.test', '--target', 'synthetic-pin']) == 2
    output = capsys.readouterr()
    assert output.out == '' and 'request not sent' in output.err and 'not started' in output.err


def test_changed_keyfile_never_rekeys_vault(tmp_path):
    keyfile = tmp_path / 'synthetic.key'
    original_key = bytes(range(32))
    keyfile.write_bytes(original_key)
    path = tmp_path / 'keyed.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER, keyfile=str(keyfile))
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value, params['M'].value = 1, 1024 * 1024
    vault.add_entry(vault.root_group, 'Synthetic site', 'synthetic-account', OLD, url='https://example.test/login')
    vault.save(str(path))
    broker = Broker(open_vault_with_password(path, MASTER, keyfile), RecordingTyper())
    broker.writes.public_base = 'https://node.example:9443'
    result = begin(broker, 'generate-password')
    assert all(r['ok'] for r in fills(broker, result))
    original_vault = path.read_bytes()
    keyfile.write_bytes(bytes(reversed(range(32))))
    outcome = commit(broker, result)
    assert not outcome['ok'] and 'key file changed' in outcome['error']
    assert path.read_bytes() == original_vault
    saved = PyKeePass(str(path), password=MASTER, keyfile=io.BytesIO(original_key))
    assert saved.find_entries(title='Synthetic site', first=True).password == OLD


def test_unexpected_private_handler_exception_never_logs_secret(deployed, monkeypatch, capsys, caplog):
    from http.client import RemoteDisconnected
    broker, _, _, socket = deployed
    prepared = begin(broker)
    def unexpected(*args, **kwargs):
        raise RuntimeError(CHOSEN + MASTER)
    monkeypatch.setattr(broker.writes, 'submit', unexpected)
    with pytest.raises((RemoteDisconnected, ConnectionResetError)):
        private_post(socket, prepared)
    captured = capsys.readouterr()
    assert all(secret not in captured.out + captured.err + caplog.text for secret in (CHOSEN, MASTER))
    assert broker.dispatch({'action': 'ping'})['ok']


@pytest.mark.parametrize('route', ['cdp', 'extension'])
def test_generated_password_refuses_totp_pin_and_consumes_both_references(deployed, route):
    from test_extension_route import attach, Document, pin_password
    broker, typer, path, _ = deployed
    before = path.read_bytes()
    staged = begin(broker, 'generate-password', single_field=True)
    assert staged['ok'], staged
    reference = staged['fill_handles']['password']
    if route == 'extension':
        channel, extension = attach(broker, {1: [Document('main', 'https://example.test/reset')]})
        pin = pin_password(broker, channel, 1, 'main', 'https://example.test/reset', mode='totp')
        assert pin['ok'], pin
        target = dict(target=pin['target'], target_protocol=1)
    else:
        target = target_request(broker, 'totp')
    request = dict(action='fill-generated', handle=reference, target_url='https://example.test/reset', **target)
    assert not broker.dispatch(request)['ok']
    assert not broker.dispatch(request)['ok']
    assert not commit(broker, staged)['ok']
    assert path.read_bytes() == before and not typer.events
    if route == 'extension':
        assert not extension.filled and 'check-totp' not in extension.calls and 'fill' not in extension.calls


def test_generated_password_checks_asserted_url_against_android_pin(deployed, tmp_path):
    from test_android_route import DEVICE, app_broker, fill_requests, pin, statements, write_config
    broker, _, _, _ = deployed
    device_file = write_config(tmp_path / 'device' / 'android.json', {'phone': DEVICE})
    device_broker, _ = app_broker(device_file)
    broker.android = device_broker.android
    broker.android.fetch = lambda url: statements()
    for site, expected in [('https://other.test', False), ('https://example.test', True)]:
        staged = begin(broker, 'generate-password', single_field=True)
        target = pin(broker, mode='password', field='22', app_site=site)
        result = broker.dispatch(dict(action='fill-generated', handle=staged['fill_handles']['password'],
                                      target_url='https://example.test/reset', target=target['target'], target_protocol=1))
        assert result['ok'] is expected
        if expected:
            assert result['target_delivery'] == 'android-accessibility-set-text-v1'
    assert len(fill_requests()) == 1


def test_a_login_saved_without_a_site_can_have_its_password_updated(deployed):
    broker, _, path, socket = deployed
    prepared = broker.dispatch(dict(action='create-entry'))
    assert blank_entry_post(socket, prepared, title='No site', username='me', url='')[0] == 200
    found = broker.dispatch({'action': 'search', 'query': 'No site'})['entries'][0]
    values = {key: found[key] for key in ('title', 'username', 'url', 'group')}
    update = broker.dispatch(dict(action='update-password', handle=found['handle'], metadata=values))
    assert update['ok'], update
    assert private_post(socket, update, password='synthetic-second', confirmation='synthetic-second')[0] == 200
    entry = reopened(path).find_entries(title='No site', first=True)
    assert entry.password == 'synthetic-second' and not entry.url
    # A new entry from the command line still needs a site.
    assert not broker.dispatch(dict(action='create-entry', metadata=dict(values, title='Other', username='other')))['ok']
