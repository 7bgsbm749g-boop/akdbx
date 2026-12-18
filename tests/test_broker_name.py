"""The broker's codename: saved per account, shown on the pages of valid links, else the computer name."""
import json
import os
from types import SimpleNamespace

import pytest

from akdbx import broker_name, codename_cli
from akdbx.portal import render


@pytest.fixture
def computer(monkeypatch):
    monkeypatch.setattr(broker_name, 'computer_name', lambda windows=None: 'build-box')


@pytest.mark.parametrize('given, saved', [
    ('Laptop', 'Laptop'), ('  VPS (Hetzner)  ', 'VPS (Hetzner)'), ('Büro-PC #2', 'Büro-PC #2'),
    ('Büro', 'Büro'),  # NFC joins the combining mark to its letter
    ('x' * broker_name.MAX_LENGTH, 'x' * broker_name.MAX_LENGTH),
])
def test_a_codename_is_normalized(given, saved):
    assert broker_name.check(given) == saved


@pytest.mark.parametrize('given', [
    '', '   ', 'x' * (broker_name.MAX_LENGTH + 1), 'two  spaces', 'tab\there', 'line\nbreak',
    'evil‮exe', 'zero​width', 'q̵', 'a b', 7, None,
])
def test_a_codename_that_could_hide_or_reorder_text_is_refused(given):
    with pytest.raises(ValueError):
        broker_name.check(given)


def test_the_codename_replaces_the_computer_name_and_clears(tmp_path, computer):
    store = broker_name.CodenameStore(tmp_path / 'broker-identity')
    assert broker_name.display_name(store) == 'build-box'
    store.save(' Laptop ')
    assert broker_name.display_name(store) == 'Laptop'
    assert broker_name.status(store) == {'shown': 'Laptop', 'codename': 'Laptop', 'computer_name': 'build-box'}
    store.clear()
    store.clear()  # a missing file is fine
    assert broker_name.display_name(store) == 'build-box'


def test_a_malformed_codename_file_falls_back_and_is_reported(tmp_path, computer):
    store = broker_name.CodenameStore(tmp_path / 'broker-identity')
    store.save('Laptop')
    store.path.write_text(json.dumps({'version': 1, 'codename': 'evil‮exe'}))
    assert broker_name.display_name(store) == 'build-box'
    status = broker_name.status(store)
    assert status['shown'] == 'build-box' and status['codename'] is None and 'malformed' in status['error']


@pytest.mark.skipif(os.name == 'nt', reason='POSIX folder modes')
def test_a_codename_in_a_folder_others_can_write_is_not_shown(tmp_path, computer):
    store = broker_name.CodenameStore(tmp_path / 'broker-identity')
    store.save('Laptop')
    os.chmod(store.directory, 0o777)
    assert broker_name.display_name(store) == 'build-box'
    assert 'error' in broker_name.status(store)


def test_the_shell_names_the_broker_escaped_only_when_asked():
    page = render('Pair', '<p>body</p>', 'box<&>"').decode()
    assert '<div class="portal-broker">akdbx on <strong>box&lt;&amp;&gt;&quot;</strong></div><h1' in page
    assert 'class="portal-broker"' not in render('Not found', '<p>Not found.</p>').decode()


def test_the_pairing_page_names_the_broker_only_for_a_valid_link(computer):
    from akdbx.extension_web import handle_pairing
    from akdbx.web_unlock import UnlockState
    from test_extension_route import PageHandler, attach, make_broker
    broker = make_broker(locked=True)
    channel, _ = attach(broker, {}, paired=False)
    info = broker.extension._pairing_info(channel.digest)
    state = UnlockState(broker, None, None, lambda *_: None)
    page = PageHandler('/extension/pair?token=' + info['url'].split('token=')[1])
    assert handle_pairing(page, state) and page.sent[0][0] == 200
    assert 'akdbx on <strong>build-box</strong>' in page.sent[0][1]
    broker_name.CodenameStore().save('Laptop')
    page = PageHandler(page.path)
    handle_pairing(page, state)
    assert 'akdbx on <strong>Laptop</strong>' in page.sent[0][1] and 'build-box' not in page.sent[0][1]
    wrong = PageHandler('/extension/pair?token=not-a-token')
    handle_pairing(wrong, state)
    assert wrong.sent[0][0] == 404 and 'class="portal-broker"' not in wrong.sent[0][1]


def run(command, name=None, **kwargs):
    return codename_cli.run(SimpleNamespace(codename_command=command, name=name), **kwargs)


def test_the_command_sets_shows_and_clears(capsys, computer, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    assert run('set', 'Laptop') == 0
    assert json.loads(capsys.readouterr().out) == {'ok': True, 'shown': 'Laptop', 'codename': 'Laptop',
                                                   'computer_name': 'build-box'}
    assert run('set', 'evil‮exe') == 2
    assert 'letters, numbers' in json.loads(capsys.readouterr().out)['error']
    assert run('show') == 0 and json.loads(capsys.readouterr().out)['shown'] == 'Laptop'
    assert run('clear') == 0 and json.loads(capsys.readouterr().out)['codename'] is None


def test_an_isolated_broker_is_renamed_in_its_own_account(capsys, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: {'broker_uid': 1})
    assert run('set', 'Laptop') == 2
    assert 'as that account' in json.loads(capsys.readouterr().out)['error']
    assert not broker_name.CodenameStore().path.exists()
    named = {'shown': 'Server', 'codename': 'Server', 'computer_name': 'srv'}
    assert run('show', broker_status=lambda: {'ok': True, 'broker_name': named}) == 0
    assert json.loads(capsys.readouterr().out) == {'ok': True, 'isolated': True, **named}
