"""The broker's codename: saved per account, shown on the pages of valid links, else the computer name."""
import json
import os
import re
from types import SimpleNamespace

import pytest

from akdbx import broker_name, codename_cli
from akdbx.portal import render


@pytest.fixture
def computer(monkeypatch):
    monkeypatch.setattr(broker_name, 'host_name', lambda windows=None: 'build-box')


@pytest.mark.parametrize('given, saved', [
    ('Laptop', 'Laptop'), ('  VPS (Hetzner)  ', 'VPS (Hetzner)'), ('B\u00fcro-PC #2', 'B\u00fcro-PC #2'),
    ('Bu\u0308ro', 'B\u00fcro'),  # NFC joins the combining mark to its letter
    ('\u0938\u0930\u094d\u0935\u0930', '\u0938\u0930\u094d\u0935\u0930'),  # Devanagari: a virama after a letter
    ('\u0e40\u0e0b\u0e34\u0e23\u0e4c\u0e1f', '\u0e40\u0e0b\u0e34\u0e23\u0e4c\u0e1f'),  # Thai vowel and tone marks
    ('\u1000\u103c\u103d\u1031\u1038', '\u1000\u103c\u103d\u1031\u1038'),  # Burmese: four marks, one stacking
    ('\u05e9\u05b8\u05bc\u05c1', '\u05e9\u05b8\u05bc\u05c1'),  # Hebrew: three stacking marks
    ('\U0001f5a5\ufe0f Desktop', '\U0001f5a5\ufe0f Desktop'),  # an emoji as pickers type it
    ('\u2139\ufe0f \u203c\ufe0f \u2194\ufe0f', '\u2139\ufe0f \u203c\ufe0f \u2194\ufe0f'),  # emoji on letter, punctuation, math bases
    ('1\ufe0f\u20e3', '1\ufe0f\u20e3'),  # a keycap emoji
    ('\u101c\u103e\u102f\u1036\u1037', '\u101c\u103e\u102f\u1036\u1037'),  # Burmese: four stacking marks
    ('q\u0301\u0302\u0303\u0304', 'q\u0301\u0302\u0303\u0304'),  # stacked marks: the page clips the name line
    ('x' * broker_name.MAX_LENGTH, 'x' * broker_name.MAX_LENGTH),
])
def test_a_codename_is_normalized(given, saved):
    assert broker_name.check(given) == saved


@pytest.mark.parametrize('given', [
    '', '   ', 'x' * (broker_name.MAX_LENGTH + 1), 'two  spaces', 'tab\there', 'line\nbreak',
    'evil\u202eexe', 'zero\u200bwidth', '\u0301x', 'a \u0301', 'a\u2028b',
    'zwj\u200dname', 'a\u034fb', 'Lap\u2800top', '\u3164x', 'a\u17b4', 'b\U0001d159c',
    '\ufe0fx', '\u2601\ufe0f\ufe0f', '\u2601\u0301\ufe0f', '1 \u20e3', 7, None,
])
def test_a_codename_that_could_hide_or_reorder_text_is_refused(given):
    with pytest.raises(ValueError):
        broker_name.check(given)


def test_without_a_host_name_pages_say_the_broker_computer_and_status_says_none(monkeypatch):
    monkeypatch.setattr(broker_name, 'host_name', lambda windows=None: '')
    assert broker_name.display_name() == 'the broker computer'
    assert broker_name.status()['computer_name'] is None


def test_an_older_brokers_locked_answer_lets_the_cli_save_this_accounts_file(capsys, computer, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    assert run('set', 'Laptop', lambda payload: {'ok': False, 'error': 'vault locked'}) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed['running'] is True and 'restart' in printed['note'] and broker_name.display_name() == 'Laptop'
    assert run('show', None, lambda payload: {'ok': False, 'error': 'unknown action'}) == 0
    assert 'restart' in json.loads(capsys.readouterr().out)['note']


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
    store.path.write_text(json.dumps({'version': 1, 'codename': 'evil\u202eexe'}))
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
    assert '<div class="portal-broker">akdbx on <strong><bdi>box&lt;&amp;&gt;&quot;</bdi></strong></div><h1' in page
    assert 'class="portal-broker"' not in render('Not found', '<p>Not found.</p>').decode()
    assert re.search(r'\.portal-broker \{[^}]*overflow: hidden', page)  # stacked marks stay on the name line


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
    assert 'akdbx on <strong><bdi>build-box</bdi></strong>' in page.sent[0][1]
    broker_name.CodenameStore().save('Laptop')
    page = PageHandler(page.path)
    handle_pairing(page, state)
    assert 'akdbx on <strong><bdi>Laptop</bdi></strong>' in page.sent[0][1] and 'build-box' not in page.sent[0][1]
    wrong = PageHandler('/extension/pair?token=not-a-token')
    handle_pairing(wrong, state)
    assert wrong.sent[0][0] == 404 and 'class="portal-broker"' not in wrong.sent[0][1]


def run(command, name=None, broker=None):
    def stopped(payload):
        raise FileNotFoundError
    return codename_cli.run(SimpleNamespace(codename_command=command, name=name), broker or stopped)


def test_with_no_broker_the_command_sets_shows_and_clears_this_accounts_file(capsys, computer, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: None)
    assert run('set', 'Laptop') == 0
    assert json.loads(capsys.readouterr().out) == {'ok': True, 'shown': 'Laptop', 'codename': 'Laptop',
                                                   'computer_name': 'build-box', 'running': False}
    assert run('set', 'evil\u202eexe') == 2
    assert 'letters, numbers' in json.loads(capsys.readouterr().out)['error']
    assert run('show') == 0 and json.loads(capsys.readouterr().out)['shown'] == 'Laptop'
    assert run('clear') == 0 and json.loads(capsys.readouterr().out)['codename'] is None


def test_the_running_broker_saves_the_name_its_pages_show(capsys, computer, monkeypatch):
    from akdbx import client_trust
    from test_extension_route import make_broker
    monkeypatch.setattr(client_trust, 'load', lambda: {'broker_uid': 1})  # also a broker in its own account
    broker = make_broker(locked=True)
    assert run('set', 'Server', broker.dispatch) == 0
    assert json.loads(capsys.readouterr().out) == {'ok': True, 'shown': 'Server', 'codename': 'Server',
                                                   'computer_name': 'build-box'}
    assert broker_name.display_name() == 'Server'
    assert run('set', 'two  spaces', broker.dispatch) == 2
    assert run('clear', None, broker.dispatch) == 0
    capsys.readouterr()
    assert broker_name.display_name() == 'build-box'
    for bad in ({'op': 'set'}, {'op': 'show', 'name': 'x'}, {'op': 'rename', 'name': 'x'},
                {'op': 'set', 'name': 'x', 'x': 1}):
        assert broker.dispatch({'action': 'codename', **bad}) == {'ok': False, 'error': 'invalid codename request',
                                                                   'codename_protocol': 1}


def test_an_isolated_broker_that_does_not_answer_is_never_renamed_here(capsys, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: {'broker_uid': 1})
    assert run('set', 'Laptop') == 1
    assert 'did not answer' in json.loads(capsys.readouterr().out)['error']
    # A broker older than the codename request (unknown, or locked): not taken for a codename answer.
    for older in ({'ok': False, 'error': 'unknown action'}, {'ok': False, 'error': 'vault locked', 'unlock_url': 'u'}):
        assert run('set', 'Laptop', lambda payload: dict(older)) == 1
        assert 'did not answer' in json.loads(capsys.readouterr().out)['error']

    def refused(payload):
        raise PermissionError('peer')
    assert run('show', None, refused) == 1
    assert 'PermissionError: peer' in json.loads(capsys.readouterr().out)['error']
    assert not broker_name.CodenameStore().path.exists()


def test_a_broker_with_an_unusable_codename_file_reports_it(capsys, computer, monkeypatch):
    from akdbx import client_trust
    monkeypatch.setattr(client_trust, 'load', lambda: {'broker_uid': 1})
    named = {'ok': False, 'shown': 'build-box', 'codename': None, 'computer_name': 'build-box', 'error': 'malformed'}
    assert run('show', None, lambda payload: dict(named, codename_protocol=1)) == 1
    assert json.loads(capsys.readouterr().out) == named
