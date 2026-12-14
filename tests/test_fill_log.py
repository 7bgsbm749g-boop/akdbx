"""The broker's fill log: one line per secret delivery, kept only in memory, with fill sessions."""
import json
from types import SimpleNamespace

import pytest

from akdbx import fill_log, fill_log_cli
from akdbx.fill_log import FillLog
from akdbx.protocol import MAX_MESSAGE
from test_broker import SECRET, Entry, make_broker, target_request
from test_writes import deployed, template  # noqa: F401


def fill(broker, session=None, mode='login'):
    handle = broker.dispatch({'action': 'search', 'query': 'Example'})['entries'][0]['handle']
    request = {'action': 'fill', **target_request(broker, mode), 'handle': handle, 'mode': mode}
    if session is not None:
        request['fill_session'] = session
    return broker.dispatch(request)


def start(broker, label='task'):
    response = broker.dispatch({'action': 'fill-session-start', 'label': label})
    assert response['ok'] is True and fill_log_cli.SESSION.fullmatch(response['fill_session'])
    return response['fill_session']


def review(dispatch, session):
    return fill_log_cli.review(dispatch, session)


def test_fills_in_a_session_and_outside_any_session_are_reviewed_without_secrets():
    broker, typer = make_broker()
    other = start(broker, 'another agent')
    session = start(broker)
    assert fill(broker, session) == {'ok': True, 'filled': 'login', 'target_delivery': 'chromium-password-dom-v1'}
    assert fill(broker, mode='password')['ok'] is True  # names no session
    assert fill(broker, other, mode='username')['ok'] is True
    result = review(broker.dispatch, session)
    assert SECRET not in json.dumps(result) and Entry.username not in json.dumps(result)
    assert result['ok'] is True and result['label'] == 'task' and result['lines_lost'] == 0
    assert result['in_progress'] == 0
    assert [(line['mode'], line['session']) for line in result['fills']] == [('login', session)]
    assert [(line['mode'], line['session']) for line in result['outside_any_session']] == [('password', None)]
    line = result['fills'][0]
    assert line['entry'] == {'title': 'Example', 'site': 'https://example.com'}
    assert line['action'] == 'fill' and line['outcome'] == 'filled' and line['route'] == 'chromium-password-dom-v1'
    # The session is closed: a later fill is outside it, and the review does not change.
    assert fill(broker, session)['ok'] is True
    assert review(broker.dispatch, session) == result
    log = fill_log_cli._pages(broker.dispatch, {'action': 'fill-log'})
    assert [line['session'] for line in log['lines']] == [session, None, other, None]
    assert log['log_id'] == result['log_id']


def test_a_refused_fill_adds_no_line_and_the_session_key_never_reaches_the_fill():
    broker, typer = make_broker()
    session = start(broker)
    handle = broker.dispatch({'action': 'search', 'query': 'Example'})['entries'][0]['handle']
    refused = broker.dispatch({'action': 'fill', **target_request(broker), 'handle': handle, 'mode': 'invalid',
                               'fill_session': session})
    assert refused['ok'] is False and typer.events == []
    assert broker.dispatch({'action': 'fill-log'})['lines'] == []
    assert broker.fill_log.sessions[session]['in_progress'] == 0


def test_an_unknown_session_still_fills_and_counts_as_outside_any_session():
    broker, _ = make_broker()
    session = start(broker)
    assert fill(broker, 'fs-0000000000000000')['ok'] is True
    result = review(broker.dispatch, session)
    assert result['fills'] == [] and len(result['outside_any_session']) == 1


def test_a_broker_restart_says_the_earlier_fills_cannot_be_checked():
    broker, _ = make_broker()
    session = start(broker)
    restarted, _ = make_broker()
    response = restarted.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert response['ok'] is False and 'cannot be checked' in response['error'] and 'restarted' in response['error']
    assert response['log_id'] != broker.fill_log.log_id


def test_a_dropped_session_is_not_reported_as_a_restart(monkeypatch):
    monkeypatch.setattr(fill_log, 'MAX_SESSIONS', 2)
    log = FillLog()
    first = log.dispatch({'action': 'fill-session-start'})['fill_session']
    for _ in range(2):
        log.dispatch({'action': 'fill-session-start'})
    response = log.dispatch({'action': 'fill-session-end', 'fill_session': first})
    assert response['ok'] is False and response['error'] == fill_log.SESSION_DROPPED


def test_the_log_works_while_the_vault_is_locked():
    broker, _ = make_broker()
    session = start(broker)
    assert fill(broker, session)['ok'] is True
    broker.lock()
    result = review(broker.dispatch, session)
    assert result['ok'] is True and len(result['fills']) == 1


def test_a_fill_that_finishes_after_the_end_stays_in_its_session():
    log = FillLog()
    session = log.dispatch({'action': 'fill-session-start'})['fill_session']
    assert log.begin({'fill_session': session}) == session
    early = review(log.dispatch, session)
    assert early['in_progress'] == 1 and early['fills'] == []
    log.record('fill', {'mode': 'login'}, {'ok': True}, {}, session)
    late = review(log.dispatch, session)
    assert late['in_progress'] == 0 and [line['session'] for line in late['fills']] == [session]
    # A fill that starts after the end no longer names the session.
    assert log.begin({'fill_session': session}) is None


def test_uncertain_deliveries_are_logged_and_a_full_log_reports_lost_lines(monkeypatch):
    monkeypatch.setattr(fill_log, 'MAX_LINES', 3)
    log = FillLog(clock=lambda: 100.0)
    session = log.dispatch({'action': 'fill-session-start'})['fill_session']
    log.record('fill', {'mode': 'login'}, {'ok': False, 'delivery': 'uncertain'}, {}, None)
    log.record('fill', {'mode': 'login'}, {'ok': False, 'delivery': 'not-started'}, {}, None)
    log.record('fill-sms-code', {}, {'ok': False, 'error': 'code fill outcome uncertain; do not retry automatically'},
               {}, None)
    log.record('deliver-secret', {'field': 'password'},
               {'ok': False, 'error': 'sink helper reply unconfirmed; check the sink before any retry'}, {}, None)
    review_ = review(log.dispatch, session)
    assert review_['lines_lost'] == 0
    assert [(line['action'], line['outcome'], line['mode']) for line in review_['outside_any_session']] == [
        ('fill', 'uncertain', 'login'), ('fill-sms-code', 'uncertain', 'one-time-code'),
        ('deliver-secret', 'uncertain', 'password')]
    for _ in range(3):
        log.record('fill-card', {'field': 'number'}, {'ok': True, 'card_delivery': 'cdp-card-element-v1'}, {}, None)
    # The three lines of the closed session's window are gone; later fills do not add to the count.
    assert review(log.dispatch, session)['lines_lost'] == 3
    log.record('fill-card', {'field': 'number'}, {'ok': True, 'card_delivery': 'cdp-card-element-v1'}, {}, None)
    assert review(log.dispatch, session)['lines_lost'] == 3


def test_android_sign_in_sink_and_mode_details():
    log = FillLog()
    delivery = 'android-accessibility-set-text-v1'
    log.record('android-google-sign-in', {}, {'ok': True, 'filled': [], 'target_delivery': delivery,
                                              'stopped_at': 'email'}, {}, None)
    log.record('android-google-sign-in', {}, {'ok': True, 'filled': ['email', 'password'],
                                              'target_delivery': delivery}, {}, None)
    log.record('deliver-secret', {'field': 'password'}, {'ok': True, 'state': 'delivered', 'sink': 'app-env',
                                                         'field': 'password', 'restarted': None}, {}, None)
    log.record('fill-totp', {'target_url': 'https://[2001:db8::1]:8443/login'},
               {'ok': True, 'filled': 'totp', 'target_delivery': delivery}, {}, None)
    log.record('fill', {}, {'ok': True, 'filled': 'login'}, {}, None)
    lines = log.dispatch({'action': 'fill-log'})['lines']
    assert [(line['action'], line['mode'], line['route']) for line in lines] == [
        ('android-google-sign-in', 'email+password', delivery), ('deliver-secret', 'password', 'sink:app-env'),
        ('fill-totp', 'totp', delivery), ('fill', 'login', None)]
    assert lines[2]['target_site'] == 'https://[2001:db8::1]:8443'


def test_a_generated_password_fill_names_the_staged_entry(deployed):
    from test_writes import begin, fills
    broker = deployed[0]
    prepared = begin(broker, 'generate-password')
    assert all(result['ok'] for result in fills(broker, prepared))
    lines = broker.dispatch({'action': 'fill-log'})['lines']
    assert len(lines) == 2 and {line['mode'] for line in lines} == set(prepared['fill_handles'])
    for line in lines:
        assert line['action'] == 'fill-generated' and line['target_site'] == 'https://example.test'
        assert line['entry'] == {'title': 'Synthetic site', 'site': 'https://example.test'}


def test_every_reply_fits_one_message_and_the_cli_collects_every_page():
    log = FillLog()
    session = log.dispatch({'action': 'fill-session-start'})['fill_session']
    entry = SimpleNamespace(title='Long title ' + 'x' * 200, url='https://' + 'a' * 60 + '.example/login')
    for index in range(fill_log.MAX_LINES):
        log.record('fill', {'mode': 'login'}, {'ok': True, 'filled': 'login', 'target_delivery': 'r' * 60},
                   {'entries': [entry]}, session if index % 2 else None)
    pages = []

    def request(payload):
        pages.append(log.dispatch(payload))
        assert len(json.dumps(pages[-1], separators=(',', ':')).encode()) < MAX_MESSAGE
        return pages[-1]
    assert len(fill_log_cli._pages(request, {'action': 'fill-log'})['lines']) == fill_log.MAX_LINES
    assert len(pages) > 1
    result = review(request, session)
    assert len(result['fills']) == len(result['outside_any_session']) == fill_log.MAX_LINES // 2


def test_cli_output_is_ascii_for_any_title(capsys):
    lines = [{'id': 1, 'session': None, 'entry': {'title': 'Café 🐈', 'site': None}}]
    replies = iter([{'ok': True, 'fill_log_protocol': 1}, {'ok': True, 'lines': lines, 'more': False}])
    args = SimpleNamespace(command='fill-log', after=0)
    assert fill_log_cli.run(args, lambda payload: next(replies)) == 0
    out = capsys.readouterr().out
    assert out.isascii() and json.loads(out)['lines'][0]['entry']['title'] == 'Café 🐈'


def test_requests_that_fill_are_logged_and_others_are_not():
    assert fill_log.logged({'action': 'fill-card'}) and fill_log.logged({'action': 'deliver-secret'})
    assert fill_log.logged({'action': 'sms-add-source', 'target': 'token'})
    assert not fill_log.logged({'action': 'sms-add-source'}) and not fill_log.logged({'action': 'search'})


@pytest.mark.parametrize('request_', [
    {'action': 'fill-session-start', 'label': 'x' * 81},
    {'action': 'fill-session-start', 'label': 3},
    {'action': 'fill-session-start', 'other': 1},
    {'action': 'fill-session-end'},
    {'action': 'fill-session-end', 'fill_session': 'fs-0000000000000000', 'after': -1},
    {'action': 'fill-log', 'after': -1},
    {'action': 'fill-log', 'after': True},
])
def test_invalid_requests_are_refused(request_):
    assert FillLog().dispatch(request_)['ok'] is False


def test_the_cli_names_the_session_from_the_environment_only_on_fills(monkeypatch):
    monkeypatch.setenv(fill_log_cli.ENVIRONMENT, 'fs-0123456789abcdef')
    assert fill_log_cli.session_for({'action': 'fill'})['fill_session'] == 'fs-0123456789abcdef'
    assert 'fill_session' not in fill_log_cli.session_for({'action': 'search'})
    monkeypatch.delenv(fill_log_cli.ENVIRONMENT)
    assert 'fill_session' not in fill_log_cli.session_for({'action': 'fill'})
