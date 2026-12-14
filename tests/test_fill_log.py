"""The broker's fill log: one line per secret delivery, kept only in memory, with fill sessions."""
import json

import pytest

from akdbx import fill_log, fill_log_cli
from akdbx.fill_log import FillLog
from test_broker import SECRET, Entry, make_broker, target_request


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


def test_fills_in_a_session_and_outside_any_session_are_reviewed_without_secrets():
    broker, typer = make_broker()
    other = start(broker, 'another agent')
    session = start(broker)
    assert fill(broker, session) == {'ok': True, 'filled': 'login', 'target_delivery': 'chromium-password-dom-v1'}
    assert fill(broker, mode='password')['ok'] is True  # names no session
    assert fill(broker, other, mode='username')['ok'] is True
    review = broker.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert SECRET not in json.dumps(review) and Entry.username not in json.dumps(review)
    assert review['ok'] is True and review['label'] == 'task' and review['lines_lost'] == 0
    assert [(line['mode'], line['session']) for line in review['fills']] == [('login', session)]
    assert [(line['mode'], line['session']) for line in review['outside_any_session']] == [('password', None)]
    line = review['fills'][0]
    assert line['entry'] == {'title': 'Example', 'site': 'https://example.com'}
    assert line['action'] == 'fill' and line['outcome'] == 'filled' and line['route'] == 'chromium-password-dom-v1'
    # The session is closed: a later fill is outside it, and the review does not change.
    assert fill(broker, session)['ok'] is True
    assert broker.dispatch({'action': 'fill-session-end', 'fill_session': session}) == review
    log = broker.dispatch({'action': 'fill-log'})
    assert [line['session'] for line in log['lines']] == [session, None, other, None]
    assert log['log_id'] == review['log_id'] and log['more'] is False


def test_a_refused_fill_adds_no_line_and_the_session_key_never_reaches_the_fill():
    broker, typer = make_broker()
    session = start(broker)
    handle = broker.dispatch({'action': 'search', 'query': 'Example'})['entries'][0]['handle']
    refused = broker.dispatch({'action': 'fill', **target_request(broker), 'handle': handle, 'mode': 'invalid',
                               'fill_session': session})
    assert refused['ok'] is False and typer.events == []
    assert broker.dispatch({'action': 'fill-log'})['lines'] == []


def test_an_unknown_session_still_fills_and_counts_as_outside_any_session():
    broker, _ = make_broker()
    session = start(broker)
    assert fill(broker, 'fs-0000000000000000')['ok'] is True
    review = broker.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert review['fills'] == [] and len(review['outside_any_session']) == 1


def test_a_broker_restart_says_the_earlier_fills_cannot_be_checked():
    broker, _ = make_broker()
    session = start(broker)
    restarted, _ = make_broker()
    response = restarted.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert response['ok'] is False and 'cannot be checked' in response['error']
    assert response['log_id'] != broker.fill_log.log_id


def test_the_log_works_while_the_vault_is_locked():
    broker, _ = make_broker()
    session = start(broker)
    assert fill(broker, session)['ok'] is True
    broker.lock()
    review = broker.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert review['ok'] is True and len(review['fills']) == 1


def test_an_uncertain_delivery_is_logged_and_a_full_log_reports_lost_lines(monkeypatch):
    monkeypatch.setattr(fill_log, 'MAX_LINES', 3)
    log = FillLog(clock=lambda: 100.0)
    session = log.dispatch({'action': 'fill-session-start'})['fill_session']
    log.record('fill', {'mode': 'login'}, {'ok': False, 'delivery': 'uncertain'}, [], session)
    log.record('fill', {'mode': 'login'}, {'ok': False, 'delivery': 'not-started'}, [], session)
    for _ in range(3):
        log.record('fill-card', {'field': 'number'}, {'ok': True, 'card_delivery': 'cdp-card-element-v1'}, [], None)
    review = log.dispatch({'action': 'fill-session-end', 'fill_session': session})
    assert review['lines_lost'] == 1 and review['fills'] == []
    assert [line['route'] for line in review['outside_any_session']] == ['cdp-card-element-v1'] * 3
    page = log.dispatch({'action': 'fill-log', 'after': 2})
    assert [line['id'] for line in page['lines']] == [3, 4]


def test_requests_that_fill_are_logged_and_others_are_not():
    assert fill_log.logged({'action': 'fill-card'}) and fill_log.logged({'action': 'deliver-secret'})
    assert fill_log.logged({'action': 'sms-add-source', 'target': 'token'})
    assert not fill_log.logged({'action': 'sms-add-source'}) and not fill_log.logged({'action': 'search'})


@pytest.mark.parametrize('request_', [
    {'action': 'fill-session-start', 'label': 'x' * 81},
    {'action': 'fill-session-start', 'label': 3},
    {'action': 'fill-session-start', 'other': 1},
    {'action': 'fill-session-end'},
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
