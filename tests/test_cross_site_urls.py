"""Cross-site additional URLs (0.62.0): staged by the agent, written only after the user's approval.

All vaults, credentials and origins are synthetic.
"""
from __future__ import annotations

import json
from urllib.parse import urlencode, urlsplit

import pytest

from akdbx import cli, web_unlock
from akdbx.writes import CROSS_SITE_DECLINED, MAX_ADDITIONAL_URLS, allowed_origins
from test_broker import running_broker
from test_web_unlock import UnixHTTPConnection
from test_writes import MASTER, OLD, deployed, reopened, template  # noqa: F401  (fixtures)

OTHER = 'https://login.other-company.test/'
PAGE_ORIGIN = 'https://node.example:9443'


def selected(broker, query='Synthetic site'):
    return broker.dispatch({'action': 'search', 'query': query})['entries'][0]


def stage(broker, url=OTHER, handle=None, **extra):
    handle = handle or selected(broker)['handle']
    return broker.dispatch({'action': 'request-cross-site-url', 'handle': handle, 'url': url,
                            'cross_site_url_protocol': 1, **extra})


def page(result):
    parts = urlsplit(result['private_url'])
    return parts.path + '?' + parts.query


def call(socket, method, path, fields=None, *, origin=PAGE_ORIGIN, identity=True):
    connection = UnixHTTPConnection(socket, timeout=web_unlock.CONNECTION_TIMEOUT + 1)
    headers = {'Content-Type': 'application/x-www-form-urlencoded'}
    if identity:
        headers['Tailscale-User-Login'] = 'owner@example.test'
    if origin:
        headers['Origin'] = origin
    try:
        connection.request(method, path, body=None if fields is None else urlencode(fields), headers=headers)
    except BrokenPipeError:
        # A gone page is refused before the handler reads the form body.
        pass
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data.decode()


def approve(socket, result, password=MASTER, **kwargs):
    return call(socket, 'POST', page(result), {'decision': 'approve', 'password': password}, **kwargs)


def decline(socket, result, **kwargs):
    return call(socket, 'POST', page(result), {'decision': 'decline'}, **kwargs)


def status(broker, result):
    return broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']})


def saved_entry(path):
    return reopened(path).find_entries(title='Synthetic site', first=True)


def test_stage_writes_nothing_and_returns_a_private_approval_page(deployed):
    broker, typer, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    assert result['ok'] and result['state'] == 'pending'
    assert set(result) == {'ok', 'state', 'write_handle', 'private_url', 'expires_in', 'expires_at', 'url', 'metadata'}
    assert result['url'] == OTHER and result['expires_in'] == 300
    assert result['metadata'] == {'title': 'Synthetic site', 'username': 'synthetic-account',
                                  'url': 'https://example.test/login', 'group': 'Web'}
    assert urlsplit(result['private_url']).path == '/url'
    assert OLD not in json.dumps(result) and MASTER not in json.dumps(result)
    assert path.read_bytes() == before and 'additional_urls' not in selected(broker)
    assert status(broker, result) == {'ok': True, 'state': 'pending'}
    code, body = call(socket, 'GET', page(result))
    assert code == 200
    for shown in ('Synthetic site', 'synthetic-account', 'https://example.test/login', OTHER.rstrip('/'),
                  '<dt>Group</dt><dd>\u201cWeb\u201d</dd>', 'Approve', 'Decline', 'name="password"'):
        assert shown in body
    assert OLD not in body and MASTER not in body
    assert call(socket, 'GET', page(result), identity=False)[0] == 404
    assert typer.events == []


def test_approval_with_master_password_saves_the_exact_origin(deployed):
    broker, _, path, socket = deployed
    history = len(saved_entry(path).history)
    result = stage(broker)
    code, body = approve(socket, result)
    assert code == 200 and 'Approved' in body and MASTER not in body
    entry = saved_entry(path)
    assert entry.get_custom_property('KP2A_URL') == OTHER and entry.password == OLD
    assert entry.notes == 'preserve notes' and entry.get_custom_property('custom') == 'preserve property'
    assert len(entry.history) == history + 1 and entry.history[-1].get_custom_property('KP2A_URL') is None
    assert len(list(path.parent.glob('.*.akdbx-backup-*'))) == 1
    assert status(broker, result) == {'ok': True, 'state': 'saved'}
    assert selected(broker)['additional_urls'] == [OTHER.rstrip('/')]
    assert ('https', 'login.other-company.test', 443) in allowed_origins(broker.vault.find_entries(
        title='Synthetic site', first=True))
    # The page is single use.
    code, body = approve(socket, result)
    assert code == 404 and 'already approved' in body
    assert saved_entry(path).get_custom_property('KP2A_URL_1') is None


def test_decline_is_one_click_and_writes_nothing(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    code, body = decline(socket, result)
    assert code == 200 and 'Declined' in body
    assert path.read_bytes() == before
    assert status(broker, result) == {'ok': True, 'state': 'cancelled', 'error': CROSS_SITE_DECLINED}
    code, body = approve(socket, result)
    assert code == 404 and 'declined' in body
    assert path.read_bytes() == before


def test_agent_cannot_approve_without_the_master_password(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    # A click with no password, or with extra fields, is not an approval.
    assert call(socket, 'POST', page(result), {'decision': 'approve'})[0] == 400
    assert approve(socket, result, password='')[0] == 400
    assert call(socket, 'POST', page(result), {'decision': 'approve', 'password': MASTER, 'extra': 'x'})[0] == 400
    assert call(socket, 'POST', page(result), {'decision': 'yes', 'password': MASTER})[0] == 400
    # No Origin, or another Origin: refused before any check.
    assert approve(socket, result, origin=None)[0] == 400
    assert approve(socket, result, origin='https://evil.example')[0] == 400
    assert decline(socket, result, origin='https://evil.example')[0] == 400
    # The agent's own CLI path has no approval action.
    assert broker.dispatch({'action': 'approve-cross-site-url', 'write_handle': result['write_handle']})['ok'] is False
    code, body = approve(socket, result, password='synthetic-wrong-guess')
    assert code == 401 and 'not correct' in body
    assert broker.unlock_link.failures == 1
    assert path.read_bytes() == before and status(broker, result)['state'] == 'pending'
    # The page stays usable for the user after one wrong guess.
    assert approve(socket, result)[0] == 200
    assert saved_entry(path).get_custom_property('KP2A_URL') == OTHER


def test_three_wrong_passwords_block_the_link_and_end_the_page(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    other = stage(broker, url='https://auth.third-party.test/')
    assert approve(socket, result, password='wrong-1')[0] == 401
    assert approve(socket, result, password='wrong-2')[0] == 401
    assert approve(socket, result, password='wrong-3')[0] == 403
    assert broker.unlock_link.blocked
    # The block ends the page at once: a waiting agent hears it without another visit.
    ended = {'ok': True, 'state': 'failed', 'error': 'unlock link blocked or replaced; start again'}
    assert status(broker, result) == ended and status(broker, other) == ended
    code, body = approve(socket, result)
    assert code == 404 and 'unlock link was blocked' in body and path.read_bytes() == before
    assert status(broker, result)['state'] == 'failed'
    # A new link after the block does not revive the old page.
    assert broker.unlock_link.new_link() is not None
    assert approve(socket, result)[0] == 404 and path.read_bytes() == before


def test_expired_page_and_locked_vault_write_nothing(deployed):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker, valid_minutes=1)
    assert result['expires_in'] == 60
    broker.writes.operations[result['write_handle']].expires = broker.clock() - 1
    code, body = call(socket, 'GET', page(result))
    assert code == 404 and 'expired' in body
    assert approve(socket, result)[0] == 404
    assert status(broker, result)['ok'] is False
    locked = stage(broker)
    broker.lock()
    assert approve(socket, locked)[0] == 404
    assert path.read_bytes() == before


def stage_error(broker, **extra):
    result = stage(broker, **extra)
    assert result['ok'] is False
    return result['error']


def test_lifetime_and_request_shape(deployed):
    broker, _, path, _ = deployed
    before = path.read_bytes()
    assert 'valid_minutes' in stage_error(broker, valid_minutes=31)
    assert 'valid_minutes' in stage_error(broker, valid_minutes=0)
    assert stage(broker, valid_minutes=30)['expires_in'] == 1800
    handle = selected(broker)['handle']
    for extra in ({'password': 'x'}, {'cross_site_url_protocol': 2}, {'metadata': {}}, {'additional_urls_protocol': 1}):
        assert stage(broker, handle=handle, **extra)['ok'] is False
    assert 'search again' in stage_error(broker, handle='0' * 64)
    assert path.read_bytes() == before


@pytest.mark.parametrize('url,error', [
    ('http://login.other-company.test/', 'exact HTTPS origin'),
    ('https://login.other-company.test/path', 'exact HTTPS origin'),
    ('https://login.other-company.test/?q=1', 'exact HTTPS origin'),
    ('https://login.other-company.test/#x', 'exact HTTPS origin'),
    ('https://user@login.other-company.test/', 'exact HTTPS origin'),
    ('https://LOGIN.other-company.test/', 'exact HTTPS origin'),
    ('https://login.other-company.test:443/', 'exact HTTPS origin'),
    ('login.other-company.test', 'exact HTTPS origin'),
    ('*.other-company.test', 'exact HTTPS origin'),
    ('https://*.other-company.test/', 'exact HTTPS origin'),
    ('https://*/', 'exact HTTPS origin'),
    ('', 'exact HTTPS origin'),
    ('https://example.test/', 'duplicate URL'),                       # the main origin
    ('https://secure.example.test/', 'without --cross-site'),         # same site: plain add-url
    ('https://192.0.2.10/', 'not an IP address'),
    ('https://127.1/', 'not an IP address'),                          # browsers read it as 127.0.0.1
    ('https://0x7f.1/', 'not an IP address'),
    ('https://github.io/', 'public suffix'),
    ('https://co.uk/', 'public suffix'),
])
def test_stage_refuses_non_origins_and_same_site(deployed, url, error):
    broker, _, path, _ = deployed
    before = path.read_bytes()
    assert error in stage_error(broker, url=url)
    assert path.read_bytes() == before and broker.writes.operations == {}


def test_plain_add_url_points_to_cross_site(deployed):
    broker, _, _, _ = deployed
    handle = selected(broker)['handle']
    result = broker.dispatch({'action': 'add-url', 'handle': handle, 'url': OTHER, 'additional_urls_protocol': 1})
    assert result['ok'] is False and 'same site as the saved URL' in result['error'] and '--cross-site' in result['error']


def test_duplicate_full_list_and_stale_requests_refuse(deployed):
    broker, _, path, socket = deployed
    first = stage(broker)
    assert approve(socket, first)[0] == 200
    assert 'duplicate URL' in stage_error(broker)
    # Another vault write after staging makes the page stale.
    pending = stage(broker, url='https://auth.third-party.test/')
    handle = selected(broker)['handle']
    assert broker.dispatch({'action': 'add-url', 'handle': handle, 'url': 'https://secure.example.test/',
                            'additional_urls_protocol': 1})['ok']
    before = path.read_bytes()
    code, body = approve(socket, pending)
    assert code == 404 and 'vault changed' in body
    assert path.read_bytes() == before and status(broker, pending)['state'] == 'failed'
    # At most MAX_ADDITIONAL_URLS fields.
    entry = broker.vault.find_entries(title='Synthetic site', first=True)
    for n in range(2, MAX_ADDITIONAL_URLS):
        entry.set_custom_property(f'KP2A_URL_{n}', f'https://filler-{n}.example.test/')
    assert 'too many additional URLs' in stage_error(broker, url='https://www.more-sites.test/')


def test_card_and_identity_records_refuse(deployed):
    broker, _, _, _ = deployed
    from unittest import mock
    entry = broker.vault.find_entries(title='Unrelated', first=True)
    handle = selected(broker, 'Unrelated')['handle']
    with mock.patch('akdbx.cards.is_card', lambda e: e.uuid == entry.uuid):
        assert 'card record' in stage_error(broker, handle=handle)
    handle = selected(broker, 'Unrelated')['handle']
    with mock.patch('akdbx.identities.is_identity', lambda e: e.uuid == entry.uuid):
        assert 'identity record' in stage_error(broker, handle=handle)


def test_write_result_subscription_covers_approval_pages(deployed):
    broker, _, _, _ = deployed
    assert 'url' in broker.dispatch({'action': 'ping'})['write_notification_kinds']
    caps = broker.dispatch({'action': 'ping'})
    assert caps['cross_site_url_protocol'] == 1 and caps['cross_site_url_approval'] == 'private-page-master-password-v1'


def test_cli_cross_site_wire_flow(deployed, capsys):
    broker, _, path, socket = deployed
    sock = socket.with_name('cli.sock')
    prefix = ['--socket', str(sock), '--unlock-origin', PAGE_ORIGIN]

    def command(*args, expected=0):
        assert cli.main([*prefix, *args]) == expected
        captured = capsys.readouterr()
        assert OLD not in captured.out + captured.err and MASTER not in captured.out + captured.err
        return json.loads(captured.out) if captured.out else captured.err

    with running_broker(sock, broker):
        handle = command('search', 'Synthetic site')['entries'][0]['handle']
        staged = command('add-url', '--cross-site', '--valid-minutes', '10', '--url', OTHER, '--', handle)
        assert staged['ok'] and staged['state'] == 'pending' and staged['expires_in'] == 600
        assert urlsplit(staged['private_url']).path == '/url'
        assert command('write-status', staged['write_handle'])['state'] == 'pending'
        assert approve(socket, staged)[0] == 200
        assert command('write-status', staged['write_handle'])['state'] == 'saved'
        handle = command('search', 'Synthetic site')['entries'][0]['handle']
        refused = command('add-url', '--cross-site', '--url', 'http://www.other-company.test/', '--', handle, expected=1)
        assert refused['ok'] is False and 'exact HTTPS origin' in refused['error']
        handle = command('search', 'Synthetic site')['entries'][0]['handle']
        plain = command('add-url', '--valid-minutes', '10', '--url', 'https://secure.example.test/', '--', handle,
                        expected=1)
        assert '--valid-minutes needs --cross-site' in plain['error']
    assert saved_entry(path).get_custom_property('KP2A_URL') == OTHER and saved_entry(path).password == OLD


def test_cli_refuses_old_broker_and_bad_receipts(monkeypatch, capsys):
    sent = []

    def old(socket_path, payload, **kwargs):
        sent.append(payload['action'])
        return {'ok': True, 'version': '0.61.9', 'additional_urls_protocol': 1,
                'additional_urls_policy': 'kp2a-exact-origin-v1'}
    monkeypatch.setattr(cli, 'request', old)
    assert cli.main(['--socket', '/nonexistent', 'add-url', '--cross-site', '--url', OTHER, '--', 'a' * 64]) == 1
    assert sent == ['ping'] and 'cross-site URL protocol 1' in capsys.readouterr().out

    receipt = {'ok': True, 'state': 'pending', 'write_handle': 'b' * 64,
               'private_url': 'https://node.example/url?token=' + 'A' * 43, 'expires_in': 300,
               'expires_at': '2026-12-08T12:00:00Z', 'url': OTHER,
               'metadata': {'title': 't', 'username': 'u', 'url': 'https://example.test/', 'group': ''}}

    def answer(reply):
        def fake(socket_path, payload, **kwargs):
            if payload['action'] == 'ping':
                return {'ok': True, 'cross_site_url_protocol': 1,
                        'cross_site_url_approval': 'private-page-master-password-v1',
                        'save_page_lifetime_protocol': 1, 'save_page_max_minutes': 30, 'lock_timeout_seconds': 3600}
            assert payload == {'action': 'request-cross-site-url', 'handle': 'a' * 64, 'url': OTHER,
                               'cross_site_url_protocol': 1}
            return reply
        return fake
    monkeypatch.setattr(cli, 'request', answer(receipt))
    assert cli.main(['--socket', '/nonexistent', 'add-url', '--cross-site', '--url', OTHER, '--', 'a' * 64]) == 0
    capsys.readouterr()
    for bad in ({'url': 'https://elsewhere.test/'}, {'private_url': 'https://node.example/write?token=' + 'A' * 43},
                {'state': 'saved'}, {'extra': 1}):
        monkeypatch.setattr(cli, 'request', answer({**receipt, **bad}))
        assert cli.main(['--socket', '/nonexistent', 'add-url', '--cross-site', '--url', OTHER, '--', 'a' * 64]) == 2
        assert 'receipt rejected' in capsys.readouterr().err


def test_entries_with_the_same_four_fields_refuse(deployed):
    broker, _, path, socket = deployed
    result = stage(broker)
    # A copy with the same title, username, URL and group would look the same on the page.
    vault = broker.vault
    group = vault.find_groups(name='Web', first=True)
    vault.add_entry(group, 'Synthetic site', 'synthetic-account', 'other-synthetic', url='https://example.test/login',
                    force_creation=True)
    before = path.read_bytes()
    code, body = approve(socket, result)
    assert code == 409 and 'same title, username, URL and group' in body
    assert path.read_bytes() == before
    handle = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries'][0]['handle']
    assert 'same title, username, URL and group' in stage_error(broker, handle=handle)


@pytest.mark.parametrize('change', ['lock', 'new-link'])
def test_a_page_that_ends_during_the_post_counts_no_attempt(deployed, monkeypatch, change):
    broker, _, path, socket = deployed
    before = path.read_bytes()
    result = stage(broker)
    link = broker.unlock_link
    original = link.reserve_attempt

    def racing(identity=''):
        # The page ends after its first check and before the password check.
        if change == 'lock':
            broker.lock()
        else:
            link.generation += 1
        return original(identity)
    monkeypatch.setattr(link, 'reserve_attempt', racing)
    code, body = approve(socket, result)
    assert code == 404 and 'not correct' not in body
    assert link.failures == 0 and not link.pending and path.read_bytes() == before
    if change == 'new-link':
        assert 'unlock link was blocked or replaced' in body
        code, _ = approve(socket, result, password='synthetic-wrong-guess')
        assert code == 404 and link.failures == 0


def test_the_top_level_and_a_folder_named_like_it_look_different(deployed):
    broker, _, _, socket = deployed
    root = stage(broker, handle=selected(broker, 'Root entry')['handle'])
    _, body = call(socket, 'GET', page(root))
    assert '<dt>Group</dt><dd>Top level (no folder)</dd>' in body
    vault = broker.vault
    vault.add_group(vault.root_group, 'Top level (no folder)')
    group = vault.find_groups(name='Top level (no folder)', first=True)
    vault.add_entry(group, 'Folder entry', 'folder-user', 'synthetic-folder', url='https://folder.test/')
    named = stage(broker, handle=selected(broker, 'Folder entry')['handle'])
    _, body = call(socket, 'GET', page(named))
    assert '<dt>Group</dt><dd>\u201cTop level (no folder)\u201d</dd>' in body


def no_site_entry(broker, title='Saved without a site'):
    """The new-entry page can save a login with no site; synthetic."""
    vault = broker.vault
    group = vault.find_groups(name='Web', first=True)
    vault.add_entry(group, title, 'no-site-user', 'synthetic-no-site-secret', url='')
    return selected(broker, title)


def test_a_login_saved_without_a_site_gets_its_first_site_only_after_the_users_approval(deployed):
    broker, typer, path, socket = deployed
    entry = no_site_entry(broker)
    assert entry['url'] == ''
    # The agent's plain add-url cannot set a site; the cross-site request can, and writes nothing yet.
    plain = broker.dispatch({'action': 'add-url', 'handle': entry['handle'], 'url': OTHER, 'additional_urls_protocol': 1})
    assert plain['ok'] is False and 'needs an HTTPS site URL' in plain['error']
    before = path.read_bytes()
    result = stage(broker, url='https://x.com/', handle=selected(broker, 'Saved without a site')['handle'])
    assert result['ok'] and path.read_bytes() == before
    code, body = call(socket, 'GET', page(result))
    assert code == 200 and 'set the website' in body and 'None yet' in body and 'https://x.com' in body
    assert 'synthetic-no-site-secret' not in body and MASTER not in body
    assert approve(socket, result, password='wrong-password')[0] != 200
    assert status(broker, result)['state'] == 'pending'
    code, body = approve(socket, result)
    assert code == 200 and 'Approved' in body and MASTER not in body
    saved = reopened(path).find_entries(title='Saved without a site', first=True)
    assert saved.url == 'https://x.com/' and saved.password == 'synthetic-no-site-secret'
    assert saved.get_custom_property('KP2A_URL') is None
    assert status(broker, result) == {'ok': True, 'state': 'saved'}
    assert selected(broker, 'Saved without a site')['url'] == 'https://x.com/'
    assert ('https', 'x.com', 443) in allowed_origins(broker.vault.find_entries(title='Saved without a site', first=True))
    assert typer.events == []


@pytest.mark.parametrize('address', ['https://192.168.1.1/', 'https://[2001:db8::1]:8443/'])
def test_the_first_site_may_be_an_ip_address(deployed, address):
    broker, _, path, socket = deployed
    no_site_entry(broker)
    result = stage(broker, url=address, handle=selected(broker, 'Saved without a site')['handle'])
    assert result['ok'], result
    assert approve(socket, result)[0] == 200
    entry = reopened(path).find_entries(title='Saved without a site', first=True)
    assert entry.url == address and len(allowed_origins(entry)) == 1


@pytest.mark.parametrize('url,error', [
    ('https://127.1/', 'IP address or a DNS host'),
    ('https://co.uk/', 'IP address or a DNS host'),
    ('http://x.com/', 'HTTPS origin'),
])
def test_the_first_site_follows_the_cross_site_rules(deployed, url, error):
    broker, _, path, _ = deployed
    no_site_entry(broker)
    before = path.read_bytes()
    result = stage(broker, url=url, handle=selected(broker, 'Saved without a site')['handle'])
    assert result['ok'] is False and error in result['error']
    assert path.read_bytes() == before and broker.writes.operations == {}


def test_a_login_whose_site_is_not_https_is_not_given_a_first_site(deployed):
    broker, _, _, _ = deployed
    vault = broker.vault
    vault.add_entry(vault.find_groups(name='Web', first=True), 'Plain http', 'http-user', 'synthetic-http-secret', url='http://plain.test/')
    result = stage(broker, url='https://x.com/', handle=selected(broker, 'Plain http')['handle'])
    assert result['ok'] is False and 'needs an HTTPS site URL' in result['error']
