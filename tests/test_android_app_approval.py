"""Sign-in in a web view inside an Android app (0.64.0): prove first, otherwise approve once.

Proof: the app's web view has a debugging connection, so the broker reads the
page's origin over it and proves the connection with typed keys that only the
pinned app's windows receive; the app controls its own web view, so that
site's Digital Asset Links must also name the app. Approval: otherwise the
user approves, on a private page with the master password, that one app
(package and signing certificate) may receive one login. All apps, devices,
vaults and logins are synthetic.
"""
from __future__ import annotations

import json

import pytest

from akdbx import android_cli, android_route
from akdbx.android_route import DELIVERY, ORIGIN_MISMATCH, WEBVIEW_DELIVERY
from akdbx.writes import ANDROID_APP_SIGNER, CROSS_SITE_DECLINED, allowed_apps
from test_android_route import (OTHER_SIGNER, SECRET, FakeAdb, FakeCDP, context, device_file, field,  # noqa: F401
                                fill_requests, make_broker, statements)
from test_cross_site_urls import call, page
from test_writes import MASTER, OLD, deployed, reopened, template  # noqa: F401  (fixtures)

PACKAGE = 'com.example.app'
WEB = [field('21', web=True), field('22', password=True, web=True)]
OTHER_KEY = 'CD' * 32


@pytest.fixture
def app_vault(deployed, device_file):
    """A broker with a real vault and private pages, and a fake device showing an app's web view."""
    broker, typer, path, socket = deployed
    scene = {'context': context(), 'fields': list(WEB)}
    FakeAdb.requests = []
    broker.android.config_path = device_file
    broker.android.adb_factory = lambda device: FakeAdb(scene)
    return broker, scene, path, socket


def handle(broker, query='Synthetic site'):
    return broker.dispatch({'action': 'search', 'query': query})['entries'][0]['handle']


def request_approval(broker, query='Synthetic site', **extra):
    return broker.dispatch({'action': 'android-request-app-approval', 'android_protocol': 1,
                            'android_app_approval_protocol': 1, 'device': 'phone', 'handle': handle(broker, query),
                            **extra})


def approve(socket, result, password=MASTER):
    return call(socket, 'POST', page(result), {'decision': 'approve', 'password': password})


def pin(broker, **request):
    return broker.dispatch({'action': 'android-pin', 'android_protocol': 1, 'device': 'phone', **request})


def fill(broker, target, query='Synthetic site', mode='password'):
    return broker.dispatch({'action': 'fill', 'handle': handle(broker, query), 'target': target,
                            'target_protocol': 1, 'mode': mode})


def saved(path, title='Synthetic site'):
    return reopened(path).find_entries(title=title, first=True)


def test_inspect_names_the_approval_route_for_a_web_view_without_debugging(app_vault):
    broker, _, _, _ = app_vault
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    assert inspected['site'] == {'origin': 'androidapp://' + PACKAGE, 'source': 'app-approval'}
    assert 'android_app_approvals' in inspected['site_note'] and 'akdbx search' in inspected['site_note']
    assert 'android approve-app' in inspected['site_note']
    assert [f['field'] for f in inspected['fields']] == ['21', '22'] and all(f['web'] for f in inspected['fields'])
    assert android_cli.valid('inspect', inspected)


def test_request_writes_nothing_and_the_page_names_the_app_and_the_login(app_vault):
    broker, _, path, socket = app_vault
    before = path.read_bytes()
    result = request_approval(broker)
    assert result['ok'] and result['state'] == 'pending'
    assert result['app'] == {'package': PACKAGE, 'signer': OTHER_SIGNER}
    assert android_cli._approval_receipt(result)
    assert path.read_bytes() == before
    code, body = call(socket, 'GET', page(result))
    assert code == 200
    fingerprint = ':'.join(OTHER_SIGNER[i:i + 2] for i in range(0, 64, 2))
    for shown in ('Approve an Android app', 'Sign in', PACKAGE, fingerprint, 'Synthetic site', 'synthetic-account',
                  'https://example.test/login', 'can read what goes into its own web view', 'name="password"'):
        assert shown in body
    assert OLD not in body and MASTER not in body
    # The page of a pending request names the broker; a wrong token's page does not.
    assert 'class="portal-broker">akdbx on <strong>' in body
    code, body = call(socket, 'GET', page(result).split('?')[0] + '?token=not-a-token')
    assert code == 404 and 'class="portal-broker"' not in body


def test_search_finds_a_saved_app_approval_by_login_package_and_origin(app_vault):
    broker, _, _, socket = app_vault
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    origin = inspected['site']['origin']
    pending = request_approval(broker)
    assert broker.dispatch({'action': 'search', 'query': origin})['entries'] == []
    assert approve(socket, pending)[0] == 200

    for query in ('Synthetic site', 'COM.EXAMPLE.APP', origin):
        [login] = broker.dispatch({'action': 'search', 'query': query})['entries']
        assert login['title'] == 'Synthetic site'
        assert login['android_app_approvals'] == [
            {'origin': origin, 'signer_sha256': inspected['app']['signer_sha256']}
        ]
        assert 'additional_urls' not in login
        assert OLD not in json.dumps(login)
    assert 'already approved' in request_approval(broker, origin)['error']


def test_search_keeps_web_origins_and_omits_incomplete_or_malformed_app_approvals(app_vault):
    broker, _, _, _ = app_vault
    entry = broker.vault.find_entries(title='Synthetic site', first=True)
    entry.set_custom_property('KP2A_URL', 'https://other.example.test/path')
    entry.set_custom_property('KP2A_URL_1', 'androidapp://' + PACKAGE)
    entry.set_custom_property('KP2A_URL_2', 'androidapp://com.example.unpaired')
    entry.set_custom_property('KP2A_URL_3', 'androidapp://com.example.invalid')
    entry.set_custom_property(ANDROID_APP_SIGNER + 'com.example.invalid', OLD)
    entry.set_custom_property(ANDROID_APP_SIGNER + 'com.example.orphan', OTHER_KEY)
    entry.set_custom_property(ANDROID_APP_SIGNER + PACKAGE, OTHER_SIGNER)
    [login] = broker.dispatch({'action': 'search', 'query': 'other.example.test'})['entries']
    assert login['additional_urls'] == ['https://other.example.test']
    assert login['android_app_approvals'] == [{'origin': 'androidapp://' + PACKAGE, 'signer_sha256': OTHER_SIGNER}]
    assert OLD not in json.dumps(login)

    entry.delete_custom_property(ANDROID_APP_SIGNER + PACKAGE)
    assert broker.dispatch({'action': 'search', 'query': 'androidapp://'})['entries'] == []
    [login] = broker.dispatch({'action': 'search', 'query': 'Synthetic site'})['entries']
    assert 'android_app_approvals' not in login
    assert login['additional_urls'] == ['https://other.example.test']


def test_approval_lets_only_that_app_and_that_login_fill(app_vault):
    broker, scene, path, socket = app_vault
    # Before the approval the pin works, but no login names the app.
    pinned = pin(broker, mode='password', field='22')
    assert pinned['ok'] and pinned['site_source'] == 'app-approval' and pinned['origin'] == 'androidapp://' + PACKAGE
    assert pinned['android_delivery'] == DELIVERY and android_cli.valid('pin', pinned)
    assert fill(broker, pinned['target']) == {'ok': False, 'error': ORIGIN_MISMATCH, 'delivery': 'not-started'}
    assert fill_requests() == []

    history = len(saved(path).history)
    result = request_approval(broker)
    code, body = approve(socket, result)
    assert code == 200 and 'Approved' in body
    entry = saved(path)
    assert entry.get_custom_property('KP2A_URL') == 'androidapp://' + PACKAGE
    assert entry.get_custom_property(ANDROID_APP_SIGNER + PACKAGE) == OTHER_SIGNER
    assert entry.password == OLD and entry.notes == 'preserve notes' and len(entry.history) == history + 1
    assert allowed_apps(entry) == {(PACKAGE, OTHER_SIGNER)}
    assert broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']}) == {
        'ok': True, 'state': 'saved'}

    response = fill(broker, pin(broker, mode='password', field='22')['target'])
    assert response == {'ok': True, 'filled': 'password', 'target_delivery': DELIVERY}
    [request] = fill_requests()
    assert [f['value'] for f in request['fields']] == [OLD] and request['context']['package'] == PACKAGE
    assert OLD not in json.dumps(response)
    # Wrong login: another entry does not name the app.
    FakeAdb.requests = []
    assert fill(broker, pin(broker, mode='password', field='22')['target'], query='Unrelated')['error'] == ORIGIN_MISMATCH
    # Wrong app: another package, even with the same signing key.
    scene['context'] = context(package='com.example.other', activity='com.example.other/.Login')
    scene['fields'] = [field('22', password=True, web=True, package='com.example.other')]
    assert fill(broker, pin(broker, mode='password', field='22')['target'])['error'] == ORIGIN_MISMATCH
    # Wrong signing key: the same package signed by another certificate.
    scene['context'] = context(lineage=(OTHER_KEY,))
    scene['fields'] = list(WEB)
    assert fill(broker, pin(broker, mode='password', field='22')['target'])['error'] == ORIGIN_MISMATCH
    assert fill_requests() == []
    # The same app with another key cannot be approved over the saved one.
    assert 'another signing key' in request_approval(broker)['error']


def test_login_mode_and_codes_fill_in_an_approved_app(app_vault):
    broker, _, _, socket = app_vault
    assert approve(socket, request_approval(broker))[0] == 200
    response = fill(broker, pin(broker, mode='login', field='22', username_field='21')['target'], mode='login')
    assert response['ok'] and response['target_delivery'] == DELIVERY
    [request] = fill_requests()
    assert [(f['expect']['node_id'], f['value']) for f in request['fields']] == [('21', 'synthetic-account'), ('22', OLD)]


@pytest.mark.parametrize('mode, extra', [('card', {'purpose': 'cc-number'}), ('identity', {'purpose': 'email'}),
                                         ('sms', {})])
def test_a_web_view_in_an_app_takes_only_sign_in_values(app_vault, mode, extra):
    broker, _, _, _ = app_vault
    response = pin(broker, mode=mode, field='21', **extra)
    assert response['ok'] is False and 'only login, username, password and totp' in response['error']


def test_decline_and_expiry_write_nothing(app_vault):
    broker, _, path, socket = app_vault
    before = path.read_bytes()
    result = request_approval(broker)
    code, body = call(socket, 'POST', page(result), {'decision': 'decline'})
    assert code == 200 and 'Declined' in body and path.read_bytes() == before
    assert broker.dispatch({'action': 'write-status', 'write_handle': result['write_handle']}) == {
        'ok': True, 'state': 'cancelled', 'error': CROSS_SITE_DECLINED}
    assert approve(socket, result)[0] == 404
    late = request_approval(broker)
    broker.writes.operations[late['write_handle']].expires = broker.clock() - 1
    assert approve(socket, late)[0] == 404
    assert path.read_bytes() == before


def test_agent_cannot_approve_its_own_request(app_vault):
    broker, _, path, socket = app_vault
    before = path.read_bytes()
    result = request_approval(broker)
    assert call(socket, 'POST', page(result), {'decision': 'approve'})[0] == 400
    assert approve(socket, result, password='')[0] == 400
    assert call(socket, 'POST', page(result), {'decision': 'approve', 'password': MASTER},
                origin='https://evil.example')[0] == 400
    assert approve(socket, result, password='synthetic-wrong-guess')[0] == 401
    assert broker.dispatch({'action': 'approve-app', 'write_handle': result['write_handle']})['ok'] is False
    assert path.read_bytes() == before


@pytest.mark.parametrize('scene_change, error', [
    ({'package': 'com.android.chrome'}, 'Chrome pages'),
    ({'package': 'com.google.android.gms'}, 'Google'),
    ({'speak_password': True}, 'speak_password'),
])
def test_requests_for_apps_that_cannot_be_approved_are_refused(app_vault, scene_change, error):
    broker, scene, path, _ = app_vault
    before = path.read_bytes()
    scene['context'] = context(**scene_change)
    response = request_approval(broker)
    assert response['ok'] is False and error in response['error'] and path.read_bytes() == before


def test_a_debuggable_app_can_be_approved_and_fill(app_vault):
    # A debug build is debuggable; it is approved and fills like any other app. Reaching a
    # debuggable app's memory needs adb/shell access, which akdbx's delivery path already trusts.
    broker, scene, _, socket = app_vault
    scene['context'] = context(debuggable=True)
    result = request_approval(broker)
    assert result['ok'] and result['state'] == 'pending'
    code, body = approve(socket, result)
    assert code == 200 and 'Approved' in body
    response = fill(broker, pin(broker, mode='password', field='22')['target'])
    assert response == {'ok': True, 'filled': 'password', 'target_delivery': DELIVERY}


# ----- prove first: a web view with a debugging connection --------------------

SOCKET = 'webview_devtools_remote_4242'


def linked(url):
    """Digital Asset Links: example.com names the synthetic app; no other site does."""
    return statements() if url == 'https://example.com/.well-known/assetlinks.json' else b'[]'


def webview_broker(device_file, cdp, sockets=(SOCKET,), fetch=linked):
    scene = {'context': context(), 'fields': list(WEB), 'sockets': list(sockets)}
    broker = make_broker(device_file, scene, fetch=fetch)
    opened = []

    def factory(adb, socket_name=android_route.CHROME_SOCKET):
        opened.append(socket_name)
        return cdp
    broker.android.cdp_factory = factory
    cdp.scene = scene
    return broker, scene, opened


def test_a_web_view_page_of_the_sites_own_app_is_proven_over_its_own_socket(device_file):
    cdp = FakeCDP('https://example.com/login')
    broker, scene, opened = webview_broker(device_file, cdp)
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    assert inspected['site'] == {'origin': 'https://example.com', 'source': 'webview', 'app_proof': 'asset-links'}
    assert 'site_note' not in inspected
    assert inspected['fields'][0]['kind'] == 'page' and opened == [SOCKET]

    pinned = pin(broker, mode='password', field='#password')
    assert pinned['ok'] and pinned['site_source'] == 'webview' and pinned['android_delivery'] == WEBVIEW_DELIVERY
    assert pinned['app_proof'] == 'asset-links' and android_cli.valid('pin', pinned)
    # The page's exact origin decides, as in Chrome.
    assert fill(broker, pinned['target'], query='Other')['error'] == ORIGIN_MISMATCH
    response = fill(broker, pin(broker, mode='password', field='#password')['target'], query='synthetic-user')
    assert response == {'ok': True, 'filled': 'password', 'target_delivery': WEBVIEW_DELIVERY}
    assert android_cli.valid('fill', response)
    assert cdp.set_values() == [SECRET]
    [request] = [r for r in FakeAdb.requests if r['op'] == 'type'][-1:]
    # The keys go only to the pinned app in the pinned task; no address bar exists here.
    assert request['app'] == {'package': PACKAGE, 'signers': [OTHER_SIGNER], 'activity': 'com.example.app/.Login'}
    assert 'address_bar' not in request and request['task_id'] == 12
    assert SECRET not in json.dumps(FakeAdb.requests)


def test_a_debuggable_apps_web_view_still_proves_and_fills(device_file):
    # A debug build is debuggable; its own web view is still inspected, pinned and filled over its
    # debugging socket, and inspect reports debuggable: true. (The on-device helper's matching
    # debuggable check is removed in Helper.java and the rebuilt dex, covered by the dex fingerprint.)
    cdp = FakeCDP('https://example.com/login')
    scene = {'context': context(debuggable=True), 'fields': list(WEB), 'sockets': [SOCKET]}
    broker = make_broker(device_file, scene, fetch=linked)
    broker.android.cdp_factory = lambda adb, socket_name=android_route.CHROME_SOCKET: cdp
    cdp.scene = scene
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    assert inspected['app']['debuggable'] is True
    assert inspected['site'] == {'origin': 'https://example.com', 'source': 'webview', 'app_proof': 'asset-links'}
    pinned = pin(broker, mode='password', field='#password')
    assert pinned['ok'] and pinned['site_source'] == 'webview' and pinned['android_delivery'] == WEBVIEW_DELIVERY
    response = fill(broker, pin(broker, mode='password', field='#password')['target'], query='synthetic-user')
    assert response == {'ok': True, 'filled': 'password', 'target_delivery': WEBVIEW_DELIVERY}
    assert cdp.set_values() == [SECRET]


@pytest.mark.parametrize('fetch', [lambda url: b'[]', lambda url: statements(signer='CD' * 32),
                                   lambda url: statements(package='com.example.other')])
def test_an_app_that_shows_a_sites_address_gets_no_login_without_that_sites_asset_links(device_file, fetch):
    # The app controls its own web view: it can load its own page under any
    # address and read the fields. Only the site's Digital Asset Links (or the
    # user's approval of this app) can let it have that site's login.
    cdp = FakeCDP('https://example.com/login')
    broker, _, _ = webview_broker(device_file, cdp, fetch=fetch)
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    assert inspected['site'] == {'origin': 'https://example.com', 'source': 'webview', 'app_proof': 'approval'}
    assert 'Digital Asset Links' in inspected['site_note'] and 'approve-app' in inspected['site_note']
    pinned = pin(broker, mode='password', field='#password')
    assert pinned['ok'] and pinned['app_proof'] == 'approval' and 'approve-app' in pinned['site_note']
    assert android_cli.valid('pin', pinned)
    response = fill(broker, pinned['target'], query='synthetic-user')
    assert response == {'ok': False, 'error': ORIGIN_MISMATCH, 'delivery': 'not-started'}
    assert cdp.set_values() == [] and 'typed' not in cdp.scene


def test_an_approved_app_with_a_readable_page_fills_only_the_logins_own_site(app_vault):
    broker, scene, _, socket = app_vault
    assert approve(socket, request_approval(broker))[0] == 200
    broker.android.fetch = lambda url: b'[]'
    scene['sockets'] = [SOCKET]

    def showing(url):
        cdp = FakeCDP(url)
        cdp.scene = scene
        broker.android.cdp_factory = lambda adb, socket_name=android_route.CHROME_SOCKET: cdp
        return cdp
    own = showing('https://example.test/login')
    # The page's site can be read, so the caller cannot choose the approval route by a field ID.
    assert 'selectors from android inspect' in pin(broker, mode='password', field='22')['error']
    pinned = pin(broker, mode='password', field='#password')
    assert pinned['ok'] and pinned['app_proof'] == 'approval'
    assert fill(broker, pinned['target']) == {'ok': True, 'filled': 'password', 'target_delivery': WEBVIEW_DELIVERY}
    assert own.set_values() == [OLD]
    # Another site's page in the approved app gets nothing.
    other = showing('https://other.example/login')
    assert fill(broker, pin(broker, mode='password', field='#password')['target'])['error'] == ORIGIN_MISMATCH
    assert other.set_values() == [] and fill_requests() == []


@pytest.mark.parametrize('kwargs', [dict(shows_typed=False), dict(hostile=True)])
def test_a_socket_that_cannot_show_the_typed_check_never_gets_the_value(device_file, kwargs):
    # Any app can bind a web view socket name; only the pinned app's window received the keys.
    cdp = FakeCDP('https://example.com/login', **kwargs)
    broker, scene, _ = webview_broker(device_file, cdp)
    response = fill(broker, pin(broker, mode='password', field='#password')['target'], query='synthetic-user')
    assert response['ok'] is False and response['delivery'] == 'not-started'
    assert cdp.set_values() == [] and SECRET not in json.dumps(cdp.calls)


def test_a_debugging_socket_with_no_focused_page_asks_for_a_tap(device_file):
    # A web view's page has the focus only after a tap in it.
    broker, _, opened = webview_broker(device_file, FakeCDP('https://example.com/login', shown=False))
    inspected = broker.dispatch({'action': 'android-inspect', 'device': 'phone'})
    assert inspected['site'] is None and 'tap a field' in inspected['site_note'] and opened == [SOCKET]
    response = pin(broker, mode='password', field='#password')
    assert response['ok'] is False and 'tap a field' in response['error']


def test_without_a_debugging_socket_page_selectors_are_refused(device_file):
    broker, _, _ = webview_broker(device_file, FakeCDP('https://example.com/login'), sockets=())
    response = pin(broker, mode='password', field='#password')
    assert response['ok'] is False and 'no web view with a debugging connection' in response['error']
    assert 'approve-app' in response['error']


@pytest.mark.parametrize('sockets', [['chrome_devtools_remote'], ['webview_devtools_remote_x'],
                                     ['@webview_devtools_remote_1'], ['webview_devtools_remote_1'] * 9])
def test_a_malformed_socket_list_is_refused(device_file, sockets):
    broker, _, opened = webview_broker(device_file, FakeCDP('https://example.com/login'), sockets=sockets)
    response = pin(broker, mode='password', field='#password')
    assert response['ok'] is False and opened == []


def test_a_web_view_pin_refuses_other_modes_and_asset_link_sites(device_file):
    broker, _, _ = webview_broker(device_file, FakeCDP('https://example.com/login'))
    assert 'only login, username, password and totp' in pin(broker, mode='card', field='#cc',
                                                            purpose='cc-number')['error']
    assert '--app-site is for native' in pin(broker, mode='password', field='#password',
                                             app_site='https://example.com')['error']


def test_devtools_socket_names_are_checked_before_any_connection():
    with pytest.raises(android_route.AndroidError):
        android_route.ManagedChromeDevTools(object(), 'webview_devtools_remote_1;x')

    class Adb:
        def run(self, *args):
            raise AssertionError('no forward for a bad name')
    with pytest.raises(android_route.AndroidError):
        android_route.Adb.forward_devtools(Adb(), 'other_socket')
