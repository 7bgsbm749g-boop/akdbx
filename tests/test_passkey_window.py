"""The passkey window: a person approves a page's WebAuthn call with no agent pin (fill extension 0.23.0).

Every registration and sign-in is checked by python-fido2's relying party, and
storage by reopening the KDBX file: the window writes the same KeePassXC
attributes as an agent's pin and commit. Synthetic keys and vaults only.
"""
import json
import threading

from pykeepass import PyKeePass

from akdbx import passkey_window
from akdbx.passkeys import CREDENTIAL_ID, PENDING_FIELD, PRIVATE_KEY, RELYING_PARTY, TAG, USERNAME
from test_passkeys import ORIGIN, RP, SITE, USER, page_create, page_get, server, vault_broker  # noqa: F401
from test_writes import MASTER, template  # noqa: F401  (fixture)


class Channel:
    """A paired channel whose sealing is a pass-through: these tests check the broker's logic, not AES-GCM."""
    id = 'synthetic-channel'

    def open(self, sealed, context):
        return sealed

    def seal(self, values, context):
        return dict(values, context=context)


def offer(broker, kind, options, *, url=ORIGIN + '/settings', tab=7, details=True):
    """The page's call, and (as the open window asks) the window's list from the vault."""
    sealed = dict(value=json.dumps(dict(kind=kind, options=options)),
                  facts=dict(tab_id=tab, document_id='D' * 32, kind=kind, url=url))
    offered = broker.passkey_window.offer(Channel(), sealed)
    if details and offered.get('request_id'):
        assert offered['sealed']['context'] == 'passkey-offer:' + offered['request_id']
        assert offered['sealed']['values']['candidates'] == []  # The offer never reads the vault.
        listed = broker.passkey_window.details(Channel(), offered['request_id'])
        assert listed['sealed']['context'] == 'passkey-details:' + offered['request_id']
        offered = dict(offered, sealed=listed['sealed'])
    return offered


def decide(broker, request_id, choice, index=None):
    value = dict(choice=choice, **({'index': index} if index is not None else {}))
    return broker.passkey_window.decide(Channel(), request_id, dict(value=value, facts=dict(request_id=request_id)))


def answer(broker, request_id, choice, index=None):
    """The window's click and the extension's wait, as in the browser: the wait starts first."""
    results = []
    waiter = threading.Thread(target=lambda: results.append(broker.passkey_window.wait(Channel(), request_id)))
    waiter.start()
    decided = decide(broker, request_id, choice, index)
    waiter.join(60)
    assert decided == {'ok': True} and results, (decided, results)
    return results[0]


def entry(path, title):
    return PyKeePass(str(path), password=MASTER).find_entries(title=title, first=True)


def test_a_person_adds_a_passkey_to_the_sites_login_and_signs_in_with_it(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, state = rp.register_begin(USER)
    offered = offer(broker, 'create', page_create(options))
    summary = offered['sealed']['values']
    assert offered['ok'] is True
    assert summary['kind'] == 'create' and summary['origin'] == ORIGIN and summary['rp_id'] == RP
    assert summary['user_name'] == 'synthetic-account'
    # The site's login entry, then a new entry. Nothing is saved before the click.
    assert [(c['title'], c.get('new', False)) for c in summary['candidates']] == [(SITE['title'], False),
                                                                                  ('Synthetic RP', True)]
    assert entry(path, SITE['title']).get_custom_property(PRIVATE_KEY) is None
    result = answer(broker, offered['request_id'], 'use', 0)
    assert result['ok'] is True and result['sealed']['context'] == 'passkey-window:' + offered['request_id']
    assert result['sealed']['facts'] == dict(request_id=offered['request_id'], tab_id=7, document_id='D' * 32,
                                             kind='create')
    credential = rp.register_complete(state, result['sealed']['values']).credential_data
    # Saved at once in KeePassXC's attributes; the old values stay in history.
    saved = entry(path, SITE['title'])
    assert saved.get_custom_property(RELYING_PARTY) == RP and saved.get_custom_property(USERNAME) == 'synthetic-account'
    assert saved.get_custom_property(CREDENTIAL_ID) == result['sealed']['values']['id']
    assert saved.is_custom_property_protected(PRIVATE_KEY) and TAG in saved.tags
    assert saved.get_custom_property(PENDING_FIELD) is None and saved.history
    assert saved.password == 'synthetic-old-password-only'

    options, state = rp.authenticate_begin([credential])
    offered = offer(broker, 'get', page_get(options))
    candidates = offered['sealed']['values']['candidates']
    assert candidates == [dict(title=SITE['title'], username='synthetic-account', index=0)]
    result = answer(broker, offered['request_id'], 'use', 0)
    assert rp.authenticate_complete(state, [credential], result['sealed']['values']) == credential
    # The agent's search shows the passkey, as for a committed pin.
    found = broker.dispatch(dict(action='search', query=SITE['title']))['entries']
    assert any(item.get('passkey_configured') for item in found)


def test_a_site_with_no_login_entry_gets_a_new_entry(vault_broker):
    broker, path = vault_broker
    rp = server('new.example.net')
    options, state = rp.register_begin(USER)
    offered = offer(broker, 'create', page_create(options), url='https://new.example.net/join')
    assert [c.get('new') for c in offered['sealed']['values']['candidates']] == [True]
    result = answer(broker, offered['request_id'], 'use', 0)
    rp.register_complete(state, result['sealed']['values'])
    created = entry(path, 'Synthetic RP')
    assert created.url == 'https://new.example.net' and created.username == 'synthetic-account'
    assert created.get_custom_property(RELYING_PARTY) == 'new.example.net' and TAG in created.tags


def test_the_window_opens_whatever_the_vault_holds_and_only_the_page_sends_a_call_to_the_browser(vault_broker,
                                                                                              monkeypatch):
    broker, _ = vault_broker
    rp = server()
    # No passkey for the site: the window still opens (empty), so the page cannot tell from it what the vault holds.
    options, _ = rp.authenticate_begin([])
    offered = offer(broker, 'get', page_get(options))
    assert offered['ok'] is True and offered['sealed']['values']['candidates'] == []
    assert answer(broker, offered['request_id'], 'fallback') == {'ok': True, 'fallback': True}
    # Private writes unavailable: the same for a registration.
    from akdbx.writes import WriteError

    def unavailable():
        raise WriteError('private writes unavailable')
    monkeypatch.setattr(broker.writes, '_require_available', unavailable)
    options, _ = rp.register_begin(USER)
    offered = offer(broker, 'create', page_create(options))
    assert offered['ok'] is True and offered['sealed']['values']['candidates'] == []
    monkeypatch.undo()
    # What the page itself sent decides the browser's answer: not an HTTPS document, an RP ID that only the
    # browser can check (related origins), a short challenge, a registration for a roaming security key.
    assert offer(broker, 'get', page_get(rp.authenticate_begin([])[0]), url='http://example.com/') == \
        {'ok': True, 'fallback': True}
    related = page_get(server('seznam.cz').authenticate_begin([])[0])
    assert offer(broker, 'get', related) == {'ok': True, 'fallback': True}
    short = dict(page_get(rp.authenticate_begin([])[0]), challenge={'$b64': 'AAAA'})
    assert offer(broker, 'get', short) == {'ok': True, 'fallback': True}
    options, _ = rp.register_begin(USER, authenticator_attachment='cross-platform')
    assert offer(broker, 'create', page_create(options)) == {'ok': True, 'fallback': True}


def test_cancel_fallback_a_newer_call_and_a_lock_sign_and_save_nothing(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, _ = rp.register_begin(USER)
    first = offer(broker, 'create', page_create(options))
    assert answer(broker, first['request_id'], 'cancel') == {'ok': False, 'error': 'NotAllowedError'}
    second = offer(broker, 'create', page_create(options))
    assert answer(broker, second['request_id'], 'fallback') == {'ok': True, 'fallback': True}
    # A newer call in the same tab replaces the older one.
    old = offer(broker, 'create', page_create(options))
    new = offer(broker, 'create', page_create(options))
    assert decide(broker, old['request_id'], 'use', 0) == {'ok': False, 'error': 'This request ended.'}
    # A lock ends the waiting request.
    results = []
    waiter = threading.Thread(target=lambda: results.append(broker.passkey_window.wait(Channel(), new['request_id'])))
    waiter.start()
    broker.lock()
    waiter.join(30)
    assert results == [{'ok': False, 'error': 'NotAllowedError'}]
    assert entry(path, SITE['title']).get_custom_property(PRIVATE_KEY) is None


def test_an_excluded_passkey_is_checked_only_after_the_click_and_the_browser_stays_available(vault_broker):
    broker, path = vault_broker
    rp = server()
    options, state = rp.register_begin(USER)
    offered = offer(broker, 'create', page_create(options))
    credential = rp.register_complete(state, answer(broker, offered['request_id'], 'use', 0)['sealed']['values'])
    options, _ = rp.register_begin(USER, credentials=[credential.credential_data])
    # The offer looks the same as without the passkey: the window opens with a new entry to save.
    offered = offer(broker, 'create', page_create(options))
    assert offered['ok'] is True and [c.get('new') for c in offered['sealed']['values']['candidates']] == [True]
    # Choosing akdbx: InvalidStateError, as an authenticator gives it after consent; nothing new is saved.
    assert answer(broker, offered['request_id'], 'use', 0) == {'ok': False, 'error': 'InvalidStateError'}
    assert not PyKeePass(str(path), password=MASTER).find_entries(title='Synthetic RP')
    # A security key or the browser's own passkeys can still be added.
    offered = offer(broker, 'create', page_create(options))
    assert answer(broker, offered['request_id'], 'fallback') == {'ok': True, 'fallback': True}


def test_a_choice_needs_a_listed_index_and_the_windows_own_channel(vault_broker):
    broker, _ = vault_broker
    options, _ = server().register_begin(USER)
    offered = offer(broker, 'create', page_create(options))
    assert decide(broker, offered['request_id'], 'use', 9) == {'ok': False, 'error': 'invalid choice'}
    other = Channel()
    other.id = 'another-channel'
    sealed = dict(value=dict(choice='cancel'), facts=dict(request_id=offered['request_id']))
    assert broker.passkey_window.decide(other, offered['request_id'], sealed) == \
        {'ok': False, 'error': 'This request ended.'}


def test_status_reports_the_window_capability(vault_broker):
    broker, _ = vault_broker
    status = broker.dispatch(dict(action='ping'))
    assert status['passkey_window_protocol'] == 1 and status['extension_passkey_window_min_version'] == '0.23.0'
    assert passkey_window.EXTENSION_VERSION == (0, 23, 0)


def test_the_page_call_does_not_wait_on_the_vault_and_an_early_cancel_frees_its_place(vault_broker, monkeypatch):
    """The window opens before the vault is read, so the page's focus change cannot time the vault lookup."""
    broker, _ = vault_broker
    window = broker.passkey_window

    def read(*_):
        raise AssertionError('the offer read the vault')
    monkeypatch.setattr(window, '_get', read)
    monkeypatch.setattr(window, '_create', read)
    options, _ = server().authenticate_begin([])
    offered = offer(broker, 'get', page_get(options), details=False)
    assert offered['ok'] is True and offered['sealed']['values']['candidates'] == []
    # Cancelled before the extension waits on it (the page aborted during the offer): it ends at once.
    assert decide(broker, offered['request_id'], 'cancel') == {'ok': True}
    assert offered['request_id'] not in window.pending
    # Any other early choice stays for the wait that follows.
    offered = offer(broker, 'get', page_get(options), details=False)
    assert decide(broker, offered['request_id'], 'fallback') == {'ok': True}
    assert window.wait(Channel(), offered['request_id']) == {'ok': True, 'fallback': True}
