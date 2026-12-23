"""Phone verification texts: extraction, sources, inbox, HTTPS intake and fills."""
import json
import re
import os
import stat
import threading
import time
from contextlib import contextmanager
from http.client import HTTPSConnection
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
import ssl

import pytest

from akdbx import sms, sms_cli
from akdbx.broker import Broker
from akdbx.sms import SmsError, SmsInbox, extract_code, mask
from test_broker import Entry, RecordingTyper, Vault
from test_windows_unlock import certificates  # noqa: F401

ORIGIN = 'https://box.example.test'


@pytest.mark.parametrize('text,code', [
    ('G-482913 is your Google verification code.', '482913'),
    ('Your Twilio verification code is: 771204', '771204'),
    ('Your code is 123 456. Do not share it.', '123456'),
    ('Use 4821 to sign in to Example.', '4821'),
    ('Your Example login code: 5512-9983', '55129983'),
    ('Verification code 991122. Not you? Call +447700900123.', '991122'),
    ('Verify at https://x.test/v/123456 with code 778899', '778899'),
    ('Your code is 482913. (c) 2026 Example Ltd', '482913'),
    ('Ihr Bestätigungscode lautet 664422', '664422'),
    ('Tu código de verificación es 908172', '908172'),
    # Card and account suffixes, references, amounts and dated years are not the code.
    ('Your OTP for card ending 4321 is 482913', '482913'),
    ('Your verification code for account ending 1234 is 567890.', '567890'),
    ('Card ending 4321: OTP is 482913.', '482913'),
    ('Confirm transfer of 2500 EUR to account 7788 with code 482913', '482913'),
    ('Your code is 2048 for card ending 7654.', '2048'),
    ('Your verification code is 2017. Request reference 456789.', '2017'),
    ('Code valid until 2025-11-24: 482913', '482913'),
    ('Verify at example.test/v/123456 with code 778899', '778899'),
    ('PIN 2048', '2048'),                                         # "in" inside PIN is no date word
    ('Sign in 2048 is your code', '2048'),
    ('Your code for 123 456 EUR is 482913.', '482913'),           # a spaced amount
    ('Reference 123456. Your code is 123456.', '123456'),          # same digits as a reference
    ('Use these numbers 482913 as your verification code.', '482913'),  # "rs" inside a word
    ('Use 482913 to approve the payment to Mastercard 1234. Verification code required.', '482913'),
    ('123456 is for your current request. For device 7890 use code 123456.', '123456'),
    ('OTP for card VisaXXXX1234 is 482913', '482913'),
    ('Type 482913 to continue. Secure authentication since 2025.', '482913'),
    ('482913\nYour request ID is 7950. Your verification code is 482 913.', '482913'),
    # The code has a strict label ("Enter N to", "verify with N") and the other number has none.
    ('1234 is your request ID. Enter 482913 to verify.', '482913'),
    ('Device 1234 is requesting access. Enter 482913 to confirm.', '482913'),
    ('Device 1234 is active\nVerify with 482913.', '482913'),
])
def test_extract_code_finds_the_one_verification_code(text, code):
    assert extract_code(text) == code


@pytest.mark.parametrize('text', [
    'See you at 1830 tomorrow',            # no verification word
    'Your parcel 12345678 arrives today',  # no verification word
    'code',                                # no digits
    '',
    None,
    'Your code is 12.50 GBP',              # not 4-8 digits alone
    'code ' + '1' * 3000,                   # too long
    'Code 123456 or code 654321',          # ambiguous: two labelled values
    'Use 4821 or 9934 to sign in',          # ambiguous: two values, neither labelled
    # A second number in a label position, however loose ("ZIP code", "PIN is"), stops the choice.
    'Use 482913 to confirm delivery to ZIP code 90210.',
    'Your ZIP code is 90210. Use 482913 to verify.',
    'Your postal code is 90210; your code is 482913',
    'Your PIN is 4321. Enter 482913 to continue.',
    'Device 1234 is active. 482913',                               # no label on either number
    'Your code is 4821 9934',                                      # one code of 8 digits or two numbers
    'Your code is AB12CD. Ref 4821',                               # the code is not a number
])
def test_extract_code_drops_texts_without_one_code(text):
    assert extract_code(text) is None


def test_mask_hides_every_digit_and_link():
    preview = mask('G-482913 is your code. https://g.co/x/123 www.example.test/9 ‮end')
    assert preview == '[code] is your code. [link] [link] end'
    assert not any(c.isdigit() for c in preview)


def test_mask_hides_links_without_a_scheme():
    # A sign-in link written as host/path can hold a bearer token in letters.
    preview = mask('Code 482913, or sign in at example.test/t/SyntheticTokenAbc')
    assert preview == 'Code [code], or sign in at [link]' and 'SyntheticTokenAbc' not in preview
    for link in ('example.test?token=SyntheticToken', 'example.test:8443/t/SyntheticToken',
                 'example.xn--p1ai/t/SyntheticToken', '192.0.2.4/t/SyntheticToken',
                 'münchen.de/t/SyntheticToken', '[2001:db8::1]/t/SyntheticToken',
                 '//example.test/t/SyntheticToken', '//x/SyntheticToken', 'x.y?SyntheticToken'):
        assert mask('OTP 482913 ' + link) == 'OTP [code] [link]'
    # No code chosen: every number is bullets.
    assert mask('Use 4821 or 9934 to sign in') == 'Use •••• or •••• to sign in'


def test_preview_fits_the_rpc_limit_and_a_miswired_sender_is_masked(tmp_path):
    inbox = SmsInbox(tmp_path / 'sms.json')
    tokens = [inbox.add_source(f'source-{i}', 'webhook') for i in range(sms.MAX_SOURCES)]
    for i in range(sms.MAX_MESSAGES):  # characters outside the BMP: 12 bytes each in JSON
        inbox.receive(tokens[i % len(tokens)], '😀' * 64 + 'Example', '😀' * 400 + f' code 48291{i % 10}')
    rows = inbox.wait()
    assert len(rows) == sms.MAX_MESSAGES
    assert len(json.dumps(dict(ok=True, messages=rows), separators=(',', ':')).encode()) < 64 * 1024
    inbox.messages.clear()
    assert inbox.receive(tokens[0], 'x' * 60 + ' 482913', 'Your code is 482913') == 'kept'
    [row] = inbox.wait()
    assert not set('482913') & set(row['sender'])  # checked before it is cut, so no digit is left
    inbox.clock = lambda: time.monotonic() + sms.MESSAGE_TTL + 1
    inbox.prune()
    assert inbox.messages == []


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def inbox(tmp_path):
    clock = Clock()
    box = SmsInbox(tmp_path / 'state' / 'sms-sources.json', clock=clock, wall_clock=lambda: 1_800_000_000 + clock.now)
    box.test_clock = clock
    return box


def test_sources_keep_only_a_token_hash_in_a_private_file(inbox, tmp_path):
    token = inbox.add_source('iphone', 'shortcut')
    path = tmp_path / 'state' / 'sms-sources.json'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    raw = path.read_text()
    assert token not in raw
    assert sms._hash(token) in raw
    again = SmsInbox(path)
    assert [s['name'] for s in again.list_sources()] == ['iphone']
    assert again.source_for(token).kind == 'shortcut'
    with pytest.raises(SmsError):
        inbox.add_source('iphone', 'shortcut')
    with pytest.raises(SmsError):
        inbox.add_source('Bad Name', 'shortcut')
    with pytest.raises(SmsError):
        inbox.add_source('other', 'carrier-pigeon')


def test_restart_keeps_the_latest_receipt_time_but_no_text_or_test_state(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    inbox.receive(token, 'Example', 'Your test code is 482913')
    other = inbox.add_source('other', 'twilio')
    before = json.loads(inbox.path.read_text())['sources']
    inbox.receive(other, '', 'Your test code is 482913')
    assert json.loads(inbox.path.read_text())['sources'] == before
    key = inbox.new_test_page('iphone')
    inbox.test_clock.now += 30
    inbox.receive(token, 'Example', 'Your OTP is 771204')
    latest = inbox.list_sources()[0]['last_received']
    assert latest != before[0]['last_received']
    assert json.loads(inbox.path.read_text()) == dict(
        version=1, sources=[dict(before[0], last_received=latest), before[1]])
    restarted = SmsInbox(inbox.path)
    assert restarted.source_for(other).kind == 'twilio'
    assert restarted.source_for(token).last_received == latest
    assert restarted.source_for(token).last_result is None
    assert restarted.wait() == [] and restarted.setup(key) is None
    assert restarted.receive(token, 'Example', 'Your test code is 482913') == 'kept'


def test_receipt_cannot_restore_a_removed_source_or_overwrite_a_newer_configuration(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    other = inbox.add_source('other', 'twilio')
    updated = SmsInbox(inbox.path)
    updated.remove_source('other')
    updated.add_source('new', 'webhook')
    inbox.receive(token, '', '')
    saved = SmsInbox(inbox.path)
    assert saved.source_for(other) is None and 'new' in saved.sources
    assert saved.source_for(token).last_received == inbox.source_for(token).last_received
    updated.add_source('iphone', 'shortcut', replace=True)
    before = inbox.path.read_bytes()
    inbox.test_clock.now += 1
    inbox.receive(token, '', '')
    assert inbox.path.read_bytes() == before
    inbox.path.unlink()
    inbox.test_clock.now += 1
    inbox.receive(token, '', '')
    assert not inbox.path.exists()


def test_delayed_receipt_keeps_the_newer_saved_time(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    delayed = SmsInbox(inbox.path, wall_clock=lambda: inbox.wall_clock() - 5)
    inbox.receive(token, '', '')
    latest = inbox.source_for(token).last_received
    assert delayed.receive(token, '', '') == 'dropped'
    assert delayed.source_for(token).last_received < latest
    assert SmsInbox(inbox.path).source_for(token).last_received == latest


@pytest.mark.skipif(os.name == 'nt', reason='POSIX state files use a shorter temporary name')
def test_shortcut_state_allows_a_full_length_filename(tmp_path):
    limit = os.pathconf(tmp_path, 'PC_NAME_MAX')
    if not 128 <= limit <= 4096:
        pytest.skip('no suitable filename limit on this filesystem')
    inbox = SmsInbox(tmp_path / ('s' * limit))
    token = inbox.add_source('iphone', 'shortcut')
    inbox.receive(token, '', '')
    saved = SmsInbox(inbox.path)
    assert saved.source_for(token).last_received == inbox.source_for(token).last_received
    saved.remove_source('iphone')
    assert not SmsInbox(inbox.path).sources


@pytest.mark.skipif(os.name == 'nt', reason='POSIX state file locking')
def test_equivalent_state_names_share_a_writer_lock(tmp_path):
    inbox = SmsInbox(tmp_path / 'Téléphone.json')
    token = inbox.add_source('iphone', 'shortcut')
    alias = tmp_path / 'TE\u0301LE\u0301PHONE.JSON'
    if not alias.exists():
        # On a case-sensitive volume, give both writers the same file up
        # to the first replacement. No replacement should happen in the lock.
        os.link(inbox.path, alias)
    assert alias.samefile(inbox.path)
    editor = SmsInbox(alias)
    with inbox._state_writer():
        with pytest.raises(SmsError, match='not saved'):
            editor.add_source('iphone', 'shortcut', replace=True)
    assert editor.source_for(token) is not None
    assert SmsInbox(inbox.path).source_for(token) is not None
    rotated = editor.add_source('iphone', 'shortcut', replace=True)
    assert SmsInbox(alias).source_for(rotated) is not None


@pytest.mark.skipif(os.name == 'nt', reason='POSIX filesystem encoding')
def test_state_filename_only_needs_to_encode_as_spelled(tmp_path, monkeypatch):
    def latin1(path):
        value = os.fspath(path)
        return value if isinstance(value, bytes) else value.encode('latin-1', 'surrogateescape')

    inbox = SmsInbox(tmp_path / 'Téléphone.json')
    with monkeypatch.context() as patch:
        patch.setattr(os, 'fsencode', latin1)
        token = inbox.add_source('iphone', 'shortcut')
        inbox.receive(token, '', '')
        saved = SmsInbox(inbox.path)
        assert saved.source_for(token).last_received == inbox.source_for(token).last_received
        rotated = saved.add_source('iphone', 'shortcut', replace=True)
    assert SmsInbox(inbox.path).source_for(rotated) is not None


@pytest.mark.skipif(os.name == 'nt', reason='POSIX state file locking')
def test_independent_state_files_allow_lock_like_names(tmp_path):
    first = SmsInbox(tmp_path / '.sms-sources.lock')
    second = SmsInbox(tmp_path / 'second.json')
    one = first.add_source('iphone', 'shortcut')
    with first._state_writer():
        two = second.add_source('other', 'webhook')
        assert second.remove_source('other')
    assert SmsInbox(first.path).source_for(one) is not None
    assert SmsInbox(second.path).source_for(two) is None
    assert set(tmp_path.iterdir()) == {first.path, second.path}


@pytest.mark.skipif(os.name == 'nt', reason='POSIX state file locking')
def test_state_writer_refuses_a_file_replaced_between_open_and_lock(inbox, monkeypatch):
    import fcntl

    original = inbox.add_source('iphone', 'shortcut')
    other = SmsInbox(inbox.path)
    before = inbox.path.stat()
    stat_path = os.stat
    flock = fcntl.flock

    def cached_stat(path, *args, **kwargs):
        if path == inbox.path.name and kwargs.get('dir_fd') is not None:
            return before
        return stat_path(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        def replace_before_lock(fd, flags):
            patch.setattr(fcntl, 'flock', flock)
            other.add_source('second', 'webhook')
            flock(fd, flags)
            # A network client can still have the old directory entry cached.
            patch.setattr(os, 'stat', cached_stat)

        patch.setattr(fcntl, 'flock', replace_before_lock)
        with pytest.raises(SmsError, match='not saved'):
            inbox.add_source('third', 'shortcut')
    saved = SmsInbox(inbox.path)
    assert set(saved.sources) == {'iphone', 'second'}
    assert saved.source_for(original) is not None
    assert 'third' not in inbox.sources


@pytest.mark.skipif(os.name == 'nt', reason='POSIX atomic replacement')
@pytest.mark.parametrize('edit', ['create', 'rotate', 'remove'])
def test_successful_state_save_needs_no_cleanup(inbox, monkeypatch, edit):
    original = inbox.add_source('iphone', 'shortcut') if edit != 'create' else None
    attempts = []

    def fail_cleanup(*args, **kwargs):
        attempts.append(True)
        raise OSError('cleanup unavailable')

    with monkeypatch.context() as patch:
        patch.setattr(os, 'unlink', fail_cleanup)
        if edit == 'remove':
            assert inbox.remove_source('iphone')
        else:
            current = inbox.add_source('iphone', 'shortcut', replace=edit == 'rotate')

    assert not attempts
    assert list(inbox.path.parent.iterdir()) == [inbox.path]
    assert inbox.path.stat().st_nlink == 1
    for box in (inbox, SmsInbox(inbox.path)):
        if original is not None:
            assert box.source_for(original) is None
        if edit == 'remove':
            assert not box.sources
        else:
            assert box.source_for(current) is not None


@pytest.mark.skipif(os.name == 'nt', reason='POSIX atomic replacement')
@pytest.mark.parametrize('failure', ['directory_sync', 'close'])
@pytest.mark.parametrize('edit', ['create', 'rotate', 'remove', 'receipt'])
def test_published_state_stays_active_when_finishing_the_save_fails(inbox, monkeypatch, capsys, edit, failure):
    if edit != 'create':
        original = inbox.add_source('iphone', 'shortcut')
        setup = inbox.new_setup('iphone', original)
    faults = []
    sync = os.fsync
    writer = inbox._state_writer

    def fail_directory_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            faults.append('directory_sync')
            raise OSError('private sync detail')
        sync(fd)

    @contextmanager
    def fail_close():
        with writer() as state:
            yield state
        faults.append('close')
        raise OSError('private close detail')

    with monkeypatch.context() as patch:
        if failure == 'directory_sync':
            patch.setattr(os, 'fsync', fail_directory_sync)
        else:
            patch.setattr(inbox, '_state_writer', fail_close)
        if edit == 'receipt':
            notifications = []
            inbox.on_text = lambda *args: notifications.append(args)
            assert inbox.receive(original, 'Example', 'Your test code is 482913') == 'kept'
        elif edit == 'remove':
            assert inbox.remove_source('iphone')
        else:
            current = inbox.add_source('iphone', 'shortcut', replace=edit == 'rotate')

    assert faults == [failure]
    if edit == 'receipt':
        assert capsys.readouterr() == ('', '')
        messages = inbox.wait()
        assert len(messages) == 1
        assert notifications == [('iphone', messages[0]['id'])]
        stamp = inbox.source_for(original).last_received
        assert stamp and SmsInbox(inbox.path).source_for(original).last_received == stamp
        return

    assert capsys.readouterr() == ('', 'SMS source change is active but may not survive a system crash.\n')
    if edit != 'create':
        assert inbox.setup(setup) is None
    for box in (inbox, SmsInbox(inbox.path)):
        if edit != 'create':
            assert box.source_for(original) is None
        if edit == 'remove':
            assert not box.sources
        else:
            assert box.source_for(current) is not None


@pytest.mark.skipif(os.name == 'nt', reason='POSIX atomic replacement')
def test_failed_file_sync_preserves_the_active_registration(inbox, monkeypatch, capsys):
    original = inbox.add_source('iphone', 'shortcut')
    setup = inbox.new_setup('iphone', original)

    def fail(fd):
        raise OSError('private write detail')

    with monkeypatch.context() as patch:
        patch.setattr(os, 'fsync', fail)
        with pytest.raises(SmsError, match='not saved'):
            inbox.add_source('iphone', 'shortcut', replace=True)
    assert capsys.readouterr() == ('', '')
    assert inbox.setup(setup) is not None
    assert inbox.source_for(original) is not None
    assert SmsInbox(inbox.path).source_for(original) is not None
    assert list(inbox.path.parent.iterdir()) == [inbox.path]


@pytest.mark.skipif(os.name == 'nt', reason='POSIX atomic replacement')
def test_failed_first_state_save_leaves_no_empty_registry(inbox, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError('publication interrupted')

    with monkeypatch.context() as patch:
        patch.setattr(os, 'replace', fail)
        with pytest.raises(SmsError, match='not saved'):
            inbox.add_source('iphone', 'shortcut')
    assert not inbox.sources and not list(inbox.path.parent.iterdir())
    assert not SmsInbox(inbox.path).sources
    inbox.path.touch(mode=0o600)
    with pytest.raises(ValueError, match='invalid SMS source state'):
        SmsInbox(inbox.path)
    with pytest.raises(SmsError, match='not saved'):
        inbox.add_source('iphone', 'shortcut')
    assert inbox.path.read_bytes() == b''


def test_receipt_and_source_edits_cannot_replace_each_others_writes(inbox, monkeypatch):
    token = inbox.add_source('iphone', 'shortcut')
    editor = SmsInbox(inbox.path)
    writing, resume = threading.Event(), threading.Event()
    write_state = inbox._write_state

    def pause_before_replace(state, **kwargs):
        writing.set()
        assert resume.wait(5)
        write_state(state, **kwargs)

    monkeypatch.setattr(inbox, '_write_state', pause_before_replace)
    thread = threading.Thread(target=inbox.receive, args=(token, '', 'Your test code is 482913'))
    thread.start()
    try:
        assert writing.wait(5)
        # A second writer must not report a successful rotation that the receipt can undo.
        with pytest.raises(SmsError):
            editor.add_source('iphone', 'shortcut', replace=True)
    finally:
        resume.set()
        thread.join(5)
    assert not thread.is_alive() and len(inbox.wait()) == 1
    assert SmsInbox(inbox.path).source_for(token) is not None
    new_token = editor.add_source('iphone', 'shortcut', replace=True)
    saved = SmsInbox(inbox.path)
    assert saved.source_for(token) is None and saved.source_for(new_token) is not None


def test_source_edit_preserves_another_writers_newer_receipt_and_registration(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    stale = inbox.add_source('other', 'webhook')
    editor = SmsInbox(inbox.path)
    inbox.receive(token, '', '')
    rotated = inbox.add_source('other', 'webhook', replace=True)
    added = editor.add_source('new', 'twilio')
    saved = SmsInbox(inbox.path)
    assert saved.source_for(token).last_received == inbox.source_for(token).last_received
    assert saved.source_for(stale) is None and saved.source_for(rotated) is not None
    assert saved.source_for(added) is not None
    with pytest.raises(SmsError):
        editor.remove_source('other')
    assert SmsInbox(inbox.path).source_for(rotated) is not None


def test_configuration_change_can_finish_while_a_receipt_still_reaches_the_inbox(inbox, monkeypatch):
    token = inbox.add_source('iphone', 'shortcut')
    editor = SmsInbox(inbox.path)
    write_state = editor._write_state

    def deliver_during_edit(state, **kwargs):
        before = inbox.path.read_bytes()
        assert inbox.receive(token, '', 'Your test code is 482913') == 'kept'
        assert inbox.path.read_bytes() == before
        write_state(state, **kwargs)

    monkeypatch.setattr(editor, '_write_state', deliver_during_edit)
    assert editor.remove_source('iphone')
    assert SmsInbox(inbox.path).source_for(token) is None and len(inbox.wait()) == 1


def test_a_receipt_timestamp_write_failure_does_not_lose_a_code(inbox, monkeypatch, caplog, capsys):
    token = inbox.add_source('iphone', 'shortcut')
    saved = inbox.path.read_bytes()
    calls = []
    inbox.on_text = lambda *args: calls.append(args)

    def fail(state, **kwargs):
        calls.append('write')
        raise OSError('private write detail')

    monkeypatch.setattr(inbox, '_write_state', fail)
    assert inbox.receive(token, 'Example', 'Your test code is 482913') == 'kept'
    assert inbox.path.read_bytes() == saved
    assert calls == ['write', ('iphone', inbox.wait()[0]['id'])]
    assert 'private write detail' not in caplog.text + ''.join(capsys.readouterr())


def test_an_unsafe_state_file_is_refused(tmp_path):
    path = tmp_path / 'state' / 'sms-sources.json'
    SmsInbox(path).add_source('iphone', 'shortcut')
    path.chmod(0o644)
    with pytest.raises(ValueError):
        SmsInbox(path)
    path.chmod(0o600)
    path.write_text('{"version": 1, "sources": [{"name": "x"}]}')
    with pytest.raises(ValueError):
        SmsInbox(path)


def test_replace_rotates_the_token_and_remove_stops_it(inbox):
    old = inbox.add_source('twilio-us', 'twilio')
    new = inbox.add_source('twilio-us', 'twilio', replace=True)
    assert inbox.receive(old, '+15550100', 'code 123456') == 'unknown'
    assert inbox.receive(new, '+15550100', 'code 123456') == 'kept'
    assert inbox.remove_source('twilio-us') is True
    assert inbox.receive(new, '+15550100', 'code 123456') == 'unknown'
    assert inbox.wait() == []
    assert inbox.remove_source('twilio-us') is False


def test_messages_hold_no_code_in_metadata_and_are_used_once(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    assert inbox.receive(token, 'Google', 'Hello there') == 'dropped'
    assert inbox.receive(token, 'Google', 'G-482913 is your Google verification code.') == 'kept'
    [row] = inbox.wait()
    assert set(row) == {'id', 'source', 'sender', 'preview', 'code_length', 'received_at', 'age_seconds'}
    assert '482913' not in json.dumps(row)
    assert row['code_length'] == 6 and row['source'] == 'iphone' and row['sender'] == 'Google'
    assert inbox.list_sources()[0]['last_received'] == row['received_at']
    message = inbox.take(row['id'])
    assert message.code == '482913'
    with pytest.raises(SmsError):
        inbox.take(row['id'])
    inbox.restore(message)
    assert inbox.take(row['id']).code == '482913'


def test_messages_expire_and_since_and_source_filter(inbox):
    phone = inbox.add_source('iphone', 'shortcut')
    virtual = inbox.add_source('twilio-us', 'twilio')
    inbox.receive(phone, 'A', 'code 111111')
    inbox.test_clock.now += 30
    inbox.receive(virtual, 'B', 'code 222222')
    assert [m['source'] for m in inbox.wait()] == ['twilio-us', 'iphone']
    assert [m['source'] for m in inbox.wait(source='iphone')] == ['iphone']
    assert [m['source'] for m in inbox.wait(since=1_800_000_000 + 1010)] == ['twilio-us']
    with pytest.raises(SmsError):
        inbox.wait(source='missing')
    inbox.test_clock.now += sms.MESSAGE_TTL
    assert inbox.wait() == []


def test_rate_limit_per_source(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    key = inbox.new_test_page('iphone')
    results = [inbox.receive(token, 'x', 'code 123456') for _ in range(sms.RATE_LIMIT + 1)]
    assert results[-1] == 'limited' and results.count('kept') == sms.RATE_LIMIT
    assert inbox.setup_status(key) == dict(count=sms.RATE_LIMIT + 1, result='limited', words=[])
    assert inbox.list_sources()[0]['last_result'] == 'code'
    inbox.test_clock.now += 61
    assert inbox.receive(token, 'x', 'code 123456') == 'kept'
    assert inbox.setup_status(key)['result'] == 'code'
    assert len(inbox.messages) <= sms.MAX_MESSAGES


def test_wait_returns_when_a_text_arrives():
    box = SmsInbox(None)
    box.sources['iphone'] = sms.Source('iphone', 'shortcut', sms._hash('t' * 43), 'now')
    threading.Timer(0.2, lambda: box.receive('t' * 43, 'x', 'code 654321')).start()
    started = time.monotonic()
    rows = box.wait(timeout=10)
    assert len(rows) == 1 and time.monotonic() - started < 5
    assert box.wait(timeout=1, ready=lambda: False) == rows  # an existing text needs no wait


def test_setup_pages_expire_and_die_with_their_source(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    source = inbox.source_for(token)
    key = inbox.new_setup('iphone', token)
    assert inbox.setup(key).token == token
    inbox.add_source('iphone', 'shortcut', replace=True)
    assert inbox.setup(key) is None
    token = inbox.add_source('iphone', 'shortcut', replace=True)
    key = inbox.new_setup('iphone', token)
    inbox.rejected_request(source)
    assert inbox.setup_status(key) == dict(count=0, result=None, words=[])
    inbox.test_clock.now += sms.SETUP_TTL
    assert inbox.setup(key) is None


# Broker actions ------------------------------------------------------------


def unlocked_broker(tmp_path):
    broker = Broker(Vault([Entry()]), RecordingTyper(), sms_sources_path=tmp_path / 'state' / 'sms.json')
    broker.unlock_link = SimpleNamespace(origin=ORIGIN, blocked=False)
    return broker


def call(broker, action, **fields):
    return broker.dispatch(dict(action=action, sms_protocol=1, **fields))


def x11_target(broker):
    return broker.dispatch(dict(action='pin-target', pid=os.getpid(), window=7, target_protocol=1))['target']


def test_locked_broker_refuses_sms_actions_but_reports_the_protocol(tmp_path):
    broker = Broker(None, RecordingTyper(), sms_sources_path=tmp_path / 'sms.json')
    assert broker.dispatch(dict(action='ping'))['sms_protocol'] == 1
    assert call(broker, 'sms-sources')['error'] == 'vault locked'
    assert call(broker, 'sms-wait', source='iphone', since=0, diagnostics=True)['error'] == 'vault locked'


def test_wait_diagnoses_only_the_requested_shortcut_and_time_window(tmp_path):
    broker = unlocked_broker(tmp_path)
    assert broker.dispatch(dict(action='ping'))['sms_wait_diagnostics'] is True
    inbox = broker.sms
    token = inbox.add_source('iphone', 'shortcut')
    other = inbox.add_source('other', 'twilio')
    clock = Clock()
    inbox.wall_clock = clock

    def wait(**opts):
        fields = dict(source='iphone', since=clock.now, diagnostics=True)
        return call(broker, 'sms-wait', **{**fields, **opts})

    plain = dict(ok=True, messages=[])
    assert wait() == dict(plain, last_request='none-observed')
    inbox.receive(token, '', ' ')
    assert wait() == dict(plain, last_request='empty')
    # The request and the new wait can be in the same UTC second.
    clock.now += .1
    inbox.receive(other, '', 'Your test code is 482913')
    assert wait() == dict(plain, last_request='none-observed')
    assert wait(since=clock.now - .1) == dict(plain, last_request='empty')
    assert call(broker, 'sms-wait', source='iphone', since=0) == plain
    assert wait(source='other', since=clock.now + 1) == plain
    for bad in (dict(source=None), dict(since=None), dict(since=float('nan')), dict(since=float('inf')),
                dict(diagnostics=1), dict(diagnostics='true')):
        assert wait(**bad)['ok'] is False
    inbox.receive(token, '', 'Your test code is 482913')
    hit = wait()
    assert set(hit) == {'ok', 'messages'} and len(hit['messages']) == 1
    inbox.take(hit['messages'][0]['id'])
    assert wait() == dict(plain, last_request='code')


def test_add_source_returns_a_private_setup_link_only(tmp_path):
    broker = unlocked_broker(tmp_path)
    receipt = call(broker, 'sms-add-source', name='iphone', kind='shortcut')
    assert set(receipt) == {'ok', 'name', 'kind', 'private_url'}
    url = urlsplit(receipt['private_url'])
    assert receipt['private_url'].startswith(ORIGIN + '/sms/setup?token=')
    setup = broker.sms.setup(url.query.split('=', 1)[1])
    assert setup.token not in json.dumps(receipt)
    assert call(broker, 'sms-sources') == dict(ok=True, sources=broker.sms.list_sources())
    assert call(broker, 'sms-add-source', name='iphone', kind='shortcut')['ok'] is False
    assert call(broker, 'sms-remove-source', name='iphone') == dict(ok=True, removed=True)
    assert broker.dispatch(dict(action='sms-sources'))['error'] == 'SMS protocol 1 required'


def test_fill_sms_code_types_the_code_once_through_a_pinned_x11_window(tmp_path):
    broker = unlocked_broker(tmp_path)
    token = broker.sms.add_source('iphone', 'shortcut')
    broker.sms.receive(token, 'Google', 'G-482913 is your Google verification code.')
    [row] = call(broker, 'sms-wait')['messages']
    # X11 delivery needs an independently verified challenge URL; the code stays.
    refused = call(broker, 'fill-sms-code', message=row['id'], target=x11_target(broker), target_protocol=1)
    assert refused['ok'] is False and broker.typer.events == []
    receipt = call(broker, 'fill-sms-code', message=row['id'], target=x11_target(broker), target_protocol=1,
                   target_url='https://accounts.google.com/signin/challenge')
    assert receipt == dict(ok=True, filled='one-time-code', target_delivery='x11-send-event-v1')
    assert broker.typer.events == [('type', '482913')]
    assert '482913' not in json.dumps(receipt)
    again = call(broker, 'fill-sms-code', message=row['id'], target=x11_target(broker), target_protocol=1,
                 target_url='https://accounts.google.com/')
    assert again == dict(ok=False, error='unknown or expired SMS message')
    assert broker.typer.events == [('type', '482913')]


def test_a_spent_or_unknown_target_keeps_the_message(tmp_path):
    broker = unlocked_broker(tmp_path)
    token = broker.sms.add_source('iphone', 'shortcut')
    broker.sms.receive(token, 'x', 'code 123456')
    [row] = call(broker, 'sms-wait')['messages']
    assert call(broker, 'fill-sms-code', message=row['id'], target='0' * 64, target_protocol=1)['ok'] is False
    assert [m['id'] for m in call(broker, 'sms-wait')['messages']] == [row['id']]
    expired = call(broker, 'fill-sms-code', message=row['id'], target=x11_target(broker), target_protocol=1,
                   target_url='https://example.com/', start_deadline=time.monotonic() - 1)
    assert expired['ok'] is False and broker.typer.events == []
    assert [m['id'] for m in call(broker, 'sms-wait')['messages']] == [row['id']]


def test_add_source_with_a_target_needs_a_webhook_url_dom_pin(tmp_path):
    broker = unlocked_broker(tmp_path)
    receipt = call(broker, 'sms-add-source', name='twilio-us', kind='twilio', target=x11_target(broker),
                   target_protocol=1)
    assert receipt['ok'] is False and broker.typer.events == []
    assert broker.sms.list_sources() == []


# HTTPS intake --------------------------------------------------------------


def https(port, cafile, method, path, *, host, body=b'', content_type=None, origin=None, user_agent=None, length=None):
    client = HTTPSConnection('127.0.0.1', port, context=ssl.create_default_context(cafile=str(cafile)), timeout=30)
    try:
        client.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        client.putheader('Host', host)
        if origin is not None:
            client.putheader('Origin', origin)
        if content_type is not None:
            client.putheader('Content-Type', content_type)
        if user_agent is not None:
            client.putheader('User-Agent', user_agent)
        client.putheader('Content-Length', str(len(body) if length is None else length))
        client.endheaders(body)
        response = client.getresponse()
        return response.status, response.headers, response.read()
    finally:
        client.close()


@pytest.fixture
def served(certificates, tmp_path):  # noqa: F811
    from akdbx.local_https import start_local_unlock_server
    cert, key = certificates
    key.chmod(0o600)
    import socket
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    broker = Broker(Vault([Entry()]), RecordingTyper(), sms_sources_path=tmp_path / 'state' / 'sms.json')
    server, _url = start_local_unlock_server(broker, tmp_path / 'vault.kdbx', None, 'https://node.tailnet.ts.net',
                                             cert, key, local_port=port)
    try:
        yield SimpleNamespace(broker=broker, port=port, cert=cert, host='node.tailnet.ts.net')
    finally:
        server.shutdown()
        server.server_close()
        broker.unlock_notifications.close()


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_https_intake_from_a_shortcut_and_twilio(served):
    broker = served.broker
    shortcut = broker.sms.add_source('iphone', 'shortcut')
    twilio = broker.sms.add_source('twilio-us', 'twilio')
    status, headers, body = https(served.port, served.cert, 'POST', '/sms/in/' + shortcut, host=served.host,
                                  body=json.dumps({'text': 'G-482913 is your Google verification code.',
                                                   'from': 'Google'}).encode(), content_type='application/json')
    assert (status, body) == (200, b'{"ok":true}')
    form = urlencode({'Body': 'Your Twilio verification code is: 771204', 'From': '+15550100',
                      'To': '+15550199', 'MessageSid': 'SM' + '0' * 32}).encode()
    status, headers, body = https(served.port, served.cert, 'POST', '/sms/in/' + twilio, host=served.host,
                                  body=form, content_type='application/x-www-form-urlencoded')
    assert status == 200 and headers['Content-Type'] == 'text/xml' and b'<Response>' in body
    codes = sorted(m.code for m in broker.sms.messages)
    assert codes == ['482913', '771204']
    # A text without a code gets the same answer and is not kept.
    status, _, body = https(served.port, served.cert, 'POST', '/sms/in/' + shortcut, host=served.host,
                            body=b'{"text": "Lunch?", "from": "Sam"}', content_type='application/json')
    assert (status, body) == (200, b'{"ok":true}') and len(broker.sms.messages) == 2


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_https_intake_refuses_wrong_token_host_origin_method_and_body(served):
    token = served.broker.sms.add_source('iphone', 'shortcut')
    good = json.dumps({'text': 'code 123456'}).encode()
    for method, path, extra in (
            ('POST', '/sms/in/' + 'A' * 43, {}),
            ('POST', '/sms/in/' + token, dict(host='attacker.test')),
            ('POST', '/sms/in/' + token, dict(origin='https://attacker.test')),
            ('GET', '/sms/in/' + token, dict(body=b'')),
            ('POST', '/sms/in/' + token, dict(content_type='text/plain')),
            ('POST', '/sms/in/' + token, dict(body=b'{"from": "x"}')),
            # Declared only: the intake refuses on the length without reading a body. A sent 64 KiB
            # body raced that refusal and its close (SSLEOFError on the macOS runner).
            ('POST', '/sms/in/' + token, dict(body=b'', length=64 * 1024))):
        options = dict(host=served.host, body=good, content_type='application/json')
        options.update(extra)
        status, _, body = https(served.port, served.cert, method, path, **options)
        assert status in {400, 404}, (method, extra)
    assert served.broker.sms.messages == []


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_shortcut_text_aliases_and_form_intake_still_accept_a_single_string(served):
    inbox = served.broker.sms
    token = inbox.add_source('iphone', 'shortcut')
    key = inbox.new_test_page('iphone')
    content = 'Your test code is 482913'
    bodies = [(json.dumps({name: content}).encode(), 'application/json; charset=utf-8')
              for name in ('text', 'body', 'Body', 'message', 'content')]
    bodies.append((urlencode({'Body': content}).encode(), 'application/x-www-form-urlencoded'))
    for count, (body, kind) in enumerate(bodies, 1):
        status, _, response = https(served.port, served.cert, 'POST', sms.ROUTE_IN + token, host=served.host,
                                    body=body, content_type=kind)
        assert status == 200 and response == b'{"ok":true}'
        assert inbox.setup_status(key) == dict(count=count, result='code', words=['code'])
    assert len(inbox.wait()) == len(bodies)


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS and local socket fixtures')
def test_cli_wait_for_a_new_request_excludes_an_earlier_blank_run(served, tmp_path, capsys):
    from akdbx import cli
    from test_broker import running_broker

    token = served.broker.sms.add_source('iphone', 'shortcut')
    path = tmp_path / 'private' / 'sms.sock'
    clock = Clock()
    served.broker.sms.wall_clock = clock

    def post(body):
        return https(served.port, served.cert, 'POST', sms.ROUTE_IN + token, host=served.host,
                     body=body, content_type='application/json')[0]

    def query(*args):
        assert cli.main(['--socket', str(path), *args]) == 0
        output = capsys.readouterr()
        assert not output.err and token not in output.out and '482913' not in output.out
        return json.loads(output.out)

    with running_broker(path, served.broker):
        assert query('status')['sms_wait_diagnostics'] is True
        assert post(b'{"text":""}') == 200
        clock.now += .25
        args = ['sms-wait', '--source', 'iphone', '--since', str(clock.now)]
        assert query(*args) == dict(ok=True, messages=[], last_request='none-observed')
        assert post(b'{}') == 400
        assert query(*args) == dict(ok=True, messages=[], last_request='missing-text')
        assert post(b'{"text":"Your test code is 482913"}') == 200
        receipt = query(*args)
        assert set(receipt) == {'ok', 'messages'} and len(receipt['messages']) == 1


@pytest.mark.parametrize('expired', [False, True])
def test_interrupted_shortcut_post_is_diagnosed_without_accepting_a_text(inbox, expired):
    from email.message import Message
    from io import BytesIO
    from akdbx.sms_web import _inbound

    token = inbox.add_source('iphone', 'shortcut')
    key = inbox.new_test_page('iphone')
    before = inbox.path.read_bytes()
    seen = []
    inbox.on_any_text = lambda *args: seen.append(args)
    headers = Message()
    headers['Content-Length'] = '2'
    headers['Content-Type'] = 'application/json'
    handler = SimpleNamespace(command='POST', headers=headers, _identity_ok=lambda: True,
                              rfile=BytesIO(b'{}' if expired else b'{'), _expired=lambda: expired)
    _inbound(handler, SimpleNamespace(broker=SimpleNamespace(sms=inbox)), token)
    assert inbox.setup_status(key) == dict(count=1, result='invalid-request', words=[])
    assert inbox.path.read_bytes() == before and not seen
    assert inbox.source_for(token).last_received is None and inbox.wait() == []


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_shortcut_diagnostics_distinguish_rejected_requests_from_texts(served, caplog, capsys):
    broker = served.broker
    inbox = broker.sms
    token = inbox.add_source('iphone', 'shortcut')
    other = inbox.add_source('other', 'shortcut')
    key = inbox.new_test_page('iphone')
    seen = []
    inbox.on_any_text = lambda *args: seen.append(args)
    inbox.on_text = lambda *args: pytest.fail('no code was sent')

    def post(body, *, source=token, host=served.host, origin=None, kind='application/json', length=None):
        status, headers, response = https(served.port, served.cert, 'POST', sms.ROUTE_IN + source, host=host,
                                           body=body, content_type=kind, origin=origin, length=length)
        assert headers['Cache-Control'] == 'no-store'
        assert response == (b'{"ok":true}' if status == 200 else b'{"ok":false}')
        return status

    def check(count, result):
        assert inbox.setup_status(key) == dict(count=count, result=result, words=[])
        receipt = call(broker, 'sms-wait', source='iphone', since=0, diagnostics=True)
        assert receipt == dict(ok=True, messages=[], last_request=result or 'none-observed')

    private = b'{"from":"PrivateSender","text":{"content":"private 482913"}}'
    assert post(private, source='X' * 43) == 404
    assert post(private, host='attacker.test') == 404
    assert post(private, origin='https://' + served.host) == 404
    assert post(private, source=other) == 400
    assert inbox.setup_status(key) == dict(count=0, result=None, words=[])
    before = inbox.list_sources()
    for count, (body, options, result) in enumerate((
            (b'{}', {}, 'missing-text'), (b'{"text":null}', {}, 'missing-text'),
            (private, {}, 'missing-text'), (b'{"text":["a","b"]}', {}, 'missing-text'),
            (b'{"text":123456}', {}, 'missing-text'), (b'{', {}, 'invalid-request'),
            (b'[]', {}, 'invalid-request'), (b'\xff', {}, 'invalid-request'),
            (b'', {}, 'invalid-request'), (b'', dict(length=65536), 'invalid-request'),
            (b'private', dict(kind='text/plain'), 'invalid-request')), 1):
        assert post(body, **options) == 400
        check(count, result)
    assert inbox.list_sources() == before and seen == []
    assert post(b'{"text":"  "}') == 200
    check(count + 1, 'empty')
    assert post(json.dumps(dict(text='code ' + 'x' * sms.MAX_TEXT)).encode()) == 200
    check(count + 2, 'too-long')
    assert seen == [('iphone', None, 'empty')] * 2
    accepted = inbox.list_sources()
    assert post(private) == 400
    check(count + 3, 'missing-text')
    assert inbox.list_sources() == accepted and len(seen) == 2
    assert inbox.wait() == []
    output = caplog.text + ''.join(capsys.readouterr()) + inbox.path.read_text()
    assert not any(s in output for s in (token, other, key, 'PrivateSender', 'private 482913', sms.ROUTE_IN))


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_setup_page_shows_the_webhook_url_for_its_source_only(served):
    broker = served.broker
    broker.unlock_link.origin  # the page's own origin
    receipt = broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='iphone', kind='shortcut'))
    path = urlsplit(receipt['private_url'])
    status, headers, body = https(served.port, served.cert, 'GET', path.path + '?' + path.query, host=served.host)
    assert status == 200 and headers['Cache-Control'] == 'no-store'
    setup = broker.sms.setup(path.query.split('=', 1)[1])
    assert ('https://node.tailnet.ts.net/sms/in/' + setup.token).encode() in body
    assert b'Get Contents of URL' in body
    # Tapping the box copies the URL: the portal script copies data-copy and covers the box with a copied message.
    assert ('data-copy="https://node.tailnet.ts.net/sms/in/' + setup.token + '"').encode() in body
    assert b'<span class="copy-label" aria-live="polite">Webhook URL. Tap to copy.</span>' in body
    assert b'<span class="copy-done" aria-hidden="true">' in body and b'pathLength="1"' in body
    assert b'Link copied to clipboard' in body and b'navigator.clipboard.writeText' in body
    status, _, body = https(served.port, served.cert, 'GET', '/sms/setup?token=' + 'B' * 43, host=served.host)
    assert status == 404 and setup.token.encode() not in body


# CLI receipts --------------------------------------------------------------


def run_cli(argv, responses, capsys):
    from akdbx.cli import parser
    args = parser().parse_args(argv)
    sent = []

    def request(payload):
        sent.append(payload)
        return responses.pop(0)
    code = sms_cli.run(args, request)
    return code, sent, capsys.readouterr()


PING = dict(ok=True, sms_protocol=1, locked=False, code_browser_configured=True)


def test_cli_requests_scoped_diagnostics_only_from_a_capable_broker(capsys):
    caps = dict(PING, sms_wait_diagnostics=True)
    plain = dict(ok=True, messages=[])
    argv = ['sms-wait', '--source', 'iphone', '--since', '100']
    for flag, value in (('--since', '100'), ('--recent', '60')):
        receipt = dict(plain, last_request='none-observed')
        code, sent, out = run_cli([*argv[:3], flag, value], [caps, receipt], capsys)
        assert code == 0 and sent[1]['diagnostics'] is True and json.loads(out.out) == receipt
    for cmd, ping in ((argv, PING), (argv[:3], caps), (['sms-wait', '--since', '100'], caps)):
        code, sent, out = run_cli(cmd, [ping, plain], capsys)
        assert code == 0 and json.loads(out.out) == plain and 'diagnostics' not in sent[1]
        code, _, _ = run_cli(cmd, [ping, dict(plain, last_request='empty')], capsys)
        assert code == 2
    for bad in (dict(plain, last_request='private 482913'), dict(plain, last_request=['code']),
                dict(plain, last_request='empty', body='private 482913')):
        code, _, out = run_cli(argv, [caps, bad], capsys)
        assert code == 2 and 'private' not in out.out + out.err and '482913' not in out.out + out.err


def test_cli_prints_metadata_and_refuses_receipts_with_codes(capsys):
    row = dict(id='a' * 32, source='iphone', sender='Google', preview='G-•••• is your code',
               code_length=6, received_at='2026-11-23T10:00:00Z', age_seconds=3)
    code, sent, out = run_cli(['sms-wait', '--recent', '60', '--timeout', '30'], [PING, dict(ok=True, messages=[row])],
                              capsys)
    assert code == 0 and json.loads(out.out)['messages'] == [row]
    assert sent[1]['timeout'] == 30 and abs(sent[1]['since'] - (time.time() - 60)) < 5
    leaked = dict(row, preview='G-482913 is your code')
    code, _, out = run_cli(['sms-wait'], [PING, dict(ok=True, messages=[leaked])], capsys)
    assert code == 2 and '482913' not in out.out + out.err
    code, _, out = run_cli(['fill-sms-code', 'a' * 32, '--target', 'b' * 64],
                           [PING, dict(ok=True, filled='one-time-code', code='482913')], capsys)
    assert code == 2 and '482913' not in out.out + out.err


EXTENSION_PING = dict(PING, extension_protocol=1, extension_delivery='extension-dom-v1', extension_code_protocol=1,
                      extension_code_min_version='0.13.0', default_fill_route='cdp',
                      extension_browsers=[dict(browser='chrome', paired=True, version='0.13.0.7',
                                               version_status='current')])
CODE_TOP = 'https://login.example.test/u/mfa'
CODE_PIN = ['pin-code-target', '--page-id', '0a1b2c3d.5', '--frame-id', 'DOC', '--top-url', CODE_TOP,
            '--frame-url', CODE_TOP, '--selector', '#otp']


def browsers(paired=True, version='0.13.0.7'):
    return [dict(browser='chrome', paired=paired, version=version, version_status='current')]


def test_cli_pins_a_code_through_the_extension_only_when_broker_and_extension_can(capsys, monkeypatch):
    monkeypatch.delenv('AGENT_DESKTOP_SLOT', raising=False)
    receipt = dict(ok=True, field='one-time-code', target='c' * 64, expires_in=30, code_delivery='extension-dom-v1')
    code, sent, out = run_cli(CODE_PIN + ['--route', 'extension'], [EXTENSION_PING, receipt], capsys)
    assert code == 0 and sent[1]['route'] == 'extension' and json.loads(out.out) == receipt
    # One current paired browser is enough; the broker picks the page's browser.
    two = dict(EXTENSION_PING, extension_browsers=[dict(browsers()[0], version_status='mismatch'), browsers()[0]])
    code, sent, _ = run_cli(CODE_PIN + ['--route', 'extension'], [two, receipt], capsys)
    assert code == 0 and len(sent) == 2
    # The broker's default route needs no option; the broker applies it.
    code, sent, _ = run_cli(CODE_PIN, [dict(EXTENSION_PING, default_fill_route='extension'), receipt], capsys)
    assert code == 0 and 'route' not in sent[1]
    # A receipt of the other route is withheld.
    code, _, out = run_cli(CODE_PIN + ['--route', 'extension'],
                           [EXTENSION_PING, dict(receipt, code_delivery='cdp-code-element-v1')], capsys)
    assert code == 2 and 'c' * 64 not in out.out + out.err
    # Refused before anything is sent: an old broker, an old or unpaired extension, or a browser slot.
    for caps, argv, error in (
            (dict(PING, extension_protocol=1, extension_delivery='extension-dom-v1'), [],
             'broker lacks extension code protocol 1'),
            (dict(EXTENSION_PING, extension_browsers=browsers(version='0.12.0.3')), [],
             'no paired akdbx fill extension 0.13.0 or newer'),
            (dict(EXTENSION_PING, extension_browsers=browsers(paired=False)), [],
             'no paired akdbx fill extension 0.13.0 or newer'),
            (dict(EXTENSION_PING, extension_browsers=[]), [], 'no paired akdbx fill extension 0.13.0 or newer'),
            (dict(EXTENSION_PING, extension_browsers=[dict(browsers()[0], version_status='mismatch')]), [],
             'runs a stale build or another build than this broker'),
            (dict(EXTENSION_PING, extension_browsers=[dict(browsers()[0], version_status='stale')]), [],
             'runs a stale build or another build than this broker'),
            (EXTENSION_PING, ['--browser-slot', 'slot2'], 'browser slot applies only to the cdp route')):
        code, sent, out = run_cli(CODE_PIN + ['--route', 'extension'] + argv, [caps], capsys)
        assert code == 1 and len(sent) == 1 and error in json.loads(out.out)['error'], (caps, out.out)
    # A broker without extension code pins takes them over CDP, even with an extension default route.
    cdp = dict(receipt, code_delivery='cdp-code-element-v1')
    code, sent, _ = run_cli(CODE_PIN, [dict(PING, default_fill_route='extension'), cdp], capsys)
    assert code == 0 and 'route' not in sent[1]
    code, sent, _ = run_cli(CODE_PIN + ['--route', 'cdp'], [EXTENSION_PING, cdp], capsys)
    assert code == 0 and sent[1]['route'] == 'cdp'
    # macOS: no CDP profile for codes, but the extension route still pins.
    mac = dict(EXTENSION_PING, code_browser_configured=False, default_fill_route='extension')
    code, _, out = run_cli(CODE_PIN + ['--route', 'cdp'], [mac], capsys)
    assert code == 1 and 'no browser profile for code fills' in out.out
    code, _, _ = run_cli(CODE_PIN, [mac, receipt], capsys)
    assert code == 0


def test_cli_accepts_an_extension_code_fill_receipt_without_a_code(capsys):
    receipt = dict(ok=True, filled='one-time-code', code_delivery='extension-dom-v1')
    code, sent, out = run_cli(['fill-sms-code', 'a' * 32, '--target', 'b' * 64], [PING, receipt], capsys)
    assert code == 0 and json.loads(out.out) == receipt and 'route' not in sent[1]
    hook = dict(ok=True, name='twilio-us', kind='twilio', filled='webhook-url', code_delivery='extension-dom-v1')
    code, _, out = run_cli(['sms-add-source', 'twilio-us', '--kind', 'twilio', '--target', 'b' * 64], [PING, hook],
                           capsys)
    assert code == 0 and json.loads(out.out) == hook


def test_x11_fill_reads_the_challenge_url_from_a_private_file(tmp_path, capsys):
    from akdbx import page_url
    from akdbx.cli import parser
    from akdbx.target import failure as x11_failure
    url = 'https://login.example.test/u/mfa?state=SyntheticStateToken'
    path = tmp_path / 'url'
    path.write_text(url + '\n')
    path.chmod(0o600)
    argv = ['fill-sms-code', 'a' * 32, '--target', 'b' * 64, '--target-url-file', str(path)]
    args = parser().parse_args(argv)
    assert page_url.resolve(args) is None and args.target_url == url
    sent = []
    for receipt, status in ((x11_failure(False), 1), (x11_failure(True), 1)):
        responses = [PING, receipt]

        def request(payload):
            sent.append(payload)
            return responses.pop(0)
        assert sms_cli.run(args, request) == status
        assert json.loads(capsys.readouterr().out) == receipt  # shown, not withheld
    assert sent[1]['target_url'] == url


def test_cli_refuses_an_old_broker_before_sending(capsys):
    code, sent, out = run_cli(['sms-sources'], [dict(ok=True)], capsys)
    assert code == 1 and len(sent) == 1 and 'SMS protocol 1' in out.out


SAFARI_26 = ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) '
             'Version/26.1 Mobile/15E148 Safari/604.1')
SAFARI_27 = SAFARI_26.replace('18_6', '18_7').replace('Version/26.1', 'Version/27.0')
SAFARI_17 = SAFARI_26.replace('18_6', '17_5').replace('Version/26.1', 'Version/17.5')
CHROME_16 = ('Mozilla/5.0 (iPhone; CPU iPhone OS 16_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) '
             'CriOS/120.0.6099.119 Mobile/15E148 Safari/604.1')
DESKTOP = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'


@pytest.mark.parametrize('agent, major, group', [
    (SAFARI_27, 27, 'ios27'), (SAFARI_26, 26, 'ios17'), (SAFARI_17, 17, 'ios17'),
    (CHROME_16, 16, 'ios16'), (DESKTOP, None, 'ios27'), ('', None, 'ios27')])
def test_ios_version_detection_reads_safari_version_not_the_frozen_os_token(agent, major, group):
    from akdbx.sms_web import ios_major, shortcut_group
    assert ios_major(agent) == major and shortcut_group(major) == group


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
@pytest.mark.parametrize('agent, group', [(SAFARI_26, 'ios17'), (SAFARI_27, 'ios27'), (CHROME_16, 'ios16')])
def test_setup_page_opens_the_steps_for_the_detected_ios_version(served, agent, group):
    receipt = served.broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='iphone', kind='shortcut'))
    path = urlsplit(receipt['private_url'])
    status, _, body = https(served.port, served.cert, 'GET', path.path + '?' + path.query, host=served.host,
                            user_agent=agent)
    assert status == 200
    shown = re.findall(rb'<ol class="setup-steps" data-variant="(\w+)" data-variant-group="ios-steps">', body)
    hidden = re.findall(rb'<ol class="setup-steps" data-variant="(\w+)" data-variant-group="ios-steps" hidden>', body)
    assert shown == [group.encode()] and len(hidden) == 2
    assert f'<option data-show="{group}" selected>'.encode() in body and body.count(b' selected>') == 1
    assert b'data-variant-select="ios-steps"' in body
    # One step at a time: the portal script runs the wizard; without it every step shows.
    assert body.count(b'<div class="wizard" data-wizard>') == 1 and b'<div class="wizard-nav" hidden>' in body
    assert b'data-wizard-next' in body and b'function showStep(wizard, index)' in body


@pytest.mark.parametrize('text, result', [
    ('Your test code is 482913', 'code'), ('', 'empty'), ('See you at 1930 tomorrow', 'no-code-word'),
    ('Your code is ready', 'no-code'), ('Code 482913 or code 771122', 'several-codes')])
def test_each_text_records_why_it_was_kept_or_dropped_without_content(inbox, text, result):
    from akdbx.sms import extract
    assert extract(text)[1] == result
    token = inbox.add_source('iphone', 'shortcut')
    inbox.receive(token, 'Me', text)
    row = inbox.list_sources()[0]
    assert row['last_result'] == result and not any('482913' in str(v) for v in row.values())


def test_setup_status_wakes_on_the_next_text_and_reports_no_content(inbox):
    token = inbox.add_source('iphone', 'shortcut')
    key = inbox.new_setup('iphone', token)
    assert inbox.setup_status('B' * 43) is None
    start = inbox.setup_status(key)
    assert start == dict(count=0, result=None, words=[])
    assert inbox.setup_status(key, 0, timeout=0) == dict(count=0, result=None, words=[])  # nothing new yet
    inbox.receive(token, 'Me', 'hello')
    assert inbox.setup_status(key, 0) == dict(count=1, result='no-code-word', words=[])
    inbox.receive(token, 'Me', 'Your test code is 482913')
    assert inbox.setup_status(key, 1) == dict(count=2, result='code', words=['code'])
    inbox.receive(token, 'Me', 'Your OTP is 482913')
    assert inbox.setup_status(key, 2) == dict(count=3, result='code', words=['otp'])


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_setup_page_keeps_fresh_matches_when_later_requests_arrive_during_a_pause(served):
    inbox = served.broker.sms
    token = inbox.add_source('iphone', 'shortcut')
    inbox.receive(token, '', 'Your OTP is 482913')
    key = inbox.new_setup('iphone', token)

    def check(after, word, expected, result):
        path = f'{sms.ROUTE_SETUP_WAIT}?token={key}&after={after}&test={word}'
        status, _, body = https(served.port, served.cert, 'GET', path, host=served.host)
        data = json.loads(body)
        assert status == 200 and data['result'] == result and data['matched'] is expected
        assert set(data) == {'ok', 'count', 'result', 'words', 'matched'}

    # An older code must not count, even if a newly issued page asks for an earlier count.
    inbox.rejected_request(inbox.source_for(token))
    check(0, 'otp', False, 'invalid-request')
    inbox.receive(token, '', 'Your test code is 482913')
    inbox.rejected_request(inbox.source_for(token), missing_text=True)
    check(2, 'code', True, 'missing-text')
    check(2, 'otp', False, 'missing-text')
    check(3, 'code', False, 'missing-text')
    inbox.receive(token, '', 'Your OTP code is 357913')
    inbox.receive(token, '', '')
    check(4, 'any', True, 'empty')
    check(4, 'otp', False, 'empty')
    check(4, 'code', False, 'empty')
    inbox.receive(token, '', 'Your OTP is 357913')
    for _ in range(sms.RATE_LIMIT):
        inbox.receive(token, '', '')
    check(6, 'otp', True, 'limited')
    check(6, 'code', False, 'limited')
    check(7, 'otp', False, 'limited')
    assert inbox.setup_status(key)['result'] == 'limited'


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_setup_page_live_test_route_waits_for_the_test_text(served):
    receipt = served.broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='iphone', kind='shortcut'))
    key = urlsplit(receipt['private_url']).query.split('=', 1)[1]
    page = urlsplit(receipt['private_url'])
    status, _, body = https(served.port, served.cert, 'GET', page.path + '?' + page.query, host=served.host)
    assert status == 200 and f'data-wait="/sms/setup/wait?token={key}" data-count="0"'.encode() in body
    # One live test per Shortcuts automation, in each iOS version's steps: "code", then "OTP".
    assert body.count(b'data-test="Your test code is 482913" data-words="code">') == 3
    assert body.count(b'data-test="Your OTP is 482913" data-words="otp">') == 3
    assert b'class="wizard-done" hidden' in body and b'data-wizard-skip hidden' in body
    setup = served.broker.sms.setup(key)
    threading.Timer(0.3, served.broker.sms.receive, (setup.token, 'Me', 'Your test code is 482913')).start()
    status, _, body = https(served.port, served.cert, 'GET', f'/sms/setup/wait?token={key}&after=0', host=served.host)
    assert status == 200 and json.loads(body) == dict(ok=True, count=1, result='code', words=['code'])
    assert b'482913' not in body
    # Entering a new setup step takes a fresh count, not an earlier result.
    status, _, body = https(served.port, served.cert, 'GET', f'/sms/setup/wait?token={key}&after=now', host=served.host)
    assert status == 200 and json.loads(body) == dict(ok=True, count=1)
    for path in (f'/sms/setup/wait?token={"B" * 43}&after=0', f'/sms/setup/wait?token={key}&after=x'):
        assert https(served.port, served.cert, 'GET', path, host=served.host)[0] == 404


@pytest.mark.skipif(os.name == 'nt', reason='Linux loopback HTTPS fixture')
def test_test_page_waits_for_a_text_without_showing_or_changing_the_webhook_url(served):
    broker = served.broker
    first = broker.dispatch(dict(action='sms-add-source', sms_protocol=1, name='iphone', kind='shortcut'))
    token = broker.sms.setup(urlsplit(first['private_url']).query.split('=', 1)[1]).token
    receipt = broker.dispatch(dict(action='sms-test-page', sms_protocol=1, name='iphone'))
    assert set(receipt) == {'ok', 'name', 'private_url'} and receipt['ok'] is True
    assert sms_cli.valid_receipt(SimpleNamespace(command='sms-test-page', name='iphone'), receipt)
    page = urlsplit(receipt['private_url'])
    status, _, body = https(served.port, served.cert, 'GET', page.path + '?' + page.query, host=served.host)
    assert status == 200 and b'Test SMS forwarding' in body and b'data-wizard-test' in body
    # One test that any forwarded code passes: a source set up before the OTP automation forwards only code,
    # and a real text can hold both words.
    assert body.count(b' data-test=') == 1 and b'data-words=""' in body and b'Your OTP is 482913' in body
    assert b'Run Immediately' in body and b'Confirm Before Run' in body and b'Shortcut Input' in body
    assert b'Play' in body and b'another phone' in body and b'Turned On' in body
    assert token.encode() not in body and b'/sms/in/' not in body and b'class="copy-field"' not in body
    assert broker.sms.source_for(token).name == 'iphone'  # the webhook URL still works
    assert broker.dispatch(dict(action='sms-test-page', sms_protocol=1, name='nope')) == dict(
        ok=False, error='unknown SMS source')


def test_each_shortcuts_automation_has_a_test_text_only_it_forwards():
    # iOS matches one phrase per automation, so a test text must contain its own word and no other.
    from akdbx.sms import extract
    from akdbx.sms_web import SAMPLES, SHORTCUT_GROUPS, STEP_WORDS, WORDS
    assert WORDS == ('code', 'OTP')
    for word, sample in SAMPLES.items():
        assert extract(sample)[1] == 'code'
        assert [w for w in WORDS if w.lower() in sample.lower()] == [word]
    for key, _, steps in SHORTCUT_GROUPS:
        page = ' '.join(steps)
        for word in WORDS:
            assert f'<code>{word}</code> and tap' in page or f'contains <code>{word}</code>' in page, (key, word)
        tests = [i for i, step in enumerate(steps) if step in STEP_WORDS]
        assert len(tests) == len(WORDS)
        for index in tests:
            assert 'turned on' in steps[index - 1] and 'Play' in steps[index - 1]
            assert 'another phone' in steps[index]


def test_one_text_forwarded_by_both_automations_is_kept_once(inbox):
    # A text with both "OTP" and "code" (Santander UK in the real formats) matches both iPhone automations.
    calls = []
    inbox.on_any_text = lambda *args: calls.append(args)
    token = inbox.add_source('iphone', 'shortcut')
    text = ('Santander: Your OTP is 48291354 for a payment of £25.00 to EXAMPLE on card ending 1234. '
            'Never share this code.')
    assert inbox.receive(token, 'Santander', text) == 'kept'
    first = inbox.wait()[0]['id']
    inbox.test_clock.now += 3
    since = 1_800_000_000 + inbox.test_clock.now
    assert inbox.receive(token, '', text) == 'kept'  # the other automation, without the optional sender
    assert [m['id'] for m in inbox.wait()] == [first] and len(calls) == 2 and calls[1][1] == first
    assert [m['id'] for m in inbox.wait(since=since)] == [first]  # it takes the later arrival time
    assert inbox.receive(token, 'Santander', text.replace('48291354', '77112290')) == 'kept'
    assert len(inbox.wait()) == 2  # a new code is a new text
    # A copy that arrives after the code was used does not offer it again.
    inbox.take(first)
    assert inbox.receive(token, 'Santander', text) == 'dropped'
    assert all(m['id'] != first for m in inbox.wait()) and len(inbox.wait()) == 1


def test_a_resent_code_is_a_new_text_unless_both_automations_forwarded_it(inbox):
    # A service can resend the same code; only a text that both iPhone automations match is merged.
    token = inbox.add_source('iphone', 'shortcut')
    text = 'Your Example verification code is 482913'
    assert inbox.receive(token, 'Example', text) == 'kept'
    assert inbox.receive(token, 'Example', text) == 'kept'
    assert len(inbox.wait()) == 2
    twilio = inbox.add_source('twilio-us', 'twilio')
    both = 'Your OTP is 48291354. Never share this code.'
    assert inbox.receive(twilio, 'Example', both) == 'kept' and inbox.receive(twilio, 'Example', both) == 'kept'
    assert len(inbox.wait(source='twilio-us')) == 2


def test_a_merged_copy_keeps_the_sender_the_order_and_no_code_after_its_window(inbox):
    # The optional Sender may be set in only one automation, and another text may arrive between the copies.
    token = inbox.add_source('iphone', 'shortcut')
    text = ('Santander: Your OTP is 48291354 for a payment of £25.00 to EXAMPLE on card ending 1234. '
            'Never share this code.')
    assert inbox.receive(token, '', text) == 'kept'
    inbox.test_clock.now += 1
    assert inbox.receive(token, 'Microsoft', 'Microsoft account security code: 482913') == 'kept'
    inbox.test_clock.now += 1
    assert inbox.receive(token, 'Santander', text) == 'kept'
    rows = inbox.wait()
    assert len(rows) == 2 and rows[0]['sender'] == 'Santander'
    assert inbox.newest('iphone', 0)[1] == rows[0]['id']  # subscriptions pick the same newest text
    assert all('48291354' not in repr(k) + repr(v) for k, v in inbox.copies.items())
    inbox.test_clock.now += 16
    inbox.prune()
    assert inbox.copies == {}
