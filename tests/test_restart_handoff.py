"""Linux: a broker in its own account keeps the open vault and the paired browsers across a unit restart."""
import json
import os
import socket
import sys
import threading
import time
from types import SimpleNamespace

import pytest

if not sys.platform.startswith('linux'):
    pytest.skip('the restart hand-off uses systemd on Linux', allow_module_level=True)

from akdbx import cli, isolate_cli, restart_handoff as handoff, runtime  # noqa: E402
from akdbx.broker import Broker  # noqa: E402
from test_broker import Entry, RecordingTyper, Vault  # noqa: E402

OTHER = os.getuid() + 1000
DIGEST = bytes(range(32))
SNAPSHOT = bytes(32)
FD = 200


class FakeSystemd:
    """The unit's notification socket: records each message and answers barriers."""

    def __init__(self, path):
        self.path = str(path)
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.socket.bind(self.path)
        self.messages, self.stored = [], []
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while True:
            try:
                data, fds, _, _ = socket.recv_fds(self.socket, 4096, 4)
            except OSError:
                return
            text = data.decode()
            self.messages.append(text)
            for fd in fds:
                if text.startswith('FDSTORE=1'):
                    self.stored.append(os.pread(fd, 1 << 22, 0))
                os.close(fd)  # A barrier's pipe closes here.

    def close(self):
        self.socket.close()


@pytest.fixture
def systemd(tmp_path):
    fake = FakeSystemd(tmp_path / 'notify')
    yield fake
    fake.close()


@pytest.fixture
def serving_other(monkeypatch):
    monkeypatch.setattr(runtime, '_client_uid', None)
    runtime.set_client_uid(OTHER)
    yield
    runtime.set_client_uid(None)


def environment(systemd, *, listen=True):
    env = {'NOTIFY_SOCKET': systemd.path, 'FDSTORE': '1'}
    if listen:
        env.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS='1', LISTEN_FDNAMES=handoff.NAME)
    return env


def stored(data):
    fd = os.memfd_create('test', os.MFD_CLOEXEC)
    os.write(fd, data)
    os.dup2(fd, FD)
    os.close(fd)


def open_vault():
    vault = Vault([Entry()])
    vault.password = 'synthetic-password'
    vault.keyfile = None
    vault._akdbx_store = SimpleNamespace(expected=(1, 2, SNAPSHOT), keyfile_digest=None, recovery_required=False)
    return vault


def ready(broker):
    broker.lock_events = {'logind': 'listening'}
    return broker


def unlocked_broker():
    broker = ready(Broker(open_vault(), RecordingTyper(), lock_timeout=600))
    broker.extension.approved.append(DIGEST)
    return broker


def session(**changes):
    broker = unlocked_broker()
    data, _ = handoff.capture(broker, '/vault.kdbx', None, OTHER)
    value = json.loads(bytes(data))
    value.update(changes)
    return bytearray(json.dumps(value).encode())


def restored(data, *, opener=None, locked=False, broker=None, **kwargs):
    broker = broker or ready(Broker(None, RecordingTyper(), lock_timeout=600))
    logs = []
    unlocked = lambda *argv, **_: subprocess_result(LISTING, b'(<true>,)' if locked else b'(<false>,)', argv)
    ok = handoff.restore(broker, data, '/vault.kdbx', None, opener or (lambda *a, **k: open_vault()),
                         client_uid=OTHER, runner=unlocked, sleep=lambda _: None, log=logs.append, **kwargs)
    return ok, broker, logs


# As gdbus prints it: the types of the first tuple only.
LISTING = (b"([('c1', uint32 994, 'repus', '', objectpath '/org/freedesktop/login1/session/c1'), "
           b"('c2', %d, 'u', 'seat0', '/org/freedesktop/login1/session/c2')],)" % OTHER)


def subprocess_result(listing, hint, argv):
    method = argv[0][argv[0].index('--method') + 1]
    return SimpleNamespace(returncode=0, stdout=listing if method.endswith('ListSessions') else hint)


def test_the_new_broker_takes_the_session_and_removes_it_from_the_store(systemd, serving_other):
    stored(b'{"session": 1}')
    env = environment(systemd)
    notifier, data = handoff.take(env, first_fd=FD)
    assert notifier is not None and bytes(data) == b'{"session": 1}'
    # One use: removed from systemd's store, confirmed by a barrier, before anything else.
    assert systemd.messages[:2] == [f'FDSTOREREMOVE=1\nFDNAME={handoff.NAME}', 'BARRIER=1']
    with pytest.raises(OSError):
        os.fstat(FD)
    # No child process inherits the store.
    assert not {'LISTEN_FDS', 'LISTEN_PID', 'LISTEN_FDNAMES', 'NOTIFY_SOCKET', 'FDSTORE'} & set(env)


def test_a_broker_of_the_desktop_users_own_account_takes_nothing_and_drops_the_descriptor(systemd):
    stored(b'{"session": 1}')
    notifier, data = handoff.take(environment(systemd), first_fd=FD)
    assert notifier is None and data is None
    assert systemd.messages[0] == f'FDSTOREREMOVE=1\nFDNAME={handoff.NAME}'


def test_a_unit_without_a_descriptor_store_gives_nothing(systemd, serving_other):
    env = environment(systemd, listen=False)
    del env['FDSTORE']
    assert handoff.take(env) == (None, None)
    assert not handoff.enabled({'NOTIFY_SOCKET': systemd.path, 'FDSTORE': '0'})
    assert handoff.enabled({'NOTIFY_SOCKET': systemd.path, 'FDSTORE': '1'})
    # A systemd before 254 sets no $FDSTORE: the isolate unit's marker names the store.
    assert handoff.enabled({'NOTIFY_SOCKET': systemd.path, handoff.MARKER: '1'})
    assert not handoff.enabled({handoff.MARKER: '1'})


def test_a_pending_hand_off_is_seen_before_it_is_read(systemd, serving_other):
    env = environment(systemd)
    assert handoff.pending(env)
    assert not handoff.pending(dict(env, LISTEN_FDNAMES='other'))
    assert not handoff.pending(dict(env, LISTEN_PID=str(os.getpid() + 1)))


def test_descriptors_named_for_another_process_stay_untouched(systemd, serving_other):
    stored(b'{"session": 1}')
    env = environment(systemd)
    env['LISTEN_PID'] = str(os.getpid() + 1)
    notifier, data = handoff.take(env, first_fd=FD)
    assert data is None and not systemd.messages
    os.close(FD)


def test_capture_locks_and_carries_the_keys_the_pairings_and_the_idle_time_left():
    broker = unlocked_broker()
    data, generation = handoff.capture(broker, '/vault.kdbx', None, OTHER)
    value = json.loads(bytes(data))
    assert broker.vault is None and broker.lock_count == generation == 0
    assert value['password'] == 'synthetic-password' and value['material'] is None
    assert value['approved'] == [DIGEST.hex()] and value['snapshot'] == SNAPSHOT.hex()
    assert 590 < value['remaining'] <= 600 and value['client_uid'] == OTHER


def test_a_locked_broker_gives_nothing():
    broker = unlocked_broker()
    broker.lock()
    assert handoff.capture(broker, '/vault.kdbx', None, OTHER) is None
    assert broker.lock_count == 1


def test_a_lock_after_the_hand_off_takes_it_back(systemd, monkeypatch):
    broker = unlocked_broker()
    notifier = handoff.Notifier(systemd.path)
    data, generation = handoff.capture(broker, '/vault.kdbx', None, OTHER)
    store = notifier.store

    def store_then_lock(value):
        store(value)
        broker.lock()  # an `akdbx lock` or a lock event that comes while the session is in the store
    monkeypatch.setattr(notifier, 'store', store_then_lock)
    assert handoff.give(broker, notifier, data, generation) is False
    assert systemd.messages[0].startswith('FDSTORE=1') and f'FDSTOREREMOVE=1\nFDNAME={handoff.NAME}' in systemd.messages
    assert not any(data)  # wiped


def test_a_lock_between_capture_and_give_takes_it_back(systemd):
    broker = unlocked_broker()
    notifier = handoff.Notifier(systemd.path)
    data, generation = handoff.capture(broker, '/vault.kdbx', None, OTHER)
    broker.lock()
    assert handoff.give(broker, notifier, data, generation) is False
    assert systemd.messages[-2:] == [f'FDSTOREREMOVE=1\nFDNAME={handoff.NAME}', 'BARRIER=1']


def test_an_unconfirmed_store_is_taken_back(systemd, monkeypatch):
    broker = unlocked_broker()
    notifier = handoff.Notifier(systemd.path)
    data, generation = handoff.capture(broker, '/vault.kdbx', None, OTHER)
    barrier = notifier.barrier
    calls = []

    def first_fails(*argv, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError('no answer')
        return barrier(*argv, **kwargs)
    monkeypatch.setattr(notifier, 'barrier', first_fails)
    assert handoff.give(broker, notifier, data, generation) is False
    assert systemd.messages[0].startswith('FDSTORE=1') and f'FDSTOREREMOVE=1\nFDNAME={handoff.NAME}' in systemd.messages


def test_the_session_comes_back_with_its_pairings_and_its_idle_time_left():
    ok, broker, logs = restored(session(remaining=120))
    assert ok and not broker.locked and broker.extension.approved == [DIGEST] and not broker.restoring
    assert 110 < broker.session.deadline - time.monotonic() <= 120
    timing, result = logs
    assert timing.startswith('akdbx: restart capture to lock watch: ') and timing.endswith(' ms')
    assert result == 'akdbx: the vault and the paired browsers were kept across the broker restart'


@pytest.mark.parametrize('changes, reason', [
    ({'captured': -1000.0}, 'the restart took too long'),
    ({'remaining': 0.0}, 'the idle time ran out'),
    ({'boot_id': 'another-boot'}, 'the computer restarted'),
    ({'client_uid': OTHER + 1}, 'the broker serves another user, vault or key file'),
    ({'vault': '/other.kdbx'}, 'the broker serves another user, vault or key file'),
    ({'keyfile': '/key'}, 'the broker serves another user, vault or key file'),
])
def test_a_stale_or_foreign_session_stays_locked(changes, reason):
    if 'captured' in changes:
        changes['captured'] = handoff._boottime() - handoff.WINDOW - 1
    ok, broker, logs = restored(session(**changes))
    assert not ok and broker.locked and not broker.extension.approved
    assert logs == [f'akdbx: {reason}; the vault stays locked after the restart']


def test_a_sleep_during_the_restart_keeps_the_vault_locked():
    data = session()
    value = json.loads(bytes(data))
    value['sleep_offset'] -= 5  # the boot clock ran 5 s ahead of the monotonic clock: the computer slept
    ok, broker, logs = restored(bytearray(json.dumps(value).encode()))
    assert not ok and broker.locked and logs == ['akdbx: the computer slept; the vault stays locked after the restart']


def test_a_locked_login_session_keeps_the_vault_locked():
    ok, broker, logs = restored(session(), locked=True)
    assert not ok and broker.locked
    assert logs == ['akdbx: a login session of the user is locked; the vault stays locked after the restart']


def test_logind_that_cannot_answer_keeps_the_vault_locked():
    assert handoff._session_locked(OTHER, lambda *a, **k: SimpleNamespace(returncode=1, stdout=b''))
    # A listing that is not understood counts as locked.
    assert handoff._session_locked(OTHER, lambda *argv, **_: subprocess_result(b"([('c1', 'odd')],)", b'(<false>,)', argv))


def test_every_session_of_the_user_is_checked():
    asked = []

    def runner(argv, **_):
        if argv[argv.index('--method') + 1].endswith('ListSessions'):
            return SimpleNamespace(returncode=0, stdout=LISTING.replace(b"'u', 'seat0'", b"'u', ''")[:-3]
                                   + b", ('c3', %d, 'u', 'seat0', '/org/freedesktop/login1/session/c3')],)" % OTHER)
        path = argv[argv.index('--object-path') + 1]
        asked.append(path.rsplit('/', 1)[1])
        return SimpleNamespace(returncode=0, stdout=b'(<true>,)' if path.endswith('c3') else b'(<false>,)')
    assert handoff._session_locked(OTHER, runner) and asked == ['c2', 'c3']


def test_a_lock_request_before_the_restore_wins():
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))
    broker.dispatch({'action': 'lock'})
    ok, broker, logs = restored(session(), broker=broker)
    assert not ok and broker.locked and logs == ['akdbx: a lock came first; the vault stays locked after the restart']


def test_a_lock_during_the_key_derivation_wins():
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))

    def slow_open(*argv, **kwargs):
        broker.dispatch({'action': 'lock'})
        return open_vault()
    ok, broker, logs = restored(session(), opener=slow_open, broker=broker)
    assert not ok and broker.locked and broker.vault is None


def test_a_slow_vault_opening_after_the_lock_watch_is_ready_still_restores(monkeypatch):
    captured = handoff._boottime()

    def slow_open(*argv, **kwargs):
        # A long key derivation: the hand-off is now older than the window.
        monkeypatch.setattr(handoff, '_boottime', lambda: captured + handoff.WINDOW + 5)
        return open_vault()
    ok, broker, logs = restored(session(captured=captured), opener=slow_open)
    assert ok and not broker.locked


def test_the_restored_browsers_wake_their_pairing_waits(monkeypatch):
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))
    announced = []
    monkeypatch.setattr(broker.extension, '_announce', announced.append)
    ok, broker, _ = restored(session(), broker=broker)
    assert ok and announced == [DIGEST]


def test_no_restore_before_the_lock_watch_is_ready():
    broker = Broker(None, RecordingTyper(), lock_timeout=600)
    broker.lock_events = {'logind': 'unavailable'}
    data = session(captured=handoff._boottime() - handoff.WINDOW + 0.01)
    ok, broker, logs = restored(data, broker=broker)
    assert not ok and broker.locked and logs == ['akdbx: no lock watch was ready after the restart; the vault stays locked']


def test_a_changed_vault_file_stays_locked():
    def other_file(*argv, **kwargs):
        vault = open_vault()
        vault._akdbx_store.expected = (1, 2, b'\x01' * 32)
        return vault
    ok, broker, logs = restored(session(), opener=other_file)
    assert not ok and broker.locked
    assert logs == ['akdbx: the vault or key file changed during the restart; the vault stays locked']


def test_keys_that_no_longer_open_the_vault_stay_locked():
    def refused(*argv, **kwargs):
        raise ValueError('wrong credentials')
    ok, broker, logs = restored(session(), opener=refused)
    assert not ok and broker.locked
    assert logs == ['akdbx: the vault did not open with the keys of the last broker; the vault stays locked']


def test_key_material_goes_to_the_opener_with_the_configured_key_file():
    broker = unlocked_broker()
    broker.vault.keyfile = SimpleNamespace(getvalue=lambda: b'key material')
    value = json.loads(bytes(handoff.capture(broker, '/vault.kdbx', None, OTHER)[0]))
    calls = []

    def opener(database, password, keyfile, keys=None):
        calls.append((database, password, keyfile, keys.material))
        return open_vault()
    ok, _, _ = restored(bytearray(json.dumps(value).encode()), opener=opener)
    assert ok and calls == [('/vault.kdbx', 'synthetic-password', None, b'key material')]


def test_the_restored_idle_time_never_exceeds_the_timeout():
    broker = Broker(None, RecordingTyper(), lock_timeout=60)
    assert broker.restore(open_vault(), [], expected_locks=0, remaining=lambda: 10 ** 6)
    assert broker.session.deadline - time.monotonic() <= 60


def test_the_idle_time_and_the_unlock_block_are_read_under_the_unlock_lock(monkeypatch):
    broker = Broker(None, RecordingTyper(), lock_timeout=60)
    assert not broker.restore(open_vault(), [], expected_locks=0, remaining=lambda: 0)
    monkeypatch.setattr(Broker, 'unlock_blocked', property(lambda self: True))
    assert not broker.restore(open_vault(), [], expected_locks=0, remaining=lambda: 30)
    assert broker.locked


def test_the_isolated_unit_has_a_descriptor_store():
    text = isolate_cli.unit_text('akdbx-alice', '/var/lib/akdbx/alice', 'akdbx-alice', ['/opt/akdbx/alice/venv/bin/python'])
    assert {'NotifyAccess=main', 'FileDescriptorStoreMax=1', 'FileDescriptorStorePreserve=restart', 'KillMode=mixed',
            f'Environment="{handoff.MARKER}=1"'} <= set(text.splitlines())


def test_the_store_is_named_only_under_a_checked_systemd():
    argv = ('akdbx-alice', '/var/lib/akdbx/alice', 'akdbx-alice', ['/opt/akdbx/alice/venv/bin/python'])
    assert f'Environment="{handoff.MARKER}=1"' not in isolate_cli.unit_text(*argv, handoff=False).splitlines()
    run = lambda text, code=0: (lambda argv, **k: SimpleNamespace(stdout=text, returncode=code)
                                if argv[1:] == ['show', '--property=Version', '--value'] else None)
    assert isolate_cli.systemd_version(run('249.11-0ubuntu3.23\n')) == 249
    assert isolate_cli.systemd_version(run('')) == 0
    assert isolate_cli.systemd_version(run('259', code=1)) == 0
    assert isolate_cli.systemd_version(lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError())) == 0


def test_akdbx_lock_waits_for_the_next_broker_of_a_restarting_unit(monkeypatch):
    answers = [FileNotFoundError(), ConnectionResetError(), {'ok': True, 'locked': True}]

    def request(*argv, **kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(cli, 'request', request)
    args = SimpleNamespace(socket='/run/akdbx-alice/akdbx.sock', broker_uid=OTHER, unlock_origin='https://x.test')
    assert cli._lock_through_restart(args, {'action': 'lock'}, sleep=lambda _: None,
                                     changing=lambda: False) == {'ok': True, 'locked': True}
    # A stopped unit: no next broker comes.
    clock = iter([0, 100])
    monkeypatch.setattr(cli, 'request', lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    with pytest.raises(FileNotFoundError):
        cli._lock_through_restart(args, {'action': 'lock'}, clock=lambda: next(clock), sleep=lambda _: None,
                                  changing=lambda: False)
    # A unit that still stops (the old broker finishes a merge) gets the time a lock waits for a merge.
    clock = iter([0, 100, 400, 500])
    with pytest.raises(FileNotFoundError):
        cli._lock_through_restart(args, {'action': 'lock'}, clock=lambda: next(clock), sleep=lambda _: None,
                                  changing=lambda: True)
    assert next(clock, None) is None
    # The old unit stopped slowly, then the next broker is "active" (Type=simple) before its socket listens:
    # it still gets its own start time.
    clock = iter([0, 100, 105, 110])
    states = iter([True, False, False])
    answers[:] = [FileNotFoundError()] * 3 + [{'ok': True, 'locked': True}]

    def request(*argv, **kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(cli, 'request', request)
    assert cli._lock_through_restart(args, {'action': 'lock'}, clock=lambda: next(clock), sleep=lambda _: None,
                                     changing=lambda: next(states)) == {'ok': True, 'locked': True}


def test_status_shows_a_restore_that_still_runs():
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))
    seen = []

    def opener(*argv, **kwargs):
        seen.append(broker.dispatch({'action': 'ping'}).get('restoring'))
        return open_vault()
    ok, _, _ = restored(session(), opener=opener, broker=broker)
    assert ok and seen == [True] and not broker.restoring


def test_a_restart_with_a_hand_off_waits_less_for_the_relay(monkeypatch):
    calls = []
    monkeypatch.setattr(cli.relay_module, 'refresh', lambda store, config, **kw: calls.append(kw) or
                        SimpleNamespace(warning=None, changes=(), config=config))
    monkeypatch.setattr(handoff, 'pending', lambda: True)
    args = SimpleNamespace(unlock_origin_explicit=False, unlock_origin=None)
    cli._refresh_relay(args, SimpleNamespace(origin='https://x.test'), None)
    monkeypatch.setattr(handoff, 'pending', lambda: False)
    cli._refresh_relay(args, SimpleNamespace(origin='https://x.test'), None)
    assert calls == [{'timeout': handoff.RELAY_TIMEOUT, 'save': False}, {}]


def test_the_relay_check_at_a_restart_ends_at_its_deadline(monkeypatch):
    """A relay check that hangs (a name lookup, a second endpoint) keeps the saved values at the deadline."""
    release = threading.Event()
    monkeypatch.setattr(cli.relay_module, 'broker_info', lambda *a, **k: release.wait(10))
    monkeypatch.setattr(handoff, 'pending', lambda: True)
    monkeypatch.setattr(handoff, 'RELAY_DEADLINE', 0.2)
    config = SimpleNamespace(origin='https://x.test', relay='https://relay.test', secret='s', name='n')
    args = SimpleNamespace(unlock_origin_explicit=False, unlock_origin=None)
    started = time.monotonic()
    try:
        assert cli._refresh_relay(args, config, None) == (config, ())
        assert time.monotonic() - started < 2
    finally:
        release.set()


def test_status_reads_restoring_before_locked():
    """The restore opens the vault and only then clears restoring: no status is locked and final too early."""
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))
    broker.restoring = True
    reads = []
    original = Broker.locked

    class Watching(Broker):
        @property
        def locked(self):
            reads.append(('locked', self.restoring))
            return original.fget(self)
    broker.__class__ = Watching
    status = broker.dispatch({'action': 'ping'})
    assert status['restoring'] is True and status['locked'] and reads[0] == ('locked', True)
    assert list(status).index('restoring') < list(status).index('locked')


def test_a_lock_watch_that_did_not_stop_withdraws_the_hand_off(monkeypatch):
    from akdbx import desktop_lock
    broker = ready(Broker(None, RecordingTyper(), lock_timeout=600))
    from akdbx import lock_watch
    release = threading.Event()

    def _logind(lock, stop, ready):
        release.wait(10)  # a source that is still in a lock call when the watch ends
    monkeypatch.setattr(lock_watch, 'applies', lambda: False)
    monkeypatch.setattr(desktop_lock, '_logind', _logind)
    join = threading.Thread.join
    monkeypatch.setattr(threading.Thread, 'join', lambda self, timeout=None: join(self, 0.1))
    try:
        with desktop_lock.watch_locks(broker):
            pass
        assert broker.lock_watch_stopped is False
    finally:
        release.set()


def test_a_late_relay_answer_saves_nothing(monkeypatch):
    from akdbx import relay
    release = threading.Event()
    config = relay.RelayConfig('https://relay.test', 'n.relay.test', 'id', 8443, True, 'secret')

    def slow(*argv, **kwargs):
        release.wait(5)
        return relay.BrokerInfo(443, None)
    saved = []
    store = SimpleNamespace(save=saved.append)
    monkeypatch.setattr(relay, 'broker_info', slow)
    monkeypatch.setattr(relay, '_endpoint_for', lambda url: url)
    monkeypatch.setattr(handoff, 'pending', lambda: True)
    monkeypatch.setattr(handoff, 'RELAY_DEADLINE', 0.1)
    args = SimpleNamespace(unlock_origin_explicit=False, unlock_origin=None)
    assert cli._refresh_relay(args, config, store) == (config, ())
    release.set()
    time.sleep(0.3)
    assert saved == []
    # In time: this start uses the new port and saves it.
    assert cli._refresh_relay(args, config, store)[0].public_port == 443 and saved[0].public_port == 443


def test_isolate_reports_a_restoring_broker_only_while_it_still_answers(monkeypatch, tmp_path):
    monkeypatch.setattr(isolate_cli, 'START_TIMEOUT', 0.05)
    sock = tmp_path / 'akdbx.sock'
    sock.touch()

    def isolation(answers):
        replies = iter(answers)
        return SimpleNamespace(
            socket=sock, python='/opt/python', access='tailscale', ssh_agent=False, notes=[],
            user=SimpleNamespace(pw_name='alice'), log_hint=lambda: 'journalctl',
            as_user=lambda *argv: list(argv), sleep=lambda _: time.sleep(0.03),
            run=lambda *a, **k: SimpleNamespace(stdout=next(replies, '{}'), stderr='', returncode=0),
            note=lambda text: None)
    restoring = json.dumps({'ok': True, 'locked': True, 'restoring': True})
    value = isolate_cli.Isolation.wait_and_check(isolation([restoring] * 20))
    assert value['restoring'] is True
    with pytest.raises(isolate_cli.Refusal):
        isolate_cli.Isolation.wait_and_check(isolation([restoring] + ['{}'] * 20))
