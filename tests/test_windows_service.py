"""Windows: a broker in a Windows service locks with the desktop user's sessions and before sleep (0.81.0).

These call the service's control handler directly. tests/test_windows_isolated_broker.py installs and runs a
real service as a broker account (GitHub Actions only).
"""
import os
import runpy
import sys
import threading
from types import SimpleNamespace

import pytest

if sys.platform != 'win32':
    pytest.skip('native Windows APIs required', allow_module_level=True)

import pywintypes
import win32service
import win32ts

from akdbx import desktop_lock, runtime, windows_security as security, windows_service

OWN = security.current_identity()[0]
MACHINE = OWN.rsplit('-', 1)[0]
# A user account that exists on every Windows computer and is not this one (see test_windows_isolation.py).
OTHER_USER = next(MACHINE + rid for rid in ('-500', '-501') if MACHINE + rid != OWN)
SESSION = win32ts.ProcessIdToSessionId(os.getpid())
CHANGE, POWER = win32service.SERVICE_CONTROL_SESSIONCHANGE, win32service.SERVICE_CONTROL_POWEREVENT
WTS_SESSION_UNLOCK = 8


class Requests:
    def __init__(self):
        self.made = []
        self.arrived = threading.Semaphore(0)

    def request_lock(self, wait=False):
        self.made.append(wait)
        self.arrived.release()

    def wait_for(self, count):
        """Session requests come from their own threads."""
        for _ in range(count):
            assert self.arrived.acquire(timeout=10)
        return self.made


@pytest.fixture
def client(monkeypatch):
    def serve(sid):
        monkeypatch.setattr(runtime, '_client_sid', sid)
    return serve


def _own_session_has_a_user():
    return bool(win32ts.WTSQuerySessionInformation(None, SESSION, win32ts.WTSUserName))


def _locks_for(session):
    """True when a lock or logoff of ``session`` locks the broker."""
    requests = Requests()
    windows_service.lock_if_served(session, requests)
    return requests.made == [False]


@pytest.mark.parametrize('event', [windows_service.WTS_SESSION_LOCK, windows_service.WTS_SESSION_LOGOFF])
def test_a_lock_or_logoff_of_a_session_reads_its_user_on_another_thread(client, event, monkeypatch):
    client(None)
    looked_up, release = [], threading.Event()

    def slow(session):
        looked_up.append(threading.current_thread().name)
        release.wait(10)  # an account lookup that waits for a domain controller
        return True
    monkeypatch.setattr(windows_service, 'served_session', slow)
    requests = Requests()
    assert windows_service.handle(CHANGE, event, (SESSION,), requests) == 0
    windows_service.handle(CHANGE, event, SESSION, requests)
    windows_service.handle(CHANGE, event, None, requests)  # no session: lock at once
    # The handler and a power lock do not wait for the lookups.
    windows_service.handle(POWER, windows_service.PBT_APMRESUMEAUTOMATIC, None, requests)
    assert requests.wait_for(2) == [False, False]
    release.set()
    assert requests.wait_for(2) == [False, False, False, False]
    assert looked_up == ['akdbx-session-lock', 'akdbx-session-lock']


def test_only_a_session_of_the_served_user_locks(client):
    if not _own_session_has_a_user():
        pytest.skip('this process runs in a session without a user')
    # A broker of this user (no --client-sid) serves this account.
    client(None)
    assert _locks_for(SESSION)
    # A broker in its own account that serves another user ignores a session of this account.
    client(OTHER_USER)
    assert not _locks_for(SESSION)


def test_a_session_whose_user_is_unknown_locks(client):
    client(OTHER_USER)
    # No such session: its user cannot be read, so the lock is the safe answer.
    assert _locks_for(987654)


def test_other_session_events_do_not_lock(client):
    client(None)
    requests = Requests()
    for event in (1, 2, 3, 4, 5, WTS_SESSION_UNLOCK):  # connect, disconnect, logon, unlock
        windows_service.handle(CHANGE, event, (SESSION,), requests)
    windows_service.handle(POWER, 10, None, requests)  # PBT_APMPOWERSTATUSCHANGE
    windows_service.handle(win32service.SERVICE_CONTROL_PARAMCHANGE, 0, None, requests)
    assert requests.made == []


def test_sleep_waits_for_the_lock_and_resume_locks(client):
    client(OTHER_USER)
    requests = Requests()
    for event in (windows_service.PBT_APMSUSPEND, windows_service.PBT_APMRESUMESUSPEND,
                  windows_service.PBT_APMRESUMEAUTOMATIC):
        windows_service.handle(POWER, event, None, requests)
    assert requests.made == [True, False, False]


def test_a_suspend_returns_once_the_broker_has_locked():
    events, stop, locked = windows_service.Events(), threading.Event(), []
    ready = threading.Event()
    listener = threading.Thread(target=events.listen, args=(lambda: locked.append(True), stop, lambda state: ready.set()))
    listener.start()
    try:
        assert ready.wait(5)
        events.request_lock(wait=True)
        assert locked == [True]
    finally:
        stop.set()
        listener.join(5)


def test_a_broker_in_a_service_watches_the_service_events(monkeypatch):
    stop, locked = threading.Event(), threading.Event()
    monkeypatch.setattr(runtime, '_service_stop', stop)
    monkeypatch.setattr(windows_service, 'EVENTS', windows_service.Events())
    session = SimpleNamespace(monitor=lambda lock: stop.wait(0.2) and False, stop=lambda: None)
    broker = SimpleNamespace(session=session, lock=locked.set, lock_events={})
    with desktop_lock.watch_locks(broker):
        for _ in range(50):
            if broker.lock_events.get('windows_service') == 'listening':
                break
            stop.wait(0.1)
        # No window helper: the service control handler is the only source.
        assert broker.lock_events == {'windows_service': 'listening'}
        windows_service.EVENTS.request_lock(wait=True)
        assert locked.is_set()


def test_the_service_runs_only_serve_and_never_prints_the_unlock_link():
    command = ['--socket', r'\\.\pipe\akdbx-test', 'serve', r'C:\vault.kdbx', '--client-sid', OTHER_USER]
    assert windows_service.command_line(command) == [*command, '--no-print-unlock-link']
    assert windows_service.command_line([*command, '--no-print-unlock-link']) == [*command, '--no-print-unlock-link']
    with pytest.raises(ValueError, match='only the akdbx serve command'):
        windows_service.command_line(['status'])
    with pytest.raises(ValueError, match='not a valid akdbx command line'):
        windows_service.command_line(['serve', '--no-such-option'])
    # A "--" that ends the options: the flag goes before it.
    command = ['--socket', r'\\.\pipe\akdbx-test', 'serve', '--client-sid', OTHER_USER, '--', r'C:\vault.kdbx']
    assert windows_service.command_line(command) == [*command[:-2], '--no-print-unlock-link', *command[-2:]]


@pytest.mark.filterwarnings('ignore:.*found in sys.modules:RuntimeWarning')
def test_python_m_runs_the_module_that_the_lock_watch_imports(monkeypatch):
    # "python -m akdbx.windows_service" runs a __main__ copy of the module; the control handler and the
    # lock watch must share akdbx.windows_service.EVENTS, so __main__ hands over to the imported module.
    called = []
    monkeypatch.setattr(windows_service, 'main', lambda: called.append(True) or 0)
    def not_a_service():
        raise pywintypes.error(1063, 'StartServiceCtrlDispatcher', 'not started as a service')
    fake = SimpleNamespace(Initialize=lambda: None, PrepareToHostSingle=lambda cls: None,
                           StartServiceCtrlDispatcher=not_a_service)
    monkeypatch.setitem(sys.modules, 'servicemanager', fake)
    with pytest.raises(SystemExit) as exit_:
        runpy.run_module('akdbx.windows_service', run_name='__main__')
    assert exit_.value.code == 0 and called == [True]


def test_the_power_callback_answers_as_the_power_control():
    requests = Requests()
    callback = windows_service.power_callback(requests)
    for kind in (windows_service.PBT_APMSUSPEND, windows_service.PBT_APMRESUMEAUTOMATIC, 10):
        assert callback(None, kind, None) == 0
    assert requests.made == [True, False]


def test_the_service_registers_for_suspend_and_resume_callbacks():
    events = windows_service.Events()
    with windows_service.suspend_resume_events(events) as registered:
        assert registered and events.power_registered is True


def test_a_refused_suspend_registration_shows_as_signals_only(monkeypatch):
    unregistered = []
    monkeypatch.setattr(windows_service, '_power_api', lambda: (lambda *args: 5, unregistered.append))
    events, stop, states = windows_service.Events(), threading.Event(), []
    with windows_service.suspend_resume_events(events) as registered:
        assert registered is False and events.power_registered is False
    assert unregistered == []
    stop.set()
    events.listen(lambda: None, stop, states.append)
    assert states == ['signals-only']


def _service(monkeypatch, run):
    """A BrokerService without the service control manager: its status reports are recorded."""
    events = windows_service.Events()
    events.listening.set()
    monkeypatch.setattr(windows_service, 'EVENTS', events)
    monkeypatch.setattr(windows_service, 'run', run)
    service = object.__new__(windows_service._service_class(['serve']))
    service.stop, service.status, service.starting = threading.Event(), threading.Lock(), True
    service.reports = []
    service.ReportServiceStatus = lambda state, **options: service.reports.append(state)
    return service


def test_the_service_reports_running_only_once_the_broker_listens(monkeypatch):
    def run(argv, stop, started):
        assert service.reports == [win32service.SERVICE_START_PENDING]
        started()
        started()
        return 0
    service = _service(monkeypatch, run)
    service.SvcRun()
    assert service.reports == [win32service.SERVICE_START_PENDING, win32service.SERVICE_RUNNING,
                               win32service.SERVICE_STOP_PENDING]


def test_a_failed_start_is_never_reported_as_running(monkeypatch):
    service = _service(monkeypatch, lambda argv, stop, started: 2)
    with pytest.raises(RuntimeError, match='exit status 2'):
        service.SvcRun()
    assert win32service.SERVICE_RUNNING not in service.reports


def test_the_broker_pipe_tells_the_service_when_it_listens(monkeypatch):
    from akdbx import windows_rpc as rpc
    calls, stop = [], threading.Event()
    stop.set()
    monkeypatch.setattr(runtime, '_service_started', lambda: calls.append(True))
    monkeypatch.setattr(runtime, '_client_sid', None)
    closable = SimpleNamespace(close=lambda: None)
    broker = SimpleNamespace(resume_notifications=lambda: calls.append('resumed'), extension=closable,
                             unlock_notifications=closable, card_save_notifications=closable,
                             write_notifications=closable, pairing_notifications=closable)
    rpc.serve(rpc.PREFIX + 'akdbx-service-test-' + os.urandom(4).hex(), broker, stop)
    assert calls == ['resumed', True]


def test_a_start_whose_lock_watch_does_not_listen_runs_and_says_so(monkeypatch, capsys):
    def run(argv, stop, started):
        started()
        return 0
    service = _service(monkeypatch, run)
    monkeypatch.setattr(windows_service.EVENTS, 'listening', SimpleNamespace(wait=lambda timeout: False))
    service.SvcRun()
    assert service.reports == [win32service.SERVICE_START_PENDING, win32service.SERVICE_RUNNING,
                               win32service.SERVICE_STOP_PENDING]
    err = capsys.readouterr().err
    assert 'the session lock watch is not listening yet' in err and 'the broker is ready' in err


def test_a_start_that_hangs_stops_reporting_progress(monkeypatch):
    monkeypatch.setattr(windows_service, 'PROGRESS_EVERY', 0.02)
    monkeypatch.setattr(windows_service, 'START_DEADLINE', 0.1)
    service = _service(monkeypatch, lambda argv, stop, started: threading.Event().wait(0.6) and 0)
    service.SvcRun()
    pending = service.reports.count(win32service.SERVICE_START_PENDING)
    # About five reports in the 0.1 s deadline; about thirty without it.
    assert 1 < pending < 15 and win32service.SERVICE_RUNNING not in service.reports
