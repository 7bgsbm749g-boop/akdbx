"""Run a broker in its own Windows account as a Windows service (0.81.0).

An administrator installs the service with the broker account and this command line:

    "C:\\Program Files\\Python313\\python.exe" -E -P -m akdbx.windows_service --socket \\\\.\\pipe\\akdbx-NAME
        serve VAULT --tls-cert CERT --tls-key KEY --client-sid SID

The words after the module name are the akdbx command line of the broker (``serve`` only). The service adds
``--no-print-unlock-link`` and writes the broker's messages to ``%LOCALAPPDATA%\\akdbx\\service.log`` of the
broker account. A service has no window: Windows sends it session and power events, so the broker locks when
a session of the desktop user that it serves locks or ends, and before the computer sleeps, and no window hook
of another program can reach it.
"""
import ctypes
import os
import queue
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

WTS_SESSION_LOGOFF, WTS_SESSION_LOCK = 6, 7
PBT_APMSUSPEND, PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC = 4, 7, 18
# Seconds that a suspend waits for the lock. Longer than the suspend deadline (about 2 s; Windows decides
# when to suspend), and shorter than the 30 s in which a service control handler must return.
WAIT_FOR_LOCK = 25
LOG_NAME = 'service.log'
# Seconds that a start may report progress: two relay attempts (relay.API_TIMEOUT) with room to spare.
# After them, Windows sees no progress and reports a start that hangs.
START_DEADLINE = 300
PROGRESS_EVERY = 5


class Events:
    """Lock requests from the service control handler to the broker's lock watch."""

    def __init__(self):
        self._requests = queue.SimpleQueue()
        # False when Windows refused the suspend and resume callback (suspend_resume_events).
        self.power_registered = None
        self.listening = threading.Event()

    def request_lock(self, wait=False):
        done = threading.Event()
        self._requests.put(done)
        if wait:
            done.wait(WAIT_FOR_LOCK)

    def listen(self, lock, stop, ready):
        """The lock-watch source of a broker in a service (desktop_lock._windows_service)."""
        # As for logind: signals-only means that a suspend may not wait for the lock.
        ready('signals-only' if self.power_registered is False else 'listening')
        self.listening.set()
        while not stop.is_set():
            try:
                done = self._requests.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                lock()
            finally:
                done.set()


EVENTS = Events()


def served_session(session_id):
    """False only when ``session_id`` is a session of a known user other than the one that the broker serves.

    A session whose user this account cannot read (a session that has ended, or no user) counts as the
    served user's: a lock that may not be needed is safe.
    """
    import pywintypes
    import win32security
    import win32ts
    from .runtime import client_sid
    from .windows_security import current_identity
    served = client_sid() or current_identity()[0]
    try:
        user = win32ts.WTSQuerySessionInformation(None, session_id, win32ts.WTSUserName)
        domain = win32ts.WTSQuerySessionInformation(None, session_id, win32ts.WTSDomainName)
        if not user:
            return True
        sid = win32security.LookupAccountName(None, f'{domain}\\{user}' if domain else user)[0]
        return win32security.ConvertSidToStringSid(sid) == served
    except (pywintypes.error, ValueError):
        return True


def lock_if_served(session, events=None):
    """Request a lock when ``session`` is a session of the served user (or of a user it cannot read)."""
    if served_session(session):
        (EVENTS if events is None else events).request_lock()


def handle(control, event_type, data, events=None):
    """Answer a session or power control of the service control manager."""
    import win32service
    events = EVENTS if events is None else events
    if control == win32service.SERVICE_CONTROL_SESSIONCHANGE:
        if event_type in (WTS_SESSION_LOCK, WTS_SESSION_LOGOFF):
            # pywin32 passes the WTSSESSION_NOTIFICATION as (session ID,).
            session = data[0] if isinstance(data, tuple) else data
            if isinstance(session, int):
                # The session's user is read on its own thread: an account lookup can wait for a
                # domain controller, and neither this handler nor a power lock may wait for it.
                threading.Thread(target=lock_if_served, args=(session, events), daemon=True,
                                 name='akdbx-session-lock').start()
            else:
                events.request_lock()
    elif control == win32service.SERVICE_CONTROL_POWEREVENT:
        if event_type in (PBT_APMSUSPEND, PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC):
            # Windows waits for this answer before it suspends: hold it until the broker has locked.
            events.request_lock(wait=event_type == PBT_APMSUSPEND)
    return 0


class _SubscribeParameters(ctypes.Structure):  # DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS
    _fields_ = [('Callback', ctypes.c_void_p), ('Context', ctypes.c_void_p)]


_POWER_CALLBACK = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p)


def _power_api():
    api = ctypes.WinDLL('powrprof', use_last_error=True)
    register, unregister = api.PowerRegisterSuspendResumeNotification, api.PowerUnregisterSuspendResumeNotification
    register.argtypes = [ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    register.restype = ctypes.c_uint32
    unregister.argtypes = [ctypes.c_void_p]
    unregister.restype = ctypes.c_uint32
    return register, unregister


def power_callback(events=None):
    """The power manager's suspend and resume callback: the same answer as the service's power control."""
    import win32service

    def notify(context, kind, setting):
        handle(win32service.SERVICE_CONTROL_POWEREVENT, kind, None, events)
        return 0
    return _POWER_CALLBACK(notify)


@contextmanager
def suspend_resume_events(events=None):
    """Register for suspend and resume callbacks, which Modern Standby computers send only on request.

    Yields True when Windows accepted the registration. A service also gets the ordinary power controls.
    """
    events = EVENTS if events is None else events
    register, unregister = _power_api()
    callback = power_callback(events)
    parameters = _SubscribeParameters(ctypes.cast(callback, ctypes.c_void_p), None)
    registration = ctypes.c_void_p()
    events.power_registered = register(2, ctypes.byref(parameters), ctypes.byref(registration)) == 0  # CALLBACK
    if not events.power_registered:
        yield False
        return
    try:
        yield True
    finally:
        unregister(registration)


def _local_app_data():
    """%LOCALAPPDATA% of the service account, also when the service control manager did not set it."""
    if not os.environ.get('LOCALAPPDATA'):
        from win32comext.shell import shell, shellcon
        os.environ['LOCALAPPDATA'] = shell.SHGetKnownFolderPath(shellcon.FOLDERID_LocalAppData)
    return Path(os.environ['LOCALAPPDATA'])


def command_line(argv):
    """The broker's akdbx command line, or a ValueError: ``serve`` only, never printing the unlock link."""
    from . import cli
    try:
        args = cli.parser().parse_args(argv)
    except SystemExit:
        raise ValueError('the service command line is not a valid akdbx command line') from None
    if args.command != 'serve':
        raise ValueError('the service runs only the akdbx serve command')
    if args.no_print_unlock_link:
        return argv
    # Before a "--" that ends the options, if the command line has one.
    start = argv.index('serve')
    end = argv.index('--', start) if '--' in argv[start:] else len(argv)
    argv = [*argv[:end], '--no-print-unlock-link', *argv[end:]]
    if not cli.parser().parse_args(argv).no_print_unlock_link:
        raise ValueError('the service could not turn off the printed unlock link')
    return argv


def run(argv, stop, started=None):
    """Run the broker until ``stop``; return its exit status. ``started`` runs once its pipe listens."""
    from . import cli, runtime, windows_security as security
    folder = _local_app_data() / 'akdbx'
    security.ensure_private_directory(folder)
    streams = sys.stdout, sys.stderr
    with open(folder / LOG_NAME, 'w', buffering=1, encoding='utf-8', errors='replace') as log:
        sys.stdout = sys.stderr = log
        try:
            try:
                argv = command_line(argv)
            except ValueError as exc:
                print(f'akdbx service: {exc}', file=log)
                return 2
            runtime.set_service_stop(stop, started)
            with suspend_resume_events() as registered:
                if not registered:
                    print('akdbx service: Windows refused the suspend and resume callback; on a Modern Standby '
                          'computer the vault may not lock before sleep', file=log)
                try:
                    return cli.main(argv)
                except Exception as exc:
                    print(f'akdbx service: the broker stopped: {type(exc).__name__}', file=log)
                    raise
        finally:
            # Never a closed log: a service has no console, so these were None.
            sys.stdout, sys.stderr = streams


def _service_class(argv):
    import win32service
    import win32serviceutil

    class BrokerService(win32serviceutil.ServiceFramework):
        _svc_name_ = 'akdbx'
        _svc_display_name_ = 'akdbx broker'

        def __init__(self, args):
            super().__init__(args)
            self.stop = threading.Event()
            self.status = threading.Lock()
            self.starting = True

        def started(self):
            """The broker's pipe listens: report the service as running (once)."""
            if not EVENTS.listening.wait(10):
                # As outside a service, the broker runs; akdbx status shows the lock watch's state.
                print('akdbx service: the session lock watch is not listening yet', file=sys.stderr)
            with self.status:
                if self.starting:
                    self.starting = False
                    self.ReportServiceStatus(win32service.SERVICE_RUNNING)
                    print('akdbx service: the broker is ready; Stop-Service ends it.', file=sys.stderr)

        def SvcRun(self):
            # Start pending until the broker listens, so that a failed start is reported as one.
            self.ReportServiceStatus(win32service.SERVICE_START_PENDING, waitHint=15000)
            finished = threading.Event()

            deadline = time.monotonic() + START_DEADLINE

            def progress():
                while not finished.wait(PROGRESS_EVERY) and time.monotonic() < deadline:
                    with self.status:
                        if not self.starting:
                            return
                        # A relay refresh can take tens of seconds: show that the start goes on.
                        self.ReportServiceStatus(win32service.SERVICE_START_PENDING, waitHint=15000)
            threading.Thread(target=progress, daemon=True, name='akdbx-service-start').start()
            try:
                self.SvcDoRun()
            finally:
                finished.set()
                with self.status:
                    self.starting = False
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)

        def GetAcceptedControls(self):
            return (super().GetAcceptedControls() | win32service.SERVICE_ACCEPT_SESSIONCHANGE
                    | win32service.SERVICE_ACCEPT_POWEREVENT)

        def SvcStop(self):
            # The broker's threads end within a few seconds each (desktop_lock.watch_locks).
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
            self.stop.set()

        SvcShutdown = SvcStop

        def SvcOtherEx(self, control, event_type, data):
            return handle(control, event_type, data)

        def SvcDoRun(self):
            status = run(argv, self.stop, self.started)
            if status:
                # The service control manager records a failure; the log says why.
                raise RuntimeError(f'akdbx serve ended with exit status {status}; see %LOCALAPPDATA%\\akdbx\\'
                                   f'{LOG_NAME} of the broker account')

    return BrokerService


def main(argv=None):
    import pywintypes
    import servicemanager
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(_service_class(list(sys.argv[1:] if argv is None else argv)))
    try:
        servicemanager.StartServiceCtrlDispatcher()
    except pywintypes.error as exc:
        if exc.winerror != 1063:  # ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: not started as a service
            raise
        print('akdbx.windows_service runs only as a Windows service; to run the broker here, use akdbx serve',
              file=sys.stderr)
        return 2
    # Threads that outlive the broker must not keep a stopped service's process (and its pipe) alive.
    os._exit(0)


if __name__ == '__main__':
    # Run the importable module, not this __main__ copy: the broker's lock watch imports
    # akdbx.windows_service, and the service control handler must use the same EVENTS.
    from akdbx.windows_service import main as _main
    sys.exit(_main())
