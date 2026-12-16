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
from pathlib import Path

WTS_SESSION_LOGOFF, WTS_SESSION_LOCK = 6, 7
PBT_APMSUSPEND, PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC = 4, 7, 18
# Seconds that a suspend waits for the lock, as the window helper does (windows_lock_helper.WAIT_FOR_LOCK).
WAIT_FOR_LOCK = 60
LOG_NAME = 'service.log'


class Events:
    """Lock requests from the service control handler to the broker's lock watch."""

    def __init__(self):
        self._requests = queue.SimpleQueue()

    def request_lock(self, wait=False):
        done = threading.Event()
        self._requests.put(done)
        if wait:
            done.wait(WAIT_FOR_LOCK)

    def listen(self, lock, stop, ready):
        """The lock-watch source of a broker in a service (desktop_lock._windows_service)."""
        ready()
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


def handle(control, event_type, data, events=EVENTS):
    """Answer a session or power control of the service control manager."""
    import win32service
    if control == win32service.SERVICE_CONTROL_SESSIONCHANGE:
        if event_type in (WTS_SESSION_LOCK, WTS_SESSION_LOGOFF):
            # pywin32 passes the WTSSESSION_NOTIFICATION as (session ID,).
            session = data[0] if isinstance(data, tuple) else data
            if not isinstance(session, int) or served_session(session):
                events.request_lock()
    elif control == win32service.SERVICE_CONTROL_POWEREVENT:
        if event_type in (PBT_APMSUSPEND, PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC):
            # Windows waits for this answer before it suspends: hold it until the broker has locked.
            events.request_lock(wait=event_type == PBT_APMSUSPEND)
    return 0


def _register_suspend_resume(status_handle):
    """Get suspend and resume events also on Modern Standby computers."""
    api = ctypes.WinDLL('user32', use_last_error=True)
    register = api.RegisterSuspendResumeNotification
    register.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    register.restype = ctypes.c_void_p
    return register(ctypes.c_void_p(int(status_handle)), 1)  # DEVICE_NOTIFY_SERVICE_HANDLE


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
    return argv if args.no_print_unlock_link else [*argv, '--no-print-unlock-link']


def run(argv, stop):
    """Run the broker until ``stop``; return its exit status."""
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
            runtime.set_service_stop(stop)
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
            try:
                _register_suspend_resume(self.ssh)
            except (OSError, TypeError, ValueError):
                pass  # Computers with sleep (S3) still send the suspend event.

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
            status = run(argv, self.stop)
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
    sys.exit(main())
