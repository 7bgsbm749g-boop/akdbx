"""Receive Windows screen lock and sleep messages for the broker.

A window hook of any program of the same user can load its DLL into a thread
that receives window messages. So the broker, which holds the open vault, has
no window: this separate process does. It writes R when it listens and L for
each lock or sleep, and it exits when the broker closes its stdin.
"""
import ctypes
import os
import sys
import threading
from contextlib import contextmanager
from ctypes import wintypes


@contextmanager
def _power_events(hwnd):
    """Opt this window into suspend/resume delivery, including Modern Standby."""
    api = ctypes.WinDLL('user32', use_last_error=True)
    register = api.RegisterSuspendResumeNotification
    register.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    register.restype = wintypes.HANDLE
    unregister = api.UnregisterSuspendResumeNotification
    unregister.argtypes = [wintypes.HANDLE]
    unregister.restype = wintypes.BOOL
    handle = register(hwnd, 0)  # DEVICE_NOTIFY_WINDOW_HANDLE
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        unregister(handle)


def main(name):
    import win32api
    import win32con
    import win32gui
    import win32ts

    # The pipe also closes on an abrupt broker exit.
    def parent_closed():
        os.read(0, 1)
        os._exit(0)

    threading.Thread(target=parent_closed, daemon=True).start()

    def message(hwnd, msg, param, data):
        if msg == 0x02B1 and param == 7:  # WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK
            os.write(1, b'L')
        elif msg == win32con.WM_POWERBROADCAST and param in (4, 7, 18):  # suspend / resume
            os.write(1, b'L')
            return 1
        return win32gui.DefWindowProc(hwnd, msg, param, data)

    wc = win32gui.WNDCLASS()
    wc.hInstance = win32api.GetModuleHandle(None)
    wc.lpszClassName = 'akdbx-vault-lock-' + name
    wc.lpfnWndProc = message
    win32gui.RegisterClass(wc)
    # A hidden top-level window receives power broadcasts; a message-only window does not.
    hwnd = win32gui.CreateWindow(wc.lpszClassName, '', 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None)
    win32ts.WTSRegisterSessionNotification(hwnd, 0)  # this session only
    with _power_events(hwnd):
        os.write(1, b'R')
        win32gui.PumpMessages()


if __name__ == '__main__':
    main(sys.argv[1])
