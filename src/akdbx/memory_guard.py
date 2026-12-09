"""Keep other programs of the same OS user out of the broker's memory.

While the vault is unlocked, the broker holds its secrets in memory, and Python
cannot erase them. By default any program that runs as the same user can read
that memory: with ptrace or /proc/PID/mem on Linux, with ReadProcessMemory or a
dump on Windows. The broker sets this block once, at start, before the vault
opens. It does not stop a program of the same user from changing the files that
start the broker and waiting for the next start, or a program that was already
running when the broker started (README, "Security model").
"""
import os
import sys
import threading

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4


def _block_linux():
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    # Not dumpable: only a process with CAP_SYS_PTRACE (root) may attach to
    # this process or read /proc/PID/mem, and a crash writes no core file.
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 or libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error) if error else 'process is still dumpable')


def _guard_new_thread(_frame, _event, _arg):
    # threading.setprofile runs this once at the start of each new thread,
    # before its target; the thread then removes it.
    sys.setprofile(None)
    from .windows_security import guard_current_thread
    try:
        guard_current_thread()
    except Exception as exc:  # a profile function must not raise into the thread
        # An open thread would let a program of this user change what it runs:
        # stop the broker instead, even when stderr fails.
        try:
            print('akdbx: could not restrict a new thread (' + type(exc).__name__ + '); the broker stopped',
                  file=sys.stderr, flush=True)
        finally:
            os._exit(70)


def _block_windows():
    import pywintypes
    from . import windows_security

    try:
        windows_security.disable_extension_points()
        threading.setprofile(_guard_new_thread)
        windows_security.guard_current_process()
        windows_security.guard_venv_launcher(sys.executable)
    except pywintypes.error as exc:
        raise OSError(exc.winerror, exc.strerror) from None


def block_memory_reads():
    """Block same-user memory reads of this process; raise OSError on failure."""
    if sys.platform.startswith('linux'):
        _block_linux()
    elif os.name == 'nt':
        _block_windows()
