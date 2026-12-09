"""Other programs of the same OS user must not read the broker's memory.

The real block runs in child processes: conftest keeps it out of pytest itself.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

import akdbx
from akdbx import cli, memory_guard

# The child sets the block (or not), starts one thread after it, and reports its
# real process ID (a Windows venv python.exe is a launcher for a second process)
# and two thread IDs. It then waits until stdin closes.
CHILD = r'''
import os, sys, threading
guard = sys.argv[1] == 'guard'
if guard:
    from akdbx import memory_guard
    memory_guard.block_memory_reads()
started = threading.Event()
ids = []
def later():
    ids.append(threading.get_native_id())
    started.set()
    sys.stdin.read()
threading.Thread(target=later, daemon=True).start()
started.wait()
print(os.getpid(), threading.get_native_id(), ids[0], flush=True)
sys.stdin.read()
'''


class Child:
    def __init__(self, mode):
        env = dict(os.environ, PYTHONPATH=str(Path(akdbx.__file__).resolve().parent.parent))
        self.process = subprocess.Popen([sys.executable, '-c', CHILD, mode], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, env=env)
        line = self.process.stdout.readline()
        if not line:
            self.close()
            pytest.fail('child process did not start')
        self.pid, self.main_thread, self.later_thread = map(int, line.split())

    def close(self):
        self.process.kill()
        self.process.wait(10)


@pytest.fixture
def child():
    started = []

    def start(mode):
        started.append(Child(mode))
        return started[-1]
    yield start
    for process in started:
        process.close()


def test_serve_refuses_to_start_when_the_block_fails(tmp_path, capsys, monkeypatch):
    def fail():
        raise OSError(1, 'synthetic private detail')
    monkeypatch.setattr(memory_guard, 'block_memory_reads', fail)
    monkeypatch.setattr(cli, '_relay_for_serve', lambda _args: (None, None))  # never this host's relay
    monkeypatch.setattr(cli, 'Broker', lambda *_a, **_k: pytest.fail('broker started without the block'))
    assert cli.main(['--socket', str(tmp_path / 'private' / 'unused.sock'), 'serve', str(tmp_path / 'unused.kdbx')]) == 2
    captured = capsys.readouterr()
    assert not captured.out and 'did not start' in captured.err
    assert 'synthetic private detail' not in captured.err and 'Traceback' not in captured.err


@pytest.mark.skipif(sys.platform == 'darwin', reason='macOS sets no block and prepares its runtime first')
def test_serve_sets_the_block_before_the_broker_exists(tmp_path, monkeypatch):
    monkeypatch.delenv('AKDBX_UNLOCK_ORIGIN', raising=False)
    order = []
    monkeypatch.setattr(memory_guard, 'block_memory_reads', lambda: order.append('block'))

    def broker(*_args, **_kwargs):
        order.append('broker')
        raise RuntimeError('stop here')
    monkeypatch.setattr(cli, 'Broker', broker)
    monkeypatch.setattr(cli, 'X11Typer', lambda: None)
    monkeypatch.setattr(cli, '_relay_for_serve', lambda _args: (None, None))
    # serve reports a broker that cannot start and exits 2.
    assert cli.main(['--socket', str(tmp_path / 'private' / 'unused.sock'), '--unlock-origin', 'https://node.example:9443',
                     'serve', str(tmp_path / 'unused.kdbx')]) == 2
    assert order == ['block', 'broker']


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason='Linux process memory')
@pytest.mark.skipif(sys.platform.startswith('linux') and os.geteuid() == 0, reason='root may read any process')
def test_linux_same_user_process_cannot_read_broker_memory(child):
    plain = child('plain')
    try:
        with open(f'/proc/{plain.pid}/mem', 'rb'):
            pass
    except PermissionError:
        pytest.skip('this kernel already refuses a parent (Yama ptrace_scope 2 or 3)')
    guarded = child('guard')
    with pytest.raises(PermissionError):
        open(f'/proc/{guarded.pid}/mem', 'rb')
    # The process is still visible by name, as ps and pgrep need.
    assert 'python' in Path(f'/proc/{guarded.pid}/cmdline').read_bytes().decode(errors='replace').lower()


def _windows_open(kind, access, ident):
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    function = kernel32.OpenProcess if kind == 'process' else kernel32.OpenThread
    function.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    function.restype = wintypes.HANDLE
    handle = function(access, False, ident)
    if handle:
        kernel32.CloseHandle(handle)
        return 0
    return ctypes.get_last_error()


PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE_OPERATION = 0x0028
PROCESS_CREATE_THREAD = 0x0002
PROCESS_DUP_HANDLE = 0x0040
WRITE_DAC = 0x00040000
PROCESS_STOP = 0x1000 | 0x0400 | 0x00100000 | 0x0001  # query limited, query, wait, terminate
THREAD_SET_CONTEXT = 0x0010
ACCESS_DENIED = 5


@pytest.mark.skipif(os.name != 'nt', reason='Windows process and thread access lists')
def test_windows_same_user_process_cannot_read_or_change_broker_memory(child):
    from akdbx import windows_security

    plain = child('plain')
    assert _windows_open('process', PROCESS_VM_READ, plain.pid) == 0
    assert _windows_open('thread', THREAD_SET_CONTEXT, plain.main_thread) == 0

    guarded = child('guard')
    for access in (PROCESS_VM_READ, PROCESS_VM_WRITE_OPERATION, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, WRITE_DAC):
        assert _windows_open('process', access, guarded.pid) == ACCESS_DENIED, hex(access)
    for thread in (guarded.main_thread, guarded.later_thread):
        assert _windows_open('thread', THREAD_SET_CONTEXT, thread) == ACCESS_DENIED
        assert _windows_open('thread', WRITE_DAC, thread) == ACCESS_DENIED
    # The CLI's pipe check, and taskkill or Task Manager, still work.
    handle, identity = windows_security.process_identity(guarded.pid)
    handle.Close()
    assert identity[:2] == windows_security.current_identity()
    assert _windows_open('process', PROCESS_STOP, guarded.pid) == 0
