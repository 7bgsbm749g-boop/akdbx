"""Windows handle and ACL checks. Imported only on Windows; never print secrets."""
from contextlib import contextmanager, suppress
import contextvars
from ctypes import wintypes
from pathlib import Path
import ctypes
import msvcrt
import os
import re
import secrets

import win32api
import win32con
import win32file
import win32security
import win32process
import pywintypes
import ntsecuritycon

TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
MOVEFILE_WRITE_THROUGH = 0x8
MACHINE_OWNERS = frozenset({'S-1-5-18', 'S-1-5-32-544', TRUSTED_INSTALLER})
# A local or domain account: the only kind of SID that a broker in its own account serves or runs as.
ACCOUNT_SID = re.compile(r'S-1-5-21(?:-[0-9]{1,10}){4}')
# What the desktop user may do on the pipes of a broker in its own account: SYNCHRONIZE, READ_CONTROL,
# FILE_READ_ATTRIBUTES, FILE_READ_EA, FILE_WRITE_DATA and FILE_READ_DATA. Not FILE_APPEND_DATA: on a
# pipe it is FILE_CREATE_PIPE_INSTANCE, so no program of that user can add a server instance of the
# broker's pipe name and answer the broker's clients.
PIPE_CLIENT_ACCESS = 0x0012008B
# The SSH agent pipe only: Windows OpenSSH opens it with GENERIC_READ | GENERIC_WRITE, so the desktop user gets
# FILE_GENERIC_READ | FILE_GENERIC_WRITE there, FILE_APPEND_DATA (FILE_CREATE_PIPE_INSTANCE) included. A program
# of that user can then add an instance of the agent pipe; it can already ask the agent to sign, and an instance
# of its own reaches no key (the RPC and capture pipes keep PIPE_CLIENT_ACCESS).
AGENT_CLIENT_ACCESS = 0x0012019F
FILE_WRITE_DATA = 0x2
# Every right that changes a file or folder, its links or its security, except FILE_ADD_SUBDIRECTORY.
_MUTATIONS = 0x10000000 | 0x40000000 | 0x000D0152
FILE_ADD_SUBDIRECTORY = 0x4
# True inside vault_files(): the checks there also trust the desktop user that the broker serves.
_VAULT_FILES = contextvars.ContextVar('akdbx_vault_files', default=False)


@contextmanager
def managed_handle(handle):
    # pywin32 PyHANDLE supplies Close(), but is not a context manager.
    try:
        yield handle
    finally:
        handle.Close()


def process_identity(pid):
    """Verify user/session and keep a process handle to prevent PID reuse."""
    handle = win32api.OpenProcess(0x1000 | win32con.SYNCHRONIZE, False, pid)
    try:
        with managed_handle(win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)) as token:
            sid = win32security.ConvertSidToStringSid(
                win32security.GetTokenInformation(token, win32security.TokenUser)[0])
            session = win32security.GetTokenInformation(token, win32security.TokenSessionId)
        return handle, (sid, session, win32process.GetProcessTimes(handle)['CreationTime'])
    except BaseException:
        handle.Close()
        raise


def current_identity():
    handle, identity = process_identity(os.getpid())
    handle.Close()
    return identity[:2]


def verify_process(pid):
    handle, identity = process_identity(pid)
    if identity[:2] != current_identity():
        handle.Close()
        raise PermissionError('Windows peer must have the same user and desktop session')
    return handle, identity


def integrity_level(handle):
    with managed_handle(win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)) as token:
        sid, _ = win32security.GetTokenInformation(token, win32security.TokenIntegrityLevel)
        return sid.GetSubAuthority(sid.GetSubAuthorityCount() - 1)


def require_same_integrity(peer):
    if integrity_level(peer) != integrity_level(win32api.GetCurrentProcess()):
        raise PermissionError('Windows peer must have the same integrity level')


# The broker's process and threads keep full access for SYSTEM only. This user
# may identify the process (the CLI's pipe check), wait for it and stop it
# (taskkill and Stop-Process also open it with PROCESS_QUERY_INFORMATION, which
# reads counters and names, not memory), and may identify and wait for its
# threads. OW (OWNER RIGHTS) replaces the owner's implicit right to rewrite the
# list, so a program of this user cannot undo it.
PROCESS_ALL_ACCESS = 0x001FFFFF
THREAD_ALL_ACCESS = 0x001FFFFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
PROCESS_BROKER_PEER = PROCESS_QUERY_LIMITED_INFORMATION | 0x0400 | win32con.SYNCHRONIZE | win32con.PROCESS_TERMINATE
# A venv's Scripts\python.exe starts the base interpreter as a child and keeps a
# full-access handle to it while it waits. The launcher's own memory holds no
# secret, so this user may still read it (Get-CimInstance shows its command
# line); it may not copy the launcher's handles, write its memory or run code in it.
PROCESS_LAUNCHER_PEER = PROCESS_BROKER_PEER | PROCESS_VM_READ
THREAD_BROKER_PEER = THREAD_QUERY_LIMITED_INFORMATION | win32con.SYNCHRONIZE
TH32CS_SNAPPROCESS = 0x2
TH32CS_SNAPTHREAD = 0x4
ERROR_ACCESS_DENIED = 5
ERROR_NO_MORE_FILES = 18  # the normal end of a Toolhelp list
ERROR_INVALID_PARAMETER = 87  # OpenThread or OpenProcess: it has exited
PROCESS_EXTENSION_POINT_DISABLE_POLICY = 6
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


class _THREADENTRY32(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                ('th32ThreadID', wintypes.DWORD), ('th32OwnerProcessID', wintypes.DWORD),
                ('tpBasePri', wintypes.LONG), ('tpDeltaPri', wintypes.LONG), ('dwFlags', wintypes.DWORD)]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD), ('th32ProcessID', wintypes.DWORD),
                ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', wintypes.DWORD),
                ('cntThreads', wintypes.DWORD), ('th32ParentProcessID', wintypes.DWORD),
                ('pcPriClassBase', wintypes.LONG), ('dwFlags', wintypes.DWORD),
                ('szExeFile', ctypes.c_wchar * 260)]


class _EXTENSION_POINT_DISABLE_POLICY(ctypes.Structure):
    _fields_ = [('Flags', wintypes.DWORD)]


def _kernel32():
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Thread32First.argtypes = kernel32.Thread32Next.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_THREADENTRY32)]
    kernel32.Process32FirstW.argtypes = kernel32.Process32NextW.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.GetProcessIdOfThread.argtypes = [wintypes.HANDLE]
    kernel32.GetProcessIdOfThread.restype = wintypes.DWORD
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.SetProcessMitigationPolicy.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    kernel32.GetProcessMitigationPolicy.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    return kernel32


def _toolhelp(kind, entry_type, first, following, pick):
    """Pick from a complete Toolhelp list; a list that ends early is an error."""
    kernel32 = _kernel32()
    snapshot = kernel32.CreateToolhelp32Snapshot(kind, 0)
    if snapshot in (None, INVALID_HANDLE_VALUE):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = entry_type(dwSize=ctypes.sizeof(entry_type))
        found = []
        more = getattr(kernel32, first)(snapshot, ctypes.byref(entry))
        while more:
            picked = pick(entry)
            if picked is not None:
                found.append(picked)
            more = getattr(kernel32, following)(snapshot, ctypes.byref(entry))
        error = ctypes.get_last_error()
        if error != ERROR_NO_MORE_FILES:
            raise ctypes.WinError(error)
        return found
    finally:
        kernel32.CloseHandle(snapshot)


def _thread_ids(pid):
    return _toolhelp(TH32CS_SNAPTHREAD, _THREADENTRY32, 'Thread32First', 'Thread32Next',
                     lambda entry: entry.th32ThreadID if entry.th32OwnerProcessID == pid else None)


def _parent_pid(pid):
    found = _toolhelp(TH32CS_SNAPPROCESS, _PROCESSENTRY32W, 'Process32FirstW', 'Process32NextW',
                      lambda entry: entry.th32ParentProcessID if entry.th32ProcessID == pid else None)
    if len(found) != 1:
        raise OSError('this process is missing from the process list')
    return found[0]


def _is_image(handle, path):
    """True when the process behind handle runs the program file at path."""
    size = wintypes.DWORD(32768)
    buffer = ctypes.create_unicode_buffer(size.value)
    if not _kernel32().QueryFullProcessImageNameW(int(handle), 0, buffer, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    if os.path.normcase(os.path.abspath(buffer.value)) == os.path.normcase(os.path.abspath(path)):
        return True
    try:
        return os.path.samefile(buffer.value, path)  # a short (8.3) name of the same file
    except OSError:
        return False  # not the file at path, which this process can read


def _guard_dacl(sid, system_rights, user_rights):
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f'D:P(A;;0x{system_rights:x};;;SY)(A;;0x{user_rights:x};;;{sid})(A;;0x{user_rights:x};;;OW)', 1)
    return descriptor.GetSecurityDescriptorDacl()


def _set_dacl(handle, dacl):
    win32security.SetSecurityInfo(
        handle, win32security.SE_KERNEL_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None)


def _guard_threads(pid, thread_ids, dacl):
    kernel32 = _kernel32()
    for thread_id in thread_ids:
        raw = kernel32.OpenThread(win32con.WRITE_DAC | THREAD_QUERY_LIMITED_INFORMATION, False, thread_id)
        if not raw:
            error = ctypes.get_last_error()
            if error == ERROR_INVALID_PARAMETER:
                continue
            raise ctypes.WinError(error)
        with managed_handle(pywintypes.HANDLE(raw)) as handle:
            # A thread ID can be reused once its thread exits: change only a thread of pid.
            owner = kernel32.GetProcessIdOfThread(int(handle))
            if not owner:
                raise ctypes.WinError(ctypes.get_last_error())
            if owner == pid:
                _set_dacl(handle, dacl)


def disable_extension_points():
    """Load no global window hook, AppInit or legacy IME DLL into this process.

    Without this, a global window hook of a program of this user loads its DLL
    into every process with a window thread. A hook on one thread of the
    broker still loads, so the broker receives no window messages
    (windows_lock_helper). One way.
    """
    kernel32 = _kernel32()
    policy = _EXTENSION_POINT_DISABLE_POLICY(Flags=1)
    if not kernel32.SetProcessMitigationPolicy(PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                                               ctypes.byref(policy), ctypes.sizeof(policy)):
        raise ctypes.WinError(ctypes.get_last_error())
    check = _EXTENSION_POINT_DISABLE_POLICY()
    if (not kernel32.GetProcessMitigationPolicy(INVALID_HANDLE_VALUE, PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                                                ctypes.byref(check), ctypes.sizeof(check))
            or not check.Flags & 1):
        raise OSError('Windows extension points are still enabled')


def guard_current_thread():
    """Restrict the calling thread's access list (see guard_current_process)."""
    _set_dacl(win32api.GetCurrentThread(), _guard_dacl(current_identity()[0], THREAD_ALL_ACCESS, THREAD_BROKER_PEER))


def guard_current_process():
    """Keep other programs of this user out of this process's memory and threads.

    By default a program of the same user and integrity level can open the
    broker with PROCESS_VM_READ and read the unlocked vault, or open a thread
    and change what it runs. This sets the process list and the list of every
    current thread; the caller guards each thread it starts later.
    """
    sid = current_identity()[0]
    process_dacl = _guard_dacl(sid, PROCESS_ALL_ACCESS, PROCESS_BROKER_PEER)
    thread_dacl = _guard_dacl(sid, THREAD_ALL_ACCESS, THREAD_BROKER_PEER)
    pid = os.getpid()
    _set_dacl(win32api.GetCurrentProcess(), process_dacl)
    threads = _thread_ids(pid)
    if win32api.GetCurrentThreadId() not in threads:
        raise OSError('the thread list is incomplete')
    _guard_threads(pid, threads, thread_dacl)


def guard_venv_launcher(launcher):
    """Restrict the venv launcher that started this process; True when there was one.

    A venv's Scripts\\python.exe (``launcher``, which is sys.executable) runs the
    base interpreter as its child and holds a full-access handle to it until it
    exits: through that handle a program of this user could still read the
    broker. Any other parent (a service, a terminal) is left unchanged.
    """
    if _is_image(win32api.GetCurrentProcess(), launcher):
        return False  # this process is not a launcher's child
    parent = _parent_pid(os.getpid())
    try:
        query = win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, parent)
    except pywintypes.error as exc:
        # It has exited, or it is a process that this user cannot query (another
        # account, or a protected process): not a venv launcher of this user.
        if exc.winerror in (ERROR_INVALID_PARAMETER, ERROR_ACCESS_DENIED):
            return False
        raise
    with managed_handle(query):
        if not _is_image(query, launcher):
            return False
        # A reused parent ID: the launcher started before this process did.
        if (win32process.GetProcessTimes(query)['CreationTime']
                > win32process.GetProcessTimes(win32api.GetCurrentProcess())['CreationTime']):
            return False
        # The launcher of this process: it must be restricted, or the broker
        # does not start. The open query handle keeps its process ID.
        sid = current_identity()[0]
        with managed_handle(win32api.OpenProcess(win32con.WRITE_DAC, False, parent)) as handle:
            _set_dacl(handle, _guard_dacl(sid, PROCESS_ALL_ACCESS, PROCESS_LAUNCHER_PEER))
        threads = _thread_ids(parent)
        if not threads:
            raise OSError('the launcher thread list is empty')
        _guard_threads(parent, threads, _guard_dacl(sid, THREAD_ALL_ACCESS, THREAD_BROKER_PEER))
    return True


@contextmanager
def vault_files(trusted=True):
    """Check the vault, its folders, its key file and its akdbx files.

    A broker in its own account (``serve --client-sid``) keeps the vault where the desktop user
    put it: in this block, that user is trusted as the broker account is, so it may own these
    files and folders and have access to them. Outside it (the broker's own state, TLS key and
    relay files), that user stays untrusted. ``broker_files()`` ends the trust for a nested block.
    """
    token = _VAULT_FILES.set(trusted)
    try:
        yield
    finally:
        _VAULT_FILES.reset(token)


def broker_files():
    """Inside vault_files(): code that may reach the broker's own state (callbacks, notifications)."""
    return vault_files(False)


def _trusted():
    trusted = {current_identity()[0], 'S-1-5-18', 'S-1-5-32-544', TRUSTED_INSTALLER}
    if _VAULT_FILES.get():
        from .runtime import client_sid
        client = client_sid()
        if client is not None:
            trusted.add(client)
    return trusted


def private_attributes(*, directory=False, shared=False):
    """This account and SYSTEM only. ``shared``: also the desktop user that this broker serves,
    for a vault that it saves in that user's folder."""
    sid = current_identity()[0]
    # A private directory passes its DACL to the files created inside it.
    inherit = 'OICI' if directory else ''
    entries = f'(A;{inherit};FA;;;{sid})(A;{inherit};FA;;;SY)'
    if shared:
        from .runtime import client_sid
        client = client_sid()
        if client is None:
            raise ValueError('only a broker that serves another user shares a file')
        entries += f'(A;{inherit};FA;;;{client})'
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(f'O:{sid}D:P{entries}', 1)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    attributes.bInheritHandle = False
    return attributes


def account_sid(value):
    """``value`` when it is the canonical text of a local or domain account SID, else ValueError.

    Windows reads other spellings of the same SID (leading zeros); a comparison of text needs one.
    """
    if not isinstance(value, str) or not ACCOUNT_SID.fullmatch(value):
        raise ValueError('not an account SID (S-1-5-21-...)')
    try:
        sid = win32security.ConvertStringSidToSid(value)
    except pywintypes.error:
        raise ValueError('not an account SID (S-1-5-21-...)') from None
    if win32security.ConvertSidToStringSid(sid) != value:
        raise ValueError('write the account SID as Windows does (whoami /user)')
    return sid


def valid_client_sid(value):
    """The SID of another user account on this computer, else ValueError."""
    try:
        sid = account_sid(value)
    except ValueError:
        sid = None
    if sid is None or value == current_identity()[0]:
        raise ValueError('the client SID must name another Windows user account (S-1-5-21-...)')
    try:
        _, _, kind = win32security.LookupAccountSid(None, sid)
    except pywintypes.error:
        raise ValueError('the client SID names no account that this computer knows') from None
    if kind != win32security.SidTypeUser:
        raise ValueError('the client SID must name a user account, not a group')
    return value


def pipe_attributes(client_sid=None, access=PIPE_CLIENT_ACCESS):
    """A broker pipe: this account and SYSTEM; a broker in its own account adds its desktop user.

    That user gets ``access``: PIPE_CLIENT_ACCESS, so it can connect, read and write, but
    not create another instance of the pipe or change its access list (AGENT_CLIENT_ACCESS on the
    SSH agent pipe also lets it add an instance).
    """
    if client_sid is None:
        return private_attributes()
    sid = current_identity()[0]
    descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        f'O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;0x{access:x};;;{client_sid})', 1)
    attributes = pywintypes.SECURITY_ATTRIBUTES()
    attributes.SECURITY_DESCRIPTOR = descriptor
    attributes.bInheritHandle = False
    return attributes


def pipe_owner(handle):
    """The SID that owns the pipe of ``handle``: the account that created its first instance.

    A program of an ordinary account can only make itself the owner of what it creates.
    """
    descriptor = win32security.GetSecurityInfo(handle, win32security.SE_KERNEL_OBJECT,
                                               win32security.OWNER_SECURITY_INFORMATION)
    return win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())


# Lets an account copy the handles of a process (DuplicateHandle), and so act as that process.
PROCESS_DUP_HANDLE = 0x0040


@contextmanager
def lend_handles(sid):
    """CLI side: let the broker account ``sid`` copy the handles of this process while the block runs.

    A broker in its own account copies the Chrome socket that this CLI connected and checked
    (devtools_handoff): Windows passes a socket only to a process that the sender may open,
    and this user may not open the broker. The entry gives that account PROCESS_DUP_HANDLE on
    this process, which lets it act as this process until the block ends; that account
    already holds the vault. The block puts the earlier access list back.
    """
    if not isinstance(sid, str) or not ACCOUNT_SID.fullmatch(sid):
        raise PermissionError('the broker account of the trust file is not an account SID')
    process = win32api.GetCurrentProcess()
    info = win32security.DACL_SECURITY_INFORMATION
    before = win32security.GetSecurityInfo(process, win32security.SE_KERNEL_OBJECT, info)
    sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(before, win32security.SDDL_REVISION_1,
                                                                             info)
    if not sddl.startswith('D:') or 'NO_ACCESS_CONTROL' in sddl:
        raise PermissionError('this process has no access list to add the broker account to')
    lent = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl + f'(A;;0x{PROCESS_DUP_HANDLE:x};;;{sid})', 1)
    win32security.SetSecurityInfo(process, win32security.SE_KERNEL_OBJECT, info, None, None,
                                  lent.GetSecurityDescriptorDacl(), None)
    try:
        yield
    finally:
        win32security.SetSecurityInfo(process, win32security.SE_KERNEL_OBJECT, info, None, None,
                                      before.GetSecurityDescriptorDacl(), None)


def client_can_change(handle):
    """True when this broker serves another user, and that user owns the file or folder of ``handle``
    or an entry of its access list lets that user change it (an inherit-only entry does not)."""
    from .runtime import client_sid
    client = client_sid()
    if client is None:
        return False
    descriptor = win32security.GetSecurityInfo(
        handle, win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    if win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner()) == client:
        return True
    acl = descriptor.GetSecurityDescriptorDacl()
    for index in range(acl.GetAceCount() if acl is not None else 0):
        (kind, flags), mask, sid = acl.GetAce(index)
        if (kind == win32security.ACCESS_ALLOWED_ACE_TYPE and not flags & win32con.INHERIT_ONLY_ACE
                and mask & (_MUTATIONS | FILE_ADD_SUBDIRECTORY) and win32security.ConvertSidToStringSid(sid) == client):
            return True
    return False


def check_acl(handle, *, private=True):
    descriptor = win32security.GetSecurityInfo(
        handle, win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    trusted = _trusted()
    owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    acl = descriptor.GetSecurityDescriptorDacl()
    if owner not in trusted or acl is None:
        raise PermissionError('Windows path must have a trusted owner and a restrictive DACL')
    for index in range(acl.GetAceCount()):
        ace = acl.GetAce(index)
        kind, flags = ace[0]
        if flags & win32con.INHERIT_ONLY_ACE or kind == win32security.ACCESS_DENIED_ACE_TYPE:
            continue
        if kind != win32security.ACCESS_ALLOWED_ACE_TYPE:
            raise PermissionError('unsupported Windows access control entry')
        if win32security.ConvertSidToStringSid(ace[2]) in trusted:
            continue
        # Public ancestors may be readable, but must not allow replacement or
        # mutation. Private leaves must not grant any access to another user.
        # FILE_ADD_SUBDIRECTORY on a public ancestor is common on C:\ and
        # C:\Users; it cannot replace an existing, trusted child. Do not confuse
        # that permission with FILE_DELETE_CHILD or directory mutation rights.
        mutations = 0x10000000 | 0x40000000 | 0x000D0152
        if ace[1] & (0xFFFFFFFF if private else mutations):
            raise PermissionError('Windows path grants unsafe access to another user')


def check_machine_acl(handle, *, ancestor=False):
    """Require a system-owned object that no ordinary account can change.

    This is the Windows form of "owned by root and not writable by others".
    The current user is not trusted here: a per-machine program must not be
    replaceable from the broker's own account. An ``ancestor`` folder may let
    other accounts add subfolders (C:\\ does): that cannot replace a child.
    """
    descriptor = win32security.GetSecurityInfo(
        handle, win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION)
    owner = win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())
    acl = descriptor.GetSecurityDescriptorDacl()
    if owner not in MACHINE_OWNERS or acl is None:
        raise PermissionError('Windows program must be installed and owned by the system')
    for index in range(acl.GetAceCount()):
        ace = acl.GetAce(index)
        kind, flags = ace[0]
        if flags & win32con.INHERIT_ONLY_ACE or kind == win32security.ACCESS_DENIED_ACE_TYPE:
            continue
        if kind != win32security.ACCESS_ALLOWED_ACE_TYPE:
            raise PermissionError('unsupported Windows access control entry')
        if win32security.ConvertSidToStringSid(ace[2]) in MACHINE_OWNERS:
            continue
        # Generic write/all, delete, DACL/owner changes, and every file or
        # directory write right, including adding a file or a subdirectory.
        if ace[1] & (_MUTATIONS | (0 if ancestor else FILE_ADD_SUBDIRECTORY)):
            raise PermissionError('Windows program can be changed by an ordinary account')


def program_files():
    """The Program Files folder, from the known-folder API (not a variable that a program can set)."""
    from win32comext.shell import shell, shellcon
    return Path(shell.SHGetKnownFolderPath(shellcon.FOLDERID_ProgramFiles))


def read_machine_file(path, *, limit):
    """Read a small file that only the system and administrators can change.

    The Windows form of a root-owned file in root-owned folders: the file must
    pass check_machine_acl, and each folder from the drive root down must be
    owned by the system or administrators and let no other account change it
    (adding a subfolder is allowed, as on C:\\). Every folder stays open
    without delete sharing while the file is read, so none can be renamed or
    replaced. A missing file or folder raises FileNotFoundError.
    """
    path = Path(os.path.abspath(path))
    if path.drive.startswith('\\\\') or ':' in str(path)[2:]:
        raise PermissionError('use a local Windows volume without alternate data streams')
    held = []
    try:
        component = Path(path.anchor)
        parts = path.parts[1:]
        for index, part in enumerate(('', *parts)):
            if part:
                component /= part
            last = index == len(parts)
            try:
                handle = win32file.CreateFile(
                    str(component),
                    (win32con.GENERIC_READ if last else ntsecuritycon.FILE_READ_ATTRIBUTES) | win32con.READ_CONTROL,
                    win32con.FILE_SHARE_READ, None, win32con.OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | (0 if last else win32con.FILE_FLAG_BACKUP_SEMANTICS), None)
            except pywintypes.error as exc:
                if exc.winerror in {2, 3}:  # file or path not found
                    raise FileNotFoundError(str(component)) from None
                if exc.winerror == 5:  # also a folder in place of the file
                    raise PermissionError(f'{component} cannot be opened for reading') from None
                raise
            held.append(handle)
            info = win32file.GetFileInformationByHandle(handle)
            if (info[0] & win32con.FILE_ATTRIBUTE_REPARSE_POINT
                    or bool(info[0] & win32con.FILE_ATTRIBUTE_DIRECTORY) == last or last and info[7] != 1):
                raise PermissionError('Windows paths must be regular, unlinked files or directories')
            check_machine_acl(handle, ancestor=not last)
        size = info[5] * 2**32 + info[6]
        if size > limit:
            raise ValueError('the file is too large')
        _, data = win32file.ReadFile(held[-1], size + 1)
        if len(data) != size:
            raise OSError('the file changed during the read')
        return bytes(data)
    finally:
        for handle in reversed(held):
            handle.Close()


def _open_checked_handle(path, *, directory=False, private=True, access=None, creation=win32con.OPEN_EXISTING,
                         shared=False):
    path = Path(os.path.abspath(path))
    if path.drive.startswith('\\\\') or ':' in str(path)[2:]:
        raise PermissionError('use a local Windows volume without alternate data streams')
    access = access if access is not None else win32con.GENERIC_READ | win32con.READ_CONTROL
    flags = FILE_FLAG_OPEN_REPARSE_POINT
    if directory:
        flags |= win32con.FILE_FLAG_BACKUP_SEMANTICS
    handle = win32file.CreateFile(str(path), access,
                                 win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
                                 private_attributes(shared=shared) if creation != win32con.OPEN_EXISTING else None,
                                 creation, flags, None)
    try:
        info = win32file.GetFileInformationByHandle(handle)
        attributes = info[0]
        if (attributes & win32con.FILE_ATTRIBUTE_REPARSE_POINT
                or bool(attributes & win32con.FILE_ATTRIBUTE_DIRECTORY) != directory
                or not directory and info[7] != 1):
            raise PermissionError('Windows paths must be regular, unlinked files or directories')
        check_acl(handle, private=private)
        return handle
    except BaseException:
        handle.Close()
        if creation == win32con.CREATE_NEW:
            # CreateFile succeeded: this call owns the new file, even when
            # validation refused it. A failed CreateFile never reaches here.
            with suppress(OSError):
                path.unlink()
        raise


@contextmanager
def checked_handle(path, **options):
    with managed_handle(_open_checked_handle(path, **options)) as handle:
        yield handle


@contextmanager
def trusted_directory(path):
    """Hold all components without delete sharing; refuse junctions and UNC."""
    path = Path(os.path.abspath(Path(path).expanduser()))
    if path.drive.startswith('\\\\') or not path.is_absolute() or ':' in str(path)[2:]:
        raise PermissionError('use a local Windows volume without alternate data streams')
    held = []
    try:
        component = Path(path.anchor)
        for part in ('', *path.parts[1:]):
            if part:
                component /= part
            held.append(_open_checked_handle(component, directory=True, private=False,
                                             access=ntsecuritycon.FILE_READ_ATTRIBUTES | win32con.READ_CONTROL))
        yield path
    finally:
        for handle in reversed(held):
            handle.Close()


def read_private(path, *, limit=128 * 1024 * 1024):
    """Read through the verified handle, with bounded input and change checks."""
    path = Path(path)
    with trusted_directory(path.parent):
        with checked_handle(path) as handle:
            before = win32file.GetFileInformationByHandle(handle)
            size = before[5] * 2**32 + before[6]
            if size > limit:
                raise ValueError('Windows private file exceeds the input budget')
            data = bytearray()
            while len(data) < size:
                _, chunk = win32file.ReadFile(handle, min(1024 * 1024, size - len(data)))
                if not chunk:
                    raise OSError('private file read was incomplete')
                data.extend(chunk)
            after = win32file.GetFileInformationByHandle(handle)
            if (*after[:2], *after[3:]) != (*before[:2], *before[3:]):
                raise OSError('private file changed during read')
            return bytes(data), before


def write_new(path, data, *, shared=False):
    """Create and flush one private file, removing it if this call fails.

    ``shared``: the desktop user that this broker serves gets access too (private_attributes)."""
    path = Path(path)
    with trusted_directory(Path(path).parent):
        handle = _open_checked_handle(path, access=win32con.GENERIC_WRITE | win32con.READ_CONTROL,
                                      creation=win32con.CREATE_NEW, shared=shared)
        try:
            with managed_handle(handle):
                offset = 0
                while offset < len(data):
                    _, written = win32file.WriteFile(handle, data[offset:offset + 1024 * 1024])
                    if not written:
                        raise OSError('private file write was incomplete')
                    offset += written
                win32file.FlushFileBuffers(handle)
        except BaseException:
            with suppress(OSError):
                path.unlink()
            raise


def create_private(path):
    """Create one private file, also in a folder that other users can open; return its descriptor for writing."""
    try:
        handle = _open_checked_handle(path, access=win32con.GENERIC_WRITE | win32con.READ_CONTROL,
                                      creation=win32con.CREATE_NEW)
    except pywintypes.error:
        raise OSError('private Windows file could not be created') from None
    return msvcrt.open_osfhandle(handle.Detach(), os.O_BINARY)


def ensure_private_directory(path):
    """Create a missing leaf for this user and SYSTEM only; verify an existing one.

    The parent chain must resist replacement by another user. An existing leaf
    is never re-permissioned: a folder that grants access to another user is
    refused, as it is for a vault.
    """
    path = Path(os.path.abspath(path))
    with trusted_directory(path.parent):
        try:
            win32file.CreateDirectoryW(str(path), private_attributes(directory=True))
        except pywintypes.error as exc:
            if exc.winerror != 183:  # ERROR_ALREADY_EXISTS
                raise
        with checked_handle(path, directory=True):
            pass
    return path


def read_private_optional(path, *, limit):
    """Read a private file, or return None when it does not exist."""
    try:
        return read_private(path, limit=limit)[0]
    except pywintypes.error as exc:
        if exc.winerror in {2, 3}:  # file or path not found
            return None
        raise


def replace_private(path, data, *, replace_existing=True):
    """Replace one private file through a flushed sibling; no partial content."""
    path = Path(os.path.abspath(path))
    temporary = path.with_name('.' + path.name + '.' + secrets.token_hex(8))
    try:
        write_new(temporary, data)
        try:
            win32file.MoveFileEx(str(temporary), str(path),
                                 (win32con.MOVEFILE_REPLACE_EXISTING if replace_existing else 0) | MOVEFILE_WRITE_THROUGH)
        except BaseException:
            with suppress(OSError):
                temporary.unlink()
            raise
    except pywintypes.error:
        raise OSError('private Windows file could not be replaced') from None
