r"""`akdbx isolate` on Windows: run a desktop user's broker in its own Windows account, as a service.

Programs of the desktop user can stop a broker that runs as that user, change
the files that start it, and start a fake broker with a fake unlock page. This
command moves the broker into a local account that those programs cannot
reach (docs/windows.md, "Broker in its own account"). As an administrator, it
creates the account akdbx-USER, installs akdbx for it under Program Files
(the release wheel, checked against SHA256SUMS, or --wheel) with a Python for
all users, stops the user's own logon task, gives the account the vault in
place (access entries), enables the account's relay registration, creates and
starts the Windows service akdbx-USER, and writes the trust file that the
user's CLI and browser hosts follow. `--undo` gives the broker back to the user.

The command keeps a record of each change under Program Files (written before
the change), so that `--undo` can reverse an interrupted run too. It changes
access entries in the user's folder only through handles that it opened
without following links, and only when the handle's final path is the path
that it meant: a program of the user cannot point a change at another file.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from ctypes import wintypes as W
from pathlib import Path

from . import __version__
from .isolate_cli import (EXTENSION_PAIRING, MIN_PYTHON, PYTHON_VERSION, RECORD_VERSION, RELEASE_URL, SUMS_LIMIT,
                          WHEEL_LIMIT, Refusal, _stamp, aside_name)
from .setup_cli import MARKER as SETUP_MARKER, TASK_NAME
from .sink_helper import MAX_CONFIG as SINKS_LIMIT, SinkError
from .ssh_agent import WINDOWS_SUFFIX as AGENT_SUFFIX

ACCOUNT_PART = re.compile(r'[A-Za-z0-9-]{1,14}')
ACCOUNT_MARKER = 'made by akdbx isolate'
SERVICE_MARKER = 'made by akdbx isolate.'
STATE_LIMIT = 64 * 1024
START_TIMEOUT = 150  # the service's own start limit is longer; a relay start normally takes seconds
STOP_TIMEOUT = 60
TASK_STOP_CHECKS = 20  # half-second checks that the user's broker pipes are gone
USER_START_CHECKS = 6
PIPE_PREFIX = '\\\\.\\pipe\\'
# The service and the commands of the broker account run the installed akdbx only: -I ignores the variables and
# the user folders, -S leaves out the site-packages of the Python itself, and site.addsitedir adds the install
# (with its .pth files, which pywin32 needs).
ICACLS = Path(os.environ.get('SystemRoot', 'C:\\Windows')) / 'System32' / 'icacls.exe'
BOOT = 'import site, sys; site.addsitedir(sys.argv.pop(1)); from akdbx.{module} import main; sys.exit(main())'
# The service's command decides the SSH agent, the CDP profiles and the secret sinks: a machine-wide AKDBX_SSH_AGENT,
# AKDBX_SSH_AGENT_SOCKET, browser profile or AKDBX_SECRET_SINKS variable (defaults of akdbx serve for a broker that
# you start) must not turn the agent on, move its pipe, add a profile or slot root (a root and a profile together
# stop the broker), or give the broker sinks after --no-secret-sinks.
SERVICE_ENV = ('AKDBX_SSH_AGENT', 'AKDBX_SSH_AGENT_SOCKET', 'AKDBX_BROWSER_PROFILE_ROOT',
               'AKDBX_PASSWORD_BROWSER_PROFILE', 'AKDBX_CARD_BROWSER_PROFILE', 'AKDBX_SECRET_SINKS')
SERVICE_BOOT = ('import os, site, sys; [os.environ.pop(name, None) for name in ' + repr(SERVICE_ENV) + ']; '
                'site.addsitedir(sys.argv.pop(1)); from akdbx.windows_service import main; sys.exit(main())')
SCRIPT = 'import site, sys; site.addsitedir(sys.argv.pop(1)); {code}'
LOCATION = ('import sys; from akdbx import runtime, windows_security as security; '
            'from akdbx.windows_store import WindowsVaultStore; runtime.set_client_sid(sys.argv[2])\n'
            'with security.vault_files():\n'
            '    problem = WindowsVaultStore(sys.argv[1]).check_location(sys.argv[3] if len(sys.argv) > 3 else None)\n'
            'print(problem or "")')
ORIGIN = ('from akdbx.relay import RelayStore; config = RelayStore().load(); '
          'print(config.origin if config is not None and config.enabled else "")')
# icacls rights: (RX) on the folders above the vault, M on the vault folder (inherited by new files) and the
# vault, R on a key file, F on the vault's akdbx files.
READ_EXECUTE = 0x001200A9
READ = 0x00120089
MODIFY = 0x001301BF
FULL = 0x001F01FF
INHERIT = 3  # objects and folders
SYSTEM = 'S-1-5-18'
# --vault-place move: the broker account's copy of the vault (and of its key file) in folders of its profile. The
# account owns them; SYSTEM and administrators (who run isolate and --undo) keep full access, nobody else has any.
MOVED_FOLDER = 'O:{sid}D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
MOVED_FILE = 'O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)'
ADMINISTRATORS = 'S-1-5-32-544'
COPY_CHUNK = 1 << 20
TASK_RUNNING = 4
NO_SUCH_TASK = -2147024894  # 0x80070002
NO_TASK = {'present': False, 'enabled': False, 'running': False}
TAILSCALE_REFUSAL = (
    'Tailscale access cannot be isolated on Windows: Tailscale Serve forwards the page to a loopback port, and a '
    'program of your user can take that port while the broker is stopped. Use --access relay (the default here).')


def account_name(user, sid):
    """The broker account of ``user``: akdbx-USER, or akdbx- and a digest of the SID for a name that does not fit.

    The name is also the service name and the pipe name, so it keeps to letters, digits and hyphens, and it does
    not end like the broker's capture or SSH agent pipe (another user's broker would take that name).
    """
    name = 'akdbx-' + user.lower()
    if ACCOUNT_PART.fullmatch(user) and not name.endswith(('-capture', AGENT_SUFFIX)):
        return name
    return digest_name(sid)


def ours(service, record):
    """The service has the mark, or the command line that the record wrote before it created the service."""
    return SERVICE_MARKER in service['description'] or bool(
        record and record.get('service_command') and service['command'] == record['service_command'])


RECORDED_ACCOUNT = re.compile(r'akdbx-[a-z0-9-]{1,14}')


def digest_name(sid):
    return 'akdbx-' + hashlib.sha256(sid.encode()).hexdigest()[:12]


def write_file(path, data):
    """Replace a file with these bytes (text as UTF-8, as it is: no newline translation)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new')
    temporary.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))
    os.replace(temporary, path)


def command_line(argv):
    return subprocess.list2cmdline([str(part) for part in argv])


def wheel_version(path):
    """The version in the METADATA of an akdbx wheel, or None (pip refuses a wheel without one)."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as wheel:
            names = [name for name in wheel.namelist() if re.fullmatch(r'akdbx-[^/]+\.dist-info/METADATA', name)]
            text = wheel.read(names[0])[:65536].decode('utf-8', 'replace') if len(names) == 1 else ''
    except (OSError, ValueError, zipfile.BadZipFile):
        return None
    found = re.search(r'^Version: *(\S+)', text, re.M)
    return found.group(1) if found else None


def at_least(version, wanted):
    """An akdbx of ``version`` is ``wanted`` (a tuple) or newer; an unknown version counts as this akdbx."""
    found = re.match(r'(\d+)\.(\d+)\.(\d+)', version or '')
    return not found or tuple(map(int, found.groups())) >= wanted


def has_cdp_route(version):
    """A broker in its own account on Windows of this version takes the CLI's Chrome connection (0.84.0)."""
    return at_least(version, (0, 84, 0))


def service_argv(python, lib, pipe, vault, client_sid, keyfile=None, ssh_agent=False, agent_pipe=None, *,
                 cdp_profile=None, default_route='extension', sinks=None):
    """The service's command line: the installed akdbx, the vault in place, the relay origin, the fill routes, the
    SSH agent (at ``agent_pipe`` when its default name is taken), the copy of the sink configuration (``sinks``)."""
    argv = [str(python), '-I', '-S', '-c', SERVICE_BOOT, str(lib), '--socket', pipe,
            'serve', str(vault), '--client-sid', client_sid, '--relay', '--default-fill-route', default_route]
    if cdp_profile is not None:
        # Only a path for the capabilities: the broker account never opens it (devtools_handoff).
        argv += ['--password-browser-profile', str(cdp_profile), '--card-browser-profile', str(cdp_profile)]
    if keyfile is not None:
        argv += ['--keyfile', str(keyfile)]
    if ssh_agent:
        argv += ['--ssh-agent'] + (['--ssh-agent-socket', agent_pipe] if agent_pipe else [])
    if sinks is not None:
        argv += ['--secret-sinks', str(sinks)]
    return argv


# The broker account's copy of the user's sink configuration, in its install folder: administrators change it, the
# broker account reads it (serve --secret-sinks; windows_security.check_acl trusts both).
SINKS_NAME = 'sinks.json'


class Paths:
    """Program Files locations; a test points them into a temporary folder."""

    def __init__(self, program_files):
        self.root = Path(program_files) / 'akdbx'
        self.trust_dir = self.root / 'trust'
        self.records = self.root / 'isolated'

    def trust(self, sid):
        return self.trust_dir / f'client-{sid}.json'

    def record(self, sid):
        return self.records / f'{sid}.json'

    def install(self, account):
        return self.root / account


class Completed:
    def __init__(self, returncode, stdout='', stderr=''):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


# ----- the Windows calls ----------------------------------------------------

class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [('cb', W.DWORD), ('lpReserved', W.LPWSTR), ('lpDesktop', W.LPWSTR), ('lpTitle', W.LPWSTR),
                ('dwX', W.DWORD), ('dwY', W.DWORD), ('dwXSize', W.DWORD), ('dwYSize', W.DWORD),
                ('dwXCountChars', W.DWORD), ('dwYCountChars', W.DWORD), ('dwFillAttribute', W.DWORD),
                ('dwFlags', W.DWORD), ('wShowWindow', W.WORD), ('cbReserved2', W.WORD),
                ('lpReserved2', ctypes.c_void_p), ('hStdInput', W.HANDLE), ('hStdOutput', W.HANDLE),
                ('hStdError', W.HANDLE)]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [('hProcess', W.HANDLE), ('hThread', W.HANDLE), ('dwProcessId', W.DWORD), ('dwThreadId', W.DWORD)]


def entries_after(descriptor, sid, mask, inherit, *, grant=True):
    """The access list of ``descriptor`` (in memory) after ``sid`` gets ``mask``, or loses its explicit entries.

    Returns a new descriptor with that list and the protection of the old one, and whether the change must go to
    the files below (an inheritable entry given or taken away); None when there is nothing to change. An item
    with no list at all (no access control) is left alone.
    """
    import win32security
    acl = descriptor.GetSecurityDescriptorDacl()
    if acl is None:
        return None
    own = [ace for ace in (acl.GetAce(index) for index in range(acl.GetAceCount()))
           if win32security.ConvertSidToStringSid(ace[2]) == sid and not ace[0][1] & win32security.INHERITED_ACE]
    if not grant and not own:
        return None
    below = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    goes_below = bool(inherit & below) if grant else any(ace[0][1] & below for ace in own)
    trustee = {'TrusteeForm': win32security.TRUSTEE_IS_SID, 'TrusteeType': win32security.TRUSTEE_IS_USER,
               'Identifier': win32security.ConvertStringSidToSid(sid)}
    # pywin32 changes the list in place (and returns None).
    acl.SetEntriesInAcl([{'AccessPermissions': mask if grant else 0,
                          'AccessMode': win32security.GRANT_ACCESS if grant else win32security.REVOKE_ACCESS,
                          'Inheritance': inherit, 'Trustee': trustee}])
    written = win32security.SECURITY_DESCRIPTOR()
    written.SetSecurityDescriptorDacl(1, acl, 0)
    kept = win32security.SE_DACL_PROTECTED | win32security.SE_DACL_AUTO_INHERITED
    written.SetSecurityDescriptorControl(kept, descriptor.GetSecurityDescriptorControl()[0] & kept)
    return written, goes_below


@contextmanager
def privileges(*names):
    """Enable privileges of this administrator's token for a block; put back the earlier state after it."""
    import win32api
    import win32con
    import win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(),
                                           win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY)
    try:
        wanted = [(win32security.LookupPrivilegeValue(None, name), win32security.SE_PRIVILEGE_ENABLED)
                  for name in names]
        previous = win32security.AdjustTokenPrivileges(token, False, wanted)
        try:
            yield
        finally:
            if previous:  # only the privileges that this call changed
                win32security.AdjustTokenPrivileges(token, False, previous)
    finally:
        token.Close()


class Host:
    """The Windows calls of the command; a test replaces it."""

    # -- who
    def elevated(self):
        import win32api
        import win32con
        import win32security
        token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            return bool(win32security.GetTokenInformation(token, win32security.TokenElevation))
        finally:
            token.Close()

    def current_user(self):
        from .windows_security import current_identity
        return self.user_name(current_identity()[0])

    def console_user(self):
        """``DOMAIN\\name`` of the user at this computer's console, or None."""
        import win32ts
        session = win32ts.WTSGetActiveConsoleSessionId()
        if session == 0xFFFFFFFF:
            return None
        try:
            name = win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, session,
                                                      win32ts.WTSUserName)
            domain = win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, session,
                                                        win32ts.WTSDomainName)
        except Exception:
            return None
        return f'{domain}\\{name}' if name else None

    def lookup(self, name):
        """(SID, kind) of an account name, or None."""
        import pywintypes
        import win32security
        try:
            sid, _, kind = win32security.LookupAccountName(None, name)
        except pywintypes.error:
            return None
        return win32security.ConvertSidToStringSid(sid), kind

    def user_name(self, sid):
        """``DOMAIN\\name`` of a SID."""
        import win32security
        name, domain, _ = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid(sid))
        return f'{domain}\\{name}'

    def profile(self, sid):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\' + sid) as key:
                value, _ = winreg.QueryValueEx(key, 'ProfileImagePath')
        except OSError:
            return None
        return Path(os.path.expandvars(value))

    def is_administrator(self, user):
        import win32net
        import win32security
        admins = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid('S-1-5-32-544'))[0]
        try:
            return admins in win32net.NetUserGetLocalGroups(None, user, 1)  # LG_INCLUDE_INDIRECT
        except Exception:
            return False

    def uac_always_notify(self):
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System') as key:
                values = {name: winreg.QueryValueEx(key, name)[0]
                          for name in ('EnableLUA', 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop')}
        except OSError:
            return False
        return values == {'EnableLUA': 1, 'ConsentPromptBehaviorAdmin': 2, 'PromptOnSecureDesktop': 1}

    def program_files(self):
        from .windows_security import program_files
        return program_files()

    # -- the broker account
    def account(self, name):
        """{'comment', 'sid'} of a local account, or None."""
        import pywintypes
        import win32net
        try:
            info = win32net.NetUserGetInfo(None, name, 1)
        except pywintypes.error as exc:
            if exc.winerror == 2221:  # NERR_UserNotFound
                return None
            raise
        found = self.lookup(name)
        return {'comment': info.get('comment') or '', 'sid': found[0] if found else None}

    def create_account(self, name, password, comment):
        import pywintypes
        import win32net
        import win32netcon
        import win32security
        win32net.NetUserAdd(None, 1, {
            'name': name, 'password': password, 'priv': win32netcon.USER_PRIV_USER, 'home_dir': None,
            'comment': comment, 'script_path': None,
            'flags': win32netcon.UF_SCRIPT | win32netcon.UF_DONT_EXPIRE_PASSWD | win32netcon.UF_PASSWD_CANT_CHANGE})
        users = win32security.LookupAccountSid(None, win32security.ConvertStringSidToSid('S-1-5-32-545'))[0]
        try:
            win32net.NetLocalGroupAddMembers(None, users, 3, [{'domainandname': name}])
        except pywintypes.error as exc:
            if exc.winerror != 1378:  # ERROR_MEMBER_IN_ALIAS
                raise

    def set_password(self, name, password):
        import win32net
        win32net.NetUserSetInfo(None, name, 1003, {'password': password})

    def grant_service_logon(self, sid):
        import win32security
        policy = win32security.LsaOpenPolicy(None, win32security.POLICY_ALL_ACCESS)
        try:
            win32security.LsaAddAccountRights(policy, win32security.ConvertStringSidToSid(sid),
                                              ['SeServiceLogonRight'])
        finally:
            win32security.LsaClose(policy)

    def hide_account(self, name):
        import winreg
        path = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList'
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, 0)

    # -- the service
    @contextmanager
    def _service(self, name, access):
        import win32service
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
        try:
            handle = win32service.OpenService(manager, name, access)
            try:
                yield handle
            finally:
                win32service.CloseServiceHandle(handle)
        finally:
            win32service.CloseServiceHandle(manager)

    def service(self, name):
        """{'command', 'account', 'description', 'state'} of a service, or None."""
        import pywintypes
        import win32service
        try:
            with self._service(name, win32service.SERVICE_QUERY_CONFIG | win32service.SERVICE_QUERY_STATUS) as handle:
                config = win32service.QueryServiceConfig(handle)
                description = win32service.QueryServiceConfig2(handle, win32service.SERVICE_CONFIG_DESCRIPTION)
                return {'command': config[3], 'account': config[7], 'description': description or '',
                        'state': win32service.QueryServiceStatus(handle)[1]}
        except pywintypes.error as exc:
            if exc.winerror == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
                return None
            raise

    def write_service(self, name, *, display, description, command, account, password):
        import pywintypes
        import win32service
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ALL_ACCESS)
        try:
            try:
                handle = win32service.OpenService(manager, name, win32service.SERVICE_ALL_ACCESS)
            except pywintypes.error as exc:
                if exc.winerror != 1060:
                    raise
                handle = win32service.CreateService(
                    manager, name, display, win32service.SERVICE_ALL_ACCESS, win32service.SERVICE_WIN32_OWN_PROCESS,
                    win32service.SERVICE_AUTO_START, win32service.SERVICE_ERROR_NORMAL, command, None, 0, None,
                    account, password)
            else:
                win32service.ChangeServiceConfig(
                    handle, win32service.SERVICE_NO_CHANGE, win32service.SERVICE_AUTO_START,
                    win32service.SERVICE_NO_CHANGE, command, None, 0, None, account, password, display)
            try:
                win32service.ChangeServiceConfig2(handle, win32service.SERVICE_CONFIG_DESCRIPTION, description)
                # A crash restarts the broker; a refusal (the service reports it stopped) does not.
                win32service.ChangeServiceConfig2(handle, win32service.SERVICE_CONFIG_FAILURE_ACTIONS, {
                    'ResetPeriod': 86400, 'RebootMsg': None, 'Command': None,
                    'Actions': [(win32service.SC_ACTION_RESTART, 10000)] * 3})
            finally:
                win32service.CloseServiceHandle(handle)
        finally:
            win32service.CloseServiceHandle(manager)

    def set_service_password(self, name, account, password):
        import win32service
        with self._service(name, win32service.SERVICE_CHANGE_CONFIG) as handle:
            win32service.ChangeServiceConfig(
                handle, win32service.SERVICE_NO_CHANGE, win32service.SERVICE_NO_CHANGE,
                win32service.SERVICE_NO_CHANGE, None, None, 0, None, account, password, None)

    def service_state(self, name):
        import win32service
        with self._service(name, win32service.SERVICE_QUERY_STATUS) as handle:
            return win32service.QueryServiceStatus(handle)[1]

    def start_service(self, name):
        import win32service
        with self._service(name, win32service.SERVICE_START) as handle:
            win32service.StartService(handle, None)

    def stop_service(self, name, timeout=STOP_TIMEOUT):
        import pywintypes
        import win32service
        with self._service(name, win32service.SERVICE_STOP | win32service.SERVICE_QUERY_STATUS) as handle:
            deadline = time.monotonic() + timeout
            asked = False
            while True:
                state = win32service.QueryServiceStatus(handle)[1]
                if state == win32service.SERVICE_STOPPED:
                    return
                if not asked and state != win32service.SERVICE_STOP_PENDING:
                    try:
                        win32service.ControlService(handle, win32service.SERVICE_CONTROL_STOP)
                        asked = True
                    except pywintypes.error as exc:
                        # 1061: it cannot take the control yet (it is starting): ask again in a moment.
                        if exc.winerror == 1062:  # not started
                            return
                        if exc.winerror != 1061:
                            raise
                if time.monotonic() > deadline:
                    raise Refusal(f'the service {name} did not stop within {timeout} seconds')
                time.sleep(0.5)

    def delete_service(self, name):
        import win32con
        import win32service
        with self._service(name, win32con.DELETE) as handle:  # win32service has no DELETE
            win32service.DeleteService(handle)

    # -- the user's logon task
    def _task(self, name):
        import pythoncom
        import pywintypes
        import win32com.client
        pythoncom.CoInitialize()
        scheduler = win32com.client.Dispatch('Schedule.Service')
        scheduler.Connect()
        try:
            return scheduler.GetFolder('\\').GetTask(name)
        except pywintypes.com_error as exc:
            # 0x80070002 (no such task), also inside DISP_E_EXCEPTION, as the scheduler's IDispatch reports it.
            if NO_SUCH_TASK in (exc.hresult, (exc.excepinfo or (None,) * 6)[5]):
                return None
            raise

    def task(self, name):
        """{'enabled', 'running', 'user', 'description'} of a task in the root folder, or None."""
        task = self._task(name)
        if task is None:
            return None
        return {'enabled': bool(task.Enabled), 'running': task.State == TASK_RUNNING,
                'user': str(task.Definition.Principal.UserId or ''),
                'description': str(task.Definition.RegistrationInfo.Description or '')}

    def stop_task(self, name):
        task = self._task(name)
        if task is not None:
            task.Stop(0)

    def enable_task(self, name, enabled):
        task = self._task(name)
        if task is not None:
            task.Enabled = enabled

    def run_task(self, name):
        self._task(name).Run(None)

    def pipes(self):
        try:
            return os.listdir(PIPE_PREFIX)
        except OSError:
            return []

    # -- commands
    def run(self, argv, *, timeout=120):
        return subprocess.run([str(part) for part in argv], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding='utf-8', errors='replace', timeout=timeout, check=False,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

    def run_as(self, account, password, argv, *, timeout=120):
        """Run ``argv`` as the broker account (CreateProcessWithLogonW, with its profile); capture its output.

        The output goes to files that this process opened, so the account needs no access to them.
        """
        import pywintypes
        import win32api
        import win32con
        import win32event
        import win32file
        folder = tempfile.mkdtemp(prefix='akdbx-isolate-run-')
        handles = []
        try:
            attributes = pywintypes.SECURITY_ATTRIBUTES()
            attributes.bInheritHandle = True

            def open_file(path, access, creation):
                handle = win32file.CreateFile(path, access, win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE,
                                              attributes, creation, 0, None)
                handles.append(handle)
                return handle
            out = open_file(os.path.join(folder, 'out'), win32con.GENERIC_WRITE, win32con.CREATE_ALWAYS)
            err = open_file(os.path.join(folder, 'err'), win32con.GENERIC_WRITE, win32con.CREATE_ALWAYS)
            nul = open_file('NUL', win32con.GENERIC_READ, win32con.OPEN_EXISTING)
            function = ctypes.WinDLL('advapi32', use_last_error=True).CreateProcessWithLogonW
            function.argtypes = [W.LPCWSTR, W.LPCWSTR, W.LPCWSTR, W.DWORD, W.LPCWSTR, W.LPWSTR, W.DWORD,
                                 ctypes.c_void_p, W.LPCWSTR, ctypes.POINTER(_STARTUPINFOW),
                                 ctypes.POINTER(_PROCESS_INFORMATION)]
            function.restype = W.BOOL
            # STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES, hidden.
            startup = _STARTUPINFOW(cb=ctypes.sizeof(_STARTUPINFOW), dwFlags=0x101, wShowWindow=0,
                                    hStdInput=int(nul), hStdOutput=int(out), hStdError=int(err))
            info = _PROCESS_INFORMATION()
            command = ctypes.create_unicode_buffer(command_line(argv))
            # LOGON_WITH_PROFILE; CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT.
            if not function(account, '.', password, 1, None, command, 0x410, None,
                            os.environ.get('SystemRoot', 'C:\\Windows'), ctypes.byref(startup), ctypes.byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            process = pywintypes.HANDLE(info.hProcess)
            win32api.CloseHandle(info.hThread)
            for handle in handles:
                handle.Close()
            handles.clear()
            try:
                if win32event.WaitForSingleObject(process, int(timeout * 1000)) != win32event.WAIT_OBJECT_0:
                    win32api.TerminateProcess(process, 1)
                    win32event.WaitForSingleObject(process, 10000)
                    raise subprocess.TimeoutExpired(argv, timeout)
                code = win32process_exit_code(process)
            finally:
                process.Close()

            def text(name):
                with open(os.path.join(folder, name), 'rb') as stream:
                    return stream.read(1 << 20).decode('utf-8', 'replace')
            return Completed(code, text('out'), text('err'))
        finally:
            for handle in handles:
                handle.Close()
            shutil.rmtree(folder, ignore_errors=True)

    # -- files
    def read_private(self, path, limit=STATE_LIMIT):
        """Read a file private to another account, as an administrator can with the backup privilege."""
        import pywintypes
        import win32con
        import win32file
        with privileges('SeBackupPrivilege'):
            try:
                handle = win32file.CreateFile(str(path), win32con.GENERIC_READ, win32con.FILE_SHARE_READ, None,
                                              win32con.OPEN_EXISTING, win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
            except pywintypes.error as exc:
                if exc.winerror in (2, 3):
                    raise FileNotFoundError(str(path)) from None
                raise
        try:
            data = win32file.ReadFile(handle, limit + 1)[1]
        finally:
            handle.Close()
        if len(data) > limit:
            raise ValueError(f'{path} is too large')
        return bytes(data)

    def read_machine(self, path, limit=STATE_LIMIT):
        from .windows_security import read_machine_file
        return read_machine_file(path, limit=limit)

    def write_machine(self, path, data):
        """Write a file under Program Files (it takes the folder's access list: administrators change it)."""
        write_file(path, data)
        self.read_machine(path)  # the file and its folders pass the checks of the CLI

    def remove_machine(self, path):
        Path(path).unlink()

    def make_folder(self, path, sddl):
        """Create the folder ``path`` (its parent exists) with this owner and access list."""
        path = Path(path)
        path.mkdir()
        with self.exact(path, write=True) as handle:
            if handle is None:
                raise PermissionError(f'{path} is a link or leads to another place')
            self.set_security(handle, sddl)

    def copy_file(self, source, target, sddl):
        """Copy ``source`` (read with the backup privilege, through no link) to ``target`` with this owner and access
        list: the complete file under the new name (it replaces an earlier file of that name), or nothing.

        Until the copy has its name, it and the file that it replaces let administrators in: the rename needs that
        access to both, also in a private folder of another user (the merge folders of the desktop user's broker).
        The copy then takes its own access list.
        """
        import win32con
        import win32file
        target = Path(target)
        temporary = target.with_name('.akdbx-copy-' + secrets.token_hex(8))
        owner = sddl[2:sddl.index('D:')]
        staging = f'O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;BA)(A;;FA;;;SY)'
        restore = None  # the access list of the file that the copy replaces, before the administrators' entry
        try:
            with self.exact(source, read=True) as handle:
                if handle is None or self.is_directory(handle):
                    raise PermissionError(f'{source} is not a file (or it is a link or leads to another place)')
                read_only = win32file.GetFileInformationByHandle(handle)[0] & win32con.FILE_ATTRIBUTE_READONLY
                with open(temporary, 'xb') as stream:
                    while True:
                        chunk = win32file.ReadFile(handle, COPY_CHUNK)[1]
                        if not chunk:
                            break
                        stream.write(chunk)
                    stream.flush()
                    os.fsync(stream.fileno())
            with self.exact(temporary, write=True) as handle:
                if handle is None:
                    raise PermissionError(f'{temporary} is a link or leads to another place')
                self.set_security(handle, staging)
            if read_only:  # a read-only vault stays read-only (the broker does not save it), as in place
                win32file.SetFileAttributes(str(temporary), win32con.FILE_ATTRIBUTE_READONLY)
            if os.path.lexists(target):
                with self.exact(target, write=True) as handle:
                    if handle is not None:
                        before = self.security(handle)
                        if self.change_entries(handle, ADMINISTRATORS, FULL, 0):
                            restore = before
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            except OSError:
                try:
                    os.chmod(temporary, 0o600)  # a read-only copy: clear the attribute, then remove it
                    os.unlink(temporary)
                except OSError:
                    pass
            if restore is not None:  # the earlier file stays, with its own access list
                try:
                    with self.exact(target, write=True) as handle:
                        if handle is not None:
                            self.set_security(handle, restore)
                except Exception:
                    pass
            raise
        with self.exact(target, write=True) as handle:
            if handle is None:
                raise PermissionError(f'{target} is a link or leads to another place')
            self.set_security(handle, sddl)

    def digest(self, path):
        """The SHA-256 of a file, read with the backup privilege through no link."""
        import win32file
        found = hashlib.sha256()
        with self.exact(path, read=True) as handle:
            if handle is None:
                raise PermissionError(f'{path} is a link or leads to another place')
            while True:
                chunk = win32file.ReadFile(handle, COPY_CHUNK)[1]
                if not chunk:
                    return found.digest()
                found.update(chunk)

    def rename(self, path, new):
        os.rename(path, new)

    def write_account_file(self, path, data, sid):
        """Replace a file that SYSTEM and administrators change and the account ``sid`` only reads (its access
        list is set before the file takes its name)."""
        path = Path(path)
        temporary = path.with_name(path.name + '.new')
        temporary.write_bytes(data)
        with self.exact(temporary, write=True) as handle:
            if handle is None:
                raise PermissionError(f'{temporary} is a link')
            self.set_security(handle, f'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sid})')
        os.replace(temporary, path)

    def machine_problem(self, path, *, folders=()):
        """Why ``path`` (and the named folders in it) could be changed by an ordinary account, or None."""
        import pywintypes
        import win32con
        import win32file
        import ntsecuritycon
        from .windows_security import FILE_FLAG_OPEN_REPARSE_POINT, check_machine_acl
        path = Path(os.path.abspath(path))
        chain = [Path(path.anchor)]
        for part in path.parts[1:]:
            chain.append(chain[-1] / part)
        # The folder of ``path`` and ``path`` itself let no ordinary account add or change anything; the folders
        # above them may let one add a subfolder (C:\ does), which cannot replace them.
        checks = [(item, index < len(chain) - 2, False) for index, item in enumerate(chain)]
        checks += [(path.parent / name, False, True) for name in folders]
        for item, ancestor, optional in checks:
            try:
                handle = win32file.CreateFile(
                    str(item), ntsecuritycon.FILE_READ_ATTRIBUTES | win32con.READ_CONTROL,
                    win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE, None, win32con.OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
            except pywintypes.error as exc:
                if optional and exc.winerror in (2, 3):
                    continue
                return f'{item} cannot be opened (Windows error {exc.winerror})'
            try:
                if win32file.GetFileInformationByHandle(handle)[0] & win32con.FILE_ATTRIBUTE_REPARSE_POINT:
                    return f'{item} is a link'
                check_machine_acl(handle, ancestor=ancestor)
            except PermissionError:
                return f'{item} can be changed by an account other than the system and administrators'
            finally:
                handle.Close()
        return None

    @contextmanager
    def exact(self, path, *, write=False, read=False):
        """A handle of ``path`` that follows no link, or None when the path is a link or leads elsewhere.

        Opened with the backup (and, to write, restore) privilege: the files of another account too. ``read``
        also opens it to read the file's data.
        """
        import pywintypes
        import win32con
        import win32file
        from .windows_security import FILE_FLAG_OPEN_REPARSE_POINT
        access = (win32con.READ_CONTROL | (win32con.WRITE_DAC | win32con.WRITE_OWNER if write else 0) | 0x80
                  | (win32con.GENERIC_READ if read else 0))
        names = ('SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege') if write else \
            ('SeBackupPrivilege',)
        with privileges(*names):
            try:
                handle = win32file.CreateFile(
                    str(path), access, win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                    None, win32con.OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | win32con.FILE_FLAG_BACKUP_SEMANTICS, None)
            except pywintypes.error as exc:
                if exc.winerror in (2, 3):
                    yield None
                    return
                raise
            try:
                info = win32file.GetFileInformationByHandle(handle)
                final = win32file.GetFinalPathNameByHandle(handle, 0)
                if final.startswith('\\\\?\\') and not final.startswith('\\\\?\\UNC\\'):
                    final = final[4:]
                same = os.path.normcase(final) == os.path.normcase(os.path.abspath(path))
                if info[0] & win32con.FILE_ATTRIBUTE_REPARSE_POINT or not same:
                    yield None
                else:
                    yield handle
            finally:
                handle.Close()

    def read_handle(self, handle, limit):
        import win32file
        data = win32file.ReadFile(handle, limit + 1)[1]
        if len(data) > limit:
            raise ValueError('the file is too large')
        return bytes(data)

    def same_file(self, first, second):
        """True when both paths open the same file or folder (the volume and the file index: the file system's own
        name rule); False when one is gone, a link, or cannot be opened."""
        import pywintypes
        import win32file
        try:
            with self.exact(first) as one, self.exact(second) as two:
                if one is None or two is None:
                    return False
                ids = [win32file.GetFileInformationByHandle(handle) for handle in (one, two)]
                return all(item[4] == ids[0][4] and item[8:10] == ids[0][8:10] for item in ids)
        except pywintypes.error:
            return False

    def is_directory(self, handle):
        import win32con
        import win32file
        return bool(win32file.GetFileInformationByHandle(handle)[0] & win32con.FILE_ATTRIBUTE_DIRECTORY)

    def owner(self, handle):
        import win32security
        descriptor = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                                                   win32security.OWNER_SECURITY_INFORMATION)
        return win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())

    def security(self, handle):
        """The owner and access list of a handle, as SDDL."""
        import win32security
        what = win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
        descriptor = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT, what)
        return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor, win32security.SDDL_REVISION_1, what)

    def set_security(self, handle, sddl):
        import win32security
        descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
        protected = descriptor.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
        what = (win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION
                | (win32security.PROTECTED_DACL_SECURITY_INFORMATION if protected
                   else win32security.UNPROTECTED_DACL_SECURITY_INFORMATION))
        win32security.SetSecurityInfo(handle, win32security.SE_FILE_OBJECT, what,
                                      descriptor.GetSecurityDescriptorOwner(), None,
                                      descriptor.GetSecurityDescriptorDacl(), None)

    def change_entries(self, handle, sid, mask, inherit, *, grant=True):
        """Grant ``sid`` the rights (merged with its entries), or take away all its explicit entries.

        Only an inheritable entry, given or taken away, goes to the files below: Windows then rewrites the access
        list of every file under the folder, which for the user's own folder is the whole profile. An entry for
        this item alone is written on the handle as it is, and the item keeps its inheritance (on or off).
        """
        import win32security
        descriptor = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                                                   win32security.DACL_SECURITY_INFORMATION)
        changed = entries_after(descriptor, sid, mask, inherit, grant=grant)
        if changed is None:
            return False
        written, below = changed
        if below:
            protected = written.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED
            win32security.SetSecurityInfo(
                handle, win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION
                | (win32security.PROTECTED_DACL_SECURITY_INFORMATION if protected
                   else win32security.UNPROTECTED_DACL_SECURITY_INFORMATION),
                None, None, written.GetSecurityDescriptorDacl(), None)
        else:
            win32security.SetKernelObjectSecurity(handle, win32security.DACL_SECURITY_INFORMATION, written)
        return True

    def has_entry(self, handle, sid, mask, inherit):
        """``sid`` has an explicit entry with at least ``mask``, for this item and (``inherit``) the items below."""
        import win32security
        acl = win32security.GetSecurityInfo(handle, win32security.SE_FILE_OBJECT,
                                            win32security.DACL_SECURITY_INFORMATION).GetSecurityDescriptorDacl()
        if acl is None:
            return False
        for index in range(acl.GetAceCount()):
            (kind, flags), rights, who = acl.GetAce(index)[:3]
            # The flags must be exactly the scope asked for: not inherit-only, not for this folder alone.
            if (kind == win32security.ACCESS_ALLOWED_ACE_TYPE and not flags & win32security.INHERITED_ACE
                    and flags & 0x0F == inherit and win32security.ConvertSidToStringSid(who) == sid
                    and rights & mask == mask):
                return True
        return False

    def names(self, folder):
        """The names in a folder (with the backup privilege: also a folder private to another account)."""
        with privileges('SeBackupPrivilege'):
            return os.listdir(folder)


def win32process_exit_code(process):
    import win32process
    return win32process.GetExitCodeProcess(process)


def default_python():
    """The Python of this command, when it is not the copy in a virtual environment."""
    return Path(getattr(sys, '_base_executable', None) or sys.executable)


# ----- the run --------------------------------------------------------------

class WindowsIsolation:
    def __init__(self, args, *, host=None, paths=None, sleep=time.sleep, fetch=None, out=sys.stdout):
        self.args, self.host = args, host or Host()
        self.paths = paths
        self.sleep, self.out = sleep, out
        self.fetch = fetch or self._fetch
        self.dry = bool(args.dry_run)
        self.changes, self.notes, self.next = [], [], []
        self.recorded = self.transition = self.restart_pending = self.completed = self.fresh = False
        self.applied_routes = None  # [CDP profile, default route] of the last run whose service started
        self.broker_version = None  # of the akdbx that this run leaves installed (plan_install)
        self.relay_changed = self.ssh_agent = self.agent_failed = False
        self.sinks_source = self.sinks_data = self.sinks_shown = None  # the user's sink configuration and its bytes
        self.cdp_profile, self.default_route = None, 'extension'
        self.needed_folders = set()
        self.install_needed = False
        self.previous = None
        self.task_before = dict(NO_TASK)
        self.task_now = dict(NO_TASK)
        self.trust_before = None
        self.granted = []
        self.vault_sddl = None
        self.moved = False  # --vault-place move: the broker account has its complete copy
        self.remind_access = False  # a changed placement took the account's access to outside folders away
        self.served_vault = self.served_key = None  # the files that the broker opens
        self.service_command = None
        self.password = None
        self.account_sid = None
        self.origin = None
        self.wheel_path = self.workdir = None
        self.python_version = None
        self.installed_with = None

    # -- output
    def say(self, text):
        if not self.args.json:
            # A file or a pipe takes the system's code page: a character of a name outside it is shown as \uXXXX.
            encoding = getattr(self.out, 'encoding', None) or 'utf-8'
            print(text.encode(encoding, 'backslashreplace').decode(encoding), file=self.out, flush=True)

    def change(self, text, action=None):
        self.changes.append(text)
        self.say(('would ' if self.dry else '') + text)
        if action is not None and not self.dry:
            return action()
        return None

    def note(self, text):
        self.notes.append(text)
        self.say('note: ' + text)

    # -- who and what
    def resolve(self):
        if not self.host.elevated():
            raise Refusal('run akdbx isolate as an administrator: in a terminal that you opened with "Run as '
                          'administrator"')
        if self.paths is None:
            self.paths = Paths(self.host.program_files())
        name = self.args.user or self.host.console_user() or self.host.current_user()
        found = self.host.lookup(name)
        if found is None:
            raise Refusal(f'no user "{name}"')
        self.user_sid, kind = found
        from .windows_security import account_sid
        try:
            account_sid(self.user_sid)
        except ValueError:
            raise Refusal(f'{name} is not a user account') from None
        if kind != 1:  # SidTypeUser
            raise Refusal(f'{name} is not a user account')
        self.user = self.host.user_name(self.user_sid)
        self.short = self.user.split('\\')[-1]
        self.profile = self.host.profile(self.user_sid)
        if self.profile is None:
            raise Refusal(f'{self.user} has no profile on this computer: log on as {self.user} once, then run this '
                          'again')
        recorded = self.load_record()
        if recorded is not None and RECORDED_ACCOUNT.fullmatch(str(recorded.get('account'))):
            self.account = recorded['account']  # the broker of an earlier run, also after a rename
        else:
            self.account = account_name(self.short, self.user_sid)
        if self.others_broker(self.account):
            # The broker of another desktop user with the same short name (a local and a domain account), also one
            # that took the name after a run of this user stopped before it made its account.
            self.account = digest_name(self.user_sid)
        self.service_name = self.account
        self.pipe = PIPE_PREFIX + self.account
        self.install_dir = self.paths.install(self.account)
        self.lib = self.install_dir / 'lib'

    def others_broker(self, name):
        """An account of that name exists, and akdbx isolate made it for another desktop user."""
        existing = self.host.account(name)
        return (existing is not None and ACCOUNT_MARKER in existing['comment']
                and f'({self.user_sid}, {ACCOUNT_MARKER})' not in existing['comment'])

    def absolute(self, value):
        text = str(value)
        if text == '~' or text.startswith(('~/', '~\\')):
            text = str(self.profile) + text[1:]
        return Path(os.path.normpath(os.path.abspath(text)))

    def saved_answers(self):
        path = self.profile / 'AppData' / 'Local' / 'akdbx' / 'setup.json'
        try:
            value = json.loads(self.host.read_private(path))
        except FileNotFoundError:
            return {}
        except Exception as exc:  # also pywintypes.error
            self.note(f'the saved setup answers in {path} are not used ({exc})')
            return {}
        return value if isinstance(value, dict) else {}

    def load_record(self):
        path = self.paths.record(self.user_sid)
        try:
            data = self.host.read_machine(path)
        except FileNotFoundError:
            return None
        except (PermissionError, ValueError):
            raise Refusal(f'{path} and its folders must belong to the system or Administrators, and no other '
                          'account may change them') from None
        try:
            record = json.loads(data)
        except ValueError:
            record = None
        if not isinstance(record, dict) or record.get('version') != RECORD_VERSION or record.get('os') != 'windows':
            raise Refusal(f'{path} is not a record of this version of akdbx isolate')
        return record

    def settings(self):
        record = self.previous = self.load_record()
        self.recorded = record is not None
        prior = record or {}
        saved = self.saved_answers()
        if self.args.access == 'tailscale' or self.args.tailscale_name or self.args.tailnet_port:
            raise Refusal(TAILSCALE_REFUSAL)
        if saved.get('access') in {'local', 'tailscale'} and record is None:
            self.note(f'akdbx setup chose {saved["access"]} access; the isolated broker uses the relay')
        self.place = self.args.vault_place or prior.get('vault_place') or 'keep'
        self.access = 'relay'

        def same(saved_vault):
            return saved_vault and self.same_path(self.absolute(saved_vault), self.vault)
        asked_key = None if self.args.no_keyfile else (self.absolute(self.args.keyfile) if self.args.keyfile
                                                         else None)
        vault = self.args.vault or prior.get('vault') or saved.get('vault')
        if not vault:
            raise Refusal('name the vault with --vault (akdbx setup saved none for this user)')
        self.vault = self.absolute(vault)
        # One decision for the key file, the spelling and the transition: the same file in other capitals.
        same_vault = record is not None and self.same_path(self.vault, record['vault'])
        if self.args.no_keyfile or asked_key is not None:
            self.keyfile = asked_key
        elif same_vault:
            self.keyfile = Path(record['keyfile']) if record.get('keyfile') else None
        else:
            saved_key = saved.get('keyfile') if same(saved.get('vault')) else None
            self.keyfile = self.absolute(saved_key) if saved_key else None
        if record is not None:
            # The same file in other capitals keeps the spelling of the earlier run: the service command, the install
            # and the record stay the same, and nothing restarts.
            if same_vault:
                self.vault = Path(record['vault'])
            if self.keyfile is not None and record.get('keyfile') and self.same_path(self.keyfile, record['keyfile']):
                self.keyfile = Path(record['keyfile'])
            # A new vault or vault place: the old placement goes back first. A new key file alone: in place, the vault
            # and its akdbx files stay with the broker (its merge records stay its own) and the entries that the run
            # no longer needs go (stale_entries); a moved vault is moved again with it, as on Linux.
            old_key = record.get('keyfile')
            same_key = (self.keyfile is None and not old_key
                        or self.keyfile is not None and bool(old_key) and self.same_path(self.keyfile, old_key))
            self.transition = (not same_vault or self.place != record.get('vault_place', 'keep')
                               or self.place == 'move' and not same_key)
            self.fresh = bool(record.get('given_back'))
            if self.place == 'move' and record.get('moved') and not (self.transition or self.fresh):
                self.moved = True
                self.served_vault = Path(record['served_vault'])
                self.served_key = Path(record['served_key']) if record.get('served_key') else None
        self.relay_url = prior.get('relay_url')
        self.asked_relay = self.args.relay_url or self.relay_url
        self.python_choice = (self.absolute(self.args.python) if self.args.python
                              else Path(prior.get('python') or default_python()))
        if prior.get('python') and self.same_path(self.python_choice, prior['python']):
            self.python_choice = Path(prior['python'])
        self.installed_with = prior.get('installed_with')
        self.origin = prior.get('origin')
        # As on Linux: --ssh-agent or --no-ssh-agent, else the last run, else what akdbx setup saved.
        ssh = self.args.ssh_agent
        self.ssh_agent = bool(ssh if ssh is not None else prior.get('ssh_agent', saved.get('ssh_agent')))
        # The agent pipe is the broker's pipe name plus -ssh. akdbx 0.82.0 could name another user's broker
        # USER-ssh, whose pipe has that name: then the agent takes a name from the SID digest, which no account has.
        self.agent_pipe = self.pipe + AGENT_SUFFIX
        if self.host.service(self.account + AGENT_SUFFIX) is not None:
            self.agent_pipe = PIPE_PREFIX + digest_name(self.user_sid) + AGENT_SUFFIX
        # The secret sinks: --secret-sinks FILE, else the last run's file; --no-secret-sinks removes them.
        sinks = self.args.secret_sinks
        if sinks is None:
            sinks = prior.get('secret_sinks')
            sinks = Path(sinks) if isinstance(sinks, str) and os.path.isabs(sinks) else None
        self.sinks_source = self.absolute(sinks) if sinks else None
        # The CDP route, as on Linux: the user's CLI connects to the Chrome of this profile and lends that connection
        # to the broker, which never opens the profile itself. The extension stays the default route when setup
        # paired it.
        if 'cdp_profile' in saved or 'browsers' in saved:
            cdp = saved.get('cdp_profile')  # setup saves None when the user declines a CDP profile
            self.cdp_profile = self.absolute(cdp) if isinstance(cdp, str) and cdp else None
            self.default_route = 'extension' if self.cdp_profile is None or saved.get('browsers') else 'cdp'
        else:
            # No setup answers to use: keep the routes of the last run.
            cdp = prior.get('cdp_profile')
            self.cdp_profile = Path(cdp) if isinstance(cdp, str) and os.path.isabs(cdp) else None
            route = prior.get('default_route')
            self.default_route = (route if route in {'cdp', 'extension'} and self.cdp_profile is not None
                                  else 'extension' if self.cdp_profile is None else 'cdp')

    # -- checks before the first change
    def check_file(self, path, what):
        with self.host.exact(path) as handle:
            if handle is None:
                raise Refusal(f'{path} must be the {what} itself: no link, and no link in a folder above it '
                              '(use its real path)')
            if self.host.is_directory(handle):
                raise Refusal(f'{path} is a folder, not the {what}')

    def check_marks(self):
        account = self.host.account(self.account)
        if account is not None and ACCOUNT_MARKER not in account['comment']:
            raise Refusal(f'the account {self.account} exists and was not made by akdbx isolate')
        service = self.host.service(self.service_name)
        if service is not None and not ours(service, self.previous):
            raise Refusal(f'the service {self.service_name} exists and was not made by akdbx isolate')
        return account, service

    def check_python(self):
        python = Path(os.path.abspath(self.python_choice))
        problem = self.host.machine_problem(python, folders=('Lib', 'DLLs'))
        if problem:
            raise Refusal(f'{problem}. The broker account runs this Python: use a Python for all users, installed '
                          'in a folder that only administrators can change (for example under Program Files), '
                          'with --python')
        result = self.host.run([python, '-I', '-c', PYTHON_VERSION], timeout=60)
        version = result.stdout.strip() if result.returncode == 0 else None
        try:
            new_enough = tuple(int(part) for part in version.split('.')[:2]) >= MIN_PYTHON
        except (AttributeError, ValueError):
            new_enough = False
        if not new_enough:
            raise Refusal(f'{python} is Python {version or "of an unknown version"}; akdbx needs Python 3.11 or '
                          'newer: name one with --python')
        if self.host.run([python, '-I', '-m', 'pip', '--version'], timeout=60).returncode != 0:
            raise Refusal(f'{python} has no pip; install Python with pip, or name another one with --python')
        self.python, self.python_version = python, version

    def installed_version(self):
        if not self.lib.is_dir():
            return None
        result = self.host.run([self.python, '-I', '-S', '-c',
                                SCRIPT.format(code='import akdbx; print(akdbx.__version__)'), self.lib], timeout=60)
        return result.stdout.strip() if result.returncode == 0 else None

    def _fetch(self, url, limit):
        import urllib.request
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - a fixed https URL
            data = response.read(limit + 1)
        if len(data) > limit:
            raise Refusal(f'{url} is larger than expected')
        return data

    def release_wheel(self, folder):
        name = f'akdbx-{__version__}-py3-none-any.whl'
        sums = self.fetch(RELEASE_URL.format(version=__version__, name='SHA256SUMS'), SUMS_LIMIT).decode()
        expected = next((line.split()[0] for line in sums.splitlines()
                         if len(line.split()) == 2 and line.split()[1].lstrip('*') == name), None)
        if not expected or not re.fullmatch(r'[0-9a-f]{64}', expected):
            raise Refusal(f'the release SHA256SUMS of {__version__} names no {name}')
        data = self.fetch(RELEASE_URL.format(version=__version__, name=name), WHEEL_LIMIT)
        if hashlib.sha256(data).hexdigest() != expected:
            raise Refusal(f'the downloaded {name} does not match the release SHA256SUMS; nothing was installed')
        path = Path(folder) / name
        path.write_bytes(data)
        return path

    def read_sinks(self):
        """The bytes of the user's sink configuration, checked as the helper and the broker check them."""
        from .windows_sinks import parse_config
        try:
            data = self.host.read_private(self.sinks_source, limit=SINKS_LIMIT)
        except FileNotFoundError:
            raise Refusal(f'{self.sinks_source} does not exist: give the sink configuration of your secret sink '
                          'helper (docs/secret-sinks.md), or --no-secret-sinks') from None
        except (OSError, ValueError) as exc:
            raise Refusal(f'{self.sinks_source} could not be read: {exc}') from None
        try:
            config = parse_config(data)
        except SinkError as exc:
            raise Refusal(f'{self.sinks_source}: {exc}') from None
        # The copy decides what the broker delivers where: the change names it, for the administrator to check.
        self.sinks_shown = ', '.join(f"{name} ({spec['field']} to {spec['path']})"
                                     for name, spec in sorted(config['sinks'].items())) or 'none'
        return data

    def plan_install(self):
        # Without --wheel the run leaves this akdbx installed: the release wheel, or the install that has it.
        self.broker_version = __version__ if self.args.wheel is None else wheel_version(self.absolute(self.args.wheel))
        self.check_python()
        wanted = [str(self.python), self.python_version]
        rebuild = self.installed_with != wanted
        if self.args.wheel is None and not rebuild and self.installed_version() == __version__:
            return
        if self.args.wheel is not None:
            self.wheel_path = self.absolute(self.args.wheel)
            if not self.wheel_path.is_file():
                raise Refusal(f'{self.wheel_path} is not a file')
        elif not self.dry:
            self.workdir = tempfile.mkdtemp(prefix='akdbx-isolate-')
            self.wheel_path = self.release_wheel(self.workdir)
        self.install_needed = True

    def user_pipes(self):
        prefix = f'akdbx-{self.user_sid}-'
        return sorted(name for name in self.host.pipes() if name.startswith(prefix))

    def task_is_mine(self, task):
        """akdbx setup made the task (its mark), for this user."""
        owner = task['user']
        return (SETUP_MARKER in task['description'] and bool(owner)
                and (owner == self.user_sid or owner.lower() in {self.user.lower(), self.short.lower()}))

    def task_state(self):
        task = self.host.task(TASK_NAME)
        if task is None:
            return dict(NO_TASK)
        if not self.task_is_mine(task):
            who = 'was not made by akdbx setup' if SETUP_MARKER not in task['description'] else \
                f'belongs to {task["user"] or "another user"}, not {self.user}'
            self.note(f'the logon task {TASK_NAME} {who}; it is left as it is')
            return dict(NO_TASK)
        return {'present': True, 'enabled': task['enabled'], 'running': task['running']}

    def preflight(self):
        self.check_marks()
        if not self.moved:  # the broker account has its copy: your files are not needed
            self.check_file(self.vault, 'vault')
            if self.keyfile is not None:
                self.check_file(self.keyfile, 'key file')
        if self.place == 'keep' and (self.vault.parent == self.profile or self.vault.parent == Path(self.vault.anchor)):
            raise Refusal(f'{self.vault}: put the vault in a folder of its own (the broker account gets change access '
                          'to the vault folder), not in your user folder or a drive root, or use --vault-place move')
        if self.sinks_source is not None:
            self.sinks_data = self.read_sinks()
        self.plan_install()
        if self.sinks_data is not None and not at_least(self.broker_version, (0, 85, 0)):
            # 0.79.0 to 0.84.0 refuse --secret-sinks in their own account: the service would not start.
            raise Refusal(f'the broker that this run installs ({self.broker_version}) has no secret sinks in its own '
                          'account: they need akdbx 0.85.0 or newer. Use a newer --wheel, or --no-secret-sinks to '
                          'install this wheel without them')
        self.task_now = self.task_state()
        if self.user_pipes() and not self.task_now['running']:
            raise Refusal(f'{self.user} runs a broker outside its logon task ({", ".join(self.user_pipes())}): stop '
                          'it first (Ctrl-C locks it), then run this again')
        if self.host.is_administrator(self.user):
            advice = ('your desktop user is an administrator, and a program that runs elevated gets past the broker '
                      'account. Use a standard account for daily work if you can')
            if not self.host.uac_always_notify():
                advice += ', and set User Account Control to "Always notify" (the top position)'
            self.note(advice + '.')

    def cleanup(self):
        if self.workdir is not None:
            shutil.rmtree(self.workdir, ignore_errors=True)
            self.workdir = None

    # -- the record
    def record(self):
        return {'version': RECORD_VERSION, 'os': 'windows', 'user': self.user, 'user_sid': self.user_sid,
                'account': self.account, 'account_sid': self.account_sid, 'service': self.service_name,
                'pipe': self.pipe, 'vault': str(self.vault), 'keyfile': str(self.keyfile) if self.keyfile else None,
                'vault_place': self.place, 'moved': self.moved,
                'served_vault': str(self.served_vault) if self.served_vault else None,
                'served_key': str(self.served_key) if self.served_key else None,
                'access': self.access, 'origin': self.origin, 'relay_url': self.relay_url,
                'ssh_agent': self.ssh_agent, 'secret_sinks': str(self.sinks_source) if self.sinks_source else None,
                'cdp_profile': str(self.cdp_profile) if self.cdp_profile else None,
                'default_route': self.default_route, 'applied_routes': self.applied_routes,
                'python': str(self.python_choice),
                'installed_with': self.installed_with,
                'task_before': self.task_before, 'trust_before': self.trust_before, 'granted': self.granted,
                'service_command': self.service_command,
                'vault_sddl': self.vault_sddl, 'restart_pending': self.restart_pending,
                'remind_access': self.remind_access, 'completed': self.completed}

    def save_record(self):
        if not self.dry:
            self.write_record(self.record())
            self.recorded = True

    def write_record(self, record, *, room=256):
        """``room``: a run leaves space for the mark that undo adds (given_back)."""
        data = (json.dumps(record, indent=2) + '\n').encode('utf-8')
        if len(data) + room > STATE_LIMIT:  # checked before the last readable record is replaced
            raise Refusal(f'the record of this run would be larger than {STATE_LIMIT} bytes; nothing more changes')
        self.host.write_machine(self.paths.record(self.user_sid), data)

    def read_trust(self):
        """The earlier trust file, as base64 of its bytes (UTF-8 or UTF-16: undo puts back the same bytes)."""
        path = self.paths.trust(self.user_sid)
        try:
            return base64.b64encode(self.host.read_machine(path)).decode('ascii')
        except FileNotFoundError:
            return None
        except (PermissionError, ValueError):
            raise Refusal(f'{path} is not a trust file that akdbx can read; remove it first') from None

    def begin_record(self):
        previous = self.previous or {}
        before = previous.get('task_before')
        # The task as it was before the first run that stops or disables it (also a task made after an earlier run).
        self.task_before = before if before and (before.get('enabled') or before.get('running')) else self.task_now
        self.trust_before = previous['trust_before'] if 'trust_before' in previous else self.read_trust()
        self.service_command = previous.get('service_command')
        self.restart_pending = bool(previous.get('restart_pending'))
        self.account_sid = previous.get('account_sid')
        self.applied_routes = previous.get('applied_routes')
        if not self.fresh:
            self.completed = bool(previous.get('completed'))
        # Kept until a run starts the broker: a run that stops before it says it again.
        self.remind_access = self.transition or bool(previous.get('remind_access'))
        if not (self.transition or self.fresh):
            self.granted = [list(item) for item in previous.get('granted', [])]
            self.vault_sddl = previous.get('vault_sddl')
        self.save_record()

    # -- steps
    def stop_own_broker(self):
        state = self.task_now
        if not state['present'] or not (state['enabled'] or state['running']):
            return

        def stop():
            if state['enabled']:
                self.host.enable_task(TASK_NAME, False)
            if state['running']:
                self.host.stop_task(TASK_NAME)
            for _ in range(TASK_STOP_CHECKS):
                if not self.user_pipes():
                    return
                self.sleep(0.5)
            raise Refusal(f'{self.user} still runs a broker ({", ".join(self.user_pipes())}) after its logon task '
                          'stopped: stop it (Ctrl-C locks it), then run this again')
        self.change(f"stop and disable {self.user}'s own broker (the logon task {TASK_NAME})", stop)

    def ensure_account(self):
        existing = self.host.account(self.account)
        self.password = 'Aa1!' + secrets.token_urlsafe(32)
        comment = f'akdbx broker of {self.user} ({self.user_sid}, {ACCOUNT_MARKER})'
        if existing is None:
            self.change(f'create the local account {self.account} (a random password that is not kept; it is '
                        'hidden from the sign-in screen)',
                        lambda: self.host.create_account(self.account, self.password, comment))
        else:
            # A new random password for each run: the service and the commands below are the only ones that use it.
            if not self.dry:
                self.host.set_password(self.account, self.password)
                if self.host.service(self.service_name) is not None:
                    self.host.set_service_password(self.service_name, '.\\' + self.account, self.password)
        if self.dry:
            found = self.host.lookup(self.account)
            self.account_sid = found[0] if found else None
            return
        self.account_sid = self.host.lookup(self.account)[0]
        self.save_record()
        self.host.grant_service_logon(self.account_sid)
        self.host.hide_account(self.account)

    def install(self):
        if not self.install_needed:
            return
        source = str(self.wheel_path) if self.args.wheel else \
            f'the {__version__} release wheel (checked against SHA256SUMS)'

        def install():
            self.install_dir.mkdir(parents=True, exist_ok=True)
            fresh = self.install_dir / 'lib.new'
            shutil.rmtree(fresh, ignore_errors=True)
            if fresh.exists():  # pip --target keeps what is there: an install starts from an empty folder
                raise Refusal(f'{fresh} is left from an earlier run and cannot be removed: remove it, then run this '
                              'again')
            pip = [self.python, '-I', '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input',
                   '--no-warn-script-location', '--target', fresh, self.wheel_path]
            result = self.host.run(pip, timeout=900)
            if result.returncode != 0:
                detail = (result.stderr or result.stdout or '').strip()[-400:] or f'exit status {result.returncode}'
                raise Refusal(f'pip could not install akdbx: {detail}')
            # pip moves the files from this administrator's temporary folder, and a move keeps their access list
            # (this administrator and the system only): the tree takes the install folder's entries instead, so
            # that the broker account (one of Users) can read it.
            # Without /C: icacls stops at the first file that it cannot change, and exits with an error.
            reset = self.host.run([ICACLS, fresh, '/reset', '/T', '/Q'], timeout=600)
            if reset.returncode != 0:
                detail = (reset.stderr or reset.stdout or '').strip()[-400:] or f'exit status {reset.returncode}'
                raise Refusal(f'the access lists of {fresh} could not take the install folder\'s entries: {detail}')
            service = self.host.service(self.service_name)
            if service is not None and service['state'] != 1:  # SERVICE_STOPPED
                self.host.stop_service(self.service_name)
            old = self.install_dir / 'lib.old'
            shutil.rmtree(old, ignore_errors=True)
            if self.lib.exists():
                os.replace(self.lib, old)
            os.replace(fresh, self.lib)
            shutil.rmtree(old, ignore_errors=True)
            problem = self.host.machine_problem(self.lib)
            if problem:
                raise Refusal(f'{problem}: the install must be in folders that only administrators can change')
            self.installed_with = [str(self.python), self.python_version]
        self.restart_pending = True
        self.save_record()
        self.change(f'install akdbx for {self.account} in {self.lib} from {source}', install)

    # -- the vault, in place
    def same_path(self, first, second):
        """The same file or folder, as the file system decides: in any capitals in a normal folder, but not in a
        case-sensitive one, and not for names that only look alike. A path that is gone matches only its spelling."""
        return str(first) == str(second) or self.host.same_file(first, second)

    def in_record(self, path, kind):
        return any(item_kind == kind and self.same_path(item_path, path) for item_path, item_kind in self.granted)

    def grant(self, path, mask, inherit, kind, *, record=True):
        """Give the broker account ``mask`` on ``path``; the record names the entry before it changes.

        The vault's akdbx files are not named one by one (there can be thousands of backups): undo finds them all.
        """
        item = [str(path), kind]
        if record and not self.in_record(path, kind):
            self.granted.append(item)
            self.save_record()
        with self.host.exact(path, write=not self.dry) as handle:
            if handle is None:
                raise Refusal(f'{path} is a link or leads to another place; nothing was changed there')
            # A dry run checks the entries too (before its account exists, every entry is new).
            if self.account_sid and self.host.has_entry(handle, self.account_sid, mask, inherit):
                return False
            if not self.dry:
                self.host.change_entries(handle, self.account_sid, mask, inherit)
            return True

    def read_folders(self, target):
        """The folders above ``target`` that the broker account needs to read: from the user's folder down, or
        (outside it) those that belong to the user."""
        folders = list(reversed(Path(target).parents))[1:]  # not the drive root
        try:
            Path(target).relative_to(self.profile)
        except ValueError:
            mine = []
            for folder in folders:
                with self.host.exact(folder) as handle:
                    if handle is not None and self.host.owner(handle) == self.user_sid:
                        mine.append(folder)
            return mine
        return [folder for folder in folders if folder == self.profile or self.profile in folder.parents]

    def akdbx_items(self, folder, vault_name):
        from .windows_store import fold_name  # the names that the vault store matches (as NTFS compares them)
        prefix = fold_name('.' + vault_name + '.akdbx')
        return [folder / name for name in self.host.names(folder) if fold_name(name).startswith(prefix)]

    def grant_tree(self, path):
        changed = self.grant(path, FULL, 0, 'akdbx', record=False)
        with self.host.exact(path) as handle:
            directory = handle is not None and self.host.is_directory(handle)
        if directory:
            for name in self.host.names(path):
                changed = self.grant_tree(path / name) or changed
        return changed

    def keep_vault(self):
        """True when an access entry changed (in a dry run: would change)."""
        folder, changed = self.vault.parent, False
        with self.host.exact(self.vault) as handle:
            if handle is None:
                raise Refusal(f'{self.vault} is a link or leads to another place')
            if self.vault_sddl is None and self.host.owner(handle) != self.account_sid:
                # --undo puts it back: a save by the broker replaces the file and its access list.
                self.vault_sddl = self.host.security(handle)
                self.save_record()
        self.needed_folders = set()
        for item in self.read_folders(folder):
            self.needed_folders.add(str(item))
            changed = self.grant(item, READ_EXECUTE, 0, 'read-folder') or changed
        changed = self.grant(folder, MODIFY, INHERIT, 'vault-folder') or changed
        if self.grant(self.vault, MODIFY, 0, 'vault'):
            self.restart_pending = changed = True
        for item in self.akdbx_items(folder, self.vault.name):
            changed = self.grant_tree(item) or changed
        if self.keyfile is not None:
            for item in self.read_folders(self.keyfile.parent) + [self.keyfile.parent]:
                if not self.in_record(item, 'vault-folder'):
                    self.needed_folders.add(str(item))
                    changed = self.grant(item, READ_EXECUTE, 0, 'read-folder') or changed
            if self.grant(self.keyfile, READ, 0, 'key'):
                self.restart_pending = changed = True
        return changed

    def stale_entries(self):
        """The recorded entries that this run no longer needs: an earlier key file and the folders above it only.

        Found from the record on every run, so a run that stopped before it took them away leaves none behind.
        """
        keep = {path for path, kind in self.granted if kind in ('vault', 'vault-folder')} | self.needed_folders
        if self.keyfile is not None:
            keep.add(str(self.keyfile))
        # The same file in other capitals is still needed.
        return [item for item in self.granted
                if item[1] in ('key', 'read-folder') and not any(self.same_path(item[0], path) for path in keep)]

    def drop_stale(self, items):
        for item in items:
            with self.host.exact(Path(item[0]), write=True) as handle:
                if handle is None:
                    self.note(f'{item[0]} is left as it is (it is gone, a link, or leads to another place)')
                else:
                    self.host.change_entries(handle, self.account_sid, 0, 0, grant=False)
            self.granted.remove(item)
            self.save_record()

    # -- the broker account's commands
    def account_command(self, code_or_module, *argv, module=False, timeout=120):
        code = BOOT.format(module=code_or_module) if module else SCRIPT.format(code=code_or_module)
        return self.host.run_as(self.account, self.password, [self.python, '-I', '-S', '-c', code, self.lib, *argv],
                                timeout=timeout)

    def relay_origin(self):
        argv = ['--socket', self.pipe, 'relay', 'enable']
        if self.asked_relay:
            argv += ['--relay', self.asked_relay]
        if self.relay_url is None and self.asked_relay and not self.origin:
            # The relay saves a first registration before its certificate: a retry without --relay-url resumes there.
            # A registration that is there refuses another host, so a refused change keeps the relay of the record.
            self.relay_url = self.asked_relay
            self.save_record()
        result = self.account_command('cli', *argv, module=True, timeout=600)
        try:
            value = json.loads(result.stdout)
            if not isinstance(value, dict):
                raise ValueError
        except ValueError:
            value = {}
        if result.returncode != 0 or not value.get('ok') or not str(value.get('origin', '')).startswith('https://'):
            raise Refusal('the broker account could not enable its relay: '
                          + (value.get('error') or (result.stderr or '').strip()[-2000:] or 'no answer'))
        self.relay_changed = bool(value.get('changed', True))
        if self.relay_changed:
            self.restart_pending = True
        self.relay_url = self.asked_relay
        return value['origin']

    def follow_relay_origin(self):
        """Take the relay origin that the broker account saved: a broker moves to the relay's new port at its start."""
        result = self.account_command(ORIGIN, timeout=60)
        origin = result.stdout.strip() if result.returncode == 0 else ''
        if not origin.startswith('https://') or origin == self.origin:
            return False
        self.origin = origin
        self.write_trust()
        self.save_record()
        return True

    def location_problem(self):
        argv = [str(self.served_vault), self.user_sid] + ([str(self.served_key)] if self.served_key is not None
                                                           else [])
        result = self.account_command(LOCATION, *argv, timeout=60)
        if result.returncode != 0:
            lines = (result.stderr or '').strip().splitlines()
            return 'open', (lines[-1] if lines else 'no answer')
        text = result.stdout.strip()
        return ('save', text) if text else None

    # -- service and trust
    def trust_text(self):
        return json.dumps({'version': 1, 'broker_sid': self.account_sid, 'pipe': self.pipe,
                           'unlock_origin': self.origin}, indent=2) + '\n'

    def write_trust(self):
        path, text = self.paths.trust(self.user_sid), self.trust_text()
        try:
            if self.host.read_machine(path).decode('utf-8-sig') == text:
                return
        except FileNotFoundError:
            pass
        except (PermissionError, ValueError, UnicodeError):
            pass
        self.change(f'write the trust file {path}', lambda: self.host.write_machine(path, text))

    @property
    def sinks_copy(self):
        return self.install_dir / SINKS_NAME

    def write_sinks(self):
        """The broker account's copy of the user's sink configuration; a new copy restarts the broker."""
        path = self.sinks_copy
        try:
            current = self.host.read_private(path, limit=SINKS_LIMIT)
        except FileNotFoundError:
            current = None
        if self.sinks_data is None:
            if current is not None:  # the service command loses --secret-sinks: write_service restarts it
                self.change(f'remove the broker\'s sink configuration {path}', lambda: self.host.remove_machine(path))
            return
        if current == self.sinks_data:
            return
        self.restart_pending = True
        self.save_record()
        self.change(f'copy {self.sinks_source} to {path} for {self.account} (administrators change it, the broker '
                    f'reads it); its sinks: {self.sinks_shown}',
                    lambda: self.host.write_account_file(path, self.sinks_data, self.account_sid))

    def write_service(self):
        moved = self.agent_pipe if self.agent_pipe != self.pipe + AGENT_SUFFIX else None
        command = command_line(service_argv(self.python, self.lib, self.pipe, self.served_vault, self.user_sid,
                                            self.served_key, self.ssh_agent, moved, cdp_profile=self.cdp_profile,
                                            default_route=self.default_route,
                                            sinks=self.sinks_copy if self.sinks_data is not None else None))
        current = self.host.service(self.service_name)
        if current is not None and current['command'] == command and SERVICE_MARKER in current['description']:
            return
        self.restart_pending = True
        self.service_command = command
        self.save_record()
        self.change(f'{"change" if current else "create"} the Windows service {self.service_name} (it runs as '
                    f'{self.account} and starts with the computer)', lambda: self.host.write_service(
                        self.service_name, display=f'akdbx broker of {self.user}',
                        description=(f'akdbx broker of {self.user}, {SERVICE_MARKER} Run akdbx isolate again to '
                                     'change it, or with --undo to remove it.'),
                        command=command, account='.\\' + self.account, password=self.password))

    def service_log(self):
        profile = self.host.profile(self.account_sid) if self.account_sid else None
        if profile is None:
            return ''
        try:
            text = self.host.read_private(profile / 'AppData' / 'Local' / 'akdbx' / 'service.log', 1 << 20)
        except Exception:
            return ''
        lines = text.decode('utf-8', 'replace').strip().splitlines()
        return ' | '.join(lines[-5:])

    def start(self):
        state = self.host.service_state(self.service_name)
        if state != 1 and self.restart_pending:
            self.host.stop_service(self.service_name)
            state = 1
        if state == 1:
            self.host.start_service(self.service_name)
        deadline = time.monotonic() + START_TIMEOUT
        while True:
            state = self.host.service_state(self.service_name)
            if state == 4:  # SERVICE_RUNNING: the broker's pipe answers (windows_service reports it then)
                return
            if state == 1:
                log = self.service_log()
                raise Refusal(f'the service {self.service_name} stopped' + (f': {log}' if log else '')
                              + f' (see {self.account}\'s %LOCALAPPDATA%\\akdbx\\service.log)')
            if time.monotonic() > deadline:
                raise Refusal(f'the service {self.service_name} did not start within {START_TIMEOUT} seconds')
            self.sleep(0.5)

    def check_from_user(self):
        """The broker answers on its pipe: as the desktop user, when this administrator is that user."""
        from .windows_security import current_identity
        if current_identity()[0] != self.user_sid:
            return None
        from .protocol import receive_message, send_message
        from .windows_rpc import connect
        with connect(Path(self.pipe), broker_sid=self.account_sid) as connection:
            send_message(connection, {'action': 'ping'})
            return receive_message(connection, deadline=time.monotonic() + 10)

    def execute(self):
        self.resolve()
        self.settings()
        self.preflight()
        if self.transition and not self.fresh:
            self.change(f'stop {self.service_name} and give {self.previous["vault"]} back as it was (the vault, key '
                        'file or vault place changes)', lambda: self.release(self.previous))
        self.begin_record()
        try:
            self.stop_own_broker()
            self.ensure_account()
            self.install()
            # Each change is listed when it is needed: a run with nothing new lists none.
            if self.place == 'keep':
                self.served_vault, self.served_key = self.vault, self.keyfile
                if self.keep_vault():
                    self.change(f'give {self.account} access to {self.vault} in place (access entries) and its '
                                'akdbx files')
                stale = self.stale_entries()
                if stale:
                    self.change(f'take the access entries of {self.account} that the vault and key file no longer '
                                f'need away ({", ".join(path for path, _ in stale)})', lambda: self.drop_stale(stale))
            if self.dry:
                if self.place == 'move':
                    self.move_vault()
                if not self.origin or self.asked_relay != self.relay_url:
                    self.change(f'enable the relay registration of {self.account}')
                if self.origin:
                    self.note('a dry run cannot ask the broker account whether the relay moved it to a new port; a '
                              'run writes the new address to the trust file then')
                self.origin = self.origin or 'https://NEW-NAME.<relay>'
            else:
                origin = self.relay_origin()
                if self.relay_changed or origin != self.origin:
                    self.change(f'enable the relay registration of {self.account}')
                self.origin = origin
                if self.place == 'move':
                    self.move_vault()  # after the account's first command, which makes its profile
                problem = self.location_problem()
                if problem and problem[0] == 'open':
                    raise Refusal(f'the broker account cannot open the vault or its key file: {problem[1]}')
                if problem:
                    self.note(f'the broker can open the vault but not save it: {problem[1]}')
            self.write_sinks()
            self.write_service()
            self.write_trust()
        finally:
            self.save_record()
        service = self.host.service(self.service_name)
        if self.restart_pending or service is None or service['state'] != 4:  # SERVICE_RUNNING
            verb = 'restart' if self.restart_pending else 'start'
            self.change(f'{verb} the service {self.service_name}', self.start)
        status = None
        if not self.dry:
            self.restart_pending = False
            self.follow_relay_origin()
            try:
                status = self.check_from_user()
            except Exception as exc:  # the service runs; the check is a courtesy
                self.note(f'the broker runs, but this check could not reach it ({exc})')
            if self.ssh_agent and isinstance(status, dict) and status.get('ssh_agent') is not True:
                self.agent_failed = True
                self.note(f'the broker runs without its SSH agent: another program may hold {self.agent_pipe} (see '
                          f'{self.account}\'s %LOCALAPPDATA%\\akdbx\\service.log). Close it, then restart the '
                          f'service (Restart-Service -Name {self.service_name}).')
            first = not self.completed
            self.completed = True
            remind, self.remind_access = self.remind_access, False
            # The route note compares with the routes of the last service that started, not with a failed run's.
            routes_changed, self.applied_routes = self.applied_routes != self.routes(), self.routes()
            self.save_record()
        else:
            first, routes_changed = not self.completed, self.applied_routes != self.routes()
            remind = self.remind_access
        self.next_steps(first, routes_changed, remind)
        return {'ok': True, 'dry_run': self.dry, 'user': self.user, 'account': self.account,
                'service': self.service_name, 'pipe': self.pipe, 'vault': str(self.vault), 'vault_place': self.place,
                'served_vault': str(self.served_vault), 'access': self.access, 'origin': self.origin,
                'ssh_auth_sock': self.agent_pipe if self.ssh_agent and not self.agent_failed else None,
                'status': status, 'changes': self.changes, 'notes': self.notes, 'next': self.next}


    # -- --vault-place move
    def recovery_item(self, name, vault_name):
        """A merge record, save receipt or snapshot locator of the vault: it goes with each copy of the vault."""
        from .windows_store import fold_name  # the names that the vault store matches (as NTFS compares them)
        prefix, name = fold_name('.' + vault_name + '.akdbx-'), fold_name(name)
        return name.startswith((prefix + 'MERGE-', prefix + 'COMMIT-')) or name == prefix + 'ADMISSION.JSON'

    def backup_item(self, name, vault_name):
        from .windows_store import fold_name
        return fold_name(name).startswith(fold_name('.' + vault_name + '.akdbx-backup-'))

    def copy_tree(self, source, target, file_sddl, folder_sddl, *, replace, admins=False):
        """Copy a file or folder (links are left out); files that exist in the target stay unless ``replace``.

        ``admins``: a folder that exists in the target (a private merge folder of your own broker) first gets an
        entry that lets administrators add and replace the files in it, as the new folders of ``folder_sddl`` do.
        """
        with self.host.exact(source) as handle:
            if handle is None:
                self.note(f'{source} is left out (a link, or it leads to another place)')
                return
            directory = self.host.is_directory(handle)
        if directory:
            if not os.path.lexists(target):
                self.host.make_folder(target, folder_sddl)
            elif admins:
                with self.host.exact(target, write=True) as handle:
                    if handle is None or not self.host.is_directory(handle):
                        if replace:  # a merge record must come back whole: undo stops and keeps its record
                            raise Refusal(f'{target} is in the place of the merge record {source} (a file, a link, '
                                          'or it leads to another place): move it away, then run this again')
                        self.note(f'{target} is left as it is (a file, a link, or it leads to another place)')
                        return
                    self.host.change_entries(handle, ADMINISTRATORS, FULL, 0)
            for name in self.host.names(source):
                self.copy_tree(Path(source) / name, Path(target) / name, file_sddl, folder_sddl, replace=replace,
                               admins=admins)
        elif replace or not os.path.lexists(target):
            self.host.copy_file(source, target, file_sddl)

    def move_vault(self):
        """Copy the vault, its key file and its merge records into folders of the broker account's profile.

        Your files stay as they are. The copy of an earlier run is used only when the record says that this vault
        made it; any other copy there is kept under a new name.
        """
        if self.moved:
            return
        profile = self.host.profile(self.account_sid) if self.account_sid else None
        if profile is None and not self.dry:
            raise Refusal(f'the profile of {self.account} does not exist yet; run this again')
        base = Path(profile) if profile is not None else Path(f'<the profile of {self.account}>')
        # The key file has its own folder: no name of the vault's folder can be the same.
        folders = [base / 'vault', base / 'key']
        target = folders[0] / self.vault.name
        key_target = folders[1] / self.keyfile.name if self.keyfile is not None else None
        self.served_vault, self.served_key = target, key_target
        # Earlier copies, also a key folder that this vault does not use, are kept under new names.
        stamp = _stamp()
        earlier = [(folder, folder.with_name(f'{folder.name}.previous-{stamp}')) for folder in folders
                   if profile is not None and os.path.lexists(folder)]
        self.restart_pending = True
        self.save_record()

        def move():
            sid = self.account_sid
            for folder, aside in earlier:
                self.host.rename(folder, aside)
                self.note(f'the earlier copy in {folder} is kept as {aside}')
            for folder in folders[:2 if key_target is not None else 1]:
                self.host.make_folder(folder, MOVED_FOLDER.format(sid=sid))
            file_sddl, folder_sddl = MOVED_FILE.format(sid=sid), MOVED_FOLDER.format(sid=sid)
            for name in sorted(self.host.names(self.vault.parent)):
                if self.recovery_item(name, self.vault.name):
                    self.copy_tree(self.vault.parent / name, target.parent / name, file_sddl, folder_sddl, replace=True)
            if key_target is not None:
                self.host.copy_file(self.keyfile, key_target, file_sddl)
            # The vault comes last: its copy marks a complete move.
            self.host.copy_file(self.vault, target, file_sddl)
            self.moved = True
            self.save_record()
        key = f' and {self.keyfile}' if self.keyfile is not None else ''
        kept = ''.join(f'; keep the earlier copy {folder} as {aside.name}' for folder, aside in earlier)
        self.change(f'copy {self.vault}{key} and its merge records into {base} for {self.account} (the broker uses '
                    f'only that copy: do not edit your file; --undo copies the vault back){kept}', move)

    def copy_back(self, record):
        """Put the broker account's current vault, merge records and new backups back in your place.

        Your file, when it differs from the broker's vault, is kept beside it under a new name first.
        """
        served, vault, user_sid = Path(record['served_vault']), Path(record['vault']), record['user_sid']
        private = f'O:{user_sid}D:P(A;;FA;;;{user_sid})(A;;FA;;;{SYSTEM})'
        # Administrators (whom your broker trusts) keep access to the folders: an administrator who is not you has
        # no other way to add the files of a merge record to them.
        private_folder = f'O:{user_sid}D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;{SYSTEM})(A;OICI;FA;;;BA)'
        with self.host.exact(served) as handle:
            if handle is None:
                raise Refusal(f"the broker's vault {served} is gone or a link; nothing was copied back")
        with self.host.exact(vault) as handle:
            if handle is None and os.path.lexists(vault):
                raise Refusal(f'{vault} is a link or leads to another place; nothing was copied back')
            current = self.host.security(handle) if handle is not None else None
        # The returned vault keeps the owner and access list of your file, as a save does: as the first try found
        # them, which the record keeps, when a try stopped after the copy had the vault's name.
        sddl = record.get('return_sddl') or current
        same = current is not None and self.host.digest(vault) == self.host.digest(served)
        if current is not None and not same:
            aside = vault.parent / aside_name(vault, _stamp())
            self.host.copy_file(vault, aside, sddl)
            self.note(f"your earlier {vault.name} differed from the broker's vault; it is kept as {aside}")
        # The merge records of the broker account are the current ones; its backups have new names.
        for name in sorted(self.host.names(served.parent)):
            if self.recovery_item(name, served.name):
                self.copy_tree(served.parent / name, vault.parent / name, private, private_folder, replace=True,
                               admins=True)
            elif self.backup_item(name, served.name):
                self.copy_tree(served.parent / name, vault.parent / name, private, private_folder, replace=False,
                               admins=True)
        if not same:
            sddl = sddl or private  # no file of yours: a private one
            if record.get('return_sddl') != sddl:
                record['return_sddl'] = sddl
                self.write_record(record, room=0)
            self.host.copy_file(served, vault, sddl)
        elif record.get('return_sddl'):
            with self.host.exact(vault, write=True) as handle:
                if handle is not None:
                    self.host.set_security(handle, sddl)

    def routes(self):
        """[CDP profile, default route] as the installed broker uses them: one older than 0.84.0 only the extension."""
        if not has_cdp_route(self.broker_version):
            return [None, 'extension']
        return [str(self.cdp_profile) if self.cdp_profile else None, self.default_route]

    def next_steps(self, first, routes_changed=False, remind=False):
        if first or (self.previous or {}).get('origin') != self.origin:
            self.next.append(f'The page now opens at {self.origin}. Forget the old address: it is no longer used.')
        self.next.append("If the unlock link later fails because the relay moved the broker to a new port, run this "
                         "command again: it writes the broker's new address to the trust file.")
        self.next.append(f"As {self.user}, run 'akdbx status' to get the unlock link, then unlock the vault.")
        if self.sinks_data is not None:
            self.next.append(f'As {self.user}, in your desktop session, keep your secret sink helper running (akdbx '
                             f'0.85.0 or newer): python -m akdbx.windows_sinks "{self.sinks_source}". Start it if it '
                             'is not running (a second helper cannot take the pipe of the first); it lets the broker '
                             f'account deliver. After each change of {self.sinks_source}, run this command again and '
                             'restart the helper.')
        if self.ssh_agent and not self.agent_failed:
            self.next.append(f'Use SSH_AUTH_SOCK={self.agent_pipe} for ssh and Git with the Windows OpenSSH client: '
                             "'akdbx ssh env --shell powershell' prints it, and 'akdbx ssh git-setup' signs commits.")
        if first:
            self.next.append(EXTENSION_PAIRING.format(who='the isolated broker'))
            self.next.append(f'If you installed the extension\'s launcher with --socket, run as {self.user}: '
                             f'akdbx --socket {self.pipe} extension refresh')
        cdp = str(self.cdp_profile) if self.cdp_profile else None
        # A --wheel of an older akdbx installs a broker that keeps pins on the extension route.
        if cdp is not None and not has_cdp_route(self.broker_version):
            self.next.append(f'The installed broker {self.broker_version} has no CDP route with a broker in its own '
                             'account on Windows, so pins use the browser extension route. Run this command of akdbx '
                             '0.84.0 or newer without --wheel to install a broker with the CDP route.')
        elif first or routes_changed:
            if cdp is None:
                routes = ('Pins use the browser extension route: akdbx setup saved no CDP profile for you. To use the '
                          'CDP route, run akdbx setup with a CDP profile, then run this command again.')
            else:
                routes = ((f'Pins use the CDP route by default, with the Chrome of {cdp}. '
                           if self.default_route == 'cdp' else
                           f'Pins use the browser extension route by default. With --route cdp they use the Chrome of '
                           f'{cdp}. ')
                          + 'Your akdbx CLI connects to that Chrome and lends the connection to the broker, so run '
                            'akdbx 0.84.0 or newer as you.')
            self.next.append(routes + ' Window pins, native field pins and Android devices over adb are not '
                                      'available with a broker in its own account on Windows.')
        if first:
            self.next.append('The broker account keeps its own SMS sources (none at its first start), not those of '
                             'your own broker: add them there.')
        if first or remind:  # a changed placement took the account's access to them away
            self.next.append('Merge and admission sources and snapshot folders outside the vault folder need access '
                             f'for {self.account} (docs/windows.md, "Broker in its own account").')
        for line in self.next:
            self.say('next: ' + line)

    # -- giving the vault back
    def release(self, record):
        if self.host.service(record['service']) is not None and not self.others_broker(record['account']):
            self.host.stop_service(record['service'])
        self.give_back(record)

    def give_back(self, record):
        """Take the broker account's access entries away, and give the files that it made back to the user."""
        account_sid, user_sid = record.get('account_sid'), record['user_sid']
        if not account_sid:
            return
        private = f'O:{user_sid}D:P(A;;FA;;;{user_sid})(A;;FA;;;{SYSTEM})'
        private_folder = f'O:{user_sid}D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;{SYSTEM})'

        def back(path, before=None, *, tree=False):
            with self.host.exact(path, write=True) as handle:
                if handle is None:
                    self.note(f'{path} is left as it is (it is gone, a link, or leads to another place)')
                    return
                directory = self.host.is_directory(handle)
                if self.host.owner(handle) == account_sid:
                    self.host.set_security(handle, before or (private_folder if directory else private))
                else:
                    self.host.change_entries(handle, account_sid, 0, 0, grant=False)
            if tree and directory:
                for name in self.host.names(path):
                    back(Path(path) / name, tree=True)
        vault = Path(record['vault'])
        done = set()
        moved = record.get('vault_place') == 'move'
        if moved and not record.get('moved'):
            return  # the move stopped before the vault copy: the broker has used nothing of yours
        if moved:
            self.copy_back(record)
        for path_text, kind in reversed(record.get('granted', []) if not moved else []):
            if path_text in done:
                continue
            done.add(path_text)
            path = Path(path_text)
            if kind == 'vault':
                back(path, record.get('vault_sddl'))
            else:
                with self.host.exact(path, write=True) as handle:
                    if handle is None:
                        self.note(f'{path} is left as it is (it is gone, a link, or leads to another place)')
                        continue
                    self.host.change_entries(handle, account_sid, 0, 0, grant=False)
        # The vault's akdbx files (backups, save and merge records, the snapshot locator), also those that the
        # broker made after the run, and the admission bundles in the snapshot folder that the locator binds.
        bound = self.snapshot_folder(vault)
        for folder in ([] if moved else [vault.parent]) + ([bound] if bound is not None else []):
            try:
                items = self.akdbx_items(folder, vault.name)
            except FileNotFoundError:
                continue
            for item in items:
                if str(item) not in done:
                    back(item, tree=True)
        if bound is not None:
            # Only the account's entries: the folder keeps its owner.
            with self.host.exact(bound, write=True) as handle:
                if handle is not None:
                    self.host.change_entries(handle, account_sid, 0, 0, grant=False)

    def snapshot_folder(self, vault):
        """The admission snapshot folder that the vault's locator binds, as the vault store accepts it, or None.

        A locator that cannot be read (other than a missing one) stops undo, which keeps its record.
        """
        from .windows_store import ADMISSION_POLICY
        locator = vault.parent / ('.' + vault.name + '.akdbx-admission.json')
        with self.host.exact(locator, read=True) as handle:
            if handle is None:
                return None
            data = self.host.read_handle(handle, 4096)
        try:
            value = json.loads(data)
            text = value['snapshot_directory']
            if value['policy'] != ADMISSION_POLICY or not isinstance(text, str):
                raise ValueError('an unknown policy')
        except (ValueError, KeyError, TypeError) as exc:
            # The user's broker refuses it too (recovery required); there is nothing of the broker's to find.
            self.note(f'{locator} is not a snapshot locator that akdbx accepts ({exc}); its folder is left as it is')
            return None
        folder = Path(text)
        if (not folder.is_absolute() or not folder.drive or folder.drive.startswith('\\\\') or str(folder) != text
                or '..' in folder.parts or folder == vault.parent or vault.parent in folder.parents):
            return None
        return folder

    # -- undo
    def undo(self):
        self.resolve()
        path = self.paths.record(self.user_sid)
        record = self.load_record()
        if record is None:
            raise Refusal(f'{self.user} has no isolated broker (no {path})')
        self.recorded = True
        service = self.host.service(record['service'])
        if service is not None and self.others_broker(record['account']):
            # This user's run stopped before it made its account, and another user's broker took the name.
            self.note(f'the service {record["service"]} is the broker of another user; it is left as it is')
            service = None
        if service is not None:
            if not ours(service, record):
                raise Refusal(f'the service {record["service"]} was not made by akdbx isolate')

            def remove():
                self.host.stop_service(record['service'])
                self.host.delete_service(record['service'])
            self.change(f'stop and remove the service {record["service"]}', remove)
        trust = self.paths.trust(self.user_sid)
        if record.get('trust_before') is not None:
            self.change(f'put the earlier trust file {trust} back',
                        lambda: self.host.write_machine(trust, base64.b64decode(record['trust_before'])))
        elif trust.exists():
            self.change(f'remove the trust file {trust}', lambda: self.host.remove_machine(trust))
        if not record.get('given_back'):
            if record.get('vault_place') == 'move':
                text = (f"copy the broker's vault {record.get('served_vault')}, its merge records and new backups "
                        f'back to {record["vault"]}' if record.get('moved') else
                        f'leave {record["vault"]} as it is (the vault was not moved)')
            else:
                text = (f'give {record["vault"]} and its akdbx files back to {self.user}, and take the access '
                        f'entries of {record["account"]} away')
            self.change(text, lambda: self.give_back(record))
            record['given_back'] = True
            if not self.dry:
                self.write_record(record, room=0)
        task = record.get('task_before') or NO_TASK
        if task.get('enabled') or task.get('running'):
            now = self.host.task(TASK_NAME)
            if now is None or not self.task_is_mine(now):
                self.note(f"{self.user}'s logon task {TASK_NAME} is gone or now belongs to another user; it is left as "
                          f'it is (as {self.user}, akdbx setup makes it again)')
                task = NO_TASK
        if task.get('enabled'):
            self.change(f"enable {self.user}'s own broker (the logon task {TASK_NAME})",
                        lambda: self.host.enable_task(TASK_NAME, True))
        if task.get('running'):
            def run():
                self.host.run_task(TASK_NAME)
                for _ in range(USER_START_CHECKS):
                    self.sleep(0.5)
                    state = self.host.task(TASK_NAME)
                    if state is None or not state['running']:
                        raise Refusal(f"{self.user}'s own broker did not keep running after its start: run akdbx "
                                      'serve as that user to see why, fix it, and run --undo again')
            self.change(f"start {self.user}'s own broker (the logon task {TASK_NAME})", run)
        copy = self.paths.install(record['account']) / SINKS_NAME
        # Only a copy that this user's run made: an account that it made (its SID), not another user's broker.
        if record.get('account_sid') and not self.others_broker(record['account']) and copy.exists():
            self.change(f'remove the broker\'s sink configuration {copy}', lambda: self.host.remove_machine(copy))
        self.change(f'remove the record {path}', lambda: self.host.remove_machine(path))
        self.next.append(f"As {self.user}, run 'akdbx status' to check that your own broker answers.")
        self.next.append(EXTENSION_PAIRING.format(who='your own broker'))
        self.next.append("If you installed the browser extension's launcher with --socket, run akdbx --socket "
                         "YOUR_BROKER_PIPE extension refresh again.")
        if record.get('vault_place') == 'move' and not record.get('moved'):
            self.next.append(f'The vault was not moved: {record["vault"]} is still your current vault.')
        if record.get('account_sid') and not self.others_broker(record['account']):
            profile = self.host.profile(record['account_sid'])
            install = self.paths.install(record['account'])
            self.next.append(f'The account {record["account"]} and {install} stay. To remove them, as an '
                             f'administrator: net user {record["account"]} /delete, then delete {install}'
                             + (f' and the account\'s profile folder {profile}' if profile else '') + '.')
        for line in self.next:
            self.say('next: ' + line)
        return {'ok': True, 'dry_run': self.dry, 'undone': True, 'user': self.user, 'changes': self.changes,
                'notes': self.notes, 'next': self.next}


def run(args, **options):
    isolation = WindowsIsolation(args, **options)
    try:
        result = isolation.undo() if args.undo else isolation.execute()
        code = 0
    except Exception as exc:  # Refusal, OSError, pywintypes.error, subprocess errors
        code = 2 if isinstance(exc, Refusal) else 1
        error = str(exc) if code == 2 else f'{type(exc).__name__}: {exc}'
        if isolation.recorded and not isolation.dry:
            error += ('. Run --undo again after the fix.' if args.undo else
                      '. Fix this and run akdbx isolate again, or run it with --undo to give the broker back.')
        result = {'ok': False, 'error': error, 'changes': isolation.changes, 'notes': isolation.notes}
        isolation.say(f'akdbx isolate: {error}')
    finally:
        isolation.cleanup()
    if args.json:
        print(json.dumps(result), file=isolation.out)
    return code
