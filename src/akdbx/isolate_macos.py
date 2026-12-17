"""`sudo akdbx isolate` on macOS: run a desktop user's broker in its own hidden account.

The steps are those of the Linux command (isolate_cli.Isolation), with the
macOS tools: dscl makes a hidden account, a LaunchDaemon runs the broker as
that account, and the trust file is in /private/etc/akdbx. The broker runs
outside the user's login session, so a LaunchAgent of the user runs
`akdbx lock-watch`, which reports the session's lock events to the broker.

By default the vault moves into the account's home. With --vault-place keep
it stays in the user's folder, and macOS ACL entries (macos_acl) give the
account access there; a broker in its own account accepts entries for itself
and the user only. The install needs a Python whose files only root can
change (the broker account runs it).
"""
from __future__ import annotations

import grp
import os
import plistlib
import re
import secrets
import stat
from pathlib import Path

from . import macos_acl
from .isolate_cli import _NOFOLLOW, O_DIR, O_FILE, STATE_LIMIT, Chain, Isolation, Refusal

ACCOUNT_PREFIX = '_akdbx-'
USER_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}')
OWN_LABEL = 'org.akdbx.broker'  # the LaunchAgent of akdbx setup (launch_agent.LABEL)
WATCH_LABEL = 'org.akdbx.lock-watch'
MARKER = 'akdbx-isolate: written by sudo akdbx isolate. Run it again to change it, or with --undo to remove it.'
DEFAULT_PYTHON = Path('/Library/Frameworks/Python.framework/Versions/Current/bin/python3')
# Hidden accounts: macOS shows no account with an ID below 500 at login.
FIRST_ID, LAST_ID = 401, 499
STOP_CHECKS = 40  # quarter-second checks that launchd has removed a job after bootout
# macOS privacy protection (TCC) keeps programs out of these folders of a user's home unless that user allows
# them; the broker's LaunchDaemon cannot ask, so a vault there cannot stay in place.
PRIVATE_FOLDERS = ('Desktop', 'Documents', 'Downloads', 'Library/Mobile Documents', 'Library/CloudStorage')
# Whether the Python's OpenSSL finds root certificates (the python.org Python has none until its
# Install Certificates.command runs).
# A CA file counts when OpenSSL loads certificates from it; a CA folder (loaded only when a connection needs it)
# when a file under a certificate hash name loads.
CERTIFICATES = '''
import os, re, ssl
def loads(path):
    try:
        return bool(ssl.create_default_context(cafile=path).get_ca_certs())
    except (OSError, ValueError, ssl.SSLError):
        return False
p = ssl.get_default_verify_paths()
folder = p.capath if p.capath and os.path.isdir(p.capath) else None
print(int(bool(ssl.create_default_context().get_ca_certs() or folder and any(
    re.fullmatch(r"[0-9a-f]{8}[.][0-9]+", name) and loads(os.path.join(folder, name)) for name in os.listdir(folder)))))
'''


class MacPaths:
    """macOS system locations; a test points them into a temporary folder."""

    def __init__(self, root=Path('/')):
        root = Path(root)
        self.etc = root / 'private' / 'etc' / 'akdbx'
        self.units = root / 'Library' / 'LaunchDaemons'
        self.homes = root / 'private' / 'var' / 'akdbx'
        self.install = root / 'opt' / 'akdbx'

    def trust(self, uid):
        return self.etc / f'client-{uid}.json'

    def record(self, uid):
        return self.etc / f'isolated-{uid}.json'


def unsafe_entry(top, owner=0):
    """The first file or folder at or below ``top`` (links are not followed) that does not belong to ``owner``
    or that a group or other users can write; None when there is none."""
    for folder, folders, files in os.walk(top, followlinks=False):
        for path in [folder, *(os.path.join(folder, name) for name in folders + files)]:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                continue
            if info.st_uid != owner or info.st_mode & 0o022:
                return path
    return None


def read_plist(path, uid, limit=STATE_LIMIT):
    """The dictionary of a small property list that belongs to ``uid`` (None when there is no file)."""
    try:
        chain = Chain(path)
    except FileNotFoundError:
        return None
    with chain:
        _, fd, info = chain.leaf
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_size > limit:
            raise Refusal(f'{path} is not a small regular file of its owner')
        data = os.read(fd, limit + 1)
    try:
        value = plistlib.loads(data)
    except Exception:
        raise Refusal(f'{path} is not a property list') from None
    return value if isinstance(value, dict) else None


def write_user_file(folder, name, data, uid, gid):
    """Write ``name`` in the user's ``folder`` (made when missing), without following links; it belongs to ``uid``.

    The bytes go to a new file beside the target, which a rename then puts in place.
    """
    with Chain(folder.parent, directory=True) as chain:
        parent, info = chain.leaf[1], chain.leaf[2]
        if info.st_uid != uid:
            raise Refusal(f'{folder.parent} does not belong to its user')
        try:
            os.mkdir(folder.name, 0o755, dir_fd=parent)
            made = True
        except FileExistsError:
            made = False
        fd = os.open(folder.name, O_DIR, dir_fd=parent)
        try:
            if made:
                os.fchown(fd, uid, gid)
            elif os.fstat(fd).st_uid != uid:
                raise Refusal(f'{folder} does not belong to its user')
            temporary = f'.akdbx-{secrets.token_hex(8)}'
            out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=fd)
            try:
                try:
                    with os.fdopen(os.dup(out), 'wb') as stream:
                        stream.write(data)
                    os.fchown(out, uid, gid)
                    os.fchmod(out, 0o644)  # launchd loads no agent that a group or other users can write
                    os.fsync(out)
                finally:
                    os.close(out)
                os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
            except BaseException:
                try:
                    os.unlink(temporary, dir_fd=fd)
                except FileNotFoundError:
                    pass
                raise
        finally:
            os.close(fd)


def remove_user_file(path, uid):
    """Remove the user's file ``path`` without following links; False when it does not exist."""
    try:
        chain = Chain(path.parent, directory=True)
    except FileNotFoundError:
        return False
    with chain:
        folder = chain.leaf[1]
        try:
            info = os.stat(path.name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid:
            raise Refusal(f'{path} is not a regular file of its user')
        os.unlink(path.name, dir_fd=folder)
    return True


class MacIsolation(Isolation):
    unit_kind = 'the LaunchDaemon'
    default_place = 'move'
    acl_kind = 'macOS ACL entries'

    def __init__(self, args, *, users=None, groups=None, paths=None, **options):
        if users is None:
            import pwd as users
        super().__init__(args, users=users, paths=paths or MacPaths(), **options)
        self.groups = groups or grp
        self.watch_reload = False  # a written lock watch that launchd has not loaded yet

    # -- commands
    def _as(self, name, home, argv):
        return [self.tool('sudo'), '-n', '-u', name, '--', '/usr/bin/env', '-i', f'HOME={home}',
                'PATH=/usr/bin:/bin', 'LANG=en_US.UTF-8', *map(str, argv)]

    def as_account(self, *argv):
        return self._as(self.account, self.home, argv)

    def as_user(self, *argv):
        return self._as(self.user.pw_name, self.user.pw_dir, argv)

    def launchctl(self, *argv, check=True, timeout=60):
        argv = [self.tool('launchctl'), *map(str, argv)]
        return self.checked(argv, timeout=timeout) if check else self.run(argv, timeout=timeout)

    # -- who and what
    def resolve(self):
        if self.platform != 'darwin':
            raise Refusal('this is the macOS akdbx isolate')
        if self.euid() != 0:
            raise Refusal('run akdbx isolate as root, for example: sudo "$(command -v akdbx)" isolate')
        name = self.args.user or os.environ.get('SUDO_USER')
        if not name:
            raise Refusal('name the desktop user with --user (or run it with sudo from that user)')
        try:
            self.user = self.users.getpwnam(name)
        except KeyError:
            raise Refusal(f'no user {name!r}') from None
        if self.user.pw_uid == 0:
            raise Refusal('the desktop user must not be root')
        if not USER_NAME.fullmatch(self.user.pw_name):
            raise Refusal(f'the user name {self.user.pw_name!r} has characters that akdbx isolate does not use in '
                          'an account name')
        self.account = ACCOUNT_PREFIX + self.user.pw_name
        self.base = self.paths.homes / self.user.pw_name
        self.home = self.base / 'home'
        self.run_dir = self.base / 'run'
        # Short names: a Unix socket path has at most 104 bytes on macOS.
        self.socket = self.run_dir / 's'
        self.runtime = None
        self.venv = self.paths.install / self.user.pw_name / 'venv'
        self.python = self.venv / 'bin' / 'python'
        self.unit_name = f'org.akdbx.{self.user.pw_name}'
        self.unit_path = self.paths.units / f'{self.unit_name}.plist'
        # In a root-owned folder: launchd opens the log as root, so the account must not be able to put a link there.
        self.log_path = self.base / 'broker.log'
        self.agents = Path(self.user.pw_dir) / 'Library' / 'LaunchAgents'

    def windows_options(self):
        if getattr(self.args, 'secret_sinks', None) is not None:
            raise Refusal('--secret-sinks and --no-secret-sinks are Windows options')

    def user_agent(self, label):
        """The user's LaunchAgent ``label`` as a dictionary, or None."""
        path = self.agents / f'{label}.plist'
        try:
            return read_plist(path, self.user.pw_uid)
        except (Refusal, OSError) as exc:
            self.note(f'{path} is not used ({exc})')
            return None

    def config_home(self):
        """The user's XDG config folder: the one that akdbx setup gave its LaunchAgent, else ~/.config."""
        if self._config_home is None:
            environment = (self.user_agent(OWN_LABEL) or {}).get('EnvironmentVariables')
            base = environment.get('XDG_CONFIG_HOME') if isinstance(environment, dict) else None
            self._config_home = Path(base) if isinstance(base, str) and os.path.isabs(base) else \
                Path(self.user.pw_dir) / '.config'
        return self._config_home

    def settings(self):
        super().settings()
        if self.args.python is None and not (self.previous or {}).get('python'):
            self.python_choice = DEFAULT_PYTHON
        self.watch_reload = bool((self.previous or {}).get('watch_reload'))

    def record(self):
        return {**super().record(), 'watch_reload': self.watch_reload}

    # -- checks before the first change
    def user_unit_state(self):
        """Whether akdbx setup's LaunchAgent exists, is enabled at login, is loaded in the user's session, and runs.

        A loaded job can be stopped (launchd keeps it after its exit): ``active`` is only a running one.
        """
        present = os.path.lexists(self.agents / f'{OWN_LABEL}.plist')
        result = self.launchctl('print', f'gui/{self.user.pw_uid}/{OWN_LABEL}', check=False, timeout=30)
        loaded = result.returncode == 0
        active = loaded and re.search(r'^\s*state = running\s*$', result.stdout or '', re.M) is not None
        if active:
            found = re.search(r'^\s*pid = (\d+)', result.stdout or '', re.M)
            self.unit_pid = int(found.group(1)) if found else 0
        present = present or loaded
        off = self.disabled(OWN_LABEL) if present else True
        previous = self.previous or {}
        found = (previous.get('user_unit') or {}).get('present')
        if off is None and previous.get('completed') and not self.fresh and found:
            # Without a login session the job is not loaded, and launchd cannot show its login setting. A completed
            # run that found this LaunchAgent turned that setting off and checked it (or found it off), and --undo
            # uses that run's record.
            off = True
        if off is None:
            # The record keeps this state for --undo: an unknown state would give back the wrong one.
            raise Refusal(f"launchd cannot show whether {self.user.pw_name}'s own broker ({OWN_LABEL}) starts at "
                          f'login (no login session); log in as {self.user.pw_name} and run this again')
        return {'present': present, 'enabled': present and not off, 'runtime': False, 'active': active,
                'loaded': loaded}

    def disabled(self, label):
        """Whether the user's launchd keeps ``label`` from starting at login; None without a login session."""
        result = self.launchctl('print-disabled', f'gui/{self.user.pw_uid}', check=False, timeout=30)
        if result.returncode != 0:
            return None
        return re.search(rf'"{re.escape(label)}"\s*=>\s*(true|disabled)', result.stdout or '') is not None

    def broker_processes(self):
        """The user's processes that run an akdbx broker (`akdbx serve`), other than their LaunchAgent's."""
        result = self.run([self.tool('ps'), '-axww', '-o', 'pid=,uid=,command='], timeout=30)
        found = []
        for line in (result.stdout or '').splitlines() if result.returncode == 0 else []:
            parts = line.split(None, 2)
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            pid, uid, words = int(parts[0]), int(parts[1]), parts[2].split()
            if uid != self.user.pw_uid or pid == self.unit_pid or 'serve' not in words:
                continue
            head = words[:words.index('serve')]
            if any(word == 'akdbx.cli' or os.path.basename(word) == 'akdbx' for word in head):
                found.append(pid)
        return sorted(found)

    def check_unit(self):
        if os.path.lexists(self.unit_path):
            try:
                value = read_plist(self.unit_path, self.root_uid)
            except (Refusal, OSError):
                value = None
            if not isinstance(value, dict) or value.get('Comment') != MARKER:
                raise Refusal(f'{self.unit_path} exists and was not written by akdbx isolate')

    def check_watch(self):
        """A lock watch LaunchAgent that this command did not write (one set up by hand) is the user's: refuse it."""
        path = self.agents / f'{WATCH_LABEL}.plist'
        if not os.path.lexists(path):
            return
        try:
            value = read_plist(path, self.user.pw_uid)
        except (Refusal, OSError):
            value = None
        if not isinstance(value, dict) or value.get('Comment') != MARKER:
            raise Refusal(f'{path} exists and was not written by akdbx isolate (a lock watch set up by hand?). As '
                          f'{self.user.pw_name}, stop and remove it (launchctl bootout gui/{self.user.pw_uid}/'
                          f'{WATCH_LABEL}; rm {path}), then run this again: akdbx isolate writes its own')

    def built_with(self, python):
        """Whether the install's environment was made from ``python``: another Python of the same version is a new
        install, so the Python that this run checked is the one the broker runs."""
        try:
            text = (self.venv / 'pyvenv.cfg').read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            return False
        home = next((line.split('=', 1)[1].strip() for line in text.splitlines()
                     if '=' in line and line.split('=', 1)[0].strip() == 'home'), '')
        return bool(home) and os.path.realpath(home) == os.path.realpath(python.parent)

    def check_python(self):
        if not os.path.exists(self.python_choice):
            raise Refusal(f'{self.python_choice} does not exist. Install Python 3.11 or newer from python.org and make '
                          "its files root's only (sudo chown -R root:wheel /Library/Frameworks/Python.framework && "
                          'sudo chmod -R go-w /Library/Frameworks/Python.framework), or name another root-owned '
                          'Python with --python')
        python = super().check_python()
        # The broker account (and this command, which asks the Python for its version) runs this Python's
        # standard library: a file that another user can change would run that user's code. The checks run before
        # the Python does. Its prefix is the folder above its bin folder, as Python itself finds it.
        prefix = python.parent.parent
        if python.parent.name != 'bin' or str(prefix) in {'/', '/usr'}:
            raise Refusal(f'{python} is not a Python that akdbx isolate can check: install Python 3.11 or newer from '
                          'python.org, or name another root-owned Python with --python')
        bad = unsafe_entry(prefix)
        if bad is not None:
            raise Refusal(f'{bad} must belong to root and be writable by root only: the broker would run code that '
                          f'another user can change. Fix it with: sudo chown -R root:wheel {prefix} && sudo chmod -R '
                          f'go-w {prefix} (or name another Python with --python)')
        if self.access == 'relay':
            # The broker account runs without the administrator's environment (no SSL_CERT_FILE).
            result = self.run(['/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', python, '-I', '-c', CERTIFICATES],
                              timeout=60)
            if result.returncode != 0 or result.stdout.strip() != '1':
                raise Refusal(f'{python} finds no root certificates, so the broker account cannot reach the relay over '
                              'HTTPS. For the python.org Python, run its Install Certificates.command with sudo (in '
                              '/Applications/Python 3.X), then the chown and chmod again; or use --access tailscale')
        return python

    def preflight(self):
        from .client_trust import _macos_13_or_newer
        for name in ('launchctl', 'dscl', 'dscacheutil', 'sudo', 'ps'):
            self.tool(name)
        if not _macos_13_or_newer():
            raise Refusal('a broker in its own account on macOS needs macOS 13 or newer (the CLI opens its socket '
                          'folder for search only)')
        self.check_unit()
        self.check_watch()
        self.check_files()
        if self.snapshots:
            raise Refusal('a vault with a bound snapshot folder (admit --snapshot-dir) cannot be used by a broker '
                          'account on macOS yet')
        if self.place == 'keep':
            for path in filter(None, (self.vault, self.keyfile)):
                problem = self.keep_problem(path, vault=path == self.vault)
                if problem:
                    raise Refusal(problem + ', or use --vault-place move')
            with Chain(self.vault) as chain:
                try:
                    listed = macos_acl.entries(chain.leaf[1])
                except OSError as exc:
                    raise Refusal(f'cannot read the ACL of {self.vault} ({exc})') from None
                if macos_acl.outsider(listed, {self.user.pw_uid, self.account_uid()} - {None}) is not None:
                    raise Refusal(f'{self.vault} has an ACL entry that gives a group or another account access, which '
                                  'the broker refuses (ls -le shows it): remove that entry, or use --vault-place '
                                  'move')
        # Before the wheel download: without a login session the run can stop here.
        self.unit_state = self.user_unit_state()
        self.plan_install()
        try:
            self.service_text()
        except ValueError as exc:
            raise Refusal(f'the LaunchDaemon cannot name these paths: {exc}') from None
        others = self.broker_processes()
        if others:
            raise Refusal(f'{self.user.pw_name} runs a broker outside its LaunchAgent (process '
                          f'{", ".join(map(str, others))}): stop it first (Ctrl-C locks it), then run this again')

    def keep_problem(self, path, *, vault):
        """Why the vault or its key file ``path`` cannot stay in place for the broker account, or None.

        Folders are told apart by their identity, so a volume that tells letter case apart is judged right.
        """
        home = Path(self.user.pw_dir)
        known = []
        for folder in (home, *(home / name for name in PRIVATE_FOLDERS)):
            try:
                known.append((folder, os.stat(folder)))
            except OSError:
                pass
        for index, parent in enumerate(path.parents):
            try:
                info = os.stat(parent)
            except OSError:
                continue
            for folder, seen in known:
                if not os.path.samestat(info, seen):
                    continue
                if folder != home:
                    return (f'{path} is in {folder}, which macOS privacy protection keeps closed to the broker '
                            'account: keep the vault and its key file in another folder')
                if vault and index == 0:
                    # The broker account would change the home folder and get each new file there; akdbx's
                    # own checks of the folders above ~/.config/akdbx refuse a folder that another account can change.
                    return (f'{path} is directly in your home folder, where the broker account would get each new '
                            f'file: keep the vault in a folder of its own (for example {home / "Vaults"})')
        return None

    # -- the vault in place: macOS ACL entries
    def grant(self, path, fd, uid, permissions, kind, flags=0):
        """Allow ``uid`` the ``permissions`` with an explicit entry; True when the ACL changed.

        The record gets the entry before the change, so that --undo removes it even when this run stops
        right after the change. An entry that was there before is not recorded: --undo leaves it.
        """
        # An inherited entry (a file that a program of the user made in the vault folder) counts as there.
        if any(entry.kind == macos_acl.ALLOW and entry.uid == uid and entry.permissions == permissions
               and entry.flags & ~macos_acl.INHERITED == flags for entry in macos_acl.entries(fd)):
            return False
        item = [str(path), kind, permissions, flags]
        if item not in self.granted:
            self.granted.append(item)
            self.save_record()
        return macos_acl.add(fd, uid, permissions, flags)

    def grant_folders(self, items, uid):
        # The broker needs list and search on each folder. Only folders of the desktop user that other accounts
        # cannot list and search get an entry. It names one account and allows no change, so akdbx's own checks
        # of the folders above the user's private paths (~/.config/akdbx) accept it.
        for path, fd, info in items:
            if info.st_uid == self.user.pw_uid and info.st_mode & 0o005 != 0o005:
                self.grant(path, fd, uid, macos_acl.PASS, 'pass')

    def grant_vault_folder(self, path, fd, uid):
        """The broker account makes, renames and removes files in the vault folder, and reads and writes the
        files that the user makes there (an inherited entry). A vault that the broker saves gets an entry for
        the user (persistence._share_with_client)."""
        self.grant(path, fd, uid, macos_acl.FOLDER, 'folder')
        self.grant(path, fd, uid, macos_acl.FILE, 'files', macos_acl.FILE_INHERIT | macos_acl.ONLY_INHERIT)

    def grant_file(self, path, fd, uid, *, write):
        return self.grant(path, fd, uid, macos_acl.FILE if write else macos_acl.READ | macos_acl.LOOK, 'file')

    def release_vault(self, record):
        """Remove the entries that runs added first: then the vault gets back the whole ACL that it had before the
        first run, with an entry for the account that was there then."""
        self.restore_acls(record)
        if record.get('vault_place') == 'keep':
            self.give_back(record)
        elif record.get('moved'):
            self.copy_back(record)
        self.snapshots_back(record)

    def restore_acls(self, record):
        """Remove each ACL entry that a run added, the last one first."""
        account = self.account_uid()
        for path_text, kind, permissions, flags in reversed(record.get('granted', [])):
            try:
                chain = Chain(Path(path_text), directory=kind != 'file')
            except (FileNotFoundError, Refusal) as exc:
                self.note(f'the ACL of {path_text} is left as it is ({exc})')
                continue
            with chain:
                if account is not None:
                    macos_acl.remove(chain.leaf[1], account, permissions, flags)

    def give_back(self, record):
        changed = super().give_back(record)
        account = self.account_uid()
        vault = Path(record['vault'])
        # Each file made in the vault folder while the broker had it got the account's inherited entry, when a
        # run added the inheritable entry.
        if account is None or not any(item[1] == 'files' for item in record.get('granted', [])):
            return changed
        try:
            chain = Chain(vault.parent, directory=True)
        except (FileNotFoundError, Refusal):
            return changed
        # The vault's ACL is back as it was before the first run. The identity of the file that got it tells it
        # apart: on a volume that does not tell letter case apart, listdir can spell its name in another way.
        restored = self.restored_vault if 'macos_acl' in (record.get('vault_before') or {}) else None
        inherited = macos_acl.Entry(macos_acl.ALLOW, account, macos_acl.FILE, macos_acl.INHERITED)
        kept, unchecked = [], []
        with chain:
            folder = chain.leaf[1]
            for name in os.listdir(folder):
                try:
                    # Only regular files: an open of a FIFO or a device can wait or act.
                    if not stat.S_ISREG(os.stat(name, dir_fd=folder, follow_symlinks=False).st_mode):
                        continue
                    fd = os.open(name, O_FILE, dir_fd=folder)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    unchecked.append(f'{vault.parent / name} ({exc.strerror or exc})')
                    continue
                try:
                    try:
                        info = os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or restored is not None and os.path.samestat(info, restored):
                            continue
                        present = inherited in macos_acl.entries(fd)
                    except OSError as exc:
                        unchecked.append(f'{vault.parent / name} ({exc.strerror or exc})')
                        continue
                    if present:
                        try:
                            macos_acl.remove(fd, account, macos_acl.FILE, macos_acl.INHERITED)
                        except OSError as exc:
                            kept.append(f'{vault.parent / name} ({exc.strerror or exc})')
                finally:
                    os.close(fd)
        if kept or unchecked:
            # The record stays, so that the command can run again when the cause is gone.
            problems = ([f'the broker account keeps its ACL entry on {", ".join(kept)}'] if kept else []) + (
                [f'the ACL of {", ".join(unchecked)} could not be checked'] if unchecked else [])
            raise Refusal('; '.join(problems) + ': remove the cause (for example, unlock a file that Finder locked) '
                          'and run the command again')
        return changed

    # -- steps
    def stop_own_broker(self):
        state = self.unit_state
        job = f'gui/{self.user.pw_uid}/{OWN_LABEL}'
        if state['enabled']:
            def disable():
                self.launchctl('disable', job, check=False)
                if not self.disabled(OWN_LABEL):
                    raise Refusal(f"launchd did not keep {self.user.pw_name}'s own broker ({OWN_LABEL}) from starting "
                                  f'at login; log in as {self.user.pw_name} and run this again')
            self.change(f"keep {self.user.pw_name}'s own broker from starting at login ({OWN_LABEL})", disable)
        if state.get('loaded'):
            self.change(f"stop {self.user.pw_name}'s own broker ({OWN_LABEL})", lambda: self.launchctl('bootout', job))

    def used_ids(self):
        dscl = self.tool('dscl')
        used = set()
        for folder, key in (('/Users', 'UniqueID'), ('/Groups', 'PrimaryGroupID')):
            for line in self.checked([dscl, '.', '-list', folder, key], timeout=60).stdout.splitlines():
                value = line.split()[-1] if line.split() else ''
                if value.lstrip('-').isdigit():
                    used.add(int(value))
        return used

    def create_account(self):
        dscl = self.tool('dscl')
        used = self.used_ids()
        try:
            gid = self.groups.getgrnam(self.account).gr_gid  # an earlier run that stopped part way made the group
            group_exists = True
        except KeyError:
            gid, group_exists = None, False
        free = [ident for ident in range(LAST_ID, FIRST_ID - 1, -1) if ident not in used]
        if not free:
            raise Refusal(f'no free ID from {FIRST_ID} to {LAST_ID} for the hidden account')
        if gid is None:
            gid = free[0]
        # The same number for the account and its group when it is free.
        uid = gid if gid in free else free[0]
        label = f'akdbx broker of {self.user.pw_name}'
        group, user = f'/Groups/{self.account}', f'/Users/{self.account}'
        steps = [] if group_exists else [[group, 'PrimaryGroupID', gid], [group, 'RealName', label],
                                         [group, 'Password', '*']]
        steps += [[user, 'UniqueID', uid], [user, 'PrimaryGroupID', gid], [user, 'UserShell', '/usr/bin/false'],
                  [user, 'NFSHomeDirectory', self.home], [user, 'RealName', label], [user, 'Password', '*'],
                  [user, 'IsHidden', '1']]
        for step in steps:
            self.checked([dscl, '.', '-create', *map(str, step)], timeout=60)
        self.run([self.tool('dscacheutil'), '-flushcache'], timeout=60)
        try:
            self.users.getpwnam(self.account)
        except KeyError:
            raise Refusal(f'macOS does not show the new account {self.account} yet; run this again') from None

    def ensure_account(self):
        try:
            existing = self.users.getpwnam(self.account)
        except KeyError:
            existing = None
        if existing is not None and Path(existing.pw_dir) != self.home:
            raise Refusal(f'the account {self.account} exists with another home ({existing.pw_dir})')
        if existing is None:
            self.change(f'create the hidden account {self.account} (home {self.home})', self.create_account)

        def folders():
            account = self.users.getpwnam(self.account)
            for folder in (self.paths.homes, self.base):
                folder.mkdir(parents=True, exist_ok=True, mode=0o755)
                fd = os.open(folder, O_DIR)
                try:
                    os.fchown(fd, 0, 0)
                    os.fchmod(fd, 0o755)
                finally:
                    os.close(fd)
            for folder in (self.home, self.run_dir):
                folder.mkdir(mode=0o700, exist_ok=True)
                try:
                    fd = os.open(folder, O_DIR)
                except OSError:
                    raise Refusal(f'{folder} is not a folder') from None
                try:
                    os.fchown(fd, account.pw_uid, account.pw_gid)
                    if folder == self.home:
                        os.fchmod(fd, 0o700)  # the broker sets its socket folder's mode itself
                finally:
                    os.close(fd)
            # launchd opens the log as the broker account, which cannot make a file in its root-owned folder.
            base = os.open(self.base, O_DIR)
            try:
                try:
                    fd = os.open(self.log_path.name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                                 | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=base)
                except OSError:
                    raise Refusal(f'{self.log_path} is not a file') from None
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise Refusal(f'{self.log_path} is not a file')
                    os.fchown(fd, account.pw_uid, account.pw_gid)
                    os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
            finally:
                os.close(base)
        if (existing is None or not self.home.is_dir() or not self.run_dir.is_dir()
                or not os.path.lexists(self.log_path)):
            self.change(f'create the private folders {self.home} and {self.run_dir} (mode 0700) and the log '
                        f'{self.log_path}', folders)
        elif not self.dry:
            folders()

    # -- the LaunchDaemon and the lock watch
    def service_text(self):
        argv = self.serve_argv()
        if any('\0' in part for part in argv):
            raise ValueError('a path holds a NUL character')
        return plistlib.dumps({
            'Label': self.unit_name, 'Comment': MARKER, 'UserName': self.account, 'GroupName': self.account,
            'ProgramArguments': argv, 'WorkingDirectory': '/', 'Umask': 0o077,
            'EnvironmentVariables': {'HOME': str(self.home), 'LANG': 'en_US.UTF-8', 'PATH': '/usr/bin:/bin'},
            'RunAtLoad': True, 'ProcessType': 'Standard',
            # Exit status 0 is a stop; anything else (a crash, a refusal) starts it again after 10 seconds.
            'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 10,
            'StandardOutPath': str(self.log_path), 'StandardErrorPath': str(self.log_path),
        }).decode('utf-8')

    def log_hint(self):
        return f'sudo cat {self.log_path}'

    def unlock_socket(self):
        from .macos import macos_page_socket
        return macos_page_socket(self.socket)

    def loaded(self, target):
        return self.launchctl('print', target, check=False, timeout=30).returncode == 0

    def boot_out(self, target):
        """Remove a launchd job and wait until launchd no longer has it (a new bootstrap fails before then)."""
        self.launchctl('bootout', target, check=False)
        for _ in range(STOP_CHECKS):
            if not self.loaded(target):
                return
            self.sleep(0.25)
        raise Refusal(f'launchd still has {target} after its stop; see {self.log_hint()}')

    def start_service(self, verb):
        target = f'system/{self.unit_name}'

        def start():
            self.launchctl('enable', target)
            loaded = self.loaded(target)
            if loaded and verb == 'restart':
                # A new plist, install, relay registration or vault file: launchd reads the plist again.
                self.boot_out(target)
                loaded = False
            if loaded:
                self.launchctl('kickstart', target)
            else:
                self.launchctl('bootstrap', 'system', self.unit_path)
        self.change(f'enable and {verb} the LaunchDaemon {self.unit_name}', start)

    def stop_service(self):
        target = f'system/{self.unit_name}'
        if os.path.lexists(self.unit_path) and self.loaded(target):
            self.boot_out(target)

    def watch_text(self):
        return plistlib.dumps({
            'Label': WATCH_LABEL, 'Comment': MARKER,
            # The root-owned install: the user's programs cannot change the watch's code.
            'ProgramArguments': [str(self.python), '-I', '-m', 'akdbx.cli', 'lock-watch'],
            'RunAtLoad': True, 'KeepAlive': True, 'LimitLoadToSessionType': 'Aqua', 'ProcessType': 'Interactive',
        })

    def session_helpers(self):
        """The lock watch: a LaunchAgent of the user reports the session's lock events to the broker."""
        path = self.agents / f'{WATCH_LABEL}.plist'
        data = self.watch_text()
        current = None
        try:
            with Chain(path) as chain:
                if stat.S_ISREG(chain.leaf[2].st_mode) and chain.leaf[2].st_size <= STATE_LIMIT:
                    current = os.read(chain.leaf[1], STATE_LIMIT + 1)
        except (FileNotFoundError, Refusal):
            pass
        domain = f'gui/{self.user.pw_uid}'
        target = f'{domain}/{WATCH_LABEL}'
        if current != data:
            def write():
                # A stop between the write and the reload leaves the old job loaded: the record keeps the reload.
                self.watch_reload = True
                self.save_record()
                write_user_file(self.agents, path.name, data, self.user.pw_uid, self.user.pw_gid)
            self.change(f'write the lock watch LaunchAgent {path} for {self.user.pw_name}', write)
        if self.dry:
            return
        if not self.loaded(domain):
            self.note(f'the lock watch starts at the next login of {self.user.pw_name} (no login session now); '
                      'until then the broker locks only after its idle time')
            self.watch_reload = False  # launchd loads the file at that login
            self.save_record()
            return
        loaded = self.loaded(target)
        if loaded and not self.watch_reload:
            return

        def load():
            self.launchctl('enable', target)
            if loaded:
                self.boot_out(target)
            self.launchctl('bootstrap', domain, path)
            self.watch_reload = False
            self.save_record()
        self.change(f'load the lock watch in the login session of {self.user.pw_name}', load)

    def remove_service(self):
        path = self.agents / f'{WATCH_LABEL}.plist'
        try:
            watch = read_plist(path, self.user.pw_uid)
        except (Refusal, OSError):
            watch = None
        if isinstance(watch, dict) and watch.get('Comment') == MARKER:
            target = f'gui/{self.user.pw_uid}/{WATCH_LABEL}'

            def remove_watch():
                if self.loaded(target):
                    self.boot_out(target)
                remove_user_file(path, self.user.pw_uid)
            self.change(f'stop and remove the lock watch LaunchAgent {path}', remove_watch)
        if os.path.lexists(self.unit_path):
            self.check_unit()

            def stop():
                self.stop_service()
                self.unit_path.unlink()
            self.change(f'stop and remove the LaunchDaemon {self.unit_path}', stop)

    def restore_own_broker(self, state):
        if not state.get('present'):
            return
        domain = f'gui/{self.user.pw_uid}'
        job = f'{domain}/{OWN_LABEL}'
        if state.get('enabled'):
            self.change(f"let {self.user.pw_name}'s own broker start at login again ({OWN_LABEL})",
                        lambda: self.launchctl('enable', job))
        if state.get('active'):
            if not self.dry and not self.loaded(domain):
                self.note(f"{self.user.pw_name}'s own broker starts at their next login (no login session now)")
                return

            def start():
                # A job that a retried --undo finds loaded can have exited: kickstart starts it again.
                if self.loaded(job):
                    self.launchctl('kickstart', job)
                else:
                    self.launchctl('bootstrap', domain, self.agents / f'{OWN_LABEL}.plist')
                if not self.user_broker_runs():
                    raise Refusal(f"{self.user.pw_name}'s own broker did not keep running after its start; as "
                                  f'{self.user.pw_name}, run akdbx setup again or start it by hand, then run --undo '
                                  'again')
            self.change(f"start {self.user.pw_name}'s own broker ({OWN_LABEL})", start)

    def user_broker_runs(self):
        job = f'gui/{self.user.pw_uid}/{OWN_LABEL}'
        for _ in range(6):
            self.sleep(0.5)
            result = self.launchctl('print', job, check=False, timeout=30)
            if result.returncode != 0 or not re.search(r'^\s*state = running', result.stdout or '', re.M):
                return False
        return True

    # -- what comes next
    CDP_VERSION = '0.93.0'

    def routes_note(self):
        if self.cdp_profile is None and not self.cdp_from_flag:
            # Guided setup on macOS saves no CDP profile: only the option sets one.
            routes = ('Pins use the browser extension route. To use the CDP route, run this command again with '
                      '--cdp-profile DIR (a private Chrome profile folder of yours).')
        else:
            routes = self.cdp_note()
        return routes + (' Native field pins and Android devices over adb are not available with a broker in its own '
                         'account (the Android credential provider pairs over HTTPS and is not part of this '
                         'refusal).')

    def leftovers_note(self):
        return (f'The account {self.account}, its folder {self.base} and {self.venv.parent} stay. To remove them: '
                f'sudo dscl . -delete /Users/{self.account} && sudo dscl . -delete /Groups/{self.account} && '
                f'sudo rm -rf {self.base} {self.venv.parent}')
