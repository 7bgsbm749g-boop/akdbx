"""Remove every trace of a site, and of bot-check vendors, from a browser profile folder.

A bot check (DataDome, a Cloudflare challenge, ...) remembers a browser that it
once flagged through cookies, storage and cached scripts, also under other
sites that embed the vendor. Before a retry, `akdbx site-access reset` removes
every such trace and then proves it with a raw scan of every file (LevelDB
stores record by record, live and deleted). The result is `clean: true` only
when that scan finds nothing.

Two profile kinds are handled:
  * Chromium family (Chrome, Chromium, Helium, Edge, Brave): the user-data
    folder that holds `Default` and `Profile N` (or one such profile folder).
    Only the profile subfolders and the root files are walked: the other root
    folders hold shipped component lists that name vendor domains as rules.
  * Firefox: a profile folder (it holds `prefs.js` or `times.json`). Firefox
    keeps its disk cache outside the profile; pass that folder in `extra_dirs`.

The browser must be stopped. Matching is case-insensitive in Latin-1 and
UTF-16LE. Reports carry names, relative paths and counts only, never values.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import leveldb_raw

VENDOR_PATTERNS: dict[str, list[str]] = {
    'datadome': ['captcha-delivery.com', 'datadome.co', 'datado.me', 'datadome'],
    'cloudflare': ['challenges.cloudflare.com'],
    'turnstile': ['challenges.cloudflare.com'],
    'human': ['perimeterx', 'px-cdn.net', 'px-cloud.net', 'px-captcha', '_pxhd', '_pxvid'],
    'akamai': ['_abck', 'bm_sz', 'ak_bmsc'],
    'kasada': ['kpsdk'],
    'arkose': ['arkoselabs.com', 'funcaptcha.com', 'arkoselabs'],
    'recaptcha': ['recaptcha.net', 'recaptcha'],
    'hcaptcha': ['hcaptcha.com'],
    'imperva': ['incap_ses', 'visid_incap', 'reese84'],
    'aws_waf': ['aws-waf-token'],
    # Fastly's image challenge and a site's own check leave nothing outside the
    # site's own data, which the site pattern already removes.
    'fastly': [],
    'site_own': [],
    'other': [],
}
DEFAULT_VENDORS = ('datadome', 'cloudflare')

CHROMIUM_CACHE_DIRS = ('Cache', 'Code Cache', 'GPUCache', 'DawnGraphiteCache', 'DawnWebGPUCache',
                       'Shared Dictionary/cache')
FIREFOX_CACHE_DIRS = ('cache2', 'startupCache', 'thumbnails')
PROFILE_DIR = re.compile(r'^(Default|Profile \d+|Guest Profile|System Profile)$')
SESSION_NAMES = ('Current Session', 'Current Tabs', 'Last Session', 'Last Tabs')
FIREFOX_STATE_FILES = ('SiteSecurityServiceState', 'AlternateServices', 'ClientAuthRememberList')
MOZLZ4_MAGIC = b'mozLz40\0'
TEMP = '.akdbx-reset'
LEFTOVERS = (TEMP, '.akdbx-new', '.akdbx-old')  # From a run that was cut short.
CHUNK = 8 << 20

Emit = Callable[[dict], None]


def print_json_line(record: dict) -> None:
    print(json.dumps(record), flush=True)


def site_patterns(sites: Iterable[str], vendors: Iterable[str] | None = None) -> list[str]:
    """Lower-case patterns for the sites (registrable domains) and the vendors' markers."""
    vendors = DEFAULT_VENDORS if vendors is None else tuple(vendors)
    unknown = [v for v in vendors if v not in VENDOR_PATTERNS]
    if unknown:
        raise ValueError(f'unknown vendor {unknown[0]!r}; use one of {list(VENDOR_PATTERNS)}')
    patterns = set()
    for site in sites:
        site = str(site).strip().lower().strip('.')
        if '.' not in site or len(site) < 4 or not re.fullmatch(r'[a-z0-9.-]+', site):
            raise ValueError(f'site must be a registrable domain such as example.com, not {site!r}')
        patterns.add(site)
    for vendor in vendors:
        patterns.update(VENDOR_PATTERNS[vendor])
    if not patterns:
        raise ValueError('nothing to remove: give a site or a vendor')
    return sorted(patterns)


class Matcher:
    """Case-insensitive search for the patterns in text and in raw bytes (Latin-1 and UTF-16LE)."""

    def __init__(self, patterns: Iterable[str]):
        self.patterns = sorted({p.lower() for p in patterns})
        alternatives = [re.escape(p.encode('latin1')) for p in self.patterns]
        alternatives += [re.escape(p.encode('utf-16-le')) for p in self.patterns]
        self.regex = re.compile(b'|'.join(alternatives), re.IGNORECASE)
        self.overlap = 2 * max(len(p) for p in self.patterns)

    def text(self, value) -> bool:
        return value is not None and any(p in str(value).lower() for p in self.patterns)

    def raw(self, data) -> bool:
        return bool(self.regex.search(data))

    def file(self, path: Path) -> bool:
        """Raw match of a file's bytes, read in chunks; a mozLz4 file is also matched decompressed."""
        try:
            with open(path, 'rb') as handle:
                head = handle.read(len(MOZLZ4_MAGIC))
                if head == MOZLZ4_MAGIC:
                    data = head + handle.read()
                    return self.raw(data) or self.raw(mozlz4_decompress(data))
                tail = head
                while True:
                    chunk = handle.read(CHUNK)
                    if self.raw(tail + chunk):
                        return True
                    if not chunk:
                        return False
                    tail = chunk[-self.overlap:]
        except ValueError:
            return True  # A mozLz4 file that cannot be read cannot be proven clean.
        except OSError:
            return False


# --- LZ4 (Firefox mozLz4 files) ----------------------------------------------

def lz4_block_decompress(data: bytes) -> bytes:
    """Decompress one raw LZ4 block."""
    out, pos, end = bytearray(), 0, len(data)
    try:
        while pos < end:
            token = data[pos]
            pos += 1
            length = token >> 4
            if length == 15:
                while True:
                    byte = data[pos]
                    pos += 1
                    length += byte
                    if byte != 255:
                        break
            if pos + length > end:
                raise ValueError('LZ4 literals run past the end')
            out += data[pos:pos + length]
            pos += length
            if pos >= end:
                break
            offset = data[pos] | data[pos + 1] << 8
            pos += 2
            length = token & 15
            if length == 15:
                while True:
                    byte = data[pos]
                    pos += 1
                    length += byte
                    if byte != 255:
                        break
            leveldb_raw._copy_back(out, offset, length + 4)
    except (IndexError, leveldb_raw.LevelDBError) as error:
        raise ValueError('damaged LZ4 block') from error
    return bytes(out)


def mozlz4_decompress(data: bytes) -> bytes:
    if not data.startswith(MOZLZ4_MAGIC) or len(data) < 12:
        raise ValueError('not a mozLz4 file')
    size = struct.unpack_from('<I', data, 8)[0]
    out = lz4_block_decompress(data[12:])
    if len(out) != size:
        raise ValueError('mozLz4 file has the wrong length')
    return out


def mozlz4_compress(data: bytes) -> bytes:
    """A valid mozLz4 file with one literal-only LZ4 sequence (no compression, but no format risk)."""
    length = len(data)
    token = bytearray([min(length, 15) << 4])
    if length >= 15:
        rest = length - 15
        token += b'\xff' * (rest // 255) + bytes([rest % 255])
    return MOZLZ4_MAGIC + struct.pack('<I', length) + bytes(token) + data


# --- Profile kind and in-use check --------------------------------------------

def detect_browser(profile: Path) -> str:
    if (profile / 'prefs.js').is_file() or (profile / 'times.json').is_file():
        return 'firefox'
    if (profile / 'Local State').is_file() or (profile / 'Preferences').is_file() or any(
            PROFILE_DIR.match(p.name) and p.is_dir() for p in profile.iterdir()):
        return 'chromium'
    raise ValueError(f'{profile} is not a Chromium user-data folder or a Firefox profile folder')


def _pid_alive(pid: int) -> bool:
    if sys.platform == 'win32':
        return True  # os.kill would end the process on Windows; treat as maybe running.
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _proc_holder(profile: Path) -> int | None:
    """Linux: a process started with this folder as --user-data-dir or -profile."""
    proc = Path('/proc')
    if not proc.is_dir():
        return None
    wanted = {str(profile), os.path.realpath(profile)}
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv = (entry / 'cmdline').read_bytes().decode('utf8', 'replace').split('\0')
        except OSError:
            continue
        for index, arg in enumerate(argv):
            value = None
            if arg.startswith('--user-data-dir='):
                value = arg.split('=', 1)[1]
            elif arg in ('-profile', '--profile') and index + 1 < len(argv):
                value = argv[index + 1]
            elif arg.startswith(('-profile=', '--profile=')):
                value = arg.split('=', 1)[1]
            if value and (value.rstrip('/\\') in wanted or os.path.realpath(value) in wanted):
                return int(entry.name)
    return None


def profile_in_use(profile: Path) -> tuple[bool, str] | None:
    """(certain, reason) when a browser has, or may have, the profile open; None when it is free.

    Linux: the process list. Everywhere: the browsers' lock files. A symlink
    lock names host and pid (Chromium `SingletonLock`, Firefox `lock`); a stale
    one (dead pid on this host) is ignored. Firefox's `.parentlock` holds an
    fcntl lock on POSIX; on Windows `parent.lock` (Firefox) and `lockfile`
    (Chromium) cannot be opened while the browser runs.
    """
    pid = _proc_holder(profile)
    if pid:
        return True, f'a browser process (pid {pid}) has the profile open'
    for name in ('SingletonLock', 'lock'):
        link = profile / name
        if not (link.is_symlink() or link.exists()):
            continue
        try:
            target = os.readlink(link)
        except OSError:
            return False, f'{name} exists'
        match = re.match(r'^(.*?)[-:]\+?(\d+)$', target)
        if not match:
            return False, f'{name} exists'
        host, pid = match.group(1), int(match.group(2))
        same_host = name == 'lock' or host == socket.gethostname()
        if not same_host:
            return False, f'{name} names another host'
        if _pid_alive(pid):
            return True, f'{name} names a running process (pid {pid})'
    for name in ('.parentlock', 'parent.lock', 'lockfile'):
        lock = profile / name
        if not lock.is_file():
            continue
        if sys.platform == 'win32':
            try:
                os.close(os.open(lock, os.O_RDWR))
            except PermissionError:
                return True, f'{name} is held by a running browser'
            except OSError:
                return False, f'{name} could not be checked'
            continue
        if name != '.parentlock':
            continue  # Windows-only names left behind on a POSIX disk.
        try:
            import fcntl
            fd = os.open(lock, os.O_RDWR)
        except (ImportError, OSError):
            return False, f'{name} could not be checked'
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_UN)
        except OSError:
            return True, f'{name} is locked by a running browser'
        finally:
            os.close(fd)
    return None


# --- Walking ------------------------------------------------------------------

def _profile_dirs(profile: Path, browser: str) -> list[Path]:
    if browser == 'firefox':
        return [profile]
    dirs = [p for p in sorted(profile.iterdir()) if PROFILE_DIR.match(p.name) and p.is_dir()]
    return dirs or [profile]


def walk(profile: Path, browser: str) -> Iterator[tuple[str, list[str], list[str]]]:
    """os.walk over what may hold traces: a Chromium user-data folder's profiles and root files."""
    dirs = _profile_dirs(profile, browser)
    if dirs == [profile]:
        yield from os.walk(profile)
        return
    names = sorted(os.listdir(profile))
    yield str(profile), [d.name for d in dirs], [f for f in names if (profile / f).is_file()]
    for folder in dirs:
        yield from os.walk(folder)


def _leveldb_dirs(profile: Path, browser: str) -> list[Path]:
    return sorted(Path(current) for current, _dirs, files in walk(profile, browser)
                  if 'CURRENT' in files and any(f.startswith('MANIFEST-') for f in files))


def _store_file(name: str) -> bool:
    """A file LevelDB itself owns in a store folder."""
    return bool(leveldb_raw.DATA_FILE.match(name)) or name.startswith('MANIFEST-') or name in (
        'CURRENT', 'LOCK', 'LOG', 'LOG.old') or re.fullmatch(r'\d+\.dbtmp', name) is not None


def _is_indexeddb(path: Path) -> bool:
    return 'IndexedDB' in path.parts or path.name.endswith('.indexeddb.leveldb')


def _leveldb_hits(folder: Path, matcher: Matcher) -> int:
    return sum(1 for r in leveldb_raw.iter_records(folder) if matcher.raw(r.user_key) or matcher.raw(r.value))


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def _replace_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + TEMP)
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _tree_matches(folder: Path, matcher: Matcher) -> bool:
    for current, dirs, files in os.walk(folder):
        if any(matcher.text(n) for n in dirs + files):
            return True
        if any(matcher.file(Path(current) / f) for f in files):
            return True
    return False


# --- Store cleaners ---------------------------------------------------------

def clean_sqlite(path: Path, matcher: Matcher, dry_run: bool) -> tuple[dict, list[str]]:
    """Delete matching rows in every ordinary table, then VACUUM so free pages keep no copy."""
    removed, errors = {}, []
    try:
        con = sqlite3.connect(f'file:{path.as_posix()}?mode={"ro" if dry_run else "rw"}', uri=True, timeout=5)
    except sqlite3.Error as error:
        return removed, [type(error).__name__]
    try:
        tables = con.execute("SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()
        virtual = [n for n, sql in tables if (sql or '').upper().startswith('CREATE VIRTUAL')]
        for name, _sql in tables:
            if name.startswith('sqlite_') or name in virtual or any(name.startswith(v + '_') for v in virtual):
                continue
            quoted = '"' + name.replace('"', '""') + '"'
            columns = [row[1] for row in con.execute(f'PRAGMA table_info({quoted})')]
            if not columns:
                continue
            terms = [(c, p) for c in columns for p in matcher.patterns]
            where = ' OR '.join('instr(lower(CAST("{}" AS TEXT)), ?) > 0'.format(c.replace('"', '""'))
                                for c, _ in terms)
            params = [p for _, p in terms]
            try:
                count = con.execute(f'SELECT count(*) FROM {quoted} WHERE {where}', params).fetchone()[0]
                if count:
                    removed[name] = count
                    if not dry_run:
                        con.execute(f'DELETE FROM {quoted} WHERE {where}', params)
            except sqlite3.Error as error:
                errors.append(f'{name}: {type(error).__name__}')
        if not dry_run:
            con.commit()
            if removed or matcher.file(path) or matcher.file(Path(str(path) + '-wal')):
                con.execute('VACUUM')
    except sqlite3.Error as error:
        errors.append(type(error).__name__)
    finally:
        con.close()
    return removed, errors


def prune_json(value, matcher: Matcher):
    """Drop dict keys and list items that match; return (new_value, removed_count)."""
    removed = 0
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if matcher.text(key) or (isinstance(item, str) and matcher.text(item)):
                removed += 1
                continue
            item, count = prune_json(item, matcher)
            removed += count
            out[key] = item
        return out, removed
    if isinstance(value, list):
        out = []
        for item in value:
            if (isinstance(item, str) and matcher.text(item)) or (
                    isinstance(item, (dict, list)) and _names_match(item, matcher)):
                removed += 1
                continue
            item, count = prune_json(item, matcher)
            removed += count
            out.append(item)
        return out, removed
    return value, 0


def _names_match(item, matcher: Matcher) -> bool:
    # A list element that is a record about a matching origin (server entry, NAK pair) goes whole.
    if isinstance(item, list):
        return any(isinstance(x, str) and matcher.text(x) for x in item)
    return any(isinstance(v, str) and matcher.text(v) for v in item.values()) or any(
        isinstance(v, list) and _names_match(v, matcher) for v in item.values())


# --- The reset ----------------------------------------------------------------

class _Reset:
    def __init__(self, profile: Path, matcher: Matcher, browser: str, dry_run: bool,
                 extra_dirs: list[Path], emit: Emit):
        self.profile, self.matcher, self.browser = profile, matcher, browser
        self.dry_run, self.extra_dirs, self._emit = dry_run, extra_dirs, emit
        self.steps = 0

    def rel(self, path: Path) -> str:
        try:
            return Path(path).relative_to(self.profile).as_posix()
        except ValueError:
            return str(path)

    def say(self, **record) -> None:
        if 'step' in record:
            self.steps += 1
        self._emit(record)

    def drop(self, step: str, path: Path, **extra) -> None:
        self.say(step=step, removed=self.rel(path), **extra)
        if not self.dry_run:
            _remove(path)

    def walk(self):
        return walk(self.profile, self.browser)

    # Caches go whole: Chromium's always, Firefox's and extra folders when they hold a match.
    def caches(self) -> None:
        if self.browser == 'chromium':
            for base in sorted({self.profile, *_profile_dirs(self.profile, self.browser)}):
                for name in CHROMIUM_CACHE_DIRS:
                    if (base / name).exists():
                        self.drop('cache', base / name)
        else:
            for name in FIREFOX_CACHE_DIRS:
                if (self.profile / name).is_dir() and _tree_matches(self.profile / name, self.matcher):
                    self.drop('cache', self.profile / name)
        for folder in self.extra_dirs:
            if folder.is_dir() and _tree_matches(folder, self.matcher):
                self.drop('cache', folder)

    # A run cut short between the two renames of a rebuild leaves STORE.akdbx-old without STORE: put it back.
    def recover(self) -> None:
        for current, dirs, _files in self.walk():
            for name in dirs:
                base = Path(current) / name[:-len('.akdbx-old')]
                if name.endswith('.akdbx-old') and not base.exists():
                    self.say(step='recovered', path=self.rel(base))
                    if not self.dry_run:
                        os.replace(Path(current) / name, base)

    # Cache Storage is a cache too, and third-party cached scripts can merely mention a site's URL:
    # an origin folder that holds a match goes whole.
    def cache_storage(self) -> None:
        for current, dirs, _files in self.walk():
            if Path(current).name != 'CacheStorage':
                continue
            for name in list(dirs):
                folder = Path(current) / name
                if self.matcher.text(name) or _tree_matches(folder, self.matcher):
                    self.drop('cache-storage', folder)
                    dirs.remove(name)

    # Folders and files whose name matches (IndexedDB, Firefox storage/default/https+++site, ...),
    # and Chrome's stray temporary store copies (.com.google.Chrome.*), which can hold old data.
    def by_name(self) -> None:
        for current, dirs, files in self.walk():
            for name in list(dirs) + files:
                if self.matcher.text(name) or name.startswith('.com.google.Chrome.') or name.endswith(LEFTOVERS):
                    self.drop('by-name', Path(current) / name)
                    if name in dirs:
                        dirs.remove(name)

    # Data folders that an index names: storage buckets (WebStorage/QuotaManager -> WebStorage/ID)
    # and sandboxed file systems (File System/Origins -> File System/ID). The index rows and keys
    # go in the SQLite and LevelDB steps.
    def indexed_folders(self) -> None:
        for current, _dirs, files in self.walk():
            if 'QuotaManager' not in files:
                continue
            quota = Path(current) / 'QuotaManager'
            try:
                con = sqlite3.connect(f'file:{quota.as_posix()}?mode=ro', uri=True)
                try:
                    rows = con.execute('SELECT * FROM buckets').fetchall()
                    columns = [d[0] for d in con.execute('SELECT * FROM buckets LIMIT 0').description]
                finally:
                    con.close()
            except sqlite3.Error:
                continue
            id_column = columns.index('id') if 'id' in columns else 0
            for row in rows:
                if any(isinstance(v, str) and self.matcher.text(v) for v in row):
                    folder = quota.parent / str(row[id_column])
                    if folder.exists():
                        self.drop('bucket', folder)
        for db in _leveldb_dirs(self.profile, self.browser):
            if db.name != 'Origins' or db.parent.name != 'File System':
                continue
            try:
                items = leveldb_raw.live_items(db)
            except (leveldb_raw.LevelDBError, OSError) as error:
                self.say(step='file-system', path=self.rel(db), error=type(error).__name__)
                continue
            for key, value in items.items():
                name = value.decode('latin1')
                if key.startswith(b'ORIGIN:') and self.matcher.raw(key) and re.fullmatch(r'[\w.-]+', name) \
                        and name not in ('.', '..') and (db.parent / name).exists():
                    self.drop('file-system', db.parent / name)

    def leveldbs(self) -> None:
        for db in _leveldb_dirs(self.profile, self.browser):
            rel = self.rel(db)
            # Info logs are plain text that can name removed keys.
            for name in ('LOG', 'LOG.old'):
                if (db / name).is_file() and self.matcher.file(db / name):
                    self.drop('leveldb-log', db / name)
            if _is_indexeddb(db):
                try:
                    hits = _leveldb_hits(db, self.matcher)
                except (leveldb_raw.LevelDBError, OSError) as error:
                    self.say(step='indexeddb', path=rel, error=type(error).__name__)
                    continue
                # A blob (a stored file or large value) that matches condemns its database too.
                blob = db.with_name(db.name.replace('.leveldb', '.blob'))
                blob_hit = blob.is_dir() and _tree_matches(blob, self.matcher)
                if hits or blob_hit:
                    self.drop('indexeddb', db, records=hits)
                    if blob.exists():
                        self.drop('indexeddb', blob)
                continue
            try:
                self.rebuild(db)
            except (leveldb_raw.LevelDBError, OSError) as error:
                self.say(step='leveldb', path=rel, error=type(error).__name__)

    def rebuild(self, db: Path) -> None:
        """Delete matching keys (and the Session Storage maps of a matching namespace) by rebuilding the store."""
        records = _leveldb_hits(db, self.matcher)
        manifest_hit = any(self.matcher.file(f) for f in db.iterdir() if f.name.startswith('MANIFEST-'))
        if not records and not manifest_hit:
            return
        manifest = leveldb_raw.read_manifest(db)
        items = leveldb_raw.live_items(db)
        doomed = {k for k, v in items.items() if self.matcher.raw(k) or self.matcher.raw(v)}
        maps = tuple(b'map-' + items[k] + b'-' for k in doomed
                     if k.startswith(b'namespace-') and items[k].isdigit())
        if maps:
            doomed.update(k for k in items if k.startswith(maps))
        self.say(step='leveldb', path=self.rel(db), deleted=len(doomed), kept=len(items) - len(doomed),
                 records=records)
        if self.dry_run:
            return
        keep = {k: v for k, v in items.items() if k not in doomed}
        fresh, old = db.with_name(db.name + '.akdbx-new'), db.with_name(db.name + '.akdbx-old')
        for leftover in (fresh, old):
            _remove(leftover)
        leveldb_raw.write_fresh(fresh, keep, comparator=manifest.comparator or leveldb_raw.BYTEWISE)
        if leveldb_raw.live_items(fresh) != keep:
            _remove(fresh)
            raise leveldb_raw.LevelDBError('rebuilt store does not read back')
        # Keep what is not this store's own (Chromium nests stores: shared_proto_db/metadata).
        for entry in db.iterdir():
            if not _store_file(entry.name):
                os.replace(entry, fresh / entry.name)
        os.replace(db, old)
        os.replace(fresh, db)
        shutil.rmtree(old)

    # Session restore files that name a match: delete.
    def sessions(self) -> None:
        for current, _dirs, files in self.walk():
            here = Path(current)
            for name in files:
                if (here.name == 'Sessions' or name in SESSION_NAMES) and self.matcher.file(here / name):
                    self.drop('session-file', here / name)

    def stores(self) -> None:
        """SQLite rows, JSON entries and, for Firefox, text lines, state files and mozLz4 files."""
        for current, _dirs, files in self.walk():
            here = Path(current)
            for name in files:
                path = here / name
                if path.is_symlink() or not path.is_file() or name.endswith(('-journal', '-wal', '-shm', TEMP)):
                    continue
                try:
                    with open(path, 'rb') as handle:
                        head = handle.read(16)
                except OSError:
                    continue
                if head.startswith(b'SQLite format 3'):
                    self.sqlite(path)
                elif head.startswith(MOZLZ4_MAGIC):
                    self.mozlz4(path)
                elif self.browser == 'firefox' and here == self.profile and (
                        name.endswith('.txt') or name in ('prefs.js', 'user.js')):
                    self.text_lines(path)
                elif self.browser == 'firefox' and here == self.profile and name.startswith(FIREFOX_STATE_FILES):
                    if self.matcher.file(path):
                        self.drop('state-file', path)
                elif head.lstrip()[:1] in (b'{', b'[') and path.stat().st_size < 50_000_000:
                    self.json_file(path)

    def sqlite(self, path: Path) -> None:
        # Firefox IndexedDB (storage/*/ORIGIN/idb/*.sqlite): rows depend on each other; delete the database.
        if self.browser == 'firefox' and path.parent.name == 'idb':
            removed, errors = clean_sqlite(path, self.matcher, True)
            if removed or self.matcher.file(path) or self.matcher.file(Path(str(path) + '-wal')):
                self.drop('indexeddb', path)
                for suffix in ('-wal', '-shm', '-journal'):
                    if Path(str(path) + suffix).exists():
                        self.drop('indexeddb', Path(str(path) + suffix))
                files = path.with_suffix('.files')
                if files.exists():
                    self.drop('indexeddb', files)
            return
        removed, errors = clean_sqlite(path, self.matcher, self.dry_run)
        if removed or errors:
            self.say(step='sqlite', path=self.rel(path), rows=removed, **({'errors': errors} if errors else {}))

    def json_file(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding='utf8'))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        new, removed = prune_json(data, self.matcher)
        if removed:
            self.say(step='json', path=self.rel(path), entries=removed)
            if not self.dry_run:
                _replace_bytes(path, json.dumps(new, separators=(',', ':')).encode('utf8'))

    def text_lines(self, path: Path) -> None:
        lines = path.read_bytes().splitlines(keepends=True)
        keep = [line for line in lines if not self.matcher.raw(line)]
        if len(keep) != len(lines):
            self.say(step='text', path=self.rel(path), lines=len(lines) - len(keep))
            if not self.dry_run:
                _replace_bytes(path, b''.join(keep))

    def mozlz4(self, path: Path) -> None:
        """A matching session file goes; another mozLz4 JSON file is pruned and rewritten."""
        if not self.matcher.file(path):
            return
        session = 'sessionstore' in self.rel(path) or path.name.startswith(('recovery.', 'previous.', 'upgrade.'))
        if not session:
            try:
                data = json.loads(mozlz4_decompress(path.read_bytes()))
                new, removed = prune_json(data, self.matcher)
                encoded = json.dumps(new, separators=(',', ':')).encode('utf8')
                if not self.matcher.raw(encoded):
                    self.say(step='mozlz4', path=self.rel(path), entries=removed)
                    if not self.dry_run:
                        _replace_bytes(path, mozlz4_compress(encoded))
                    return
            except (OSError, ValueError, UnicodeDecodeError):
                pass
        self.drop('session-file' if session else 'mozlz4', path)

    # The proof: every file raw, every LevelDB store record by record (live and deleted).
    def scan(self) -> list[dict]:
        hits = []
        stores = set(_leveldb_dirs(self.profile, self.browser))
        for db in sorted(stores):
            try:
                count = _leveldb_hits(db, self.matcher)
            except (leveldb_raw.LevelDBError, OSError) as error:
                hits.append(dict(path=self.rel(db), leveldb_error=type(error).__name__))
                continue
            if count:
                hits.append(dict(path=self.rel(db), leveldb_records=count))
        walks = [self.walk()] + [os.walk(d) for d in self.extra_dirs if d.is_dir()]
        for walker in walks:
            for current, dirs, files in walker:
                here = Path(current)
                for name in dirs:
                    if self.matcher.text(name):
                        hits.append(dict(path=self.rel(here / name), name=True))
                for name in files:
                    path = here / name
                    if self.matcher.text(name):
                        hits.append(dict(path=self.rel(path), name=True))
                    elif here in stores and leveldb_raw.DATA_FILE.match(name) and not name.endswith('.log'):
                        continue  # Compressed table blocks: the record scan above is the proof.
                    elif not path.is_symlink() and path.is_file() and self.matcher.file(path):
                        hits.append(dict(path=self.rel(path), raw=True))
        return hits


def _prepare(profile, sites, vendors, extra_dirs, dry_run, emit) -> _Reset:
    profile = Path(profile).expanduser().resolve()
    if not profile.is_dir():
        raise ValueError(f'{profile} is not a folder')
    matcher = Matcher(site_patterns(sites, vendors))
    browser = detect_browser(profile)
    extras = [Path(d).expanduser().resolve() for d in extra_dirs]
    if any(d == profile or profile.is_relative_to(d) for d in extras):
        raise ValueError('an extra folder must not hold the profile')
    return _Reset(profile, matcher, browser, dry_run, extras, emit)


def _finish(run: _Reset, dry_run: bool) -> dict:
    hits = run.scan()
    steps = run.steps  # Actions only; the 'left' lines below are the proof's findings.
    for hit in hits:
        run.say(step='left', **hit)
    result = dict(ok=not hits, clean=not hits and not dry_run, left=len(hits), patterns=run.matcher.patterns,
                  browser=run.browser, steps=steps)
    run.say(ok=result['ok'], clean=result['clean'], left=result['left'])
    return result


def scan_profile(profile: Path, sites: list[str], vendors: list[str] | None = None, *,
                 extra_dirs: Iterable[Path] = (), emit: Emit = print_json_line) -> dict:
    """Only the proof: report what still matches, change nothing. `clean` is true when nothing does."""
    run = _prepare(profile, sites, vendors, extra_dirs, True, emit)
    run.say(profile=str(run.profile), browser=run.browser, patterns=run.matcher.patterns, scan_only=True)
    result = _finish(run, False)
    return result


def reset_profile(profile: Path, sites: list[str], vendors: list[str] | None = None, *, dry_run: bool = False,
                  extra_dirs: Iterable[Path] = (), emit: Emit = print_json_line,
                  force_unlocked: bool = False) -> dict:
    """Remove every trace of the sites and vendors from a stopped browser's profile, then prove it.

    vendors=None means DEFAULT_VENDORS; [] means the sites only. A profile that a
    running browser holds is refused; one whose lock cannot be checked is refused
    unless force_unlocked. Returns {'ok', 'clean', 'left', 'patterns', 'browser',
    'steps'} (plus 'error' when refused); `clean` is true only when the final scan
    finds nothing and this was not a dry run.
    """
    run = _prepare(profile, sites, vendors, extra_dirs, dry_run, emit)
    in_use = profile_in_use(run.profile)
    if in_use and (in_use[0] or not force_unlocked):
        certain, reason = in_use
        error = reason + ('; stop the browser first' if certain else '; stop the browser, or force if it is stopped')
        run.say(ok=False, error=error)
        return dict(ok=False, clean=False, left=0, patterns=run.matcher.patterns, browser=run.browser,
                    steps=0, error=error)
    run.say(profile=str(run.profile), browser=run.browser, patterns=run.matcher.patterns, dry_run=dry_run)
    run.recover()
    run.caches()
    run.cache_storage()
    run.by_name()
    if run.browser == 'chromium':
        run.indexed_folders()
        run.leveldbs()
        run.sessions()
    run.stores()
    return _finish(run, dry_run)

