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
UTF-16LE. A site matches only at a domain boundary (a reset of x.com never
touches netflix.com); a vendor marker without a dot (`datadome`) matches
anywhere. Reports carry names, relative paths and counts only, never values.

What it removes is what a site or its check vendor can read or that the
browser sends to them: cookies, storage of the site's own origins (also
partitioned under other sites), caches, service workers, site content
settings, network state and history, and keys named for the site or vendor in
other origins' Local and Session Storage. What it keeps is the user's own data
and settings that no site can read (`KEPT_*`: saved passwords, bookmarks,
downloads, autofill, session restore, browser settings, extensions) and every
other origin's own databases. Matches there are reported as `kept`, not as
`left`, and do not stop `clean: true`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import stat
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
# The user's own data and settings, which no site can read: never changed, never counted against `clean`.
KEPT_FILES = {
    'chromium': {'Login Data', 'Login Data For Account', 'Web Data', 'Account Web Data', 'Bookmarks',
                 'Bookmarks.bak', 'DownloadMetadata', 'Local State', 'Secure Preferences', 'Shortcuts',
                 'Top Sites', 'Favicons', *SESSION_NAMES},
    'firefox': {'logins.json', 'logins-backup.json', 'key4.db', 'cert9.db', 'places.sqlite', 'favicons.sqlite',
                'formhistory.sqlite', 'autofill-profiles.json', 'signedInUser.json', 'prefs.js', 'user.js',
                'extensions.json', 'extension-preferences.json', 'extension-settings.json', 'handlers.json',
                'containers.json', 'xulstore.json', 'storage-sync-v2.sqlite', 'protections.sqlite'},
}
KEPT_DIRS = {
    'chromium': {'Sessions', 'Extensions', 'Local Extension Settings', 'Sync Extension Settings',
                 'Managed Extension Settings', 'Extension State', 'Extension Rules', 'Extension Scripts',
                 'Sync Data', 'Sync App Settings'},
    'firefox': {'bookmarkbackups', 'sessionstore-backups', 'extensions', 'browser-extension-data'},
}
KEPT_PREFIXES = {'chromium': ('Login Data', 'Web Data', 'Bookmarks', 'Favicons', 'Top Sites', 'Shortcuts'),
                 'firefox': ('logins', 'places.sqlite', 'favicons.sqlite', 'formhistory.sqlite', 'key4.db',
                             'sessionstore')}
# Firefox keeps session, search and add-on state compressed: the user's, never changed.
KEPT_SUFFIXES = {'chromium': (), 'firefox': ('.jsonlz4', '.mozlz4', '.baklz4', '.lz4')}
# Tables of a cleaned SQLite store that hold the user's own records: never changed.
KEPT_TABLES = {'History': {'downloads', 'downloads_url_chains', 'downloads_slices', 'meta'}}
# JSON stores of site data that the reset may change, and in Preferences only these subtrees.
JSON_STORES = {'Network Persistent State', 'TransportSecurity', 'Preferences'}
PREFERENCES_SITE_DATA = (('profile', 'content_settings', 'exceptions'),)
ORIGIN_KEYED = ('Local Storage', 'Session Storage', 'Service Worker')
# The same DOM storage kept in SQLite (newer Chromium, Chrome for Testing): maps(row_id, storage_key, ...)
# and map_entries(map_id, value_compression_type, key, value). Handled like the LevelDB stores.
DOM_SQLITE = ('LocalStorage', 'SessionStorage')
# SQLite stores of what a site can read through web APIs, or what the browser sends to it, cleaned row by
# row. Every other SQLite store (the browser's own records: Edge Collections, autofill, ...) is kept.
SITE_SQLITE = {
    'chromium': {'Cookies', 'Safe Browsing Cookies', 'History', 'Reporting and NEL', 'DIPS', 'Trust Tokens',
                 'SharedStorage', 'InterestGroups', 'BrowsingTopicsSiteData', 'Conversions',
                 'PrivateAggregation', 'Network Action Predictor', 'QuotaManager', 'Media History',
                 'heavy_ad_intervention_opt_out.db'},
    'firefox': {'cookies.sqlite', 'permissions.sqlite', 'content-prefs.sqlite', 'webappsstore.sqlite',
                'storage.sqlite'},
}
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


def _bytes_pattern(pattern: str, wide: bool) -> bytes:
    """A regex for one pattern; a domain (it has a dot) only at a domain boundary."""
    zero = b'\x00' if wide else b''
    body = b''.join(re.escape(ch.encode('latin1')) + zero for ch in pattern)
    if '.' not in pattern:
        return body
    label = b'[a-zA-Z0-9-]' + zero
    hexd = b'[0-9A-Fa-f]' + zero
    # Also a boundary: right after a percent-escape (%2F, %2C), as in Firefox's partitionKey=%28https%2Csite%29.
    before = b'(?:(?<!' + label + b')|(?<=%' + zero + hexd + hexd + b'))'
    return (before + body + b'(?!' + label + b'|\\.' + zero + b'[a-zA-Z0-9]' + zero + b')')


class Matcher:
    """Case-insensitive search for the patterns in text and in raw bytes (Latin-1 and UTF-16LE).

    A domain pattern matches only at a domain boundary: `x.com` matches `x.com`,
    `www.x.com` and `https_x.com_0`, never `netflix.com` or `x.com.example`.
    """

    def __init__(self, patterns: Iterable[str]):
        self.patterns = sorted({p.lower() for p in patterns})
        alternatives = [_bytes_pattern(p, False) for p in self.patterns]
        alternatives += [_bytes_pattern(p, True) for p in self.patterns]
        self.regex = re.compile(b'|'.join(alternatives), re.IGNORECASE)
        self.text_regex = re.compile('|'.join(_bytes_pattern(p, False).decode('latin1') for p in self.patterns),
                                     re.IGNORECASE)
        self.overlap = 4 * max(len(p) for p in self.patterns) + 8

    def text(self, value) -> bool:
        return value is not None and self.text_regex.search(str(value)) is not None

    def raw(self, data) -> bool:
        return bool(self.regex.search(data))

    def file(self, path: Path, *, strict=False) -> bool:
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
            if strict:
                raise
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

def chromium_profiles(profile: Path) -> list[Path]:
    """The profile folders (Default, Profile N, ...) of a Chromium user-data folder."""
    return [p for p in sorted(profile.iterdir()) if PROFILE_DIR.match(p.name) and p.is_dir()]


def kept_reason(rel: Path, browser: str) -> str | None:
    """Why a path (relative to the profile) is the user's own data that the reset keeps, or None."""
    for part in rel.parts:
        if part in KEPT_DIRS[browser]:
            return f'{part}: user data no site can read'
    name = rel.name
    if name and (name in KEPT_FILES[browser] or name.startswith(KEPT_PREFIXES[browser])
                 or name.endswith(KEPT_SUFFIXES[browser] or ('\0',))):
        return f'{name}: user data no site can read'
    return None


def origin_owned(rel: Path, browser: str) -> bool:
    """Storage that belongs to one origin. Its folder goes when its name or index names a match; a
    match only in its content is another site mentioning the URL, which no check can read: kept."""
    parts = rel.parts
    if browser == 'firefox':
        return len(parts) > 2 and parts[0] == 'storage'
    if 'File System' in parts and 'Origins' in parts:
        return False  # The index of the sandboxed file systems: cleaned by key.
    # ScriptCache holds the worker scripts of every origin and extension: a site's own script is useless
    # once its registration key is gone (the LevelDB step), and others only mention it.
    return any(p in ('IndexedDB', 'WebStorage', 'File System', 'blob_storage', 'ScriptCache') for p in parts) \
        and not rel.name.startswith('QuotaManager')


def _without_kept(walker, base: Path, browser: str):
    for current, dirs, files in walker:
        here = Path(current)
        rel = here.relative_to(base)
        dirs[:] = [d for d in dirs if not kept_reason(rel / d, browser)]
        if kept_reason(rel, browser):
            continue
        yield current, dirs, [f for f in files if not kept_reason(rel / f, browser)]


def walk(profile: Path, browser: str, dirs: list[Path] | None = None, *, onerror=None) -> Iterator[tuple[str, list[str], list[str]]]:
    """os.walk over what may hold traces, without the kept user data.

    A Chromium user-data folder: its root files and the chosen profile folders
    (`dirs`), never its other root folders (shipped component lists name
    vendor domains as rules). Anything else: the whole folder.
    """
    if not dirs or dirs == [profile]:
        yield from _without_kept(os.walk(profile, onerror=onerror), profile, browser)
        return
    with os.scandir(profile) as listing:
        files = sorted(f.name for f in listing if not kept_reason(Path(f.name), browser)
                       and f.is_file(follow_symlinks=False))
    yield str(profile), [d.name for d in dirs], files
    for folder in dirs:
        yield from _without_kept(os.walk(folder, onerror=onerror), profile, browser)


def _leveldb_dirs(profile: Path, browser: str, dirs: list[Path] | None = None, *, onerror=None) -> list[Path]:
    return sorted(Path(current) for current, _dirs, files in walk(profile, browser, dirs, onerror=onerror)
                  if 'CURRENT' in files and any(f.startswith('MANIFEST-') for f in files))


def _origin_keyed(db: Path) -> bool:
    return any(part in ORIGIN_KEYED for part in db.parts)


def _store_file(name: str) -> bool:
    """A file LevelDB itself owns in a store folder."""
    return bool(leveldb_raw.DATA_FILE.match(name)) or name.startswith('MANIFEST-') or name in (
        'CURRENT', 'LOCK', 'LOG', 'LOG.old') or re.fullmatch(r'\d+\.dbtmp', name) is not None


def _is_indexeddb(path: Path) -> bool:
    return 'IndexedDB' in path.parts or path.name.endswith('.indexeddb.leveldb')


def _leveldb_hits(folder: Path, matcher: Matcher, *, keys_only: bool = False) -> int:
    """Records (live and deleted) whose key, or (unless keys_only) value, matches."""
    return sum(1 for r in leveldb_raw.iter_records(folder)
               if matcher.raw(r.user_key) or (not keys_only and matcher.raw(r.value)))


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

def _sqlite_tables(con) -> list[tuple[str, str, list[str]]]:
    """(name, quoted name, columns) of each ordinary table."""
    tables = con.execute("SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()
    virtual = [n for n, sql in tables if (sql or '').upper().startswith('CREATE VIRTUAL')]
    out = []
    for name, _sql in tables:
        if name.startswith('sqlite_') or name in virtual or any(name.startswith(v + '_') for v in virtual):
            continue
        quoted = '"' + name.replace('"', '""') + '"'
        columns = [row[1] for row in con.execute(f'PRAGMA table_info({quoted})')]
        if columns:
            out.append((name, quoted, columns))
    return out


def _match_function(con, matcher: Matcher) -> None:
    con.create_function('akdbx_match', 1, lambda value: int(value is not None and (
        matcher.raw(value) if isinstance(value, bytes) else matcher.text(value))), deterministic=True)


def _where(columns: list[str]) -> str:
    return ' OR '.join('akdbx_match("{}")'.format(c.replace('"', '""')) for c in columns)


def sqlite_matches(path: Path, matcher: Matcher) -> tuple[int, int] | None:
    """(matching rows in tables the reset cleans, matching rows in kept tables), or None if unreadable."""
    kept_tables = KEPT_TABLES.get(path.name, set())
    try:
        con = sqlite3.connect(f'file:{path.as_posix()}?mode=ro', uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        _match_function(con, matcher)
        traces = kept = 0
        for name, quoted, columns in _sqlite_tables(con):
            count = con.execute(f'SELECT count(*) FROM {quoted} WHERE {_where(columns)}').fetchone()[0]
            if name in kept_tables:
                kept += count
            else:
                traces += count
        return traces, kept
    except sqlite3.Error:
        return None
    finally:
        con.close()


def _dom_tables(con):
    tables = {name: columns for name, _quoted, columns in _sqlite_tables(con)}
    keyed = [n for n, cols in tables.items() if 'storage_key' in cols]
    entries = [n for n, cols in tables.items() if 'map_id' in cols and 'key' in cols]
    return tables, keyed, entries


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _dom_plan(con, matcher: Matcher):
    """(rows to delete per table as SQL conditions, counts): the site's own maps and their entries,
    and entries whose key names a match; another origin's value that only mentions one stays."""
    _match_function(con, matcher)
    tables, keyed, entries = _dom_tables(con)
    doomed_maps = set()
    plan, counts = [], {}
    for name in keyed:
        where = 'akdbx_match("storage_key")'
        # The map's id: map_id in session_metadata, row_id in maps (Chromium's real schema).
        id_column = next((c for c in ('map_id', 'row_id') if c in tables[name]), None)
        if id_column:
            doomed_maps.update(r[0] for r in con.execute(f'SELECT {_q(id_column)} FROM {_q(name)} WHERE {where}'))
        count = con.execute(f'SELECT count(*) FROM {_q(name)} WHERE {where}').fetchone()[0]
        if count:
            plan.append((name, where, ()))
            counts[name] = count
    ids = sorted(doomed_maps)
    for name in entries:
        where = 'akdbx_match("key")' + (f' OR map_id IN ({",".join("?" * len(ids))})' if ids else '')
        count = con.execute(f'SELECT count(*) FROM {_q(name)} WHERE {where}', ids).fetchone()[0]
        if count:
            plan.append((name, where, ids))
            counts[name] = count
    return plan, counts, entries


def dom_sqlite_matches(path: Path, matcher: Matcher) -> tuple[int, int] | None:
    """(rows the reset deletes, other origins' values that only mention a match), or None if unreadable."""
    try:
        con = sqlite3.connect(f'file:{path.as_posix()}?mode=ro', uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        plan, counts, entries = _dom_plan(con, matcher)
        doomed = {name: (where, params) for name, where, params in plan}
        tables = _dom_tables(con)[0]
        kept = 0
        for name in entries:
            if 'value' not in tables[name]:
                continue
            where, params = doomed.get(name, ('0', ()))
            kept += con.execute(f'SELECT count(*) FROM {_q(name)} WHERE akdbx_match("value") AND NOT ({where})',
                                params).fetchone()[0]
        return sum(counts.values()), kept
    except sqlite3.Error:
        return None
    finally:
        con.close()


def clean_dom_sqlite(path: Path, matcher: Matcher, dry_run: bool) -> tuple[dict, list[str]]:
    """SQLite DOM storage: delete the site's own maps with their entries, and entries whose key matches."""
    try:
        con = sqlite3.connect(f'file:{path.as_posix()}?mode={"ro" if dry_run else "rw"}', uri=True, timeout=5)
    except sqlite3.Error as error:
        return {}, [type(error).__name__]
    try:
        plan, counts, _entries = _dom_plan(con, matcher)
        if not dry_run and plan:
            for name, where, params in plan:
                con.execute(f'DELETE FROM {_q(name)} WHERE {where}', params)
            con.commit()
            con.execute('VACUUM')
        return counts, []
    except sqlite3.Error as error:
        return {}, [type(error).__name__]
    finally:
        con.close()


def clean_sqlite(path: Path, matcher: Matcher, dry_run: bool) -> tuple[dict, list[str]]:
    """Delete matching rows in every ordinary table (not the kept ones), then VACUUM so free pages keep no copy."""
    removed, errors = {}, []
    kept_tables = KEPT_TABLES.get(path.name, set())
    try:
        con = sqlite3.connect(f'file:{path.as_posix()}?mode={"ro" if dry_run else "rw"}', uri=True, timeout=5)
    except sqlite3.Error as error:
        return removed, [type(error).__name__]
    try:
        _match_function(con, matcher)
        for name, quoted, columns in _sqlite_tables(con):
            if name in kept_tables:
                continue
            where = _where(columns)
            try:
                count = con.execute(f'SELECT count(*) FROM {quoted} WHERE {where}').fetchone()[0]
                if count:
                    removed[name] = count
                    if not dry_run:
                        con.execute(f'DELETE FROM {quoted} WHERE {where}')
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


def site_data_json(path: Path, data, matcher: Matcher):
    """(new data, removed) for a JSON store of site data; Preferences only in its site-data subtrees."""
    if path.name != 'Preferences':
        return prune_json(data, matcher)
    removed = 0
    for keys in PREFERENCES_SITE_DATA:
        node = data
        for key in keys:
            node = node.get(key) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            continue
        for kind, exceptions in node.items():
            if isinstance(exceptions, dict):
                for pattern in [p for p in exceptions if matcher.text(p)]:
                    del exceptions[pattern]
                    removed += 1
    return data, removed


def _names_match(item, matcher: Matcher) -> bool:
    # A list element that is a record about a matching origin (server entry, NAK pair) goes whole.
    if isinstance(item, list):
        return any(isinstance(x, str) and matcher.text(x) for x in item)
    return any(isinstance(v, str) and matcher.text(v) for v in item.values()) or any(
        isinstance(v, list) and _names_match(v, matcher) for v in item.values())


# --- The reset ----------------------------------------------------------------

class _Reset:
    def __init__(self, profile: Path, matcher: Matcher, browser: str, dry_run: bool,
                 extra_dirs: list[Path], emit: Emit, dirs: list[Path] | None = None):
        self.profile, self.matcher, self.browser = profile, matcher, browser
        self.dry_run, self.extra_dirs, self._emit = dry_run, extra_dirs, emit
        self.dirs = dirs
        self.steps = 0

    def rel(self, path: Path) -> str:
        try:
            return Path(path).relative_to(self.profile).as_posix()
        except ValueError:
            return str(path)

    def relpath(self, path: Path) -> Path:
        try:
            return Path(path).relative_to(self.profile)
        except ValueError:
            return Path(path.name)

    def say(self, **record) -> None:
        if 'step' in record:
            self.steps += 1
        self._emit(record)

    def drop(self, step: str, path: Path, **extra) -> None:
        self.say(step=step, removed=self.rel(path), **extra)
        if not self.dry_run:
            _remove(path)

    def walk(self):
        return walk(self.profile, self.browser, self.dirs)

    def leveldb_dirs(self) -> list[Path]:
        return _leveldb_dirs(self.profile, self.browser, self.dirs)

    def owned(self, path: Path) -> bool:
        return origin_owned(self.relpath(path), self.browser) or _is_indexeddb(path)

    # Caches go whole: Chromium's always, Firefox's and extra folders when they hold a match.
    def caches(self) -> None:
        if self.browser == 'chromium':
            for base in sorted({self.profile, *(self.dirs or [])}):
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

    # A run cut short between the two renames of a rebuild leaves STORE.akdbx-old without STORE: put it
    # back (it is still complete). A STORE.akdbx-new next to its STORE is an unused copy: by_name drops it.
    def recover(self) -> None:
        for current, dirs, _files in self.walk():
            for name in dirs:
                base = Path(current) / name[:-len('.akdbx-old')]
                if name.endswith('.akdbx-old') and not base.exists():
                    self.say(step='recovered', path=self.rel(base))
                    if not self.dry_run:
                        os.replace(Path(current) / name, base)

    # Cache Storage is a cache: an origin folder that holds a match goes whole (third-party cached scripts
    # can merely mention a site's URL). Service worker registrations go by key in the LevelDB step.
    def service_workers(self) -> None:
        for current, dirs, _files in self.walk():
            here = Path(current)
            if here.name == 'CacheStorage':
                for name in list(dirs):
                    folder = here / name
                    if self.matcher.text(name) or _tree_matches(folder, self.matcher):
                        self.drop('cache-storage', folder)
                        dirs.remove(name)

    # Folders and files whose name matches (IndexedDB https_SITE_0.*, Firefox storage/default/https+++SITE,
    # storage partitioned under the site, ...), and Chrome's stray temporary store copies
    # (.com.google.Chrome.*), which can hold old data.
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
        for db in self.leveldb_dirs():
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
        for db in self.leveldb_dirs():
            rel = self.rel(db)
            # Info logs are plain text that can name removed keys.
            for name in ('LOG', 'LOG.old'):
                if (db / name).is_file() and self.matcher.file(db / name):
                    self.drop('leveldb-log', db / name)
            if self.owned(db):
                continue  # Another origin's database (its name did not match): never changed.
            try:
                self.rebuild(db)
            except (leveldb_raw.LevelDBError, OSError) as error:
                self.say(step='leveldb', path=rel, error=type(error).__name__)

    def rebuild(self, db: Path) -> None:
        """Delete matching keys (and the Session Storage maps of a matching namespace) by rebuilding the store.

        In stores keyed by origin (Local Storage, Session Storage) only a key that names the site or a
        vendor goes: a value that only mentions one belongs to another origin and stays.
        """
        keys_only = _origin_keyed(db)
        records = _leveldb_hits(db, self.matcher, keys_only=keys_only)
        manifest_hit = any(self.matcher.file(f) for f in db.iterdir() if f.name.startswith('MANIFEST-'))
        if not records and not manifest_hit:
            return
        manifest = leveldb_raw.read_manifest(db)
        items = leveldb_raw.live_items(db)
        doomed = {k for k, v in items.items() if self.matcher.raw(k) or (not keys_only and self.matcher.raw(v))}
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
        # Copy what is not this store's own (Chromium nests stores: shared_proto_db/metadata). Copy,
        # not move: the old store stays complete until the new one is in place, so a run cut short
        # loses nothing (recover() puts the old one back).
        for entry in db.iterdir():
            if not _store_file(entry.name):
                if entry.is_dir() and not entry.is_symlink():
                    shutil.copytree(entry, fresh / entry.name, symlinks=True)
                else:
                    shutil.copy2(entry, fresh / entry.name, follow_symlinks=False)
        os.replace(db, old)
        os.replace(fresh, db)
        shutil.rmtree(old)

    def stores(self) -> None:
        """SQLite rows, the JSON stores of site data and Firefox's site state text files."""
        for current, _dirs, files in self.walk():
            here = Path(current)
            for name in files:
                path = here / name
                if path.is_symlink() or not path.is_file() or name.endswith(('-journal', '-wal', '-shm', TEMP)):
                    continue
                if self.owned(path):
                    continue  # Another origin's storage (its name did not match): never changed.
                try:
                    with open(path, 'rb') as handle:
                        head = handle.read(16)
                except OSError:
                    continue
                if head.startswith(b'SQLite format 3'):
                    if not self.site_sqlite(path):
                        continue  # The browser's own records: kept.
                    clean = clean_dom_sqlite if name in DOM_SQLITE else clean_sqlite
                    removed, errors = clean(path, self.matcher, self.dry_run)
                    if removed or errors:
                        self.say(step='sqlite', path=self.rel(path), rows=removed,
                                 **({'errors': errors} if errors else {}))
                elif self.browser == 'firefox' and here == self.profile and name == 'serviceworker.txt':
                    self.firefox_workers(path)
                elif self.browser == 'chromium' and name in JSON_STORES:
                    self.json_file(path)

    def site_sqlite(self, path: Path) -> bool:
        """A SQLite store of site data that the reset cleans (all others are kept)."""
        return path.name in DOM_SQLITE or path.name in SITE_SQLITE[self.browser] or (
            path.name == 'db' and path.parent.name == 'Shared Dictionary')

    def json_file(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding='utf8'))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        new, removed = site_data_json(path, data, self.matcher)
        if removed:
            self.say(step='json', path=self.rel(path), entries=removed)
            if not self.dry_run:
                _replace_bytes(path, json.dumps(new, separators=(',', ':')).encode('utf8'))

    def firefox_workers(self, path: Path) -> None:
        """serviceworker.txt: a version line, then one record of many lines per registration, each ending
        with a '#' line. A record that names the site goes whole; a partial record would make Firefox drop
        every registration."""
        lines = path.read_bytes().splitlines(keepends=True)
        if not lines:
            return
        out, record, removed = [lines[0]], [], 0
        for line in lines[1:]:
            record.append(line)
            if line.strip() == b'#':
                if any(self.matcher.raw(item) for item in record):
                    removed += 1
                else:
                    out += record
                record = []
        out += record  # An unfinished record is left as it was.
        if removed:
            self.say(step='service-worker-records', path=self.rel(path), records=removed)
            if not self.dry_run:
                _replace_bytes(path, b''.join(out))

    # The proof: every file raw, every LevelDB store record by record (live and deleted). A match the
    # reset leaves on purpose (another origin's data, the user's own data and settings, kept tables) is
    # reported as `kept`; any other match is `left`.
    def scan(self, hits: list[dict], kept: list[dict]) -> None:
        mention = 'another origin\'s data that mentions the site or a vendor'

        def unreadable(error):
            raise error

        stores = set(_leveldb_dirs(self.profile, self.browser, self.dirs, onerror=unreadable))
        for db in sorted(stores):
            try:
                count = _leveldb_hits(db, self.matcher)
                traces = 0 if self.owned(db) else _leveldb_hits(db, self.matcher, keys_only=_origin_keyed(db))
            except (leveldb_raw.LevelDBError, OSError) as error:
                hits.append(dict(path=self.rel(db), leveldb_error=type(error).__name__))
                continue
            if traces:
                hits.append(dict(path=self.rel(db), leveldb_records=traces))
            if count - traces:
                kept.append(dict(path=self.rel(db), leveldb_records=count - traces, reason=mention))
        walks = [walk(self.profile, self.browser, self.dirs, onerror=unreadable)]
        for directory in self.extra_dirs:
            try:
                if stat.S_ISDIR(directory.stat().st_mode):
                    walks.append(os.walk(directory, onerror=unreadable))
            except FileNotFoundError:
                continue  # A reset may have removed an extra cache directory.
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
                    elif here in stores:
                        continue  # Counted by the record scan above.
                    elif stat.S_ISREG(path.lstat().st_mode) and self.matcher.file(path, strict=True):
                        self.classify(path, hits, kept, mention)
        for root in ([self.profile] if not self.dirs or self.dirs == [self.profile] else self.dirs):
            for current, dirs, files in os.walk(root, onerror=unreadable):
                here = Path(current)
                rel = self.relpath(here)
                for name in files:
                    reason = kept_reason(rel / name, self.browser)
                    if reason and stat.S_ISREG((here / name).lstat().st_mode) and self.matcher.file(here / name, strict=True):
                        kept.append(dict(path=self.rel(here / name), reason=reason))

    def classify(self, path: Path, hits: list, kept: list, mention: str) -> None:
        if self.owned(path):
            kept.append(dict(path=self.rel(path), reason=mention))
            return
        with open(path, 'rb') as handle:
            head = handle.read(16)
        known = 'a browser store no site can read'
        if head.startswith(b'SQLite format 3'):
            if not self.site_sqlite(path):
                kept.append(dict(path=self.rel(path), reason=known))
                return
            counts = (dom_sqlite_matches if path.name in DOM_SQLITE else sqlite_matches)(path, self.matcher)
            if counts and not counts[0] and counts[1]:
                kept.append(dict(path=self.rel(path), rows=counts[1],
                                 reason=mention if path.name in DOM_SQLITE else 'the user\'s own records'))
                return
            hits.append(dict(path=self.rel(path), **({'rows': counts[0]} if counts and counts[0] else {'raw': True})))
            return
        if self.browser == 'chromium' and path.name == 'Preferences':
            try:
                data = json.loads(path.read_text(encoding='utf8'))
            except (OSError, ValueError, UnicodeDecodeError):
                data = None
            if data is not None:
                _new, removed = site_data_json(path, data, self.matcher)
                if not removed:
                    kept.append(dict(path=self.rel(path), reason='the user\'s settings'))
                    return
        site_store = (self.browser == 'chromium' and path.name in JSON_STORES) or (
            self.browser == 'firefox' and path.name == 'serviceworker.txt')
        if site_store:
            hits.append(dict(path=self.rel(path), raw=True))
        else:
            # Web pages read only through web APIs, whose stores the reset knows; a match in any other
            # file is in the browser's own records (HSTS and alt-svc state, Edge Collections, ...).
            kept.append(dict(path=self.rel(path), reason=known))


def _choose_dirs(profile: Path, browser: str, profile_directory: str | None) -> list[Path] | None:
    """The Chromium profile folders to reset: exactly one, never a sibling by surprise."""
    if browser != 'chromium':
        if profile_directory:
            raise ValueError('--profile-directory is only for a Chromium user-data folder')
        return None
    profiles = chromium_profiles(profile)
    if not profiles:
        if profile_directory:
            raise ValueError(f'{profile} holds no profile folders')
        return None  # One profile folder itself (it holds Preferences).
    if profile_directory:
        chosen = profile / profile_directory
        if chosen not in profiles:
            raise ValueError(f'no profile folder {profile_directory!r}; this user-data folder holds '
                             f'{[p.name for p in profiles]}')
        return [chosen]
    if len(profiles) > 1:
        raise ValueError(f'this user-data folder holds several profiles {[p.name for p in profiles]}: name the one '
                         'the attempt used with --profile-directory, so the others are not changed')
    return profiles


def _prepare(profile, sites, vendors, extra_dirs, dry_run, emit, profile_directory=None) -> _Reset:
    profile = Path(profile).expanduser().resolve()
    if not profile.is_dir():
        raise ValueError(f'{profile} is not a folder')
    matcher = Matcher(site_patterns(sites, vendors))
    browser = detect_browser(profile)
    extras = [Path(d).expanduser().resolve() for d in extra_dirs]
    if any(d == profile or profile.is_relative_to(d) for d in extras):
        raise ValueError('an extra folder must not hold the profile')
    dirs = _choose_dirs(profile, browser, profile_directory)
    return _Reset(profile, matcher, browser, dry_run, extras, emit, dirs)


def _finish(run: _Reset, dry_run: bool) -> dict:
    hits, kept = [], []
    try:
        run.scan(hits, kept)
    except OSError as error:
        hits.append(dict(path=run.rel(error.filename or run.profile), read_error=type(error).__name__))
    steps = run.steps  # Actions only; the 'left' and 'kept' lines below are the proof's findings.
    for hit in hits:
        run.say(step='left', **hit)
    for item in kept:
        run.say(step='kept', **item)
    result = dict(ok=not hits, clean=not hits and not dry_run, left=len(hits), kept=len(kept),
                  patterns=run.matcher.patterns, browser=run.browser, steps=steps)
    run.say(ok=result['ok'], clean=result['clean'], left=result['left'], kept=result['kept'])
    return result


def scan_profile(profile: Path, sites: list[str], vendors: list[str] | None = None, *,
                 extra_dirs: Iterable[Path] = (), emit: Emit = print_json_line,
                 profile_directory: str | None = None) -> dict:
    """Only the proof: report what still matches, change nothing. `clean` is true when nothing does."""
    run = _prepare(profile, sites, vendors, extra_dirs, True, emit, profile_directory)
    run.say(profile=str(run.profile), browser=run.browser, patterns=run.matcher.patterns, scan_only=True)
    return _finish(run, False)


def profile_lock_owner(profile: Path) -> Path:
    """The folder whose lock and process show a running browser: a Chromium profile folder's parent
    user-data folder holds them."""
    if (profile / 'Preferences').is_file() and not (profile / 'Local State').is_file() \
            and (profile.parent / 'Local State').is_file():
        return profile.parent
    return profile


def reset_profile(profile: Path, sites: list[str], vendors: list[str] | None = None, *, dry_run: bool = False,
                  extra_dirs: Iterable[Path] = (), emit: Emit = print_json_line,
                  force_unlocked: bool = False, profile_directory: str | None = None) -> dict:
    """Remove every trace of the sites and vendors from a stopped browser's profile, then prove it.

    vendors=None means DEFAULT_VENDORS; [] means the sites only. A Chromium
    user-data folder with several profiles needs `profile_directory`. A profile
    that a running browser holds is refused; one whose lock cannot be checked is
    refused unless force_unlocked. Returns {'ok', 'clean', 'left', 'kept',
    'patterns', 'browser', 'steps'} (plus 'error' when refused); `clean` is true
    only when the final scan finds nothing outside kept data and this was not a dry run.
    """
    run = _prepare(profile, sites, vendors, extra_dirs, dry_run, emit, profile_directory)
    owner = profile_lock_owner(run.profile)
    in_use = profile_in_use(owner) or (profile_in_use(run.profile) if owner != run.profile else None)
    if in_use and (in_use[0] or not force_unlocked):
        certain, reason = in_use
        error = reason + ('; stop the browser first' if certain else '; stop the browser, or force if it is stopped')
        run.say(ok=False, error=error)
        return dict(ok=False, clean=False, left=0, kept=0, patterns=run.matcher.patterns, browser=run.browser,
                    steps=0, error=error)
    run.say(profile=str(run.profile), browser=run.browser, patterns=run.matcher.patterns, dry_run=dry_run,
            **({'profile_directory': run.dirs[0].name} if run.dirs and run.dirs != [run.profile] else {}))
    run.recover()
    run.caches()
    run.service_workers()
    run.by_name()
    if run.browser == 'chromium':
        run.indexed_folders()
        run.leveldbs()
    run.stores()
    return _finish(run, dry_run)
