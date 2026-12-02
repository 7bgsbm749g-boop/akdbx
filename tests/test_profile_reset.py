"""Profile reset: pure-Python LevelDB reader/writer and the site trace removal on synthetic profiles.

No network and no browser. The classic-level cross-check runs only where Node
and the classic-level module are available (AKDBX_CLASSIC_LEVEL names it).
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from akdbx import leveldb_raw as L
from akdbx import profile_reset as R
from akdbx.site_access import VENDORS

CLASSIC_LEVEL = Path(os.environ.get(
    'AKDBX_CLASSIC_LEVEL', '/home/ubuntu/projects/t3-resource-manager/slot-clear-deps/node_modules/classic-level'))


# --- helpers --------------------------------------------------------------------

def quiet(records):
    return records.append


def sqlite_file(path: Path, schema: str, table: str, rows: list[tuple]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute(schema)
    con.executemany(f'INSERT INTO {table} VALUES ({",".join("?" * len(rows[0]))})', rows)
    con.commit()
    con.close()


def sqlite_rows(path: Path, table: str) -> list[tuple]:
    con = sqlite3.connect(path)
    try:
        return con.execute(f'SELECT * FROM {table}').fetchall()
    finally:
        con.close()


def log_with(entries: list[tuple[int, bytes, bytes]], seq: int) -> bytes:
    """A .log file holding one write batch of (type, key, value) entries."""
    body = b''
    for kind, key, value in entries:
        body += bytes([kind]) + L._put_varint(len(key)) + key
        if kind == L.TYPE_VALUE:
            body += L._put_varint(len(value)) + value
    return L._log_file([struct.pack('<QI', seq, len(entries)) + body])


def lz4_literals(data: bytes) -> bytes:
    """A minimal LZ4 block encoder: one literal-only sequence."""
    if len(data) < 15:
        return bytes([len(data) << 4]) + data
    rest = len(data) - 15
    return b'\xf0' + b'\xff' * (rest // 255) + bytes([rest % 255]) + data


def mozlz4(data: bytes) -> bytes:
    return b'mozLz40\0' + struct.pack('<I', len(data)) + lz4_literals(data)


def snappy_literals(data: bytes) -> bytes:
    out = L._put_varint(len(data))
    for start in range(0, len(data), 60):
        chunk = data[start:start + 60]
        out += bytes([(len(chunk) - 1) << 2]) + chunk
    return out


def block(entries: list[tuple[bytes, bytes]]) -> bytes:
    """A table block without prefix sharing and one restart point."""
    out = b''
    for key, value in entries:
        out += L._put_varint(0) + L._put_varint(len(key)) + L._put_varint(len(value)) + key + value
    return out + struct.pack('<II', 0, 1)


def table_file(records: list[tuple[bytes, int, int, bytes]], snappy: bool = False) -> bytes:
    """A minimal .ldb: one data block, an empty metaindex, an index block and the footer."""
    internal = sorted(((key + struct.pack('<Q', seq << 8 | kind), value) for key, seq, kind, value in records),
                      key=lambda kv: (kv[0][:-8], -int.from_bytes(kv[0][-8:], 'little')))
    out = b''

    def put(raw: bytes, compress: bool) -> bytes:
        nonlocal out
        payload = snappy_literals(raw) if compress else raw
        handle = L._put_varint(len(out)) + L._put_varint(len(payload))
        out += payload + bytes([1 if compress else 0]) + b'\0\0\0\0'
        return handle

    data_handle = put(block(internal), snappy)
    meta_handle = put(block([]), False)
    index_handle = put(block([(internal[-1][0], data_handle)]), False)
    footer = (meta_handle + index_handle).ljust(40, b'\0') + struct.pack('<Q', L.TABLE_MAGIC)
    return out + footer


def manifest_with_table(number: int, log_number: int, last_seq: int) -> bytes:
    name = L.BYTEWISE.encode()
    edit = (L._put_varint(1) + L._put_varint(len(name)) + name + L._put_varint(2) + L._put_varint(log_number)
            + L._put_varint(3) + L._put_varint(log_number + 1) + L._put_varint(4) + L._put_varint(last_seq)
            + L._put_varint(7) + L._put_varint(0) + L._put_varint(number) + L._put_varint(100)
            + L._put_varint(1) + b'a' + L._put_varint(1) + b'z')
    return L._log_file([edit])


def matching_records(folder: Path, matcher: R.Matcher) -> list[L.Record]:
    return [r for r in L.iter_records(folder) if matcher.raw(r.user_key) or matcher.raw(r.value)]


# --- leveldb_raw ----------------------------------------------------------------

def test_crc32c_and_snappy_vectors():
    assert L.crc32c(b'123456789') == 0xE3069283
    assert L.crc32c(b'6789', L.crc32c(b'12345')) == 0xE3069283
    # literal "abc", copy-1 (length 6, offset 3), literal "d"
    assert L.snappy_decompress(b'\x0a\x08abc\x09\x03\x00d') == b'abcabcabcd'
    # literal "xy", copy-2 (length 6, offset 2): an overlapping copy repeats the pattern
    assert L.snappy_decompress(b'\x08\x04xy\x16\x02\x00') == b'xyxyxyxy'
    long = bytes(range(100))
    assert L.snappy_decompress(L._put_varint(100) + b'\xf0\x63' + long) == long
    with pytest.raises(L.LevelDBError):
        L.snappy_decompress(b'\x05\x08abc')


def test_lz4_vector_and_mozlz4_round_trip():
    assert R.lz4_block_decompress(b'\x32abc\x03\x00\x10d') == b'abcabcabcd'
    data = json.dumps({'a': 'x' * 300}).encode()
    assert R.mozlz4_decompress(mozlz4(data)) == data
    assert R.mozlz4_decompress(R.mozlz4_compress(data)) == data


def test_write_fresh_round_trip_with_values_across_log_blocks(tmp_path):
    items = {b'k%04d' % i: os.urandom(i * 523 % 90_000) for i in range(120)}
    items[b''] = b'empty key'
    assert L.write_fresh(tmp_path / 'db', items, batch_bytes=200_000) == len(items)
    assert sorted(p.name for p in (tmp_path / 'db').iterdir()) == ['000003.log', 'CURRENT', 'MANIFEST-000001']
    assert L.read_manifest(tmp_path / 'db').comparator == L.BYTEWISE
    assert L.live_items(tmp_path / 'db') == items
    records = list(L.iter_records(tmp_path / 'db'))
    assert len(records) == len(items) and all(r.live for r in records)
    assert sorted(r.seq for r in records) == list(range(1, len(items) + 1))
    with pytest.raises(L.LevelDBError):
        L.write_fresh(tmp_path / 'db', {})


def test_table_file_records_and_live_items(tmp_path):
    for snappy in (False, True):
        db = tmp_path / f'db{snappy}'
        db.mkdir()
        (db / '000005.ldb').write_bytes(table_file([
            (b'gone', 3, L.TYPE_VALUE, b'old value'), (b'gone', 4, L.TYPE_DELETION, b''),
            (b'keep', 2, L.TYPE_VALUE, b'kept'), (b'over', 1, L.TYPE_VALUE, b'before')], snappy=snappy))
        (db / '000006.log').write_bytes(log_with([(L.TYPE_VALUE, b'over', b'after')], seq=10))
        (db / '000002.log').write_bytes(log_with([(L.TYPE_VALUE, b'stale', b'obsolete log')], seq=20))
        (db / 'MANIFEST-000007').write_bytes(manifest_with_table(5, log_number=6, last_seq=10))
        (db / 'CURRENT').write_text('MANIFEST-000007\n')
        records = list(L.iter_file(db / '000005.ldb'))
        assert [(r.user_key, r.seq, r.live) for r in records] == [
            (b'gone', 4, False), (b'gone', 3, True), (b'keep', 2, True), (b'over', 1, True)]
        assert L.live_items(db) == {b'keep': b'kept', b'over': b'after'}
        assert len(list(L.iter_records(db))) == 6  # The raw view keeps the obsolete log too.


def test_unsupported_block_compression_raises(tmp_path):
    data = bytearray(table_file([(b'k', 1, L.TYPE_VALUE, b'v')]))
    data[len(block([(b'k' + struct.pack('<Q', 1 << 8 | 1), b'v')]))] = 2  # The data block's compression byte.
    path = tmp_path / '000001.ldb'
    path.write_bytes(bytes(data))
    with pytest.raises(L.LevelDBError, match='compression type 2'):
        list(L.iter_file(path))


def _classic_level_present():
    try:
        return CLASSIC_LEVEL.is_dir()
    except OSError:  # A home folder that this account cannot read, as on some CI runner images.
        return False


@pytest.mark.skipif(not shutil.which('node') or not _classic_level_present(), reason='Node with classic-level missing')
def test_classic_level_opens_written_store_and_compacted_tables_read_back(tmp_path):
    items = {b'key-%05d' % i: (b'value-%d-' % i) * (i % 50 + 1) for i in range(3000)}
    items[b'big'] = os.urandom(70_000)
    L.write_fresh(tmp_path / 'db', items)
    script = tmp_path / 'check.mjs'
    script.write_text(f"""
import {{createRequire}} from 'node:module';
const {{ClassicLevel}} = createRequire(import.meta.url)({json.dumps(str(CLASSIC_LEVEL))});
const db = new ClassicLevel(process.argv[2], {{keyEncoding: 'buffer', valueEncoding: 'buffer', createIfMissing: false}});
await db.open();
let n = 0, size = 0;
for await (const [k, v] of db.iterator()) {{ n++; size += k.length + v.length; }}
await db.compactRange(Buffer.alloc(0), Buffer.from([255, 255, 255, 255, 255]));
await db.close();
console.log(JSON.stringify({{n, size}}));
""")
    out = subprocess.run(['node', str(script), str(tmp_path / 'db')], capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == {'n': len(items), 'size': sum(len(k) + len(v) for k, v in items.items())}
    assert any(p.suffix == '.ldb' for p in (tmp_path / 'db').iterdir())
    assert L.live_items(tmp_path / 'db') == items


# --- profile_reset: Chromium ------------------------------------------------------

def chromium_profile(root: Path) -> Path:
    ud = root / 'ud'
    default = ud / 'Default'
    default.mkdir(parents=True)
    (ud / 'Local State').write_text(json.dumps({'profile': {'info_cache': {'Default': {'name': 'P'}}}}))
    (ud / 'CaptchaProviders').mkdir()
    (ud / 'CaptchaProviders' / 'list.txt').write_text('captcha-delivery.com\ndatadome.co\n')  # Shipped rules.
    (default / 'Preferences').write_text(json.dumps({
        'profile': {'content_settings': {'exceptions': {'cookies': {
            'https://www.npmjs.com:443,*': {'setting': 1}, 'https://example.org:443,*': {'setting': 1}}}}},
        'recent': ['https://www.npmjs.com/login', 'https://example.org/']}))
    (default / 'Bookmarks').write_text(json.dumps({'roots': {'bar': {'url': 'https://example.org/'}}}))
    sqlite_file(default / 'Network' / 'Cookies', 'CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)',
                'cookies', [('.npmjs.com', 'sid', 'a'), ('.github.com', 'datadome', 'b'), ('.example.org', 'theme', 'c')])
    sqlite_file(default / 'History', 'CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)', 'urls',
                [(1, 'https://www.NPMJS.com/package/x', 'npm'), (2, 'https://example.org/', 'Example')])
    local = default / 'Local Storage' / 'leveldb'
    L.write_fresh(local, {
        b'VERSION': b'1',
        b'META:https://www.npmjs.com': b'\x08\x01',
        b'_https://www.npmjs.com\x00\x01token': b'\x01secret',
        b'_https://github.com\x00\x01ddSession_datadome': b'\x01x',
        b'_https://github.com\x00\x01theme': b'\x01dark',
        b'_https://example.org\x00\x01lang': b'\x01en',
    })
    (local / '000010.log').write_bytes(
        log_with([(L.TYPE_DELETION, b'_https://www.npmjs.com\x00\x01old', b'')], seq=50))
    (local / 'LOG').write_text('compacted _https://www.npmjs.com\n')
    sync = default / 'Sync Data' / 'LevelDB'
    L.write_fresh(sync, {b'model': b'unrelated'})
    (sync / 'LOG').write_text('recovered key for www.npmjs.com\n')
    L.write_fresh(default / 'Session Storage', {
        b'VERSION': b'1', b'next-map-id': b'9',
        b'namespace-0a1b-https://www.npmjs.com/': b'7', b'map-7-cart': b'two items',
        b'namespace-0c2d-https://example.org/': b'8', b'map-8-tab': b'one'})
    idb = default / 'IndexedDB'
    L.write_fresh(idb / 'https_www.npmjs.com_0.indexeddb.leveldb', {b'\x00\x00': b'x'}, comparator='idb_cmp1')
    L.write_fresh(idb / 'https_github.com_0.indexeddb.leveldb', {b'\x00\x01': b'from captcha-delivery.com'},
                  comparator='idb_cmp1')
    (idb / 'https_github.com_0.indexeddb.blob').mkdir()
    (idb / 'https_github.com_0.indexeddb.blob' / '1').write_bytes(b'blob')
    L.write_fresh(idb / 'https_example.org_0.indexeddb.leveldb', {b'\x00\x02': b'fine'}, comparator='idb_cmp1')
    proto = default / 'shared_proto_db'
    L.write_fresh(proto, {b'a': b'https://www.npmjs.com/', b'b': b'kept'})
    L.write_fresh(proto / 'metadata', {b'm': b'nested store'})
    L.write_fresh(idb / 'https_claude.ai_0.indexeddb.leveldb', {b'\x00\x03': b'fine'}, comparator='idb_cmp1')
    (idb / 'https_claude.ai_0.indexeddb.blob' / '1').mkdir(parents=True)
    (idb / 'https_claude.ai_0.indexeddb.blob' / '1' / '2').write_bytes(b'<a href="https://www.npmjs.com/">')
    storage = default / 'Service Worker' / 'CacheStorage'
    twilio = storage / '1f2e3d' / 'aa-bb'
    twilio.mkdir(parents=True)
    (storage / '1f2e3d' / 'index.txt').write_bytes(b'\x0a\x1bhttps://www.twilio.com/')
    (twilio / '0123_0').write_bytes(b'// see https://www.npmjs.com/package/cross-fetch\nexport default 1;')
    (storage / '9a8b7c').mkdir()
    (storage / '9a8b7c' / 'index.txt').write_bytes(b'https://example.org/')
    (default / 'Cache' / 'Cache_Data').mkdir(parents=True)
    (default / 'Cache' / 'Cache_Data' / 'f_000001').write_bytes(b'https://www.npmjs.com/')
    (default / 'Sessions').mkdir()
    (default / 'Sessions' / 'Session_1').write_bytes(b'SNSS' + 'https://www.npmjs.com/'.encode('utf-16-le'))
    (default / 'Sessions' / 'Tabs_1').write_bytes(b'SNSS https://example.org/')
    return ud


def test_chromium_reset_removes_every_trace_and_keeps_the_rest(tmp_path):
    ud = chromium_profile(tmp_path)
    matcher = R.Matcher(R.site_patterns(['npmjs.com']))
    local = ud / 'Default' / 'Local Storage' / 'leveldb'
    before = matching_records(local, matcher)
    assert any(not r.live for r in before)  # The deletion marker is a trace too.
    proof = R.scan_profile(ud, ['npmjs.com'], emit=quiet([]))
    assert not proof['clean'] and proof['left'] >= 6

    records = []
    result = R.reset_profile(ud, ['NPMJS.com.'], emit=records.append)
    left = [r for r in records if r.get('step') == 'left']
    assert left == []
    assert result == dict(ok=True, clean=True, left=0, kept=result['kept'], patterns=matcher.patterns,
                          browser='chromium', steps=result['steps'])
    kept = {r['path'] for r in records if r.get('step') == 'kept'}
    # The user's own data and another site's mention of the URL stay, and are reported.
    assert {'Default/Sessions/Session_1', 'Default/Sync Data/LevelDB/LOG',
            'Default/IndexedDB/https_claude.ai_0.indexeddb.blob/1/2'} <= kept
    steps = {r['step'] for r in records if 'step' in r}
    assert {'cache', 'cache-storage', 'by-name', 'leveldb', 'leveldb-log', 'sqlite', 'json'} <= steps
    assert all('secret' not in json.dumps(r) and 'dark' not in json.dumps(r) for r in records)

    default = ud / 'Default'
    assert sqlite_rows(default / 'Network' / 'Cookies', 'cookies') == [('.example.org', 'theme', 'c')]
    assert sqlite_rows(default / 'History', 'urls') == [(2, 'https://example.org/', 'Example')]
    assert L.live_items(local) == {b'VERSION': b'1', b'_https://github.com\x00\x01theme': b'\x01dark',
                                   b'_https://example.org\x00\x01lang': b'\x01en'}
    assert matching_records(local, matcher) == []
    assert not (local / '000010.log').exists() and not (local / 'LOG').exists()
    assert (default / 'Sync Data' / 'LevelDB' / 'LOG').exists()  # Sync data is the user's, no site reads it.
    assert L.live_items(default / 'Sync Data' / 'LevelDB') == {b'model': b'unrelated'}
    assert L.live_items(default / 'shared_proto_db') == {b'b': b'kept'}
    assert L.live_items(default / 'shared_proto_db' / 'metadata') == {b'm': b'nested store'}
    assert L.live_items(default / 'Session Storage') == {
        b'VERSION': b'1', b'next-map-id': b'9', b'namespace-0c2d-https://example.org/': b'8', b'map-8-tab': b'one'}
    prefs = json.loads((default / 'Preferences').read_text())
    # Only the site-data subtree of Preferences changes; other settings are the user's.
    assert prefs['recent'] == ['https://www.npmjs.com/login', 'https://example.org/']
    assert list(prefs['profile']['content_settings']['exceptions']['cookies']) == ['https://example.org:443,*']
    idb = default / 'IndexedDB'
    # npmjs.com's own database goes; other origins' databases are never changed, whatever they mention.
    assert sorted(p.name for p in idb.iterdir()) == ['https_claude.ai_0.indexeddb.blob',
                                                     'https_claude.ai_0.indexeddb.leveldb',
                                                     'https_example.org_0.indexeddb.leveldb',
                                                     'https_github.com_0.indexeddb.blob',
                                                     'https_github.com_0.indexeddb.leveldb']
    assert L.read_manifest(idb / 'https_example.org_0.indexeddb.leveldb').comparator == 'idb_cmp1'
    storage = default / 'Service Worker' / 'CacheStorage'
    assert [p.name for p in storage.iterdir()] == ['9a8b7c']
    assert not (default / 'Cache').exists()
    assert sorted(p.name for p in (default / 'Sessions').iterdir()) == ['Session_1', 'Tabs_1']
    assert (ud / 'CaptchaProviders' / 'list.txt').exists()  # Component lists are not traces.
    assert (default / 'Bookmarks').exists()
    again = R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))
    assert again['clean'] and again['steps'] == 0


def test_dry_run_changes_nothing_and_is_never_clean(tmp_path):
    ud = chromium_profile(tmp_path)
    snapshot = {p: p.read_bytes() for p in ud.rglob('*') if p.is_file()}
    result = R.reset_profile(ud, ['npmjs.com'], dry_run=True, emit=quiet([]))
    assert not result['clean'] and not result['ok'] and result['left'] > 0 and result['steps'] > 0
    assert {p: p.read_bytes() for p in ud.rglob('*') if p.is_file()} == snapshot


def test_sites_only_and_other_vendors(tmp_path):
    ud = chromium_profile(tmp_path)
    R.reset_profile(ud, ['npmjs.com'], vendors=[], emit=quiet([]))
    # Without the DataDome vendor its marker under github.com stays.
    assert b'_https://github.com\x00\x01ddSession_datadome' in L.live_items(ud / 'Default' / 'Local Storage' / 'leveldb')
    assert set(R.VENDOR_PATTERNS) == set(VENDORS)
    assert '_abck' in R.site_patterns([], ['akamai'])
    with pytest.raises(ValueError):
        R.site_patterns(['com'])
    with pytest.raises(ValueError):
        R.site_patterns(['npmjs.com'], ['nope'])


def test_leftover_old_store_is_put_back(tmp_path):
    ud = chromium_profile(tmp_path)
    local = ud / 'Default' / 'Local Storage' / 'leveldb'
    local.rename(local.with_name('leveldb.akdbx-old'))
    result = R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))
    assert result['clean'] and b'_https://example.org\x00\x01lang' in L.live_items(local)


@pytest.mark.skipif(sys.platform == 'win32', reason='symlink locks are POSIX')
def test_running_browser_lock_is_refused(tmp_path):
    ud = chromium_profile(tmp_path)
    os.symlink(f'{socket.gethostname()}-{os.getpid()}', ud / 'SingletonLock')
    result = R.reset_profile(ud, ['npmjs.com'], emit=quiet([]), force_unlocked=True)
    assert not result['ok'] and 'running' in result['error']
    assert (ud / 'Default' / 'Cache').exists()
    (ud / 'SingletonLock').unlink()
    finished = subprocess.run([sys.executable, '-c', 'import os; print(os.getpid())'], capture_output=True, text=True)
    os.symlink(f'{socket.gethostname()}-{finished.stdout.strip()}', ud / 'SingletonLock')
    assert R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))['clean']  # A stale lock is ignored.
    os.unlink(ud / 'SingletonLock')
    os.symlink('otherhost-1', ud / 'SingletonLock')
    assert 'another host' in R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))['error']
    assert R.reset_profile(ud, ['npmjs.com'], emit=quiet([]), force_unlocked=True)['ok']


# --- profile_reset: Firefox -------------------------------------------------------

def firefox_profile(root: Path) -> tuple[Path, Path]:
    ff = root / 'ff'
    ff.mkdir()
    (ff / 'times.json').write_text('{"created": 1}')
    (ff / 'prefs.js').write_text('user_pref("a.b", 1);\nuser_pref("browser.startup.homepage", "https://www.npmjs.com");\n')
    (ff / 'SiteSecurityServiceState.txt').write_text('npmjs.com:HSTS\t0\t1\nexample.org:HSTS\t0\t1\n')
    sqlite_file(ff / 'cookies.sqlite', 'CREATE TABLE moz_cookies (id INTEGER, host TEXT, name TEXT, value TEXT)',
                'moz_cookies', [(1, '.npmjs.com', 'sid', 'a'), (2, '.github.com', '_pxhd', 'b'),
                                (3, '.example.org', 'x', 'c')])
    sqlite_file(ff / 'places.sqlite', 'CREATE TABLE moz_places (id INTEGER, url TEXT)', 'moz_places',
                [(1, 'https://www.npmjs.com/'), (2, 'https://example.org/')])
    site = ff / 'storage' / 'default' / 'https+++www.npmjs.com' / 'ls'
    site.mkdir(parents=True)
    (site / 'data.sqlite').write_bytes(b'')
    other = ff / 'storage' / 'default' / 'https+++example.org' / 'ls'
    other.mkdir(parents=True)
    sqlite_file(other / 'data.sqlite', 'CREATE TABLE data (key TEXT, value TEXT)', 'data', [('k', 'v')])
    idb = ff / 'storage' / 'default' / 'https+++github.com' / 'idb'
    sqlite_file(idb / '1234abc.sqlite', 'CREATE TABLE object_data (key BLOB, data BLOB)', 'object_data',
                [(b'k', b'perimeterx state')])
    (idb / '1234abc.files').mkdir()
    (ff / 'sessionstore-backups').mkdir()
    session = json.dumps({'windows': [{'tabs': [{'url': 'https://www.npmjs.com/'}]}]}).encode()
    (ff / 'sessionstore-backups' / 'recovery.jsonlz4').write_bytes(mozlz4(session))
    search = json.dumps({'engines': [{'name': 'npm', 'url': 'https://www.npmjs.com/search'},
                                     {'name': 'Example', 'url': 'https://example.org/?q='}]}).encode()
    (ff / 'search.json.mozlz4').write_bytes(mozlz4(search))
    (ff / 'addonStartup.json.lz4').write_bytes(mozlz4(b'{"app-system-defaults": {}}'))
    (ff / 'xulstore.json').write_text(json.dumps({'https://www.npmjs.com/': {'w': 1}, 'chrome://browser': {'w': 2}}))
    cache = root / 'cache' / 'ff'
    (cache / 'cache2' / 'entries').mkdir(parents=True)
    (cache / 'cache2' / 'entries' / 'ABCDEF').write_bytes(b':https://www.npmjs.com/')
    return ff, cache


def test_firefox_reset(tmp_path):
    ff, cache = firefox_profile(tmp_path)
    vendors = ['datadome', 'cloudflare', 'human']
    assert not R.scan_profile(ff, ['npmjs.com'], vendors, extra_dirs=[cache], emit=quiet([]))['clean']
    records = []
    result = R.reset_profile(ff, ['npmjs.com'], vendors, extra_dirs=[cache], emit=records.append)
    assert [r for r in records if r.get('step') == 'left'] == []
    assert result['clean'] and result['browser'] == 'firefox'
    # prefs.js holds the user's settings (home page, add-on ids): kept.
    assert 'browser.startup.homepage' in (ff / 'prefs.js').read_text()
    # HSTS state of every site lives in one store: the browser's own, kept.
    assert (ff / 'SiteSecurityServiceState.txt').read_text() == 'npmjs.com:HSTS\t0\t1\nexample.org:HSTS\t0\t1\n'
    assert sqlite_rows(ff / 'cookies.sqlite', 'moz_cookies') == [(3, '.example.org', 'x', 'c')]
    # Bookmarks and history (places.sqlite) are the user's: kept.
    assert sqlite_rows(ff / 'places.sqlite', 'moz_places') == [(1, 'https://www.npmjs.com/'), (2, 'https://example.org/')]
    assert sorted(p.name for p in (ff / 'storage' / 'default').iterdir()) == ['https+++example.org', 'https+++github.com']
    assert (ff / 'storage' / 'default' / 'https+++github.com' / 'idb' / '1234abc.sqlite').exists()
    assert (ff / 'sessionstore-backups' / 'recovery.jsonlz4').exists()  # Other tabs and windows live there too.
    search = json.loads(R.mozlz4_decompress((ff / 'search.json.mozlz4').read_bytes()))
    assert len(search['engines']) == 2  # The user's search engines are kept.
    assert (ff / 'addonStartup.json.lz4').exists()
    assert 'npmjs.com' in (ff / 'xulstore.json').read_text()  # Window layout: the user's.
    assert not cache.exists()


# --- review fixes: what the reset must never touch --------------------------------

def test_a_site_matches_only_at_a_domain_boundary(tmp_path):
    matcher = R.Matcher(R.site_patterns(['x.com', 'box.com'], []))
    for text in ('x.com', 'www.x.com', '.x.com', 'https_x.com_0.indexeddb.leveldb', 'https+++www.x.com',
                 'https://BOX.com/login', '_https://box.com\x00\x01k'):
        assert matcher.text(text) and matcher.raw(text.encode('latin1')), text
        assert matcher.raw(text.encode('utf-16-le')), text
    for text in ('netflix.com', 'dropbox.com', 'https_www.dropbox.com_0.indexeddb.leveldb', 'xbox.com',
                 'my-box.com', 'x.com.example.org', 'https://fedex.com/'):
        assert not matcher.text(text) and not matcher.raw(text.encode('latin1')), text
        assert not matcher.raw(text.encode('utf-16-le')), text
    assert R.Matcher(R.site_patterns([], ['datadome'])).text('ddSession_datadome')  # Markers match anywhere.

    ud = tmp_path / 'ud'
    (ud / 'Default').mkdir(parents=True)
    (ud / 'Local State').write_text('{}')
    sqlite_file(ud / 'Default' / 'Cookies', 'CREATE TABLE cookies (host_key TEXT, name TEXT)', 'cookies',
                [('.x.com', 'a'), ('.netflix.com', 'b'), ('.dropbox.com', 'c')])
    idb = ud / 'Default' / 'IndexedDB'
    L.write_fresh(idb / 'https_www.dropbox.com_0.indexeddb.leveldb', {b'\x00': b'files'}, comparator='idb_cmp1')
    assert R.reset_profile(ud, ['x.com', 'box.com'], [], emit=quiet([]))['clean']
    assert sqlite_rows(ud / 'Default' / 'Cookies', 'cookies') == [('.netflix.com', 'b'), ('.dropbox.com', 'c')]
    assert (idb / 'https_www.dropbox.com_0.indexeddb.leveldb').is_dir()


def test_saved_passwords_bookmarks_autofill_and_extensions_are_kept(tmp_path):
    ud = tmp_path / 'ud'
    default = ud / 'Default'
    default.mkdir(parents=True)
    (ud / 'Local State').write_text('{}')
    sqlite_file(default / 'Login Data', 'CREATE TABLE logins (origin_url TEXT, username_value TEXT)', 'logins',
                [('https://github.com/', 'jo@outlook.com'), ('https://outlook.com/', 'jo')])
    sqlite_file(default / 'Web Data', 'CREATE TABLE autofill (name TEXT, value TEXT)', 'autofill',
                [('email', 'jo@outlook.com')])
    bookmarks = {'roots': {'bar': {'name': 'outlook.com things', 'children': [
        {'url': 'https://outlook.com/'}, {'url': 'https://example.org/'}]}}}
    (default / 'Bookmarks').write_text(json.dumps(bookmarks))
    ext = default / 'Extensions' / 'abc' / '1.0'
    ext.mkdir(parents=True)
    (ext / 'manifest.json').write_text(json.dumps({'content_scripts': [{'matches': ['https://outlook.com/*']}]}))
    sqlite_file(default / 'Cookies', 'CREATE TABLE cookies (host_key TEXT, name TEXT)', 'cookies',
                [('.outlook.com', 'a'), ('.example.org', 'b')])
    records = []
    result = R.reset_profile(ud, ['outlook.com'], [], emit=records.append)
    assert result['clean'] and result['kept'] >= 4
    assert sqlite_rows(default / 'Login Data', 'logins') == [('https://github.com/', 'jo@outlook.com'),
                                                              ('https://outlook.com/', 'jo')]
    assert sqlite_rows(default / 'Web Data', 'autofill') == [('email', 'jo@outlook.com')]
    assert json.loads((default / 'Bookmarks').read_text()) == bookmarks
    assert 'outlook.com' in (ext / 'manifest.json').read_text()
    assert sqlite_rows(default / 'Cookies', 'cookies') == [('.example.org', 'b')]


def test_another_origins_local_storage_value_that_mentions_the_site_is_kept(tmp_path):
    ud = tmp_path / 'ud'
    (ud / 'Default').mkdir(parents=True)
    (ud / 'Local State').write_text('{}')
    local = ud / 'Default' / 'Local Storage' / 'leveldb'
    L.write_fresh(local, {b'_https://www.npmjs.com\x00\x01k': b'\x01a',
                          b'_https://notes.example\x00\x01draft': b'\x01see https://www.npmjs.com/package/x',
                          b'_https://notes.example\x00\x01dd': b'\x01captcha-delivery.com token'})
    result = R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))
    assert result['clean'] and result['kept'] == 1
    assert L.live_items(local) == {b'_https://notes.example\x00\x01draft': b'\x01see https://www.npmjs.com/package/x',
                                   b'_https://notes.example\x00\x01dd': b'\x01captcha-delivery.com token'}
    # Site-only (no vendors): the same values are kept and the result is clean.
    assert R.reset_profile(ud, ['npmjs.com'], [], emit=quiet([]))['clean']


def test_several_chromium_profiles_need_the_one_the_attempt_used(tmp_path):
    ud = tmp_path / 'ud'
    for name in ('Default', 'Profile 1'):
        (ud / name).mkdir(parents=True)
        sqlite_file(ud / name / 'Cookies', 'CREATE TABLE cookies (host_key TEXT)', 'cookies', [('.npmjs.com',)])
    (ud / 'Local State').write_text('{}')
    with pytest.raises(ValueError, match='several profiles'):
        R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))
    with pytest.raises(ValueError, match='no profile folder'):
        R.reset_profile(ud, ['npmjs.com'], emit=quiet([]), profile_directory='Profile 9')
    assert R.reset_profile(ud, ['npmjs.com'], emit=quiet([]), profile_directory='Profile 1')['clean']
    assert sqlite_rows(ud / 'Profile 1' / 'Cookies', 'cookies') == []
    assert sqlite_rows(ud / 'Default' / 'Cookies', 'cookies') == [('.npmjs.com',)]


@pytest.mark.skipif(sys.platform == 'win32', reason='symlink locks are POSIX')
def test_a_profile_subfolder_checks_its_user_data_folders_lock(tmp_path):
    ud = chromium_profile(tmp_path)
    os.symlink(f'{socket.gethostname()}-{os.getpid()}', ud / 'SingletonLock')
    result = R.reset_profile(ud / 'Default', ['npmjs.com'], emit=quiet([]))
    assert not result['ok'] and 'running' in result['error']


def test_an_interrupted_rebuild_keeps_the_nested_store(tmp_path, monkeypatch):
    ud = chromium_profile(tmp_path)
    proto = ud / 'Default' / 'shared_proto_db'
    real_replace = os.replace
    calls = []

    def cut_short(src, dst):
        calls.append((Path(src).name, Path(dst).name))
        if Path(dst).name == 'shared_proto_db' and Path(src).name.endswith('.akdbx-new'):
            raise OSError('power cut')
        return real_replace(src, dst)
    monkeypatch.setattr(R.os, 'replace', cut_short)
    R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))
    monkeypatch.setattr(R.os, 'replace', real_replace)
    assert not proto.exists() and (ud / 'Default' / 'shared_proto_db.akdbx-old' / 'metadata').is_dir()
    assert R.reset_profile(ud, ['npmjs.com'], emit=quiet([]))['clean']
    assert L.live_items(proto / 'metadata') == {b'm': b'nested store'}


def test_settings_extensions_and_downloads_stay(tmp_path):
    ud = tmp_path / 'ud'
    default = ud / 'Default'
    default.mkdir(parents=True)
    local_state = {'profile': {'info_cache': {'Default': {'user_name': 'jo@outlook.com'}}}}
    (ud / 'Local State').write_text(json.dumps(local_state))
    prefs = {'session': {'startup_urls': ['https://outlook.com/']}, 'homepage': 'https://outlook.com/',
             'extensions': {'settings': {'abc': {'granted_permissions': {'explicit_host': ['https://outlook.com/*']}}}},
             'profile': {'content_settings': {'exceptions': {'cookies': {
                 'https://outlook.com:443,*': {'setting': 1}, 'https://example.org:443,*': {'setting': 1}}}}}}
    (default / 'Preferences').write_text(json.dumps(prefs))
    secure = {'extensions': {'settings': {'abc': {'manifest': {'host_permissions': ['https://outlook.com/*']}}}}}
    (default / 'Secure Preferences').write_text(json.dumps(secure))
    history = default / 'History'
    sqlite_file(history, 'CREATE TABLE urls (url TEXT)', 'urls', [('https://outlook.com/mail',), ('https://example.org/',)])
    con = sqlite3.connect(history)
    con.execute('CREATE TABLE downloads (id INTEGER, tab_url TEXT, target_path TEXT)')
    con.execute('CREATE TABLE downloads_url_chains (id INTEGER, url TEXT)')
    con.execute("INSERT INTO downloads VALUES (1, 'https://outlook.com/mail', '/home/jo/report.pdf')")
    con.execute("INSERT INTO downloads_url_chains VALUES (1, 'https://attachments.outlook.com/x')")
    con.commit()
    con.close()
    sw = default / 'Service Worker'
    (sw / 'ScriptCache').mkdir(parents=True)
    (sw / 'ScriptCache' / 'abc_0').write_bytes(b'importScripts("https://outlook.com/sw.js")')
    L.write_fresh(sw / 'Database', {b'REG:https://outlook.com/': b'1', b'REG:https://example.org/': b'2'})
    result = R.reset_profile(ud, ['outlook.com'], [], emit=quiet([]))
    assert result['clean'], result
    assert json.loads((ud / 'Local State').read_text()) == local_state
    assert json.loads((default / 'Secure Preferences').read_text()) == secure
    new = json.loads((default / 'Preferences').read_text())
    assert new['session'] == prefs['session'] and new['homepage'] == prefs['homepage']
    assert new['extensions'] == prefs['extensions']
    assert list(new['profile']['content_settings']['exceptions']['cookies']) == ['https://example.org:443,*']
    assert sqlite_rows(history, 'urls') == [('https://example.org/',)]
    assert sqlite_rows(history, 'downloads') == [(1, 'https://outlook.com/mail', '/home/jo/report.pdf')]
    assert sqlite_rows(history, 'downloads_url_chains') == [(1, 'https://attachments.outlook.com/x')]
    # Service workers: only the site's registration keys go; other registrations and the scripts stay.
    assert (sw / 'ScriptCache' / 'abc_0').exists()
    assert L.live_items(sw / 'Database') == {b'REG:https://example.org/': b'2'}


def test_firefox_user_records_stay(tmp_path):
    ff, _cache = firefox_profile(tmp_path)
    addresses = {'version': 1, 'addresses': [{'email': 'jo@yahoo.com', 'street-address': '1 Road'}]}
    (ff / 'autofill-profiles.json').write_text(json.dumps(addresses))
    account = {'accountData': {'email': 'jo@yahoo.com'}}
    (ff / 'signedInUser.json').write_text(json.dumps(account))
    (ff / 'prefs.js').write_text('user_pref("extensions.webextensions.uuids", "{\\"support@lastpass.com\\":\\"u1\\"}");\n')
    result = R.reset_profile(ff, ['yahoo.com', 'lastpass.com'], [], emit=quiet([]))
    assert result['clean'], result
    assert json.loads((ff / 'autofill-profiles.json').read_text()) == addresses
    assert json.loads((ff / 'signedInUser.json').read_text()) == account
    assert 'support@lastpass.com' in (ff / 'prefs.js').read_text()


def test_a_site_after_a_percent_escape_matches():
    matcher = R.Matcher(R.site_patterns(['npmjs.com'], []))
    assert matcher.text('https+++www.recaptcha.net^partitionKey=%28https%2Cnpmjs.com%29')
    assert matcher.text('https%3A%2F%2Fnpmjs.com%2Flogin')
    assert not matcher.text('https%3A%2F%2Fmynpmjs.com%2Flogin')


def test_sqlite_dom_storage_keeps_other_origins_values(tmp_path):
    """Chrome for Testing keeps Local Storage in SQLite (maps + map_entries)."""
    ud = tmp_path / 'ud'
    (ud / 'Default').mkdir(parents=True)
    (ud / 'Local State').write_text('{}')
    db = ud / 'Default' / 'LocalStorage'
    con = sqlite3.connect(db)
    # Chrome for Testing 153's own schema (read from a real profile).
    con.execute('CREATE TABLE maps(row_id INTEGER PRIMARY KEY AUTOINCREMENT,storage_key BLOB NOT NULL,'
                'last_accessed INTEGER,last_modified INTEGER,total_size INTEGER)')
    con.execute('CREATE TABLE map_entries(map_id INTEGER NOT NULL,value_compression_type INTEGER NOT NULL,'
                'key BLOB NOT NULL,value BLOB NOT NULL,PRIMARY KEY(map_id, key)) WITHOUT ROWID')
    con.executemany('INSERT INTO maps VALUES (?, ?, 0, 0, 0)',
                    [(1, b'https://www.wikipedia.org/'), (2, b'http://notes.localhost/')])
    con.executemany('INSERT INTO map_entries VALUES (?, 0, ?, ?)', [
        (1, b'\x01k', b'\x01v'), (2, b'\x01draft', b'\x01read https://www.wikipedia.org/wiki/LevelDB'),
        (2, b'\x01plain', b'\x01buy milk'), (2, b'\x01ddSession_datadome', b'\x01x')])
    con.commit()
    con.close()
    result = R.reset_profile(ud, ['wikipedia.org'], emit=quiet([]))
    assert result['clean'] and result['kept'] == 1, result
    assert sqlite_rows(db, 'maps') == [(2, b'http://notes.localhost/', 0, 0, 0)]
    assert sqlite_rows(db, 'map_entries') == [
        (2, 0, b'\x01draft', b'\x01read https://www.wikipedia.org/wiki/LevelDB'), (2, 0, b'\x01plain', b'\x01buy milk')]


def test_firefox_service_worker_records_and_bin_state(tmp_path):
    ff, _cache = firefox_profile(tmp_path)
    record = lambda site: (f'^userContextId=0\nhttps://www.{site}/\nhttps://www.{site}/sw.js\ntrue\n'
                           '{uuid}\n0\n#\n')
    (ff / 'serviceworker.txt').write_text('12\n' + record('npmjs.com') + record('example.org'))
    (ff / 'SiteSecurityServiceState.bin').write_bytes(b'\x00\x01' + b'npmjs.com:HSTS'.ljust(256, b'\x00'))
    (ff / 'AlternateServices.bin').write_bytes(b'\x00\x01' + b'example.org:h3'.ljust(256, b'\x00'))
    result = R.reset_profile(ff, ['npmjs.com'], [], emit=quiet([]))
    assert result['clean'], result
    assert (ff / 'serviceworker.txt').read_text() == '12\n' + record('example.org')
    assert (ff / 'SiteSecurityServiceState.bin').exists() and (ff / 'AlternateServices.bin').exists()


def test_other_sqlite_stores_such_as_edge_collections_are_kept(tmp_path):
    ud = tmp_path / 'ud'
    (ud / 'Default' / 'Collections').mkdir(parents=True)
    (ud / 'Local State').write_text('{}')
    items = ud / 'Default' / 'Collections' / 'collectionsSQLite'
    sqlite_file(items, 'CREATE TABLE items (id TEXT, source TEXT)', 'items', [('1', '{"url":"https://www.npmjs.com/"}')])
    sqlite_file(ud / 'Default' / 'Cookies', 'CREATE TABLE cookies (host_key TEXT)', 'cookies', [('.npmjs.com',)])
    records = []
    result = R.reset_profile(ud, ['npmjs.com'], [], emit=records.append)
    assert result['clean'] and result['kept'] == 1
    assert sqlite_rows(items, 'items') == [('1', '{"url":"https://www.npmjs.com/"}')]
    assert sqlite_rows(ud / 'Default' / 'Cookies', 'cookies') == []


@pytest.mark.parametrize('unreadable', ['file', 'directory', 'kept-file'])
def test_incomplete_scan_never_reports_clean(tmp_path, monkeypatch, unreadable):
    import builtins
    (tmp_path / 'prefs.js').touch()
    target = tmp_path / ('logins.json' if unreadable == 'kept-file' else 'store')
    if unreadable != 'directory':
        target.write_bytes(b'example.com')
        original = builtins.open
        def checked(path, *args, **kwargs):
            if path == target:
                raise PermissionError(13, 'cannot read', str(path))
            return original(path, *args, **kwargs)
        monkeypatch.setattr(R, 'open', checked, raising=False)
    else:
        target.mkdir()
        original = os.scandir
        def checked(path):
            if Path(path) == target:
                raise PermissionError(13, 'cannot read', str(path))
            return original(path)
        monkeypatch.setattr(os, 'scandir', checked)
    events = []
    result = R.scan_profile(tmp_path, ['example.com'], [], emit=events.append)
    assert not result['ok'] and not result['clean']
    assert any(row.get('path') == target.name and row.get('read_error') for row in events)
