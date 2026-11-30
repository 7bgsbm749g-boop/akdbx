"""Minimal pure-Python LevelDB reader and writer for Chromium stores.

`profile_reset` uses it to prove that a store holds no trace of a site, record
by record (live and deleted, in every file), and to rebuild a store without the
removed keys. Rebuilding into a new folder is the only way to be sure: a
compacted store still keeps compaction pointers and file bounds in its MANIFEST,
and old files can keep deleted values until a later compaction.

Formats (https://github.com/google/leveldb/tree/main/doc):
  * `.log` and MANIFEST files: 32 KiB blocks of records with a 7-byte header
    (masked CRC32C, length, type FULL/FIRST/MIDDLE/LAST). A `.log` record is a
    write batch: 8-byte sequence, 4-byte count, then entries (type 1 = value,
    0 = deletion) with varint-prefixed key and value.
  * `.ldb`/`.sst` tables: 48-byte footer (metaindex and index handles, magic),
    an index block that names the data blocks, prefix-compressed block entries
    with a restart array, and a 5-byte block trailer (compression, CRC).
    Internal keys end with 8 bytes: sequence << 8 | type.

Only uncompressed and Snappy blocks are read; any other compression raises
`LevelDBError`, so a store that cannot be read is never reported as clean.
"""
from __future__ import annotations

import os
import re
import struct
from pathlib import Path
from typing import Iterable, Iterator, NamedTuple

BLOCK_SIZE = 32768
HEADER_SIZE = 7
FULL, FIRST, MIDDLE, LAST = 1, 2, 3, 4
TYPE_DELETION, TYPE_VALUE = 0, 1
TABLE_MAGIC = 0xdb4775248b80fb57
FOOTER_SIZE = 48
BYTEWISE = 'leveldb.BytewiseComparator'
DATA_FILE = re.compile(r'^(\d+)\.(log|ldb|sst)$')


class LevelDBError(ValueError):
    """The folder is not a LevelDB store this module can read or write."""


class Record(NamedTuple):
    user_key: bytes
    value: bytes
    seq: int
    live: bool
    file: str


class Manifest(NamedTuple):
    comparator: str | None
    log_number: int
    prev_log_number: int
    next_file: int
    last_sequence: int
    files: frozenset[int]


# --- CRC32C (Castagnoli), table-driven ---------------------------------------

def _crc_table() -> tuple[int, ...]:
    table = []
    for n in range(256):
        crc = n
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return tuple(table)


_CRC_TABLE = _crc_table()


def crc32c(data: bytes, crc: int = 0) -> int:
    """CRC32C of data; pass a previous result as crc to extend it."""
    table = _CRC_TABLE
    crc ^= 0xFFFFFFFF
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def masked_crc(data: bytes, crc: int | None = None) -> int:
    """LevelDB stores CRCs masked so that a CRC of data that holds CRCs stays well spread."""
    crc = crc32c(data) if crc is None else crc
    return (((crc >> 15) | (crc << 17)) + 0xA282EAD8) & 0xFFFFFFFF


# --- Varints and Snappy -------------------------------------------------------

def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise LevelDBError('varint too long')


def _put_varint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _copy_back(out: bytearray, offset: int, length: int) -> None:
    """Append length bytes copied from offset bytes back (an overlap repeats the pattern)."""
    if offset <= 0 or offset > len(out):
        raise LevelDBError('compressed copy points outside the output')
    start = len(out) - offset
    if offset >= length:
        out += out[start:start + length]
    else:
        out += (out[start:] * (length // offset + 1))[:length]


def snappy_decompress(data: bytes) -> bytes:
    """Decompress a raw Snappy block (not the framed stream format)."""
    try:
        size, pos = _varint(data, 0)
        out = bytearray()
        end = len(data)
        while pos < end:
            tag = data[pos]
            pos += 1
            kind = tag & 3
            if kind == 0:  # literal
                length = tag >> 2
                if length >= 60:
                    extra = length - 59
                    length = int.from_bytes(data[pos:pos + extra], 'little')
                    pos += extra
                length += 1
                if pos + length > end:
                    raise LevelDBError('snappy literal runs past the end')
                out += data[pos:pos + length]
                pos += length
                continue
            if kind == 1:
                length = ((tag >> 2) & 7) + 4
                offset = ((tag >> 5) << 8) | data[pos]
                pos += 1
            elif kind == 2:
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 2], 'little')
                pos += 2
            else:
                length = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 4], 'little')
                pos += 4
            _copy_back(out, offset, length)
    except IndexError as error:
        raise LevelDBError('snappy block cut short') from error
    if len(out) != size:
        raise LevelDBError('snappy block has the wrong length')
    return bytes(out)


# --- Reading ------------------------------------------------------------------

def _log_payloads(data: bytes) -> Iterator[bytes]:
    """Reassemble the records of a log-format file. Damage skips the rest of its block, as in LevelDB."""
    pos, end, parts = 0, len(data), None
    while pos + HEADER_SIZE <= end:
        room = BLOCK_SIZE - pos % BLOCK_SIZE
        if room < HEADER_SIZE:
            pos += room
            continue
        _crc, length, kind = struct.unpack_from('<IHB', data, pos)
        start = pos + HEADER_SIZE
        if (kind == 0 and length == 0) or length > room - HEADER_SIZE or start + length > end \
                or kind not in (FULL, FIRST, MIDDLE, LAST):
            pos += room  # Zero padding, a damaged header or an unfinished write.
            parts = None
            continue
        chunk = data[start:start + length]
        pos = start + length
        if kind == FULL:
            parts = None
            yield chunk
        elif kind == FIRST:
            parts = [chunk]
        elif parts is not None:
            parts.append(chunk)
            if kind == LAST:
                yield b''.join(parts)
                parts = None


def _batch_records(batch: bytes, file: str) -> Iterator[Record]:
    if len(batch) < 12:
        return
    seq, count = struct.unpack_from('<QI', batch, 0)
    pos = 12
    try:
        for index in range(count):
            kind = batch[pos]
            if kind not in (TYPE_DELETION, TYPE_VALUE):
                return
            length, pos = _varint(batch, pos + 1)
            key = batch[pos:pos + length]
            pos += length
            value = b''
            if kind == TYPE_VALUE:
                length, pos = _varint(batch, pos)
                value = batch[pos:pos + length]
                pos += length
            if pos > len(batch):
                return  # Cut short: the entries before this one stand.
            yield Record(key, value, seq + index, kind == TYPE_VALUE, file)
    except IndexError:
        return


def _read_block(data: bytes, offset: int, size: int) -> bytes:
    if offset + size + 5 > len(data):
        raise LevelDBError('table block runs past the end of the file')
    raw = data[offset:offset + size]
    compression = data[offset + size]
    if compression == 0:
        return raw
    if compression == 1:
        return snappy_decompress(raw)
    raise LevelDBError(f'unsupported table block compression type {compression}')


def _block_entries(block: bytes) -> Iterator[tuple[bytes, bytes]]:
    if len(block) < 4:
        raise LevelDBError('table block too short')
    restarts = struct.unpack_from('<I', block, len(block) - 4)[0]
    limit = len(block) - 4 * (restarts + 1)
    if limit < 0:
        raise LevelDBError('table block restart array is damaged')
    pos, key = 0, b''
    while pos < limit:
        shared, pos = _varint(block, pos)
        unshared, pos = _varint(block, pos)
        size, pos = _varint(block, pos)
        if shared > len(key):
            raise LevelDBError('table block entry shares more than the previous key')
        key = key[:shared] + block[pos:pos + unshared]
        pos += unshared
        yield key, block[pos:pos + size]
        pos += size


def _table_records(data: bytes, file: str) -> Iterator[Record]:
    if len(data) < FOOTER_SIZE or struct.unpack_from('<Q', data, len(data) - 8)[0] != TABLE_MAGIC:
        raise LevelDBError(f'{file} is not a LevelDB table')
    footer = data[-FOOTER_SIZE:]
    _, pos = _varint(footer, 0)  # metaindex handle: filters only
    _, pos = _varint(footer, pos)
    index_offset, pos = _varint(footer, pos)
    index_size, pos = _varint(footer, pos)
    for _separator, handle in _block_entries(_read_block(data, index_offset, index_size)):
        offset, pos = _varint(handle, 0)
        size, pos = _varint(handle, pos)
        for internal_key, value in _block_entries(_read_block(data, offset, size)):
            if len(internal_key) < 8:
                raise LevelDBError(f'{file} has an internal key without its trailer')
            tag = int.from_bytes(internal_key[-8:], 'little')
            yield Record(internal_key[:-8], value, tag >> 8, (tag & 0xFF) == TYPE_VALUE, file)


def data_files(folder: Path) -> list[Path]:
    """The `.log`, `.ldb` and `.sst` files of a store, oldest file number first."""
    found = []
    for path in Path(folder).iterdir():
        match = DATA_FILE.match(path.name)
        if match and path.is_file():
            found.append((int(match.group(1)), path))
    return [path for _, path in sorted(found)]


def iter_file(path: Path) -> Iterator[Record]:
    """Every record of one data file, live and deleted."""
    data = Path(path).read_bytes()
    if path.suffix == '.log':
        for batch in _log_payloads(data):
            yield from _batch_records(batch, path.name)
    else:
        yield from _table_records(data, path.name)


def iter_records(folder: Path) -> Iterator[Record]:
    """Every record in every data file of the folder, live and deleted, also files the store no longer uses."""
    for path in data_files(folder):
        yield from iter_file(path)


def read_manifest(folder: Path) -> Manifest:
    """Replay the current MANIFEST: comparator, log numbers and the table files of the current version."""
    folder = Path(folder)
    try:
        name = (folder / 'CURRENT').read_text(encoding='ascii').strip()
        data = (folder / name).read_bytes()
    except (OSError, UnicodeDecodeError) as error:
        raise LevelDBError(f'{folder.name} has no readable CURRENT and MANIFEST') from error
    if not name.startswith('MANIFEST-') or '/' in name or '\\' in name:
        raise LevelDBError('CURRENT does not name a MANIFEST')
    comparator, log_number, prev_log, next_file, last_seq = None, 0, 0, 0, 0
    files: set[tuple[int, int]] = set()
    try:
        for edit in _log_payloads(data):
            pos, removed, added = 0, [], []
            while pos < len(edit):
                tag, pos = _varint(edit, pos)
                if tag == 1:
                    length, pos = _varint(edit, pos)
                    comparator = edit[pos:pos + length].decode('utf8', 'replace')
                    pos += length
                elif tag in (2, 3, 4, 9):
                    value, pos = _varint(edit, pos)
                    if tag == 2:
                        log_number = value
                    elif tag == 3:
                        next_file = value
                    elif tag == 4:
                        last_seq = value
                    else:
                        prev_log = value
                elif tag == 5:  # compact pointer: level, internal key
                    _, pos = _varint(edit, pos)
                    length, pos = _varint(edit, pos)
                    pos += length
                elif tag == 6:  # deleted file: level, number
                    level, pos = _varint(edit, pos)
                    number, pos = _varint(edit, pos)
                    removed.append((level, number))
                elif tag == 7:  # new file: level, number, size, smallest, largest
                    level, pos = _varint(edit, pos)
                    number, pos = _varint(edit, pos)
                    _, pos = _varint(edit, pos)
                    for _ in range(2):
                        length, pos = _varint(edit, pos)
                        pos += length
                    added.append((level, number))
                else:
                    raise LevelDBError(f'unknown MANIFEST tag {tag}')
            files.difference_update(removed)
            files.update(added)
    except IndexError as error:
        raise LevelDBError('MANIFEST edit cut short') from error
    return Manifest(comparator, log_number, prev_log, next_file, last_seq,
                    frozenset(number for _, number in files))


def live_items(folder: Path) -> dict[bytes, bytes]:
    """The store's current key -> value map, as LevelDB itself would read it.

    Only the files of the current version count (tables the MANIFEST lists, logs
    at or after its log number): an obsolete file can hold records that a later
    compaction dropped together with their deletion markers.
    """
    folder = Path(folder)
    manifest = read_manifest(folder)
    latest: dict[bytes, tuple[int, bool, bytes]] = {}
    for path in data_files(folder):
        number = int(DATA_FILE.match(path.name).group(1))
        if path.suffix == '.log':
            if number < manifest.log_number and number != manifest.prev_log_number:
                continue
        elif number not in manifest.files:
            continue
        for record in iter_file(path):
            current = latest.get(record.user_key)
            if current is None or record.seq >= current[0]:
                latest[record.user_key] = (record.seq, record.live, record.value)
    return {key: value for key, (_, live, value) in latest.items() if live}


# --- Writing ------------------------------------------------------------------

def _log_file(payloads: Iterable[bytes]) -> bytes:
    """Frame payloads as log-format records (FULL, or FIRST/MIDDLE/LAST across 32 KiB blocks)."""
    out = bytearray()
    for payload in payloads:
        view, first = memoryview(payload), True
        while True:
            room = BLOCK_SIZE - len(out) % BLOCK_SIZE
            if room < HEADER_SIZE:
                out += b'\0' * room
                continue
            fragment, view = view[:room - HEADER_SIZE], view[room - HEADER_SIZE:]
            last = not len(view)
            kind = FULL if first and last else FIRST if first else LAST if last else MIDDLE
            crc = masked_crc(fragment, crc32c(fragment, crc32c(bytes([kind]))))
            out += struct.pack('<IHB', crc, len(fragment), kind)
            out += fragment
            first = False
            if last:
                break
    return bytes(out)


def _batches(items: Iterable[tuple[bytes, bytes]], batch_bytes: int) -> Iterator[bytes]:
    seq, entries, count, size = 1, [], 0, 0
    for key, value in items:
        entry = b'\x01' + _put_varint(len(key)) + key + _put_varint(len(value)) + value
        if entries and size + len(entry) > batch_bytes:
            yield struct.pack('<QI', seq, count) + b''.join(entries)
            seq, entries, count, size = seq + count, [], 0, 0
        entries.append(entry)
        count += 1
        size += len(entry)
    if entries:
        yield struct.pack('<QI', seq, count) + b''.join(entries)


def _write_synced(path: Path, data: bytes) -> None:
    with open(path, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def write_fresh(folder: Path, items, *, comparator: str = BYTEWISE, batch_bytes: int = 1 << 20) -> int:
    """Create a new LevelDB store in an empty (or missing) folder holding items; return the entry count.

    items is a mapping or an iterable of (key, value) pairs. The store is a
    MANIFEST that points at one write-ahead log (000003.log) holding the items
    as write batches of about batch_bytes each; LevelDB replays the log into
    tables when it next opens the store. LOCK and LOG are created by LevelDB at
    open, so none are written. The comparator name must be the one the
    application opens the store with (order does not matter inside a log).
    """
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise LevelDBError(f'{folder} is not empty')
    pairs = list(items.items() if hasattr(items, 'items') else items)
    batches = list(_batches(pairs, batch_bytes))
    _write_synced(folder / '000003.log', _log_file(batches))
    name = comparator.encode('utf8')
    edit = (_put_varint(1) + _put_varint(len(name)) + name
            + _put_varint(2) + _put_varint(3)
            + _put_varint(9) + _put_varint(0)
            + _put_varint(3) + _put_varint(4)
            + _put_varint(4) + _put_varint(len(pairs)))
    _write_synced(folder / 'MANIFEST-000001', _log_file([edit]))
    _write_synced(folder / 'CURRENT', b'MANIFEST-000001\n')
    if hasattr(os, 'O_DIRECTORY'):
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return len(pairs)
