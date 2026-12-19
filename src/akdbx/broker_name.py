"""The name that the broker's private pages show: a codename that the user sets, else the computer name.

Two brokers (for example a laptop and a server) serve the same kind of pages
from two relay origins. The pairing, approval and unlock pages name the broker
so that the user can see which vault a page opens. The name is page text only:
any page can copy it, so it is never a check. The origin and the pairing code
stay the checks.

The codename is one small file, ``codename.json``, in the broker identity folder
(``broker_identity.default_directory()``), with the same private folder and file
checks as the identity files, so another account cannot plant a name. Every
broker of one account shares it. Pages read it when they are made, so a new
codename shows with no broker restart.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import unicodedata

from .relay import PrivateFolder

FILE_NAME = 'codename.json'
FILE_VERSION = 1
MAX_LENGTH = 40
MAX_FILE = 4096
# Letters, numbers, punctuation, symbols and the plain space: no control, format (bidi) or
# separator characters, which could hide or reorder text. Combining marks only right after a
# letter, at most MAX_MARKS in a row, so scripts that need them work but marks cannot stack.
_ALLOWED = ('L', 'N', 'P', 'S')
MAX_MARKS = 3
# Invisible characters that the categories above let through: the combining grapheme joiner,
# variation selectors, Mongolian free variation selectors, Hangul fillers and the blank braille cell.
_INVISIBLE = ({0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800} | set(range(0x180B, 0x1810))
              | set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0)))


class CodenameError(Exception):
    """Fixed text and a path only."""


def default_directory():
    """The broker identity folder of this account."""
    from .broker_identity import default_directory as identity_directory
    try:
        return identity_directory()
    except KeyError:
        raise CodenameError('LOCALAPPDATA is not set, so the akdbx state folder is unknown') from None


class CodenameStore(PrivateFolder):
    error = CodenameError

    def __init__(self, directory=None):
        super().__init__(directory or default_directory())

    @property
    def path(self):
        return self.directory / FILE_NAME

    def load(self):
        """The saved codename, or None. CodenameError when the file or folder cannot be trusted."""
        data = self._read(FILE_NAME)
        if data is None:
            return None
        try:
            if len(data) > MAX_FILE:
                raise ValueError
            parsed = json.loads(data)
            if (not isinstance(parsed, dict) or set(parsed) != {'version', 'codename'}
                    or parsed['version'] != FILE_VERSION or check(parsed['codename']) != parsed['codename']):
                raise ValueError
        except (ValueError, TypeError, UnicodeError):
            raise CodenameError(f'{self.path} is malformed') from None
        return parsed['codename']

    def save(self, codename):
        data = {'version': FILE_VERSION, 'codename': check(codename)}
        self._write(FILE_NAME, json.dumps(data, ensure_ascii=True).encode('ascii') + b'\n')

    def clear(self):
        self.remove(FILE_NAME)


def check(value):
    """The normalized codename, or ValueError with a fixed reason."""
    if not isinstance(value, str):
        raise ValueError('the codename must be text')
    name = unicodedata.normalize('NFC', value).strip()
    if not 1 <= len(name) <= MAX_LENGTH:
        raise ValueError(f'the codename must have 1 to {MAX_LENGTH} characters')
    refused = ValueError('the codename may use letters, numbers, punctuation, symbols, accents on letters '
                         'and single spaces only')
    if '  ' in name:
        raise refused
    marks, base = 0, None
    for c in name:
        if ord(c) in _INVISIBLE:
            raise refused
        category = unicodedata.category(c)
        if category in ('Mn', 'Mc'):
            marks += 1
            if base != 'L' or marks > MAX_MARKS:
                raise refused
            continue
        if c != ' ' and not category.startswith(_ALLOWED):
            raise refused
        marks, base = 0, category[0]
    return name


def host_name(windows: bool | None = None) -> str:
    """The short name of this computer, or '' when it has none.

    Windows: COMPUTERNAME, else ``platform.node()``. Linux: the host name before
    the first dot.
    """
    windows = os.name == 'nt' if windows is None else windows
    try:
        if windows:
            name = os.environ.get('COMPUTERNAME', '') or platform.node()
        else:
            name = socket.gethostname()
    except Exception:
        name = ''
    return (name or '').strip().split('.', 1)[0][:63]


def computer_name(windows: bool | None = None) -> str:
    """The computer name for page text only (never for a check). The caller escapes it."""
    return host_name(windows) or 'the broker computer'


def isolated(name):
    """``name`` in Unicode isolates, for plain text that holds it inside a sentence (HTML uses <bdi>)."""
    return '\N{FIRST STRONG ISOLATE}' + name + '\N{POP DIRECTIONAL ISOLATE}'


def read(store=None):
    """``(codename or None, error text or None)``; never raises."""
    try:
        return (store or CodenameStore()).load(), None
    except CodenameError as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f'the codename could not be read ({exc.strerror or exc})'


def display_name(store=None):
    """The codename if one is set and readable, else the computer name. Page text only."""
    codename, _ = read(store)
    return codename or computer_name()


def apply(op, name=None, store=None):
    """``codename set|clear|show`` in this process's account: the answer that the CLI prints."""
    try:
        store = store or CodenameStore()
        if op == 'set':
            try:
                store.save(name)
            except ValueError as exc:
                return {'ok': False, 'invalid': True, 'error': str(exc)}
        elif op == 'clear':
            store.clear()
    except CodenameError as exc:
        return {'ok': False, 'error': str(exc)}
    except OSError as exc:
        return {'ok': False, 'error': f'the codename could not be saved ({exc.strerror or exc})'}
    result = status(store)
    return {'ok': 'error' not in result, **result}


def status(store=None):
    """Non-secret facts for ``akdbx status`` and ``akdbx codename show``."""
    codename, error = read(store)
    # computer_name is the real host name, or None: the page fallback text is not a host name.
    return {'shown': codename or computer_name(), 'codename': codename, 'computer_name': host_name() or None,
            **({'error': error} if error else {})}
