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
# Letters, numbers, punctuation, symbols and the plain space only: no control, format (bidi),
# separator or combining characters, which could hide, stack or reorder text.
_ALLOWED = ('L', 'N', 'P', 'S')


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
    if '  ' in name or any(c != ' ' and not unicodedata.category(c).startswith(_ALLOWED) for c in name):
        raise ValueError('the codename may use letters, numbers, punctuation, symbols and single spaces only')
    return name


def computer_name(windows: bool | None = None) -> str:
    """The short name of this computer, for the page text only (never for a check).

    Windows: COMPUTERNAME, else ``platform.node()``. Linux: the host name before
    the first dot. The caller escapes it.
    """
    windows = os.name == 'nt' if windows is None else windows
    try:
        if windows:
            name = os.environ.get('COMPUTERNAME', '') or platform.node()
        else:
            name = socket.gethostname()
    except Exception:
        name = ''
    name = (name or '').strip().split('.', 1)[0][:63]
    return name or 'this computer'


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


def status(store=None):
    """Non-secret facts for ``akdbx status`` and ``akdbx codename show``."""
    codename, error = read(store)
    computer = computer_name()
    return {'shown': codename or computer, 'codename': codename, 'computer_name': computer,
            **({'error': error} if error else {})}
