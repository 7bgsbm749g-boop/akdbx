"""A slow save still answers its page (0.65.1).

The connection deadline stops a peer that sends a request slowly. Once the
whole request is in, the broker's own work (the key check, the encrypted vault
save) can take longer than that deadline on a busy computer. The page must
then still get the broker's answer, so it can show the saved result.

All vaults, credentials and origins are synthetic.
"""
from __future__ import annotations

import os
import re
import shutil
import socket as sockets
import ssl
import time
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import pytest

from akdbx import persistence, web_unlock
from akdbx.broker import Broker, open_vault_with_password
from akdbx.local_https import start_local_unlock_server
from akdbx.web_unlock import start_unlock_server
from test_android_app_approval import app_vault, request_approval  # noqa: F401  (fixture)
from test_android_route import device_file  # noqa: F401  (fixture)
from test_broker import RecordingTyper
from test_card_processor_lists import stage as stage_processor
from test_cards import begin as begin_card, post as post_card
from test_cross_site_urls import PAGE_ORIGIN, page, stage as stage_url, status
from test_identities import begin as begin_identity, post as post_identity
from test_web_unlock import UnixHTTPConnection, call
from test_windows_unlock import certificates  # noqa: F401  (fixture)
from test_writes import MASTER, begin as begin_password, deployed, private_post, reopened, template  # noqa: F401

DEADLINE = 0.4
SAVE = 1.0  # longer than the deadline: a busy computer


@pytest.fixture
def slow_saves(monkeypatch):
    """Make the connection deadline short and every encrypted vault save longer than it."""
    monkeypatch.setattr(web_unlock, 'CONNECTION_TIMEOUT', DEADLINE)
    commit = persistence.VaultStore.commit

    def slow(self, *args, **kwargs):
        time.sleep(SAVE)
        return commit(self, *args, **kwargs)

    monkeypatch.setattr(persistence.VaultStore, 'commit', slow)


def approve(socket, path):
    """POST an approval as the page script does, with a client that waits for the answer."""
    connection = UnixHTTPConnection(socket, timeout=30)
    try:
        connection.request('POST', path, body=urlencode({'decision': 'approve', 'password': MASTER}), headers={
            'Content-Type': 'application/x-www-form-urlencoded', 'Origin': PAGE_ORIGIN,
            'Tailscale-User-Login': 'owner@example.test'})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


def test_a_slow_save_still_answers_the_cross_site_url_page(deployed, slow_saves):
    broker, _, path, socket = deployed
    result = stage_url(broker)
    started = time.monotonic()
    code, body = approve(socket, page(result))
    assert time.monotonic() - started >= SAVE > DEADLINE
    assert code == 200 and 'data-save-result="saved"' in body and 'Approved' in body
    assert status(broker, result) == {'ok': True, 'state': 'saved'}
    assert reopened(path).find_entries(title='Synthetic site', first=True).get_custom_property('KP2A_URL')


def test_a_slow_save_still_answers_the_processor_page(deployed, slow_saves):
    broker, _, _, socket = deployed
    result = stage_processor(broker)
    code, body = approve(socket, page(result))
    assert code == 200 and 'data-save-result="saved"' in body
    assert status(broker, result) == {'ok': True, 'state': 'saved'}


def test_a_slow_save_still_answers_the_app_page(app_vault, slow_saves):
    broker, _, _, socket = app_vault
    result = request_approval(broker)
    code, body = approve(socket, page(result))
    assert code == 200 and 'data-save-result="saved"' in body
    assert status(broker, result) == {'ok': True, 'state': 'saved'}


@pytest.mark.parametrize('kind', ['card', 'identity', 'password'])
def test_a_slow_save_still_answers_the_save_pages(deployed, slow_saves, kind):
    broker, _, _, socket = deployed
    begin, post = {'card': (begin_card, post_card), 'identity': (begin_identity, post_identity),
                   'password': (begin_password, private_post)}[kind]
    prepared = begin(broker)
    code, _, body = post(socket, prepared)
    assert code == 200 and b'data-save-result="saved"' in body
    assert broker.dispatch({'action': 'write-status', 'write_handle': prepared['write_handle']})['state'] == 'saved'


def test_a_slow_vault_open_still_answers_the_unlock_page(tmp_path, template, monkeypatch):
    monkeypatch.setattr(web_unlock, 'CONNECTION_TIMEOUT', DEADLINE)
    database = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, database)

    def slow_open(*args):
        time.sleep(SAVE)
        return open_vault_with_password(*args)

    broker = Broker(None, RecordingTyper())
    socket = tmp_path / 'private' / 'unlock.sock'
    server, url = start_unlock_server(broker, database, None, socket, PAGE_ORIGIN, opener=slow_open)
    try:
        parts = urlsplit(url)
        code, _, body = call(socket, 'POST', parts.path + '?' + parts.query, urlencode({'password': MASTER}))
        assert code == 200 and not broker.locked
        assert MASTER.encode() not in body
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(os.name == 'nt', reason='Linux file-mode checks')
def test_a_slow_save_still_answers_through_the_https_listener_of_the_relay(tmp_path, template, certificates,
                                                                           slow_saves):
    # The relay passes the page's TLS stream to this listener unchanged.
    cert, key = certificates
    key.chmod(0o600)
    database = tmp_path / 'synthetic.kdbx'
    shutil.copyfile(template, database)
    broker = Broker(open_vault_with_password(database, MASTER), RecordingTyper())
    with sockets.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    origin = f'https://localhost:{port}'
    server, _ = start_local_unlock_server(broker, database, None, origin, cert, key)
    try:
        result = stage_url(broker)
        form = urlencode({'decision': 'approve', 'password': MASTER})
        client = HTTPSConnection('127.0.0.1', port, context=ssl.create_default_context(cafile=str(cert)), timeout=30)
        try:
            client.putrequest('POST', page(result), skip_host=True)
            for name, value in (('Host', f'localhost:{port}'), ('Origin', origin),
                                ('Content-Type', 'application/x-www-form-urlencoded'),
                                ('Content-Length', str(len(form)))):
                client.putheader(name, value)
            client.endheaders(form.encode())
            response = client.getresponse()
            code, body = response.status, response.read().decode()
        finally:
            client.close()
        assert code == 200 and 'data-save-result="saved"' in body
        assert status(broker, result) == {'ok': True, 'state': 'saved'}
    finally:
        server.shutdown()
        server.server_close()


def test_a_request_that_is_still_sending_keeps_its_deadline(tmp_path, monkeypatch):
    """Only a whole body moves the deadline: a slow sender is still cut off."""
    monkeypatch.setattr(web_unlock, 'REQUEST_IO_TIMEOUT', 1)
    monkeypatch.setattr(web_unlock, 'CONNECTION_TIMEOUT', 0.3)
    broker = Broker(None, RecordingTyper())
    path = tmp_path / 'private' / 'unlock.sock'
    server, url = start_unlock_server(broker, tmp_path / 'vault.kdbx', None, path, PAGE_ORIGIN,
                                      opener=lambda *_: pytest.fail('a part of a body reached the vault opener'))
    client = sockets.socket(sockets.AF_UNIX, sockets.SOCK_STREAM)
    client.settimeout(3)
    try:
        client.connect(str(path))
        parts = urlsplit(url)
        client.sendall((f'POST {parts.path}?{parts.query} HTTP/1.1\r\nHost: localhost\r\n'
                        'Tailscale-User-Login: owner@example.test\r\nContent-Length: 100\r\n\r\npassword=').encode())
        started = time.monotonic()
        assert client.recv(1) == b''
        assert time.monotonic() - started < 1
    finally:
        client.close()
        server.shutdown()
        server.server_close()


def test_every_page_body_is_read_through_the_one_reader():
    """Each page route that reads a form gets the broker's work time once the form is in."""
    source = Path(web_unlock.__file__).parent
    reads = {file.name: len(re.findall(r'rfile\.read\(', file.read_text(encoding='utf-8')))
             for file in source.glob('*.py') if file.name != 'site_access_server.py'}
    assert {name: count for name, count in reads.items() if count} == {'web_unlock.py': 1}
    uses = {file.name for file in source.glob('*.py') if 'read_body(handler' in file.read_text(encoding='utf-8')
            or 'read_body(self' in file.read_text(encoding='utf-8')}
    assert uses == {'web_unlock.py', 'approval_web.py', 'extension_web.py', 'import_web.py', 'sms_web.py'}
