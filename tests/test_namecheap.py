"""Only synthetic account data and an in-memory HTTPS transport."""
import json
import ssl
from urllib.parse import parse_qs

import pytest

from akdbx import cli, namecheap as nc
from test_broker import make_broker

IP = '192.0.2.1'
KEY = '4abc' * 8
XML = b'''<?xml version="1.0" encoding="UTF-8"?>
<ApiResponse xmlns="http://api.namecheap.com/xml.response" Status="OK">
<Errors/><RequestedCommand>namecheap.domains.getList</RequestedCommand>
<CommandResponse Type="namecheap.domains.getList">
<DomainGetListResult><Domain Name="synthetic.invalid"/></DomainGetListResult>
<Paging><TotalItems>1</TotalItems></Paging></CommandResponse></ApiResponse>'''


def test_page_cli_withholds_unexpected_reply(monkeypatch, capsys):
    monkeypatch.setattr(cli, 'request', lambda *a, **kw: dict(ok=True, controls={}, secret='unexpected'))
    assert cli.main(['namecheap-page', '--page-id', '12345678.1', '--frame-id', 'A' * 32,
                     '--client-ip', '192.0.2.1']) == 1
    out = capsys.readouterr()
    assert 'unexpected' not in out.out + out.err


@pytest.fixture
def api(monkeypatch):
    broker, _ = make_broker()
    entry = broker.vault.entries[0]
    entry.username, entry.url = 'SyntheticLogin', nc.DASHBOARD
    fields = {nc.FIELD: KEY, nc.OWNER: entry.username, 'akdbx.captured-fields': nc.FIELD}
    entry.get_custom_property = fields.get
    entry.is_custom_property_protected = lambda name: name in {nc.FIELD, nc.OWNER}
    calls = []

    class Transport:
        status, data = 200, XML

        def __init__(self, host, *, timeout, context, source_address):
            assert source_address == ("0.0.0.0", 0)
            assert host == 'api.namecheap.com' and timeout <= 10
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED

        def request(self, method, path, body, headers):
            assert (method, path) == ('POST', '/xml.response')
            assert headers == {'Content-Type': 'application/x-www-form-urlencoded'}
            assert parse_qs(body, strict_parsing=True) == {
                'ApiUser': ['SyntheticLogin'], 'UserName': ['SyntheticLogin'], 'ApiKey': [KEY],
                'Command': ['namecheap.domains.getList'], 'ClientIp': [IP], 'PageSize': ['10']}
            calls.append(path)

        def getresponse(self):
            return self

        def read(self, size):
            if self.data is None:
                raise ValueError(KEY)
            return self.data[:size]

        def close(self):
            pass

    monkeypatch.setattr(nc.http.client, 'HTTPSConnection', Transport)
    handle = broker.dispatch(dict(action='search', query='Example'))['entries'][0]['handle']
    return broker, entry, fields, Transport, calls, dict(action='namecheap-domains', handle=handle, client_ip=IP)


def test_domains_count_and_one_use(api, monkeypatch, capsys):
    broker, _, _, _, calls, req = api
    monkeypatch.setattr(cli, 'request', lambda socket, payload, **kw: broker.dispatch(payload))
    assert cli.main(['namecheap-domains', '--client-ip', IP, '--', req['handle']]) == 0
    assert json.loads(capsys.readouterr().out) == dict(ok=True, total=1)
    assert not broker.dispatch(req)['ok']
    assert calls == ['/xml.response']
    log = broker.dispatch(dict(action='fill-log'))['lines']
    assert len(log) == 1 and log[0]['route'] == 'https://api.namecheap.com'
    assert all(s not in json.dumps(log) for s in [IP, KEY, 'SyntheticLogin', 'synthetic.invalid'])


@pytest.mark.parametrize('problem', ['origin', 'owner', 'protected', 'marker', 'field', 'ip', 'command', 'budget'])
def test_refuses_before_transport(api, problem, monkeypatch):
    broker, entry, fields, _, calls, req = api
    if problem == 'origin':
        entry.url = 'https://ap.www.namecheap.com.invalid/'
    elif problem == 'owner':
        fields[nc.OWNER] = 'another'
    elif problem == 'protected':
        entry.is_custom_property_protected = lambda field: field == nc.OWNER
    elif problem == 'marker':
        del fields['akdbx.captured-fields']
    elif problem == 'field':
        fields[nc.FIELD] = 'not-a-key'
    elif problem == 'ip':
        req['client_ip'] += '&Command=extra'
    elif problem == 'command':
        req['command'] = 'extra'
    else:
        monkeypatch.setattr(broker.fill_approvals, 'hold', lambda action, entry: (None, dict(ok=False)))
    assert not broker.dispatch(req)['ok']
    assert not calls


@pytest.mark.parametrize('status, data', [
    (302, XML), (500, KEY.encode()), (200, None), (200, b'invalid'), (200, XML.replace(b'OK', b'ERROR')),
    (200, XML.replace(b'getList', b'other')), (200, XML + b' ' * nc.MAX_BODY),
    (200, XML.replace(b'<Errors/>', b'<Errors><Error>private</Error></Errors>')),
    (200, XML.replace(b'<ApiResponse', b'<!DOCTYPE test><ApiResponse')),
])
def test_failure_receipts_are_fixed_and_logged(api, status, data):
    broker, _, _, transport, calls, req = api
    transport.status, transport.data = status, data
    assert broker.dispatch(req) == dict(ok=False, error='Namecheap request unconfirmed', delivery='uncertain')
    assert calls == ['/xml.response']
    assert broker.dispatch(dict(action='fill-log'))['lines'][0]['outcome'] == 'uncertain'


@pytest.mark.parametrize('pin,reason', [
    (True, 'key-ambiguous'), (True, 'key-label-ambiguous'), (False, 'ip-layout'), (True, 'page-reload'),
    (True, 'key-field-layout'), (False, 'ip-controls-obscured'), (False, 'ip-form-unrecognized'),
    (False, 'ip-dialog-hidden'), (False, 'ip-dialog-frame'), (False, 'ip-dialog-obscured'), (False, 'ip-overlay-unrecognized'),
])
def test_only_fixed_page_diagnostics_cross_both_boundaries(monkeypatch, capsys, pin, reason):
    from types import SimpleNamespace
    from akdbx.extension_route import ExtensionRefusal

    def refuse(request):
        raise ExtensionRefusal('refused')

    args = ['namecheap-page', '--page-id', '12345678.1', '--frame-id', 'A' * 32]
    args.extend(['--pin-key'] if pin else ['--client-ip', IP])
    extension = SimpleNamespace(pin_namecheap=refuse, namecheap_controls=lambda request: data)
    broker = SimpleNamespace(extension=extension)
    for data in [dict(reason=reason), dict(reason=KEY), dict(reason=reason, extra=KEY),
                 dict(reason='ip-layout' if pin else 'key-ambiguous'), dict(reason=[KEY])]:
        def route(socket, req, **kw):
            return nc.dispatch(broker, req, lambda: True)

        monkeypatch.setattr(cli, 'request', route)
        assert cli.main(args) == 1
        output = capsys.readouterr()
        assert json.loads(output.out) == dict(ok=False, reason=reason if data == dict(reason=reason) else 'page-unavailable')
        assert KEY not in output.err
        monkeypatch.setattr(cli, 'request', lambda *a, **kw: dict(ok=False, **data))
        assert cli.main(args) == 1
        output = capsys.readouterr()
        assert KEY not in output.out + output.err
        assert ('reason' in json.loads(output.out)) == (data == dict(reason=reason))


def test_no_layout_probe_on_transport_or_binding_failure():
    from types import SimpleNamespace
    from akdbx.extension_route import ExtensionRefusal

    def refuse(request):
        raise ExtensionRefusal('frame-id')

    calls = []
    broker = SimpleNamespace(extension=SimpleNamespace(pin_namecheap=refuse, namecheap_controls=calls.append))
    request = dict(action='namecheap-page', page_id='12345678.1', frame_id='A' * 32, top_url=nc.DASHBOARD, pin_key=True)
    for change in [{}, dict(selector='input'), dict(top_url=nc.PAGES[-1]), dict(client_ip=IP)]:
        assert not nc.dispatch(broker, dict(request, **change), lambda: True)['ok']
    assert not calls
