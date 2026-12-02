"""SSH keys in the vault and the broker's ssh-agent endpoint; every key and vault here is synthetic."""
from __future__ import annotations

import io
import json
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from pykeepass import PyKeePass, create_database

from akdbx import cli, ssh_agent, ssh_cli, ssh_keys
from akdbx.broker import Broker, open_vault_with_password
from test_broker import RecordingTyper, running_broker

MASTER = 'synthetic-ssh-master-only'
PASSPHRASE = 'synthetic-ssh-passphrase-only'
unix_only = pytest.mark.skipif(os.name == 'nt', reason='Unix agent socket')


def openssh(tool):
    """An OpenSSH client tool that can reach this platform's agent endpoint."""
    if os.name == 'nt':
        # Git for Windows' own OpenSSH cannot open a named pipe; the Windows OpenSSH client can.
        native = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'OpenSSH', tool + '.exe')
        return native if os.path.isfile(native) else None
    return shutil.which(tool)


needs_openssh = pytest.mark.skipif(openssh('ssh-keygen') is None or openssh('ssh-add') is None,
                                   reason='OpenSSH client tools are not installed')


def private_folder(tmp_path):
    """A folder only this user can open; the vault store refuses others (a private DACL on Windows)."""
    path = tmp_path / 'private'
    if os.name == 'nt':
        import win32file
        from akdbx import windows_security
        win32file.CreateDirectory(str(path), windows_security.private_attributes(directory=True))
    else:
        path.mkdir(mode=0o700)
    return path


def write_private(path, data):
    if os.name == 'nt':
        from akdbx import windows_security
        windows_security.write_new(path, data)
    else:
        path.write_bytes(data)
        path.chmod(0o600)


def openssh_key(key, password=None):
    encryption = (serialization.BestAvailableEncryption(password.encode()) if password
                  else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, encryption)


def pem_key(key, password=None):
    encryption = (serialization.BestAvailableEncryption(password.encode()) if password
                  else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)


def settings(name, **flags):
    allow = 'true' if flags.get('allow', True) else 'false'
    confirm = 'true' if flags.get('confirm') else 'false'
    lifetime = 'true' if flags.get('lifetime') else 'false'
    # KeePassXC writes every field; KeeAgent may leave AddAtDatabaseOpen out (default on).
    at_open = '' if 'at_open' not in flags else f'<AddAtDatabaseOpen>{str(flags["at_open"]).lower()}</AddAtDatabaseOpen>'
    text = ('<?xml version="1.0" encoding="UTF-16"?>\n<EntrySettings>'
            f'<AllowUseOfSshKey>{allow}</AllowUseOfSshKey>{at_open}'
            f'<UseConfirmConstraintWhenAdding>{confirm}</UseConfirmConstraintWhenAdding>'
            f'<UseLifetimeConstraintWhenAdding>{lifetime}</UseLifetimeConstraintWhenAdding>'
            '<LifetimeConstraintDuration>600</LifetimeConstraintDuration>'
            f'<Location><SelectedType>{flags.get("location", "attachment")}</SelectedType>'
            f'<AttachmentName>{name}</AttachmentName></Location></EntrySettings>')
    return text.encode('utf-16') if flags.get('utf16', True) else text.replace('UTF-16', 'UTF-8').encode()


def add_key(vault, group, title, data, name, *, password='', **flags):
    entry = vault.add_entry(group, title, 'synthetic-user', password)
    entry.add_attachment(vault.add_binary(data), name)
    entry.add_attachment(vault.add_binary(settings(name, **flags)), ssh_keys.SETTINGS_NAME)
    return entry


@pytest.fixture(scope='module')
def keys():
    return {'ed': ed25519.Ed25519PrivateKey.generate(), 'ec': ec.generate_private_key(ec.SECP256R1()),
            'rsa': rsa.generate_private_key(public_exponent=65537, key_size=2048),
            'weak': rsa.generate_private_key(public_exponent=65537, key_size=1024),
            'off': ed25519.Ed25519PrivateKey.generate(), 'confirm': ed25519.Ed25519PrivateKey.generate(),
            'lifetime': ed25519.Ed25519PrivateKey.generate(), 'manual': ed25519.Ed25519PrivateKey.generate(),
            'deleted': ed25519.Ed25519PrivateKey.generate()}


@pytest.fixture
def vault_path(tmp_path, keys):
    path = private_folder(tmp_path) / 'synthetic.kdbx'
    vault = create_database(io.BytesIO(), password=MASTER)
    params = vault.kdbx.header.value.dynamic_header.kdf_parameters.data.dict
    params['I'].value = 1
    params['M'].value = 1024 * 1024
    group = vault.add_group(vault.root_group, 'SSH')
    vault.add_group(vault.root_group, 'Web')
    add_key(vault, group, 'Ed25519 encrypted', openssh_key(keys['ed'], PASSPHRASE), 'id_ed25519', password=PASSPHRASE)
    add_key(vault, group, 'ECDSA PEM', pem_key(keys['ec'], PASSPHRASE), 'id_ecdsa', password=PASSPHRASE, utf16=False)
    add_key(vault, group, 'RSA plain', openssh_key(keys['rsa']), 'id_rsa', at_open=True)
    add_key(vault, group, 'RSA weak', openssh_key(keys['weak']), 'id_rsa')
    add_key(vault, group, 'Agent off', openssh_key(keys['off']), 'id_ed25519', allow=False)
    add_key(vault, group, 'Confirm', openssh_key(keys['confirm']), 'id_ed25519', confirm=True)
    add_key(vault, group, 'Wrong password', openssh_key(keys['ed'], PASSPHRASE), 'id_ed25519', password='nope')
    add_key(vault, group, 'External file', openssh_key(keys['ed']), 'id_ed25519', location='file')
    add_key(vault, group, 'Lifetime', openssh_key(keys['lifetime']), 'id_ed25519', lifetime=True)
    add_key(vault, group, 'Manual', openssh_key(keys['manual']), 'id_ed25519', at_open=False)
    # A deleted key stays in the recycle bin with its settings; it must not be offered.
    vault.trash_entry(add_key(vault, group, 'Deleted', openssh_key(keys['deleted']), 'id_ed25519'))
    vault.add_entry(group, 'Not a key', 'someone', 'synthetic-login-only', url='https://example.test')
    buffer = io.BytesIO()
    vault.save(buffer)
    write_private(path, buffer.getvalue())
    return path


@pytest.fixture
def broker(vault_path):
    return Broker(open_vault_with_password(vault_path, MASTER), RecordingTyper())


def public(key):
    return ssh_keys.public_line(key)


def listed(broker):
    response = broker.dispatch({'action': 'ssh-list'})
    assert response['ok'] is True
    return {key['title']: key for key in response['keys']}


def test_list_reports_public_data_and_reasons_only(broker, keys):
    found = listed(broker)
    assert set(found) == {'Ed25519 encrypted', 'ECDSA PEM', 'RSA plain', 'RSA weak', 'Agent off', 'Confirm',
                          'Wrong password', 'External file', 'Lifetime', 'Manual'}
    assert found['Ed25519 encrypted']['agent'] is True
    assert found['Ed25519 encrypted']['public_key'] == public(keys['ed'])
    assert found['Ed25519 encrypted']['fingerprint'] == ssh_keys.fingerprint(ssh_keys.public_blob(keys['ed']))
    assert found['ECDSA PEM']['type'] == 'ecdsa-sha2-nistp256' and found['ECDSA PEM']['agent'] is True
    assert found['RSA plain']['agent'] is True
    assert found['RSA weak'] == {'title': 'RSA weak', 'group': 'SSH', 'attachment': 'id_rsa', 'agent': False,
                                 'reason': 'RSA keys shorter than 2048 bits are refused'}
    # A known public key with agent use off is still listed, with its reason.
    assert found['Agent off']['agent'] is False and found['Agent off']['public_key'] == public(keys['off'])
    assert 'confirmation' in found['Confirm']['reason']
    assert found['Wrong password']['reason'] == 'private key could not be opened with the entry password'
    assert 'outside the vault' in found['External file']['reason']
    assert found['Lifetime']['agent'] is False and 'lifetime' in found['Lifetime']['reason']
    assert found['Manual']['agent'] is False and 'Add key to agent' in found['Manual']['reason']
    text = json.dumps(broker.dispatch({'action': 'ssh-list'}))
    assert PASSPHRASE not in text and 'PRIVATE KEY' not in text and 'synthetic-login-only' not in text
    assert broker.dispatch({'action': 'ssh-list', 'extra': 1})['ok'] is False


def test_status_advertises_protocols(broker):
    status = broker.dispatch({'action': 'ping'})
    assert status['ssh_key_protocol'] == 1 and status['ssh_agent_protocol'] == 1
    assert status['ssh_agent'] is False and 'ssh_auth_sock' not in status


def message(kind, body=b''):
    return bytes([kind]) + body


def identities(broker):
    reply = ssh_agent.answer(broker, message(ssh_agent.REQUEST_IDENTITIES))
    assert reply[4] == ssh_agent.IDENTITIES_ANSWER
    count = struct.unpack('>I', reply[5:9])[0]
    offset, found = 9, []
    for _ in range(count):
        blob, offset = ssh_agent._string(reply, offset)
        comment, offset = ssh_agent._string(reply, offset)
        found.append((blob, comment.decode()))
    return found


def sign_request(blob, data, flags=0):
    return message(ssh_agent.SIGN_REQUEST, ssh_keys.ssh_string(blob) + ssh_keys.ssh_string(data) + struct.pack('>I', flags))


def test_agent_offers_only_usable_keys_and_signs(broker, keys):
    offered = identities(broker)
    assert [comment for _, comment in offered] == ['Ed25519 encrypted', 'ECDSA PEM', 'RSA plain']
    for name in ('ed', 'ec', 'rsa'):
        blob = ssh_keys.public_blob(keys[name])
        reply = ssh_agent.answer(broker, sign_request(blob, b'synthetic data', ssh_keys.RSA_SHA2_512))
        assert reply[4] == ssh_agent.SIGN_RESPONSE
        signature, _ = ssh_agent._string(reply, 5)
        algorithm, offset = ssh_agent._string(signature, 0)
        raw, _ = ssh_agent._string(signature, offset)
        if name == 'ed':
            assert algorithm == b'ssh-ed25519'
            keys['ed'].public_key().verify(raw, b'synthetic data')
        elif name == 'rsa':
            assert algorithm == b'rsa-sha2-512'
        else:
            assert algorithm == b'ecdsa-sha2-nistp256'
    # Known but refused keys, and unknown keys, get the plain failure.
    for name in ('off', 'confirm', 'weak', 'lifetime', 'manual', 'deleted'):
        blob = ssh_keys.public_blob(keys[name])
        assert ssh_agent.answer(broker, sign_request(blob, b'x'))[4] == ssh_agent.FAILURE
    # Adding, removing and locking through the agent are refused.
    for kind in (17, 18, 19, 22, 23, 25, 27):
        assert ssh_agent.answer(broker, message(kind, b'\0\0\0\0'))[4] == ssh_agent.FAILURE
    assert ssh_agent.answer(broker, sign_request(b'x', b'y')[:-2])[4] == ssh_agent.FAILURE


def test_locked_vault_lists_nothing_and_signs_nothing(broker, keys):
    blob = ssh_keys.public_blob(keys['ed'])
    assert identities(broker)
    broker.lock()
    assert broker.ssh._keys == ()
    assert identities(broker) == []
    assert ssh_agent.answer(broker, sign_request(blob, b'x'))[4] == ssh_agent.FAILURE
    assert broker.dispatch({'action': 'ssh-list'})['error'] == 'vault locked'


def test_agent_withholds_cached_keys_during_recovery(broker, keys):
    from types import SimpleNamespace
    assert identities(broker)
    broker.vault._akdbx_store = SimpleNamespace(recovery_required=True)
    assert identities(broker) == []
    assert ssh_agent.answer(broker, sign_request(ssh_keys.public_blob(keys['ed']), b'x'))[4] == ssh_agent.FAILURE


def test_signing_counts_as_vault_activity(broker, keys):
    import time
    blob = ssh_keys.public_blob(keys['ed'])
    soon = time.monotonic() + 5
    broker.session.deadline = soon
    assert identities(broker)
    assert broker.session.deadline == soon  # Listing keys is not activity.
    assert broker.dispatch({'action': 'ssh-list'})['ok'] is True
    assert broker.session.deadline == soon  # Neither through the CLI.
    assert ssh_agent.answer(broker, sign_request(blob, b'x'))[4] == ssh_agent.SIGN_RESPONSE
    assert broker.session.deadline > soon + 60


def test_settings_parser_refuses_entities_and_bad_flags():
    bomb = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><EntrySettings>'
            b'<AllowUseOfSshKey>&a;</AllowUseOfSshKey></EntrySettings>')
    with pytest.raises(ssh_keys.SshKeyError):
        ssh_keys.parse_settings(bomb)
    with pytest.raises(ssh_keys.SshKeyError):
        ssh_keys.parse_settings(b'<Other/>')
    with pytest.raises(ssh_keys.SshKeyError):
        ssh_keys.parse_settings(b'x' * (ssh_keys.MAX_SETTINGS_BYTES + 1))
    parsed = ssh_keys.parse_settings(ssh_keys.settings_xml('id_ed25519'))
    assert parsed == {'allow': True, 'confirm': False, 'destination': False, 'lifetime': False, 'at_open': True,
                      'location': 'attachment', 'attachment': 'id_ed25519'}


@pytest.fixture
def writable(vault_path):
    vault = open_vault_with_password(vault_path, MASTER)
    broker = Broker(vault, RecordingTyper())
    # Private writes need the private page's origin; no page is served here.
    broker.writes.public_base = 'https://node.example:9443'
    yield broker, vault_path


@pytest.mark.parametrize('kind', ssh_keys.KEY_TYPES)
def test_generate_saves_a_keeagent_entry_and_returns_only_public_data(writable, kind):
    broker, path = writable
    response = broker.dispatch({'action': 'ssh-generate', 'ssh_key_protocol': 1, 'title': 'New key ' + kind,
                                'group': 'SSH', 'username': 'git', 'key_type': kind})
    assert response['ok'] is True and response['state'] == 'saved'
    assert 'PRIVATE' not in json.dumps(response)
    assert response['public_key'].startswith(response['type'] + ' ')
    reopened = PyKeePass(str(path), password=MASTER)
    entry = reopened.find_entries(title='New key ' + kind, first=True)
    names = {attachment.filename: attachment for attachment in entry.attachments}
    assert set(names) == {ssh_keys.SETTINGS_NAME, ssh_keys.DEFAULT_ATTACHMENT[kind]}
    assert names[ssh_keys.SETTINGS_NAME].data.startswith(b'\xff\xfe')  # UTF-16, as KeePassXC writes it
    private = serialization.load_ssh_private_key(names[ssh_keys.DEFAULT_ATTACHMENT[kind]].data, None)
    assert ssh_keys.public_line(private) == response['public_key']
    assert entry.username == 'git' and entry.password in ('', None)
    # The new key is offered at once; the old vault object is not reused.
    assert any(blob == ssh_keys.public_blob(private) for blob, _ in identities(broker))
    again = broker.dispatch({'action': 'ssh-generate', 'ssh_key_protocol': 1, 'title': 'New key ' + kind,
                             'group': 'SSH', 'username': 'git', 'key_type': kind})
    assert again == {'ok': False, 'error': 'an entry with this title already exists in that group'}


def test_generate_refuses_bad_requests(writable):
    broker, _ = writable
    base = {'action': 'ssh-generate', 'ssh_key_protocol': 1, 'title': 'K', 'group': 'SSH', 'key_type': 'ed25519'}
    assert broker.dispatch({**base, 'key_type': 'dsa'})['ok'] is False
    assert broker.dispatch({**base, 'ssh_key_protocol': 2})['ok'] is False
    assert broker.dispatch({**base, 'title': ' K'})['error'] == 'invalid title'
    assert broker.dispatch({**base, 'group': 'Missing'})['error'] == 'destination group is missing or ambiguous'
    assert broker.dispatch({**base, 'private_key': 'x'})['ok'] is False


def test_generate_refuses_a_key_that_ssh_list_would_not_show(writable, monkeypatch):
    broker, _ = writable
    monkeypatch.setattr(ssh_keys, 'MAX_KEYS', len(broker.ssh.keys()))
    response = broker.dispatch({'action': 'ssh-generate', 'ssh_key_protocol': 1, 'title': 'One more', 'group': 'SSH',
                                'key_type': 'ed25519'})
    assert response['ok'] is False and 'SSH-key entries' in response['error']


def test_generate_needs_private_writes(broker):
    response = broker.dispatch({'action': 'ssh-generate', 'ssh_key_protocol': 1, 'title': 'K', 'group': 'SSH',
                                'key_type': 'ed25519'})
    assert response['ok'] is False and 'private writes unavailable' in response['error']


@pytest.fixture
def agent(tmp_path, broker):
    # A short path: AF_UNIX paths are limited to about 100 bytes.
    if os.name == 'nt':
        import uuid
        endpoint = Path('\\\\.\\pipe\\akdbx-test-ssh-' + uuid.uuid4().hex[:12])
    else:
        endpoint = tmp_path / 'r' / 'a.sock'
    server = ssh_agent.AgentServer(endpoint, broker).start()
    broker.ssh_agent_endpoint = endpoint
    try:
        yield endpoint
    finally:
        server.stop()


@unix_only
def test_agent_socket_is_private_and_removed_on_stop(tmp_path, broker):
    endpoint = tmp_path / 'r' / 'a.sock'
    server = ssh_agent.AgentServer(endpoint, broker).start()
    try:
        assert stat.S_IMODE(endpoint.stat().st_mode) == 0o600
        assert stat.S_IMODE(endpoint.parent.stat().st_mode) == 0o700
        with pytest.raises(RuntimeError):
            ssh_agent.AgentServer(endpoint, broker).start(timeout=1)
        with socket.socket(socket.AF_UNIX) as client:
            client.connect(str(endpoint))
            client.sendall(struct.pack('>IB', 1, ssh_agent.REQUEST_IDENTITIES))
            assert client.recv(5)[4] == ssh_agent.IDENTITIES_ANSWER
    finally:
        server.stop()
    assert not endpoint.exists()


@needs_openssh
def test_openssh_clients_use_the_agent(agent, keys, tmp_path):
    env = {**os.environ, 'SSH_AUTH_SOCK': str(agent)}
    listed_keys = subprocess.run([openssh('ssh-add'), '-L'], env=env, capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=60, check=True).stdout
    lines = [' '.join(line.split()[:2]) for line in listed_keys.splitlines()]
    assert lines == [public(keys['ed']), public(keys['ec']), public(keys['rsa'])]
    # ssh-add cannot add or remove keys: the vault decides.
    extra = tmp_path / 'extra'
    extra.write_bytes(openssh_key(ed25519.Ed25519PrivateKey.generate()))
    if os.name != 'nt':
        extra.chmod(0o600)
    quiet = dict(env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    if os.name != 'nt':
        # Windows' ssh-add asks for a passphrase on the console itself for a key file
        # that another account can read, as a test folder's file can be.
        assert subprocess.run([openssh('ssh-add'), str(extra)], **quiet).returncode != 0
    assert subprocess.run([openssh('ssh-add'), '-D'], **quiet).returncode != 0
    for name in ('ed', 'ec', 'rsa'):
        pub = tmp_path / f'{name}.pub'
        pub.write_text(public(keys[name]) + '\n')
        data = tmp_path / 'data.txt'
        data.write_text('synthetic signed data\n')
        subprocess.run([openssh('ssh-keygen'), '-Y', 'sign', '-n', 'file', '-f', str(pub), str(data)], env=env,
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=60, check=True)
        signers = tmp_path / 'signers'
        signers.write_text('someone@example.test ' + public(keys[name]) + '\n')
        with open(data, 'rb') as stdin:
            verified = subprocess.run([openssh('ssh-keygen'), '-Y', 'verify', '-f', str(signers), '-I', 'someone@example.test',
                                       '-n', 'file', '-s', str(data) + '.sig'], stdin=stdin, capture_output=True)
        assert verified.returncode == 0, verified.stderr
        (tmp_path / 'data.txt.sig').unlink()


def cli_request(broker):
    def call(payload, **_):
        return broker.dispatch(payload)
    return call


def run_ssh_cli(broker, argv, capsys):
    args = cli.parser().parse_args(['ssh', *argv])
    code = ssh_cli.run(args, cli_request(broker))
    return code, capsys.readouterr()


@unix_only
def test_env_prints_the_agent_endpoint(agent, broker, capsys):
    code, out = run_ssh_cli(broker, ['env'], capsys)
    assert code == 0 and out.out.strip() == f'SSH_AUTH_SOCK={agent}; export SSH_AUTH_SOCK;'
    code, out = run_ssh_cli(broker, ['env', '--shell', 'powershell'], capsys)
    assert out.out.strip() == f"$env:SSH_AUTH_SOCK = '{agent}'"


def test_env_explains_a_broker_without_agent(broker, capsys):
    code, out = run_ssh_cli(broker, ['env'], capsys)
    assert code == 1 and '--ssh-agent' in out.err


@needs_openssh
@pytest.mark.skipif(shutil.which('git') is None, reason='git is not installed')
def test_git_setup_signs_and_verifies_commits(agent, broker, keys, tmp_path, monkeypatch, capsys):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(home / '.config'))
    monkeypatch.setenv('LOCALAPPDATA', str(home / '.config'))  # Windows: the private akdbx folder.
    monkeypatch.delenv('SSH_AUTH_SOCK', raising=False)
    monkeypatch.setenv('GIT_CONFIG_NOSYSTEM', '1')
    repo = tmp_path / 'repo'
    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    subprocess.run(['git', '-C', str(repo), 'config', 'user.email', 'dev@example.test'], check=True)
    subprocess.run(['git', '-C', str(repo), 'config', 'user.name', 'Synthetic Dev'], check=True)
    fingerprint = ssh_keys.fingerprint(ssh_keys.public_blob(keys['ed']))
    code, out = run_ssh_cli(broker, ['git-setup', '--key', fingerprint, '--repo', str(repo)], capsys)
    assert code == 0, out
    result = json.loads(out.out)
    assert result['ok'] is True and result['scope'] == 'repository' and result['fingerprint'] == fingerprint
    program = ssh_cli.program_path(home / '.config' / 'akdbx', str(agent))
    assert Path(result['program']) == program
    assert program.is_file() and (os.name == 'nt' or stat.S_IMODE(program.stat().st_mode) == 0o700)
    signers = home / '.config' / 'akdbx' / 'allowed_signers'
    assert signers.read_text(encoding='utf-8') == f'dev@example.test namespaces="git" {public(keys["ed"])}\n'
    (repo / 'f.txt').write_text('synthetic\n')
    subprocess.run(['git', '-C', str(repo), 'add', 'f.txt'], check=True)
    subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-m', 'signed'], check=True, capture_output=True,
                   stdin=subprocess.DEVNULL, timeout=120)
    verified = subprocess.run(['git', '-C', str(repo), 'verify-commit', 'HEAD'], capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=120)
    assert verified.returncode == 0, verified.stderr
    assert 'Good "git" signature for dev@example.test' in verified.stderr
    # A second run keeps one allowed-signers line.
    assert run_ssh_cli(broker, ['git-setup', '--key', 'Ed25519 encrypted', '--repo', str(repo)], capsys)[0] == 0
    assert len(signers.read_text(encoding='utf-8').splitlines()) == 1
    # Locked: the commit fails with the akdbx hint, and nothing is signed.
    broker.lock()
    (repo / 'f.txt').write_text('changed\n')
    failed = subprocess.run(['git', '-C', str(repo), 'commit', '-q', '-am', 'locked'], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=120)
    assert failed.returncode != 0 and "akdbx status" in failed.stderr


def test_git_setup_refuses_keys_the_agent_does_not_offer(agent, broker, keys, capsys, tmp_path):
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'Agent off', '--repo', str(tmp_path)], capsys)
    assert code == 1 and 'agent use is off' in json.loads(out.out)['error']
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'SHA256:none', '--repo', str(tmp_path)], capsys)
    assert json.loads(out.out)['error'] == 'no key has that fingerprint or title'


def test_git_setup_keeps_a_foreign_program(agent, broker, keys, capsys, tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'c'))
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'c'))
    subprocess.run(['git', 'init', '-q', str(tmp_path / 'repo')], check=True)
    foreign = ssh_cli.program_path(ssh_cli.private_dir(), str(agent))
    assert foreign.parent == tmp_path / 'c' / 'akdbx'
    foreign.parent.mkdir(parents=True)
    foreign.write_text('#!/bin/sh\necho mine\n')
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'RSA plain', '--repo', str(tmp_path / 'repo')], capsys)
    assert code == 1 and 'was not written by akdbx' in json.loads(out.out)['error']
    assert foreign.read_text() == '#!/bin/sh\necho mine\n'


def test_each_agent_endpoint_gets_its_own_signing_program(tmp_path):
    one, two = ssh_cli.program_path(tmp_path, '/run/a/akdbx-ssh.sock'), ssh_cli.program_path(tmp_path, '/run/b/akdbx-ssh.sock')
    assert one != two and one.parent == two.parent == tmp_path
    assert one == ssh_cli.program_path(tmp_path, '/run/a/akdbx-ssh.sock')


def test_select_takes_one_key_held_by_two_entries():
    key = {'fingerprint': 'SHA256:same', 'title': 'a', 'agent': True, 'public_key': 'ssh-ed25519 AAAA'}
    copy = {**key, 'title': 'b', 'agent': False, 'reason': 'agent use is off in the KeeAgent settings'}
    assert ssh_cli._select([copy, key], 'SHA256:same') == (key, None)


@pytest.mark.skipif(shutil.which('git') is None, reason='git is not installed')
def test_git_setup_turns_signing_off_and_keeps_the_users_signers_file(agent, broker, keys, tmp_path, monkeypatch,
                                                                     capsys):
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path / 'c'))
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'c'))
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', str(tmp_path / 'gitconfig'))
    monkeypatch.setenv('GIT_CONFIG_NOSYSTEM', '1')
    repo = tmp_path / 'repo'
    subprocess.run(['git', 'init', '-q', str(repo)], check=True)
    team = tmp_path / 'team_signers'
    team.write_text('mate@example.test ssh-ed25519 AAAAsynthetic')  # No final newline.
    subprocess.run(['git', 'config', '--global', 'gpg.ssh.allowedSignersFile', str(team)], check=True)
    subprocess.run(['git', 'config', '--global', 'commit.gpgsign', 'true'], check=True)

    def config(name):
        return subprocess.run(['git', '-C', str(repo), 'config', '--get', name], capture_output=True,
                              text=True).stdout.strip()

    argv = ['git-setup', '--key', 'RSA plain', '--repo', str(repo), '--email', 'dev@example.test']
    code, out = run_ssh_cli(broker, [*argv, '--no-sign-commits'], capsys)
    assert code == 0
    assert config('commit.gpgsign') == 'false'  # The inherited global "true" no longer applies here.
    # The user's own signers file and setting stay as they are; the output names the line to add.
    result = json.loads(out.out)
    line = f'dev@example.test namespaces="git" {public(keys["rsa"])}'
    assert result['allowed_signers'] is None and result['allowed_signers_kept'] == str(team)
    assert result['note'].endswith(line) and 'gpg.ssh.allowedSignersFile' not in result['set']
    assert config('gpg.ssh.allowedSignersFile') == str(team)
    assert team.read_text() == 'mate@example.test ssh-ed25519 AAAAsynthetic'
    assert not (tmp_path / 'c' / 'akdbx' / 'allowed_signers').exists()
    assert run_ssh_cli(broker, argv, capsys)[0] == 0
    assert config('commit.gpgsign') == 'true'
    # Global setup reads only the global setting, never a repository's own.
    subprocess.run(['git', '-C', str(repo), 'config', '--local', 'gpg.ssh.allowedSignersFile', 'local_signers'],
                   check=True)
    subprocess.run(['git', 'config', '--global', '--unset', 'gpg.ssh.allowedSignersFile'], check=True)
    monkeypatch.chdir(repo)
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'RSA plain', '--global', '--email', 'dev@example.test'],
                            capsys)
    assert code == 0 and 'allowed_signers_kept' not in json.loads(out.out)
    own = tmp_path / 'c' / 'akdbx' / 'allowed_signers'
    assert own.read_text(encoding='utf-8') == line + '\n'
    assert subprocess.run(['git', 'config', '--global', '--get', 'gpg.ssh.allowedSignersFile'], capture_output=True,
                          text=True).stdout.strip() == (own.as_posix() if os.name == 'nt' else str(own))
    # A setting from a file that the global config includes is the user's too.
    shared = tmp_path / 'shared.gitconfig'
    shared.write_text(f'[gpg "ssh"]\n\tallowedSignersFile = {team.as_posix()}\n')
    subprocess.run(['git', 'config', '--global', '--unset', 'gpg.ssh.allowedSignersFile'], check=True)
    subprocess.run(['git', 'config', '--global', 'include.path', str(shared)], check=True)
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'RSA plain', '--global', '--email', 'dev@example.test'],
                            capsys)
    assert code == 0 and json.loads(out.out)['allowed_signers_kept'] == team.as_posix()
    assert subprocess.run(['git', 'config', '--global', '--get', 'gpg.ssh.allowedSignersFile'],
                          capture_output=True).returncode == 1
    # So is one in Git's XDG config file, which Git reads besides the global file.
    subprocess.run(['git', 'config', '--global', '--unset', 'include.path'], check=True)
    xdg = tmp_path / 'xdg'
    (xdg / 'git').mkdir(parents=True)
    (xdg / 'git' / 'config').write_text(f'[gpg "ssh"]\n\tallowedSignersFile = {team.as_posix()}\n')
    monkeypatch.delenv('GIT_CONFIG_GLOBAL')
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_CONFIG_HOME', str(xdg))
    (tmp_path / 'home').mkdir()
    (tmp_path / 'home' / '.gitconfig').write_text('[user]\n\tname = Synthetic Dev\n')
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'RSA plain', '--global', '--email', 'dev@example.test'],
                            capsys)
    assert code == 0 and json.loads(out.out)['allowed_signers_kept'] == team.as_posix()
    assert 'allowedSignersFile' not in (tmp_path / 'home' / '.gitconfig').read_text()
    # A conditional include can set a file only in some folders, which a global setup cannot see: set none.
    (xdg / 'git' / 'config').write_text(f'[includeIf "gitdir:{(tmp_path / "work").as_posix()}/"]\n'
                                        f'\tpath = {shared.as_posix()}\n')
    code, out = run_ssh_cli(broker, ['git-setup', '--key', 'RSA plain', '--global', '--email', 'dev@example.test'],
                            capsys)
    result = json.loads(out.out)
    assert code == 0 and result['allowed_signers'] is None and result['allowed_signers_kept'] is None
    assert 'includeIf' in result['note'] and result['note'].endswith(line)
    assert 'allowedSignersFile' not in (tmp_path / 'home' / '.gitconfig').read_text()
