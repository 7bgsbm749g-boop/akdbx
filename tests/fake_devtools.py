"""A fake Chrome DevTools server for the CDP handoff tests (Linux).

One loopback listener does the WebSocket handshake and answers JSON CDP calls
for one page with one password field: enough for `list-password-frames` and
for a password pin and its fill. It counts its connections and keeps the bytes
that each connection sent before the handshake.
"""
import base64
import hashlib
import json
import socket
import struct
import threading

import akdbx.browser_password as browser_password
from akdbx import card_hit_test
from akdbx.field_rules import DIAGNOSE

TOP = 'https://example.com/login'
PAGE, FRAME = 'page-one', 'frame-one'
PATH = '/devtools/browser/synthetic-handoff'
GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


class Page:
    """The answers of one Chrome tab; `delivered` keeps the values that a fill wrote."""

    def __init__(self):
        self.delivered = []

    def __call__(self, method, params, session):
        if method == 'Target.getTargets':
            return {'targetInfos': [{'type': 'page', 'url': TOP, 'targetId': PAGE}]}
        if method == 'Target.getTargetInfo':
            if params.get('targetId') != PAGE:
                return None
            return {'targetInfo': {'type': 'page', 'url': TOP, 'targetId': PAGE}}
        if method == 'Target.attachToTarget':
            return {'sessionId': 'session-one'}
        if method == 'Page.getFrameTree':
            return {'frameTree': {'frame': {'id': FRAME, 'url': TOP, 'securityOrigin': 'https://example.com',
                                            'secureContextType': 'Secure'}}}
        if method == 'Page.createIsolatedWorld':
            return {'executionContextId': 1}
        if method == 'Runtime.evaluate':
            if params.get('returnByValue'):
                return {'result': {'type': 'object', 'value': {'password': 1, 'text': 1}}}
            return {'result': {'type': 'object', 'objectId': 'object-one'}}
        if method == 'Runtime.callFunctionOn':
            source = params['functionDeclaration']
            values = [a.get('value') for a in params.get('arguments', [])]
            if 'performance.now()' in source and 'return' in source and not values:
                return {'result': {'value': 1000.0}}
            if source == browser_password.FILL:
                self.delivered.append(tuple(values[:3]))
                return {'result': {'value': True}}
        return {}


class CardPage(Page):
    """A tab with one visible field for the card transport: card, identity and code pins, and a page shape."""

    SHAPE = {'tag': 'input', 'type': 'text'}

    def __call__(self, method, params, session):
        if method == 'Runtime.evaluate' and params.get('returnByValue'):
            # page_shape: its SCRIPT reads the field, then DIAGNOSE names no reason.
            if params['expression'].startswith('(' + DIAGNOSE + ')'):
                return {'result': {'type': 'object', 'value': []}}
            return {'result': {'type': 'object', 'value': dict(self.SHAPE)}}
        if method == 'Runtime.callFunctionOn':
            source = params['functionDeclaration']
            if source == card_hit_test.ANCESTORS:
                return {'result': {'type': 'object', 'objectId': 'hosts'}}
            if 'this.node()' in source:
                return {'result': {'type': 'object', 'objectId': 'node-one'}}
            if 'this.geometry()' in source:
                return {'result': {'type': 'object', 'value': dict(x=10, y=10, rootX=10, rootY=10, width=100,
                                                                    height=100)}}
        if method == 'Runtime.getProperties':
            return {'result': [{'name': 'length', 'value': {'type': 'number', 'value': 0}}]}
        if method == 'DOM.describeNode':
            return {'node': {'backendNodeId': 2, 'shadowRoots': []}}
        if method == 'DOM.getNodeForLocation':
            return {'backendNodeId': 2, 'frameId': FRAME}
        if method in ('Runtime.releaseObject', 'Runtime.releaseObjectGroup'):
            return {}
        return super().__call__(method, params, session)


def _read(connection, size):
    data = b''
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def _frame(payload: bytes) -> bytes:
    size = len(payload)
    if size < 126:
        header = bytes([0x81, size])
    elif size < 65536:
        header = bytes([0x81, 126]) + struct.pack('!H', size)
    else:
        header = bytes([0x81, 127]) + struct.pack('!Q', size)
    return header + payload


class DevTools:
    """A loopback DevTools listener of this user. `close()` stops it."""

    def __init__(self, answer=None, host='127.0.0.1'):
        self.answer = answer or Page()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind((host, 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.accepted = 0
        self.before_handshake = []  # what each connection sent before its handshake, or all it sent
        self.methods = []
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    @property
    def page(self):
        return self.answer

    def publish(self, profile):
        """What Chrome writes under umask 077 with --remote-debugging-port=0."""
        path = profile / 'DevToolsActivePort'
        path.write_text(f'{self.port}\n{PATH}\n')
        path.chmod(0o600)

    def connect(self):
        """A connection to this listener, as the user's CLI makes it."""
        connection = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        return connection

    def close(self):
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        self._thread.join(5)

    def _accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with self._lock:
                self.accepted += 1
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        with connection:
            connection.settimeout(10)
            data = b''
            try:
                while b'\r\n\r\n' not in data and len(data) < 8192:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            self.before_handshake.append(data)
            if b'\r\n\r\n' not in data:
                return
            key = next((line.split(b':', 1)[1].strip() for line in data.split(b'\r\n')
                        if line.lower().startswith(b'sec-websocket-key:')), None)
            if key is None or not data.startswith(b'GET ' + PATH.encode() + b' '):
                return
            accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
            connection.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                               b'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + b'\r\n\r\n')
            try:
                while self._message(connection):
                    pass
            except OSError:
                pass

    def _message(self, connection):
        head = _read(connection, 2)
        if head is None:
            return False
        opcode, size = head[0] & 0x0F, head[1] & 0x7F
        if size == 126:
            size = struct.unpack('!H', _read(connection, 2))[0]
        elif size == 127:
            size = struct.unpack('!Q', _read(connection, 8))[0]
        mask = _read(connection, 4) if head[1] & 0x80 else b'\0\0\0\0'
        body = _read(connection, size)
        if body is None or opcode == 8:
            return False
        body = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
        if opcode != 1:
            return True
        call = json.loads(body)
        self.methods.append(call['method'])
        result = self.answer(call['method'], call.get('params') or {}, call.get('sessionId'))
        reply = {'id': call['id'], **({'result': result} if result is not None else {'error': {'message': 'no'}})}
        connection.sendall(_frame(json.dumps(reply).encode()))
        return True
