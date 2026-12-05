import base64
import hashlib
import hmac
import inspect
import json
import secrets
import socket
import struct
import threading
import time
import unittest

import bridge_mcp
import sealed_v5

TEST_PSK = 'test_psk_0123456789abcdef01234567'


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return b''
        buf.extend(chunk)
    return bytes(buf)


def _send_json_frame(sock: socket.socket, obj: dict):
    payload = json.dumps(obj).encode('utf-8')
    sock.sendall(struct.pack('!I', len(payload)) + payload)


def _recv_json_frame(sock: socket.socket) -> dict:
    hdr = _recv_exact(sock, 4)
    if not hdr:
        raise ConnectionError('closed during header')
    (length,) = struct.unpack('!I', hdr)
    payload = _recv_exact(sock, length)
    if not payload:
        raise ConnectionError('closed during payload')
    return json.loads(payload.decode('utf-8'))


def _send_raw_record(sock: socket.socket, record: bytes):
    sock.sendall(struct.pack('!I', len(record)) + record)


def _recv_raw_record(sock: socket.socket) -> bytes:
    hdr = _recv_exact(sock, 4)
    if not hdr:
        raise ConnectionError('closed during record header')
    (length,) = struct.unpack('!I', hdr)
    record = _recv_exact(sock, length)
    if not record:
        raise ConnectionError('closed during record payload')
    return record


def _connect_with_retry(port: int, timeout: float = 3.0) -> socket.socket:
    deadline = time.monotonic() + timeout
    last_err = None
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect(('127.0.0.1', port))
            return s
        except OSError as e:
            s.close()
            last_err = e
            time.sleep(0.02)
    raise ConnectionError(f'failed to connect to 127.0.0.1:{port}: {last_err}')


def _call_hello_a(psk32: bytes, agent_id_bytes: bytes):
    sig = inspect.signature(sealed_v5.hello_a)
    args = []
    for p in sig.parameters.values():
        if p.default is not inspect.Parameter.empty:
            continue
        name = p.name.lower()
        if 'psk' in name:
            args.append(psk32)
        elif 'agent' in name or 'id' in name:
            args.append(agent_id_bytes)
        elif 'nonce' in name:
            args.append(secrets.token_bytes(16))
    res = sealed_v5.hello_a(*args)
    a, b = res
    return (b, a) if isinstance(a, (bytes, bytearray)) else (a, b)


def _call_finish_a(psk32: bytes, agent_id_bytes: bytes, state, msg2: bytes):
    sig = inspect.signature(sealed_v5.finish_a)
    req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
    if len(req) >= 4:
        res = sealed_v5.finish_a(psk32, agent_id_bytes, state, msg2)
    elif len(req) == 3:
        res = sealed_v5.finish_a(psk32, state, msg2)
    else:
        res = sealed_v5.finish_a(state, msg2)
    a, b = res
    return (b, a) if isinstance(a, (bytes, bytearray)) else (a, b)


class _FakeAgent:
    """Loopback fake agent implementing both v5 sealed and plain v4 protocols."""

    def __init__(self, port: int, token: str, agent_id: str, offer_sealed: bool = True):
        self.port = port
        self.token = token
        self.psk = token.encode('utf-8')
        self.agent_id = agent_id
        self.offer_sealed = offer_sealed
        self.sock: socket.socket = _connect_with_retry(port)
        self.sesskey = b''
        self.sealed = None
        self.channel = None
        self._stop = threading.Event()
        self._thread = None

    def handshake_v4(self) -> dict:
        agent_nonce = secrets.token_hex(16)
        hello_params = {
            'agent_id': self.agent_id,
            'agent_nonce': agent_nonce,
            'version': '5.0-test',
            'arch': 'x86_64',
            'os': 'test',
            'pid': 1234,
        }
        if self.offer_sealed:
            hello_params['sealed'] = 'v5'
        _send_json_frame(self.sock, {'jsonrpc': '2.0', 'method': 'agent.hello', 'params': hello_params})
        msg = _recv_json_frame(self.sock)
        if 'error' in msg:
            return msg
        assert msg.get('method') == 'auth.challenge', f'unexpected frame: {msg}'
        master_nonce = msg['params']['master_nonce']
        resp_hmac = bridge_mcp._hmac_hex(self.psk, agent_nonce, master_nonce, self.agent_id)
        _send_json_frame(self.sock, {
            'jsonrpc': '2.0',
            'method': 'auth.response',
            'params': {'agent_id': self.agent_id, 'hmac': resp_hmac},
        })
        confirm = _recv_json_frame(self.sock)
        assert confirm.get('method') == 'auth.confirm', f'unexpected confirm: {confirm}'
        expect_confirm = bridge_mcp._hmac_hex(self.psk, master_nonce, agent_nonce, self.agent_id)
        assert hmac.compare_digest(confirm['params']['hmac'], expect_confirm)
        self.channel = confirm['params'].get('channel')
        self.sesskey = hashlib.sha256(self.psk + agent_nonce.encode() + master_nonce.encode()).digest()
        return confirm

    def handshake_sealed(self):
        psk32 = bridge_mcp._psk_from_token(self.token)
        agent_id_bytes = self.agent_id.encode('ascii')
        st, msg1 = _call_hello_a(psk32, agent_id_bytes)
        _send_json_frame(self.sock, {
            'jsonrpc': '2.0',
            'method': 'sealed.hello',
            'params': {'m': bytes(msg1).hex()},
        })
        ans = _recv_json_frame(self.sock)
        assert ans.get('method') == 'sealed.answer', f'unexpected answer: {ans}'
        m2_hex = ans['params']['m']
        assert len(m2_hex) == 160
        sess, msg3 = _call_finish_a(psk32, agent_id_bytes, st, bytes.fromhex(m2_hex))
        _send_json_frame(self.sock, {
            'jsonrpc': '2.0',
            'method': 'sealed.finish',
            'params': {'m': bytes(msg3).hex()},
        })
        self.sealed = sess

    def connect(self):
        confirm = self.handshake_v4()
        assert 'error' not in confirm, f'handshake error: {confirm}'
        if self.offer_sealed and self.channel == 'sealed':
            self.handshake_sealed()

    def start_serve(self):
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                if self.sealed:
                    record = _recv_raw_record(self.sock)
                    req = json.loads(self.sealed.open(record).decode('utf-8'))
                else:
                    frame = _recv_json_frame(self.sock)
                    body_b64 = frame['body_b64']
                    expect_mac = hmac.new(self.sesskey, body_b64.encode('ascii'), hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(expect_mac, frame['mac']):
                        break
                    req = json.loads(base64.b64decode(body_b64, validate=True).decode('utf-8'))
            except (socket.timeout, TimeoutError):
                continue
            except (ConnectionError, OSError, ValueError, sealed_v5.SealedError):
                break

            reply = {
                'jsonrpc': '2.0',
                'id': req.get('id'),
                'result': {'pong': True, 'agent_id': self.agent_id, 'method': req.get('method')},
            }
            try:
                if self.sealed:
                    rec = self.sealed.seal(json.dumps(reply).encode('utf-8'))
                    _send_raw_record(self.sock, rec)
                else:
                    inner = json.dumps(reply, sort_keys=True, separators=(',', ':')).encode('utf-8')
                    b64 = base64.b64encode(inner).decode('ascii')
                    env = {
                        'v': 4,
                        'body_b64': b64,
                        'mac': hmac.new(self.sesskey, b64.encode('ascii'), hashlib.sha256).hexdigest(),
                    }
                    _send_json_frame(self.sock, env)
            except OSError:
                break

    def wait_eof(self, timeout: float = 3.0) -> bool:
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(1)
            return data == b''
        except ConnectionResetError:
            return True
        except (socket.timeout, TimeoutError):
            return False

    def close(self):
        self._stop.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        if self._thread:
            self._thread.join(timeout=2.0)


def _stop_bridge(b: bridge_mcp.RemoteAgentBridge):
    b.running = False
    if b.server_sock:
        try:
            b.server_sock.close()
        except OSError:
            pass
    with b.lock:
        sessions = list(b.agents.values())
    for s in sessions:
        s.alive = False
        try:
            s.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            s.sock.close()
        except OSError:
            pass


def _wait_for_agents(b: bridge_mcp.RemoteAgentBridge, count: int, timeout: float = 3.0) -> list:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        agents = b.list_agents()
        if len(agents) == count:
            return agents
        time.sleep(0.02)
    return b.list_agents()


class TestSealedBridge(unittest.TestCase):
    def setUp(self):
        self.bridges = []
        self.agents = []

    def tearDown(self):
        for a in self.agents:
            a.close()
        for b in self.bridges:
            _stop_bridge(b)

    def _start_bridge(self, require_sealed: bool = False) -> bridge_mcp.RemoteAgentBridge:
        port = _free_port()
        b = bridge_mcp.RemoteAgentBridge(
            host='127.0.0.1',
            port=port,
            token=TEST_PSK,
            handshake_timeout=3.0,
            require_sealed=require_sealed,
        )
        self.bridges.append(b)
        b.start_server()
        return b

    def test_sealed_ping_roundtrip_and_list_agents(self):
        b = self._start_bridge(require_sealed=False)
        agent = _FakeAgent(b.port, TEST_PSK, 'sealed-agent-1', offer_sealed=True)
        self.agents.append(agent)
        agent.connect()
        self.assertEqual(agent.channel, 'sealed')
        agent.start_serve()

        agents = _wait_for_agents(b, 1)
        self.assertEqual(len(agents), 1)
        self.assertEqual(agents[0]['agent_id'], 'sealed-agent-1')
        self.assertEqual(agents[0]['channel'], 'sealed')

        resp = b.send_rpc('sys.ping', params={}, timeout=3.0)
        self.assertEqual(resp.get('result', {}).get('pong'), True)
        self.assertEqual(resp.get('result', {}).get('agent_id'), 'sealed-agent-1')

    def test_plain_v4_agent_still_works(self):
        b = self._start_bridge(require_sealed=False)
        agent = _FakeAgent(b.port, TEST_PSK, 'plain-agent-1', offer_sealed=False)
        self.agents.append(agent)
        agent.connect()
        self.assertEqual(agent.channel, 'plain')
        agent.start_serve()

        agents = _wait_for_agents(b, 1)
        self.assertEqual(len(agents), 1)
        self.assertEqual(agents[0]['agent_id'], 'plain-agent-1')
        self.assertEqual(agents[0]['channel'], 'plain')

        resp = b.send_rpc('sys.ping', params={}, timeout=3.0)
        self.assertEqual(resp.get('result', {}).get('pong'), True)
        self.assertEqual(resp.get('result', {}).get('agent_id'), 'plain-agent-1')

    def test_require_sealed_refuses_plain_agent(self):
        b = self._start_bridge(require_sealed=True)
        agent = _FakeAgent(b.port, TEST_PSK, 'plain-refused-1', offer_sealed=False)
        self.agents.append(agent)
        reply = agent.handshake_v4()
        self.assertIn('error', reply)
        self.assertIn('sealed channel required', reply['error']['message'])
        self.assertTrue(agent.wait_eof())
        self.assertEqual(b.list_agents(), [])

    def test_tampered_record_drops(self):
        b = self._start_bridge(require_sealed=False)
        agent = _FakeAgent(b.port, TEST_PSK, 'tamper-agent-1', offer_sealed=True)
        self.agents.append(agent)
        agent.connect()

        agents = _wait_for_agents(b, 1)
        self.assertEqual(len(agents), 1)

        record = bytearray(agent.sealed.seal(
            json.dumps({'jsonrpc': '2.0', 'method': 'note.test', 'params': {'ok': True}}).encode('utf-8')
        ))
        record[-1] ^= 0x01
        _send_raw_record(agent.sock, bytes(record))

        self.assertTrue(agent.wait_eof())
        self.assertEqual(_wait_for_agents(b, 0), [])

    def test_replayed_record_drops(self):
        b = self._start_bridge(require_sealed=False)
        agent = _FakeAgent(b.port, TEST_PSK, 'replay-agent-1', offer_sealed=True)
        self.agents.append(agent)
        agent.connect()

        agents = _wait_for_agents(b, 1)
        self.assertEqual(len(agents), 1)

        record = agent.sealed.seal(
            json.dumps({'jsonrpc': '2.0', 'method': 'note.test', 'params': {'seq': 1}}).encode('utf-8')
        )
        _send_raw_record(agent.sock, record)
        _send_raw_record(agent.sock, record)

        self.assertTrue(agent.wait_eof())
        self.assertEqual(_wait_for_agents(b, 0), [])

    def test_bad_sealed_hello_drops(self):
        b = self._start_bridge(require_sealed=False)
        bad_payloads = [
            '00' * 10,     # wrong length
            'AA' * 48,     # uppercase hex rejected
            'zz' * 48,     # non-hex chars
        ]
        for idx, bad_m in enumerate(bad_payloads):
            with self.subTest(bad_m=bad_m):
                agent = _FakeAgent(b.port, TEST_PSK, f'bad-hello-{idx}', offer_sealed=True)
                self.agents.append(agent)
                confirm = agent.handshake_v4()
                self.assertEqual(confirm['params'].get('channel'), 'sealed')
                _send_json_frame(agent.sock, {
                    'jsonrpc': '2.0',
                    'method': 'sealed.hello',
                    'params': {'m': bad_m},
                })
                self.assertTrue(agent.wait_eof())
                self.assertEqual(b.list_agents(), [])


if __name__ == '__main__':
    unittest.main()
