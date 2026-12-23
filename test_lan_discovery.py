from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import threading
import unittest

import lan_discovery


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _MockAgentAuthServer:
    """Minimal TCP server simulating PSK handshake verification for P0 §10 test."""

    def __init__(self, psk: str) -> None:
        self.psk = psk
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(5)
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                challenge = b"chal-0123456789"
                conn.sendall(challenge + b"\n")
                try:
                    received = conn.recv(256).strip().decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
                expected = hmac.new(
                    self.psk.encode("utf-8"), challenge, hashlib.sha256
                ).hexdigest()
                if hmac.compare_digest(received, expected):
                    conn.sendall(b"OK\n")
                else:
                    conn.sendall(b"ERR\n")


class TestLanDiscovery(unittest.TestCase):
    def _send_udp(
        self, port: int, payload: bytes, timeout: float = 0.35
    ) -> bytes | None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            client.sendto(payload, ("127.0.0.1", port))
            try:
                data, _ = client.recvfrom(2048)
                return data
            except socket.timeout:
                return None

    def test_udp_roundtrip_no_secrets(self) -> None:
        agent_port = _free_tcp_port()
        responder = lan_discovery.LanDiscoveryResponder(
            agent_port=agent_port,
            server_id="srv-alpha-01",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        responder.start()
        self.addCleanup(responder.stop)
        assert responder.bound_port is not None

        probe = json.dumps(
            {"t": "ob_disc", "v": 1, "n": "a1b2c3d4"}
        ).encode("utf-8")
        raw = self._send_udp(responder.bound_port, probe)
        self.assertIsNotNone(raw)
        assert raw is not None
        reply = json.loads(raw.decode("utf-8"))

        self.assertEqual(
            reply,
            {
                "t": "ob_here",
                "v": 1,
                "n": "a1b2c3d4",
                "port": agent_port,
                "sid": "srv-alpha-01",
                "ver": "4.0.0",
            },
        )
        lowered = raw.decode("utf-8").lower()
        for forbidden in ("psk", "token", "secret", "fingerprint", "password"):
            self.assertNotIn(forbidden, lowered)

    def test_sid_filtering(self) -> None:
        responder = lan_discovery.LanDiscoveryResponder(
            agent_port=_free_tcp_port(),
            server_id="bridge-main",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        now = [100.0]
        responder._clock = lambda: now[0]

        diff_sid = json.dumps(
            {"t": "ob_disc", "v": 1, "n": "11aa", "sid": "other-server"}
        ).encode("utf-8")
        self.assertIsNone(responder._handle_packet(diff_sid, ("10.0.0.2", 50000)))

        empty_sid = json.dumps(
            {"t": "ob_disc", "v": 1, "n": "22bb", "sid": ""}
        ).encode("utf-8")
        res_empty = responder._handle_packet(empty_sid, ("10.0.0.2", 50000))
        self.assertIsNotNone(res_empty)
        assert res_empty is not None
        self.assertEqual(json.loads(res_empty.decode("utf-8"))["n"], "22bb")

        now[0] += lan_discovery.RATE_PER_IP_SEC + 0.1
        exact_sid = json.dumps(
            {"t": "ob_disc", "v": 1, "n": "33cc", "sid": "bridge-main"}
        ).encode("utf-8")
        res_exact = responder._handle_packet(exact_sid, ("10.0.0.2", 50000))
        self.assertIsNotNone(res_exact)
        assert res_exact is not None
        self.assertEqual(json.loads(res_exact.decode("utf-8"))["sid"], "bridge-main")

    def test_robustness_invalid_packets(self) -> None:
        responder = lan_discovery.LanDiscoveryResponder(
            agent_port=_free_tcp_port(),
            server_id="srv-robust",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        addr = ("10.0.0.5", 41000)

        oversized = (
            '{"t":"ob_disc","v":1,"n":"abcd","pad":"'
            + ("x" * lan_discovery.MAX_PACKET_BYTES)
            + '"}'
        ).encode("utf-8")
        self.assertGreater(len(oversized), lan_discovery.MAX_PACKET_BYTES)

        bad_payloads = [
            b"",
            b"x" * (lan_discovery.MAX_PACKET_BYTES + 1),
            oversized,
            b"\xff\xfe\xfd",
            b"{not-json",
            b'["ob_disc", 1, "abcd"]',
            b'"just a string"',
            json.dumps({"t": "wrong", "v": 1, "n": "abcd"}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 2, "n": "abcd"}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": True, "n": "abcd"}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": "1", "n": "abcd"}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 1, "n": ""}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 1, "n": "0" * 17}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 1, "n": "zzzz"}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 1, "n": 1234}).encode("utf-8"),
            json.dumps({"t": "ob_disc", "v": 1, "n": "abcd", "sid": 99}).encode(
                "utf-8"
            ),
        ]
        for raw in bad_payloads:
            self.assertIsNone(responder._handle_packet(raw, addr), f"Failed on {raw!r}")

    def test_rate_limit_per_ip_and_global_and_lru(self) -> None:
        responder = lan_discovery.LanDiscoveryResponder(
            agent_port=_free_tcp_port(),
            server_id="srv-rl",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        now = [10.0]
        responder._clock = lambda: now[0]
        probe = json.dumps({"t": "ob_disc", "v": 1, "n": "deadbeef"}).encode("utf-8")

        self.assertIsNotNone(responder._handle_packet(probe, ("192.168.1.10", 1111)))
        self.assertIsNone(responder._handle_packet(probe, ("192.168.1.10", 1112)))

        udp_resp = lan_discovery.LanDiscoveryResponder(
            agent_port=_free_tcp_port(),
            server_id="srv-rl-udp",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        udp_resp.start()
        self.addCleanup(udp_resp.stop)
        assert udp_resp.bound_port is not None
        self.assertIsNotNone(self._send_udp(udp_resp.bound_port, probe))
        self.assertIsNone(self._send_udp(udp_resp.bound_port, probe, timeout=0.2))

        for idx in range(1, lan_discovery.GLOBAL_MAX_PER_SEC):
            ip = f"192.168.1.{20 + idx}"
            self.assertIsNotNone(responder._handle_packet(probe, (ip, 1234)))
        self.assertIsNone(responder._handle_packet(probe, ("192.168.2.1", 1234)))

        now[0] += 1.1
        self.assertIsNone(responder._handle_packet(probe, ("192.168.1.10", 1111)))
        self.assertIsNotNone(responder._handle_packet(probe, ("192.168.2.1", 1234)))

        for idx in range(lan_discovery.MAX_TRACKED_IPS + 20):
            now[0] += 0.2
            responder._handle_packet(probe, (f"10.1.{idx // 250}.{idx % 250}", 5555))
        self.assertLessEqual(
            len(responder._ip_last_reply), lan_discovery.MAX_TRACKED_IPS
        )

    def test_default_server_id_env_and_fallback(self) -> None:
        old = os.environ.get("OPENBRIDGE_SERVER_ID")
        try:
            os.environ["OPENBRIDGE_SERVER_ID"] = "my_server-01!@#$%^&*()" + ("a" * 40)
            sid = lan_discovery.default_server_id(12345)
            self.assertEqual(len(sid), 32)
            self.assertTrue(sid.startswith("my_server-01"))
            self.assertTrue(all(c.isalnum() or c in "-_" for c in sid))

            os.environ.pop("OPENBRIDGE_SERVER_ID", None)
            fallback = lan_discovery.default_server_id(12345)
            self.assertEqual(len(fallback), 12)
            self.assertTrue(all(c in "0123456789abcdef" for c in fallback))
        finally:
            if old is None:
                os.environ.pop("OPENBRIDGE_SERVER_ID", None)
            else:
                os.environ["OPENBRIDGE_SERVER_ID"] = old

    def test_p0_s10_spoofed_vs_legitimate_nvs_persistence(self) -> None:
        client_psk = "super-secret-legit-psk"
        spoofed_tcp = _MockAgentAuthServer(psk="attacker-wrong-psk")
        legit_tcp = _MockAgentAuthServer(psk=client_psk)
        spoofed_tcp.start()
        legit_tcp.start()
        self.addCleanup(spoofed_tcp.stop)
        self.addCleanup(legit_tcp.stop)

        spoofed_udp = lan_discovery.LanDiscoveryResponder(
            agent_port=spoofed_tcp.port,
            server_id="srv-shared-id",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        legit_udp = lan_discovery.LanDiscoveryResponder(
            agent_port=legit_tcp.port,
            server_id="srv-shared-id",
            version="4.0.0",
            bind_host="127.0.0.1",
            discovery_port=0,
        )
        spoofed_udp.start()
        legit_udp.start()
        self.addCleanup(spoofed_udp.stop)
        self.addCleanup(legit_udp.stop)
        assert spoofed_udp.bound_port is not None
        assert legit_udp.bound_port is not None

        stale_port = _free_tcp_port()
        nvs = {"ip": "127.0.0.1", "port": stale_port}

        nonce = "c0ffee42"
        probe = json.dumps(
            {"t": "ob_disc", "v": 1, "n": nonce, "sid": "srv-shared-id"}
        ).encode("utf-8")
        candidates: list[tuple[str, int]] = []
        for disc_port in (spoofed_udp.bound_port, legit_udp.bound_port):
            raw = self._send_udp(disc_port, probe)
            self.assertIsNotNone(raw)
            assert raw is not None
            msg = json.loads(raw.decode("utf-8"))
            self.assertEqual(msg["t"], "ob_here")
            self.assertEqual(msg["n"], nonce)
            candidates.append(("127.0.0.1", int(msg["port"])))

        self.assertEqual(len(candidates), 2)
        self.assertEqual(candidates[0][1], spoofed_tcp.port)
        self.assertEqual(candidates[1][1], legit_tcp.port)

        def try_psk_auth(ip: str, port: int, psk: str) -> bool:
            with socket.create_connection((ip, port), timeout=1.0) as conn:
                challenge = conn.recv(128).strip()
                proof = hmac.new(
                    psk.encode("utf-8"), challenge, hashlib.sha256
                ).hexdigest()
                conn.sendall((proof + "\n").encode("utf-8"))
                return conn.recv(64).strip() == b"OK"

        failed = 0
        authenticated = False
        for ip, port in candidates:
            if try_psk_auth(ip, port, client_psk):
                nvs["ip"] = ip
                nvs["port"] = port
                authenticated = True
                break
            failed += 1
            self.assertEqual(nvs, {"ip": "127.0.0.1", "port": stale_port})

        self.assertEqual(failed, 1)
        self.assertTrue(authenticated)
        self.assertEqual(nvs, {"ip": "127.0.0.1", "port": legit_tcp.port})


if __name__ == "__main__":
    unittest.main()
