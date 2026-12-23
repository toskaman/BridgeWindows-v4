from __future__ import annotations

import collections
import hashlib
import json
import os
import socket
import threading
import time

DISCOVERY_PORT = 9878
MAX_PACKET_BYTES = 512
RATE_PER_IP_SEC = 2.0
GLOBAL_MAX_PER_SEC = 10
MAX_TRACKED_IPS = 64

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def default_server_id(agent_port: int) -> str:
    """Return sanitized OPENBRIDGE_SERVER_ID or deterministic hostname:port hash."""
    raw = os.environ.get("OPENBRIDGE_SERVER_ID", "")
    if raw:
        cleaned = "".join(
            ch for ch in raw if ch.isascii() and (ch.isalnum() or ch in "-_")
        )[:32]
        if cleaned:
            return cleaned
    seed = f"{socket.gethostname()}:{int(agent_port)}".encode("utf-8")
    return hashlib.sha256(seed).hexdigest()[:12]


class LanDiscoveryResponder:
    """Secret-free UDP LAN rediscovery responder for BridgeWindows-v4."""

    def __init__(
        self,
        agent_port: int,
        server_id: str,
        version: str,
        bind_host: str = "0.0.0.0",
        discovery_port: int = DISCOVERY_PORT,
    ) -> None:
        self.agent_port = int(agent_port)
        self.server_id = str(server_id)
        self.version = str(version)
        self.bind_host = str(bind_host)
        self.discovery_port = int(discovery_port)
        self.bound_port: int | None = None

        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._ip_last_reply: collections.OrderedDict[str, float] = (
            collections.OrderedDict()
        )
        self._global_timestamps: collections.deque[float] = collections.deque()
        self._clock = time.monotonic

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(0.5)
            sock.bind((self.bind_host, self.discovery_port))
            self.bound_port = sock.getsockname()[1]
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self._thread = threading.Thread(
            target=self._serve_loop,
            name="lan-discovery-responder",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        self._thread = None
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=2.0)
        self.bound_port = None

    def _serve_loop(self) -> None:
        recv_size = MAX_PACKET_BYTES + 64
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(recv_size)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set() or self._sock is None:
                    break
                continue
            reply = self._handle_packet(data, addr)
            if reply is not None:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    if self._stop_event.is_set() or self._sock is None:
                        break

    def _handle_packet(self, data: bytes, addr: tuple[str, int]) -> bytes | None:
        if not isinstance(data, (bytes, bytearray)) or not data:
            return None
        if len(data) > MAX_PACKET_BYTES:
            return None
        try:
            text = data.decode("utf-8")
            payload = json.loads(text)
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None

        if payload.get("t") != "ob_disc":
            return None
        version = payload.get("v")
        if type(version) is not int or version != 1:
            return None

        nonce = payload.get("n")
        if (
            not isinstance(nonce, str)
            or not (1 <= len(nonce) <= 16)
            or not all(ch in _HEX_CHARS for ch in nonce)
        ):
            return None

        req_sid = payload.get("sid")
        if req_sid is not None and req_sid != "":
            if not isinstance(req_sid, str) or req_sid != self.server_id:
                return None

        ip = addr[0] if addr else ""
        with self._lock:
            now = self._clock()
            last = self._ip_last_reply.get(ip)
            if last is not None and (now - last) < RATE_PER_IP_SEC:
                return None

            while (
                self._global_timestamps
                and (now - self._global_timestamps[0]) >= 1.0
            ):
                self._global_timestamps.popleft()
            if len(self._global_timestamps) >= GLOBAL_MAX_PER_SEC:
                return None

            self._ip_last_reply[ip] = now
            self._ip_last_reply.move_to_end(ip)
            while len(self._ip_last_reply) > MAX_TRACKED_IPS:
                self._ip_last_reply.popitem(last=False)
            self._global_timestamps.append(now)

        response = {
            "t": "ob_here",
            "v": 1,
            "n": nonce,
            "port": self.agent_port,
            "sid": self.server_id,
            "ver": self.version,
        }
        return json.dumps(
            response, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
