#!/usr/bin/env python3
"""
BridgeWindows Background Daemon
Maintains persistent reverse TCP connection with PC2 agent on port 9876,
and provides a fast local REST API on 127.0.0.1:9877 for CLI queries and subagents.
"""

import sys
import os
import json
import hmac
import time
import threading
from http.server import BaseHTTPRequestHandler

# Import BridgeWindows engine and cluster primitives
import bridge_mcp
import bridge_cluster
import lan_discovery

HOST = "0.0.0.0"
AGENT_PORT = 9876
TOKEN = os.environ.get("OPENBRIDGE_PSK")
DAEMON_PORT = 9877
BRIDGE_VERSION = "4.0.0"
MAX_TOOL_BODY = 1024 * 1024  # 1 MB cap on /tool requests (memory-DoS guard)


def _active_token():
    return TOKEN or bridge_mcp.bridge.token or os.environ.get("OPENBRIDGE_PSK")


class DaemonHandler(BaseHTTPRequestHandler):
    # Enable HTTP/1.1 persistent connections (Keep-Alive)
    protocol_version = "HTTP/1.1"
    timeout = 60  # Close idle persistent sockets after 60s of inactivity

    def log_message(self, format, *args):
        # Suppress noisy HTTP access logs
        pass

    def _send_json(self, status_code: int, data: dict):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _check_ipc_auth(self) -> bool:
        tok = _active_token()
        if not tok:
            self._send_json(401, {"error": {"code": -32010, "message": "Daemon PSK not configured"}})
            return False
        expected = bridge_cluster.derive_ipc_auth(tok)
        provided = self.headers.get("X-Bridge-IPC-Auth", "")
        if not provided or not hmac.compare_digest(provided, expected):
            self._send_json(401, {
                "error": {
                    "code": -32010,
                    "message": "Unauthorized IPC request (missing or mismatched X-Bridge-IPC-Auth)",
                }
            })
            return False
        return True

    def _read_json_body(self, max_bytes: int):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_json(400, {"error": {"code": -32600, "message": "Bad Content-Length"}})
            return None
        if content_length < 0 or content_length > max_bytes:
            self._send_json(413, {"error": {"code": -32600, "message": f"Body over {max_bytes} bytes"}})
            return None
        raw = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            self._send_json(400, {"error": {"code": -32700, "message": "Invalid JSON"}})
            return None
        if not isinstance(payload, dict):
            self._send_json(400, {"error": {"code": -32600, "message": "Payload must be a JSON object"}})
            return None
        return payload

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {
                "status": "ok",
                "connected": bridge_mcp.bridge.is_connected,
                "agents": bridge_mcp.bridge.list_agents(),
                "version": BRIDGE_VERSION
            })
        elif self.path == "/status":
            res = bridge_mcp.handle_tool_call("remote_status", {})
            self._send_json(200, {"result": res, "connected": bridge_mcp.bridge.is_connected})
        elif self.path == "/ipc/health":
            if not self._check_ipc_auth():
                return
            tok = _active_token()
            agents = bridge_mcp.bridge.list_agents()
            self._send_json(200, {
                "status": "ok",
                "pid": os.getpid(),
                "role": "daemon",
                "version": BRIDGE_VERSION,
                "agent_port": bridge_mcp.bridge.port,
                "connected": bridge_mcp.bridge.is_connected,
                "agents_count": len(agents),
                "psk_fingerprint": bridge_cluster.psk_fingerprint(tok) if tok else None,
            })
        elif self.path == "/ipc/agents":
            if not self._check_ipc_auth():
                return
            self._send_json(200, {
                "connected": bridge_mcp.bridge.is_connected,
                "agents": bridge_mcp.bridge.list_agents(),
            })
        else:
            self._send_json(404, {"error": "Not Found"})

    def do_POST(self):
        if self.path == "/tool":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self._send_json(400, {"success": False, "error": "Bad Content-Length"})
                return
            if content_length < 0 or content_length > MAX_TOOL_BODY:
                self._send_json(413, {"success": False, "error": f"Body over {MAX_TOOL_BODY} bytes"})
                return
            post_data = self.rfile.read(content_length).decode("utf-8") if content_length > 0 else "{}"
            try:
                payload = json.loads(post_data)
                if not isinstance(payload, dict):
                    raise ValueError("tool payload must be an object")
                tool_name = payload.get("tool", "")
                tool_args = payload.get("args", {})
                if not isinstance(tool_args, dict):
                    raise ValueError("tool args must be an object")
                agent_id = payload.get("agent")
                res = bridge_mcp.handle_tool_call(tool_name, tool_args, agent_id=agent_id)
                self._send_json(200, {"success": True, "result": res})
            except Exception as e:
                self._send_json(500, {"success": False, "error": str(e)})
        elif self.path == "/ipc/rpc":
            if not self._check_ipc_auth():
                return
            payload = self._read_json_body(bridge_cluster.MAX_IPC_BODY)
            if payload is None:
                return
            method = payload.get("method")
            if not isinstance(method, str) or not method:
                self._send_json(400, {"error": {"code": -32602, "message": "Missing RPC method"}})
                return
            res = bridge_mcp.bridge.send_rpc(
                method,
                params=payload.get("params"),
                timeout=float(payload.get("timeout", 60.0)),
                agent_id=payload.get("agent_id"),
            )
            self._send_json(200, res)
        elif self.path == "/ipc/drain":
            if not self._check_ipc_auth():
                return
            payload = self._read_json_body(MAX_TOOL_BODY)
            if payload is None:
                return
            notes = bridge_mcp.bridge.drain_notifications(payload.get("agent_id", ""))
            self._send_json(200, {"notifications": notes})
        elif self.path == "/ipc/remove_agent":
            if not self._check_ipc_auth():
                return
            payload = self._read_json_body(MAX_TOOL_BODY)
            if payload is None:
                return
            removed = bool(bridge_mcp.bridge.remove_agent(payload.get("agent_id", "")))
            self._send_json(200, {"removed": removed})
        elif self.path == "/ipc/tool":
            if not self._check_ipc_auth():
                return
            payload = self._read_json_body(bridge_cluster.MAX_IPC_BODY)
            if payload is None:
                return
            tool_name = payload.get("tool", "")
            tool_args = payload.get("args", {})
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                self._send_json(400, {"error": {"code": -32602, "message": "Invalid tool payload"}})
                return
            try:
                res = bridge_mcp.handle_tool_call(tool_name, tool_args, agent_id=payload.get("agent_id"))
                self._send_json(200, {"result": res})
            except Exception as e:
                self._send_json(500, {"error": {"code": -32000, "message": str(e)}})
        else:
            self._send_json(404, {"error": "Not Found"})


def main():
    if not TOKEN:
        print("OPENBRIDGE_PSK is not set. Refusing to listen unauthenticated.", file=sys.stderr)
        sys.exit(2)

    master_lock = bridge_cluster.SingleMasterLock(AGENT_PORT)
    if not master_lock.acquire(timeout_ms=0):
        print(f"Another BridgeWindows master already holds lock for port {AGENT_PORT}.", file=sys.stderr)
        sys.exit(1)

    registry = bridge_cluster.InstanceRegistry(port=AGENT_PORT)
    stop_event = threading.Event()
    server = None
    discovery = None
    try:
        print(f"Starting BridgeWindows Agent listener on {HOST}:{AGENT_PORT}...")
        bridge_mcp.bridge.host = HOST
        bridge_mcp.bridge.port = AGENT_PORT
        bridge_mcp.bridge.token = TOKEN
        bridge_mcp.bridge.require_sealed = os.environ.get('OPENBRIDGE_REQUIRE_SEALED') == '1'
        bridge_mcp.bridge.start_server()

        if os.environ.get("OPENBRIDGE_DISABLE_LAN_DISCOVERY") != "1":
            try:
                server_id = lan_discovery.default_server_id(AGENT_PORT)
                discovery = lan_discovery.LanDiscoveryResponder(
                    agent_port=AGENT_PORT,
                    server_id=server_id,
                    version=BRIDGE_VERSION,
                )
                discovery.start()
                print(
                    f"LAN discovery UDP responder listening on 0.0.0.0:{lan_discovery.DISCOVERY_PORT} "
                    f"(sid={server_id}, agent_port={AGENT_PORT})"
                )
            except OSError as e:
                discovery = None
                print(
                    f"Warning: LAN discovery UDP responder unavailable on port {lan_discovery.DISCOVERY_PORT}: {e}",
                    file=sys.stderr,
                )

        server = bridge_cluster.ExclusiveThreadingHTTPServer(("127.0.0.1", DAEMON_PORT), DaemonHandler)
        server.daemon_threads = True

        psk_fp = bridge_cluster.psk_fingerprint(TOKEN)
        registry.register(
            pid=os.getpid(),
            role="daemon",
            version=BRIDGE_VERSION,
            ipc_port=DAEMON_PORT,
            token=TOKEN,
            exempt_parent_watchdog=True,
        )
        bridge_mcp.set_cluster_context(
            role="daemon",
            version=BRIDGE_VERSION,
            registry=registry,
            master_lock=master_lock,
            psk_fingerprint=psk_fp,
        )

        def _daemon_heartbeat():
            while not stop_event.wait(5.0):
                try:
                    registry.heartbeat(
                        pid=os.getpid(),
                        role="daemon",
                        ipc_port=DAEMON_PORT,
                        agents=[a["agent_id"] for a in bridge_mcp.bridge.list_agents()],
                        version=BRIDGE_VERSION,
                    )
                except Exception:
                    pass

        threading.Thread(target=_daemon_heartbeat, daemon=True).start()

        print(f"BridgeDaemon HTTP/1.1 API listening on http://127.0.0.1:{DAEMON_PORT}")
        print("Keep-Alive connection pooling enabled. Exclusive bind & IPC routes ready.")
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        if discovery is not None:
            discovery.stop()
        bridge_mcp.bridge.stop_server()
        if server is not None:
            server.server_close()
        try:
            registry.unregister(os.getpid())
        except Exception:
            pass
        master_lock.release()


if __name__ == "__main__":
    main()
