# Sealed transport design (v5): implemented in the C core, Linux and Windows agents and the bridge

STATUS (30 Oct 2026): design document. The v4 wire protocol (mutual-HMAC
challenge-response + per-frame session MAC, NO payload encryption) is what
ships. This design is the agreed follow-up; implementing it before the
4 Nov hackathon deadline was judged too risky (C agent incl. the XP legacy
build + Python bridge + migration + QEMU re-verification, with no live
hardware available to test against). Until it ships: trusted home LAN only,
long random PSK (the bridge warns on both at startup).

IMPLEMENTATION STATUS (23 Nov 2026): the Python core now exists in OpenBridge
(`src/fabric/sealed.py` + `tests/fabric/test_sealed_v5.py`, 19 tests): the
handshake and record layer exactly as designed below, with one documented
deviation — the record nonce is `dir(4) || zeros(12) || counter_be(8)` (24
bytes), because XChaCha20 needs a 24-byte nonce and the "4+8" in the design is
12. Primitives are pure-Python (stdlib-only) and were verified byte-for-byte
against libsodium, `cryptography` and PyCryptodome over 200 random vectors;
when `cryptography` is installed the bulk AEAD step uses it automatically
(same wire bytes; pure Python seals ~0.5 MiB/s, fine for control traffic).
Still missing before the design is declared done: the C agent side
(Monocypher), bridge negotiation (`--require-sealed`, dual-stack channel
reporting), rotation timers, and the whole §Test plan on live links. v4 stays
the shipping transport until then.

IMPLEMENTATION STATUS (5 Dec 2026):

- C core: `sealed_v5.c` / `sealed_v5.h` on Monocypher 4.0.2 (vendored in
  `third_party/monocypher`, CC0/BSD-2). Same wire bytes as the Python core:
  `tests/test_sealed_v5.c` replays vectors generated from OpenBridge
  `src/fabric/sealed.py` (`tests/sealed_v5_vectors.{h,json}`), plus RFC 5869,
  RFC 7748, RFC 4231 and SHA-256 checks; 39/39 on MinGW x64 and i686, and
  under ASan/UBSan on Linux. A ctypes cross-check ran 300 random handshakes
  and records in both roles against the Python core: identical bytes,
  tampered and replayed records refused.
- PSK: the v5 key is `HKDF-SHA256(ikm = the existing PSK string, salt = empty,
  info = "ob-v5-psk-v1")`, so nothing changes in how the PSK is configured.
- Negotiation (dual-stack, as in Migration below): the agent's `agent.hello`
  carries `"sealed":"v5"`; the master answers `"channel":"sealed"|"plain"` in
  `auth.confirm`; then three JSON frames (`sealed.hello`, `sealed.answer`,
  `sealed.finish`) carry msg1/msg2/msg3 in hex, and every later frame is a
  sealed record (u32 length + counter + ciphertext + tag). Raw binary chunks
  are refused on a sealed link. `--require-sealed` (or
  `OPENBRIDGE_REQUIRE_SEALED=1`) on either side refuses a plain peer.
- Linux agent (`agent_linux.c`), Windows agent (`agent.c`, including the
  AGENT_LEGACY_XP build: CryptGenRandom for keys, no fallback), bridge
  (`bridge_mcp.py`, `bridge_daemon.py`, with `channel` in the agent list) and
  the OpenBridge master (`src/adapters/windows_bridge.py`) implement it.
  Live tests on loopback with the real agents: sealed sys.ping, sys.diag and
  proc.list; a capture of the sealed link contains none of the method names
  or results (the plain v4 control capture does); one flipped byte drops the
  link; an old v4 agent gets `plain`, or is refused by a `--require-sealed`
  master; a new agent with `--require-sealed` refuses an old master. On
  Windows 11 (5 Dec) the x64, x86 and XP-toolchain builds each passed
  `--selftest`, sealed RPCs, the capture check, a `--require-sealed` master
  and the tamper check.
- ESP32: the shared ESP32 core (`agents/esp32-ob/proto`) offers v5 when built with `OB_SEALED_V5`; the
  CrowPanel firmware does. Tested on the host against the real bridge (sealed RPCs, a plain agent refused
  by a `--require-sealed` bridge) and on the real CrowPanel on 6 Dec (sealed channel with an OpenBridge
  master that requires it, sys.ping p50 19.5 ms). The other ESP32 builds (Arduino) are still v4.
- Not done yet: the Arduino ESP32 builds, the XP/Win7 QEMU re-proof of the legacy
  build on its real target OS, and the 24 h soak. Session-id receipts in RPC
  replies are not implemented.
- Known gap against "no silent downgrade": the `sealed` offer in the hello is
  not covered by a MAC, so an active attacker who strips it gets a plain v4
  link (still authenticated, not encrypted). Only `--require-sealed` on either
  side closes this. Turn it on once every agent shows `channel: sealed`.

## Threat model

Protect against a passive LAN observer (reads screenshots, files, commands
today) and an active LAN attacker without the PSK (cannot forge today, must
never be able to decrypt, inject, replay, downgrade or MITM after the change).
The PSK remains the enrollment secret: whoever holds it can already command
the PCs, so PSK compromise is out of scope (rotation procedure below bounds
its lifetime). Endpoint compromise is out of scope.

## Construction (standard pieces only, no custom crypto)

- Handshake: keep the existing mutual-HMAC hello (authentication, agent_id
  binding), then an ephemeral X25519 exchange in both directions. Each side
  MACs the transcript (both ephemeral public keys + both handshake nonces)
  under a PSK-derived confirmation key. The session keys are
  HKDF-SHA256(salt = transcript hash, ikm = X25519 shared secret,
  info = "ob-v5" + direction). An attacker without the PSK learns nothing
  and cannot MITM (confirmation MACs fail closed).
- Record layer: XChaCha20-Poly1305 frames. Nonce = 4-byte direction prefix +
  8-byte per-direction counter (rekey before 2^32 frames; a session never
  lives that long, and re-handshake is cheap). Associated data binds
  agent_id, frame counter and the session id. Replies use the opposite
  direction key. Any MAC failure drops the connection (fail closed, loud log,
  agent backs off and re-handshakes).
- Session binding: the session id = first 16 bytes of the transcript hash;
  RPC receipts quote it, so a response can never be transplanted across
  sessions or agents.
- Rotation: re-handshake every 24 h or 1 GiB, whichever comes first; either
  side may initiate. Revocation = PSK change + bridge restart + agent
  restart; old sessions die with the process (keys are memory-only, wiped
  on free where the platform allows).
- Downgrade prevention: the hello carries `enc-required: true`; a v5 bridge
  refuses v4-plain hellos after the migration window (below), and a v5 agent
  refuses a bridge that answers plain. No silent fallback, ever.

## Primitives (audited, XP-compatible)

- C (all agent builds incl. AGENT_LEGACY_XP): Monocypher (public domain,
  audited) for X25519 + HKDF-SHA256 + XChaCha20-Poly1305. One implementation
  everywhere: no CNG/CryptoAPI dependency for crypto, identical vectors on
  every build. `agent.exe --selftest` asserts the RFC 7748 X25519 vectors,
  RFC 5869 HKDF vectors and RFC 8439 / draft-arciszewski-xchacha vectors.
- Python (bridge): the `cryptography` package if it exposes XChaCha20-Poly1305
  and X25519 at implementation time (verify then; do not assume), else PyNaCl
  (libsodium, same algorithms). The bridge test-suite asserts the same RFC
  vectors plus a cross-implementation handshake against the C agent in CI.

## Migration (no flag day, no silent downgrade)

1. Bridge ships dual-stack: accepts v4-plain AND v5-sealed, with a
   per-agent `channel: plain|sealed` visible in `remote_status` and the logs.
2. Agents upgrade one PC at a time (existing hot self-update path); each
   upgraded agent negotiates v5.
3. Owner flips `--require-sealed` on the bridge once every agent shows
   `sealed`; the bridge then refuses plain hellos loudly.
4. v4-plain code is deleted in the release after the hackathon; the
   plaintext warning (shipped 30 Oct) is deleted with it.

## Test plan (before the design is declared done)

- RFC vectors (C + Python + cross).
- Tamper/replay/reorder/drop/duplication battery on sealed frames.
- MITM proxy without PSK: handshake must fail, nothing decryptable.
- Downgrade battery: v5-vs-plain in both directions refused loudly.
- Rekey + rotation + PSK-change revocation, incl. mid-transfer rotation.
- Full legacy re-proof: XP SP3 + Win7 x86 QEMU guests (fleet rebuild, E:),
  mutual-auth + RPC + screenshots, same bar as the v4 legacy proof.
- Long-run soak: 24 h agent↔bridge with rotation forced every 5 min.

## Non-goals

- Hiding traffic shape/timing (no padding scheme yet).
- Post-quantum key exchange (note for later; X25519 is the pragmatic now).
- Internet-safe exposure: even sealed, the bridge stays LAN-only by default.
