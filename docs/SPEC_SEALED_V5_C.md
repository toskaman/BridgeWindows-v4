# Task: portable C module for the BridgeWindows v5 sealed transport

Write two NEW files, `sealed_v5.h` and `sealed_v5.c`, plus a test `tests/test_sealed_v5.c`.
Do not edit any other file in this step.

Monocypher 4.0.2 is vendored at `third_party/monocypher/monocypher.{c,h}` (CC0/BSD-2).
Use only: `crypto_x25519`, `crypto_x25519_public_key`, `crypto_aead_lock`, `crypto_aead_unlock`,
`crypto_verify32`, `crypto_wipe`. Monocypher has no SHA-256: write a small SHA-256 + HMAC-SHA256
inside sealed_v5.c (all functions `static` except the API below, prefix `sv5_`, no globals,
no malloc, C99, must compile with MinGW gcc (also old -march=i686 for the XP build), Linux gcc,
and ESP-IDF xtensa gcc; no Windows headers).

The reference implementation is OpenBridge `src/fabric/sealed.py`; the bytes must match exactly.
`tests/sealed_v5_vectors.h` holds vectors generated from it (3 full cases + negatives).

## Constants
- INFO_CONFIRM = "ob-v5-confirm-v1", INFO_AB = "ob-v5-A-to-B-v1", INFO_BA = "ob-v5-B-to-A-v1",
  INFO_PSK = "ob-v5-psk-v1" (all without NUL).
- DIR_A = "OB-A", DIR_B = "OB-B" (4 bytes each).
- SV5_MSG1_LEN 48, SV5_MSG2_LEN 80, SV5_MSG3_LEN 32, SV5_OVERHEAD 24 (8 counter + 16 tag).
- SV5_MAX_FRAMES = 2^32 per direction, SV5_MAX_PLAINTEXT = 16 MiB.

## Primitives
- `void sv5_sha256(const uint8_t *m, size_t n, uint8_t out[32]);`
- `void sv5_hmac_sha256(const uint8_t *k, size_t kn, const uint8_t *m, size_t n, uint8_t out[32]);`
- `int sv5_hkdf_sha256(const uint8_t *ikm, size_t ikm_n, const uint8_t *salt, size_t salt_n,
   const uint8_t *info, size_t info_n, uint8_t *out, size_t out_n);` RFC 5869. Empty salt
   (salt_n == 0) means 32 zero bytes. Returns -1 if out_n == 0 or out_n > 255*32.
- `void sv5_psk_from_token(const char *token, uint8_t psk[32]);`
  psk = HKDF(ikm = token bytes (strlen), salt = empty, info = INFO_PSK, 32).

## Handshake (agent = initiator A, master = responder B). Caller supplies all randomness.
```
typedef struct { uint8_t ea[32], na[16], EA[32]; } sv5_init_state;
typedef struct { uint8_t eb[32], EA[32], transcript[96]; } sv5_resp_state;
typedef struct {
  int role;                 /* 'A' or 'B' */
  uint8_t agent_id[64]; size_t agent_len;
  uint8_t session_id[16];
  uint8_t send_key[32], recv_key[32];
  uint64_t send_n, recv_n, bytes_sent, bytes_received;
} sv5_session;
```
- `int sv5_hello_a(const uint8_t psk[32], const uint8_t na[16], const uint8_t ea[32],
   sv5_init_state *st, uint8_t msg1[48]);`  EA = X25519(ea, 9); msg1 = na || EA.
- `int sv5_answer_b(const uint8_t psk[32], const uint8_t *agent_id, size_t agent_len,
   const uint8_t msg1[48], const uint8_t nb[16], const uint8_t eb[32], sv5_resp_state *st, uint8_t msg2[80]);`
  EB = X25519(eb, 9); transcript = na || nb || EA || EB (96 bytes);
  conf = HKDF(psk, salt empty, INFO_CONFIRM, 32); mac_b = HMAC(conf, 'B' || transcript);
  msg2 = nb || EB || mac_b.
- `int sv5_finish_a(const uint8_t psk[32], const uint8_t *agent_id, size_t agent_len,
   const sv5_init_state *st, const uint8_t msg2[80], sv5_session *out, uint8_t msg3[32]);`
  rebuild transcript, verify mac_b in constant time (crypto_verify32) -> -1 on mismatch;
  shared = X25519(ea, EB); all-zero shared -> -1; mac_a = HMAC(conf, 'A' || transcript); msg3 = mac_a.
- `int sv5_finish_b(const uint8_t psk[32], const uint8_t *agent_id, size_t agent_len,
   const sv5_resp_state *st, const uint8_t msg3[32], sv5_session *out);` verify mac_a, shared = X25519(eb, EA).
- agent_len must be 1..64 else -1.
- Session derivation (both roles): thash = SHA256(transcript); session_id = thash[0..16);
  key_ab = HKDF(shared, salt = thash (32), INFO_AB, 32); key_ba = HKDF(shared, thash, INFO_BA, 32).
  Role A: send_key = key_ab, recv_key = key_ba. Role B: the reverse. Counters start at 0.
  Wipe ephemeral secrets, shared, conf with crypto_wipe before returning.

## Record layer
- nonce(24) = prefix(4) || 12 zero bytes || counter big-endian (8). A sends with DIR_A, B with DIR_B.
- AD = agent_len (1 byte) || agent_id || session_id (16) || dir (1 byte: 'A' when A sent it, 'B' when B sent it) || counter BE (8).
- `int sv5_seal(sv5_session *s, const uint8_t *pt, size_t n, uint8_t *frame /* n + 24 */);`
  frame = counter_be(8) || ciphertext(n) || tag(16) (crypto_aead_lock with the AD above).
  -1 if n > SV5_MAX_PLAINTEXT or send_n >= SV5_MAX_FRAMES. Then send_n++, bytes_sent += n + 24.
- `int sv5_open(sv5_session *s, const uint8_t *frame, size_t fn, uint8_t *pt /* fn - 24 */);`
  -1 if fn < 24 or fn > SV5_MAX_PLAINTEXT + 24, if counter != recv_n (replay/reorder/drop), or tag fails.
  On success recv_n++, bytes_received += fn. On failure nothing changes.
- `void sv5_wipe(sv5_session *s);` crypto_wipe the whole struct.
- `int sv5_selftest(void);` returns 0 when all pass: RFC 5869 test case 1 (HKDF), RFC 7748 section 6.1
  (Alice/Bob X25519 keys and shared secret), RFC 4231 test case 2 (HMAC-SHA256 "Jefe"), SHA-256("abc"),
  and one full v5 round trip (deterministic inputs, A->B and B->A, then a tampered frame must fail).

## Test (tests/test_sealed_v5.c, includes ../sealed_v5.h and sealed_v5_vectors.h)
For every case in V5_CASES: psk_from_token(token) == psk; hello_a(na, ea) == msg1;
answer_b(nb, eb) == msg2; finish_a == msg3; finish_b ok; session_id, keys equal;
records in order: dir_ab=1 -> A seals == frame and B opens == plaintext; dir_ab=0 -> B seals, A opens.
Negatives: finish_a with V5_NEG_MSG2_BAD_MAC fails; handshake where B uses psk_from_token(V5_NEG_WRONG_TOKEN)
makes finish_a fail; fresh B session opening V5_NEG_RECORD_TAMPERED fails; opening records[0] twice fails the second time;
seal/open of an empty plaintext works. Also call sv5_selftest(). Print "PASS n/n" and exit 0 only if all pass.

Build command (verify): see VERIFY in the delegate call.
