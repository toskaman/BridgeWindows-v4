/* libFuzzer target for the ESP32 agent protocol core (agents/esp32-ob/proto/obproto.cpp): every byte a
 * master or a LAN attacker can send. The first input byte picks the path:
 *   0-3  pre-auth handshake (v4, v5 offered, v5 required), raw bytes from the wire;
 *   4    post-auth v4: frames with a valid session MAC, so request parsing is reached;
 *   5    post-auth v5 sealed: records sealed with the master's session key;
 *   6    post-auth v4 raw bytes (envelope parsing before the MAC check).
 * Post-auth inputs are split into frames at each 0x00 byte.
 *
 *   clang++ -g -O1 -fsanitize=fuzzer,address,undefined -DOB_SEALED_V5 -I. -Ithird_party/monocypher \
 *           -Iagents/esp32-ob/proto fuzz/fuzz_obproto.cpp agents/esp32-ob/proto/obproto.cpp \
 *           agents/esp32-ob/proto/sha256.cpp -x c sealed_v5.c third_party/monocypher/monocypher.c -o fuzz_obproto
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include "obproto.h"
#include "sha256.h"

namespace {

struct Stream {
    std::string bytes;
    size_t off = 0;
};

int rd(void *ctx, unsigned char *buf, int len, int) {
    Stream *s = static_cast<Stream *>(ctx);
    if (s->off >= s->bytes.size())
        return -1;
    size_t k = s->bytes.size() - s->off;
    if (k > (size_t)len)
        k = (size_t)len;
    memcpy(buf, s->bytes.data() + s->off, k);
    s->off += k;
    return (int)k;
}
int wr(void *, const unsigned char *, int len) { return len; }
unsigned long ms(void *) { return 0; }
void nonce(void *, char out[33]) { memset(out, 'a', 32); out[32] = 0; }
void rnd(void *, unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (unsigned char)(i * 37 + 11); }

const char *kPsk = "fuzz_psk_0123456789abcdef";
const char *kAid = "fuzz-agent";

void frame(std::string &out, const void *p, size_t n) {
    unsigned char h[4] = {(unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n};
    out.append((const char *)h, 4);
    out.append((const char *)p, n);
}

void base_agent(ob_agent_t *a, Stream *s) {
    memset(a, 0, sizeof(*a));
    a->read = rd; a->write = wr; a->millis = ms; a->nonce = nonce; a->ctx = s;
    a->rand = rnd;
    a->recv_timeout_ms = 1;
    strcpy(a->agent_id, kAid);
    strcpy(a->psk, kPsk);
}

/* A live v5 session pair: agent = initiator A, master = responder B. */
void sessions(sv5_session *agent, sv5_session *master) {
    static int done;
    static sv5_session A, B;
    if (!done) {
        uint8_t psk[32], na[16], ea[32], nb[16], eb[32], m1[48], m2[80], m3[32];
        sv5_init_state ist; sv5_resp_state rst;
        sv5_psk_from_token(kPsk, psk);
        for (int i = 0; i < 16; i++) { na[i] = (uint8_t)i; nb[i] = (uint8_t)(0x40 + i); }
        for (int i = 0; i < 32; i++) { ea[i] = (uint8_t)(0x80 + i); eb[i] = (uint8_t)(0xC0 ^ i); }
        size_t al = strlen(kAid);
        if (sv5_hello_a(psk, na, ea, &ist, m1) || sv5_answer_b(psk, (const uint8_t *)kAid, al, m1, nb, eb, &rst, m2) ||
            sv5_finish_a(psk, (const uint8_t *)kAid, al, &ist, m2, &A, m3) ||
            sv5_finish_b(psk, (const uint8_t *)kAid, al, &rst, m3, &B))
            abort();
        done = 1;
    }
    *agent = A;
    *master = B;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;
    const uint8_t sel = data[0] % 7;
    const char *body = (const char *)data + 1;
    const size_t n = size - 1;
    Stream s;
    ob_agent_t a;
    base_agent(&a, &s);
    if (sel <= 3) {
        a.offer_sealed = sel >= 1;
        a.require_sealed = sel >= 3;
        s.bytes.assign(body, n);
        (void)ob_handshake(&a, kAid, kPsk);
        return 0;
    }
    if (sel == 6) {
        s.bytes.assign(body, n);
        (void)ob_serve(&a, 4);
        return 0;
    }
    sv5_session master;
    if (sel == 5) {
        sessions(&a.sv5, &master);
        a.sealed = 1;
    } else {
        for (int i = 0; i < 32; i++) a.sesskey[i] = (unsigned char)i;
    }
    size_t start = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i < n && body[i] != 0)
            continue;
        size_t len = i - start;
        if (len > 0 && len <= OB_JSON_MAX) {
            if (sel == 5) {
                std::string rec(len + SV5_OVERHEAD, '\0');
                if (sv5_seal(&master, (const uint8_t *)body + start, len, (uint8_t *)&rec[0]) == 0)
                    frame(s.bytes, rec.data(), rec.size());
            } else {
                static char b64[(OB_JSON_MAX + 2) / 3 * 4 + 8];
                size_t bl = ob_b64_encode((const unsigned char *)body + start, len, b64, sizeof(b64) - 1);
                if (bl != (size_t)-1) {
                    b64[bl] = 0;
                    const unsigned char *pp[1] = {(const unsigned char *)b64};
                    size_t pl[1] = {bl};
                    char mac[65];
                    ob_hmac_sha256_hex(a.sesskey, 32, pp, pl, 1, mac);
                    std::string env = std::string("{\"v\":4,\"body_b64\":\"") + b64 + "\",\"mac\":\"" + mac + "\"}";
                    frame(s.bytes, env.data(), env.size());
                }
            }
        }
        start = i + 1;
    }
    (void)ob_serve(&a, 8);
    return 0;
}
