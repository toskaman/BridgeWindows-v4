/* v4 client core: framing, mutual handshake, session-MAC envelopes, serve loop.
 * Minimal hand-rolled JSON for the fixed v4 shapes (writer + key scanner). */
#include "obproto.h"
#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- tiny JSON helpers ---------- */

static void json_escape(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (; *in && o + 6 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c == '\n') {
            out[o++] = '\\';
            out[o++] = 'n';
        } else if (c == '\r') {
            out[o++] = '\\';
            out[o++] = 'r';
        } else if (c == '\t') {
            out[o++] = '\\';
            out[o++] = 't';
        } else if (c < 0x20) {
            o += (size_t)snprintf(out + o, cap - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = 0;
}

/* Find "key" at any depth, return pointer to value start (past ':' + spaces). */
static const char *json_find(const char *js, const char *key) {
    char pat[64];
    const char *p;
    size_t kl = strlen(key);
    if (kl + 3 >= sizeof(pat))
        return NULL;
    pat[0] = '"';
    memcpy(pat + 1, key, kl);
    pat[kl + 1] = '"';
    pat[kl + 2] = 0;
    p = strstr(js, pat);
    if (!p)
        return NULL;
    p += kl + 2;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (*p != ':')
        return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    return p;
}

/* Parse a JSON string value with escapes into out. Returns 0 on success. */
static int json_string(const char *v, char *out, size_t cap) {
    size_t o = 0;
    if (*v != '"')
        return -1;
    v++;
    while (*v && *v != '"' && o + 1 < cap) {
        if (*v == '\\') {
            v++;
            if (*v == 'n') out[o++] = '\n';
            else if (*v == 'r') out[o++] = '\r';
            else if (*v == 't') out[o++] = '\t';
            else if (*v == 'u') {
                /* \uXXXX: keep ASCII subset, else '?' */
                unsigned u = 0;
                int k;
                for (k = 0; k < 4; k++) {
                    char c = v[1 + k];
                    unsigned d;
                    if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
                    else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
                    else break;
                    u = (u << 4) | d;
                }
                if (k == 4) {
                    out[o++] = (u < 128) ? (char)u : '?';
                    v += 4;
                } else if (*v) {
                    out[o++] = *v;
                }
            } else if (*v) {
                out[o++] = *v;
            }
            if (*v)
                v++;
        } else {
            out[o++] = *v++;
        }
    }
    if (*v != '"')
        return -1;
    out[o] = 0;
    return 0;
}

static int json_get_str(const char *js, const char *key, char *out, size_t cap) {
    const char *v = json_find(js, key);
    if (!v)
        return -1;
    return json_string(v, out, cap);
}

/* Copy a raw JSON scalar token (number/literal) for id passthrough. */
static int json_get_raw(const char *js, const char *key, char *out, size_t cap) {
    const char *v = json_find(js, key);
    size_t o = 0;
    if (!v)
        return -1;
    if (*v == '"')
        return json_string(v, out, cap) == 0 ? 1 : -1; /* 1 = was string */
    while (*v && *v != ',' && *v != '}' && *v != ']' && *v != ' ' && *v != '\t' &&
           *v != '\r' && *v != '\n' && o + 1 < cap)
        out[o++] = *v++;
    out[o] = 0;
    return o ? 0 : -1;
}

/* ---------- framing ---------- */

static int read_full(ob_agent_t *a, unsigned char *buf, int len, int timeout_ms) {
    int got = 0;
    while (got < len) {
        int n = a->read(a->ctx, buf + got, len - got, timeout_ms);
        if (n < 0)
            return -1;
        if (n == 0)
            return -2; /* timeout */
        got += n;
    }
    return got;
}

static int write_full(ob_agent_t *a, const unsigned char *buf, int len) {
    int sent = 0;
    while (sent < len) {
        int n = a->write(a->ctx, buf + sent, len - sent);
        if (n <= 0)
            return -1;
        sent += n;
    }
    return sent;
}

static int send_obj(ob_agent_t *a, const char *json) {
    size_t len = strlen(json);
    unsigned char hdr[4];
    if (len == 0 || len > OB_FRAME_MAX)
        return -1;
    hdr[0] = (unsigned char)((len >> 24) & 255);
    hdr[1] = (unsigned char)((len >> 16) & 255);
    hdr[2] = (unsigned char)((len >> 8) & 255);
    hdr[3] = (unsigned char)(len & 255);
    if (write_full(a, hdr, 4) < 0)
        return -1;
    return write_full(a, (const unsigned char *)json, (int)len) < 0 ? -1 : 0;
}

static int recv_obj(ob_agent_t *a, char *out, size_t cap, int timeout_ms) {
    unsigned char hdr[4];
    unsigned len;
    int r = read_full(a, hdr, 4, timeout_ms);
    if (r < 0)
        return r;
    len = ((unsigned)hdr[0] << 24) | ((unsigned)hdr[1] << 16) |
          ((unsigned)hdr[2] << 8) | hdr[3];
    if (len == 0 || len > OB_FRAME_MAX || len + 1 > cap)
        return -1;
    r = read_full(a, (unsigned char *)out, (int)len, timeout_ms);
    if (r < 0)
        return r;
    out[len] = 0;
    return 0;
}

/* Wire buffers for one session frame each way. A session is either v4 (base64 envelope) or v5 (sealed
 * record), never both, so the sealed path reuses them: no extra RAM on small targets. */
#define OB_WIRE_BUF (OB_JSON_MAX * 2 + 128)
static char g_rx_frame[OB_WIRE_BUF];
static char g_tx_frame[OB_WIRE_BUF];

/* ---------- crypto helpers ---------- */

static void hmac_parts_hex(const char *psk, const char **parts, int n, char out[65]) {
    const unsigned char *pp[8];
    size_t pl[8];
    int i;
    for (i = 0; i < n && i < 8; i++) {
        pp[i] = (const unsigned char *)parts[i];
        pl[i] = strlen(parts[i]);
    }
    ob_hmac_sha256_hex((const unsigned char *)psk, strlen(psk), pp, pl, n < 8 ? n : 8, out);
}

static int hexeq(const char *a, const char *b) {
    size_t i, n = strlen(a);
    unsigned diff = 0;
    if (n != strlen(b))
        return 0;
    for (i = 0; i < n; i++)
        diff |= (unsigned)(a[i] ^ b[i]);
    return diff == 0;
}

#ifdef OB_SEALED_V5
/* ---------- v5 sealed channel ---------- */

static void hex_encode(const unsigned char *in, size_t n, char *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[in[i] >> 4];
        out[2 * i + 1] = hx[in[i] & 15];
    }
    out[2 * n] = 0;
}

static int hex_decode(const char *in, unsigned char *out, size_t n) {
    if (strlen(in) != 2 * n)
        return -1;
    for (size_t i = 0; i < 2 * n; i++) {
        char c = in[i];
        int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
        if (v < 0)
            return -1;
        if (i % 2 == 0)
            out[i / 2] = (unsigned char)(v << 4);
        else
            out[i / 2] |= (unsigned char)v;
    }
    return 0;
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--)
        *v++ = 0;
}

/* Initiator side of the v5 handshake (sealed.hello -> sealed.answer -> sealed.finish), run right after
 * auth.confirm when the master answered channel "sealed". Fails closed: any error drops the link. */
static int sealed_handshake(ob_agent_t *a) {
    unsigned char na[16], ea[32], psk32[32];
    unsigned char msg1[SV5_MSG1_LEN], msg2[SV5_MSG2_LEN], msg3[SV5_MSG3_LEN];
    char hexbuf[SV5_MSG2_LEN * 2 + 1], frame[512], tmp[64];
    sv5_init_state st;
    int rc = -1;
    memset(&st, 0, sizeof(st));
    a->rand(a->ctx, na, sizeof(na));
    a->rand(a->ctx, ea, sizeof(ea));
    sv5_psk_from_token(a->psk, psk32);
    do {
        if (sv5_hello_a(psk32, na, ea, &st, msg1) != 0)
            break;
        hex_encode(msg1, sizeof(msg1), hexbuf);
        snprintf(frame, sizeof(frame),
                 "{\"jsonrpc\":\"2.0\",\"method\":\"sealed.hello\",\"params\":{\"m\":\"%s\"}}", hexbuf);
        if (send_obj(a, frame) < 0)
            break;
        if (recv_obj(a, frame, sizeof(frame), 10000) < 0)
            break;
        if (json_get_str(frame, "method", tmp, sizeof(tmp)) < 0 || strcmp(tmp, "sealed.answer") != 0)
            break;
        if (json_get_str(frame, "m", hexbuf, sizeof(hexbuf)) < 0 || hex_decode(hexbuf, msg2, sizeof(msg2)) < 0)
            break;
        if (sv5_finish_a(psk32, (const uint8_t *)a->agent_id, strlen(a->agent_id), &st, msg2, &a->sv5, msg3) != 0)
            break;
        hex_encode(msg3, sizeof(msg3), hexbuf);
        snprintf(frame, sizeof(frame),
                 "{\"jsonrpc\":\"2.0\",\"method\":\"sealed.finish\",\"params\":{\"m\":\"%s\"}}", hexbuf);
        if (send_obj(a, frame) < 0)
            break;
        a->sealed = 1;
        rc = 0;
    } while (0);
    wipe(na, sizeof(na));
    wipe(ea, sizeof(ea));
    wipe(psk32, sizeof(psk32));
    wipe(&st, sizeof(st));
    if (rc != 0)
        sv5_wipe(&a->sv5);
    return rc;
}

static int send_sealed(ob_agent_t *a, const char *inner) {
    size_t pt = strlen(inner), n = pt + SV5_OVERHEAD;
    unsigned char hdr[4];
    if (pt == 0 || n > OB_FRAME_MAX)
        return -1;
    unsigned char *rec = (unsigned char *)g_tx_frame;
    if (sv5_seal(&a->sv5, (const uint8_t *)inner, pt, rec) != 0)
        return -1;
    hdr[0] = (unsigned char)((n >> 24) & 255);
    hdr[1] = (unsigned char)((n >> 16) & 255);
    hdr[2] = (unsigned char)((n >> 8) & 255);
    hdr[3] = (unsigned char)(n & 255);
    if (write_full(a, hdr, 4) < 0)
        return -1;
    return write_full(a, rec, (int)n) < 0 ? -1 : 0;
}

static int recv_sealed(ob_agent_t *a, char *inner, size_t cap, int timeout_ms) {
    unsigned char hdr[4];
    unsigned n;
    size_t pt;
    if (read_full(a, hdr, 4, timeout_ms) < 0)
        return -1;
    n = ((unsigned)hdr[0] << 24) | ((unsigned)hdr[1] << 16) | ((unsigned)hdr[2] << 8) | hdr[3];
    if (n <= SV5_OVERHEAD || n > OB_FRAME_MAX)
        return -1;
    pt = n - SV5_OVERHEAD;
    if (pt + 1 > cap)
        return -1;
    if (read_full(a, (unsigned char *)g_rx_frame, (int)n, timeout_ms) < 0)
        return -1;
    if (sv5_open(&a->sv5, (const uint8_t *)g_rx_frame, n, (uint8_t *)inner) != 0)
        return -1; /* bad tag, replay, reorder: drop the link */
    inner[pt] = 0;
    if (strlen(inner) != pt)
        return -1;
    return 0;
}
#endif

/* ---------- handshake ---------- */

int ob_handshake(ob_agent_t *a, const char *agent_id, const char *psk) {
    char frame[OB_JSON_MAX], tmp[OB_JSON_MAX], esc[128];
    char master_nonce[128], peer_hmac[128], my_hmac[65];
    const char *cp[3];
    unsigned char *skp[3];
    size_t skpl[3];
    unsigned char sess[32];
    if (!agent_id || strlen(agent_id) == 0 || strlen(agent_id) > OB_AGENT_ID_MAX)
        return -1;
    strcpy(a->agent_id, agent_id);
    strncpy(a->psk, psk ? psk : "", sizeof(a->psk) - 1);
    a->psk[sizeof(a->psk) - 1] = 0;
    a->nonce(a->ctx, a->agent_nonce);
    a->start_ms = a->millis(a->ctx);

    json_escape(a->agent_id, esc, sizeof(esc));
    {
        const char *offer = "";
#ifdef OB_SEALED_V5
        a->sealed = 0;
        sv5_wipe(&a->sv5);
        if (a->offer_sealed && a->rand)
            offer = a->require_sealed ? ",\"sealed\":\"v5\",\"enc_required\":true" : ",\"sealed\":\"v5\"";
#endif
        snprintf(frame, sizeof(frame),
                 "{\"jsonrpc\":\"2.0\",\"method\":\"agent.hello\",\"params\":{"
                 "\"version\":\"4.0.0\",\"arch\":\"xtensa-esp32\",\"pid\":1,"
                 "\"agent_id\":\"%s\",\"agent_nonce\":\"%s\"%s}}",
                 esc, a->agent_nonce, offer);
    }
    if (send_obj(a, frame) < 0)
        return -2;
    if (recv_obj(a, frame, sizeof(frame), 10000) < 0)
        return -3;
    if (json_get_str(frame, "method", tmp, sizeof(tmp)) < 0 ||
        strcmp(tmp, "auth.challenge") != 0)
        return -4;
    if (json_get_str(frame, "master_nonce", master_nonce, sizeof(master_nonce)) < 0)
        return -5;

    cp[0] = a->agent_nonce;
    cp[1] = master_nonce;
    cp[2] = a->agent_id;
    hmac_parts_hex(a->psk, cp, 3, my_hmac);
    snprintf(frame, sizeof(frame),
             "{\"jsonrpc\":\"2.0\",\"method\":\"auth.response\",\"params\":{"
             "\"agent_id\":\"%s\",\"hmac\":\"%s\"}}",
             esc, my_hmac);
    if (send_obj(a, frame) < 0)
        return -6;
    if (recv_obj(a, frame, sizeof(frame), 10000) < 0)
        return -7;
    if (json_get_str(frame, "method", tmp, sizeof(tmp)) < 0 ||
        strcmp(tmp, "auth.confirm") != 0)
        return -8;
    if (json_get_str(frame, "hmac", peer_hmac, sizeof(peer_hmac)) < 0)
        return -9;
    cp[0] = master_nonce;
    cp[1] = a->agent_nonce;
    cp[2] = a->agent_id;
    hmac_parts_hex(a->psk, cp, 3, my_hmac);
    if (!hexeq(peer_hmac, my_hmac))
        return -10;
#ifdef OB_SEALED_V5
    {
        char channel[16];
        int is_sealed = json_get_str(frame, "channel", channel, sizeof(channel)) == 0 &&
                        strcmp(channel, "sealed") == 0;
        if (is_sealed && a->offer_sealed && a->rand)
            return sealed_handshake(a) == 0 ? 0 : -12;
        if (a->require_sealed)
            return -11; /* the master refused the sealed channel */
    }
#endif
    /* sesskey = sha256(psk || agent_nonce || master_nonce) */
    {
        ob_sha256_t c;
        ob_sha256_init(&c);
        ob_sha256_update(&c, (const unsigned char *)a->psk, strlen(a->psk));
        ob_sha256_update(&c, (const unsigned char *)a->agent_nonce, strlen(a->agent_nonce));
        ob_sha256_update(&c, (const unsigned char *)master_nonce, strlen(master_nonce));
        ob_sha256_final(&c, sess);
    }
    (void)skp;
    (void)skpl;
    memcpy(a->sesskey, sess, 32);
    return 0;
}

/* ---------- session envelopes ---------- */

static int send_wrapped(ob_agent_t *a, const char *inner) {
    /* body_b64 over the inner JSON; server uses compact sort_keys, but it
     * verifies OUR mac with OUR bytes, so any stable encoding works. */
    static char b64[(OB_JSON_MAX + 2) / 3 * 4 + 8]; /* base64 of at most OB_JSON_MAX bytes */
    char *frame = g_tx_frame;
    char mac[65];
    const unsigned char *pp[1];
    size_t pl[1], n;
    n = ob_b64_encode((const unsigned char *)inner, strlen(inner), b64, sizeof(b64) - 1);
    if (n == (size_t)-1)
        return -1;
    b64[n] = 0;
    pp[0] = (const unsigned char *)b64;
    pl[0] = n;
    ob_hmac_sha256_hex(a->sesskey, 32, pp, pl, 1, mac);
    if (getenv("OB_DEBUG"))
        fprintf(stderr, "B64: %s\nMAC: %s\n", b64, mac);
    snprintf(frame, sizeof(g_tx_frame), "{\"v\":4,\"body_b64\":\"%s\",\"mac\":\"%s\"}", b64, mac);
    return send_obj(a, frame);
}

static int recv_wrapped(ob_agent_t *a, char *inner, size_t cap, int timeout_ms) {
    /* The base64 body is MACed and decoded in place inside the receive buffer: copying it out would need
     * another ~24 KB of stack on top of ob_serve's request and reply buffers. */
    char *frame = g_rx_frame;
    char mac[128], expect[65];
    const unsigned char *pp[1];
    size_t pl[1], n, blen;
    char *b64, *end;
    if (recv_obj(a, frame, sizeof(g_rx_frame), timeout_ms) < 0)
        return -1;
    if (json_get_str(frame, "mac", mac, sizeof(mac)) < 0)
        return -3;
    b64 = (char *)json_find(frame, "body_b64");
    if (!b64 || *b64 != '"')
        return -2;
    b64++;
    end = strchr(b64, '"');
    if (!end)
        return -2;
    *end = 0; /* base64 has no escapes: the raw value is the MACed string */
    blen = (size_t)(end - b64);
    pp[0] = (const unsigned char *)b64;
    pl[0] = blen;
    ob_hmac_sha256_hex(a->sesskey, 32, pp, pl, 1, expect);
    if (!hexeq(mac, expect))
        return -4;
    n = ob_b64_decode(b64, blen, (unsigned char *)inner, cap - 1);
    if (n == (size_t)-1)
        return -5;
    inner[n] = 0;
    return 0;
}

/* ---------- serve loop ---------- */

static unsigned long g_uptime_base = 0;

int ob_serve(ob_agent_t *a, int max_requests) {
    char inner[OB_JSON_MAX], reply[OB_JSON_MAX], cmd[512], idraw[64];
    char method[64], esc[256], outb[1024], s64[1024];
    int served = 0, id_was_str;
    (void)g_uptime_base;
    while (served < max_requests) {
        unsigned long up;
        int rto = a->recv_timeout_ms > 0 ? a->recv_timeout_ms : 15000;
        int rr;
#ifdef OB_SEALED_V5
        if (a->sealed)
            rr = recv_sealed(a, inner, sizeof(inner), rto);
        else
#endif
            rr = recv_wrapped(a, inner, sizeof(inner), rto);
        if (rr < 0)
            return served > 0 ? served : -1;
        if (json_get_str(inner, "method", method, sizeof(method)) < 0)
            return served > 0 ? served : -2;
        id_was_str = json_get_raw(inner, "id", idraw, sizeof(idraw));
        if (id_was_str < 0) {
            strcpy(idraw, "0");
            id_was_str = 0;
        }
        up = a->millis(a->ctx) - a->start_ms;
        if (strcmp(method, "sys.ping") == 0) {
            snprintf(reply, sizeof(reply),
                     "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,\"result\":{"
                     "\"pong\":true,\"version\":\"4.0.0\",\"uptime_ms\":%lu}}",
                     id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "", up);
        } else if (strcmp(method, "sys.diag") == 0 || strcmp(method, "sys.telemetry") == 0) {
            json_escape(a->agent_id, esc, sizeof(esc));
            snprintf(reply, sizeof(reply),
                     "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,\"result\":{"
                     "\"hostname\":\"%s\",\"version\":\"4.0.0\","
                     "\"architecture\":\"xtensa-esp32\",\"cpu_cores\":2,"
                     "\"ram_total_bytes\":327680,\"ram_avail_bytes\":200000}}",
                     id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "", esc);
        } else if (strcmp(method, "exec.run") == 0) {
            int code = 0;
            const char *note = "";
            cmd[0] = 0;
            if (json_get_str(inner, "cmd_b64", s64, sizeof(s64)) == 0) {
                size_t n = ob_b64_decode(s64, strlen(s64), (unsigned char *)outb, sizeof(outb) - 1);
                if (n == (size_t)-1) {
                    code = 1;
                    note = "bad cmd_b64";
                } else {
                    outb[n] = 0;
                    strncpy(cmd, outb, sizeof(cmd) - 1);
                    cmd[sizeof(cmd) - 1] = 0; /* a decoded command of 511+ bytes left cmd unterminated */
                }
            } else if (json_get_str(inner, "command", cmd, sizeof(cmd)) < 0 &&
                       json_get_str(inner, "cmd", cmd, sizeof(cmd)) < 0) {
                code = 1;
                note = "Missing command or cmd_b64";
            }
            if (code == 0) {
                if (strncmp(cmd, "screen.text ", 12) == 0 || strcmp(cmd, "led on") == 0 ||
                    strcmp(cmd, "led off") == 0) {
                    code = 0;
                    note = cmd;
                } else {
                    code = 1;
                    note = "rejected by ESP32 allowlist";
                }
            }
            {
                size_t n = ob_b64_encode((const unsigned char *)note, strlen(note), s64, sizeof(s64) - 1);
                if (n == (size_t)-1)
                    return served > 0 ? served : -3;
                s64[n] = 0;
            }
            snprintf(reply, sizeof(reply),
                     "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,\"result\":{"
                     "\"pid\":0,\"exit_code\":%d,\"timed_out\":false,"
                     "\"stdout_b64\":\"%s\",\"stderr_b64\":\"%s\"}}",
                     id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "",
                     code, code == 0 ? s64 : "", code == 0 ? "" : s64);
        } else {
            int er = 0;
            char extres[3072];
            extres[0] = 0;
            if (a->ext)
                er = a->ext(a->ctx, method, inner, extres, sizeof(extres));
            if (er == 1) {
                snprintf(reply, sizeof(reply),
                         "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,\"result\":%s}",
                         id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "", extres);
            } else if (er == -1) {
                snprintf(reply, sizeof(reply),
                         "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,"
                         "\"error\":{\"code\":-32602,\"message\":\"invalid params\"}}",
                         id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "");
            } else {
                snprintf(reply, sizeof(reply),
                         "{\"jsonrpc\":\"2.0\",\"id\":%s%s%s,"
                         "\"error\":{\"code\":-32601,\"message\":\"unsupported on ESP32\"}}",
                         id_was_str ? "\"" : "", idraw, id_was_str ? "\"" : "");
            }
        }
        if (getenv("OB_DEBUG")) {
            char sk[65];
            fprintf(stderr, "REQ: %s\n", inner);
            fprintf(stderr, "REP: %s\n", reply);
            ob_hex32(a->sesskey, sk);
            fprintf(stderr, "SESSKEY: %s\n", sk);
        }
        {
            int sr;
#ifdef OB_SEALED_V5
            if (a->sealed)
                sr = send_sealed(a, reply);
            else
#endif
                sr = send_wrapped(a, reply);
            if (sr < 0)
                return served > 0 ? served : -5;
        }
        served++;
    }
    return served;
}

/* ---------- selftest ---------- */

int ob_selftest(ob_emit_fn emit, void *ctx) {
    /* SHA-256("abc") FIPS 180-4 */
    static const char *ABC = "abc";
    /* RFC 4231 case 2: key "Jefe", data "what do ya want for nothing?" */
    static const char *KEY = "Jefe";
    static const char *DATA = "what do ya want for nothing?";
    unsigned char h[32];
    char hex[65], line[96];
    const unsigned char *pp[1];
    size_t pl[1];
    ob_sha256_once((const unsigned char *)ABC, 3, h);
    ob_hex32(h, hex);
    snprintf(line, sizeof(line), "SHA256_OK %s", hex);
    emit(ctx, line);
    if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0)
        return 1;
    pp[0] = (const unsigned char *)DATA;
    pl[0] = strlen(DATA);
    ob_hmac_sha256_hex((const unsigned char *)KEY, strlen(KEY), pp, pl, 1, hex);
    snprintf(line, sizeof(line), "HMAC_OK %s", hex);
    emit(ctx, line);
    if (strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0)
        return 2;
    /* framing round-trip: b64(enc(b64)) stability */
    {
        static const char * programs[] = {"agent.hello", "sys.ping", "exec.run"};
        char b1[256], b2[256];
        unsigned char raw[256];
        size_t n1, n2, i;
        for (i = 0; i < 3; i++) {
            n1 = ob_b64_encode((const unsigned char *)programs[i], strlen(programs[i]), b1, sizeof(b1) - 1);
            if (n1 == (size_t)-1)
                return 3;
            b1[n1] = 0;
            n2 = ob_b64_decode(b1, n1, raw, sizeof(raw) - 1);
            if (n2 == (size_t)-1 || n2 != strlen(programs[i]) ||
                memcmp(raw, programs[i], n2) != 0)
                return 4;
            (void)b2;
        }
    }
    /* Long-message HMAC (188 bytes, multi-block): regression for pad overflow. */
    {
        unsigned char key[32], msg[188];
        int i;
        for (i = 0; i < 32; i++)
            key[i] = (unsigned char)i;
        memset(msg, 'A', sizeof(msg));
        pp[0] = msg;
        pl[0] = sizeof(msg);
        ob_hmac_sha256_hex(key, sizeof(key), pp, pl, 1, hex);
        snprintf(line, sizeof(line), "LONGMAC_OK %s", hex);
        emit(ctx, line);
        if (strcmp(hex, "b86f60810b32c7b3d804680554b863d3a6d7d8a6e50574ae4651e6b15072799e") != 0)
            return 5;
    }
    emit(ctx, "FRAMING_OK");
    return 0;
}
