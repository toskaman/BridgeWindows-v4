#include "sealed_v5.h"
#include "monocypher.h"

#include <string.h>

/* Protocol domain-separation labels (length excludes trailing NUL) */
static const char SV5_INFO_CONFIRM[] = "ob-v5-confirm-v1";
static const char SV5_INFO_AB[]      = "ob-v5-A-to-B-v1";
static const char SV5_INFO_BA[]      = "ob-v5-B-to-A-v1";
static const char SV5_INFO_PSK[]     = "ob-v5-psk-v1";
static const char SV5_DIR_A[]        = "OB-A";
static const char SV5_DIR_B[]        = "OB-B";

/* ------------------------------------------------------------------------- */
/* Endian helpers                                                            */
/* ------------------------------------------------------------------------- */

static uint32_t sv5_load_be32(const uint8_t p[4])
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void sv5_store_be32(uint8_t p[4], uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint64_t sv5_load_be64(const uint8_t p[8])
{
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static void sv5_store_be64(uint8_t p[8], uint64_t v)
{
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

/* ------------------------------------------------------------------------- */
/* SHA-256 (FIPS 180-4)                                                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t h[8];
    uint64_t total_len;
    uint8_t block[64];
    size_t block_used;
} sv5_sha256_ctx;

static const uint32_t SV5_SHA256_K[64] = {
    UINT32_C(0x428a2f98), UINT32_C(0x71374491), UINT32_C(0xb5c0fbcf), UINT32_C(0xe9b5dba5),
    UINT32_C(0x3956c25b), UINT32_C(0x59f111f1), UINT32_C(0x923f82a4), UINT32_C(0xab1c5ed5),
    UINT32_C(0xd807aa98), UINT32_C(0x12835b01), UINT32_C(0x243185be), UINT32_C(0x550c7dc3),
    UINT32_C(0x72be5d74), UINT32_C(0x80deb1fe), UINT32_C(0x9bdc06a7), UINT32_C(0xc19bf174),
    UINT32_C(0xe49b69c1), UINT32_C(0xefbe4786), UINT32_C(0x0fc19dc6), UINT32_C(0x240ca1cc),
    UINT32_C(0x2de92c6f), UINT32_C(0x4a7484aa), UINT32_C(0x5cb0a9dc), UINT32_C(0x76f988da),
    UINT32_C(0x983e5152), UINT32_C(0xa831c66d), UINT32_C(0xb00327c8), UINT32_C(0xbf597fc7),
    UINT32_C(0xc6e00bf3), UINT32_C(0xd5a79147), UINT32_C(0x06ca6351), UINT32_C(0x14292967),
    UINT32_C(0x27b70a85), UINT32_C(0x2e1b2138), UINT32_C(0x4d2c6dfc), UINT32_C(0x53380d13),
    UINT32_C(0x650a7354), UINT32_C(0x766a0abb), UINT32_C(0x81c2c92e), UINT32_C(0x92722c85),
    UINT32_C(0xa2bfe8a1), UINT32_C(0xa81a664b), UINT32_C(0xc24b8b70), UINT32_C(0xc76c51a3),
    UINT32_C(0xd192e819), UINT32_C(0xd6990624), UINT32_C(0xf40e3585), UINT32_C(0x106aa070),
    UINT32_C(0x19a4c116), UINT32_C(0x1e376c08), UINT32_C(0x2748774c), UINT32_C(0x34b0bcb5),
    UINT32_C(0x391c0cb3), UINT32_C(0x4ed8aa4a), UINT32_C(0x5b9cca4f), UINT32_C(0x682e6ff3),
    UINT32_C(0x748f82ee), UINT32_C(0x78a5636f), UINT32_C(0x84c87814), UINT32_C(0x8cc70208),
    UINT32_C(0x90befffa), UINT32_C(0xa4506ceb), UINT32_C(0xbef9a3f7), UINT32_C(0xc67178f2)
};

static uint32_t sv5_rotr32(uint32_t x, unsigned int r)
{
    return (x >> r) | (x << (32U - r));
}

static void sv5_sha256_compress(uint32_t h[8], const uint8_t blk[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh;
    size_t i;

    for (i = 0; i < 16U; ++i) {
        w[i] = sv5_load_be32(blk + (i * 4U));
    }
    for (i = 16U; i < 64U; ++i) {
        uint32_t s0 = sv5_rotr32(w[i - 15U], 7U) ^
                      sv5_rotr32(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3);
        uint32_t s1 = sv5_rotr32(w[i - 2U], 17U) ^
                      sv5_rotr32(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    a  = h[0];
    b  = h[1];
    c  = h[2];
    d  = h[3];
    e  = h[4];
    f  = h[5];
    g  = h[6];
    hh = h[7];

    for (i = 0; i < 64U; ++i) {
        uint32_t big_s1 = sv5_rotr32(e, 6U) ^ sv5_rotr32(e, 11U) ^ sv5_rotr32(e, 25U);
        uint32_t ch     = (e & f) ^ ((~e) & g);
        uint32_t t1     = hh + big_s1 + ch + SV5_SHA256_K[i] + w[i];
        uint32_t big_s0 = sv5_rotr32(a, 2U) ^ sv5_rotr32(a, 13U) ^ sv5_rotr32(a, 22U);
        uint32_t maj    = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2     = big_s0 + maj;

        hh = g;
        g  = f;
        f  = e;
        e  = d + t1;
        d  = c;
        c  = b;
        b  = a;
        a  = t1 + t2;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;

    crypto_wipe(w, sizeof(w));
}

static void sv5_sha256_init(sv5_sha256_ctx *ctx)
{
    ctx->h[0] = UINT32_C(0x6a09e667);
    ctx->h[1] = UINT32_C(0xbb67ae85);
    ctx->h[2] = UINT32_C(0x3c6ef372);
    ctx->h[3] = UINT32_C(0xa54ff53a);
    ctx->h[4] = UINT32_C(0x510e527f);
    ctx->h[5] = UINT32_C(0x9b05688c);
    ctx->h[6] = UINT32_C(0x1f83d9ab);
    ctx->h[7] = UINT32_C(0x5be0cd19);
    ctx->total_len  = 0U;
    ctx->block_used = 0U;
}

static void sv5_sha256_update(sv5_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    if (len == 0U || data == NULL) {
        return;
    }

    ctx->total_len += (uint64_t)len;

    if (ctx->block_used > 0U) {
        size_t take = 64U - ctx->block_used;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->block + ctx->block_used, data, take);
        ctx->block_used += take;
        data += take;
        len  -= take;
        if (ctx->block_used == 64U) {
            sv5_sha256_compress(ctx->h, ctx->block);
            ctx->block_used = 0U;
        }
    }

    while (len >= 64U) {
        sv5_sha256_compress(ctx->h, data);
        data += 64U;
        len  -= 64U;
    }

    if (len > 0U) {
        memcpy(ctx->block, data, len);
        ctx->block_used = len;
    }
}

static void sv5_sha256_final(sv5_sha256_ctx *ctx, uint8_t out[32])
{
    uint64_t total_bits = ctx->total_len << 3;
    size_t i;

    ctx->block[ctx->block_used++] = 0x80U;
    if (ctx->block_used > 56U) {
        memset(ctx->block + ctx->block_used, 0, 64U - ctx->block_used);
        sv5_sha256_compress(ctx->h, ctx->block);
        ctx->block_used = 0U;
    }
    memset(ctx->block + ctx->block_used, 0, 56U - ctx->block_used);
    sv5_store_be64(ctx->block + 56U, total_bits);
    sv5_sha256_compress(ctx->h, ctx->block);

    for (i = 0; i < 8U; ++i) {
        sv5_store_be32(out + (i * 4U), ctx->h[i]);
    }
    crypto_wipe(ctx, sizeof(*ctx));
}

void sv5_sha256(const uint8_t *m, size_t n, uint8_t out[32])
{
    sv5_sha256_ctx ctx;
    sv5_sha256_init(&ctx);
    sv5_sha256_update(&ctx, m, n);
    sv5_sha256_final(&ctx, out);
}

/* ------------------------------------------------------------------------- */
/* HMAC-SHA256 (RFC 2104)                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    sv5_sha256_ctx inner;
    uint8_t opad[64];
} sv5_hmac_ctx;

static void sv5_hmac_init(sv5_hmac_ctx *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t kblk[64];
    uint8_t ipad[64];
    size_t i;

    memset(kblk, 0, sizeof(kblk));
    if (key_len > 64U) {
        sv5_sha256(key, key_len, kblk);
    } else if (key_len > 0U && key != NULL) {
        memcpy(kblk, key, key_len);
    }

    for (i = 0; i < 64U; ++i) {
        ipad[i]      = (uint8_t)(kblk[i] ^ 0x36U);
        ctx->opad[i] = (uint8_t)(kblk[i] ^ 0x5cU);
    }

    sv5_sha256_init(&ctx->inner);
    sv5_sha256_update(&ctx->inner, ipad, sizeof(ipad));

    crypto_wipe(kblk, sizeof(kblk));
    crypto_wipe(ipad, sizeof(ipad));
}

static void sv5_hmac_update(sv5_hmac_ctx *ctx, const uint8_t *data, size_t len)
{
    sv5_sha256_update(&ctx->inner, data, len);
}

static void sv5_hmac_final(sv5_hmac_ctx *ctx, uint8_t out[32])
{
    uint8_t inner_digest[32];
    sv5_sha256_ctx outer;

    sv5_sha256_final(&ctx->inner, inner_digest);

    sv5_sha256_init(&outer);
    sv5_sha256_update(&outer, ctx->opad, sizeof(ctx->opad));
    sv5_sha256_update(&outer, inner_digest, sizeof(inner_digest));
    sv5_sha256_final(&outer, out);

    crypto_wipe(inner_digest, sizeof(inner_digest));
    crypto_wipe(ctx, sizeof(*ctx));
}

void sv5_hmac_sha256(const uint8_t *k, size_t kn,
                     const uint8_t *m, size_t n,
                     uint8_t out[32])
{
    sv5_hmac_ctx ctx;
    sv5_hmac_init(&ctx, k, kn);
    sv5_hmac_update(&ctx, m, n);
    sv5_hmac_final(&ctx, out);
}

/* ------------------------------------------------------------------------- */
/* HKDF-SHA256 (RFC 5869) & PSK derivation                                   */
/* ------------------------------------------------------------------------- */

int sv5_hkdf_sha256(const uint8_t *ikm, size_t ikm_n,
                    const uint8_t *salt, size_t salt_n,
                    const uint8_t *info, size_t info_n,
                    uint8_t *out, size_t out_n)
{
    static const uint8_t zero_salt[32] = {0};
    uint8_t prk[32];
    uint8_t prev[32];
    size_t prev_len = 0U;
    size_t written  = 0U;
    uint8_t counter = 1U;

    if (out == NULL || out_n == 0U || out_n > (255U * 32U)) {
        return -1;
    }
    if ((ikm == NULL && ikm_n > 0U) ||
        (salt == NULL && salt_n > 0U) ||
        (info == NULL && info_n > 0U)) {
        return -1;
    }

    if (salt == NULL || salt_n == 0U) {
        sv5_hmac_sha256(zero_salt, sizeof(zero_salt), ikm, ikm_n, prk);
    } else {
        sv5_hmac_sha256(salt, salt_n, ikm, ikm_n, prk);
    }

    while (written < out_n) {
        sv5_hmac_ctx hctx;
        size_t take = out_n - written;
        if (take > 32U) {
            take = 32U;
        }

        sv5_hmac_init(&hctx, prk, sizeof(prk));
        if (prev_len > 0U) {
            sv5_hmac_update(&hctx, prev, prev_len);
        }
        if (info_n > 0U) {
            sv5_hmac_update(&hctx, info, info_n);
        }
        sv5_hmac_update(&hctx, &counter, 1U);
        sv5_hmac_final(&hctx, prev);

        memcpy(out + written, prev, take);
        written += take;
        prev_len = 32U;
        counter++;
    }

    crypto_wipe(prk, sizeof(prk));
    crypto_wipe(prev, sizeof(prev));
    return 0;
}

void sv5_psk_from_token(const char *token, uint8_t psk[32])
{
    size_t len = (token != NULL) ? strlen(token) : 0U;
    const uint8_t *ikm = (token != NULL) ? (const uint8_t *)token : (const uint8_t *)"";
    (void)sv5_hkdf_sha256(ikm, len, NULL, 0U,
                          (const uint8_t *)SV5_INFO_PSK, sizeof(SV5_INFO_PSK) - 1U,
                          psk, 32U);
}

/* ------------------------------------------------------------------------- */
/* Handshake helpers                                                         */
/* ------------------------------------------------------------------------- */

static void sv5_compute_confirm_mac(const uint8_t conf[32],
                                    uint8_t role_tag,
                                    const uint8_t transcript[96],
                                    uint8_t mac_out[32])
{
    sv5_hmac_ctx hctx;
    sv5_hmac_init(&hctx, conf, 32U);
    sv5_hmac_update(&hctx, &role_tag, 1U);
    sv5_hmac_update(&hctx, transcript, 96U);
    sv5_hmac_final(&hctx, mac_out);
}

static int sv5_is_all_zero32(const uint8_t buf[32])
{
    static const uint8_t zeros[32] = {0};
    return crypto_verify32(buf, zeros) == 0;
}

static int sv5_derive_session(int role,
                              const uint8_t *agent_id, size_t agent_len,
                              const uint8_t transcript[96],
                              const uint8_t shared[32],
                              sv5_session *out)
{
    uint8_t thash[32];
    uint8_t key_ab[32];
    uint8_t key_ba[32];
    int rc = 0;

    sv5_sha256(transcript, 96U, thash);

    if (sv5_hkdf_sha256(shared, 32U, thash, 32U,
                        (const uint8_t *)SV5_INFO_AB, sizeof(SV5_INFO_AB) - 1U,
                        key_ab, 32U) != 0 ||
        sv5_hkdf_sha256(shared, 32U, thash, 32U,
                        (const uint8_t *)SV5_INFO_BA, sizeof(SV5_INFO_BA) - 1U,
                        key_ba, 32U) != 0) {
        rc = -1;
    } else {
        memset(out, 0, sizeof(*out));
        out->role = role;
        memcpy(out->agent_id, agent_id, agent_len);
        out->agent_len = agent_len;
        memcpy(out->session_id, thash, 16U);

        if (role == 'A') {
            memcpy(out->send_key, key_ab, 32U);
            memcpy(out->recv_key, key_ba, 32U);
        } else {
            memcpy(out->send_key, key_ba, 32U);
            memcpy(out->recv_key, key_ab, 32U);
        }
        out->send_n         = 0U;
        out->recv_n         = 0U;
        out->bytes_sent     = 0U;
        out->bytes_received = 0U;
    }

    crypto_wipe(thash, sizeof(thash));
    crypto_wipe(key_ab, sizeof(key_ab));
    crypto_wipe(key_ba, sizeof(key_ba));
    return rc;
}

int sv5_hello_a(const uint8_t psk[32],
                const uint8_t na[16],
                const uint8_t ea[32],
                sv5_init_state *st,
                uint8_t msg1[48])
{
    if (psk == NULL || na == NULL || ea == NULL || st == NULL || msg1 == NULL) {
        return -1;
    }

    memcpy(st->ea, ea, 32U);
    memcpy(st->na, na, 16U);
    crypto_x25519_public_key(st->EA, ea);

    memcpy(msg1, na, 16U);
    memcpy(msg1 + 16U, st->EA, 32U);
    return 0;
}

int sv5_answer_b(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const uint8_t msg1[48],
                 const uint8_t nb[16],
                 const uint8_t eb[32],
                 sv5_resp_state *st,
                 uint8_t msg2[80])
{
    uint8_t eb_pub[32];
    uint8_t conf[32];
    uint8_t mac_b[32];
    int rc = 0;

    if (psk == NULL || agent_id == NULL || agent_len < 1U || agent_len > 64U ||
        msg1 == NULL || nb == NULL || eb == NULL || st == NULL || msg2 == NULL) {
        return -1;
    }

    crypto_x25519_public_key(eb_pub, eb);

    memcpy(st->eb, eb, 32U);
    memcpy(st->EA, msg1 + 16U, 32U);

    memcpy(st->transcript + 0U,  msg1,       16U); /* na */
    memcpy(st->transcript + 16U, nb,         16U); /* nb */
    memcpy(st->transcript + 32U, msg1 + 16U, 32U); /* EA */
    memcpy(st->transcript + 64U, eb_pub,     32U); /* EB */

    if (sv5_hkdf_sha256(psk, 32U, NULL, 0U,
                        (const uint8_t *)SV5_INFO_CONFIRM, sizeof(SV5_INFO_CONFIRM) - 1U,
                        conf, sizeof(conf)) != 0) {
        rc = -1;
    } else {
        sv5_compute_confirm_mac(conf, (uint8_t)'B', st->transcript, mac_b);
        memcpy(msg2 + 0U,  nb,     16U);
        memcpy(msg2 + 16U, eb_pub, 32U);
        memcpy(msg2 + 48U, mac_b,  32U);
    }

    crypto_wipe(conf, sizeof(conf));
    crypto_wipe(mac_b, sizeof(mac_b));
    return rc;
}

int sv5_finish_a(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const sv5_init_state *st,
                 const uint8_t msg2[80],
                 sv5_session *out,
                 uint8_t msg3[32])
{
    uint8_t transcript[96];
    uint8_t conf[32];
    uint8_t expected_mac_b[32];
    uint8_t shared[32];
    uint8_t ea_local[32];
    int rc = -1;

    if (psk == NULL || agent_id == NULL || agent_len < 1U || agent_len > 64U ||
        st == NULL || msg2 == NULL || out == NULL || msg3 == NULL) {
        return -1;
    }

    memcpy(transcript + 0U,  st->na,     16U); /* na */
    memcpy(transcript + 16U, msg2,       16U); /* nb */
    memcpy(transcript + 32U, st->EA,     32U); /* EA */
    memcpy(transcript + 64U, msg2 + 16U, 32U); /* EB */
    memcpy(ea_local, st->ea, 32U);

    if (sv5_hkdf_sha256(psk, 32U, NULL, 0U,
                        (const uint8_t *)SV5_INFO_CONFIRM, sizeof(SV5_INFO_CONFIRM) - 1U,
                        conf, sizeof(conf)) != 0) {
        goto cleanup;
    }

    sv5_compute_confirm_mac(conf, (uint8_t)'B', transcript, expected_mac_b);
    if (crypto_verify32(expected_mac_b, msg2 + 48U) != 0) {
        goto cleanup;
    }

    crypto_x25519(shared, ea_local, msg2 + 16U);
    if (sv5_is_all_zero32(shared)) {
        goto cleanup;
    }

    if (sv5_derive_session('A', agent_id, agent_len, transcript, shared, out) != 0) {
        goto cleanup;
    }

    sv5_compute_confirm_mac(conf, (uint8_t)'A', transcript, msg3);
    rc = 0;

cleanup:
    crypto_wipe(ea_local, sizeof(ea_local));
    crypto_wipe(shared, sizeof(shared));
    crypto_wipe(conf, sizeof(conf));
    crypto_wipe(expected_mac_b, sizeof(expected_mac_b));
    crypto_wipe(transcript, sizeof(transcript));
    return rc;
}

int sv5_finish_b(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const sv5_resp_state *st,
                 const uint8_t msg3[32],
                 sv5_session *out)
{
    uint8_t conf[32];
    uint8_t expected_mac_a[32];
    uint8_t shared[32];
    uint8_t eb_local[32];
    int rc = -1;

    if (psk == NULL || agent_id == NULL || agent_len < 1U || agent_len > 64U ||
        st == NULL || msg3 == NULL || out == NULL) {
        return -1;
    }

    memcpy(eb_local, st->eb, 32U);

    if (sv5_hkdf_sha256(psk, 32U, NULL, 0U,
                        (const uint8_t *)SV5_INFO_CONFIRM, sizeof(SV5_INFO_CONFIRM) - 1U,
                        conf, sizeof(conf)) != 0) {
        goto cleanup;
    }

    sv5_compute_confirm_mac(conf, (uint8_t)'A', st->transcript, expected_mac_a);
    if (crypto_verify32(expected_mac_a, msg3) != 0) {
        goto cleanup;
    }

    crypto_x25519(shared, eb_local, st->EA);
    if (sv5_is_all_zero32(shared)) {
        goto cleanup;
    }

    if (sv5_derive_session('B', agent_id, agent_len, st->transcript, shared, out) != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    crypto_wipe(eb_local, sizeof(eb_local));
    crypto_wipe(shared, sizeof(shared));
    crypto_wipe(conf, sizeof(conf));
    crypto_wipe(expected_mac_a, sizeof(expected_mac_a));
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Record layer                                                              */
/* ------------------------------------------------------------------------- */

static void sv5_build_nonce(uint8_t nonce[24], int sender_role, uint64_t counter)
{
    const char *prefix = (sender_role == 'A') ? SV5_DIR_A : SV5_DIR_B;
    memcpy(nonce, prefix, 4U);
    memset(nonce + 4U, 0, 12U);
    sv5_store_be64(nonce + 16U, counter);
}

static size_t sv5_build_ad(uint8_t ad[90],
                           const sv5_session *s,
                           int sender_role,
                           uint64_t counter)
{
    size_t pos = 0U;
    ad[pos++] = (uint8_t)s->agent_len;
    memcpy(ad + pos, s->agent_id, s->agent_len);
    pos += s->agent_len;
    memcpy(ad + pos, s->session_id, 16U);
    pos += 16U;
    ad[pos++] = (uint8_t)sender_role;
    sv5_store_be64(ad + pos, counter);
    pos += 8U;
    return pos;
}

int sv5_seal(sv5_session *s, const uint8_t *pt, size_t n, uint8_t *frame)
{
    uint8_t nonce[24];
    uint8_t ad[90];
    size_t ad_len;
    const uint8_t dummy = 0U;
    const uint8_t *pt_ptr;

    if (s == NULL || frame == NULL) {
        return -1;
    }
    if (n > 0U && pt == NULL) {
        return -1;
    }
    if ((s->role != 'A' && s->role != 'B') ||
        s->agent_len < 1U || s->agent_len > 64U) {
        return -1;
    }
    if (n > SV5_MAX_PLAINTEXT || s->send_n >= SV5_MAX_FRAMES) {
        return -1;
    }

    sv5_store_be64(frame, s->send_n);
    sv5_build_nonce(nonce, s->role, s->send_n);
    ad_len = sv5_build_ad(ad, s, s->role, s->send_n);

    pt_ptr = (n > 0U) ? pt : &dummy;
    crypto_aead_lock(frame + 8U,
                     frame + 8U + n,
                     s->send_key,
                     nonce,
                     ad, ad_len,
                     pt_ptr, n);

    s->send_n++;
    s->bytes_sent += (uint64_t)(n + SV5_OVERHEAD);

    crypto_wipe(nonce, sizeof(nonce));
    crypto_wipe(ad, sizeof(ad));
    return 0;
}

int sv5_open(sv5_session *s, const uint8_t *frame, size_t fn, uint8_t *pt)
{
    uint8_t nonce[24];
    uint8_t ad[90];
    size_t ad_len;
    size_t pt_len;
    uint64_t ctr;
    int sender_role;
    uint8_t dummy = 0U;
    uint8_t *pt_ptr;
    int ok;

    if (s == NULL || frame == NULL) {
        return -1;
    }
    if ((s->role != 'A' && s->role != 'B') ||
        s->agent_len < 1U || s->agent_len > 64U) {
        return -1;
    }
    if (fn < SV5_OVERHEAD || fn > (SV5_MAX_PLAINTEXT + SV5_OVERHEAD)) {
        return -1;
    }
    if (s->recv_n >= SV5_MAX_FRAMES) {
        return -1;
    }

    pt_len = fn - SV5_OVERHEAD;
    if (pt_len > 0U && pt == NULL) {
        return -1;
    }

    ctr = sv5_load_be64(frame);
    if (ctr != s->recv_n) {
        return -1;
    }

    sender_role = (s->role == 'A') ? 'B' : 'A';
    sv5_build_nonce(nonce, sender_role, ctr);
    ad_len = sv5_build_ad(ad, s, sender_role, ctr);

    pt_ptr = (pt_len > 0U) ? pt : &dummy;
    ok = crypto_aead_unlock(pt_ptr,
                            frame + 8U + pt_len,
                            s->recv_key,
                            nonce,
                            ad, ad_len,
                            frame + 8U, pt_len);

    crypto_wipe(nonce, sizeof(nonce));
    crypto_wipe(ad, sizeof(ad));

    if (ok != 0) {
        return -1;
    }

    s->recv_n++;
    s->bytes_received += (uint64_t)fn;
    return 0;
}

void sv5_wipe(sv5_session *s)
{
    if (s != NULL) {
        crypto_wipe(s, sizeof(*s));
    }
}

/* ------------------------------------------------------------------------- */
/* Self-test                                                                 */
/* ------------------------------------------------------------------------- */

int sv5_selftest(void)
{
    /* 1. SHA-256("abc") */
    {
        static const uint8_t msg[3] = { 'a', 'b', 'c' };
        static const uint8_t expected[32] = {
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
            0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
            0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
        };
        uint8_t digest[32];
        sv5_sha256(msg, sizeof(msg), digest);
        if (crypto_verify32(digest, expected) != 0) {
            return -1;
        }
    }

    /* 2. RFC 4231 test case 2 (HMAC-SHA256 "Jefe") */
    {
        static const uint8_t key[4] = { 'J', 'e', 'f', 'e' };
        static const char data[] = "what do ya want for nothing?";
        static const uint8_t expected[32] = {
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
        };
        uint8_t mac[32];
        sv5_hmac_sha256(key, sizeof(key),
                        (const uint8_t *)data, sizeof(data) - 1U,
                        mac);
        if (crypto_verify32(mac, expected) != 0) {
            return -1;
        }
    }

    /* 3. RFC 5869 test case 1 (HKDF-SHA256) */
    {
        static const uint8_t ikm[22] = {
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
            0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
        };
        static const uint8_t salt[13] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c
        };
        static const uint8_t info[10] = {
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
            0xf8, 0xf9
        };
        static const uint8_t expected[42] = {
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
            0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
            0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
            0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
            0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
            0x58, 0x65
        };
        uint8_t okm[42];
        if (sv5_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                            info, sizeof(info), okm, sizeof(okm)) != 0) {
            return -1;
        }
        if (memcmp(okm, expected, sizeof(expected)) != 0) {
            return -1;
        }
    }

    /* 4. RFC 7748 section 6.1 (X25519 Alice/Bob) */
    {
        static const uint8_t alice_sk[32] = {
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
            0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
            0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
            0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
        };
        static const uint8_t alice_pk_exp[32] = {
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
            0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
            0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
            0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
        };
        static const uint8_t bob_sk[32] = {
            0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
            0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
            0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
            0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
        };
        static const uint8_t bob_pk_exp[32] = {
            0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
            0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
            0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
            0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
        };
        static const uint8_t shared_exp[32] = {
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
            0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
            0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
            0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
        };
        uint8_t alice_pk[32], bob_pk[32], sh1[32], sh2[32];

        crypto_x25519_public_key(alice_pk, alice_sk);
        crypto_x25519_public_key(bob_pk, bob_sk);
        crypto_x25519(sh1, alice_sk, bob_pk);
        crypto_x25519(sh2, bob_sk, alice_pk);

        if (crypto_verify32(alice_pk, alice_pk_exp) != 0 ||
            crypto_verify32(bob_pk, bob_pk_exp) != 0 ||
            crypto_verify32(sh1, shared_exp) != 0 ||
            crypto_verify32(sh2, shared_exp) != 0) {
            crypto_wipe(sh1, sizeof(sh1));
            crypto_wipe(sh2, sizeof(sh2));
            return -1;
        }
        crypto_wipe(sh1, sizeof(sh1));
        crypto_wipe(sh2, sizeof(sh2));
    }

    /* 5. Full deterministic v5 round trip (A->B, B->A, tampered reject) */
    {
        static const uint8_t na[16] = {
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
        };
        static const uint8_t nb[16] = {
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
        };
        static const uint8_t ea[32] = {
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
            0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
        };
        static const uint8_t eb[32] = {
            0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
            0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50,
            0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
            0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60
        };
        static const char agent[]  = "selftest-agent";
        static const char msg_ab[] = "ping-from-A";
        static const char msg_ba[] = "pong-from-B";
        const size_t agent_len = sizeof(agent) - 1U;
        const size_t ab_len    = sizeof(msg_ab) - 1U;
        const size_t ba_len    = sizeof(msg_ba) - 1U;

        uint8_t psk[32];
        sv5_init_state st_a;
        sv5_resp_state st_b;
        sv5_session sess_a, sess_b;
        uint8_t msg1[SV5_MSG1_LEN];
        uint8_t msg2[SV5_MSG2_LEN];
        uint8_t msg3[SV5_MSG3_LEN];
        uint8_t frame[11U + SV5_OVERHEAD];
        uint8_t opened[11U];
        int ok = 0;

        sv5_psk_from_token("selftest-token", psk);

        if (sv5_hello_a(psk, na, ea, &st_a, msg1) == 0 &&
            sv5_answer_b(psk, (const uint8_t *)agent, agent_len, msg1, nb, eb, &st_b, msg2) == 0 &&
            sv5_finish_a(psk, (const uint8_t *)agent, agent_len, &st_a, msg2, &sess_a, msg3) == 0 &&
            sv5_finish_b(psk, (const uint8_t *)agent, agent_len, &st_b, msg3, &sess_b) == 0) {
            if (memcmp(sess_a.session_id, sess_b.session_id, 16U) == 0 &&
                crypto_verify32(sess_a.send_key, sess_b.recv_key) == 0 &&
                crypto_verify32(sess_a.recv_key, sess_b.send_key) == 0) {
                /* A -> B */
                if (sv5_seal(&sess_a, (const uint8_t *)msg_ab, ab_len, frame) == 0 &&
                    sv5_open(&sess_b, frame, ab_len + SV5_OVERHEAD, opened) == 0 &&
                    memcmp(opened, msg_ab, ab_len) == 0) {
                    /* B -> A */
                    if (sv5_seal(&sess_b, (const uint8_t *)msg_ba, ba_len, frame) == 0 &&
                        sv5_open(&sess_a, frame, ba_len + SV5_OVERHEAD, opened) == 0 &&
                        memcmp(opened, msg_ba, ba_len) == 0) {
                        /* Tampered A -> B must fail and leave recv_n unchanged */
                        if (sv5_seal(&sess_a, (const uint8_t *)msg_ab, ab_len, frame) == 0) {
                            frame[ab_len + SV5_OVERHEAD - 1U] ^= 0x01U;
                            if (sv5_open(&sess_b, frame, ab_len + SV5_OVERHEAD, opened) != 0 &&
                                sess_b.recv_n == 1U) {
                                ok = 1;
                            }
                        }
                    }
                }
            }
            sv5_wipe(&sess_a);
            sv5_wipe(&sess_b);
        }

        crypto_wipe(&st_a, sizeof(st_a));
        crypto_wipe(&st_b, sizeof(st_b));
        crypto_wipe(psk, sizeof(psk));

        if (!ok) {
            return -1;
        }
    }

    return 0;
}
