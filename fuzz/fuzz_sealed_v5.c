/* libFuzzer target for the v5 sealed channel (sealed_v5.c): handshake messages and records
 * from an attacker on the LAN. The first input byte picks the entry point.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -I. -Ithird_party/monocypher \
 *         fuzz/fuzz_sealed_v5.c sealed_v5.c third_party/monocypher/monocypher.c -o fuzz_sealed_v5
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "sealed_v5.h"

static uint8_t g_psk[32];
static const uint8_t g_aid[] = "fuzz-agent";
#define AID_LEN (sizeof(g_aid) - 1)
static sv5_init_state g_ist;
static sv5_resp_state g_rst;
static sv5_session g_a, g_b;   /* a live session pair, built once */

static void setup(void)
{
    static int done;
    uint8_t na[16], ea[32], nb[16], eb[32], m1[48], m2[80], m3[32];
    if (done) return;
    done = 1;
    sv5_psk_from_token("fuzz_psk_0123456789abcdef", g_psk);
    for (int i = 0; i < 16; i++) { na[i] = (uint8_t)i; nb[i] = (uint8_t)(0x40 + i); }
    for (int i = 0; i < 32; i++) { ea[i] = (uint8_t)(0x80 + i); eb[i] = (uint8_t)(0xC0 ^ i); }
    if (sv5_hello_a(g_psk, na, ea, &g_ist, m1) != 0 ||
        sv5_answer_b(g_psk, g_aid, AID_LEN, m1, nb, eb, &g_rst, m2) != 0 ||
        sv5_finish_a(g_psk, g_aid, AID_LEN, &g_ist, m2, &g_a, m3) != 0 ||
        sv5_finish_b(g_psk, g_aid, AID_LEN, &g_rst, m3, &g_b) != 0)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    setup();
    if (size < 1) return 0;
    uint8_t sel = data[0];
    data++; size--;
    switch (sel % 5) {
    case 0: {               /* arbitrary record into a live session: must be rejected, never read out of bounds */
        sv5_session s = g_b;
        uint8_t *pt = (uint8_t *)malloc(size + 1);
        if (sv5_open(&s, data, size, pt) == 0) abort();   /* forging a record needs the session key */
        free(pt);
        break;
    }
    case 1: {               /* round trip of any plaintext; a one-bit flip must then be rejected */
        sv5_session a = g_a, b = g_b, b2 = g_b;
        size_t fn = size + SV5_OVERHEAD;
        uint8_t *f = (uint8_t *)malloc(fn), *pt = (uint8_t *)malloc(size + 1);
        if (sv5_seal(&a, data, size, f) != 0) abort();
        if (sv5_open(&b, f, fn, pt) != 0 || (size && memcmp(pt, data, size) != 0)) abort();
        f[(size * 7 + sel) % fn] ^= (uint8_t)(1u << (sel % 8));
        if (sv5_open(&b2, f, fn, pt) == 0) abort();
        free(f); free(pt);
        break;
    }
    case 2: {               /* hostile msg1 at the responder */
        uint8_t m1[48] = {0}, nb[16] = {1}, eb[32] = {2}, m2[80];
        sv5_resp_state st;
        memcpy(m1, data, size < 48 ? size : 48);
        (void)sv5_answer_b(g_psk, g_aid, AID_LEN, m1, nb, eb, &st, m2);
        break;
    }
    case 3: {               /* hostile msg2 at the initiator: must never yield a session */
        uint8_t m2[80] = {0}, m3[32];
        sv5_session out;
        memcpy(m2, data, size < 80 ? size : 80);
        if (sv5_finish_a(g_psk, g_aid, AID_LEN, &g_ist, m2, &out, m3) == 0 && size >= 80) {
            /* only the genuine msg2 can succeed; anything else is a forgery */
            uint8_t na[16], ea[32], nb[16], eb[32], m1[48], good[80];
            sv5_init_state ist; sv5_resp_state rst;
            for (int i = 0; i < 16; i++) { na[i] = (uint8_t)i; nb[i] = (uint8_t)(0x40 + i); }
            for (int i = 0; i < 32; i++) { ea[i] = (uint8_t)(0x80 + i); eb[i] = (uint8_t)(0xC0 ^ i); }
            sv5_hello_a(g_psk, na, ea, &ist, m1);
            sv5_answer_b(g_psk, g_aid, AID_LEN, m1, nb, eb, &rst, good);
            if (memcmp(good, m2, 80) != 0) abort();
        }
        break;
    }
    case 4: {               /* hostile msg3 at the responder */
        uint8_t m3[32] = {0};
        sv5_session out;
        memcpy(m3, data, size < 32 ? size : 32);
        (void)sv5_finish_b(g_psk, g_aid, AID_LEN, &g_rst, m3, &out);
        break;
    }
    }
    return 0;
}
