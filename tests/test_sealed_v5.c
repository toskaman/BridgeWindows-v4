#include "../sealed_v5.h"
#include "sealed_v5_vectors.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TEST_MAX_PT (1024U * 1024U)

static uint8_t g_frame_buf[TEST_MAX_PT + SV5_OVERHEAD];
static uint8_t g_pt_buf[TEST_MAX_PT];

static int g_total = 0;
static int g_passed = 0;

static void check(int cond, const char *name)
{
    g_total++;
    if (cond) {
        g_passed++;
    } else {
        fprintf(stderr, "FAIL: %s\n", name);
    }
}

static int establish_case(const v5vec_case *vc,
                          sv5_session *sess_a,
                          sv5_session *sess_b)
{
    uint8_t psk[32];
    sv5_init_state st_a;
    sv5_resp_state st_b;
    uint8_t msg1[SV5_MSG1_LEN];
    uint8_t msg2[SV5_MSG2_LEN];
    uint8_t msg3[SV5_MSG3_LEN];
    size_t agent_len = strlen(vc->agent_id);

    sv5_psk_from_token(vc->token, psk);
    if (sv5_hello_a(psk, vc->na, vc->ea, &st_a, msg1) != 0) {
        return -1;
    }
    if (sv5_answer_b(psk, (const uint8_t *)vc->agent_id, agent_len,
                     msg1, vc->nb, vc->eb, &st_b, msg2) != 0) {
        return -1;
    }
    if (sv5_finish_a(psk, (const uint8_t *)vc->agent_id, agent_len,
                     &st_a, msg2, sess_a, msg3) != 0) {
        return -1;
    }
    if (sv5_finish_b(psk, (const uint8_t *)vc->agent_id, agent_len,
                     &st_b, msg3, sess_b) != 0) {
        return -1;
    }
    return 0;
}

static void run_vector_case(int idx, const v5vec_case *vc)
{
    uint8_t psk[32];
    sv5_init_state st_a;
    sv5_resp_state st_b;
    sv5_session sess_a, sess_b;
    uint8_t msg1[SV5_MSG1_LEN];
    uint8_t msg2[SV5_MSG2_LEN];
    uint8_t msg3[SV5_MSG3_LEN];
    size_t agent_len = strlen(vc->agent_id);
    size_t r;
    char label[96];

    sv5_psk_from_token(vc->token, psk);
    snprintf(label, sizeof(label), "case[%d] psk_from_token", idx);
    check(memcmp(psk, vc->psk, 32U) == 0, label);

    snprintf(label, sizeof(label), "case[%d] hello_a", idx);
    check(sv5_hello_a(psk, vc->na, vc->ea, &st_a, msg1) == 0 &&
          memcmp(msg1, vc->msg1, SV5_MSG1_LEN) == 0, label);

    snprintf(label, sizeof(label), "case[%d] answer_b", idx);
    check(sv5_answer_b(psk, (const uint8_t *)vc->agent_id, agent_len,
                       msg1, vc->nb, vc->eb, &st_b, msg2) == 0 &&
          memcmp(msg2, vc->msg2, SV5_MSG2_LEN) == 0, label);

    snprintf(label, sizeof(label), "case[%d] finish_a", idx);
    check(sv5_finish_a(psk, (const uint8_t *)vc->agent_id, agent_len,
                       &st_a, msg2, &sess_a, msg3) == 0 &&
          memcmp(msg3, vc->msg3, SV5_MSG3_LEN) == 0, label);

    snprintf(label, sizeof(label), "case[%d] finish_b", idx);
    check(sv5_finish_b(psk, (const uint8_t *)vc->agent_id, agent_len,
                       &st_b, msg3, &sess_b) == 0, label);

    snprintf(label, sizeof(label), "case[%d] session_id and keys", idx);
    check(sess_a.role == 'A' && sess_b.role == 'B' &&
          memcmp(sess_a.session_id, vc->session_id, 16U) == 0 &&
          memcmp(sess_b.session_id, vc->session_id, 16U) == 0 &&
          memcmp(sess_a.send_key, vc->key_ab, 32U) == 0 &&
          memcmp(sess_a.recv_key, vc->key_ba, 32U) == 0 &&
          memcmp(sess_b.send_key, vc->key_ba, 32U) == 0 &&
          memcmp(sess_b.recv_key, vc->key_ab, 32U) == 0 &&
          sess_a.send_n == 0U && sess_a.recv_n == 0U &&
          sess_b.send_n == 0U && sess_b.recv_n == 0U, label);

    for (r = 0; r < vc->nrecs; ++r) {
        const v5vec_rec *rec = &vc->recs[r];
        sv5_session *sender   = rec->dir_ab ? &sess_a : &sess_b;
        sv5_session *receiver = rec->dir_ab ? &sess_b : &sess_a;
        int ok = 0;

        if (rec->pt_len <= TEST_MAX_PT &&
            rec->frame_len == rec->pt_len + SV5_OVERHEAD) {
            if (sv5_seal(sender, rec->pt, rec->pt_len, g_frame_buf) == 0 &&
                memcmp(g_frame_buf, rec->frame, rec->frame_len) == 0 &&
                sv5_open(receiver, g_frame_buf, rec->frame_len, g_pt_buf) == 0 &&
                (rec->pt_len == 0U || memcmp(g_pt_buf, rec->pt, rec->pt_len) == 0)) {
                ok = 1;
            }
        }

        snprintf(label, sizeof(label), "case[%d] rec[%lu]", idx, (unsigned long)r);
        check(ok, label);
    }

    sv5_wipe(&sess_a);
    sv5_wipe(&sess_b);
}

static void run_negative_and_edge_tests(void)
{
    const v5vec_case *c0 = &V5_CASES[0];
    size_t agent_len = strlen(c0->agent_id);

    /* 1. finish_a with V5_NEG_MSG2_BAD_MAC fails */
    {
        sv5_init_state st_a;
        sv5_session sess_a;
        uint8_t msg1[SV5_MSG1_LEN];
        uint8_t msg3[SV5_MSG3_LEN];
        int ok = (sv5_hello_a(c0->psk, c0->na, c0->ea, &st_a, msg1) == 0 &&
                  sv5_finish_a(c0->psk, (const uint8_t *)c0->agent_id, agent_len,
                               &st_a, V5_NEG_MSG2_BAD_MAC, &sess_a, msg3) != 0);
        check(ok, "neg: finish_a rejects V5_NEG_MSG2_BAD_MAC");
    }

    /* 2. B using V5_NEG_WRONG_TOKEN makes finish_a fail */
    {
        uint8_t wrong_psk[32];
        sv5_init_state st_a;
        sv5_resp_state st_b;
        sv5_session sess_a;
        uint8_t msg1[SV5_MSG1_LEN];
        uint8_t msg2_wrong[SV5_MSG2_LEN];
        uint8_t msg3[SV5_MSG3_LEN];
        int ok;

        sv5_psk_from_token(V5_NEG_WRONG_TOKEN, wrong_psk);
        ok = (sv5_hello_a(c0->psk, c0->na, c0->ea, &st_a, msg1) == 0 &&
              sv5_answer_b(wrong_psk, (const uint8_t *)c0->agent_id, agent_len,
                           msg1, c0->nb, c0->eb, &st_b, msg2_wrong) == 0 &&
              sv5_finish_a(c0->psk, (const uint8_t *)c0->agent_id, agent_len,
                           &st_a, msg2_wrong, &sess_a, msg3) != 0);
        check(ok, "neg: wrong token on B rejected by finish_a");
    }

    /* 3. Fresh B session opening V5_NEG_RECORD_TAMPERED fails */
    {
        sv5_session sess_a, sess_b;
        int ok = 0;
        if (establish_case(c0, &sess_a, &sess_b) == 0) {
            size_t tlen = (size_t)V5_NEG_RECORD_TAMPERED_LEN;
            if (tlen >= SV5_OVERHEAD && (tlen - SV5_OVERHEAD) <= TEST_MAX_PT) {
                if (sv5_open(&sess_b, V5_NEG_RECORD_TAMPERED, tlen, g_pt_buf) != 0 &&
                    sess_b.recv_n == 0U && sess_b.bytes_received == 0U) {
                    ok = 1;
                }
            }
            sv5_wipe(&sess_a);
            sv5_wipe(&sess_b);
        }
        check(ok, "neg: tampered record rejected by fresh B session");
    }

    /* 4. Opening case 0 records[0] twice fails the second time (replay) */
    {
        sv5_session sess_a, sess_b;
        const v5vec_rec *rec0 = &c0->recs[0];
        int ok = 0;
        if (establish_case(c0, &sess_a, &sess_b) == 0 &&
            rec0->pt_len <= TEST_MAX_PT) {
            sv5_session *receiver = rec0->dir_ab ? &sess_b : &sess_a;
            if (sv5_open(receiver, rec0->frame, rec0->frame_len, g_pt_buf) == 0 &&
                (rec0->pt_len == 0U || memcmp(g_pt_buf, rec0->pt, rec0->pt_len) == 0) &&
                receiver->recv_n == 1U &&
                sv5_open(receiver, rec0->frame, rec0->frame_len, g_pt_buf) != 0 &&
                receiver->recv_n == 1U) {
                ok = 1;
            }
            sv5_wipe(&sess_a);
            sv5_wipe(&sess_b);
        }
        check(ok, "neg: replaying records[0] fails on second open");
    }

    /* 5. Empty plaintext seal/open works in both directions */
    {
        sv5_session sess_a, sess_b;
        uint8_t empty_frame[SV5_OVERHEAD];
        int ok = 0;
        if (establish_case(c0, &sess_a, &sess_b) == 0) {
            if (sv5_seal(&sess_a, NULL, 0U, empty_frame) == 0 &&
                sv5_open(&sess_b, empty_frame, sizeof(empty_frame), NULL) == 0 &&
                sess_a.send_n == 1U && sess_b.recv_n == 1U &&
                sess_a.bytes_sent == SV5_OVERHEAD &&
                sess_b.bytes_received == SV5_OVERHEAD &&
                sv5_seal(&sess_b, g_pt_buf, 0U, empty_frame) == 0 &&
                sv5_open(&sess_a, empty_frame, sizeof(empty_frame), g_pt_buf) == 0 &&
                sess_b.send_n == 1U && sess_a.recv_n == 1U) {
                ok = 1;
            }
            sv5_wipe(&sess_a);
            sv5_wipe(&sess_b);
        }
        check(ok, "edge: empty plaintext seal/open works both ways");
    }

    /* 6. Built-in self-test */
    check(sv5_selftest() == 0, "sv5_selftest");
}

int main(void)
{
    int i;
    for (i = 0; i < V5_NCASES; ++i) {
        run_vector_case(i, &V5_CASES[i]);
    }

    run_negative_and_edge_tests();

    if (g_passed == g_total) {
        printf("PASS %d/%d\n", g_passed, g_total);
        return 0;
    }

    printf("FAIL %d/%d\n", g_passed, g_total);
    return 1;
}
