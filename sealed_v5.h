#ifndef SEALED_V5_H
#define SEALED_V5_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SV5_MSG1_LEN      48U
#define SV5_MSG2_LEN      80U
#define SV5_MSG3_LEN      32U
#define SV5_OVERHEAD      24U
#define SV5_MAX_FRAMES    (UINT64_C(1) << 32)
#define SV5_MAX_PLAINTEXT ((size_t)16U * 1024U * 1024U)

typedef struct {
    uint8_t ea[32];
    uint8_t na[16];
    uint8_t EA[32];
} sv5_init_state;

typedef struct {
    uint8_t eb[32];
    uint8_t EA[32];
    uint8_t transcript[96];
} sv5_resp_state;

typedef struct {
    int role; /* 'A' or 'B' */
    uint8_t agent_id[64];
    size_t agent_len;
    uint8_t session_id[16];
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_n;
    uint64_t recv_n;
    uint64_t bytes_sent;
    uint64_t bytes_received;
} sv5_session;

void sv5_sha256(const uint8_t *m, size_t n, uint8_t out[32]);

void sv5_hmac_sha256(const uint8_t *k, size_t kn,
                     const uint8_t *m, size_t n,
                     uint8_t out[32]);

int sv5_hkdf_sha256(const uint8_t *ikm, size_t ikm_n,
                    const uint8_t *salt, size_t salt_n,
                    const uint8_t *info, size_t info_n,
                    uint8_t *out, size_t out_n);

void sv5_psk_from_token(const char *token, uint8_t psk[32]);

int sv5_hello_a(const uint8_t psk[32],
                const uint8_t na[16],
                const uint8_t ea[32],
                sv5_init_state *st,
                uint8_t msg1[48]);

int sv5_answer_b(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const uint8_t msg1[48],
                 const uint8_t nb[16],
                 const uint8_t eb[32],
                 sv5_resp_state *st,
                 uint8_t msg2[80]);

int sv5_finish_a(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const sv5_init_state *st,
                 const uint8_t msg2[80],
                 sv5_session *out,
                 uint8_t msg3[32]);

int sv5_finish_b(const uint8_t psk[32],
                 const uint8_t *agent_id, size_t agent_len,
                 const sv5_resp_state *st,
                 const uint8_t msg3[32],
                 sv5_session *out);

int sv5_seal(sv5_session *s, const uint8_t *pt, size_t n, uint8_t *frame);

int sv5_open(sv5_session *s, const uint8_t *frame, size_t fn, uint8_t *pt);

void sv5_wipe(sv5_session *s);

int sv5_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* SEALED_V5_H */
