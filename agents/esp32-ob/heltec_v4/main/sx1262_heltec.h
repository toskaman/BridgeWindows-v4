#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HELTEC_LORA_MIN_FREQ_HZ  863000000UL
#define HELTEC_LORA_MAX_FREQ_HZ  870000000UL
#define HELTEC_LORA_MIN_PWR_DBM  (-9)
#define HELTEC_LORA_MAX_PWR_DBM  18
#define HELTEC_LORA_MAX_PAYLOAD         200
#define HELTEC_LORA_RX_RING_CAP         16
#define HELTEC_DEFAULT_PREAMBLE_LEN     8U
#define HELTEC_MESHTASTIC_PREAMBLE_LEN  16U
#define HELTEC_LORA_MIN_PREAMBLE_LEN    8U
#define HELTEC_LORA_MAX_PREAMBLE_LEN    64U

#define HELTEC_SYNC_WORD_PRIVATE     0x1424U
#define HELTEC_SYNC_WORD_PUBLIC      0x3444U
#define HELTEC_SYNC_WORD_MESHTASTIC  0x24B4U

typedef enum {
    HELTEC_SYNC_PRIVATE = 0,
    HELTEC_SYNC_PUBLIC = 1,
    HELTEC_SYNC_MESHTASTIC = 2,
} heltec_sync_mode_t;

typedef struct {
    uint32_t freq_hz;
    uint8_t  sf;
    uint16_t bw_khz;
    uint8_t  cr;
    int8_t   sx_power_dbm;
    uint8_t  sync_mode;
    uint16_t preamble_len;
} heltec_lora_cfg_t;

typedef struct {
    bool     sx1262_ok;
    bool     fem_enabled;
    char     fem_chip[16];
    heltec_lora_cfg_t cfg;
    uint32_t tx_count;
    uint32_t rx_count;
    uint32_t crc_err_count;
    int16_t  last_rssi_dbm;
    int8_t   last_snr_x4;
    uint16_t device_errors;
    uint8_t  chip_status;
    size_t   rx_pending;
} heltec_lora_status_t;

typedef struct {
    uint32_t seq;
    uint32_t rx_ms;
    int16_t  rssi_dbm;
    int8_t   snr_x4;
    uint8_t  len;
    uint8_t  data[HELTEC_LORA_MAX_PAYLOAD];
} heltec_lora_rx_pkt_t;

bool sx1262_heltec_init(void);
void sx1262_heltec_poll_rx(void);
void sx1262_heltec_get_status(heltec_lora_status_t *out);
int  sx1262_heltec_configure(const heltec_lora_cfg_t *cfg);
int  sx1262_heltec_send(const uint8_t *data, size_t len, uint32_t *out_tx_ms);
int  sx1262_heltec_pop_rx(heltec_lora_rx_pkt_t *out_pkt);
uint32_t heltec_read_vbat_mv(void);
void heltec_set_led(bool on);
bool heltec_get_led(void);

#ifdef __cplusplus
}
#endif
