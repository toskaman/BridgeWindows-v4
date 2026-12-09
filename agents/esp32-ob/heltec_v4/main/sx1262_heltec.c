#include "sx1262_heltec.h"

#include <string.h>

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

/* Heltec WiFi LoRa 32 V4R8 pinout (ESP32-S3R8 + SX1262 + KCT8103L/GC1109 FEM) */
#define PIN_LORA_NSS     GPIO_NUM_8
#define PIN_LORA_SCK     GPIO_NUM_9
#define PIN_LORA_MOSI    GPIO_NUM_10
#define PIN_LORA_MISO    GPIO_NUM_11
#define PIN_LORA_RST     GPIO_NUM_12
#define PIN_LORA_BUSY    GPIO_NUM_13
#define PIN_LORA_DIO1    GPIO_NUM_14

#define PIN_VFEM_CTRL    GPIO_NUM_7
#define PIN_FEM_CSD      GPIO_NUM_2
#ifdef OB_HELTEC_GC1109
#define PIN_PA_CTX       GPIO_NUM_46
#define PIN_LED_WHITE    GPIO_NUM_35
#define FEM_CHIP_NAME    "GC1109"
#else
#define PIN_PA_CTX       GPIO_NUM_5
#define PIN_LED_WHITE    GPIO_NUM_46
#define FEM_CHIP_NAME    "KCT8103L"
#endif

/* VBAT ADC1_CH0 on GPIO 1 (390k / 100k voltage divider) */
#define VBAT_ADC_CH      ADC_CHANNEL_0

/* SX1262 SPI opcodes */
#define SX_CMD_GET_STATUS             0xC0
#define SX_CMD_SET_STANDBY            0x80
#define SX_CMD_SET_TX                 0x83
#define SX_CMD_SET_RX                 0x82
#define SX_CMD_SET_RF_FREQUENCY       0x86
#define SX_CMD_SET_PACKET_TYPE        0x8A
#define SX_CMD_SET_MODULATION_PARAMS  0x8B
#define SX_CMD_SET_PACKET_PARAMS      0x8C
#define SX_CMD_SET_TX_PARAMS          0x8E
#define SX_CMD_SET_BUFFER_BASE        0x8F
#define SX_CMD_CALIBRATE              0x89
#define SX_CMD_SET_PA_CONFIG          0x95
#define SX_CMD_SET_REGULATOR_MODE     0x96
#define SX_CMD_SET_TCXO_CTRL          0x97
#define SX_CMD_CALIBRATE_IMAGE        0x98
#define SX_CMD_SET_DIO2_RF_SWITCH     0x9D
#define SX_CMD_SET_DIO_IRQ_PARAMS     0x08
#define SX_CMD_CLEAR_IRQ_STATUS       0x02
#define SX_CMD_CLEAR_DEVICE_ERRORS    0x07
#define SX_CMD_GET_IRQ_STATUS         0x12
#define SX_CMD_GET_RX_BUFFER_STATUS   0x13
#define SX_CMD_GET_PACKET_STATUS      0x14
#define SX_CMD_GET_DEVICE_ERRORS      0x17
#define SX_CMD_WRITE_REGISTER         0x0D
#define SX_CMD_READ_REGISTER          0x1D
#define SX_CMD_WRITE_BUFFER           0x0E
#define SX_CMD_READ_BUFFER            0x1E

#define SX_IRQ_TX_DONE                0x0001U
#define SX_IRQ_RX_DONE                0x0002U
#define SX_IRQ_CRC_ERR                0x0040U
#define SX_IRQ_TIMEOUT                0x0200U
#define SX_IRQ_MASK                   (SX_IRQ_TX_DONE | SX_IRQ_RX_DONE | SX_IRQ_CRC_ERR | SX_IRQ_TIMEOUT)

#define SX_REG_LORA_SYNC_WORD_MSB     0x0740U
#define SX_REG_RX_GAIN                0x08ACU
#define SX_REG_TX_CLAMP_CFG           0x08D8U

static spi_device_handle_t s_spi = NULL;
static SemaphoreHandle_t s_mux = NULL;
static adc_oneshot_unit_handle_t s_adc = NULL;

static bool s_inited = false;
static bool s_sx_ok = false;
static bool s_led_on = false;

static heltec_lora_cfg_t s_cfg = {
    .freq_hz = 868000000UL,
    .sf = 9,
    .bw_khz = 125,
    .cr = 5,
    .sx_power_dbm = 10,
    .sync_mode = HELTEC_SYNC_PRIVATE,
    .preamble_len = HELTEC_DEFAULT_PREAMBLE_LEN,
};

static uint32_t s_tx_count = 0;
static uint32_t s_rx_count = 0;
static uint32_t s_crc_err_count = 0;
static int16_t  s_last_rssi = 0;
static int8_t   s_last_snr_x4 = 0;
static uint16_t s_dev_errors = 0;
static uint8_t  s_chip_status = 0;

static heltec_lora_rx_pkt_t s_rx_ring[HELTEC_LORA_RX_RING_CAP];
static size_t s_rx_head = 0;
static size_t s_rx_tail = 0;
static size_t s_rx_count_ring = 0;
static uint32_t s_rx_seq = 0;

static bool wait_busy(uint32_t max_ms) {
    int64_t deadline = esp_timer_get_time() + (int64_t)max_ms * 1000LL;
    while (gpio_get_level(PIN_LORA_BUSY) != 0) {
        if (esp_timer_get_time() >= deadline) {
            return false;
        }
        vTaskDelay(1);
    }
    return true;
}

static bool spi_xfer(const uint8_t *tx, uint8_t *rx, size_t len) {
    if (!s_spi || len == 0) {
        return false;
    }
    if (!wait_busy(100)) {
        return false;
    }
    spi_transaction_t t;
    memset(&t, 0, sizeof(t));
    t.length = len * 8U;
    t.tx_buffer = tx;
    t.rx_buffer = rx;

    gpio_set_level(PIN_LORA_NSS, 0);
    esp_err_t err = spi_device_transmit(s_spi, &t);
    gpio_set_level(PIN_LORA_NSS, 1);
    if (err != ESP_OK) {
        return false;
    }
    return wait_busy(100);
}

static bool sx_cmd_write(uint8_t op, const uint8_t *params, size_t plen) {
    uint8_t tx[260];
    if (plen + 1 > sizeof(tx)) {
        return false;
    }
    tx[0] = op;
    if (plen > 0 && params) {
        memcpy(&tx[1], params, plen);
    }
    return spi_xfer(tx, NULL, plen + 1);
}

static bool sx_cmd_read(uint8_t op, uint8_t *out, size_t rlen) {
    uint8_t tx[64];
    uint8_t rx[64];
    if (rlen + 2 > sizeof(tx)) {
        return false;
    }
    memset(tx, 0, rlen + 2);
    memset(rx, 0, rlen + 2);
    tx[0] = op;
    if (!spi_xfer(tx, rx, rlen + 2)) {
        return false;
    }
    if (out && rlen > 0) {
        memcpy(out, &rx[2], rlen);
    }
    return true;
}

static bool sx_read_regs(uint16_t addr, uint8_t *out, size_t len) {
    uint8_t tx[64];
    uint8_t rx[64];
    if (len + 4 > sizeof(tx)) {
        return false;
    }
    memset(tx, 0, len + 4);
    memset(rx, 0, len + 4);
    tx[0] = SX_CMD_READ_REGISTER;
    tx[1] = (uint8_t)(addr >> 8);
    tx[2] = (uint8_t)(addr & 0xFF);
    if (!spi_xfer(tx, rx, len + 4)) {
        return false;
    }
    memcpy(out, &rx[4], len);
    return true;
}

static bool sx_write_regs(uint16_t addr, const uint8_t *in, size_t len) {
    uint8_t tx[64];
    if (len + 3 > sizeof(tx)) {
        return false;
    }
    tx[0] = SX_CMD_WRITE_REGISTER;
    tx[1] = (uint8_t)(addr >> 8);
    tx[2] = (uint8_t)(addr & 0xFF);
    memcpy(&tx[3], in, len);
    return spi_xfer(tx, NULL, len + 3);
}

static bool sx_write_buffer(uint8_t offset, const uint8_t *data, size_t len) {
    uint8_t tx[256];
    if (len + 2 > sizeof(tx)) {
        return false;
    }
    tx[0] = SX_CMD_WRITE_BUFFER;
    tx[1] = offset;
    memcpy(&tx[2], data, len);
    return spi_xfer(tx, NULL, len + 2);
}

static bool sx_read_buffer(uint8_t offset, uint8_t *data, size_t len) {
    uint8_t tx[256];
    uint8_t rx[256];
    if (len + 3 > sizeof(tx)) {
        return false;
    }
    memset(tx, 0, len + 3);
    tx[0] = SX_CMD_READ_BUFFER;
    tx[1] = offset;
    if (!spi_xfer(tx, rx, len + 3)) {
        return false;
    }
    memcpy(data, &rx[3], len);
    return true;
}

static uint8_t bw_to_sx(uint16_t bw_khz) {
    if (bw_khz == 125) return 0x04;
    if (bw_khz == 250) return 0x05;
    if (bw_khz == 500) return 0x06;
    return 0x04;
}

static uint16_t sync_mode_to_word(uint8_t sync_mode) {
    switch (sync_mode) {
    case HELTEC_SYNC_PUBLIC:
        return HELTEC_SYNC_WORD_PUBLIC;
    case HELTEC_SYNC_MESHTASTIC:
        return HELTEC_SYNC_WORD_MESHTASTIC;
    case HELTEC_SYNC_PRIVATE:
    default:
        return HELTEC_SYNC_WORD_PRIVATE;
    }
}

static uint16_t sanitize_preamble_len(uint16_t preamble_len) {
    if (preamble_len < HELTEC_LORA_MIN_PREAMBLE_LEN ||
        preamble_len > HELTEC_LORA_MAX_PREAMBLE_LEN) {
        return HELTEC_DEFAULT_PREAMBLE_LEN;
    }
    return preamble_len;
}

static bool apply_radio_config_locked(const heltec_lora_cfg_t *cfg) {
    if (!s_sx_ok) {
        return false;
    }
    uint8_t stby = 0x00;
    if (!sx_cmd_write(SX_CMD_SET_STANDBY, &stby, 1)) return false;
    gpio_set_level(PIN_PA_CTX, 0);

    uint8_t pkt_type = 0x01; /* LoRa */
    if (!sx_cmd_write(SX_CMD_SET_PACKET_TYPE, &pkt_type, 1)) return false;

    uint8_t cal_img[2] = {0xD7, 0xDB}; /* 863-870 MHz EU868 */
    if (!sx_cmd_write(SX_CMD_CALIBRATE_IMAGE, cal_img, 2)) return false;

    uint64_t frf = ((uint64_t)cfg->freq_hz << 25) / 32000000ULL;
    uint8_t rf[4] = {
        (uint8_t)((frf >> 24) & 0xFF),
        (uint8_t)((frf >> 16) & 0xFF),
        (uint8_t)((frf >> 8) & 0xFF),
        (uint8_t)(frf & 0xFF),
    };
    if (!sx_cmd_write(SX_CMD_SET_RF_FREQUENCY, rf, 4)) return false;

    uint8_t pa_cfg[4] = {0x04, 0x07, 0x00, 0x01};
    if (!sx_cmd_write(SX_CMD_SET_PA_CONFIG, pa_cfg, 4)) return false;

    uint8_t tx_p[2] = {(uint8_t)cfg->sx_power_dbm, 0x04}; /* 200 us ramp */
    if (!sx_cmd_write(SX_CMD_SET_TX_PARAMS, tx_p, 2)) return false;

    /* Semtech SX1262 TxClampConfig errata & boosted RX gain */
    uint8_t clamp = 0;
    if (sx_read_regs(SX_REG_TX_CLAMP_CFG, &clamp, 1)) {
        clamp |= 0x1E;
        (void)sx_write_regs(SX_REG_TX_CLAMP_CFG, &clamp, 1);
    }
    uint8_t rx_gain = 0x96;
    (void)sx_write_regs(SX_REG_RX_GAIN, &rx_gain, 1);

    uint8_t ldro = ((cfg->bw_khz == 125 && cfg->sf >= 11) ||
                    (cfg->bw_khz == 250 && cfg->sf >= 12)) ? 1 : 0;
    uint8_t mod[4] = {cfg->sf, bw_to_sx(cfg->bw_khz), (uint8_t)(cfg->cr - 4), ldro};
    if (!sx_cmd_write(SX_CMD_SET_MODULATION_PARAMS, mod, 4)) return false;

    uint16_t pre = sanitize_preamble_len(cfg->preamble_len);
    uint8_t pkt[6] = {
        (uint8_t)(pre >> 8),
        (uint8_t)(pre & 0xFFU),
        0x00,
        (uint8_t)HELTEC_LORA_MAX_PAYLOAD,
        0x01,
        0x00,
    }; /* configurable preamble, explicit header, max payload, CRC on, IQ standard */
    if (!sx_cmd_write(SX_CMD_SET_PACKET_PARAMS, pkt, 6)) return false;

    uint16_t sw = sync_mode_to_word(cfg->sync_mode);
    uint8_t sw_bytes[2] = {
        (uint8_t)((sw >> 8) & 0xFFU),
        (uint8_t)(sw & 0xFFU),
    };
    if (!sx_write_regs(SX_REG_LORA_SYNC_WORD_MSB, sw_bytes, 2)) return false;

    uint8_t clr[2] = {0xFF, 0xFF};
    (void)sx_cmd_write(SX_CMD_CLEAR_IRQ_STATUS, clr, 2);

    uint8_t rx_cont[3] = {0xFF, 0xFF, 0xFF}; /* continuous RX */
    if (!sx_cmd_write(SX_CMD_SET_RX, rx_cont, 3)) return false;
    return true;
}

static bool valid_cfg(const heltec_lora_cfg_t *c) {
    if (!c) return false;
    if (c->freq_hz < HELTEC_LORA_MIN_FREQ_HZ || c->freq_hz > HELTEC_LORA_MAX_FREQ_HZ) return false;
    if (c->sf < 7 || c->sf > 12) return false;
    if (c->bw_khz != 125 && c->bw_khz != 250 && c->bw_khz != 500) return false;
    if (c->cr < 5 || c->cr > 8) return false;
    if (c->sx_power_dbm < HELTEC_LORA_MIN_PWR_DBM || c->sx_power_dbm > HELTEC_LORA_MAX_PWR_DBM) return false;
    if (c->sync_mode > HELTEC_SYNC_MESHTASTIC) return false;
    return true;
}

bool sx1262_heltec_init(void) {
    if (!s_mux) {
        s_mux = xSemaphoreCreateMutex();
    }

    /* Configure FEM + Radio control + LED GPIOs */
    gpio_config_t out_cfg = {
        .pin_bit_mask = (1ULL << PIN_LORA_NSS) | (1ULL << PIN_LORA_RST) |
                        (1ULL << PIN_VFEM_CTRL) | (1ULL << PIN_FEM_CSD) |
                        (1ULL << PIN_PA_CTX) | (1ULL << PIN_LED_WHITE),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&out_cfg);
    gpio_set_level(PIN_LORA_NSS, 1);
    gpio_set_level(PIN_LORA_RST, 1);
    gpio_set_level(PIN_LED_WHITE, 0);

    /* Power on FEM LDO + enable chip BEFORE SX1262 calibration (mandatory on V4/V4R8) */
    gpio_set_level(PIN_PA_CTX, 0);
    gpio_set_level(PIN_VFEM_CTRL, 1);
    gpio_set_level(PIN_FEM_CSD, 1);

    gpio_config_t in_cfg = {
        .pin_bit_mask = (1ULL << PIN_LORA_BUSY) | (1ULL << PIN_LORA_DIO1),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&in_cfg);

    /* ADC1_CH0 for VBAT */
    adc_oneshot_unit_init_cfg_t unit_cfg = {.unit_id = ADC_UNIT_1};
    if (adc_oneshot_new_unit(&unit_cfg, &s_adc) == ESP_OK) {
        adc_oneshot_chan_cfg_t ch_cfg = {.bitwidth = ADC_BITWIDTH_DEFAULT, .atten = ADC_ATTEN_DB_12};
        (void)adc_oneshot_config_channel(s_adc, VBAT_ADC_CH, &ch_cfg);
    }

    spi_bus_config_t bus_cfg = {
        .mosi_io_num = PIN_LORA_MOSI,
        .miso_io_num = PIN_LORA_MISO,
        .sclk_io_num = PIN_LORA_SCK,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
        .max_transfer_sz = 260,
    };
    if (spi_bus_initialize(SPI2_HOST, &bus_cfg, SPI_DMA_CH_AUTO) != ESP_OK) {
        return false;
    }
    spi_device_interface_config_t dev_cfg = {
        .clock_speed_hz = 4 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = -1,
        .queue_size = 1,
    };
    if (spi_bus_add_device(SPI2_HOST, &dev_cfg, &s_spi) != ESP_OK) {
        return false;
    }

    vTaskDelay(pdMS_TO_TICKS(15));
    gpio_set_level(PIN_LORA_RST, 0);
    vTaskDelay(pdMS_TO_TICKS(10));
    gpio_set_level(PIN_LORA_RST, 1);
    vTaskDelay(pdMS_TO_TICKS(20));

    uint8_t stby = 0x00;
    if (!sx_cmd_write(SX_CMD_SET_STANDBY, &stby, 1)) {
        s_sx_ok = false;
        s_inited = true;
        return false;
    }

    /* Probe real SX1262 silicon via default LoRa sync word register (0x1424) */
    uint8_t sw[2] = {0, 0};
    if (!sx_read_regs(SX_REG_LORA_SYNC_WORD_MSB, sw, 2) ||
        (sw[0] == 0x00 && sw[1] == 0x00) || (sw[0] == 0xFF && sw[1] == 0xFF)) {
        s_sx_ok = false;
        s_inited = true;
        return false;
    }

    uint8_t reg_dcdc = 0x01;
    (void)sx_cmd_write(SX_CMD_SET_REGULATOR_MODE, &reg_dcdc, 1);

    uint8_t tcxo[4] = {0x02, 0x00, 0x01, 0x40}; /* 1.8V, 5 ms timeout */
    (void)sx_cmd_write(SX_CMD_SET_TCXO_CTRL, tcxo, 4);

    uint8_t clr_err[2] = {0x00, 0x00};
    (void)sx_cmd_write(SX_CMD_CLEAR_DEVICE_ERRORS, clr_err, 2);

    uint8_t cal_all = 0x7F;
    (void)sx_cmd_write(SX_CMD_CALIBRATE, &cal_all, 1);
    (void)wait_busy(200);

    uint8_t dio2_rf = 0x01;
    (void)sx_cmd_write(SX_CMD_SET_DIO2_RF_SWITCH, &dio2_rf, 1);

    uint8_t base[2] = {0x00, 0x00};
    (void)sx_cmd_write(SX_CMD_SET_BUFFER_BASE, base, 2);

    uint8_t irq[8] = {
        (uint8_t)(SX_IRQ_MASK >> 8), (uint8_t)(SX_IRQ_MASK & 0xFF),
        (uint8_t)(SX_IRQ_MASK >> 8), (uint8_t)(SX_IRQ_MASK & 0xFF),
        0x00, 0x00, 0x00, 0x00,
    };
    (void)sx_cmd_write(SX_CMD_SET_DIO_IRQ_PARAMS, irq, 8);

    s_cfg.preamble_len = sanitize_preamble_len(s_cfg.preamble_len);
    s_sx_ok = true;
    if (!apply_radio_config_locked(&s_cfg)) {
        s_sx_ok = false;
    }
    s_inited = true;
    return s_sx_ok;
}

static void push_rx_pkt_locked(const heltec_lora_rx_pkt_t *pkt) {
    if (s_rx_count_ring == HELTEC_LORA_RX_RING_CAP) {
        s_rx_tail = (s_rx_tail + 1U) % HELTEC_LORA_RX_RING_CAP;
        s_rx_count_ring--;
    }
    s_rx_ring[s_rx_head] = *pkt;
    s_rx_head = (s_rx_head + 1U) % HELTEC_LORA_RX_RING_CAP;
    s_rx_count_ring++;
}

void sx1262_heltec_poll_rx(void) {
    if (!s_inited || !s_sx_ok || !s_mux) {
        return;
    }
    if (gpio_get_level(PIN_LORA_DIO1) == 0) {
        return;
    }
    xSemaphoreTake(s_mux, portMAX_DELAY);

    uint8_t irq_buf[2] = {0, 0};
    if (sx_cmd_read(SX_CMD_GET_IRQ_STATUS, irq_buf, 2)) {
        uint16_t irq = ((uint16_t)irq_buf[0] << 8) | irq_buf[1];
        if (irq & SX_IRQ_CRC_ERR) {
            s_crc_err_count++;
        } else if (irq & SX_IRQ_RX_DONE) {
            uint8_t rxb[2] = {0, 0};
            uint8_t pkt_st[3] = {0, 0, 0};
            if (sx_cmd_read(SX_CMD_GET_RX_BUFFER_STATUS, rxb, 2) &&
                sx_cmd_read(SX_CMD_GET_PACKET_STATUS, pkt_st, 3)) {
                uint8_t len = rxb[0];
                uint8_t off = rxb[1];
                if (len > 0 && len <= HELTEC_LORA_MAX_PAYLOAD) {
                    heltec_lora_rx_pkt_t pkt;
                    memset(&pkt, 0, sizeof(pkt));
                    if (sx_read_buffer(off, pkt.data, len)) {
                        pkt.seq = ++s_rx_seq;
                        pkt.rx_ms = (uint32_t)(esp_timer_get_time() / 1000ULL);
                        pkt.rssi_dbm = -(int16_t)(pkt_st[0] / 2U);
                        pkt.snr_x4 = (int8_t)pkt_st[1];
                        pkt.len = len;
                        s_rx_count++;
                        s_last_rssi = pkt.rssi_dbm;
                        s_last_snr_x4 = pkt.snr_x4;
                        push_rx_pkt_locked(&pkt);
                    }
                }
            }
        }
        uint8_t clr[2] = {irq_buf[0], irq_buf[1]};
        (void)sx_cmd_write(SX_CMD_CLEAR_IRQ_STATUS, clr, 2);
    }

    xSemaphoreGive(s_mux);
}

void sx1262_heltec_get_status(heltec_lora_status_t *out) {
    if (!out || !s_mux) return;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    if (s_sx_ok) {
        uint8_t tx[2] = {SX_CMD_GET_STATUS, 0x00};
        uint8_t rx[2] = {0, 0};
        if (spi_xfer(tx, rx, 2)) {
            s_chip_status = rx[1];
        }
        uint8_t errb[2] = {0, 0};
        if (sx_cmd_read(SX_CMD_GET_DEVICE_ERRORS, errb, 2)) {
            s_dev_errors = ((uint16_t)errb[0] << 8) | errb[1];
        }
    }
    memset(out, 0, sizeof(*out));
    out->sx1262_ok = s_sx_ok;
    out->fem_enabled = true;
    snprintf(out->fem_chip, sizeof(out->fem_chip), "%s", FEM_CHIP_NAME);
    out->cfg = s_cfg;
    out->tx_count = s_tx_count;
    out->rx_count = s_rx_count;
    out->crc_err_count = s_crc_err_count;
    out->last_rssi_dbm = s_last_rssi;
    out->last_snr_x4 = s_last_snr_x4;
    out->device_errors = s_dev_errors;
    out->chip_status = s_chip_status;
    out->rx_pending = s_rx_count_ring;
    xSemaphoreGive(s_mux);
}

int sx1262_heltec_configure(const heltec_lora_cfg_t *cfg) {
    if (!valid_cfg(cfg) || !s_mux) {
        return -1;
    }
    heltec_lora_cfg_t eff = *cfg;
    eff.preamble_len = sanitize_preamble_len(eff.preamble_len);
    xSemaphoreTake(s_mux, portMAX_DELAY);
    if (!s_sx_ok) {
        xSemaphoreGive(s_mux);
        return -2;
    }
    bool ok = apply_radio_config_locked(&eff);
    if (ok) {
        s_cfg = eff;
    } else {
        (void)apply_radio_config_locked(&s_cfg);
    }
    xSemaphoreGive(s_mux);
    return ok ? 0 : -2;
}

int sx1262_heltec_send(const uint8_t *data, size_t len, uint32_t *out_tx_ms) {
    if (!data || len == 0 || len > HELTEC_LORA_MAX_PAYLOAD || !s_mux) {
        return -1;
    }
    xSemaphoreTake(s_mux, portMAX_DELAY);
    if (!s_sx_ok) {
        xSemaphoreGive(s_mux);
        return -2;
    }

    int64_t t0 = esp_timer_get_time();
    uint16_t pre = sanitize_preamble_len(s_cfg.preamble_len);
    uint8_t stby = 0x00;
    bool ok = sx_cmd_write(SX_CMD_SET_STANDBY, &stby, 1);

    if (ok) {
        uint8_t pkt[6] = {
            (uint8_t)(pre >> 8),
            (uint8_t)(pre & 0xFFU),
            0x00,
            (uint8_t)len,
            0x01,
            0x00,
        };
        ok = sx_cmd_write(SX_CMD_SET_PACKET_PARAMS, pkt, 6);
    }
    if (ok) {
        ok = sx_write_buffer(0x00, data, len);
    }
    if (ok) {
        uint8_t clr[2] = {0xFF, 0xFF};
        (void)sx_cmd_write(SX_CMD_CLEAR_IRQ_STATUS, clr, 2);

        /* Enable PA TX mode right before SetTx, then immediately drop to RX mode after */
        gpio_set_level(PIN_PA_CTX, 1);
        uint32_t tx_to = 320000UL; /* 5 s in 15.625 us units */
        uint8_t tx_arg[3] = {
            (uint8_t)((tx_to >> 16) & 0xFF),
            (uint8_t)((tx_to >> 8) & 0xFF),
            (uint8_t)(tx_to & 0xFF),
        };
        ok = sx_cmd_write(SX_CMD_SET_TX, tx_arg, 3);
    }

    bool done = false;
    if (ok) {
        int64_t deadline = esp_timer_get_time() + 4500000LL;
        while (esp_timer_get_time() < deadline) {
            uint8_t irq_buf[2] = {0, 0};
            if (sx_cmd_read(SX_CMD_GET_IRQ_STATUS, irq_buf, 2)) {
                uint16_t irq = ((uint16_t)irq_buf[0] << 8) | irq_buf[1];
                if (irq & SX_IRQ_TX_DONE) {
                    done = true;
                    break;
                }
                if (irq & SX_IRQ_TIMEOUT) {
                    break;
                }
            }
            vTaskDelay(pdMS_TO_TICKS(5));
        }
    }

    gpio_set_level(PIN_PA_CTX, 0);
    uint8_t clr2[2] = {0xFF, 0xFF};
    (void)sx_cmd_write(SX_CMD_CLEAR_IRQ_STATUS, clr2, 2);

    uint8_t pkt_rx[6] = {
        (uint8_t)(pre >> 8),
        (uint8_t)(pre & 0xFFU),
        0x00,
        (uint8_t)HELTEC_LORA_MAX_PAYLOAD,
        0x01,
        0x00,
    };
    (void)sx_cmd_write(SX_CMD_SET_PACKET_PARAMS, pkt_rx, 6);
    uint8_t rx_cont[3] = {0xFF, 0xFF, 0xFF};
    (void)sx_cmd_write(SX_CMD_SET_RX, rx_cont, 3);

    if (done) {
        s_tx_count++;
    }
    if (out_tx_ms) {
        *out_tx_ms = (uint32_t)((esp_timer_get_time() - t0) / 1000LL);
    }
    xSemaphoreGive(s_mux);
    return done ? 0 : -3;
}

int sx1262_heltec_pop_rx(heltec_lora_rx_pkt_t *out_pkt) {
    if (!out_pkt || !s_mux) return 0;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    int has = 0;
    if (s_rx_count_ring > 0) {
        *out_pkt = s_rx_ring[s_rx_tail];
        s_rx_tail = (s_rx_tail + 1U) % HELTEC_LORA_RX_RING_CAP;
        s_rx_count_ring--;
        has = 1;
    }
    xSemaphoreGive(s_mux);
    return has;
}

uint32_t heltec_read_vbat_mv(void) {
    if (!s_adc) return 0;
    int raw = 0;
    if (adc_oneshot_read(s_adc, VBAT_ADC_CH, &raw) != ESP_OK) {
        return 0;
    }
    /* 12dB attenuation (~0..3100mV full scale on 12-bit 0..4095), divider 390k/100k */
    uint32_t adc_mv = ((uint32_t)raw * 3100U) / 4095U;
    return (adc_mv * 490U) / 100U;
}

void heltec_set_led(bool on) {
    s_led_on = on;
    gpio_set_level(PIN_LED_WHITE, on ? 1 : 0);
}

bool heltec_get_led(void) {
    return s_led_on;
}
