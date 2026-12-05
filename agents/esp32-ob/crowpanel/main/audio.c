#include "audio.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/i2s_pdm.h"
#include "driver/i2s_std.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "mbedtls/base64.h"

#define AUDIO_SAMPLE_RATE    16000
#define AUDIO_TONE_BLOCK     256
#define AUDIO_SILENCE_MS     20
#define AUDIO_SETTLE_MS      300
#define AUDIO_REC_MAX_MS     5000
#define AUDIO_REC_MAX_BYTES  ((size_t)5 * AUDIO_SAMPLE_RATE * 2)
#define AUDIO_I2S_TIMEOUT_MS 1000
/* The ext result buffer of the shared protocol core is 3 KB: 2048 bytes are 2732 in base64. */
#define AUDIO_READ_MAX       2048
#define AUDIO_TWO_PI         6.28318530717958647692

/* Elecrow CrowPanel Advance 4.3 (function switch 00 = MIC&SPK):
 * NS4168 speaker amp I2S on GPIO5 (BCLK), GPIO6 (WS), GPIO4 (DOUT),
 * enabled via STC8 helper MCU (I2C 0x30) command byte 248.
 * PDM MEMS mic on GPIO19 (CLK), GPIO20 (DATA); ESP32-S3 PDM RX requires I2S_NUM_0.
 */
#define SPK_BCLK_GPIO  GPIO_NUM_5
#define SPK_WS_GPIO    GPIO_NUM_6
#define SPK_DOUT_GPIO  GPIO_NUM_4
#define STC_CMD_SPK_ON 248

#define MIC_CLK_GPIO   GPIO_NUM_19
#define MIC_DIN_GPIO   GPIO_NUM_20

static bool s_spk_enabled = false;
static uint8_t *s_rec_buf = NULL;
static size_t s_rec_len = 0;

static int audio_error_json(char *result_json, size_t cap, esp_err_t err)
{
    int n = snprintf(result_json, cap, "{\"ok\":false,\"error\":\"%s\"}",
                     esp_err_to_name(err));
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 1;
}

static int parse_int_param(const char *req_json, const char *key,
                           int def_val, int min_val, int max_val, int *out)
{
    *out = def_val;
    if (!req_json) {
        return 0;
    }

    const char *p = strstr(req_json, "\"params\"");
    if (!p) {
        return 0;
    }
    p += 8;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p != ':') {
        return 0;
    }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p != '{') {
        return 0;
    }
    const char *end = strchr(p, '}');

    char needle[32];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) {
        return -1;
    }

    const char *k = strstr(p, needle);
    if (!k || (end && k >= end)) {
        return 0;
    }
    k += (size_t)n;
    while (*k == ' ' || *k == '\t' || *k == '\r' || *k == '\n') {
        k++;
    }
    if (*k != ':') {
        return -1;
    }
    k++;
    while (*k == ' ' || *k == '\t' || *k == '\r' || *k == '\n') {
        k++;
    }

    errno = 0;
    char *endptr = NULL;
    long val = strtol(k, &endptr, 10);
    if (errno != 0 || endptr == k) {
        return -1;
    }
    if (*endptr != '\0' && *endptr != ',' && *endptr != '}' &&
        *endptr != ' ' && *endptr != '\t' && *endptr != '\r' && *endptr != '\n') {
        return -1;
    }
    if (val < (long)min_val || val > (long)max_val) {
        return -1;
    }
    *out = (int)val;
    return 0;
}

static esp_err_t i2s_write_all(i2s_chan_handle_t chan, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        size_t written = 0;
        esp_err_t err = i2s_channel_write(chan, p, rem, &written, AUDIO_I2S_TIMEOUT_MS);
        if (err != ESP_OK) {
            return err;
        }
        if (written == 0) {
            return ESP_ERR_TIMEOUT;
        }
        p += written;
        rem -= written;
    }
    return ESP_OK;
}

static esp_err_t i2s_read_exact(i2s_chan_handle_t chan, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        size_t chunk = (rem > 4096) ? 4096 : rem;
        size_t got = 0;
        esp_err_t err = i2s_channel_read(chan, p, chunk, &got, AUDIO_I2S_TIMEOUT_MS);
        if (err != ESP_OK) {
            return err;
        }
        if (got == 0) {
            return ESP_ERR_TIMEOUT;
        }
        p += got;
        rem -= got;
    }
    return ESP_OK;
}

static void i2s_close_channel(i2s_chan_handle_t chan, bool enabled)
{
    if (!chan) {
        return;
    }
    if (enabled) {
        (void)i2s_channel_disable(chan);
    }
    (void)i2s_del_channel(chan);
}

static esp_err_t pdm_rx_open(i2s_chan_handle_t *out_chan, bool *out_enabled, int slot)
{
    *out_chan = NULL;
    *out_enabled = false;

    i2s_chan_config_t chan_cfg = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    esp_err_t err = i2s_new_channel(&chan_cfg, NULL, out_chan);
    if (err != ESP_OK) {
        return err;
    }

    i2s_pdm_rx_config_t pdm_cfg = {
        .clk_cfg = I2S_PDM_RX_CLK_DEFAULT_CONFIG(AUDIO_SAMPLE_RATE),
        .slot_cfg = I2S_PDM_RX_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_MONO),
        .gpio_cfg = {
            .clk = MIC_CLK_GPIO,
            .din = MIC_DIN_GPIO,
            .invert_flags = {
                .clk_inv = false,
            },
        },
    };
    /* The mic's L/R pin picks the PDM clock edge it drives; "slot" selects which edge is sampled. */
    pdm_cfg.slot_cfg.slot_mask = slot ? I2S_PDM_SLOT_RIGHT : I2S_PDM_SLOT_LEFT;
    err = i2s_channel_init_pdm_rx_mode(*out_chan, &pdm_cfg);
    if (err != ESP_OK) {
        i2s_close_channel(*out_chan, false);
        *out_chan = NULL;
        return err;
    }

    err = i2s_channel_enable(*out_chan);
    if (err != ESP_OK) {
        i2s_close_channel(*out_chan, false);
        *out_chan = NULL;
        return err;
    }
    *out_enabled = true;
    return ESP_OK;
}

static esp_err_t pdm_discard_settle(i2s_chan_handle_t rx_chan)
{
    int16_t tmp[256];
    size_t rem_bytes = ((size_t)AUDIO_SETTLE_MS * AUDIO_SAMPLE_RATE / 1000) * sizeof(int16_t);
    while (rem_bytes > 0) {
        size_t chunk = (rem_bytes > sizeof(tmp)) ? sizeof(tmp) : rem_bytes;
        esp_err_t err = i2s_read_exact(rx_chan, tmp, chunk);
        if (err != ESP_OK) {
            return err;
        }
        rem_bytes -= chunk;
    }
    return ESP_OK;
}

static int handle_audio_tone(const char *req_json, char *result_json, size_t cap)
{
    int freq = 1000;
    int ms = 300;
    int volume = 50;

    if (parse_int_param(req_json, "freq", 1000, 100, 8000, &freq) != 0 ||
        parse_int_param(req_json, "ms", 300, 20, 3000, &ms) != 0 ||
        parse_int_param(req_json, "volume", 50, 1, 100, &volume) != 0) {
        return -1;
    }

    if (!s_spk_enabled) {
        esp_err_t stc_err = board_stc_cmd(STC_CMD_SPK_ON);
        if (stc_err != ESP_OK) {
            return audio_error_json(result_json, cap, stc_err);
        }
        s_spk_enabled = true;
    }

    i2s_chan_handle_t tx_chan = NULL;
    bool enabled = false;
    i2s_chan_config_t chan_cfg = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_1, I2S_ROLE_MASTER);
    esp_err_t err = i2s_new_channel(&chan_cfg, &tx_chan, NULL);
    if (err != ESP_OK) {
        return audio_error_json(result_json, cap, err);
    }

    i2s_std_config_t std_cfg = {
        .clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(AUDIO_SAMPLE_RATE),
        .slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO),
        .gpio_cfg = {
            .mclk = I2S_GPIO_UNUSED,
            .bclk = SPK_BCLK_GPIO,
            .ws = SPK_WS_GPIO,
            .dout = SPK_DOUT_GPIO,
            .din = I2S_GPIO_UNUSED,
            .invert_flags = {
                .mclk_inv = false,
                .bclk_inv = false,
                .ws_inv = false,
            },
        },
    };
    err = i2s_channel_init_std_mode(tx_chan, &std_cfg);
    if (err == ESP_OK) {
        err = i2s_channel_enable(tx_chan);
        if (err == ESP_OK) {
            enabled = true;
        }
    }

    if (err == ESP_OK) {
        int16_t buf[AUDIO_TONE_BLOCK * 2];
        const double amp = (32767.0 * (double)volume) / 100.0;
        const double phase_inc = (AUDIO_TWO_PI * (double)freq) / (double)AUDIO_SAMPLE_RATE;
        double phase = 0.0;
        size_t rem_frames = ((size_t)ms * AUDIO_SAMPLE_RATE) / 1000;

        while (rem_frames > 0 && err == ESP_OK) {
            size_t chunk = (rem_frames > AUDIO_TONE_BLOCK) ? AUDIO_TONE_BLOCK : rem_frames;
            for (size_t i = 0; i < chunk; i++) {
                int16_t sample = (int16_t)lrint(sin(phase) * amp);
                buf[2 * i] = sample;
                buf[2 * i + 1] = sample;
                phase += phase_inc;
                if (phase >= AUDIO_TWO_PI) {
                    phase -= AUDIO_TWO_PI;
                }
            }
            err = i2s_write_all(tx_chan, buf, chunk * 2 * sizeof(int16_t));
            rem_frames -= chunk;
        }

        if (err == ESP_OK) {
            memset(buf, 0, sizeof(buf));
            size_t sil_frames = ((size_t)AUDIO_SILENCE_MS * AUDIO_SAMPLE_RATE) / 1000;
            while (sil_frames > 0 && err == ESP_OK) {
                size_t chunk = (sil_frames > AUDIO_TONE_BLOCK) ? AUDIO_TONE_BLOCK : sil_frames;
                err = i2s_write_all(tx_chan, buf, chunk * 2 * sizeof(int16_t));
                sil_frames -= chunk;
            }
        }
    }

    i2s_close_channel(tx_chan, enabled);
    if (err != ESP_OK) {
        return audio_error_json(result_json, cap, err);
    }

    int n = snprintf(result_json, cap,
                     "{\"ok\":true,\"freq\":%d,\"ms\":%d,\"volume\":%d}",
                     freq, ms, volume);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 1;
}

static int handle_audio_level(const char *req_json, char *result_json, size_t cap)
{
    int ms = 1000;
    int slot = 0;
    if (parse_int_param(req_json, "ms", 1000, 100, 3000, &ms) != 0 ||
        parse_int_param(req_json, "slot", 0, 0, 1, &slot) != 0) {
        return -1;
    }

    i2s_chan_handle_t rx_chan = NULL;
    bool enabled = false;
    esp_err_t err = pdm_rx_open(&rx_chan, &enabled, slot);
    if (err != ESP_OK) {
        return audio_error_json(result_json, cap, err);
    }

    err = pdm_discard_settle(rx_chan);

    const size_t total_samples = ((size_t)ms * AUDIO_SAMPLE_RATE) / 1000;
    size_t rem_samples = total_samples;
    double sum_sq = 0.0;
    double sum = 0.0;
    int peak = 0;
    int16_t buf[256];

    while (rem_samples > 0 && err == ESP_OK) {
        size_t chunk = (rem_samples > 256) ? 256 : rem_samples;
        err = i2s_read_exact(rx_chan, buf, chunk * sizeof(int16_t));
        if (err != ESP_OK) {
            break;
        }
        for (size_t i = 0; i < chunk; i++) {
            int v = (int)buf[i];
            int av = (v < 0) ? -v : v;
            if (av > peak) {
                peak = av;
            }
            sum_sq += (double)v * (double)v;
            sum += (double)v;
        }
        rem_samples -= chunk;
    }

    i2s_close_channel(rx_chan, enabled);
    if (err != ESP_OK) {
        return audio_error_json(result_json, cap, err);
    }

    /* RMS of the signal around its mean: the PDM path carries a slow DC offset that is not sound. */
    double mean = (total_samples > 0) ? sum / (double)total_samples : 0.0;
    double var = (total_samples > 0) ? sum_sq / (double)total_samples - mean * mean : 0.0;
    int rms = (var > 0.0) ? (int)llround(sqrt(var)) : 0;
    double dbfs = (rms > 0) ? (20.0 * log10((double)rms / 32768.0)) : -120.0;

    int n = snprintf(result_json, cap,
                     "{\"ok\":true,\"ms\":%d,\"samples\":%u,\"rms\":%d,\"peak\":%d,\"dbfs\":%.1f}",
                     ms, (unsigned)total_samples, rms, peak, dbfs);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 1;
}

static int handle_audio_record(const char *req_json, char *result_json, size_t cap)
{
    int ms = 2000;
    int slot = 0;
    if (parse_int_param(req_json, "ms", 2000, 100, AUDIO_REC_MAX_MS, &ms) != 0 ||
        parse_int_param(req_json, "slot", 0, 0, 1, &slot) != 0) {
        return -1;
    }

    if (!s_rec_buf) {
        s_rec_buf = (uint8_t *)heap_caps_malloc(AUDIO_REC_MAX_BYTES, MALLOC_CAP_SPIRAM);
        if (!s_rec_buf) {
            return audio_error_json(result_json, cap, ESP_ERR_NO_MEM);
        }
    }

    i2s_chan_handle_t rx_chan = NULL;
    bool enabled = false;
    esp_err_t err = pdm_rx_open(&rx_chan, &enabled, slot);
    if (err != ESP_OK) {
        return audio_error_json(result_json, cap, err);
    }

    const size_t rec_bytes = ((size_t)ms * AUDIO_SAMPLE_RATE / 1000) * sizeof(int16_t);
    err = pdm_discard_settle(rx_chan);
    if (err == ESP_OK) {
        err = i2s_read_exact(rx_chan, s_rec_buf, rec_bytes);
    }

    i2s_close_channel(rx_chan, enabled);
    if (err != ESP_OK) {
        s_rec_len = 0;
        return audio_error_json(result_json, cap, err);
    }

    s_rec_len = rec_bytes;
    int n = snprintf(result_json, cap,
                     "{\"ok\":true,\"bytes\":%u,\"rate\":%d,\"format\":\"s16le\",\"channels\":1}",
                     (unsigned)rec_bytes, AUDIO_SAMPLE_RATE);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 1;
}

static int handle_audio_read(const char *req_json, char *result_json, size_t cap)
{
    int offset = 0;
    int len = AUDIO_READ_MAX;
    if (parse_int_param(req_json, "offset", 0, 0, INT_MAX, &offset) != 0 ||
        parse_int_param(req_json, "len", AUDIO_READ_MAX, 1, AUDIO_READ_MAX, &len) != 0) {
        return -1;
    }

    if (!s_rec_buf || s_rec_len == 0) {
        return -1;
    }
    if ((size_t)offset > s_rec_len) {
        return -1;
    }

    size_t avail = s_rec_len - (size_t)offset;
    size_t slice_len = ((size_t)len < avail) ? (size_t)len : avail;
    size_t b64_needed = ((slice_len + 2) / 3) * 4;

    int prefix = snprintf(result_json, cap,
                          "{\"offset\":%d,\"len\":%u,\"total\":%u,\"b64\":\"",
                          offset, (unsigned)slice_len, (unsigned)s_rec_len);
    if (prefix < 0 || (size_t)prefix >= cap) {
        return -1;
    }
    if (cap - (size_t)prefix < b64_needed + 3) {
        return -1;
    }

    size_t olen = 0;
    if (slice_len > 0) {
        int rc = mbedtls_base64_encode((unsigned char *)(result_json + prefix),
                                       cap - (size_t)prefix - 2,
                                       &olen,
                                       s_rec_buf + (size_t)offset,
                                       slice_len);
        if (rc != 0) {
            return -1;
        }
    }

    size_t pos = (size_t)prefix + olen;
    if (pos + 3 > cap) {
        return -1;
    }
    result_json[pos] = '"';
    result_json[pos + 1] = '}';
    result_json[pos + 2] = '\0';
    return 1;
}

int audio_handle_rpc(void *ctx, const char *method, const char *req_json,
                     char *result_json, size_t cap)
{
    (void)ctx;
    if (!method || !result_json || cap == 0) {
        return -1;
    }
    if (strcmp(method, "audio.tone") == 0) {
        return handle_audio_tone(req_json, result_json, cap);
    }
    if (strcmp(method, "audio.level") == 0) {
        return handle_audio_level(req_json, result_json, cap);
    }
    if (strcmp(method, "audio.record") == 0) {
        return handle_audio_record(req_json, result_json, cap);
    }
    if (strcmp(method, "audio.read") == 0) {
        return handle_audio_read(req_json, result_json, cap);
    }
    return 0;
}
