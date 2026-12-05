#include "wm_probe.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/uart.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define WM_PROBE_UART       UART_NUM_1
#define WM_PROBE_RX_BUF_SZ  1024
#define WM_PROBE_MAX_KEEP   96
#define WM_PROBE_HEX_MAX    32
#define WM_PROBE_TEXT_MAX   48

typedef struct {
    int rx;
    int tx;
    int baud;
} wm_probe_cfg_t;

typedef struct {
    uint8_t passive_buf[WM_PROBE_MAX_KEEP];
    size_t  passive_kept;
    size_t  passive_total;

    uint8_t cli_buf[WM_PROBE_MAX_KEEP];
    size_t  cli_kept;
    size_t  cli_total;

    uint8_t spinel_buf[WM_PROBE_MAX_KEEP];
    size_t  spinel_kept;
    size_t  spinel_total;
} wm_probe_res_t;

static const wm_probe_cfg_t k_cfgs[4] = {
    { 19, 20, 115200 },
    { 19, 20, 460800 },
    { 20, 19, 115200 },
    { 20, 19, 460800 },
};

static size_t read_for_ms(uart_port_t port, uint8_t *buf, size_t max_keep,
                          uint32_t duration_ms, size_t *out_kept) {
    TickType_t start = xTaskGetTickCount();
    TickType_t total_ticks = pdMS_TO_TICKS(duration_ms);
    if (total_ticks == 0) {
        total_ticks = 1;
    }
    TickType_t slice_max = pdMS_TO_TICKS(50);
    if (slice_max == 0) {
        slice_max = 1;
    }

    size_t kept = 0;
    size_t total_rx = 0;
    uint8_t scratch[64];

    for (;;) {
        TickType_t elapsed = xTaskGetTickCount() - start;
        if (elapsed >= total_ticks) {
            break;
        }
        TickType_t rem = total_ticks - elapsed;
        TickType_t wait_ticks = (rem < slice_max) ? rem : slice_max;

        int n = uart_read_bytes(port, scratch, (uint32_t)sizeof(scratch), wait_ticks);
        if (n > 0) {
            size_t un = (size_t)n;
            total_rx += un;
            if (kept < max_keep) {
                size_t space = max_keep - kept;
                size_t to_copy = (un < space) ? un : space;
                memcpy(buf + kept, scratch, to_copy);
                kept += to_copy;
            }
        }
    }

    if (out_kept) {
        *out_kept = kept;
    }
    return total_rx;
}

static void bytes_to_hex(const uint8_t *in, size_t len, size_t max_bytes, char *out) {
    static const char k_hex[] = "0123456789abcdef";
    size_t n = (len < max_bytes) ? len : max_bytes;
    for (size_t i = 0; i < n; ++i) {
        out[i * 2]     = k_hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = k_hex[in[i] & 0x0F];
    }
    out[n * 2] = '\0';
}

static void bytes_to_safe_text(const uint8_t *in, size_t len, size_t max_bytes, char *out) {
    size_t n = (len < max_bytes) ? len : max_bytes;
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = in[i];
        if (b >= 0x20 && b <= 0x7E && b != '"' && b != '\\') {
            out[i] = (char)b;
        } else {
            out[i] = '.';
        }
    }
    out[n] = '\0';
}

static bool buf_contains_ci(const uint8_t *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || hay_len < nlen) {
        return false;
    }
    for (size_t i = 0; i <= hay_len - nlen; ++i) {
        size_t j = 0;
        while (j < nlen) {
            unsigned char c = hay[i + j];
            if (c >= 'A' && c <= 'Z') {
                c = (unsigned char)(c - 'A' + 'a');
            }
            if (c != (unsigned char)needle[j]) {
                break;
            }
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static bool cli_looks_valid(const uint8_t *buf, size_t len) {
    if (len == 0) {
        return false;
    }
    if (memchr(buf, '>', len) != NULL) {
        return true;
    }
    static const char *const k_words[] = {
        "detached", "disabled", "leader", "child", "router"
    };
    for (size_t i = 0; i < sizeof(k_words) / sizeof(k_words[0]); ++i) {
        if (buf_contains_ci(buf, len, k_words[i])) {
            return true;
        }
    }
    return false;
}

static int probe_one(const wm_probe_cfg_t *cfg, wm_probe_res_t *out) {
    memset(out, 0, sizeof(*out));
    bool installed = false;
    int rc = -1;

    if (uart_driver_install(WM_PROBE_UART, WM_PROBE_RX_BUF_SZ, 0, 0, NULL, 0) != ESP_OK) {
        goto cleanup;
    }
    installed = true;

    uart_config_t ucfg = {
        .baud_rate = cfg->baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .rx_flow_ctrl_thresh = 0,
        .source_clk = UART_SCLK_DEFAULT,
    };

    if (uart_param_config(WM_PROBE_UART, &ucfg) != ESP_OK) {
        goto cleanup;
    }
    if (uart_set_pin(WM_PROBE_UART, cfg->tx, cfg->rx,
                     UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE) != ESP_OK) {
        goto cleanup;
    }

    uart_flush_input(WM_PROBE_UART);
    out->passive_total = read_for_ms(WM_PROBE_UART, out->passive_buf,
                                     WM_PROBE_MAX_KEEP, 300,
                                     &out->passive_kept);

    static const char k_cli_cmd[] = "\r\nstate\r\n";
    uart_flush_input(WM_PROBE_UART);
    if (uart_write_bytes(WM_PROBE_UART, k_cli_cmd, sizeof(k_cli_cmd) - 1) < 0) {
        goto cleanup;
    }
    (void)uart_wait_tx_done(WM_PROBE_UART, pdMS_TO_TICKS(50));
    out->cli_total = read_for_ms(WM_PROBE_UART, out->cli_buf,
                                 WM_PROBE_MAX_KEEP, 500,
                                 &out->cli_kept);

    static const uint8_t k_spinel_cmd[7] = {
        0x7E, 0x81, 0x02, 0x02, 0x5E, 0x80, 0x7E
    };
    uart_flush_input(WM_PROBE_UART);
    if (uart_write_bytes(WM_PROBE_UART, k_spinel_cmd, sizeof(k_spinel_cmd)) < 0) {
        goto cleanup;
    }
    (void)uart_wait_tx_done(WM_PROBE_UART, pdMS_TO_TICKS(50));
    out->spinel_total = read_for_ms(WM_PROBE_UART, out->spinel_buf,
                                    WM_PROBE_MAX_KEEP, 500,
                                    &out->spinel_kept);

    rc = 0;

cleanup:
    if (installed) {
        (void)uart_driver_delete(WM_PROBE_UART);
    }
    (void)gpio_reset_pin(GPIO_NUM_19);
    (void)gpio_reset_pin(GPIO_NUM_20);
    return rc;
}

int wm_probe_handle_rpc(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap) {
    (void)ctx;
    (void)req_json;

    if (!method || strcmp(method, "wm.probe") != 0) {
        return 0;
    }
    if (!result_json || cap < 2) {
        return -1;
    }

    size_t pos = 0;
    int w = snprintf(result_json + pos, cap - pos,
                     "{\"switch_hint\":\"WM needs function switch 01\",\"configs\":[");
    if (w < 0 || (size_t)w >= cap - pos) {
        return -1;
    }
    pos += (size_t)w;

    bool has_spinel = false;
    bool has_cli = false;
    bool has_bytes = false;

    wm_probe_res_t res;
    char cli_hex[WM_PROBE_HEX_MAX * 2 + 1];
    char spinel_hex[WM_PROBE_HEX_MAX * 2 + 1];
    char cli_text[WM_PROBE_TEXT_MAX + 1];

    for (size_t i = 0; i < sizeof(k_cfgs) / sizeof(k_cfgs[0]); ++i) {
        if (probe_one(&k_cfgs[i], &res) != 0) {
            return -1;
        }

        if (res.spinel_kept >= 5 && res.spinel_buf[0] == 0x7E) {
            has_spinel = true;
        }
        if (cli_looks_valid(res.cli_buf, res.cli_kept)) {
            has_cli = true;
        }
        if (res.passive_total > 0 || res.cli_total > 0 || res.spinel_total > 0) {
            has_bytes = true;
        }

        bytes_to_hex(res.cli_buf, res.cli_kept, WM_PROBE_HEX_MAX, cli_hex);
        bytes_to_hex(res.spinel_buf, res.spinel_kept, WM_PROBE_HEX_MAX, spinel_hex);
        bytes_to_safe_text(res.cli_buf, res.cli_kept, WM_PROBE_TEXT_MAX, cli_text);

        w = snprintf(result_json + pos, cap - pos,
                     "%s{\"rx\":%d,\"tx\":%d,\"baud\":%d,"
                     "\"passive\":%u,\"cli\":%u,\"spinel\":%u,"
                     "\"cli_hex\":\"%s\",\"spinel_hex\":\"%s\",\"cli_text\":\"%s\"}",
                     (i > 0) ? "," : "",
                     k_cfgs[i].rx, k_cfgs[i].tx, k_cfgs[i].baud,
                     (unsigned)res.passive_total,
                     (unsigned)res.cli_total,
                     (unsigned)res.spinel_total,
                     cli_hex, spinel_hex, cli_text);
        if (w < 0 || (size_t)w >= cap - pos) {
            return -1;
        }
        pos += (size_t)w;
    }

    const char *verdict = "silent";
    if (has_spinel) {
        verdict = "spinel";
    } else if (has_cli) {
        verdict = "cli";
    } else if (has_bytes) {
        verdict = "bytes";
    }

    w = snprintf(result_json + pos, cap - pos, "],\"verdict\":\"%s\"}", verdict);
    if (w < 0 || (size_t)w >= cap - pos) {
        return -1;
    }

    return 1;
}
