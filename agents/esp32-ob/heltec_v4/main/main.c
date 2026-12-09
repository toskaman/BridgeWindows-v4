/* OpenBridge firmware for Heltec WiFi LoRa 32 V4R8 (ESP32-S3R8 + SX1262 + FEM 868 MHz).
 *
 * Dual transport:
 *   1. Native USB-Serial-JTAG (OB-SER-SYNC marker -> framed v5 sealed / v4 protocol)
 *   2. Wi-Fi STA TCP to OpenBridge master (provisioned in NVS via heltec.set_wifi)
 * Security: offers v5 sealed channel (X25519 + HKDF-SHA256 + XChaCha20-Poly1305).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "driver/usb_serial_jtag.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "obproto.h"
#include "oled_ui.h"
#include "sx1262_heltec.h"
#include "wifi_link.h"

#ifndef OB_AGENT_ID
#define OB_AGENT_ID "HELTEC-V4R8"
#endif

#ifdef OB_PSK
static const char *const k_ob_psk = OB_PSK;
#else
static const char *const k_ob_psk = NULL;
#endif

#define PROTO_TASK_STACK (44 * 1024)
#define PROTO_TASK_PRIO  5
#define LORA_TASK_STACK  (4 * 1024)
#define LORA_TASK_PRIO   4

static ob_agent_t g_agent;
static int g_v5_selftest = -99;
static volatile bool s_usb_probing = false;

/* ---------- Minimal JSON helpers (strict bounds, no dynamic alloc) ---------- */

static const char *j_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *j_skip_value(const char *p, int depth) {
    if (!p || depth > 12) return NULL;
    p = j_skip_ws(p);
    if (*p == '"') {
        p++;
        while (*p) {
            if (*p == '\\') {
                p++;
                if (!*p) return NULL;
                p++;
                continue;
            }
            if (*p == '"') return p + 1;
            p++;
        }
        return NULL;
    }
    if (*p == '{' || *p == '[') {
        char close_c = (*p == '{') ? '}' : ']';
        p = j_skip_ws(p + 1);
        if (*p == close_c) return p + 1;
        while (*p) {
            if (close_c == '}') {
                if (*p != '"') return NULL;
                p = j_skip_value(p, depth + 1);
                if (!p) return NULL;
                p = j_skip_ws(p);
                if (*p != ':') return NULL;
                p = j_skip_ws(p + 1);
            }
            p = j_skip_value(p, depth + 1);
            if (!p) return NULL;
            p = j_skip_ws(p);
            if (*p == ',') { p = j_skip_ws(p + 1); continue; }
            if (*p == close_c) return p + 1;
            return NULL;
        }
        return NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return p;
}

static const char *j_obj_find(const char *obj, const char *key) {
    if (!obj || !key) return NULL;
    const char *p = j_skip_ws(obj);
    if (*p != '{') return NULL;
    p = j_skip_ws(p + 1);
    if (*p == '}') return NULL;
    size_t klen = strlen(key);
    while (*p) {
        if (*p != '"') return NULL;
        const char *ks = p + 1;
        const char *ke = strchr(ks, '"');
        if (!ke) return NULL;
        bool match = ((size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0);
        p = j_skip_ws(ke + 1);
        if (*p != ':') return NULL;
        p = j_skip_ws(p + 1);
        if (match) return p;
        p = j_skip_value(p, 0);
        if (!p) return NULL;
        p = j_skip_ws(p);
        if (*p == ',') { p = j_skip_ws(p + 1); continue; }
        if (*p == '}') return NULL;
        return NULL;
    }
    return NULL;
}

static bool j_parse_str(const char *p, char *out, size_t max_len, size_t *out_len) {
    p = j_skip_ws(p);
    if (!p || *p != '"') return false;
    p++;
    size_t o = 0;
    while (*p) {
        if (*p == '"') {
            out[o] = '\0';
            if (out_len) *out_len = o;
            return true;
        }
        char ch = *p++;
        if (ch == '\\') {
            char e = *p++;
            if (!e) return false;
            if (e == 'n') ch = '\n';
            else if (e == 'r') ch = '\r';
            else if (e == 't') ch = '\t';
            else ch = e;
        }
        if (o >= max_len) return false;
        out[o++] = ch;
    }
    return false;
}

static bool j_parse_int64(const char *p, int64_t *out) {
    p = j_skip_ws(p);
    if (!p) return false;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return false;
    *out = (int64_t)v;
    return true;
}

static bool j_parse_bool(const char *p, bool *out) {
    p = j_skip_ws(p);
    if (!p) return false;
    if (strncmp(p, "true", 4) == 0) { *out = true; return true; }
    if (strncmp(p, "false", 5) == 0) { *out = false; return true; }
    return false;
}

static const char *j_get_params(const char *req_json) {
    const char *p = j_obj_find(req_json, "params");
    if (!p) return NULL;
    p = j_skip_ws(p);
    return (*p == '{') ? p : NULL;
}

static void j_escape(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    for (size_t i = 0; src && src[i] && o + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c < 0x20) {
            dst[o++] = ' ';
        } else {
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
}

/* ---------- Base64 helpers ---------- */

static const char k_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64_enc(const uint8_t *in, size_t len, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        if (o + 4 >= cap) return (size_t)-1;
        out[o++] = k_b64[(v >> 18) & 63U];
        out[o++] = k_b64[(v >> 12) & 63U];
        out[o++] = (i + 1 < len) ? k_b64[(v >> 6) & 63U] : '=';
        out[o++] = (i + 2 < len) ? k_b64[v & 63U] : '=';
    }
    out[o] = '\0';
    return o;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_dec(const char *in, uint8_t *out, size_t cap, size_t *out_len) {
    size_t slen = strlen(in);
    if (slen % 4 != 0) return -1;
    size_t o = 0;
    for (size_t i = 0; i < slen; i += 4) {
        int a = b64_val(in[i]);
        int b = b64_val(in[i + 1]);
        int c = (in[i + 2] == '=') ? -2 : b64_val(in[i + 2]);
        int d = (in[i + 3] == '=') ? -2 : b64_val(in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)(c >= 0 ? c : 0) << 6) | (uint32_t)(d >= 0 ? d : 0);
        if (o >= cap) return -1;
        out[o++] = (uint8_t)(v >> 16);
        if (c >= 0) {
            if (o >= cap) return -1;
            out[o++] = (uint8_t)(v >> 8);
        }
        if (d >= 0) {
            if (o >= cap) return -1;
            out[o++] = (uint8_t)v;
        }
    }
    *out_len = o;
    return 0;
}

/* ---------- Transport callbacks (USB-Serial-JTAG + Wi-Fi STA TCP) ---------- */

static int usb_read(unsigned char *buf, int len, int timeout_ms) {
    int eff_ms = timeout_ms;
    bool probe_cap = (s_usb_probing && wifi_link_is_configured() && eff_ms > 900);
    if (probe_cap) eff_ms = 900;

    if (s_usb_probing && wifi_link_is_ready() && !usb_serial_jtag_is_connected()) {
        return -1;
    }

    TickType_t ticks = (eff_ms <= 0) ? 0 : pdMS_TO_TICKS((uint32_t)eff_ms);
    int n = usb_serial_jtag_read_bytes(buf, (uint32_t)len, ticks);
    if (n > 0) {
        s_usb_probing = false;
        return n;
    }
    if (probe_cap && n == 0) {
        return -1;
    }
    return (n < 0) ? -1 : n;
}

static int usb_write(const unsigned char *buf, int len) {
    if (!usb_serial_jtag_is_connected()) {
        return -1;
    }
    int sent = 0;
    TickType_t wait_t = s_usb_probing ? pdMS_TO_TICKS(30) : pdMS_TO_TICKS(200);
    while (sent < len) {
        int n = usb_serial_jtag_write_bytes(buf + sent, (size_t)(len - sent), wait_t);
        if (n < 0) return -1;
        if (n == 0) break;
        sent += n;
    }
    (void)usb_serial_jtag_wait_tx_done(wait_t);
    return (sent == len) ? sent : -1;
}

static ob_transport_t s_active_transport = OB_TRANSPORT_NONE;

static int dual_read(void *ctx, unsigned char *buf, int len, int timeout_ms) {
    ob_transport_t *tr = (ob_transport_t *)ctx;
    if (tr && *tr == OB_TRANSPORT_WIFI) {
        return wifi_link_read(NULL, buf, len, timeout_ms);
    }
    return usb_read(buf, len, timeout_ms);
}

static int dual_write(void *ctx, const unsigned char *buf, int len) {
    ob_transport_t *tr = (ob_transport_t *)ctx;
    if (tr && *tr == OB_TRANSPORT_WIFI) {
        return wifi_link_write(NULL, buf, len);
    }
    return usb_write(buf, len);
}

static unsigned long idf_millis(void *ctx) {
    (void)ctx;
    return (unsigned long)(esp_timer_get_time() / 1000ULL);
}

static void idf_nonce(void *ctx, char out32[33]) {
    static const char *const xd = "0123456789abcdef";
    (void)ctx;
    for (int i = 0; i < 32; i += 8) {
        uint32_t r = esp_random();
        for (int k = 0; k < 8; k++) out32[i + k] = xd[(r >> (k * 4)) & 15U];
    }
    out32[32] = '\0';
}

static void idf_rand(void *ctx, unsigned char *buf, size_t n) {
    (void)ctx;
    esp_fill_random(buf, n);
}

static void emit_null(void *ctx, const char *line) {
    (void)ctx;
    (void)line;
}

static void refresh_oled_lora(void) {
    heltec_lora_status_t st;
    sx1262_heltec_get_status(&st);
    oled_ui_set_lora(st.sx1262_ok, st.cfg.freq_hz, st.cfg.sf, st.cfg.sx_power_dbm,
                     st.tx_count, st.rx_count, st.last_rssi_dbm);
}

/* ---------- RPC handlers ---------- */

static int rpc_heltec_info(char *res, size_t cap) {
    heltec_lora_status_t st;
    sx1262_heltec_get_status(&st);
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    const char *tr = (s_active_transport == OB_TRANSPORT_WIFI) ? "wifi" :
                     (s_active_transport == OB_TRANSPORT_USB) ? "usb" : "none";
    uint32_t vbat = heltec_read_vbat_mv();
    unsigned long up = (unsigned long)(esp_timer_get_time() / 1000ULL);
    int n = snprintf(res, cap,
                     "{\"board\":\"heltec_wifi_lora_32_v4_r8\",\"chip\":\"esp32s3\","
                     "\"psram\":\"8MB_OPI\",\"flash\":\"16MB\",\"fw\":\"ob-heltec-0.1\","
                     "\"transport\":\"%s\",\"v5_selftest\":%d,\"sx1262_ok\":%s,"
                     "\"fem_chip\":\"%s\",\"led\":%s,\"vbat_mv\":%lu,\"uptime_ms\":%lu,"
                     "\"wifi_configured\":%s,\"wifi_sta\":%s,\"wifi_ready\":%s,\"wifi_ip\":\"%s\","
                     "\"features\":[\"lora868\",\"oled\",\"led\",\"wifi\",\"sealed_v5\"]}",
                     tr, g_v5_selftest, st.sx1262_ok ? "true" : "false",
                     st.fem_chip, heltec_get_led() ? "true" : "false",
                     (unsigned long)vbat, up,
                     wst.configured ? "true" : "false",
                     wst.sta_connected ? "true" : "false",
                     wst.has_ip ? "true" : "false", wst.ip);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_heltec_wifi_status(char *res, size_t cap) {
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    char es[OB_WIFI_SSID_MAX * 2 + 1], eh[OB_WIFI_HOST_MAX * 2 + 1];
    j_escape(es, sizeof(es), wst.ssid);
    j_escape(eh, sizeof(eh), wst.host);
    int n = snprintf(res, cap,
                     "{\"ok\":true,\"ssid\":\"%s\",\"host\":\"%s\",\"port\":%u,"
                     "\"has_password\":%s,\"configured\":%s,\"sta_connected\":%s,"
                     "\"wifi_ready\":%s,\"ip\":\"%s\"}",
                     es, eh, (unsigned)wst.port,
                     wst.has_password ? "true" : "false",
                     wst.configured ? "true" : "false",
                     wst.sta_connected ? "true" : "false",
                     wst.has_ip ? "true" : "false", wst.ip);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_heltec_led(const char *req, char *res, size_t cap) {
    const char *params = j_get_params(req);
    if (!params) return -1;
    const char *v = j_obj_find(params, "on");
    bool on = false;
    if (v && j_parse_bool(v, &on)) {
        heltec_set_led(on);
    } else {
        char state[12];
        v = j_obj_find(params, "state");
        if (!v || !j_parse_str(v, state, sizeof(state) - 1, NULL)) return -1;
        if (strcmp(state, "on") == 0) on = true;
        else if (strcmp(state, "off") == 0) on = false;
        else return -1;
        heltec_set_led(on);
    }
    oled_ui_set_lines(on ? "LED: ON" : "LED: OFF", NULL);
    int n = snprintf(res, cap, "{\"ok\":true,\"led\":%s}", on ? "true" : "false");
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_heltec_oled(const char *req, char *res, size_t cap) {
    const char *params = j_get_params(req);
    if (!params) return -1;
    char l1[24] = {0}, l2[24] = {0};
    bool has1 = false, has2 = false;
    const char *v = j_obj_find(params, "line1");
    if (v) {
        if (!j_parse_str(v, l1, sizeof(l1) - 1, NULL)) return -1;
        has1 = true;
    }
    v = j_obj_find(params, "line2");
    if (v) {
        if (!j_parse_str(v, l2, sizeof(l2) - 1, NULL)) return -1;
        has2 = true;
    }
    if (!has1 && !has2) return -1;
    oled_ui_set_lines(has1 ? l1 : NULL, has2 ? l2 : NULL);
    int n = snprintf(res, cap, "{\"ok\":true}");
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_heltec_set_wifi(const char *req, char *res, size_t cap) {
    const char *params = j_get_params(req);
    if (!params) return -1;
    char ssid[OB_WIFI_SSID_MAX + 1];
    char pass[OB_WIFI_PASS_MAX + 1];
    char host[OB_WIFI_HOST_MAX + 1];
    size_t slen = 0;
    const char *v = j_obj_find(params, "ssid");
    if (!v || !j_parse_str(v, ssid, OB_WIFI_SSID_MAX, &slen) || slen == 0) return -1;

    bool upd_pass = false;
    pass[0] = '\0';
    v = j_obj_find(params, "password");
    if (v) {
        if (!j_parse_str(v, pass, OB_WIFI_PASS_MAX, NULL)) return -1;
        upd_pass = true;
    }

    bool has_host = false;
    host[0] = '\0';
    v = j_obj_find(params, "host");
    if (v) {
        size_t hlen = 0;
        if (!j_parse_str(v, host, OB_WIFI_HOST_MAX, &hlen) || hlen == 0) return -1;
        has_host = true;
    }

    bool upd_port = false;
    int64_t pval = 9876;
    v = j_obj_find(params, "port");
    if (v) {
        if (!j_parse_int64(v, &pval) || pval < 1 || pval > 65535) return -1;
        upd_port = true;
    }

    if (wifi_link_set_config(ssid, pass, upd_pass, has_host ? host : NULL, (uint16_t)pval, upd_port) != 0) {
        return -1;
    }
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    char es[OB_WIFI_SSID_MAX * 2 + 1], eh[OB_WIFI_HOST_MAX * 2 + 1];
    j_escape(es, sizeof(es), wst.ssid);
    j_escape(eh, sizeof(eh), wst.host);
    int n = snprintf(res, cap,
                     "{\"ok\":true,\"ssid\":\"%s\",\"host\":\"%s\",\"port\":%u,"
                     "\"configured\":%s,\"wifi_ready\":%s,\"ip\":\"%s\"}",
                     es, eh, (unsigned)wst.port,
                     wst.configured ? "true" : "false",
                     wst.has_ip ? "true" : "false", wst.ip);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static const char *sync_mode_name(uint8_t sync_mode) {
    switch (sync_mode) {
    case HELTEC_SYNC_PUBLIC:     return "public";
    case HELTEC_SYNC_MESHTASTIC: return "meshtastic";
    case HELTEC_SYNC_PRIVATE:
    default:                     return "private";
    }
}

static const char *sync_word_hex_str(uint8_t sync_mode) {
    switch (sync_mode) {
    case HELTEC_SYNC_PUBLIC:     return "0x3444";
    case HELTEC_SYNC_MESHTASTIC: return "0x24b4";
    case HELTEC_SYNC_PRIVATE:
    default:                     return "0x1424";
    }
}

static int rpc_lora_status(char *res, size_t cap) {
    heltec_lora_status_t st;
    sx1262_heltec_get_status(&st);
    int n = snprintf(res, cap,
                     "{\"ok\":true,\"sx1262_ok\":%s,\"fem_chip\":\"%s\","
                     "\"freq_hz\":%lu,\"sf\":%u,\"bw_khz\":%u,\"cr\":%u,\"sx_power_dbm\":%d,"
                     "\"sync_mode\":\"%s\",\"sync_word_hex\":\"%s\",\"preamble_len\":%u,"
                     "\"tx_count\":%lu,\"rx_count\":%lu,\"crc_err_count\":%lu,"
                     "\"last_rssi_dbm\":%d,\"last_snr_x4\":%d,\"rx_pending\":%u,"
                     "\"device_errors\":%u,\"chip_status\":%u}",
                     st.sx1262_ok ? "true" : "false", st.fem_chip,
                     (unsigned long)st.cfg.freq_hz, (unsigned)st.cfg.sf,
                     (unsigned)st.cfg.bw_khz, (unsigned)st.cfg.cr, (int)st.cfg.sx_power_dbm,
                     sync_mode_name(st.cfg.sync_mode), sync_word_hex_str(st.cfg.sync_mode),
                     (unsigned)st.cfg.preamble_len,
                     (unsigned long)st.tx_count, (unsigned long)st.rx_count,
                     (unsigned long)st.crc_err_count, (int)st.last_rssi_dbm,
                     (int)st.last_snr_x4, (unsigned)st.rx_pending,
                     (unsigned)st.device_errors, (unsigned)st.chip_status);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_lora_config(const char *req, char *res, size_t cap) {
    const char *params = j_get_params(req);
    if (!params) return -1;
    heltec_lora_status_t st;
    sx1262_heltec_get_status(&st);
    heltec_lora_cfg_t cfg = st.cfg;

    const char *v = j_obj_find(params, "preset");
    if (v) {
        char preset[40];
        if (!j_parse_str(v, preset, sizeof(preset) - 1, NULL)) return -1;
        if (strcmp(preset, "meshtastic_eu868_longfast") == 0) {
            cfg.freq_hz = 869525000UL;
            cfg.sf = 11;
            cfg.bw_khz = 250;
            cfg.cr = 5;
            cfg.sync_mode = HELTEC_SYNC_MESHTASTIC;
            cfg.preamble_len = HELTEC_MESHTASTIC_PREAMBLE_LEN;
        } else if (strcmp(preset, "eu868_default") == 0) {
            cfg.freq_hz = 868000000UL;
            cfg.sf = 7;
            cfg.bw_khz = 125;
            cfg.cr = 5;
            cfg.sync_mode = HELTEC_SYNC_PRIVATE;
            cfg.preamble_len = HELTEC_DEFAULT_PREAMBLE_LEN;
        } else {
            return -1;
        }
    }

    int64_t val = 0;
    v = j_obj_find(params, "freq_hz");
    if (v) { if (!j_parse_int64(v, &val)) return -1; cfg.freq_hz = (uint32_t)val; }
    v = j_obj_find(params, "sf");
    if (v) { if (!j_parse_int64(v, &val) || val < 7 || val > 12) return -1; cfg.sf = (uint8_t)val; }
    v = j_obj_find(params, "bw_khz");
    if (v) { if (!j_parse_int64(v, &val)) return -1; cfg.bw_khz = (uint16_t)val; }
    v = j_obj_find(params, "cr");
    if (v) { if (!j_parse_int64(v, &val) || val < 5 || val > 8) return -1; cfg.cr = (uint8_t)val; }
    v = j_obj_find(params, "sx_power_dbm");
    if (v) { if (!j_parse_int64(v, &val) || val < -9 || val > 18) return -1; cfg.sx_power_dbm = (int8_t)val; }
    v = j_obj_find(params, "sync_mode");
    if (v) {
        char mode[20];
        if (!j_parse_str(v, mode, sizeof(mode) - 1, NULL)) return -1;
        if (strcmp(mode, "private") == 0) {
            cfg.sync_mode = HELTEC_SYNC_PRIVATE;
        } else if (strcmp(mode, "public") == 0) {
            cfg.sync_mode = HELTEC_SYNC_PUBLIC;
        } else if (strcmp(mode, "meshtastic") == 0) {
            cfg.sync_mode = HELTEC_SYNC_MESHTASTIC;
        } else {
            return -1;
        }
    }
    v = j_obj_find(params, "preamble_len");
    if (v) {
        if (!j_parse_int64(v, &val) ||
            val < (int64_t)HELTEC_LORA_MIN_PREAMBLE_LEN ||
            val > (int64_t)HELTEC_LORA_MAX_PREAMBLE_LEN) {
            return -1;
        }
        cfg.preamble_len = (uint16_t)val;
    }

    int rc = sx1262_heltec_configure(&cfg);
    if (rc == -1) return -1;
    if (rc != 0) {
        int n = snprintf(res, cap, "{\"ok\":false,\"error\":\"sx1262_unavailable\"}");
        return (n > 0 && (size_t)n < cap) ? 1 : -1;
    }
    refresh_oled_lora();
    return rpc_lora_status(res, cap);
}

static int rpc_lora_send(const char *req, char *res, size_t cap) {
    const char *params = j_get_params(req);
    if (!params) return -1;

    uint8_t raw[HELTEC_LORA_MAX_PAYLOAD];
    size_t len = 0;

    char b64[320];
    char txt[HELTEC_LORA_MAX_PAYLOAD + 1];
    const char *v = j_obj_find(params, "payload_b64");
    if (v) {
        if (!j_parse_str(v, b64, sizeof(b64) - 1, NULL)) return -1;
        if (b64_dec(b64, raw, sizeof(raw), &len) != 0 || len == 0) return -1;
    } else {
        v = j_obj_find(params, "text");
        if (!v || !j_parse_str(v, txt, HELTEC_LORA_MAX_PAYLOAD, &len) || len == 0) return -1;
        memcpy(raw, txt, len);
    }

    uint32_t tx_ms = 0;
    int rc = sx1262_heltec_send(raw, len, &tx_ms);
    if (rc != 0) {
        int n = snprintf(res, cap, "{\"ok\":false,\"error\":\"tx_failed\",\"rc\":%d}", rc);
        return (n > 0 && (size_t)n < cap) ? 1 : -1;
    }
    refresh_oled_lora();
    oled_ui_set_lines("TX OK", NULL);

    heltec_lora_status_t st;
    sx1262_heltec_get_status(&st);
    int n = snprintf(res, cap, "{\"ok\":true,\"bytes\":%u,\"tx_ms\":%lu,\"tx_count\":%lu}",
                     (unsigned)len, (unsigned long)tx_ms, (unsigned long)st.tx_count);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int rpc_lora_poll(char *res, size_t cap) {
    size_t pos = 0;
    pos += (size_t)snprintf(res + pos, cap - pos, "{\"packets\":[");
    int count = 0;
    heltec_lora_rx_pkt_t pkt;
    while (count < 8 && sx1262_heltec_pop_rx(&pkt)) {
        char b64[320];
        if (b64_enc(pkt.data, pkt.len, b64, sizeof(b64)) == (size_t)-1) break;
        if (pos + 400 >= cap) break;
        if (count > 0) pos += (size_t)snprintf(res + pos, cap - pos, ",");
        pos += (size_t)snprintf(res + pos, cap - pos,
                                "{\"seq\":%lu,\"ms\":%lu,\"rssi_dbm\":%d,\"snr_x4\":%d,"
                                "\"len\":%u,\"payload_b64\":\"%s\"}",
                                (unsigned long)pkt.seq, (unsigned long)pkt.rx_ms,
                                (int)pkt.rssi_dbm, (int)pkt.snr_x4,
                                (unsigned)pkt.len, b64);
        count++;
    }
    snprintf(res + pos, cap - pos, "]}");
    return 1;
}

static int ext_dispatch(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap) {
    (void)ctx;
    if (!method || !req_json || !result_json || cap == 0) return -1;
    if (strcmp(method, "heltec.info") == 0)        return rpc_heltec_info(result_json, cap);
    if (strcmp(method, "heltec.wifi_status") == 0) return rpc_heltec_wifi_status(result_json, cap);
    if (strcmp(method, "heltec.led") == 0)         return rpc_heltec_led(req_json, result_json, cap);
    if (strcmp(method, "heltec.oled") == 0)     return rpc_heltec_oled(req_json, result_json, cap);
    if (strcmp(method, "heltec.set_wifi") == 0) return rpc_heltec_set_wifi(req_json, result_json, cap);
    if (strcmp(method, "lora.status") == 0)     return rpc_lora_status(result_json, cap);
    if (strcmp(method, "lora.diag") == 0)       return rpc_lora_status(result_json, cap);
    if (strcmp(method, "lora.config") == 0)     return rpc_lora_config(req_json, result_json, cap);
    if (strcmp(method, "lora.send") == 0)       return rpc_lora_send(req_json, result_json, cap);
    if (strcmp(method, "lora.poll") == 0)       return rpc_lora_poll(result_json, cap);
    return 0;
}

/* ---------- Tasks ---------- */

static void lora_rx_task(void *arg) {
    (void)arg;
    uint32_t last_rx = 0;
    for (;;) {
        sx1262_heltec_poll_rx();
        heltec_lora_status_t st;
        sx1262_heltec_get_status(&st);
        if (st.rx_count != last_rx) {
            last_rx = st.rx_count;
            refresh_oled_lora();
            oled_ui_set_lines("RX PACKET", NULL);
        }
        vTaskDelay(pdMS_TO_TICKS(15));
    }
}

static void proto_task(void *arg) {
    (void)arg;

    usb_serial_jtag_driver_config_t usj_cfg = {
        .tx_buffer_size = 4096,
        .rx_buffer_size = 4096,
    };
    (void)usb_serial_jtag_driver_install(&usj_cfg);

    if (ob_selftest(emit_null, NULL) != 0) {
        oled_ui_set_link(OLED_LINK_ERROR);
        oled_ui_set_lines("SELFTEST FAIL", "Halted");
        for (;;) vTaskDelay(pdMS_TO_TICKS(1000));
    }

    (void)wifi_link_init();

    memset(&g_agent, 0, sizeof(g_agent));
    g_agent.read = dual_read;
    g_agent.write = dual_write;
    g_agent.millis = idf_millis;
    g_agent.nonce = idf_nonce;
    g_agent.ctx = (void *)&s_active_transport;
    g_agent.ext = ext_dispatch;
    g_agent.recv_timeout_ms = 60000;
    g_agent.rand = idf_rand;

    g_v5_selftest = sv5_selftest();
    g_agent.offer_sealed = (g_v5_selftest == 0);
    if (g_v5_selftest != 0) {
        oled_ui_set_lines("v5 selftest err", "plain v4 only");
    }
#ifdef OB_REQUIRE_SEALED
    g_agent.require_sealed = 1;
#endif

    static const char sync_mark[] = "OB-SER-SYNC\r\n";
    bool ever_connected = false;

    for (;;) {
        wifi_link_tick();

        /* 1. Try native USB-Serial-JTAG */
        if (usb_serial_jtag_is_connected()) {
            s_active_transport = OB_TRANSPORT_USB;
            s_usb_probing = true;
            uint8_t drain[128];
            while (usb_serial_jtag_read_bytes(drain, sizeof(drain), 0) > 0) {}
            (void)usb_write((const unsigned char *)sync_mark, sizeof(sync_mark) - 1);
            if (ob_handshake(&g_agent, OB_AGENT_ID, k_ob_psk) == 0) {
                s_usb_probing = false;
                ever_connected = true;
                oled_ui_set_link(g_agent.sealed ? OLED_LINK_USB_SEALED : OLED_LINK_USB_PLAIN);
                oled_ui_set_lines("Connected (USB)", "Ready");
                for (;;) {
                    wifi_link_tick();
                    if (ob_serve(&g_agent, 1) < 0) break;
                }
                s_active_transport = OB_TRANSPORT_NONE;
                oled_ui_set_link(OLED_LINK_LOST);
                vTaskDelay(pdMS_TO_TICKS(500));
                continue;
            }
            s_usb_probing = false;
        }

        /* 2. Fall back to Wi-Fi STA TCP */
        wifi_link_tick();
        if (wifi_link_is_ready() && wifi_link_connect_tcp(2500) == 0) {
            s_active_transport = OB_TRANSPORT_WIFI;
            if (ob_handshake(&g_agent, OB_AGENT_ID, k_ob_psk) == 0) {
                ever_connected = true;
                oled_ui_set_link(g_agent.sealed ? OLED_LINK_WIFI_SEALED : OLED_LINK_WIFI_PLAIN);
                oled_ui_set_lines("Connected (WiFi)", "Ready");
                for (;;) {
                    wifi_link_tick();
                    if (ob_serve(&g_agent, 1) < 0) break;
                }
            }
            wifi_link_disconnect_tcp();
        }

        s_active_transport = OB_TRANSPORT_NONE;
        oled_ui_set_link(ever_connected ? OLED_LINK_LOST : OLED_LINK_WAITING);
        for (int w = 0; w < 6; w++) {
            wifi_link_tick();
            vTaskDelay(pdMS_TO_TICKS(250));
        }
    }
}

void app_main(void) {
    (void)oled_ui_init(OB_AGENT_ID);
    (void)sx1262_heltec_init();
    refresh_oled_lora();

    if (k_ob_psk == NULL || k_ob_psk[0] == '\0') {
        oled_ui_set_link(OLED_LINK_ERROR);
        oled_ui_set_lines("PSK NOT SET", "Rebuild w/ OB_PSK");
        return;
    }

    xTaskCreatePinnedToCore(lora_rx_task, "lora_rx", LORA_TASK_STACK, NULL, LORA_TASK_PRIO, NULL, 1);
    xTaskCreatePinnedToCore(proto_task, "ob_proto", PROTO_TASK_STACK, NULL, PROTO_TASK_PRIO, NULL, 0);
}
