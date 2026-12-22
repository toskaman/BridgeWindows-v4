#include "panel_ui.h"
#include "ob_fonts.h"
#include "wifi_link.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "lvgl.h"

#define PANEL_WIDTH      800
#define PANEL_HEIGHT     480
#define PANEL_MAX_TILES  8
#define PANEL_ID_MAX     24
#define PANEL_LABEL_MAX  36
#define PANEL_STATE_MAX  20
#define PANEL_TITLE_MAX  48
#define PANEL_STATUS_MAX 64
#define PANEL_EVT_CAP    32
#define JSON_MAX_DEPTH   16
#define PANEL_MAX_DEVICES 24
#define PANEL_DEV_NAME_MAX 36
#define PANEL_DEV_KIND_MAX 40
#define PANEL_DEV_DETAIL_MAX 48
#define PANEL_DEV_META_MAX 24
#define PANEL_KIND_MAX 16
#define PANEL_META_MAX 20
#define PANEL_CF_TITLE_MAX 40
#define PANEL_CF_TEXT_MAX 160
#define PANEL_DECISION_MAX 11
#define DEV_ROW_H        76

#define EVT_KIND_TILE    0
#define EVT_KIND_DEVICE  1
#define EVT_KIND_CONFIRM 2

#define BAR_HEIGHT       56
#define GRID_TOP         BAR_HEIGHT
#define TILE_COLS        4
#define TILE_MARGIN_X    16
#define TILE_MARGIN_Y    16
#define TILE_GAP_X       16
#define TILE_GAP_Y       16
#define TILE_W           180
#define TILE_H           160

/* Cockpit nocturne palette (Neon redesign, 21dec): deeper blue-black canvas,
 * sky-cyan accent, high-luminance state colors for 2 m desk legibility. */
#define COL_BG_SCREEN    0x0B0F17
#define COL_BG_BAR       0x141B26
#define COL_BORDER_BAR   0x283548
#define COL_TEXT_PRIMARY 0xF1F5F9
#define COL_TEXT_MUTED   0x7C8FA8
#define COL_TEXT_STATUS  0x9FB0C7

#define COL_PANEL        0x141B26
#define COL_PANEL_RAISED 0x1D2736
#define COL_SHADOW       0x05070B
#define COL_BORDER       0x283548
#define COL_BORDER_STRONG 0x3E506B
#define COL_TEXT_SECONDARY 0x9FB0C7
#define COL_ACCENT       0x38BDF8
#define COL_ACCENT_SOFT  0x1E4D7B
#define COL_TILE_ON      0x122B49
#define COL_TILE_ON_PRESS 0x193A61
#define COL_SUCCESS      0x34D399
#define COL_WARNING      0xFBBF24
#define COL_ERROR        0xF87171
#define COL_DANGER_FILL  0xB91C1C
#define COL_PILL_ACCENT_BG 0x163656
#define COL_PILL_OK_BG   0x0F2B23
#define COL_PILL_WARN_BG 0x2D220B
#define COL_PILL_ERR_BG  0x331418
#define COL_SCRIM        0x05070B

#define COL_TILE_NEUTRAL_BG     0x141B26
#define COL_TILE_NEUTRAL_BORDER 0x283548
#define COL_TILE_NEUTRAL_STATE  0x7C8FA8

#define COL_TILE_ACCENT_BG      0x122B49
#define COL_TILE_ACCENT_BORDER  0x1E4D7B
#define COL_TILE_ACCENT_STATE   0x38BDF8

#define COL_LINK_WAIT    0xFBBF24
#define COL_LINK_OK      0x34D399
#define COL_LINK_ERR     0xF87171

typedef enum { TC_OFF = 0, TC_ON, TC_BUSY, TC_ERROR, TC_UNKNOWN, TC_INFO } tile_class_t;

typedef struct {
    char id[PANEL_ID_MAX + 1];
    char label[PANEL_LABEL_MAX + 1];
    char state[PANEL_STATE_MAX + 1];
    char kind[PANEL_KIND_MAX + 1];
    char meta[PANEL_META_MAX + 1];
    int8_t state_class; /* -1 = auto (classify from state text) */
    bool has_class;
    bool controllable;
} tile_model_t;

typedef struct {
    char id[PANEL_ID_MAX + 1];
    uint32_t seq;
    uint32_t ms;
    uint8_t kind;
    char decision[PANEL_DECISION_MAX + 1];
} panel_evt_t;

typedef struct {
    char id[PANEL_ID_MAX + 1];
    char name[PANEL_DEV_NAME_MAX + 1];
    char kind[PANEL_DEV_KIND_MAX + 1];
    char state[12];
    char detail[PANEL_DEV_DETAIL_MAX + 1];
    char meta[PANEL_DEV_META_MAX + 1];
    int8_t state_class; /* -1 = auto (classify from token/text) */
    bool has_class;
    bool controllable;
} device_model_t;

static SemaphoreHandle_t s_lvgl_mux = NULL;
static SemaphoreHandle_t s_evt_mux = NULL;

static lv_obj_t *s_title_lbl = NULL;
static lv_obj_t *s_link_lbl = NULL;
static lv_obj_t *s_link_pill = NULL;
static lv_obj_t *s_link_dot = NULL;
static lv_obj_t *s_status_lbl = NULL;
static lv_obj_t *s_notice_card = NULL;
static lv_obj_t *s_notice_lbl = NULL;
static lv_obj_t *s_notice_sub = NULL;
static lv_obj_t *s_tile_btns[PANEL_MAX_TILES];
static lv_obj_t *s_tile_lbls[PANEL_MAX_TILES];
static lv_obj_t *s_tile_states[PANEL_MAX_TILES];
static lv_obj_t *s_tile_rails[PANEL_MAX_TILES];
static lv_obj_t *s_tile_icons[PANEL_MAX_TILES];
static lv_obj_t *s_tile_shapes[PANEL_MAX_TILES];
static lv_obj_t *s_tile_kinds[PANEL_MAX_TILES];
static lv_obj_t *s_tile_metas[PANEL_MAX_TILES];
static lv_obj_t *s_tile_pills[PANEL_MAX_TILES];
static lv_obj_t *s_sync_lbl = NULL;
static lv_obj_t *s_tab_tiles_lbl = NULL;
static lv_obj_t *s_tab_dev_lbl = NULL;
static lv_obj_t *s_tab_tiles_btn = NULL;
static lv_obj_t *s_tab_dev_btn = NULL;
static uint32_t s_last_sync_s = 0;

static tile_model_t s_tiles[PANEL_MAX_TILES];
static int s_tile_count = 0;

static panel_evt_t s_evt_buf[PANEL_EVT_CAP];
static uint8_t s_evt_head = 0;
static uint8_t s_evt_count = 0;
static uint32_t s_evt_seq = 0;
static bool s_evt_dropped = false;

/* Views: 0 = tiles grid, 1 = devices list. */
static int s_view = 0;
static lv_obj_t *s_view_btn_lbl = NULL;
static lv_obj_t *s_dev_list = NULL;
static lv_obj_t *s_dev_empty = NULL;
static lv_obj_t *s_dev_rows[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_dots[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_names[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_kinds[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_details[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_rails[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_badges[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_icons[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_pills[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_pill_dots[PANEL_MAX_DEVICES];
static lv_obj_t *s_dev_pill_lbls[PANEL_MAX_DEVICES];
static device_model_t s_devices[PANEL_MAX_DEVICES];
static int s_dev_count = 0;
static char s_tiles_title[PANEL_TITLE_MAX + 1] = "OpenBridge";
static char s_dev_title[PANEL_CF_TITLE_MAX + 1] = "Devices";

/* Physical approval dialog. Only a tap on Approve can produce "approve". */
static lv_obj_t *s_cf_overlay = NULL;
static lv_obj_t *s_cf_card = NULL;
static lv_obj_t *s_cf_stripe = NULL;
static lv_obj_t *s_cf_badge = NULL;
static lv_obj_t *s_cf_badge_lbl = NULL;
static lv_obj_t *s_cf_title = NULL;
static lv_obj_t *s_cf_text = NULL;
static lv_obj_t *s_cf_count = NULL;
static lv_obj_t *s_cf_ok_btn = NULL;
static lv_obj_t *s_cf_no_btn = NULL;
static bool s_cf_danger = false;
static lv_timer_t *s_cf_timer = NULL;
static bool s_cf_active = false;
static int s_cf_remaining = 0;
static char s_cf_id[PANEL_ID_MAX + 1];

/* Buttons change colour when pressed and nothing else: no theme grow (Kconfig), no slide, and theme
 * transitions last 0 ms (Kconfig). Geometry changes on press force partial redraws over several frames and
 * look like the widget shakes. Do not set a NULL transition here: LVGL 9.1 dereferences it on every press. */
static void flat_button(lv_obj_t *b) {
    lv_obj_set_style_transform_width(b, 0, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_set_style_transform_height(b, 0, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_set_style_translate_y(b, 0, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_set_style_shadow_width(b, 0, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_set_style_outline_width(b, 0, LV_PART_MAIN | LV_STATE_FOCUS_KEY);
}

/* ---------- Minimal strict JSON parser helpers ---------- */

static const char *j_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const char *j_parse_string(const char *p, char *out, size_t max_len, size_t *out_len) {
    if (!p || *p != '"') {
        return NULL;
    }
    p++;
    size_t len = 0;
    while (*p && *p != '"') {
        unsigned char uc = (unsigned char)*p;
        if (uc < 0x20) {
            return NULL;
        }
        if (*p == '\\') {
            p++;
            char esc = *p;
            if (!esc) {
                return NULL;
            }
            if (esc == 'u') {
                int h0 = hex_val(p[1]);
                int h1 = hex_val(p[2]);
                int h2 = hex_val(p[3]);
                int h3 = hex_val(p[4]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                    return NULL;
                }
                uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                p += 5;
                char utf8[3];
                size_t ulen = 0;
                if (cp < 0x80) {
                    utf8[0] = (char)cp;
                    ulen = 1;
                } else if (cp < 0x800) {
                    utf8[0] = (char)(0xC0 | (cp >> 6));
                    utf8[1] = (char)(0x80 | (cp & 0x3F));
                    ulen = 2;
                } else {
                    utf8[0] = (char)(0xE0 | (cp >> 12));
                    utf8[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    utf8[2] = (char)(0x80 | (cp & 0x3F));
                    ulen = 3;
                }
                if (out) {
                    if (len + ulen > max_len) {
                        return NULL;
                    }
                    memcpy(out + len, utf8, ulen);
                }
                len += ulen;
                continue;
            }
            char c = 0;
            switch (esc) {
                case '"':  c = '"';  break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                case 'b':  c = '\b'; break;
                case 'f':  c = '\f'; break;
                case 'n':  c = '\n'; break;
                case 'r':  c = '\r'; break;
                case 't':  c = '\t'; break;
                default:   return NULL;
            }
            p++;
            if (out) {
                if (len + 1 > max_len) {
                    return NULL;
                }
                out[len] = c;
            }
            len++;
        } else {
            if (out) {
                if (len + 1 > max_len) {
                    return NULL;
                }
                out[len] = *p;
            }
            len++;
            p++;
        }
    }
    if (*p != '"') {
        return NULL;
    }
    if (out) {
        out[len] = '\0';
    }
    if (out_len) {
        *out_len = len;
    }
    return p + 1;
}

static const char *j_skip_value(const char *p, int depth) {
    if (!p || depth > JSON_MAX_DEPTH) {
        return NULL;
    }
    p = j_skip_ws(p);
    if (*p == '"') {
        return j_parse_string(p, NULL, 0, NULL);
    }
    if (*p == '{') {
        p = j_skip_ws(p + 1);
        if (*p == '}') {
            return p + 1;
        }
        for (;;) {
            p = j_parse_string(p, NULL, 0, NULL);
            if (!p) return NULL;
            p = j_skip_ws(p);
            if (*p != ':') return NULL;
            p = j_skip_value(p + 1, depth + 1);
            if (!p) return NULL;
            p = j_skip_ws(p);
            if (*p == ',') {
                p = j_skip_ws(p + 1);
                continue;
            }
            if (*p == '}') {
                return p + 1;
            }
            return NULL;
        }
    }
    if (*p == '[') {
        p = j_skip_ws(p + 1);
        if (*p == ']') {
            return p + 1;
        }
        for (;;) {
            p = j_skip_value(p, depth + 1);
            if (!p) return NULL;
            p = j_skip_ws(p);
            if (*p == ',') {
                p = j_skip_ws(p + 1);
                continue;
            }
            if (*p == ']') {
                return p + 1;
            }
            return NULL;
        }
    }
    if (strncmp(p, "true", 4) == 0)  return p + 4;
    if (strncmp(p, "false", 5) == 0) return p + 5;
    if (strncmp(p, "null", 4) == 0)  return p + 4;
    if (*p == '-' || (*p >= '0' && *p <= '9')) {
        if (*p == '-') p++;
        if (!(*p >= '0' && *p <= '9')) return NULL;
        while (*p >= '0' && *p <= '9') p++;
        if (*p == '.') {
            p++;
            if (!(*p >= '0' && *p <= '9')) return NULL;
            while (*p >= '0' && *p <= '9') p++;
        }
        if (*p == 'e' || *p == 'E') {
            p++;
            if (*p == '+' || *p == '-') p++;
            if (!(*p >= '0' && *p <= '9')) return NULL;
            while (*p >= '0' && *p <= '9') p++;
        }
        return p;
    }
    return NULL;
}

static const char *j_obj_find(const char *obj_start, const char *target_key) {
    const char *p = j_skip_ws(obj_start);
    if (*p != '{') {
        return NULL;
    }
    p = j_skip_ws(p + 1);
    if (*p == '}') {
        return NULL;
    }
    char key_buf[64];
    for (;;) {
        size_t klen = 0;
        const char *after_key = j_parse_string(p, key_buf, sizeof(key_buf) - 1, &klen);
        bool key_matched = false;
        if (!after_key) {
            after_key = j_parse_string(p, NULL, 0, NULL);
            if (!after_key) return NULL;
        } else if (strcmp(key_buf, target_key) == 0) {
            key_matched = true;
        }
        p = j_skip_ws(after_key);
        if (*p != ':') {
            return NULL;
        }
        p = j_skip_ws(p + 1);
        if (key_matched) {
            return p;
        }
        p = j_skip_value(p, 0);
        if (!p) {
            return NULL;
        }
        p = j_skip_ws(p);
        if (*p == ',') {
            p = j_skip_ws(p + 1);
            continue;
        }
        if (*p == '}') {
            return NULL;
        }
        return NULL;
    }
}

static const char *j_get_params_obj(const char *req_json) {
    const char *v = j_obj_find(req_json, "params");
    if (!v || *v != '{') {
        return NULL;
    }
    return v;
}

static bool j_parse_int(const char *p, int *out) {
    if (!p || !out) {
        return false;
    }
    p = j_skip_ws(p);
    bool neg = false;
    if (*p == '-') {
        neg = true;
        p++;
    }
    if (*p < '0' || *p > '9') {
        return false;
    }
    long long acc = 0;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10 + (*p - '0');
        if (acc > 2147483647LL) {
            return false;
        }
        p++;
    }
    if (*p == '.' || *p == 'e' || *p == 'E') {
        return false;
    }
    p = j_skip_ws(p);
    if (*p != '\0' && *p != ',' && *p != '}' && *p != ']') {
        return false;
    }
    *out = (int)(neg ? -acc : acc);
    return true;
}

static size_t j_escape_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return 0;
    }
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    size_t out = 0;
    for (const char *p = src; *p && out + 2 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            if (out + 2 >= cap) break;
            dst[out++] = '\\';
            dst[out++] = (char)c;
        } else if (c < 0x20) {
            dst[out++] = ' ';
        } else {
            dst[out++] = (char)c;
        }
    }
    dst[out] = '\0';
    return out;
}

static bool is_valid_tile_id(const char *id, size_t len) {
    if (len < 1 || len > PANEL_ID_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = id[i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

/* ---------- Tap event ring buffer ---------- */

static void evt_push_ex(const char *id, uint8_t kind, const char *decision) {
    if (!s_evt_mux || !id || id[0] == '\0') {
        return;
    }
    if (xSemaphoreTake(s_evt_mux, pdMS_TO_TICKS(50)) != pdTRUE) {
        return;
    }
    uint8_t idx;
    if (s_evt_count == PANEL_EVT_CAP) {
        idx = s_evt_head;
        s_evt_head = (uint8_t)((s_evt_head + 1) % PANEL_EVT_CAP);
        s_evt_dropped = true;
    } else {
        idx = (uint8_t)((s_evt_head + s_evt_count) % PANEL_EVT_CAP);
        s_evt_count++;
    }
    s_evt_seq++;
    strncpy(s_evt_buf[idx].id, id, PANEL_ID_MAX);
    s_evt_buf[idx].id[PANEL_ID_MAX] = '\0';
    s_evt_buf[idx].seq = s_evt_seq;
    s_evt_buf[idx].ms = (uint32_t)(esp_timer_get_time() / 1000ULL);
    s_evt_buf[idx].kind = kind;
    if (decision) {
        strncpy(s_evt_buf[idx].decision, decision, PANEL_DECISION_MAX);
        s_evt_buf[idx].decision[PANEL_DECISION_MAX] = '\0';
    } else {
        s_evt_buf[idx].decision[0] = '\0';
    }
    xSemaphoreGive(s_evt_mux);
}

static void evt_push(const char *id) {
    evt_push_ex(id, EVT_KIND_TILE, NULL);
}

/* ---------- LVGL helpers (caller must hold s_lvgl_mux) ---------- */

/* ---------- State classes + geometric glyphs (Neon redesign) ---------- */
typedef enum { GL_GENERIC = 0, GL_LIGHT, GL_TV, GL_PLUG, GL_PHONE, GL_VACUUM, GL_THERMOSTAT, GL_ROUTER, GL_SENSOR, GL_SWITCH } glyph_type_t;

static bool contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) {
        return false;
    }
    size_t nl = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (needle[i] && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) {
                break;
            }
            i++;
        }
        if (i == nl) {
            return true;
        }
    }
    return false;
}

static bool eq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) {
            return false;
        }
    }
    return *a == '\0' && *b == '\0';
}

static tile_class_t classify_state(const char *state) {
    if (!state || !*state) {
        return TC_UNKNOWN;
    }
    if (contains_ci(state, "ERREUR") || contains_ci(state, "error") || contains_ci(state, "INJOIGNABLE")) {
        return TC_ERROR;
    }
    if (contains_ci(state, "EN COURS") || contains_ci(state, "busy") || contains_ci(state, "pending")) {
        return TC_BUSY;
    }
    if (contains_ci(state, "INCONNU") || eq_ci(state, "unknown")) {
        return TC_UNKNOWN;
    }
    if (contains_ci(state, "ALLUMÉ") || contains_ci(state, "EN LECTURE") || contains_ci(state, "OUVERT") ||
        contains_ci(state, "DÉVERROUILLÉ") || eq_ci(state, "on") || eq_ci(state, "online") ||
        eq_ci(state, "playing") || eq_ci(state, "open") || eq_ci(state, "unlocked")) {
        return TC_ON;
    }
    if (contains_ci(state, "ÉTEINT") || contains_ci(state, "EN VEILLE") || contains_ci(state, "FERMÉ") ||
        contains_ci(state, "VERROUILLÉ") || contains_ci(state, "HORS LIGNE") ||
        eq_ci(state, "off") || eq_ci(state, "offline") || eq_ci(state, "closed") || eq_ci(state, "locked")) {
        return TC_OFF;
    }
    if (contains_ci(state, "EN LIGNE") || contains_ci(state, "EN PAUSE") || eq_ci(state, "info") ||
        contains_ci(state, "°") || strchr(state, '%') || contains_ci(state, "ppm")) {
        return TC_INFO;
    }
    /* Unrecognized non-empty text: numeric sensor values are INFO, words are UNKNOWN. */
    for (const char *p = state; *p; p++) {
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (unsigned char)*p >= 0x80) {
            return TC_UNKNOWN;
        }
    }
    return TC_INFO;
}

static int parse_state_class(const char *s) {
    if (!s) {
        return -1;
    }
    if (eq_ci(s, "on")) return TC_ON;
    if (eq_ci(s, "off")) return TC_OFF;
    if (eq_ci(s, "busy")) return TC_BUSY;
    if (eq_ci(s, "error")) return TC_ERROR;
    if (eq_ci(s, "unknown")) return TC_UNKNOWN;
    if (eq_ci(s, "info")) return TC_INFO;
    return -1;
}

static tile_class_t device_token_class(const char *token) {
    if (!token || !*token) {
        return TC_UNKNOWN;
    }
    if (eq_ci(token, "online")) {
        return TC_INFO;
    }
    if (eq_ci(token, "offline")) {
        return TC_OFF;
    }
    int c = parse_state_class(token);
    return c >= 0 ? (tile_class_t)c : classify_state(token);
}

static void touch_sync(void) {
    s_last_sync_s = (uint32_t)(esp_timer_get_time() / 1000000);
}

static void sync_timer_cb(lv_timer_t *t) {
    (void)t;
    if (!s_sync_lbl) {
        return;
    }
    uint32_t now_s = (uint32_t)(esp_timer_get_time() / 1000000);
    uint32_t age = (s_last_sync_s && now_s >= s_last_sync_s) ? (now_s - s_last_sync_s) : 0;
    char buf[32];
    if (!s_last_sync_s) {
        snprintf(buf, sizeof(buf), "MàJ --");
    } else if (age < 60) {
        snprintf(buf, sizeof(buf), "MàJ %u s", (unsigned)age);
    } else if (age < 3600) {
        snprintf(buf, sizeof(buf), "MàJ %u min", (unsigned)(age / 60));
    } else {
        snprintf(buf, sizeof(buf), "Obsolète");
    }
    lv_label_set_text(s_sync_lbl, buf);
    lv_obj_set_style_text_color(s_sync_lbl,
                                lv_color_hex(age > 30 ? COL_WARNING : COL_TEXT_MUTED), LV_PART_MAIN);
}

static glyph_type_t glyph_for_text(const char *text) {
    if (!text) {
        return GL_GENERIC;
    }
    if (contains_ci(text, "aspir") || contains_ci(text, "vacuum") || contains_ci(text, "robot")) {
        return GL_VACUUM;
    }
    if (contains_ci(text, "chauff") || contains_ci(text, "thermostat")) {
        return GL_THERMOSTAT;
    }
    if (contains_ci(text, "routeur") || contains_ci(text, "router") || contains_ci(text, "wifi") || contains_ci(text, "wi-fi")) {
        return GL_ROUTER;
    }
    if (contains_ci(text, "téléphone") || contains_ci(text, "telephone") || contains_ci(text, "phone") ||
        contains_ci(text, "portable") || contains_ci(text, "smartphone")) {
        return GL_PHONE;
    }
    if (contains_ci(text, "télé") || contains_ci(text, "tele") || contains_ci(text, "tv")) {
        return GL_TV;
    }
    if (contains_ci(text, "prise") || contains_ci(text, "plug") || contains_ci(text, "chargeur")) {
        return GL_PLUG;
    }
    if (contains_ci(text, "capteur") || contains_ci(text, "sensor") || contains_ci(text, "airgradient")) {
        return GL_SENSOR;
    }
    if (contains_ci(text, "interrupteur") || contains_ci(text, "switch")) {
        return GL_SWITCH;
    }
    if (contains_ci(text, "lampe") || contains_ci(text, "lumière") || contains_ci(text, "lumiere") ||
        contains_ci(text, "light") || contains_ci(text, "éclair") ||
        contains_ci(text, "eclair") || contains_ci(text, "plafonnier") || contains_ci(text, "ampoule")) {
        return GL_LIGHT;
    }
    if (contains_ci(text, "webos")) {
        return GL_TV;
    }
    if (contains_ci(text, "freebox")) {
        return GL_ROUTER;
    }
    return GL_GENERIC;
}

static glyph_type_t glyph_for_kind(const char *kind) {
    if (!kind || !*kind) {
        return GL_GENERIC;
    }
    if (contains_ci(kind, "lumière") || contains_ci(kind, "lumiere")) return GL_LIGHT;
    if (contains_ci(kind, "interrupteur")) return GL_SWITCH;
    if (contains_ci(kind, "prise")) return GL_PLUG;
    if (contains_ci(kind, "capteur")) return GL_SENSOR;
    if (contains_ci(kind, "téléphone") || contains_ci(kind, "telephone")) return GL_PHONE;
    if (contains_ci(kind, "aspirateur")) return GL_VACUUM;
    if (contains_ci(kind, "thermostat")) return GL_THERMOSTAT;
    if (contains_ci(kind, "routeur")) return GL_ROUTER;
    if (contains_ci(kind, "tv") || contains_ci(kind, "média") || contains_ci(kind, "media")) return GL_TV;
    return GL_GENERIC;
}

static glyph_type_t glyph_for_tile(const tile_model_t *t) {
    glyph_type_t g = glyph_for_kind(t->kind);
    return g != GL_GENERIC ? g : glyph_for_text(t->label);
}

static glyph_type_t glyph_for_device(const device_model_t *d) {
    glyph_type_t g = glyph_for_kind(d->kind);
    return g != GL_GENERIC ? g : glyph_for_text(d->name);
}

static lv_obj_t *glyph_rect(lv_obj_t *parent, int32_t x, int32_t y, int32_t w, int32_t h,
                            int32_t radius, bool fill, uint32_t color, bool filled_overlay) {
    lv_obj_t *o = lv_obj_create(parent);
    lv_obj_remove_flag(o, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(o, x, y);
    lv_obj_set_size(o, w, h);
    lv_obj_set_style_radius(o, radius, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(o, 0, LV_PART_MAIN);
    lv_obj_set_style_border_width(o, fill ? 0 : 2, LV_PART_MAIN);
    lv_obj_set_style_border_color(o, lv_color_hex(color), LV_PART_MAIN);
    lv_obj_set_style_bg_color(o, lv_color_hex(color), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(o, fill ? LV_OPA_COVER : (filled_overlay ? LV_OPA_50 : LV_OPA_TRANSP), LV_PART_MAIN);
    lv_obj_set_style_pad_all(o, 0, LV_PART_MAIN);
    return o;
}

static void build_glyph(lv_obj_t *wrapper, glyph_type_t type, uint32_t color, bool filled) {
    if (!wrapper) {
        return;
    }
    lv_obj_clean(wrapper);
    switch (type) {
        case GL_LIGHT:
            glyph_rect(wrapper, 8, 2, 16, 16, 8, false, color, filled);
            glyph_rect(wrapper, 11, 20, 10, 5, 2, true, color, false);
            glyph_rect(wrapper, 13, 27, 6, 3, 1, true, color, false);
            break;
        case GL_TV:
            glyph_rect(wrapper, 2, 4, 28, 18, 3, false, color, filled);
            glyph_rect(wrapper, 14, 22, 4, 4, 0, true, color, false);
            glyph_rect(wrapper, 9, 26, 14, 3, 1, true, color, false);
            break;
        case GL_PLUG:
            glyph_rect(wrapper, 4, 4, 24, 24, 12, false, color, filled);
            glyph_rect(wrapper, 14, 8, 4, 4, 2, true, color, false);
            glyph_rect(wrapper, 10, 16, 4, 4, 2, true, color, false);
            glyph_rect(wrapper, 18, 16, 4, 4, 2, true, color, false);
            break;
        case GL_PHONE:
            glyph_rect(wrapper, 8, 2, 16, 28, 4, false, color, filled);
            glyph_rect(wrapper, 13, 6, 6, 2, 1, true, color, false);
            glyph_rect(wrapper, 13, 24, 6, 2, 1, true, color, false);
            break;
        case GL_VACUUM:
            glyph_rect(wrapper, 3, 3, 26, 26, 13, false, color, filled);
            glyph_rect(wrapper, 9, 7, 14, 3, 1, true, color, false);
            glyph_rect(wrapper, 12, 13, 8, 8, 4, true, color, false);
            break;
        case GL_THERMOSTAT:
            glyph_rect(wrapper, 3, 3, 26, 26, 13, false, color, filled);
            glyph_rect(wrapper, 14, 7, 4, 12, 2, true, color, false);
            glyph_rect(wrapper, 12, 17, 8, 8, 4, true, color, false);
            break;
        case GL_SENSOR:
            glyph_rect(wrapper, 6, 14, 4, 14, 2, true, color, false);
            glyph_rect(wrapper, 14, 8, 4, 20, 2, true, color, false);
            glyph_rect(wrapper, 22, 4, 4, 24, 2, true, color, false);
            glyph_rect(wrapper, 4, 28, 24, 3, 1, true, color, false);
            break;
        case GL_SWITCH:
            glyph_rect(wrapper, 2, 9, 28, 14, 7, false, color, filled);
            glyph_rect(wrapper, 5, 12, 8, 8, 4, true, color, false);
            break;
        case GL_ROUTER:
            glyph_rect(wrapper, 3, 18, 26, 10, 3, false, color, filled);
            glyph_rect(wrapper, 8, 6, 2, 12, 1, true, color, false);
            glyph_rect(wrapper, 22, 6, 2, 12, 1, true, color, false);
            glyph_rect(wrapper, 8, 22, 3, 3, 2, true, color, false);
            glyph_rect(wrapper, 14, 22, 3, 3, 2, true, color, false);
            break;
        default:
            glyph_rect(wrapper, 6, 6, 20, 20, 10, false, color, filled);
            glyph_rect(wrapper, 13, 13, 6, 6, 3, true, color, false);
            break;
    }
}

static void anim_bg_opa(void *var, int32_t v) {
    lv_obj_set_style_bg_opa((lv_obj_t *)var, (lv_opa_t)v, LV_PART_MAIN);
}

static void start_busy_pulse(lv_obj_t *obj) {
    if (!obj) {
        return;
    }
    lv_anim_t a;
    lv_anim_init(&a);
    lv_anim_set_var(&a, obj);
    lv_anim_set_exec_cb(&a, anim_bg_opa);
    lv_anim_set_values(&a, LV_OPA_COVER, 90);
    lv_anim_set_time(&a, 600);
    lv_anim_set_playback_time(&a, 600);
    lv_anim_set_repeat_count(&a, LV_ANIM_REPEAT_INFINITE);
    lv_anim_set_path_cb(&a, lv_anim_path_ease_in_out);
    lv_anim_start(&a);
}

static tile_class_t tile_effective_class(int idx) {
    const tile_model_t *t = &s_tiles[idx];
    if (t->has_class && t->state_class >= 0) {
        return (tile_class_t)t->state_class;
    }
    return classify_state(t->state);
}

static void apply_tile_style_locked(int idx) {
    tile_class_t cls = tile_effective_class(idx);
    bool controllable = s_tiles[idx].controllable;
    lv_obj_t *btn = s_tile_btns[idx];
    lv_obj_t *lbl_state = s_tile_states[idx];
    lv_obj_t *pill = s_tile_pills[idx];
    lv_obj_t *rail = s_tile_rails[idx];
    lv_obj_t *shape = s_tile_shapes[idx];
    uint32_t bg, border, pill_bg, pill_text, name_col, rail_col, icon_col;
    int32_t border_w = 1;
    switch (cls) {
        case TC_ON:
            bg = COL_TILE_ON; border = COL_ACCENT_SOFT; border_w = 2;
            pill_bg = COL_PILL_ACCENT_BG; pill_text = COL_ACCENT;
            name_col = COL_TEXT_PRIMARY; rail_col = COL_ACCENT; icon_col = COL_ACCENT;
            break;
        case TC_BUSY:
            bg = COL_PANEL_RAISED; border = COL_WARNING; border_w = 2;
            pill_bg = COL_PILL_WARN_BG; pill_text = COL_WARNING;
            name_col = COL_TEXT_PRIMARY; rail_col = COL_WARNING; icon_col = COL_WARNING;
            break;
        case TC_ERROR:
            bg = COL_PILL_ERR_BG; border = COL_ERROR; border_w = 2;
            pill_bg = COL_PANEL; pill_text = COL_ERROR;
            name_col = COL_TEXT_PRIMARY; rail_col = COL_ERROR; icon_col = COL_ERROR;
            break;
        case TC_UNKNOWN:
            bg = COL_TILE_NEUTRAL_BG; border = COL_BORDER;
            pill_bg = COL_PANEL_RAISED; pill_text = COL_TEXT_SECONDARY;
            name_col = COL_TEXT_SECONDARY; rail_col = COL_BORDER; icon_col = COL_TEXT_MUTED;
            break;
        case TC_INFO:
            bg = COL_TILE_NEUTRAL_BG; border = COL_BORDER;
            pill_bg = COL_PILL_ACCENT_BG; pill_text = COL_TEXT_PRIMARY;
            name_col = COL_TEXT_PRIMARY; rail_col = COL_BORDER_STRONG; icon_col = COL_TEXT_SECONDARY;
            break;
        default: /* TC_OFF */
            bg = COL_TILE_NEUTRAL_BG; border = COL_BORDER;
            pill_bg = COL_PANEL_RAISED; pill_text = COL_TEXT_SECONDARY;
            name_col = COL_TEXT_SECONDARY; rail_col = COL_BORDER_STRONG; icon_col = COL_TEXT_MUTED;
            break;
    }
    if (!controllable) {
        bg = 0x0F1622;
        border = 0x1E293B;
        border_w = 1;
    }

    lv_anim_delete(rail, NULL);
    lv_anim_delete(shape, NULL);

    lv_obj_set_style_bg_color(btn, lv_color_hex(bg), LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_border_width(btn, border_w, LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_border_color(btn, lv_color_hex(border), LV_PART_MAIN | LV_STATE_DEFAULT);
    if (controllable) {
        lv_obj_set_style_bg_color(btn, lv_color_hex(cls == TC_ON ? COL_TILE_ON_PRESS : COL_PANEL_RAISED),
                                  LV_PART_MAIN | LV_STATE_PRESSED);
        lv_obj_set_style_border_color(btn, lv_color_hex(COL_ACCENT), LV_PART_MAIN | LV_STATE_PRESSED);
    } else {
        lv_obj_set_style_bg_color(btn, lv_color_hex(bg), LV_PART_MAIN | LV_STATE_PRESSED);
        lv_obj_set_style_border_color(btn, lv_color_hex(border), LV_PART_MAIN | LV_STATE_PRESSED);
    }
    lv_obj_set_style_shadow_width(btn, 0, LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_shadow_spread(btn, 0, LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_shadow_ofs_y(btn, (cls == TC_ON && controllable) ? 2 : 0, LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_shadow_color(btn, lv_color_hex(COL_SHADOW), LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_shadow_opa(btn, (cls == TC_ON && controllable) ? 160 : 0, LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_text_color(lbl_state, lv_color_hex(pill_text), LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_text_font(lbl_state,
                               strlen(s_tiles[idx].state) <= 9 ? &ob_font_montserrat_fr_20 : &ob_font_montserrat_fr_16,
                               LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_text_color(s_tile_lbls[idx], lv_color_hex(name_col), LV_PART_MAIN | LV_STATE_DEFAULT);
    if (pill) {
        lv_obj_set_style_bg_color(pill, lv_color_hex(pill_bg), LV_PART_MAIN);
        lv_obj_set_style_border_width(pill, controllable ? 0 : 1, LV_PART_MAIN);
        lv_obj_set_style_border_color(pill, lv_color_hex(COL_BORDER), LV_PART_MAIN);
    }

    if (rail) {
        if (controllable) {
            lv_obj_clear_flag(rail, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(rail, LV_OBJ_FLAG_HIDDEN);
        }
        lv_obj_set_style_bg_color(rail, lv_color_hex(rail_col), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(rail, LV_OPA_COVER, LV_PART_MAIN);
    }
    if (shape) {
        lv_obj_set_style_shadow_width(shape, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_opa(shape, LV_OPA_COVER, LV_PART_MAIN);
        if (!controllable || cls == TC_INFO) {
            lv_obj_add_flag(shape, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_clear_flag(shape, LV_OBJ_FLAG_HIDDEN);
            if (cls == TC_ON) {
                lv_obj_set_pos(shape, 152, 18);
                lv_obj_set_size(shape, 14, 14);
                lv_obj_set_style_radius(shape, 7, LV_PART_MAIN);
                lv_obj_set_style_border_width(shape, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_color(shape, lv_color_hex(COL_ACCENT), LV_PART_MAIN);
            } else if (cls == TC_BUSY) {
                lv_obj_set_pos(shape, 152, 22);
                lv_obj_set_size(shape, 14, 6);
                lv_obj_set_style_radius(shape, 3, LV_PART_MAIN);
                lv_obj_set_style_border_width(shape, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_color(shape, lv_color_hex(COL_WARNING), LV_PART_MAIN);
            } else if (cls == TC_ERROR) {
                lv_obj_set_pos(shape, 152, 18);
                lv_obj_set_size(shape, 14, 14);
                lv_obj_set_style_radius(shape, 2, LV_PART_MAIN);
                lv_obj_set_style_border_width(shape, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_color(shape, lv_color_hex(COL_ERROR), LV_PART_MAIN);
            } else if (cls == TC_UNKNOWN) {
                lv_obj_set_pos(shape, 152, 23);
                lv_obj_set_size(shape, 14, 3);
                lv_obj_set_style_radius(shape, 1, LV_PART_MAIN);
                lv_obj_set_style_border_width(shape, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_color(shape, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
            } else {
                lv_obj_set_pos(shape, 152, 18);
                lv_obj_set_size(shape, 14, 14);
                lv_obj_set_style_radius(shape, 7, LV_PART_MAIN);
                lv_obj_set_style_border_width(shape, 2, LV_PART_MAIN);
                lv_obj_set_style_border_color(shape, lv_color_hex(COL_TEXT_SECONDARY), LV_PART_MAIN);
                lv_obj_set_style_bg_opa(shape, LV_OPA_TRANSP, LV_PART_MAIN);
            }
        }
    }
    if (cls == TC_BUSY && controllable) {
        start_busy_pulse(rail);
        start_busy_pulse(shape);
    }
    build_glyph(s_tile_icons[idx], glyph_for_tile(&s_tiles[idx]), icon_col, cls == TC_ON);
}

static void tile_click_cb(lv_event_t *e) {
    int idx = (int)(uintptr_t)lv_event_get_user_data(e);
    if (idx < 0 || idx >= s_tile_count) {
        return;
    }
    evt_push(s_tiles[idx].id);
}

/* ---------- Views (caller must hold s_lvgl_mux) ---------- */

static void apply_view_locked(void) {
    bool dev = (s_view == 1);
    for (int i = 0; i < PANEL_MAX_TILES; i++) {
        if (!dev && i < s_tile_count) {
            lv_obj_remove_flag(s_tile_btns[i], LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_tile_btns[i], LV_OBJ_FLAG_HIDDEN);
        }
    }
    /* The link-loss card is owned by panel_ui_set_link_state, not by the view. */
    if (dev) {
        lv_obj_remove_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);
    }
    lv_label_set_text(s_title_lbl, dev ? s_dev_title : s_tiles_title);
    if (s_tab_tiles_btn) {
        lv_obj_set_style_bg_color(s_tab_tiles_btn, lv_color_hex(dev ? COL_PANEL : COL_ACCENT_SOFT), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(s_tab_tiles_btn, dev ? LV_OPA_TRANSP : LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_border_width(s_tab_tiles_btn, dev ? 0 : 1, LV_PART_MAIN);
        lv_obj_set_style_border_color(s_tab_tiles_btn, lv_color_hex(COL_ACCENT), LV_PART_MAIN);
    }
    if (s_tab_dev_btn) {
        lv_obj_set_style_bg_color(s_tab_dev_btn, lv_color_hex(dev ? COL_ACCENT_SOFT : COL_PANEL), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(s_tab_dev_btn, dev ? LV_OPA_COVER : LV_OPA_TRANSP, LV_PART_MAIN);
        lv_obj_set_style_border_width(s_tab_dev_btn, dev ? 1 : 0, LV_PART_MAIN);
        lv_obj_set_style_border_color(s_tab_dev_btn, lv_color_hex(COL_ACCENT), LV_PART_MAIN);
    }
    if (s_tab_tiles_lbl) {
        char buf[40];
        snprintf(buf, sizeof(buf), "Tuiles (%d)", s_tile_count);
        lv_label_set_text(s_tab_tiles_lbl, buf);
        lv_obj_set_style_text_color(s_tab_tiles_lbl,
                                    lv_color_hex(dev ? COL_TEXT_SECONDARY : COL_TEXT_PRIMARY), LV_PART_MAIN);
    }
    if (s_tab_dev_lbl) {
        char buf[40];
        snprintf(buf, sizeof(buf), "Appareils (%d)", s_dev_count);
        lv_label_set_text(s_tab_dev_lbl, buf);
        lv_obj_set_style_text_color(s_tab_dev_lbl,
                                    lv_color_hex(dev ? COL_TEXT_PRIMARY : COL_TEXT_SECONDARY), LV_PART_MAIN);
    }
}

static void view_btn_cb(lv_event_t *e) {
    int v = (int)(uintptr_t)lv_event_get_user_data(e);
    s_view = (v == 1) ? 1 : 0;
    apply_view_locked();
}

static uint32_t class_color(tile_class_t cls) {
    switch (cls) {
        case TC_ON:      return COL_ACCENT;
        case TC_BUSY:    return COL_WARNING;
        case TC_ERROR:   return COL_ERROR;
        case TC_UNKNOWN: return COL_TEXT_MUTED;
        case TC_INFO:    return COL_TEXT_PRIMARY;
        default:         return COL_TEXT_SECONDARY;
    }
}

static tile_class_t device_effective_class(const device_model_t *d) {
    if (d->has_class && d->state_class >= 0) {
        return (tile_class_t)d->state_class;
    }
    return device_token_class(d->state);
}

static uint32_t device_state_color(const char *state) {
    return class_color(device_token_class(state));
}

static void apply_device_row_locked(int idx) {
    const device_model_t *d = &s_devices[idx];
    tile_class_t cls = device_effective_class(d);
    bool controllable = d->controllable;
    uint32_t col = class_color(cls);
    uint32_t pill_bg = COL_PANEL_RAISED;
    if (cls == TC_ON || cls == TC_INFO) {
        pill_bg = COL_PILL_ACCENT_BG;
    } else if (cls == TC_BUSY) {
        pill_bg = COL_PILL_WARN_BG;
    } else if (cls == TC_ERROR) {
        pill_bg = COL_PILL_ERR_BG;
    }
    lv_obj_t *row = s_dev_rows[idx];
    if (row) {
        lv_obj_set_style_bg_color(row, lv_color_hex(controllable ? COL_PANEL : 0x0F1622), LV_PART_MAIN);
        lv_obj_set_style_border_color(row, lv_color_hex(controllable ? COL_BORDER : 0x1E293B), LV_PART_MAIN);
        if (controllable) {
            lv_obj_set_style_border_color(row, lv_color_hex(COL_ACCENT), LV_PART_MAIN | LV_STATE_PRESSED);
        } else {
            lv_obj_set_style_border_color(row, lv_color_hex(0x1E293B), LV_PART_MAIN | LV_STATE_PRESSED);
        }
    }
    if (s_dev_rails[idx]) {
        if (controllable) {
            lv_obj_clear_flag(s_dev_rails[idx], LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_dev_rails[idx], LV_OBJ_FLAG_HIDDEN);
        }
        lv_obj_set_style_bg_color(s_dev_rails[idx], lv_color_hex(col), LV_PART_MAIN);
    }
    if (s_dev_dots[idx]) {
        lv_obj_add_flag(s_dev_dots[idx], LV_OBJ_FLAG_HIDDEN);
    }
    if (s_dev_names[idx]) {
        uint32_t nc = (cls == TC_OFF || cls == TC_UNKNOWN) ? COL_TEXT_SECONDARY : COL_TEXT_PRIMARY;
        lv_obj_set_style_text_color(s_dev_names[idx], lv_color_hex(nc), LV_PART_MAIN);
    }
    if (s_dev_pills[idx]) {
        lv_obj_set_style_bg_color(s_dev_pills[idx], lv_color_hex(pill_bg), LV_PART_MAIN);
    }
    if (s_dev_pill_dots[idx]) {
        lv_obj_t *pdot = s_dev_pill_dots[idx];
        lv_obj_set_style_shadow_width(pdot, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(pdot, lv_color_hex(col), LV_PART_MAIN);
        if (cls == TC_INFO) {
            lv_obj_add_flag(pdot, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_clear_flag(pdot, LV_OBJ_FLAG_HIDDEN);
            if (cls == TC_BUSY) {
                lv_obj_set_pos(pdot, 14, 19);
                lv_obj_set_size(pdot, 12, 6);
                lv_obj_set_style_radius(pdot, 3, LV_PART_MAIN);
                lv_obj_set_style_border_width(pdot, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_opa(pdot, LV_OPA_COVER, LV_PART_MAIN);
            } else if (cls == TC_UNKNOWN) {
                lv_obj_set_pos(pdot, 14, 20);
                lv_obj_set_size(pdot, 12, 3);
                lv_obj_set_style_radius(pdot, 1, LV_PART_MAIN);
                lv_obj_set_style_border_width(pdot, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_opa(pdot, LV_OPA_COVER, LV_PART_MAIN);
            } else if (cls == TC_ERROR) {
                lv_obj_set_pos(pdot, 14, 16);
                lv_obj_set_size(pdot, 12, 12);
                lv_obj_set_style_radius(pdot, 2, LV_PART_MAIN);
                lv_obj_set_style_border_width(pdot, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_opa(pdot, LV_OPA_COVER, LV_PART_MAIN);
            } else if (cls == TC_OFF) {
                lv_obj_set_pos(pdot, 14, 16);
                lv_obj_set_size(pdot, 12, 12);
                lv_obj_set_style_radius(pdot, 6, LV_PART_MAIN);
                lv_obj_set_style_border_width(pdot, 2, LV_PART_MAIN);
                lv_obj_set_style_border_color(pdot, lv_color_hex(col), LV_PART_MAIN);
                lv_obj_set_style_bg_opa(pdot, LV_OPA_TRANSP, LV_PART_MAIN);
            } else {
                lv_obj_set_pos(pdot, 14, 16);
                lv_obj_set_size(pdot, 12, 12);
                lv_obj_set_style_radius(pdot, 6, LV_PART_MAIN);
                lv_obj_set_style_border_width(pdot, 0, LV_PART_MAIN);
                lv_obj_set_style_bg_opa(pdot, LV_OPA_COVER, LV_PART_MAIN);
            }
        }
    }
    if (s_dev_details[idx]) {
        lv_obj_set_style_text_color(s_dev_details[idx], lv_color_hex(col), LV_PART_MAIN);
        lv_obj_set_style_text_font(s_dev_details[idx],
                                   strlen(d->detail) <= 13 ? &ob_font_montserrat_fr_20 : &ob_font_montserrat_fr_16,
                                   LV_PART_MAIN);
    }
    build_glyph(s_dev_icons[idx], glyph_for_device(d),
                cls == TC_INFO ? COL_TEXT_SECONDARY : col, cls == TC_ON);
}

static void device_row_cb(lv_event_t *e) {
    int idx = (int)(uintptr_t)lv_event_get_user_data(e);
    if (idx < 0 || idx >= s_dev_count) {
        return;
    }
    evt_push_ex(s_devices[idx].id, EVT_KIND_DEVICE, NULL);
}

/* ---------- Confirmation dialog (caller must hold s_lvgl_mux) ---------- */

static void confirm_update_count_locked(void) {
    char buf[48];
    snprintf(buf, sizeof(buf), "Rejet automatique dans %d s", s_cf_remaining);
    lv_label_set_text(s_cf_count, buf);
}

static void confirm_close_locked(const char *decision) {
    if (!s_cf_active) {
        return;
    }
    s_cf_active = false;
    lv_timer_pause(s_cf_timer);
    lv_obj_add_flag(s_cf_overlay, LV_OBJ_FLAG_HIDDEN);
    if (decision) {
        evt_push_ex(s_cf_id, EVT_KIND_CONFIRM, decision);
    }
}

static void confirm_timer_cb(lv_timer_t *t) {
    (void)t;
    if (!s_cf_active) {
        return;
    }
    s_cf_remaining--;
    if (s_cf_remaining <= 0) {
        confirm_close_locked("timeout");
        return;
    }
    confirm_update_count_locked();
}

static void confirm_approve_cb(lv_event_t *e) {
    (void)e;
    confirm_close_locked("approve");
}

static void confirm_reject_cb(lv_event_t *e) {
    (void)e;
    confirm_close_locked("reject");
}

static lv_obj_t *make_label(lv_obj_t *parent, const lv_font_t *font, uint32_t color) {
    lv_obj_t *l = lv_label_create(parent);
    lv_label_set_text(l, "");
    lv_obj_set_style_text_font(l, font, LV_PART_MAIN);
    lv_obj_set_style_text_color(l, lv_color_hex(color), LV_PART_MAIN);
    return l;
}

static lv_obj_t *make_dialog_button(lv_obj_t *parent, const char *text, uint32_t color,
                                    uint32_t text_color, uint32_t border_color, int32_t border_width,
                                    lv_event_cb_t cb) {
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_size(b, 220, 70);
    lv_obj_set_style_radius(b, 14, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(b, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(b, lv_color_hex(color), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(b, LV_OPA_70, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_set_style_border_width(b, border_width, LV_PART_MAIN);
    lv_obj_set_style_border_color(b, lv_color_hex(border_color), LV_PART_MAIN);
    lv_obj_t *l = make_label(b, &ob_font_montserrat_fr_20, text_color);
    lv_label_set_text(l, text);
    lv_obj_center(l);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    flat_button(b);
    return b;
}

static void build_extra_ui(lv_obj_t *scr, lv_obj_t *top_bar) {
    (void)top_bar; /* view tabs are created in panel_ui_create (v2) */

    /* Devices list (hidden until the devices view is selected) */
    s_dev_list = lv_obj_create(scr);
    lv_obj_set_size(s_dev_list, PANEL_WIDTH, PANEL_HEIGHT - 2 * BAR_HEIGHT);
    lv_obj_set_pos(s_dev_list, 0, BAR_HEIGHT);
    lv_obj_set_style_radius(s_dev_list, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_dev_list, LV_OPA_TRANSP, LV_PART_MAIN);
    lv_obj_set_style_border_width(s_dev_list, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_left(s_dev_list, 16, LV_PART_MAIN);
    lv_obj_set_style_pad_right(s_dev_list, 16, LV_PART_MAIN);
    lv_obj_set_style_pad_top(s_dev_list, 10, LV_PART_MAIN);
    lv_obj_set_style_pad_bottom(s_dev_list, 10, LV_PART_MAIN);
    lv_obj_set_style_pad_row(s_dev_list, 8, LV_PART_MAIN);
    lv_obj_set_flex_flow(s_dev_list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(s_dev_list, LV_DIR_VER);

    s_dev_empty = make_label(s_dev_list, &ob_font_montserrat_fr_28, COL_TEXT_MUTED);
    lv_label_set_text(s_dev_empty, "Aucun appareil");

    for (int i = 0; i < PANEL_MAX_DEVICES; i++) {
        lv_obj_t *row = lv_button_create(s_dev_list);
        lv_obj_set_size(row, PANEL_WIDTH - 32, DEV_ROW_H);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_style_radius(row, 14, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(row, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(row, lv_color_hex(COL_PANEL), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(row, LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_border_width(row, 1, LV_PART_MAIN);
        lv_obj_set_style_border_color(row, lv_color_hex(COL_BORDER), LV_PART_MAIN);
        lv_obj_set_style_border_color(row, lv_color_hex(COL_ACCENT), LV_PART_MAIN | LV_STATE_PRESSED);
        lv_obj_set_style_pad_all(row, 0, LV_PART_MAIN);

        /* Left state rail */
        lv_obj_t *rail = lv_obj_create(row);
        lv_obj_remove_flag(rail, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(rail, 0, 8);
        lv_obj_set_size(rail, 4, DEV_ROW_H - 16);
        lv_obj_set_style_radius(rail, 2, LV_PART_MAIN);
        lv_obj_set_style_border_width(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(rail, lv_color_hex(COL_BORDER), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(rail, LV_OPA_COVER, LV_PART_MAIN);
        s_dev_rails[i] = rail;

        /* Geometric glyph, vertically centered */
        lv_obj_t *iconw = lv_obj_create(row);
        lv_obj_remove_flag(iconw, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(iconw, 18, 22);
        lv_obj_set_size(iconw, 32, 32);
        lv_obj_set_style_radius(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_border_width(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_opa(iconw, LV_OPA_TRANSP, LV_PART_MAIN);
        s_dev_icons[i] = iconw;

        /* No corner badge in v2: state lives in the right pill. */
        s_dev_dots[i] = NULL;

        lv_obj_t *name = make_label(row, &ob_font_montserrat_fr_20, COL_TEXT_PRIMARY);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_width(name, 444);
        lv_obj_set_height(name, 26);
        lv_obj_set_pos(name, 64, 12);

        lv_obj_t *kind = make_label(row, &ob_font_montserrat_fr_16, COL_TEXT_MUTED);
        lv_label_set_long_mode(kind, LV_LABEL_LONG_DOT);
        lv_obj_set_width(kind, 444);
        lv_obj_set_height(kind, 20);
        lv_obj_set_pos(kind, 64, 44);

        /* Right state pill: tinted capsule + dot + state word (detail text) */
        lv_obj_t *pill = lv_obj_create(row);
        lv_obj_remove_flag(pill, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(pill, 524, 16);
        lv_obj_set_size(pill, 228, 44);
        lv_obj_set_style_radius(pill, 12, LV_PART_MAIN);
        lv_obj_set_style_bg_color(pill, lv_color_hex(COL_PANEL_RAISED), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(pill, LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_border_width(pill, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(pill, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(pill, 0, LV_PART_MAIN);
        s_dev_pills[i] = pill;

        lv_obj_t *pdot = lv_obj_create(pill);
        lv_obj_remove_flag(pdot, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(pdot, 14, 16);
        lv_obj_set_size(pdot, 12, 12);
        lv_obj_set_style_radius(pdot, 6, LV_PART_MAIN);
        lv_obj_set_style_bg_color(pdot, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(pdot, LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_border_width(pdot, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(pdot, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(pdot, 0, LV_PART_MAIN);
        s_dev_pill_dots[i] = pdot;

        lv_obj_t *detail = make_label(pill, &ob_font_montserrat_fr_20, COL_TEXT_MUTED);
        lv_label_set_long_mode(detail, LV_LABEL_LONG_DOT);
        lv_obj_set_width(detail, 182);
        lv_obj_set_height(detail, 24);
        lv_obj_set_pos(detail, 34, 10);
        s_dev_pill_lbls[i] = detail;

        lv_obj_add_event_cb(row, device_row_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)i);
        flat_button(row);
        lv_obj_add_flag(row, LV_OBJ_FLAG_HIDDEN);
        s_dev_rows[i] = row;
        s_dev_names[i] = name;
        s_dev_kinds[i] = kind;
        s_dev_details[i] = detail;
    }
    lv_obj_add_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);

    /* Confirmation dialog on the top layer, above every view */
    s_cf_overlay = lv_obj_create(lv_layer_top());
    lv_obj_remove_flag(s_cf_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_cf_overlay, LV_OBJ_FLAG_CLICKABLE);   /* swallow taps outside the card */
    lv_obj_set_size(s_cf_overlay, PANEL_WIDTH, PANEL_HEIGHT);
    lv_obj_set_pos(s_cf_overlay, 0, 0);
    lv_obj_set_style_radius(s_cf_overlay, 0, LV_PART_MAIN);
    lv_obj_set_style_border_width(s_cf_overlay, 0, LV_PART_MAIN);
    /* Opaque dark backdrop: a translucent one would blend all 800x480 pixels in PSRAM on every redraw. */
    lv_obj_set_style_bg_color(s_cf_overlay, lv_color_hex(COL_SCRIM), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_cf_overlay, LV_OPA_COVER, LV_PART_MAIN);

    lv_obj_t *card = lv_obj_create(s_cf_overlay);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(card, 600, 320);
    lv_obj_center(card);
    lv_obj_set_style_radius(card, 16, LV_PART_MAIN);
    lv_obj_set_style_bg_color(card, lv_color_hex(COL_PANEL_RAISED), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(card, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(card, 2, LV_PART_MAIN);
    lv_obj_set_style_border_color(card, lv_color_hex(COL_ACCENT_SOFT), LV_PART_MAIN);
    lv_obj_set_style_shadow_width(card, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(card, 0, LV_PART_MAIN);
    s_cf_card = card;

    /* Top accent stripe (turns to danger red for destructive actions) */
    lv_obj_t *stripe = lv_obj_create(card);
    lv_obj_remove_flag(stripe, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(stripe, 12, 0);
    lv_obj_set_size(stripe, 576, 8);
    lv_obj_set_style_radius(stripe, 4, LV_PART_MAIN);
    lv_obj_set_style_bg_color(stripe, lv_color_hex(COL_ACCENT), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(stripe, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(stripe, 0, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(stripe, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(stripe, 0, LV_PART_MAIN);
    s_cf_stripe = stripe;

    /* Round badge next to the title: "?" normal, "!" destructive */
    lv_obj_t *badge = lv_obj_create(card);
    lv_obj_remove_flag(badge, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(badge, 24, 24);
    lv_obj_set_size(badge, 44, 44);
    lv_obj_set_style_radius(badge, 22, LV_PART_MAIN);
    lv_obj_set_style_bg_color(badge, lv_color_hex(COL_PILL_ACCENT_BG), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(badge, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(badge, 0, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(badge, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(badge, 0, LV_PART_MAIN);
    s_cf_badge = badge;
    s_cf_badge_lbl = make_label(badge, &ob_font_montserrat_fr_28, 0xFFFFFF);
    lv_label_set_text(s_cf_badge_lbl, "?");
    lv_obj_center(s_cf_badge_lbl);

    s_cf_title = make_label(card, &ob_font_montserrat_fr_28, COL_TEXT_PRIMARY);
    lv_label_set_long_mode(s_cf_title, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_cf_title, 488);
    lv_obj_align(s_cf_title, LV_ALIGN_TOP_LEFT, 84, 32);

    s_cf_text = make_label(card, &ob_font_montserrat_fr_20, COL_TEXT_SECONDARY);
    lv_label_set_long_mode(s_cf_text, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(s_cf_text, 544);
    lv_obj_align(s_cf_text, LV_ALIGN_TOP_LEFT, 28, 92);

    s_cf_count = make_label(card, &ob_font_montserrat_fr_20, COL_TEXT_MUTED);
    lv_obj_align(s_cf_count, LV_ALIGN_BOTTOM_LEFT, 28, -104);

    lv_obj_t *ok = make_dialog_button(card, "Autoriser", 0x059669, 0xFFFFFF, 0x059669, 0, confirm_approve_cb);
    lv_obj_align(ok, LV_ALIGN_BOTTOM_LEFT, 28, -20);
    s_cf_ok_btn = ok;
    lv_obj_t *no = make_dialog_button(card, "Refuser", COL_PANEL, COL_ERROR, COL_ERROR, 2, confirm_reject_cb);
    lv_obj_align(no, LV_ALIGN_BOTTOM_RIGHT, -28, -20);
    s_cf_no_btn = no;

    lv_obj_add_flag(s_cf_overlay, LV_OBJ_FLAG_HIDDEN);
    s_cf_timer = lv_timer_create(confirm_timer_cb, 1000, NULL);
    lv_timer_pause(s_cf_timer);
}

/* ---------- Public API ---------- */

bool panel_ui_lock(int timeout_ms) {
    if (!s_lvgl_mux) {
        return false;
    }
    TickType_t ticks = (timeout_ms < 0) ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return xSemaphoreTake(s_lvgl_mux, ticks) == pdTRUE;
}

void panel_ui_unlock(void) {
    if (s_lvgl_mux) {
        xSemaphoreGive(s_lvgl_mux);
    }
}

bool panel_ui_init(void) {
    s_lvgl_mux = xSemaphoreCreateMutex();
    s_evt_mux = xSemaphoreCreateMutex();
    if (!s_lvgl_mux || !s_evt_mux) {
        return false;
    }

    lv_obj_t *scr = lv_screen_active();
    lv_obj_set_style_text_font(scr, &ob_font_montserrat_fr_14, LV_PART_MAIN);
    lv_obj_remove_flag(scr, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_style_bg_color(scr, lv_color_hex(COL_BG_SCREEN), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(scr, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_pad_all(scr, 0, LV_PART_MAIN);

    /* Top bar */
    lv_obj_t *top_bar = lv_obj_create(scr);
    lv_obj_remove_flag(top_bar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(top_bar, PANEL_WIDTH, BAR_HEIGHT);
    lv_obj_set_pos(top_bar, 0, 0);
    lv_obj_set_style_radius(top_bar, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(top_bar, lv_color_hex(COL_BG_BAR), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(top_bar, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(top_bar, 1, LV_PART_MAIN);
    lv_obj_set_style_border_side(top_bar, LV_BORDER_SIDE_BOTTOM, LV_PART_MAIN);
    lv_obj_set_style_border_color(top_bar, lv_color_hex(COL_BORDER_BAR), LV_PART_MAIN);
    lv_obj_set_style_pad_all(top_bar, 0, LV_PART_MAIN);

    s_title_lbl = lv_label_create(top_bar);
    lv_label_set_text(s_title_lbl, "OpenBridge");
    lv_label_set_long_mode(s_title_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_title_lbl, 220);
    lv_obj_set_style_text_font(s_title_lbl, &ob_font_montserrat_fr_28, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_title_lbl, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
    lv_obj_set_pos(s_title_lbl, 16, 12);

    /* Segmented view tabs with counts (v2) */
    lv_obj_t *tabs = lv_obj_create(top_bar);
    lv_obj_remove_flag(tabs, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(tabs, 248, 8);
    lv_obj_set_size(tabs, 340, 40);
    lv_obj_set_style_radius(tabs, 10, LV_PART_MAIN);
    lv_obj_set_style_bg_color(tabs, lv_color_hex(COL_BG_SCREEN), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(tabs, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(tabs, 1, LV_PART_MAIN);
    lv_obj_set_style_border_color(tabs, lv_color_hex(COL_BORDER), LV_PART_MAIN);
    lv_obj_set_style_shadow_width(tabs, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(tabs, 0, LV_PART_MAIN);

    s_tab_tiles_btn = lv_button_create(tabs);
    lv_obj_remove_flag(s_tab_tiles_btn, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(s_tab_tiles_btn, 3, 3);
    lv_obj_set_size(s_tab_tiles_btn, 146, 34);
    lv_obj_set_style_radius(s_tab_tiles_btn, 8, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(s_tab_tiles_btn, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(s_tab_tiles_btn, 0, LV_PART_MAIN);
    flat_button(s_tab_tiles_btn);
    lv_obj_add_event_cb(s_tab_tiles_btn, view_btn_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)0);
    s_tab_tiles_lbl = make_label(s_tab_tiles_btn, &ob_font_montserrat_fr_16, COL_TEXT_PRIMARY);
    lv_label_set_text(s_tab_tiles_lbl, "Tuiles (0)");
    lv_obj_center(s_tab_tiles_lbl);

    s_tab_dev_btn = lv_button_create(tabs);
    lv_obj_remove_flag(s_tab_dev_btn, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_pos(s_tab_dev_btn, 153, 3);
    lv_obj_set_size(s_tab_dev_btn, 184, 34);
    lv_obj_set_style_radius(s_tab_dev_btn, 8, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(s_tab_dev_btn, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(s_tab_dev_btn, 0, LV_PART_MAIN);
    flat_button(s_tab_dev_btn);
    lv_obj_add_event_cb(s_tab_dev_btn, view_btn_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)1);
    s_tab_dev_lbl = make_label(s_tab_dev_btn, &ob_font_montserrat_fr_16, COL_TEXT_SECONDARY);
    lv_label_set_text(s_tab_dev_lbl, "Appareils (0)");
    lv_obj_center(s_tab_dev_lbl);

    /* Link status pill: tinted capsule + 12 px dot + short French label. */
    lv_obj_t *pill = lv_obj_create(top_bar);
    lv_obj_remove_flag(pill, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(pill, 172, 34);
    lv_obj_set_pos(pill, 612, 11);
    lv_obj_set_style_radius(pill, 17, LV_PART_MAIN);
    lv_obj_set_style_bg_color(pill, lv_color_hex(COL_PILL_WARN_BG), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(pill, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(pill, 0, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(pill, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(pill, 0, LV_PART_MAIN);
    s_link_pill = pill;

    lv_obj_t *link_dot = lv_obj_create(pill);
    lv_obj_remove_flag(link_dot, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(link_dot, 12, 12);
    lv_obj_set_size(link_dot, 10, 10);
    lv_obj_set_style_radius(link_dot, 5, LV_PART_MAIN);
    lv_obj_set_style_bg_color(link_dot, lv_color_hex(COL_LINK_WAIT), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(link_dot, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(link_dot, 0, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(link_dot, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(link_dot, 0, LV_PART_MAIN);
    s_link_dot = link_dot;

    s_link_lbl = lv_label_create(pill);
    lv_label_set_text(s_link_lbl, "Connexion…");
    lv_label_set_long_mode(s_link_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_link_lbl, 130);
    lv_obj_align(s_link_lbl, LV_ALIGN_LEFT_MID, 30, 0);
    lv_obj_set_style_text_font(s_link_lbl, &ob_font_montserrat_fr_16, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_WAIT), LV_PART_MAIN);

    /* Link-loss card: centered panel with red rail, visible while disconnected. */
    s_notice_card = lv_obj_create(scr);
    lv_obj_remove_flag(s_notice_card, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_size(s_notice_card, 640, 150);
    lv_obj_align(s_notice_card, LV_ALIGN_CENTER, 0, -10);
    lv_obj_set_style_radius(s_notice_card, 16, LV_PART_MAIN);
    lv_obj_set_style_bg_color(s_notice_card, lv_color_hex(COL_PANEL), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_notice_card, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(s_notice_card, 2, LV_PART_MAIN);
    lv_obj_set_style_border_color(s_notice_card, lv_color_hex(COL_ERROR), LV_PART_MAIN);
    lv_obj_set_style_shadow_width(s_notice_card, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(s_notice_card, 0, LV_PART_MAIN);

    lv_obj_t *notice_rail = lv_obj_create(s_notice_card);
    lv_obj_remove_flag(notice_rail, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
    lv_obj_set_pos(notice_rail, 0, 12);
    lv_obj_set_size(notice_rail, 5, 126);
    lv_obj_set_style_radius(notice_rail, 3, LV_PART_MAIN);
    lv_obj_set_style_bg_color(notice_rail, lv_color_hex(COL_ERROR), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(notice_rail, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(notice_rail, 0, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(notice_rail, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(notice_rail, 0, LV_PART_MAIN);

    s_notice_lbl = lv_label_create(s_notice_card);
    lv_label_set_text(s_notice_lbl, "Connexion à OpenBridge…");
    lv_label_set_long_mode(s_notice_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_notice_lbl, 600);
    lv_obj_align(s_notice_lbl, LV_ALIGN_TOP_LEFT, 28, 18);
    lv_obj_set_style_text_font(s_notice_lbl, &ob_font_montserrat_fr_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);

    s_notice_sub = lv_label_create(s_notice_card);
    lv_label_set_text(s_notice_sub, "Les commandes sont en attente.\nVérifiez OpenBridge sur le serveur, puis réessayez.");
    lv_label_set_long_mode(s_notice_sub, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_notice_sub, 600);
    lv_obj_align(s_notice_sub, LV_ALIGN_TOP_LEFT, 28, 58);
    lv_obj_set_style_text_font(s_notice_sub, &ob_font_montserrat_fr_14, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_notice_sub, lv_color_hex(COL_TEXT_SECONDARY), LV_PART_MAIN);

    /* 4x2 grid of tile buttons (hidden until panel.set_tiles is called) */
    for (int i = 0; i < PANEL_MAX_TILES; i++) {
        int col = i % TILE_COLS;
        int row = i / TILE_COLS;
        int32_t x = TILE_MARGIN_X + col * (TILE_W + TILE_GAP_X);
        int32_t y = GRID_TOP + TILE_MARGIN_Y + row * (TILE_H + TILE_GAP_Y);

        lv_obj_t *btn = lv_button_create(scr);
        lv_obj_remove_flag(btn, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_size(btn, TILE_W, TILE_H);
        lv_obj_set_pos(btn, x, y);
        lv_obj_set_style_radius(btn, 14, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(btn, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(btn, 0, LV_PART_MAIN);

        lv_obj_set_style_bg_color(btn, lv_color_hex(COL_TILE_NEUTRAL_BG), LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_border_width(btn, 1, LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_border_color(btn, lv_color_hex(COL_TILE_NEUTRAL_BORDER), LV_PART_MAIN | LV_STATE_DEFAULT);
        flat_button(btn);

        /* Left accent rail (state color, pulses while busy) */
        lv_obj_t *rail = lv_obj_create(btn);
        lv_obj_remove_flag(rail, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(rail, 0, 10);
        lv_obj_set_size(rail, 4, TILE_H - 20);
        lv_obj_set_style_radius(rail, 2, LV_PART_MAIN);
        lv_obj_set_style_border_width(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(rail, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(rail, lv_color_hex(COL_BORDER), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(rail, LV_OPA_COVER, LV_PART_MAIN);
        s_tile_rails[i] = rail;

        /* Top-left geometric glyph (rebuilt per state by apply_tile_style_locked) */
        lv_obj_t *iconw = lv_obj_create(btn);
        lv_obj_remove_flag(iconw, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(iconw, 12, 10);
        lv_obj_set_size(iconw, 32, 32);
        lv_obj_set_style_radius(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_border_width(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(iconw, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_opa(iconw, LV_OPA_TRANSP, LV_PART_MAIN);
        s_tile_icons[i] = iconw;

        /* Top-right state shape: filled dot / hollow ring / capsule / square */
        lv_obj_t *shape = lv_obj_create(btn);
        lv_obj_remove_flag(shape, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(shape, 152, 18);
        lv_obj_set_size(shape, 14, 14);
        lv_obj_set_style_radius(shape, 7, LV_PART_MAIN);
        lv_obj_set_style_border_width(shape, 2, LV_PART_MAIN);
        lv_obj_set_style_border_color(shape, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        lv_obj_set_style_shadow_width(shape, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(shape, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_opa(shape, LV_OPA_TRANSP, LV_PART_MAIN);
        s_tile_shapes[i] = shape;

        lv_obj_t *lbl_kind = lv_label_create(btn);
        lv_label_set_text(lbl_kind, "");
        lv_label_set_long_mode(lbl_kind, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_kind, 96);
        lv_obj_set_style_text_font(lbl_kind, &ob_font_montserrat_fr_14, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_kind, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        lv_obj_align(lbl_kind, LV_ALIGN_TOP_LEFT, 50, 10);
        s_tile_kinds[i] = lbl_kind;

        lv_obj_t *lbl_meta = lv_label_create(btn);
        lv_label_set_text(lbl_meta, "");
        lv_label_set_long_mode(lbl_meta, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_meta, 96);
        lv_obj_set_style_text_font(lbl_meta, &ob_font_montserrat_fr_14, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_meta, lv_color_hex(COL_TEXT_SECONDARY), LV_PART_MAIN);
        lv_obj_align(lbl_meta, LV_ALIGN_TOP_LEFT, 50, 26);
        s_tile_metas[i] = lbl_meta;

        lv_obj_t *lbl_top = lv_label_create(btn);
        lv_label_set_text(lbl_top, "");
        lv_label_set_long_mode(lbl_top, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_top, 156);
        lv_obj_set_height(lbl_top, 46);
        lv_obj_set_style_text_font(lbl_top, &ob_font_montserrat_fr_16, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_top, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
        lv_obj_align(lbl_top, LV_ALIGN_TOP_LEFT, 12, 48);

        lv_obj_t *pill = lv_obj_create(btn);
        lv_obj_remove_flag(pill, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_pos(pill, 12, 112);
        lv_obj_set_size(pill, 156, 36);
        lv_obj_set_style_radius(pill, 10, LV_PART_MAIN);
        lv_obj_set_style_border_width(pill, 0, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(pill, 0, LV_PART_MAIN);
        lv_obj_set_style_pad_all(pill, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(pill, lv_color_hex(COL_PANEL_RAISED), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(pill, LV_OPA_COVER, LV_PART_MAIN);
        s_tile_pills[i] = pill;

        lv_obj_t *lbl_bot = lv_label_create(pill);
        lv_label_set_text(lbl_bot, "");
        lv_label_set_long_mode(lbl_bot, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_bot, 144);
        lv_obj_set_style_text_align(lbl_bot, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
        lv_obj_set_style_text_font(lbl_bot, &ob_font_montserrat_fr_20, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_bot, lv_color_hex(COL_TEXT_SECONDARY), LV_PART_MAIN);
        lv_obj_align(lbl_bot, LV_ALIGN_CENTER, 0, 0);

        lv_obj_add_event_cb(btn, tile_click_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)i);
        lv_obj_add_flag(btn, LV_OBJ_FLAG_HIDDEN);

        s_tile_btns[i] = btn;
        s_tile_lbls[i] = lbl_top;
        s_tile_states[i] = lbl_bot;
    }

    /* Bottom status bar */
    lv_obj_t *bot_bar = lv_obj_create(scr);
    lv_obj_remove_flag(bot_bar, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(bot_bar, PANEL_WIDTH, BAR_HEIGHT);
    lv_obj_set_pos(bot_bar, 0, PANEL_HEIGHT - BAR_HEIGHT);
    lv_obj_set_style_radius(bot_bar, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(bot_bar, lv_color_hex(COL_BG_BAR), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(bot_bar, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(bot_bar, 1, LV_PART_MAIN);
    lv_obj_set_style_border_side(bot_bar, LV_BORDER_SIDE_TOP, LV_PART_MAIN);
    lv_obj_set_style_border_color(bot_bar, lv_color_hex(COL_BORDER_BAR), LV_PART_MAIN);
    lv_obj_set_style_pad_all(bot_bar, 0, LV_PART_MAIN);

    s_status_lbl = lv_label_create(bot_bar);
    lv_label_set_text(s_status_lbl, "Prêt");
    lv_label_set_long_mode(s_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_status_lbl, 596);
    lv_obj_set_style_text_font(s_status_lbl, &ob_font_montserrat_fr_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_status_lbl, lv_color_hex(COL_TEXT_STATUS), LV_PART_MAIN);
    lv_obj_set_pos(s_status_lbl, 16, 16);

    s_sync_lbl = lv_label_create(bot_bar);
    lv_label_set_text(s_sync_lbl, "MàJ --");
    lv_label_set_long_mode(s_sync_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_sync_lbl, 160);
    lv_obj_set_style_text_align(s_sync_lbl, LV_TEXT_ALIGN_RIGHT, LV_PART_MAIN);
    lv_obj_set_style_text_font(s_sync_lbl, &ob_font_montserrat_fr_16, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_sync_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
    lv_obj_set_pos(s_sync_lbl, 624, 18);

    build_extra_ui(scr, top_bar);
    lv_timer_create(sync_timer_cb, 1000, NULL);
    /* The link-loss card must stay above tiles and the devices list. */
    if (s_notice_card) {
        lv_obj_move_foreground(s_notice_card);
    }
    return true;
}

void panel_ui_set_link_state(panel_link_state_t state) {
    if (!panel_ui_lock(-1)) {
        return;
    }
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    bool via_wifi = wifi_link_tcp_connected();

    (void)wst;
    const char *text = "Connexion…";
    const char *notice = "Connexion à OpenBridge…";
    uint32_t col = COL_LINK_WAIT;
    uint32_t pill_bg = COL_PILL_WARN_BG;
    switch (state) {
        case PANEL_LINK_WAITING:
            text = "Connexion…";
            notice = "Connexion à OpenBridge…";
            col = COL_LINK_WAIT;
            pill_bg = COL_PILL_WARN_BG;
            break;
        case PANEL_LINK_CONNECTED:
            text = via_wifi ? "Wi-Fi OK" : "USB OK";
            notice = "";
            col = COL_LINK_OK;
            pill_bg = COL_PILL_OK_BG;
            break;
        case PANEL_LINK_LOST:
            text = "Hors ligne";
            notice = "Liaison avec OpenBridge perdue";
            col = COL_LINK_ERR;
            pill_bg = COL_PILL_ERR_BG;
            break;
        case PANEL_LINK_PSK_MISSING:
            text = "PSK abs.";
            notice = "Clé PSK absente";
            col = COL_LINK_ERR;
            pill_bg = COL_PILL_ERR_BG;
            break;
    }
    if (s_link_pill) {
        lv_obj_set_style_bg_color(s_link_pill, lv_color_hex(pill_bg), LV_PART_MAIN);
    }
    if (s_link_dot) {
        lv_obj_set_style_bg_color(s_link_dot, lv_color_hex(col), LV_PART_MAIN);
    }
    lv_label_set_text(s_link_lbl, text);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(col), LV_PART_MAIN);
    if (state != PANEL_LINK_CONNECTED) {
        confirm_close_locked(NULL);   /* the master that asked is gone: no decision is reported */
    }
    if (s_notice_card) {
        if (state == PANEL_LINK_CONNECTED) {
            lv_obj_add_flag(s_notice_card, LV_OBJ_FLAG_HIDDEN);
        } else {
            if (s_notice_lbl && notice[0]) {
                lv_label_set_text(s_notice_lbl, notice);
            }
            lv_obj_remove_flag(s_notice_card, LV_OBJ_FLAG_HIDDEN);
        }
    }
    panel_ui_unlock();
}

void panel_ui_set_status_text(const char *text) {
    if (!text || !panel_ui_lock(-1)) {
        return;
    }
    lv_label_set_text(s_status_lbl, text);
    panel_ui_unlock();
}

void panel_ui_show_notice(const char *title_state, const char *center_msg, const char *status_msg) {
    if (!panel_ui_lock(-1)) {
        return;
    }
    for (int i = 0; i < PANEL_MAX_TILES; i++) {
        lv_obj_add_flag(s_tile_btns[i], LV_OBJ_FLAG_HIDDEN);
    }
    s_tile_count = 0;
    s_view = 0;
    lv_obj_add_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);
    confirm_close_locked(NULL);

    if (title_state) {
        lv_label_set_text(s_link_lbl, title_state);
        lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
    }
    if (center_msg) {
        lv_label_set_text(s_notice_lbl, center_msg);
        lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
        if (s_notice_card) {
            lv_obj_remove_flag(s_notice_card, LV_OBJ_FLAG_HIDDEN);
        }
    }
    if (status_msg) {
        lv_label_set_text(s_status_lbl, status_msg);
    }
    panel_ui_unlock();
}

/* ---------- RPC method handlers ---------- */

static const char *reset_reason_name(void) {
    switch (esp_reset_reason()) {
        case ESP_RST_POWERON:  return "poweron";
        case ESP_RST_EXT:      return "external";
        case ESP_RST_SW:       return "software";
        case ESP_RST_PANIC:    return "panic";
        case ESP_RST_INT_WDT:  return "int_wdt";
        case ESP_RST_TASK_WDT: return "task_wdt";
        case ESP_RST_WDT:      return "wdt";
        case ESP_RST_BROWNOUT: return "brownout";
        default:               return "other";
    }
}

extern int g_v5_selftest;

static int handle_panel_info(char *result_json, size_t cap) {
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    const char *transport = wifi_link_tcp_connected() ? "wifi" : "usb";
    char esc_ssid[OB_WIFI_SSID_MAX * 2 + 1];
    char esc_host[OB_WIFI_HOST_MAX * 2 + 1];
    j_escape_str(esc_ssid, sizeof(esc_ssid), wst.ssid);
    j_escape_str(esc_host, sizeof(esc_host), wst.host);

    int n = snprintf(result_json, cap,
                     "{\"model\":\"CrowPanel Advance 4.3\",\"width\":%d,\"height\":%d,"
                     "\"touch\":true,\"max_tiles\":%d,\"max_devices\":%d,\"fw\":\"ob-crowpanel-0.4\","
                     "\"features\":[\"tiles\",\"status\",\"confirm\",\"devices\",\"audio\",\"wifi\"],"
                     "\"transport\":\"%s\",\"wifi_configured\":%s,\"wifi_ready\":%s,"
                     "\"wifi_ssid\":\"%s\",\"wifi_ip\":\"%s\",\"wifi_host\":\"%s\",\"wifi_port\":%u,"
                     "\"reset\":\"%s\",\"uptime_ms\":%lu,\"v5_selftest\":%d}",
                     PANEL_WIDTH, PANEL_HEIGHT, PANEL_MAX_TILES, PANEL_MAX_DEVICES, transport,
                     wst.configured ? "true" : "false", wst.has_ip ? "true" : "false",
                     esc_ssid, wst.ip, esc_host, (unsigned)wst.port,
                     reset_reason_name(),
                     (unsigned long)(esp_timer_get_time() / 1000ULL), g_v5_selftest);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_set_tiles(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }

    bool has_title = false;
    char new_title[PANEL_TITLE_MAX + 1];
    new_title[0] = '\0';
    const char *tv = j_obj_find(params, "title");
    if (tv) {
        if (!j_parse_string(tv, new_title, PANEL_TITLE_MAX, NULL)) {
            return -1;
        }
        has_title = true;
    }

    const char *av = j_obj_find(params, "tiles");
    if (!av || *av != '[') {
        return -1;
    }

    tile_model_t parsed[PANEL_MAX_TILES];
    int count = 0;
    const char *p = j_skip_ws(av + 1);
    if (*p == ']') {
        return -1;
    }

    for (;;) {
        if (*p != '{' || count >= PANEL_MAX_TILES) {
            return -1;
        }
        tile_model_t *t = &parsed[count];
        memset(t, 0, sizeof(*t));

        const char *idv = j_obj_find(p, "id");
        size_t id_len = 0;
        if (!idv || !j_parse_string(idv, t->id, PANEL_ID_MAX, &id_len) ||
            !is_valid_tile_id(t->id, id_len)) {
            return -1;
        }

        const char *lblv = j_obj_find(p, "label");
        if (!lblv || !j_parse_string(lblv, t->label, PANEL_LABEL_MAX, NULL)) {
            return -1;
        }

        const char *stv = j_obj_find(p, "state");
        if (stv) {
            if (!j_parse_string(stv, t->state, PANEL_STATE_MAX, NULL)) {
                return -1;
            }
        } else {
            t->state[0] = '\0';
        }
        t->state_class = -1;
        t->has_class = false;
        t->controllable = true;
        const char *obj_end_t = j_skip_value(p, 0);
        if (!obj_end_t) {
            return -1;
        }
        const char *kv = j_obj_find(p, "kind");
        if (kv && !j_parse_string(kv, t->kind, PANEL_KIND_MAX, NULL)) {
            return -1;
        }
        const char *mv = j_obj_find(p, "meta");
        if (mv && !j_parse_string(mv, t->meta, PANEL_META_MAX, NULL)) {
            return -1;
        }
        const char *cv = j_obj_find(p, "state_class");
        if (cv) {
            char cbuf[16];
            if (!j_parse_string(cv, cbuf, sizeof(cbuf) - 1, NULL)) {
                return -1;
            }
            int pc = parse_state_class(cbuf);
            if (pc >= 0) {
                t->state_class = (int8_t)pc;
                t->has_class = true;
            }
        }
        {
            const char *cp = p;
            while ((cp = strstr(cp, "\"controllable\"")) && cp < obj_end_t) {
                const char *q = cp + strlen("\"controllable\"");
                while (q < obj_end_t && (*q == ' ' || *q == ':')) q++;
                if (obj_end_t - q >= 5 && strncmp(q, "false", 5) == 0) {
                    t->controllable = false;
                    break;
                }
                cp++;
            }
        }

        count++;
        p = obj_end_t;
        p = j_skip_ws(p);
        if (*p == ',') {
            p = j_skip_ws(p + 1);
            continue;
        }
        if (*p == ']') {
            break;
        }
        return -1;
    }

    if (count < 1 || count > PANEL_MAX_TILES) {
        return -1;
    }

    if (!panel_ui_lock(-1)) {
        return -1;
    }
    if (has_title) {
        snprintf(s_tiles_title, sizeof(s_tiles_title), "%s", new_title[0] ? new_title : "OpenBridge");
    }
    s_tile_count = count;
    for (int i = 0; i < count; i++) {
        s_tiles[i] = parsed[i];
        lv_label_set_text(s_tile_lbls[i], s_tiles[i].label);
        lv_label_set_text(s_tile_states[i], s_tiles[i].state);
        if (s_tile_kinds[i]) {
            lv_label_set_text(s_tile_kinds[i], s_tiles[i].kind);
        }
        if (s_tile_metas[i]) {
            lv_label_set_text(s_tile_metas[i], s_tiles[i].meta);
        }
        apply_tile_style_locked(i);
    }
    touch_sync();
    apply_view_locked();
    panel_ui_unlock();

    int n = snprintf(result_json, cap, "{\"ok\":true,\"tiles\":%d}", count);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_set_state(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }

    char id[PANEL_ID_MAX + 1];
    char state[PANEL_STATE_MAX + 1];
    size_t id_len = 0;

    const char *idv = j_obj_find(params, "id");
    if (!idv || !j_parse_string(idv, id, PANEL_ID_MAX, &id_len) ||
        !is_valid_tile_id(id, id_len)) {
        return -1;
    }

    const char *stv = j_obj_find(params, "state");
    if (!stv || !j_parse_string(stv, state, PANEL_STATE_MAX, NULL)) {
        return -1;
    }
    int cls_parsed = -1;
    char meta_buf[PANEL_META_MAX + 1];
    bool has_meta = false;
    const char *cv = j_obj_find(params, "state_class");
    if (cv) {
        char cbuf[16];
        if (j_parse_string(cv, cbuf, sizeof(cbuf) - 1, NULL)) {
            cls_parsed = parse_state_class(cbuf);
        }
    }
    const char *mv = j_obj_find(params, "meta");
    if (mv && j_parse_string(mv, meta_buf, PANEL_META_MAX, NULL)) {
        has_meta = true;
    }

    if (!panel_ui_lock(-1)) {
        return -1;
    }
    int found = -1;
    for (int i = 0; i < s_tile_count; i++) {
        if (strcmp(s_tiles[i].id, id) == 0) {
            found = i;
            break;
        }
    }
    if (found >= 0) {
        strncpy(s_tiles[found].state, state, PANEL_STATE_MAX);
        s_tiles[found].state[PANEL_STATE_MAX] = '\0';
        if (cls_parsed >= 0) {
            s_tiles[found].state_class = (int8_t)cls_parsed;
            s_tiles[found].has_class = true;
        } else {
            /* No explicit class: drop any latched class (e.g. TC_BUSY from the tap interim)
             * so the style reclassifies from the new text instead of staying frozen. */
            s_tiles[found].state_class = -1;
            s_tiles[found].has_class = false;
        }
        if (has_meta) {
            strncpy(s_tiles[found].meta, meta_buf, PANEL_META_MAX);
            s_tiles[found].meta[PANEL_META_MAX] = '\0';
            if (s_tile_metas[found]) {
                lv_label_set_text(s_tile_metas[found], s_tiles[found].meta);
            }
        }
        lv_label_set_text(s_tile_states[found], s_tiles[found].state);
        apply_tile_style_locked(found);
        touch_sync();
    }
    /* Propagate to the devices row with the same id, if present. */
    bool dev_found = false;
    for (int di = 0; di < s_dev_count; di++) {
        if (strcmp(s_devices[di].id, id) == 0) {
            dev_found = true;
            tile_class_t dc = cls_parsed >= 0 ? (tile_class_t)cls_parsed : classify_state(state);
            const char *tok = dc == TC_ON ? "on" : dc == TC_OFF ? "off" : dc == TC_BUSY ? "busy"
                              : dc == TC_ERROR ? "error" : dc == TC_UNKNOWN ? "unknown" : "info";
            strncpy(s_devices[di].detail, state, PANEL_DEV_DETAIL_MAX);
            s_devices[di].detail[PANEL_DEV_DETAIL_MAX] = '\0';
            snprintf(s_devices[di].state, sizeof(s_devices[di].state), "%s", tok);
            s_devices[di].state_class = (int8_t)dc;
            s_devices[di].has_class = true;
            if (s_dev_details[di]) {
                lv_label_set_text(s_dev_details[di], s_devices[di].detail);
            }
            apply_device_row_locked(di);
            break;
        }
    }
    panel_ui_unlock();
    if (found < 0 && !dev_found) {
        return -1;
    }

    int n = snprintf(result_json, cap, "{\"ok\":true}");
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_poll(char *result_json, size_t cap) {
    panel_evt_t snap[PANEL_EVT_CAP];
    uint8_t count = 0;
    bool dropped = false;

    if (s_evt_mux && xSemaphoreTake(s_evt_mux, pdMS_TO_TICKS(100)) == pdTRUE) {
        count = s_evt_count;
        dropped = s_evt_dropped;
        for (uint8_t i = 0; i < count; i++) {
            uint8_t idx = (uint8_t)((s_evt_head + i) % PANEL_EVT_CAP);
            snap[i] = s_evt_buf[idx];
        }
        s_evt_head = 0;
        s_evt_count = 0;
        s_evt_dropped = false;
        xSemaphoreGive(s_evt_mux);
    }

    size_t pos = 0;
    int n = snprintf(result_json + pos, cap - pos, "{\"events\":[");
    if (n < 0 || (size_t)n >= cap - pos) {
        return -1;
    }
    pos += (size_t)n;

    for (uint8_t i = 0; i < count; i++) {
        const char *extra_k = "";
        const char *extra_v = "";
        const char *extra_e = "";
        if (snap[i].kind == EVT_KIND_CONFIRM) {
            extra_k = ",\"decision\":\"";
            extra_v = snap[i].decision;
            extra_e = "\"";
        } else if (snap[i].kind == EVT_KIND_DEVICE) {
            extra_k = ",\"device\":true";
        }
        n = snprintf(result_json + pos, cap - pos,
                     "%s{\"id\":\"%s\",\"seq\":%lu,\"ms\":%lu%s%s%s}",
                     (i > 0) ? "," : "",
                     snap[i].id,
                     (unsigned long)snap[i].seq,
                     (unsigned long)snap[i].ms,
                     extra_k, extra_v, extra_e);
        if (n < 0 || (size_t)n >= cap - pos) {
            return -1;
        }
        pos += (size_t)n;
    }

    n = snprintf(result_json + pos, cap - pos, "%s}",
                 dropped ? "],\"dropped\":true" : "]");
    if (n < 0 || (size_t)n >= cap - pos) {
        return -1;
    }
    touch_sync();
    return 1;
}

static int handle_panel_status(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }

    char text[PANEL_STATUS_MAX + 1];
    const char *tv = j_obj_find(params, "text");
    if (!tv || !j_parse_string(tv, text, PANEL_STATUS_MAX, NULL)) {
        return -1;
    }

    if (!panel_ui_lock(-1)) {
        return -1;
    }
    lv_label_set_text(s_status_lbl, text);
    panel_ui_unlock();

    int n = snprintf(result_json, cap, "{\"ok\":true}");
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int parse_int_param(const char *params, const char *key, int lo, int hi, int def, int *out) {
    const char *v = j_obj_find(params, key);
    if (!v) {
        *out = def;
        return 0;
    }
    if (*v < '0' || *v > '9') {
        return -1;
    }
    long val = 0;
    while (*v >= '0' && *v <= '9') {
        val = val * 10 + (*v - '0');
        if (val > 100000) {
            return -1;
        }
        v++;
    }
    if (*v == '.' || *v == 'e' || *v == 'E' || val < lo || val > hi) {
        return -1;
    }
    *out = (int)val;
    return 0;
}

static int handle_panel_confirm(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }
    char id[PANEL_ID_MAX + 1];
    char title[PANEL_CF_TITLE_MAX + 1];
    char text[PANEL_CF_TEXT_MAX + 1];
    size_t id_len = 0;
    int timeout_s = 60;
    title[0] = '\0';
    text[0] = '\0';

    const char *v = j_obj_find(params, "id");
    if (!v || !j_parse_string(v, id, PANEL_ID_MAX, &id_len) || !is_valid_tile_id(id, id_len)) {
        return -1;
    }
    v = j_obj_find(params, "title");
    if (v && !j_parse_string(v, title, PANEL_CF_TITLE_MAX, NULL)) {
        return -1;
    }
    v = j_obj_find(params, "text");
    if (v && !j_parse_string(v, text, PANEL_CF_TEXT_MAX, NULL)) {
        return -1;
    }
    if (parse_int_param(params, "timeout_s", 5, 300, 60, &timeout_s) != 0) {
        return -1;
    }

    if (!panel_ui_lock(-1)) {
        return -1;
    }
    int n;
    if (s_cf_active) {
        n = snprintf(result_json, cap, "{\"ok\":false,\"busy\":true,\"pending\":\"%s\"}", s_cf_id);
        panel_ui_unlock();
        return (n > 0 && (size_t)n < cap) ? 1 : -1;
    }
    snprintf(s_cf_id, sizeof(s_cf_id), "%s", id);
    lv_label_set_text(s_cf_title, title[0] ? title : "Autoriser cette action ?");
    lv_label_set_text(s_cf_text, text);
    bool danger = contains_ci(title, "supprim") || contains_ci(text, "supprim") ||
                  contains_ci(title, "effac") || contains_ci(text, "effac") ||
                  contains_ci(title, "delete") || contains_ci(text, "delete") ||
                  contains_ci(title, "réinitial") || contains_ci(text, "réinitial") ||
                  contains_ci(title, "format") || contains_ci(text, "format");
    s_cf_danger = danger;
    if (s_cf_card) {
        lv_obj_set_style_border_color(s_cf_card, lv_color_hex(danger ? COL_DANGER_FILL : COL_ACCENT_SOFT), LV_PART_MAIN);
    }
    if (s_cf_stripe) {
        lv_obj_set_style_bg_color(s_cf_stripe, lv_color_hex(danger ? COL_DANGER_FILL : COL_ACCENT), LV_PART_MAIN);
    }
    if (s_cf_badge) {
        lv_obj_set_style_bg_color(s_cf_badge, lv_color_hex(danger ? COL_DANGER_FILL : COL_PILL_ACCENT_BG), LV_PART_MAIN);
    }
    if (s_cf_badge_lbl) {
        lv_label_set_text(s_cf_badge_lbl, danger ? "!" : "?");
    }
    s_cf_remaining = timeout_s;
    confirm_update_count_locked();
    s_cf_active = true;
    lv_obj_remove_flag(s_cf_overlay, LV_OBJ_FLAG_HIDDEN);
    lv_timer_reset(s_cf_timer);
    lv_timer_resume(s_cf_timer);
    panel_ui_unlock();

    n = snprintf(result_json, cap, "{\"ok\":true,\"id\":\"%s\",\"timeout_s\":%d}", id, timeout_s);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_confirm_cancel(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }
    char id[PANEL_ID_MAX + 1];
    size_t id_len = 0;
    const char *v = j_obj_find(params, "id");
    if (!v || !j_parse_string(v, id, PANEL_ID_MAX, &id_len) || !is_valid_tile_id(id, id_len)) {
        return -1;
    }
    if (!panel_ui_lock(-1)) {
        return -1;
    }
    bool cancelled = false;
    if (s_cf_active && strcmp(s_cf_id, id) == 0) {
        confirm_close_locked("cancelled");
        cancelled = true;
    }
    panel_ui_unlock();
    int n = snprintf(result_json, cap, "{\"ok\":true,\"cancelled\":%s}", cancelled ? "true" : "false");
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static bool valid_device_state(const char *s) {
    return strcmp(s, "online") == 0 || strcmp(s, "offline") == 0 || strcmp(s, "busy") == 0 ||
           strcmp(s, "error") == 0 || strcmp(s, "unknown") == 0 || strcmp(s, "on") == 0 ||
           strcmp(s, "off") == 0 || strcmp(s, "info") == 0;
}

static int handle_panel_set_devices(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }
    char title[PANEL_CF_TITLE_MAX + 1];
    bool has_title = false;
    const char *v = j_obj_find(params, "title");
    if (v) {
        if (!j_parse_string(v, title, PANEL_CF_TITLE_MAX, NULL)) {
            return -1;
        }
        has_title = true;
    }
    const char *av = j_obj_find(params, "devices");
    if (!av || *av != '[') {
        return -1;
    }
    static device_model_t parsed[PANEL_MAX_DEVICES];
    int count = 0;
    const char *p = j_skip_ws(av + 1);
    if (*p != ']') {
        for (;;) {
            if (*p != '{' || count >= PANEL_MAX_DEVICES) {
                return -1;
            }
            device_model_t *d = &parsed[count];
            memset(d, 0, sizeof(*d));
            size_t len = 0;
            v = j_obj_find(p, "id");
            if (!v || !j_parse_string(v, d->id, PANEL_ID_MAX, &len) || !is_valid_tile_id(d->id, len)) {
                return -1;
            }
            for (int k = 0; k < count; k++) {
                if (strcmp(parsed[k].id, d->id) == 0) {
                    return -1;
                }
            }
            v = j_obj_find(p, "name");
            len = 0;
            if (!v || !j_parse_string(v, d->name, PANEL_DEV_NAME_MAX, &len) || len == 0) {
                return -1;
            }
            v = j_obj_find(p, "kind");
            if (v && !j_parse_string(v, d->kind, PANEL_DEV_KIND_MAX, NULL)) {
                return -1;
            }
            v = j_obj_find(p, "detail");
            if (v && !j_parse_string(v, d->detail, PANEL_DEV_DETAIL_MAX, NULL)) {
                return -1;
            }
            v = j_obj_find(p, "state");
            if (!v || !j_parse_string(v, d->state, sizeof(d->state) - 1, NULL) || !valid_device_state(d->state)) {
                return -1;
            }
            d->state_class = -1;
            d->has_class = false;
            d->controllable = true;
            const char *obj_end = j_skip_value(p, 0);
            if (!obj_end) {
                return -1;
            }
            v = j_obj_find(p, "meta");
            if (v && !j_parse_string(v, d->meta, PANEL_DEV_META_MAX, NULL)) {
                return -1;
            }
            v = j_obj_find(p, "state_class");
            if (v) {
                char cbuf[16];
                if (!j_parse_string(v, cbuf, sizeof(cbuf) - 1, NULL)) {
                    return -1;
                }
                int pc = parse_state_class(cbuf);
                if (pc >= 0) {
                    d->state_class = (int8_t)pc;
                    d->has_class = true;
                }
            }
            {
                const char *cp = p;
                while ((cp = strstr(cp, "\"controllable\"")) && cp < obj_end) {
                    const char *q = cp + strlen("\"controllable\"");
                    while (q < obj_end && (*q == ' ' || *q == ':')) q++;
                    if (obj_end - q >= 5 && strncmp(q, "false", 5) == 0) {
                        d->controllable = false;
                        break;
                    }
                    cp++;
                }
            }
            count++;
            p = obj_end;
            p = j_skip_ws(p);
            if (*p == ',') {
                p = j_skip_ws(p + 1);
                continue;
            }
            if (*p == ']') {
                break;
            }
            return -1;
        }
    }

    if (!panel_ui_lock(-1)) {
        return -1;
    }
    if (has_title) {
        snprintf(s_dev_title, sizeof(s_dev_title), "%s", title[0] ? title : "Appareils");
    }
    s_dev_count = count;
    for (int i = 0; i < PANEL_MAX_DEVICES; i++) {
        if (i < count) {
            s_devices[i] = parsed[i];
            lv_label_set_text(s_dev_names[i], s_devices[i].name);
            lv_label_set_text(s_dev_kinds[i], s_devices[i].kind);
            lv_label_set_text(s_dev_details[i], s_devices[i].detail);
            apply_device_row_locked(i);
            lv_obj_remove_flag(s_dev_rows[i], LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_dev_rows[i], LV_OBJ_FLAG_HIDDEN);
        }
    }
    if (count == 0) {
        lv_obj_remove_flag(s_dev_empty, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(s_dev_empty, LV_OBJ_FLAG_HIDDEN);
    }
    touch_sync();
    apply_view_locked();
    panel_ui_unlock();
    int n = snprintf(result_json, cap, "{\"ok\":true,\"devices\":%d}", count);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_set_view(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }
    char view[12];
    const char *v = j_obj_find(params, "view");
    if (!v || !j_parse_string(v, view, sizeof(view) - 1, NULL)) {
        return -1;
    }
    int want;
    if (strcmp(view, "tiles") == 0) {
        want = 0;
    } else if (strcmp(view, "devices") == 0) {
        want = 1;
    } else {
        return -1;
    }
    if (!panel_ui_lock(-1)) {
        return -1;
    }
    s_view = want;
    apply_view_locked();
    panel_ui_unlock();
    int n = snprintf(result_json, cap, "{\"ok\":true,\"view\":\"%s\"}", view);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

static int handle_panel_set_wifi(const char *req_json, char *result_json, size_t cap) {
    const char *params = j_get_params_obj(req_json);
    if (!params) {
        return -1;
    }
    char ssid[OB_WIFI_SSID_MAX + 1];
    char pass[OB_WIFI_PASS_MAX + 1];
    char host[OB_WIFI_HOST_MAX + 1];
    size_t ssid_len = 0;

    const char *v = j_obj_find(params, "ssid");
    if (!v || !j_parse_string(v, ssid, OB_WIFI_SSID_MAX, &ssid_len) || ssid_len == 0) {
        return -1;
    }

    bool update_pass = false;
    pass[0] = '\0';
    v = j_obj_find(params, "password");
    if (v) {
        if (!j_parse_string(v, pass, OB_WIFI_PASS_MAX, NULL)) {
            return -1;
        }
        update_pass = true;
    }

    bool has_host = false;
    host[0] = '\0';
    v = j_obj_find(params, "host");
    if (v) {
        size_t hlen = 0;
        if (!j_parse_string(v, host, OB_WIFI_HOST_MAX, &hlen) || hlen == 0) {
            return -1;
        }
        has_host = true;
    }

    bool update_port = false;
    int port_val = 9876;
    v = j_obj_find(params, "port");
    if (v) {
        if (!j_parse_int(v, &port_val) || port_val < 1 || port_val > 65535) {
            return -1;
        }
        update_port = true;
    }

    if (wifi_link_set_config(ssid, pass, update_pass,
                             has_host ? host : NULL, (uint16_t)port_val, update_port) != 0) {
        return -1;
    }

    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    char esc_ssid[OB_WIFI_SSID_MAX * 2 + 1];
    char esc_host[OB_WIFI_HOST_MAX * 2 + 1];
    j_escape_str(esc_ssid, sizeof(esc_ssid), wst.ssid);
    j_escape_str(esc_host, sizeof(esc_host), wst.host);

    int n = snprintf(result_json, cap,
                     "{\"ok\":true,\"ssid\":\"%s\",\"host\":\"%s\",\"port\":%u,"
                     "\"configured\":%s,\"wifi_ready\":%s,\"ip\":\"%s\"}",
                     esc_ssid, esc_host, (unsigned)wst.port,
                     wst.configured ? "true" : "false",
                     wst.has_ip ? "true" : "false",
                     wst.ip);
    return (n > 0 && (size_t)n < cap) ? 1 : -1;
}

int panel_ui_handle_rpc(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap) {
    (void)ctx;
    if (!method || !req_json || !result_json || cap == 0) {
        return -1;
    }
    if (strcmp(method, "panel.info") == 0) {
        return handle_panel_info(result_json, cap);
    }
    if (strcmp(method, "panel.set_tiles") == 0) {
        return handle_panel_set_tiles(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.set_state") == 0) {
        return handle_panel_set_state(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.poll") == 0) {
        return handle_panel_poll(result_json, cap);
    }
    if (strcmp(method, "panel.status") == 0) {
        return handle_panel_status(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.confirm") == 0) {
        return handle_panel_confirm(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.confirm_cancel") == 0) {
        return handle_panel_confirm_cancel(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.set_devices") == 0) {
        return handle_panel_set_devices(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.set_view") == 0) {
        return handle_panel_set_view(req_json, result_json, cap);
    }
    if (strcmp(method, "panel.set_wifi") == 0) {
        return handle_panel_set_wifi(req_json, result_json, cap);
    }
    return 0;
}
