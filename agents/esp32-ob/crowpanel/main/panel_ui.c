#include "panel_ui.h"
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
#define PANEL_LABEL_MAX  24
#define PANEL_STATE_MAX  16
#define PANEL_TITLE_MAX  48
#define PANEL_STATUS_MAX 64
#define PANEL_EVT_CAP    32
#define JSON_MAX_DEPTH   16
#define PANEL_MAX_DEVICES 12
#define PANEL_DEV_NAME_MAX 24
#define PANEL_DEV_KIND_MAX 12
#define PANEL_DEV_DETAIL_MAX 40
#define PANEL_CF_TITLE_MAX 40
#define PANEL_CF_TEXT_MAX 160
#define PANEL_DECISION_MAX 11
#define DEV_ROW_H        56

#define EVT_KIND_TILE    0
#define EVT_KIND_DEVICE  1
#define EVT_KIND_CONFIRM 2

#define BAR_HEIGHT       56
#define GRID_TOP         BAR_HEIGHT
#define TILE_COLS        4
#define TILE_MARGIN_X    17
#define TILE_MARGIN_Y    16
#define TILE_GAP_X       14
#define TILE_GAP_Y       14
#define TILE_W           181
#define TILE_H           161

#define COL_BG_SCREEN    0x0F172A
#define COL_BG_BAR       0x1E293B
#define COL_BORDER_BAR   0x334155
#define COL_TEXT_PRIMARY 0xF8FAFC
#define COL_TEXT_MUTED   0x94A3B8
#define COL_TEXT_STATUS  0xCBD5E1

#define COL_TILE_NEUTRAL_BG     0x1E293B
#define COL_TILE_NEUTRAL_BORDER 0x334155
#define COL_TILE_NEUTRAL_STATE  0x94A3B8

#define COL_TILE_ACCENT_BG      0x2563EB
#define COL_TILE_ACCENT_BORDER  0x60A5FA
#define COL_TILE_ACCENT_STATE   0xDBEAFE

#define COL_LINK_WAIT    0xF59E0B
#define COL_LINK_OK      0x10B981
#define COL_LINK_ERR     0xEF4444

typedef struct {
    char id[PANEL_ID_MAX + 1];
    char label[PANEL_LABEL_MAX + 1];
    char state[PANEL_STATE_MAX + 1];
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
} device_model_t;

static SemaphoreHandle_t s_lvgl_mux = NULL;
static SemaphoreHandle_t s_evt_mux = NULL;

static lv_obj_t *s_title_lbl = NULL;
static lv_obj_t *s_link_lbl = NULL;
static lv_obj_t *s_status_lbl = NULL;
static lv_obj_t *s_notice_lbl = NULL;
static lv_obj_t *s_tile_btns[PANEL_MAX_TILES];
static lv_obj_t *s_tile_lbls[PANEL_MAX_TILES];
static lv_obj_t *s_tile_states[PANEL_MAX_TILES];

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
static device_model_t s_devices[PANEL_MAX_DEVICES];
static int s_dev_count = 0;
static char s_tiles_title[PANEL_TITLE_MAX + 1] = "OpenBridge";
static char s_dev_title[PANEL_CF_TITLE_MAX + 1] = "Devices";

/* Physical approval dialog. Only a tap on Approve can produce "approve". */
static lv_obj_t *s_cf_overlay = NULL;
static lv_obj_t *s_cf_title = NULL;
static lv_obj_t *s_cf_text = NULL;
static lv_obj_t *s_cf_count = NULL;
static lv_timer_t *s_cf_timer = NULL;
static bool s_cf_active = false;
static int s_cf_remaining = 0;
static lv_obj_t *s_lost_overlay = NULL;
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

static void ui_append_str(char *dst, size_t cap, size_t *out, const char *rep) {
    while (*rep && *out + 1 < cap) {
        dst[(*out)++] = *rep++;
    }
}

/* Fold UTF-8 (French accents, typographic punctuation, etc.) to printable ASCII
 * because LVGL's built-in Montserrat 20/28 fonts only cover 0x20-0x7E. */
static void ui_sanitize_ascii(char *dst, size_t cap, const char *src, bool allow_newline) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out = 0;
    const unsigned char *p = (const unsigned char *)src;
    while (*p && out + 1 < cap) {
        unsigned char c = *p;
        if (c >= 0x20 && c <= 0x7E) {
            dst[out++] = (char)c;
            p++;
            continue;
        }
        if (c < 0x20 || c == 0x7F) {
            if (allow_newline && c == '\n') {
                dst[out++] = '\n';
            } else if (c == '\r' && p[1] == '\n') {
                /* skip CR in CRLF */
            } else if (c == '\t' || c == '\r' || c == '\n') {
                dst[out++] = ' ';
            }
            p++;
            continue;
        }

        uint32_t cp = 0;
        size_t seq = 1;
        if ((c & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
            cp = ((uint32_t)(c & 0x1F) << 6) | (uint32_t)(p[1] & 0x3F);
            seq = 2;
        } else if ((c & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80) {
            cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(p[1] & 0x3F) << 6) | (uint32_t)(p[2] & 0x3F);
            seq = 3;
        } else if ((c & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
            cp = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(p[1] & 0x3F) << 12) |
                 ((uint32_t)(p[2] & 0x3F) << 6) | (uint32_t)(p[3] & 0x3F);
            seq = 4;
        } else {
            dst[out++] = '?';
            p++;
            continue;
        }
        p += seq;

        const char *rep = NULL;
        switch (cp) {
            case 0x00A0: case 0x2009: case 0x202F: rep = " "; break;
            case 0x00AB: case 0x00BB: case 0x201C: case 0x201D: case 0x201E: case 0x2033: rep = "\""; break;
            case 0x2018: case 0x2019: case 0x201A: case 0x2032: rep = "'"; break;
            case 0x2039: rep = "<"; break;
            case 0x203A: rep = ">"; break;
            case 0x00B0: rep = "deg"; break;
            case 0x00B7: case 0x2022: case 0x2010: case 0x2011: case 0x2012:
            case 0x2013: case 0x2014: case 0x2015: case 0x2212: rep = "-"; break;
            case 0x2026: rep = "..."; break;
            case 0x20AC: rep = "EUR"; break;
            case 0x2190: rep = "<-"; break;
            case 0x2192: rep = "->"; break;
            case 0x00D7: rep = "x"; break;
            case 0x00F7: rep = "/"; break;
            case 0x00C0: case 0x00C1: case 0x00C2: case 0x00C3: case 0x00C4: case 0x00C5: rep = "A"; break;
            case 0x00C6: rep = "AE"; break;
            case 0x00C7: rep = "C"; break;
            case 0x00C8: case 0x00C9: case 0x00CA: case 0x00CB: rep = "E"; break;
            case 0x00CC: case 0x00CD: case 0x00CE: case 0x00CF: rep = "I"; break;
            case 0x00D1: rep = "N"; break;
            case 0x00D2: case 0x00D3: case 0x00D4: case 0x00D5: case 0x00D6: case 0x00D8: rep = "O"; break;
            case 0x00D9: case 0x00DA: case 0x00DB: case 0x00DC: rep = "U"; break;
            case 0x00DD: case 0x0178: rep = "Y"; break;
            case 0x00DF: rep = "ss"; break;
            case 0x00E0: case 0x00E1: case 0x00E2: case 0x00E3: case 0x00E4: case 0x00E5: rep = "a"; break;
            case 0x00E6: rep = "ae"; break;
            case 0x00E7: rep = "c"; break;
            case 0x00E8: case 0x00E9: case 0x00EA: case 0x00EB: rep = "e"; break;
            case 0x00EC: case 0x00ED: case 0x00EE: case 0x00EF: rep = "i"; break;
            case 0x00F1: rep = "n"; break;
            case 0x00F2: case 0x00F3: case 0x00F4: case 0x00F5: case 0x00F6: case 0x00F8: rep = "o"; break;
            case 0x00F9: case 0x00FA: case 0x00FB: case 0x00FC: rep = "u"; break;
            case 0x00FD: case 0x00FF: rep = "y"; break;
            case 0x0152: rep = "OE"; break;
            case 0x0153: rep = "oe"; break;
            default:
                if (cp >= 0x0300 && cp <= 0x036F) {
                    rep = ""; /* drop combining diacritical marks (NFD accents) */
                } else {
                    rep = "?";
                }
                break;
        }
        ui_append_str(dst, cap, &out, rep);
    }
    dst[out] = '\0';
}

static void ui_set_label_ascii(lv_obj_t *lbl, const char *text, bool allow_newline) {
    if (!lbl) {
        return;
    }
    char clean[PANEL_CF_TEXT_MAX + 32];
    ui_sanitize_ascii(clean, sizeof(clean), text, allow_newline);
    lv_label_set_text(lbl, clean);
}

static void apply_tile_style_locked(int idx) {
    bool is_on = (strcmp(s_tiles[idx].state, "on") == 0);
    lv_obj_t *btn = s_tile_btns[idx];
    lv_obj_t *lbl_state = s_tile_states[idx];

    lv_obj_set_style_bg_color(btn,
                              lv_color_hex(is_on ? COL_TILE_ACCENT_BG : COL_TILE_NEUTRAL_BG),
                              LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_border_color(btn,
                                  lv_color_hex(is_on ? COL_TILE_ACCENT_BORDER : COL_TILE_NEUTRAL_BORDER),
                                  LV_PART_MAIN | LV_STATE_DEFAULT);
    lv_obj_set_style_text_color(lbl_state,
                                lv_color_hex(is_on ? COL_TILE_ACCENT_STATE : COL_TILE_NEUTRAL_STATE),
                                LV_PART_MAIN | LV_STATE_DEFAULT);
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
    if (dev || s_tile_count > 0) {
        lv_obj_add_flag(s_notice_lbl, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_remove_flag(s_notice_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    if (dev) {
        lv_obj_remove_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(s_dev_list, LV_OBJ_FLAG_HIDDEN);
    }
    ui_set_label_ascii(s_title_lbl, dev ? s_dev_title : s_tiles_title, false);
    char view_buf[32];
    if (dev) {
        snprintf(view_buf, sizeof(view_buf), "Tuiles (%d)", s_tile_count);
    } else {
        snprintf(view_buf, sizeof(view_buf), "Appareils (%d)", s_dev_count);
    }
    lv_label_set_text(s_view_btn_lbl, view_buf);
}

static void view_btn_cb(lv_event_t *e) {
    (void)e;
    s_view = (s_view == 1) ? 0 : 1;
    apply_view_locked();
}

static uint32_t device_state_color(const char *state) {
    if (strcmp(state, "online") == 0) return 0x22C55E;
    if (strcmp(state, "busy") == 0) return 0xF59E0B;
    if (strcmp(state, "error") == 0) return 0xEF4444;
    if (strcmp(state, "offline") == 0) return 0x6B7280;
    return 0x9CA3AF;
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
    char buf[40];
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

static lv_obj_t *make_dialog_button(lv_obj_t *parent, const char *text, uint32_t color, lv_event_cb_t cb) {
    lv_obj_t *b = lv_button_create(parent);
    lv_obj_set_size(b, 220, 70);
    lv_obj_set_style_radius(b, 12, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(b, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(b, lv_color_hex(color), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(b, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(b, LV_OPA_70, LV_PART_MAIN | LV_STATE_PRESSED);
    lv_obj_t *l = make_label(b, &lv_font_montserrat_28, 0xFFFFFF);
    lv_label_set_text(l, text);
    lv_obj_center(l);
    lv_obj_add_event_cb(b, cb, LV_EVENT_CLICKED, NULL);
    flat_button(b);
    return b;
}

static void build_extra_ui(lv_obj_t *scr, lv_obj_t *top_bar) {
    /* Top-bar view toggle */
    lv_obj_t *vb = lv_button_create(top_bar);
    lv_obj_set_size(vb, 120, 40);
    lv_obj_align(vb, LV_ALIGN_LEFT_MID, 360, 0);
    lv_obj_set_style_radius(vb, 10, LV_PART_MAIN);
    lv_obj_set_style_shadow_width(vb, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(vb, lv_color_hex(COL_BORDER_BAR), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(vb, LV_OPA_COVER, LV_PART_MAIN);
    s_view_btn_lbl = make_label(vb, &lv_font_montserrat_20, COL_TEXT_PRIMARY);
    lv_label_set_text(s_view_btn_lbl, "Devices");
    lv_obj_center(s_view_btn_lbl);
    lv_obj_add_event_cb(vb, view_btn_cb, LV_EVENT_CLICKED, NULL);
    flat_button(vb);

    /* Devices list (hidden until the devices view is selected) */
    s_dev_list = lv_obj_create(scr);
    lv_obj_set_size(s_dev_list, PANEL_WIDTH, PANEL_HEIGHT - 2 * BAR_HEIGHT);
    lv_obj_set_pos(s_dev_list, 0, BAR_HEIGHT);
    lv_obj_set_style_radius(s_dev_list, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_dev_list, LV_OPA_TRANSP, LV_PART_MAIN);
    lv_obj_set_style_border_width(s_dev_list, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(s_dev_list, 8, LV_PART_MAIN);
    lv_obj_set_style_pad_row(s_dev_list, 6, LV_PART_MAIN);
    lv_obj_set_flex_flow(s_dev_list, LV_FLEX_FLOW_COLUMN);
    lv_obj_set_scroll_dir(s_dev_list, LV_DIR_VER);

    s_dev_empty = make_label(s_dev_list, &lv_font_montserrat_28, COL_TEXT_MUTED);
    lv_label_set_text(s_dev_empty, "Aucun appareil");

    for (int i = 0; i < PANEL_MAX_DEVICES; i++) {
        lv_obj_t *row = lv_button_create(s_dev_list);
        lv_obj_set_size(row, PANEL_WIDTH - 16, DEV_ROW_H);
        lv_obj_remove_flag(row, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_set_style_radius(row, 10, LV_PART_MAIN);
        lv_obj_set_style_shadow_width(row, 0, LV_PART_MAIN);
        lv_obj_set_style_bg_color(row, lv_color_hex(COL_TILE_NEUTRAL_BG), LV_PART_MAIN);
        lv_obj_set_style_bg_opa(row, LV_OPA_COVER, LV_PART_MAIN);
        lv_obj_set_style_border_width(row, 1, LV_PART_MAIN);
        lv_obj_set_style_border_color(row, lv_color_hex(COL_TILE_NEUTRAL_BORDER), LV_PART_MAIN);
        lv_obj_set_style_border_color(row, lv_color_hex(0xFFFFFF), LV_PART_MAIN | LV_STATE_PRESSED);

        lv_obj_t *dot = lv_obj_create(row);
        lv_obj_remove_flag(dot, LV_OBJ_FLAG_SCROLLABLE | LV_OBJ_FLAG_CLICKABLE);
        lv_obj_set_size(dot, 16, 16);
        lv_obj_set_style_radius(dot, LV_RADIUS_CIRCLE, LV_PART_MAIN);
        lv_obj_set_style_border_width(dot, 0, LV_PART_MAIN);
        lv_obj_align(dot, LV_ALIGN_LEFT_MID, 4, 0);

        lv_obj_t *name = make_label(row, &lv_font_montserrat_20, COL_TEXT_PRIMARY);
        lv_label_set_long_mode(name, LV_LABEL_LONG_DOT);
        lv_obj_set_width(name, 300);
        lv_obj_align(name, LV_ALIGN_LEFT_MID, 32, 0);

        lv_obj_t *kind = make_label(row, &lv_font_montserrat_20, COL_TEXT_MUTED);
        lv_label_set_long_mode(kind, LV_LABEL_LONG_DOT);
        lv_obj_set_width(kind, 140);
        lv_obj_align(kind, LV_ALIGN_LEFT_MID, 340, 0);

        lv_obj_t *detail = make_label(row, &lv_font_montserrat_20, COL_TEXT_STATUS);
        lv_label_set_long_mode(detail, LV_LABEL_LONG_DOT);
        lv_obj_set_width(detail, 270);
        lv_obj_set_style_text_align(detail, LV_TEXT_ALIGN_RIGHT, LV_PART_MAIN);
        lv_obj_align(detail, LV_ALIGN_RIGHT_MID, -4, 0);

        lv_obj_add_event_cb(row, device_row_cb, LV_EVENT_CLICKED, (void *)(uintptr_t)i);
        flat_button(row);
        lv_obj_add_flag(row, LV_OBJ_FLAG_HIDDEN);
        s_dev_rows[i] = row;
        s_dev_dots[i] = dot;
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
    lv_obj_set_style_bg_color(s_cf_overlay, lv_color_hex(0x070B14), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_cf_overlay, LV_OPA_COVER, LV_PART_MAIN);

    lv_obj_t *card = lv_obj_create(s_cf_overlay);
    lv_obj_remove_flag(card, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(card, 600, 320);
    lv_obj_center(card);
    lv_obj_set_style_radius(card, 16, LV_PART_MAIN);
    lv_obj_set_style_bg_color(card, lv_color_hex(0xFFFFFF), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(card, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(card, 0, LV_PART_MAIN);
    lv_obj_set_style_pad_all(card, 20, LV_PART_MAIN);

    s_cf_title = make_label(card, &lv_font_montserrat_28, COL_BG_SCREEN);
    lv_label_set_long_mode(s_cf_title, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_cf_title, 560);
    lv_obj_align(s_cf_title, LV_ALIGN_TOP_LEFT, 0, 0);

    s_cf_text = make_label(card, &lv_font_montserrat_20, 0x334155);
    lv_label_set_long_mode(s_cf_text, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(s_cf_text, 560);
    lv_obj_align(s_cf_text, LV_ALIGN_TOP_LEFT, 0, 44);

    s_cf_count = make_label(card, &lv_font_montserrat_20, 0x64748B);
    lv_obj_align(s_cf_count, LV_ALIGN_BOTTOM_LEFT, 0, -86);

    lv_obj_t *ok = make_dialog_button(card, "Approuver", 0x16A34A, confirm_approve_cb);
    lv_obj_align(ok, LV_ALIGN_BOTTOM_LEFT, 20, 0);
    lv_obj_t *no = make_dialog_button(card, "Refuser", 0xDC2626, confirm_reject_cb);
    lv_obj_align(no, LV_ALIGN_BOTTOM_RIGHT, -20, 0);

    lv_obj_add_flag(s_cf_overlay, LV_OBJ_FLAG_HIDDEN);

    /* Lost-link modal on the top layer. Shown on PANEL_LINK_LOST and hidden again on
     * reconnect by panel_ui_set_link_state; the proto loop keeps retrying behind it. */
    s_lost_overlay = lv_obj_create(lv_layer_top());
    lv_obj_remove_flag(s_lost_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_lost_overlay, LV_OBJ_FLAG_CLICKABLE);   /* swallow taps outside the card */
    lv_obj_set_size(s_lost_overlay, PANEL_WIDTH, PANEL_HEIGHT);
    lv_obj_set_pos(s_lost_overlay, 0, 0);
    lv_obj_set_style_radius(s_lost_overlay, 0, LV_PART_MAIN);
    lv_obj_set_style_border_width(s_lost_overlay, 0, LV_PART_MAIN);
    lv_obj_set_style_bg_color(s_lost_overlay, lv_color_hex(0x070B14), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(s_lost_overlay, LV_OPA_COVER, LV_PART_MAIN);

    lv_obj_t *lost_card = lv_obj_create(s_lost_overlay);
    lv_obj_remove_flag(lost_card, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(lost_card, 600, 260);
    lv_obj_center(lost_card);
    lv_obj_set_style_radius(lost_card, 16, LV_PART_MAIN);
    lv_obj_set_style_bg_color(lost_card, lv_color_hex(0x0F172A), LV_PART_MAIN);
    lv_obj_set_style_bg_opa(lost_card, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(lost_card, 2, LV_PART_MAIN);
    lv_obj_set_style_border_color(lost_card, lv_color_hex(0xEF4444), LV_PART_MAIN);
    lv_obj_set_style_pad_all(lost_card, 20, LV_PART_MAIN);

    lv_obj_t *lost_title = make_label(lost_card, &lv_font_montserrat_28, 0xFCA5A5);
    lv_label_set_long_mode(lost_title, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lost_title, 560);
    lv_obj_align(lost_title, LV_ALIGN_TOP_LEFT, 0, 0);
    lv_label_set_text(lost_title, "Liaison avec OpenBridge perdue");

    lv_obj_t *lost_body = make_label(lost_card, &lv_font_montserrat_20, 0xE2E8F0);
    lv_label_set_long_mode(lost_body, LV_LABEL_LONG_WRAP);
    lv_obj_set_width(lost_body, 560);
    lv_obj_align(lost_body, LV_ALIGN_TOP_LEFT, 0, 52);
    lv_label_set_text(lost_body, "Les commandes sont en attente. Reconnexion automatique en cours...");

    lv_obj_add_flag(s_lost_overlay, LV_OBJ_FLAG_HIDDEN);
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
    lv_obj_set_width(s_title_lbl, 330);
    lv_obj_set_style_text_font(s_title_lbl, &lv_font_montserrat_28, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_title_lbl, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
    lv_obj_align(s_title_lbl, LV_ALIGN_LEFT_MID, 20, 0);

    s_link_lbl = lv_label_create(top_bar);
    lv_label_set_text(s_link_lbl, "Connexion a OpenBridge...");
    lv_label_set_long_mode(s_link_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_link_lbl, 290);
    lv_obj_set_style_text_align(s_link_lbl, LV_TEXT_ALIGN_RIGHT, LV_PART_MAIN);
    lv_obj_set_style_text_font(s_link_lbl, &lv_font_montserrat_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_WAIT), LV_PART_MAIN);
    lv_obj_align(s_link_lbl, LV_ALIGN_RIGHT_MID, -20, 0);

    /* Center placeholder/notice label (visible until tiles are loaded or on error) */
    s_notice_lbl = lv_label_create(scr);
    lv_label_set_text(s_notice_lbl, "Connexion a OpenBridge...");
    lv_obj_set_style_text_font(s_notice_lbl, &lv_font_montserrat_28, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
    lv_obj_align(s_notice_lbl, LV_ALIGN_CENTER, 0, 0);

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
        lv_obj_set_style_pad_all(btn, 8, LV_PART_MAIN);

        lv_obj_set_style_bg_color(btn, lv_color_hex(COL_TILE_NEUTRAL_BG), LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_border_width(btn, 2, LV_PART_MAIN | LV_STATE_DEFAULT);
        lv_obj_set_style_border_color(btn, lv_color_hex(COL_TILE_NEUTRAL_BORDER), LV_PART_MAIN | LV_STATE_DEFAULT);

        lv_obj_set_style_bg_opa(btn, LV_OPA_80, LV_PART_MAIN | LV_STATE_PRESSED);
        lv_obj_set_style_border_width(btn, 3, LV_PART_MAIN | LV_STATE_PRESSED);
        lv_obj_set_style_border_color(btn, lv_color_hex(0xFFFFFF), LV_PART_MAIN | LV_STATE_PRESSED);
        flat_button(btn);

        lv_obj_t *lbl_top = lv_label_create(btn);
        lv_label_set_text(lbl_top, "");
        lv_label_set_long_mode(lbl_top, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_top, TILE_W - 20);
        lv_obj_set_style_text_align(lbl_top, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
        lv_obj_set_style_text_font(lbl_top, &lv_font_montserrat_28, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_top, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
        lv_obj_align(lbl_top, LV_ALIGN_CENTER, 0, -24);

        lv_obj_t *lbl_bot = lv_label_create(btn);
        lv_label_set_text(lbl_bot, "");
        lv_label_set_long_mode(lbl_bot, LV_LABEL_LONG_DOT);
        lv_obj_set_width(lbl_bot, TILE_W - 20);
        lv_obj_set_style_text_align(lbl_bot, LV_TEXT_ALIGN_CENTER, LV_PART_MAIN);
        lv_obj_set_style_text_font(lbl_bot, &lv_font_montserrat_20, LV_PART_MAIN);
        lv_obj_set_style_text_color(lbl_bot, lv_color_hex(COL_TILE_NEUTRAL_STATE), LV_PART_MAIN);
        lv_obj_align(lbl_bot, LV_ALIGN_CENTER, 0, 28);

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
    lv_label_set_text(s_status_lbl, "Pret");
    lv_label_set_long_mode(s_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_status_lbl, PANEL_WIDTH - 40);
    lv_obj_set_style_text_font(s_status_lbl, &lv_font_montserrat_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_status_lbl, lv_color_hex(COL_TEXT_STATUS), LV_PART_MAIN);
    lv_obj_align(s_status_lbl, LV_ALIGN_LEFT_MID, 20, 0);

    build_extra_ui(scr, top_bar);
    return true;
}

void panel_ui_set_link_state(panel_link_state_t state) {
    if (!panel_ui_lock(-1)) {
        return;
    }
    ob_wifi_status_t wst;
    wifi_link_get_status(&wst);
    bool via_wifi = wifi_link_tcp_connected();

    char link_buf[48];
    const char *text = "Connexion a OpenBridge...";
    uint32_t col = COL_LINK_WAIT;
    switch (state) {
        case PANEL_LINK_WAITING:
            if (wst.has_ip) {
                snprintf(link_buf, sizeof(link_buf), "Wi-Fi %s", wst.ip);
                text = link_buf;
            } else {
                text = "Connexion a OpenBridge...";
            }
            col = COL_LINK_WAIT;
            break;
        case PANEL_LINK_CONNECTED:
            text = via_wifi ? "Wi-Fi OK" : "USB OK";
            col = COL_LINK_OK;
            break;
        case PANEL_LINK_LOST:
            text = "Hors ligne";
            col = COL_LINK_ERR;
            break;
        case PANEL_LINK_PSK_MISSING:
            text = "Cle PSK absente";
            col = COL_LINK_ERR;
            break;
    }
    lv_label_set_text(s_link_lbl, text);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(col), LV_PART_MAIN);
    if (s_lost_overlay) {
        if (state == PANEL_LINK_LOST) {
            lv_obj_remove_flag(s_lost_overlay, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_lost_overlay, LV_OBJ_FLAG_HIDDEN);
        }
    }
    if (state != PANEL_LINK_CONNECTED) {
        confirm_close_locked(NULL);   /* the master that asked is gone: no decision is reported */
    }

    if (s_tile_count == 0 && s_notice_lbl) {
        if (state == PANEL_LINK_CONNECTED) {
            lv_label_set_text(s_notice_lbl, "Connexion...");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        } else if (state == PANEL_LINK_LOST) {
            lv_label_set_text(s_notice_lbl, "Liaison avec OpenBridge perdue");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
        } else if (state == PANEL_LINK_WAITING) {
            lv_label_set_text(s_notice_lbl, "Connexion a OpenBridge...");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        }
    }
    panel_ui_unlock();
}

void panel_ui_set_status_text(const char *text) {
    if (!text || !panel_ui_lock(-1)) {
        return;
    }
    ui_set_label_ascii(s_status_lbl, text, false);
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
        ui_set_label_ascii(s_link_lbl, title_state, false);
        lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
    }
    if (center_msg) {
        ui_set_label_ascii(s_notice_lbl, center_msg, true);
        lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
        lv_obj_remove_flag(s_notice_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    if (status_msg) {
        ui_set_label_ascii(s_status_lbl, status_msg, false);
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
                     "\"touch\":true,\"max_tiles\":%d,\"max_devices\":%d,\"fw\":\"ob-crowpanel-0.2\","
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

        count++;
        p = j_skip_value(p, 0);
        if (!p) {
            return -1;
        }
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
        ui_set_label_ascii(s_tile_lbls[i], s_tiles[i].label, false);
        ui_set_label_ascii(s_tile_states[i], s_tiles[i].state, false);
        apply_tile_style_locked(i);
    }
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
    if (found < 0) {
        panel_ui_unlock();
        return -1;
    }
    strncpy(s_tiles[found].state, state, PANEL_STATE_MAX);
    s_tiles[found].state[PANEL_STATE_MAX] = '\0';
    ui_set_label_ascii(s_tile_states[found], s_tiles[found].state, false);
    apply_tile_style_locked(found);
    panel_ui_unlock();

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
    ui_set_label_ascii(s_status_lbl, text, false);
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
    ui_set_label_ascii(s_cf_title, title[0] ? title : "Approve this action?", false);
    ui_set_label_ascii(s_cf_text, text, true);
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
           strcmp(s, "error") == 0 || strcmp(s, "unknown") == 0;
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
            count++;
            p = j_skip_value(p, 0);
            if (!p) {
                return -1;
            }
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
        snprintf(s_dev_title, sizeof(s_dev_title), "%s", title[0] ? title : "Devices");
    }
    s_dev_count = count;
    for (int i = 0; i < PANEL_MAX_DEVICES; i++) {
        if (i < count) {
            s_devices[i] = parsed[i];
            lv_obj_set_style_bg_color(s_dev_dots[i], lv_color_hex(device_state_color(s_devices[i].state)),
                                      LV_PART_MAIN);
            ui_set_label_ascii(s_dev_names[i], s_devices[i].name, false);
            ui_set_label_ascii(s_dev_kinds[i], s_devices[i].kind, false);
            ui_set_label_ascii(s_dev_details[i], s_devices[i].detail, false);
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
