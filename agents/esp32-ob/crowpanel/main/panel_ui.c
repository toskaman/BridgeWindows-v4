#include "panel_ui.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_timer.h"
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
} panel_evt_t;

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

static void evt_push(const char *id) {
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
    xSemaphoreGive(s_evt_mux);
}

/* ---------- LVGL helpers (caller must hold s_lvgl_mux) ---------- */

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
    lv_obj_set_width(s_title_lbl, 460);
    lv_obj_set_style_text_font(s_title_lbl, &lv_font_montserrat_28, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_title_lbl, lv_color_hex(COL_TEXT_PRIMARY), LV_PART_MAIN);
    lv_obj_align(s_title_lbl, LV_ALIGN_LEFT_MID, 20, 0);

    s_link_lbl = lv_label_create(top_bar);
    lv_label_set_text(s_link_lbl, "waiting for bridge");
    lv_obj_set_style_text_font(s_link_lbl, &lv_font_montserrat_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_WAIT), LV_PART_MAIN);
    lv_obj_align(s_link_lbl, LV_ALIGN_RIGHT_MID, -20, 0);

    /* Center placeholder/notice label (visible until tiles are loaded or on error) */
    s_notice_lbl = lv_label_create(scr);
    lv_label_set_text(s_notice_lbl, "Waiting for bridge...");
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
        lv_obj_set_style_translate_y(btn, 3, LV_PART_MAIN | LV_STATE_PRESSED);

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
    lv_label_set_text(s_status_lbl, "Ready");
    lv_label_set_long_mode(s_status_lbl, LV_LABEL_LONG_DOT);
    lv_obj_set_width(s_status_lbl, PANEL_WIDTH - 40);
    lv_obj_set_style_text_font(s_status_lbl, &lv_font_montserrat_20, LV_PART_MAIN);
    lv_obj_set_style_text_color(s_status_lbl, lv_color_hex(COL_TEXT_STATUS), LV_PART_MAIN);
    lv_obj_align(s_status_lbl, LV_ALIGN_LEFT_MID, 20, 0);

    return true;
}

void panel_ui_set_link_state(panel_link_state_t state) {
    if (!panel_ui_lock(-1)) {
        return;
    }
    const char *text = "waiting for bridge";
    uint32_t col = COL_LINK_WAIT;
    switch (state) {
        case PANEL_LINK_WAITING:
            text = "waiting for bridge";
            col = COL_LINK_WAIT;
            break;
        case PANEL_LINK_CONNECTED:
            text = "connected";
            col = COL_LINK_OK;
            break;
        case PANEL_LINK_LOST:
            text = "Link lost";
            col = COL_LINK_ERR;
            break;
        case PANEL_LINK_PSK_MISSING:
            text = "PSK not set";
            col = COL_LINK_ERR;
            break;
    }
    lv_label_set_text(s_link_lbl, text);
    lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(col), LV_PART_MAIN);

    if (s_tile_count == 0 && s_notice_lbl) {
        if (state == PANEL_LINK_CONNECTED) {
            lv_label_set_text(s_notice_lbl, "Connected - waiting for tiles");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
        } else if (state == PANEL_LINK_LOST) {
            lv_label_set_text(s_notice_lbl, "Link lost - reconnecting...");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
        } else if (state == PANEL_LINK_WAITING) {
            lv_label_set_text(s_notice_lbl, "Waiting for bridge...");
            lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_TEXT_MUTED), LV_PART_MAIN);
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

    if (title_state) {
        lv_label_set_text(s_link_lbl, title_state);
        lv_obj_set_style_text_color(s_link_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
    }
    if (center_msg) {
        lv_label_set_text(s_notice_lbl, center_msg);
        lv_obj_set_style_text_color(s_notice_lbl, lv_color_hex(COL_LINK_ERR), LV_PART_MAIN);
        lv_obj_remove_flag(s_notice_lbl, LV_OBJ_FLAG_HIDDEN);
    }
    if (status_msg) {
        lv_label_set_text(s_status_lbl, status_msg);
    }
    panel_ui_unlock();
}

/* ---------- RPC method handlers ---------- */

static int handle_panel_info(char *result_json, size_t cap) {
    int n = snprintf(result_json, cap,
                     "{\"model\":\"CrowPanel Advance 4.3\",\"width\":%d,\"height\":%d,"
                     "\"touch\":true,\"max_tiles\":%d,\"fw\":\"ob-crowpanel-0.1\"}",
                     PANEL_WIDTH, PANEL_HEIGHT, PANEL_MAX_TILES);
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
        lv_label_set_text(s_title_lbl, new_title[0] ? new_title : "OpenBridge");
    }
    lv_obj_add_flag(s_notice_lbl, LV_OBJ_FLAG_HIDDEN);
    s_tile_count = count;
    for (int i = 0; i < PANEL_MAX_TILES; i++) {
        if (i < count) {
            s_tiles[i] = parsed[i];
            lv_label_set_text(s_tile_lbls[i], s_tiles[i].label);
            lv_label_set_text(s_tile_states[i], s_tiles[i].state);
            apply_tile_style_locked(i);
            lv_obj_remove_flag(s_tile_btns[i], LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_tile_btns[i], LV_OBJ_FLAG_HIDDEN);
        }
    }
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
    lv_label_set_text(s_tile_states[found], s_tiles[found].state);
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
        n = snprintf(result_json + pos, cap - pos,
                     "%s{\"id\":\"%s\",\"seq\":%lu,\"ms\":%lu}",
                     (i > 0) ? "," : "",
                     snap[i].id,
                     (unsigned long)snap[i].seq,
                     (unsigned long)snap[i].ms);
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
    lv_label_set_text(s_status_lbl, text);
    panel_ui_unlock();

    int n = snprintf(result_json, cap, "{\"ok\":true}");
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
    return 0;
}
