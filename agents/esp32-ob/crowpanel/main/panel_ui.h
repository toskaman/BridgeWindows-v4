#ifndef PANEL_UI_H
#define PANEL_UI_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PANEL_LINK_WAITING = 0,
    PANEL_LINK_CONNECTED,
    PANEL_LINK_LOST,
    PANEL_LINK_PSK_MISSING,
} panel_link_state_t;

/* Create mutexes and initial LVGL screen layout. Call after lv_init() and display setup. */
bool panel_ui_init(void);

/* Acquire/release the LVGL mutex (used by the LVGL render task and UI updaters). */
bool panel_ui_lock(int timeout_ms);
void panel_ui_unlock(void);

/* Update the top-bar link state indicator. */
void panel_ui_set_link_state(panel_link_state_t state);

/* Update the bottom status line text directly. */
void panel_ui_set_status_text(const char *text);

/* Show a prominent centered error message and hide all tiles (e.g. PSK not set). */
void panel_ui_show_notice(const char *title_state, const char *center_msg, const char *status_msg);

/* ob_ext_fn callback implementing panel.info, panel.set_tiles, panel.set_state, panel.poll, panel.status. */
int panel_ui_handle_rpc(void *ctx, const char *method, const char *req_json, char *result_json, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
