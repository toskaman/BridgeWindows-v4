#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    OLED_LINK_WAITING = 0,
    OLED_LINK_USB_SEALED,
    OLED_LINK_USB_PLAIN,
    OLED_LINK_WIFI_SEALED,
    OLED_LINK_WIFI_PLAIN,
    OLED_LINK_LOST,
    OLED_LINK_ERROR,
} oled_link_state_t;

bool oled_ui_init(const char *agent_id);
void oled_ui_set_link(oled_link_state_t state);
void oled_ui_set_lora(bool sx_ok, uint32_t freq_hz, uint8_t sf, int8_t pwr_dbm,
                      uint32_t tx_cnt, uint32_t rx_cnt, int16_t last_rssi);
void oled_ui_set_lines(const char *line1, const char *line2);
void oled_ui_render(void);

#ifdef __cplusplus
}
#endif
