# Task: OpenBridge firmware for the Elecrow CrowPanel Advance 4.3 (ESP32-S3)

Board facts (from Elecrow's published schematics/examples, V1.1-V1.3):
- ESP32-S3-WROOM-1-N16R8: 16 MB flash (QIO), 8 MB octal PSRAM. USB-serial: CH340 on UART0 (GPIO43 TX / GPIO44 RX).
- Display: 800x480 RGB565 parallel panel. PCLK 16 MHz, pclk_active_neg = 1, hsync pulse/back/front = 4/8/8,
  vsync pulse/back/front = 4/8/8, DISP/RST/backlight GPIO = -1.
  GPIO: VSYNC 41, HSYNC 40, DE 42, PCLK 39; DATA0..15 = 21,47,48,45,38, 9,10,11,12,13,14, 7,17,18,3,46.
- I2C0: SDA 15, SCL 16, 400 kHz. Device 0x30 = on-board STC8H1K28 helper MCU: write one byte 250 then one byte 0
  to power the panel and turn the backlight on (245 = backlight off).
- Touch: GT911 at 0x5D on the same bus, INT and RST not wired (-1).

## What to build: `agents/esp32-ob/crowpanel/` (new ESP-IDF 5.4 project, target esp32s3)
Files: CMakeLists.txt, sdkconfig.defaults, partitions.csv (factory app 6 MB), main/CMakeLists.txt,
main/idf_component.yml (lvgl/lvgl "~9.1.0", espressif/esp_lcd_touch_gt911 "^1"), main/main.c, main/panel_ui.c, main/panel_ui.h.
The main component compiles ../../proto/obproto.cpp and ../../proto/sha256.cpp directly (same v4 core as the other ESP32 builds).
Write all glue yourself with public ESP-IDF APIs (esp_lcd_new_rgb_panel with 2 PSRAM frame buffers + bounce buffer,
esp_lcd_touch_new_i2c_gt911, i2c driver, esp_timer tick for LVGL). Do not copy vendor example files.

sdkconfig.defaults must include: CONFIG_IDF_TARGET="esp32s3", QIO 16MB flash, CONFIG_PARTITION_TABLE_CUSTOM=y,
CONFIG_SPIRAM=y, CONFIG_SPIRAM_MODE_OCT=y, CONFIG_SPIRAM_SPEED_80M=y, CPU 240 MHz, CONFIG_FREERTOS_HZ=1000,
CONFIG_LV_MEM_SIZE_KILOBYTES=64, CONFIG_LV_FONT_MONTSERRAT_20=y, CONFIG_LV_FONT_MONTSERRAT_28=y,
and UART0 must be quiet for the protocol: CONFIG_BOOTLOADER_LOG_LEVEL_NONE=y, CONFIG_LOG_DEFAULT_LEVEL_NONE=y,
CONFIG_ESP_CONSOLE_NONE=y.

## Transport (same as agents/esp32-ob/idf/main/main.c)
UART0 115200 8N1 via the driver, write "OB-SER-SYNC\r\n" once, then raw v4 frames. The PC runs
agents/esp32-ob/serial_gateway.py --serial-port COM8 to bridge them to the OpenBridge master over TCP.
Agent id default "CROWPANEL-43" (override with -DOB_AGENT_ID), PSK from -DOB_PSK (no secret default in the
source: refuse to start and show "PSK not set" on screen if OB_PSK is not defined at build time).
The protocol loop runs in its own FreeRTOS task (core 0); LVGL runs in another task (core 1) behind a mutex.
After a link failure: show "Link lost", wait 2 s, re-handshake (loop forever, never reboot).

## Protocol extension (edit proto/obproto.h + proto/obproto.cpp, backward compatible)
Add to ob_agent_t an optional hook:
  `typedef int (*ob_ext_fn)(void *ctx, const char *method, const char *req_json, char *result_json, size_t cap);`
  field `ob_ext_fn ext;` (NULL = current behaviour). In ob_serve, before the "unsupported" branch: if a->ext is set,
  call it; return 1 = handled (reply {"jsonrpc":"2.0","id":..,"result":<result_json>}), 0 = not handled (keep the
  current -32601 error), -1 = invalid params (reply error -32602 "invalid params"). Also raise the recv timeout in
  ob_serve from 15000 to 60000 ms. The existing host test (proto/host_main.cpp, test_esp32_proto.py) must still pass.

## Panel methods (implemented in main/panel_ui.c through the ext hook)
- `panel.info` -> {"model":"CrowPanel Advance 4.3","width":800,"height":480,"touch":true,"max_tiles":8,"fw":"ob-crowpanel-0.1"}
- `panel.set_tiles` params {"title":"...", "tiles":[{"id":"lamp","label":"Lamp","state":"on"}, ...]} (1..8 tiles,
  id 1..24 chars [a-z0-9_-], label <= 24 chars, state <= 16 chars). Redraws a 4x2 grid of large buttons: label on
  top, state below; state "on" = accent colour, anything else = neutral. Result {"ok":true,"tiles":n}.
- `panel.set_state` params {"id":"lamp","state":"off"} -> updates one tile, result {"ok":true} (unknown id -> -1).
- `panel.poll` -> {"events":[{"id":"lamp","seq":12,"ms":123456}, ...]} returns and clears queued taps
  (ring buffer of 32; on overflow drop the oldest and set "dropped":true).
- `panel.status` params {"text":"..."} -> sets the status line (<= 64 chars).
Screen layout: top bar "OpenBridge" + link state ("waiting for bridge" / "connected" / "link lost"), grid, bottom status line.
A tap gives immediate visual feedback (button pressed style) and queues the event; the PC decides what it does.

## Verify
The firmware must build with `idf.py set-target esp32s3 && idf.py build` (ESP-IDF v5.4). Keep the code warning-free.
