/* OpenBridge firmware for the Elecrow CrowPanel Advance 4.3 (ESP32-S3).
 *
 * Uses the shared v4 OpenBridge protocol core (../../proto) over UART0
 * (115200 8N1, OB-SER-SYNC marker followed by raw v4 frames) and drives the
 * 800x480 RGB565 panel + GT911 touch via ESP-IDF 5.5.6 drivers and LVGL 9.1.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/uart.h"
#include "esp_attr.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_panel_rgb.h"
#include "esp_lcd_touch.h"
#include "esp_lcd_touch_gt911.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lvgl.h"

#include "obproto.h"
#include "panel_ui.h"
#include "wifi_link.h"

#ifndef OB_AGENT_ID
#define OB_AGENT_ID "CROWPANEL-43"
#endif

#ifdef OB_PSK
static const char *const k_ob_psk = OB_PSK;
#else
static const char *const k_ob_psk = NULL;
#endif

/* UART0 protocol transport */
#define V4_UART               UART_NUM_0
#define V4_BAUD               115200

/* CrowPanel Advance 4.3 RGB565 panel geometry & timings */
#define LCD_H_RES             800
#define LCD_V_RES             480
#define LCD_PCLK_HZ           (16 * 1000 * 1000)
#define LCD_PIN_VSYNC         41
#define LCD_PIN_HSYNC         40
#define LCD_PIN_DE            42
#define LCD_PIN_PCLK          39
#define LCD_BOUNCE_LINES      10

/* CrowPanel Advance 4.3 I2C0 bus (STC8H1K28 helper MCU + GT911 touch) */
#define I2C_PORT              I2C_NUM_0
#define I2C_PIN_SDA           GPIO_NUM_15
#define I2C_PIN_SCL           GPIO_NUM_16
#define I2C_FREQ_HZ           400000
#define STC_I2C_ADDR          0x30
#define STC_CMD_PANEL_PWR     250
#define STC_CMD_BL_ON         0

/* LVGL timing & task sizing */
#define LVGL_TICK_PERIOD_MS   2
#define LVGL_TASK_STACK       (8 * 1024)
#define LVGL_TASK_PRIO        4
#define PROTO_TASK_STACK      (40 * 1024)  /* ob_serve keeps ~30 KB of request/reply buffers */
#define PROTO_TASK_PRIO       5

static const char *const TAG = "ob_main";
static ob_agent_t g_agent;
static SemaphoreHandle_t s_sem_vsync = NULL;
static esp_lcd_touch_handle_t s_touch_handle = NULL;
static esp_err_t s_uart_init_err = ESP_ERR_INVALID_STATE;
static StaticTask_t s_lvgl_tcb;
static StaticTask_t s_proto_tcb;

/* ---------- OpenBridge UART0 transport callbacks ---------- */

static volatile bool s_usb_probing = false;

static int idf_read(void *ctx, unsigned char *buf, int len, int timeout_ms) {
    (void)ctx;
    int eff_ms = timeout_ms;
    bool probe_cap = (s_usb_probing && wifi_link_is_configured() && eff_ms > 900);
    if (probe_cap) {
        eff_ms = 900;
    }
    TickType_t ticks = (eff_ms <= 0) ? 0 : pdMS_TO_TICKS((uint32_t)eff_ms);
    int n = uart_read_bytes(V4_UART, buf, (uint32_t)len, ticks);
    if (n > 0) {
        s_usb_probing = false;
        return n;
    }
    if (probe_cap && n == 0) {
        return -1;
    }
    return (n < 0) ? -1 : n;
}

static int idf_write(void *ctx, const unsigned char *buf, int len) {
    (void)ctx;
    return uart_write_bytes(V4_UART, (const char *)buf, (size_t)len);
}

static int dual_read(void *ctx, unsigned char *buf, int len, int timeout_ms) {
    ob_transport_t *tr = (ob_transport_t *)ctx;
    if (tr && *tr == OB_TRANSPORT_WIFI) {
        return wifi_link_read(NULL, buf, len, timeout_ms);
    }
    return idf_read(NULL, buf, len, timeout_ms);
}

static int dual_write(void *ctx, const unsigned char *buf, int len) {
    ob_transport_t *tr = (ob_transport_t *)ctx;
    if (tr && *tr == OB_TRANSPORT_WIFI) {
        return wifi_link_write(NULL, buf, len);
    }
    return idf_write(NULL, buf, len);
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
        for (int k = 0; k < 8; k++) {
            out32[i + k] = xd[(r >> (k * 4)) & 15U];
        }
    }
    out32[32] = '\0';
}

int g_v5_selftest = -99;

static void idf_rand(void *ctx, unsigned char *buf, size_t n) {
    (void)ctx;
    esp_fill_random(buf, n);
}

static void emit_null(void *ctx, const char *line) {
    (void)ctx;
    (void)line;
}

/* ---------- Display & touch glue ---------- */

static bool IRAM_ATTR rgb_on_bounce_frame_finish(esp_lcd_panel_handle_t panel,
                                                 const esp_lcd_rgb_panel_event_data_t *edata,
                                                 void *user_ctx) {
    (void)panel;
    (void)edata;
    SemaphoreHandle_t sem = (SemaphoreHandle_t)user_ctx;
    BaseType_t high_task_awoken = pdFALSE;
    if (sem != NULL) {
        xSemaphoreGiveFromISR(sem, &high_task_awoken);
    }
    return high_task_awoken == pdTRUE;
}

static void lvgl_flush_cb(lv_display_t *disp, const lv_area_t *area, uint8_t *px_map) {
    (void)area;
    if (lv_display_flush_is_last(disp)) {
        esp_lcd_panel_handle_t panel = (esp_lcd_panel_handle_t)lv_display_get_user_data(disp);
        esp_lcd_panel_draw_bitmap(panel, 0, 0, LCD_H_RES, LCD_V_RES, px_map);
        if (s_sem_vsync != NULL) {
            xSemaphoreTake(s_sem_vsync, 0);
            xSemaphoreTake(s_sem_vsync, pdMS_TO_TICKS(50));
        }
    }
    lv_display_flush_ready(disp);
}

static void lvgl_touch_read_cb(lv_indev_t *indev, lv_indev_data_t *data) {
    esp_lcd_touch_handle_t tp = (esp_lcd_touch_handle_t)lv_indev_get_user_data(indev);
    if (tp == NULL) {
        data->state = LV_INDEV_STATE_RELEASED;
        return;
    }
    if (esp_lcd_touch_read_data(tp) != ESP_OK) {
        data->state = LV_INDEV_STATE_RELEASED;
        return;
    }
    esp_lcd_touch_point_data_t touch_points[1] = {0};
    uint8_t touch_cnt = 0;
    if (esp_lcd_touch_get_data(tp, touch_points, &touch_cnt, 1) == ESP_OK && touch_cnt > 0) {
        data->point.x = (int32_t)touch_points[0].x;
        data->point.y = (int32_t)touch_points[0].y;
        data->state = LV_INDEV_STATE_PRESSED;
    } else {
        data->state = LV_INDEV_STATE_RELEASED;
    }
}

static void lvgl_tick_cb(void *arg) {
    (void)arg;
    lv_tick_inc(LVGL_TICK_PERIOD_MS);
}

static i2c_master_dev_handle_t s_stc_dev = NULL;

/* One-byte command to the STC8 helper MCU (backlight, speaker power, touch recovery). */
esp_err_t board_stc_cmd(uint8_t cmd) {
    if (!s_stc_dev) {
        return ESP_ERR_INVALID_STATE;
    }
    return i2c_master_transmit(s_stc_dev, &cmd, 1, 100);
}

static void board_i2c_and_touch_init(void) {
    const i2c_master_bus_config_t bus_cfg = {
        .i2c_port = I2C_PORT,
        .sda_io_num = I2C_PIN_SDA,
        .scl_io_num = I2C_PIN_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags = {
            .enable_internal_pullup = true,
        },
    };
    i2c_master_bus_handle_t i2c_bus = NULL;
    if (i2c_new_master_bus(&bus_cfg, &i2c_bus) != ESP_OK) {
        return;
    }

    /* Power on panel and backlight via STC8H1K28 helper MCU at 0x30 */
    const i2c_device_config_t stc_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = STC_I2C_ADDR,
        .scl_speed_hz = I2C_FREQ_HZ,
    };
    i2c_master_dev_handle_t stc_dev = NULL;
    if (i2c_master_bus_add_device(i2c_bus, &stc_cfg, &stc_dev) == ESP_OK) {
        s_stc_dev = stc_dev;
        const uint8_t cmd_pwr = STC_CMD_PANEL_PWR;
        const uint8_t cmd_bl = STC_CMD_BL_ON;
        (void)i2c_master_transmit(stc_dev, &cmd_pwr, 1, 100);
        vTaskDelay(pdMS_TO_TICKS(50));
        (void)i2c_master_transmit(stc_dev, &cmd_bl, 1, 100);
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    /* Initialize GT911 capacitive touch controller at 0x5D (INT/RST not wired) */
    esp_lcd_panel_io_i2c_config_t tp_io_cfg = ESP_LCD_TOUCH_IO_I2C_GT911_CONFIG();
    tp_io_cfg.dev_addr = ESP_LCD_TOUCH_IO_I2C_GT911_ADDRESS;
    tp_io_cfg.scl_speed_hz = I2C_FREQ_HZ;

    esp_lcd_panel_io_handle_t tp_io = NULL;
    if (esp_lcd_new_panel_io_i2c(i2c_bus, &tp_io_cfg, &tp_io) == ESP_OK) {
        const esp_lcd_touch_config_t tp_cfg = {
            .x_max = LCD_H_RES,
            .y_max = LCD_V_RES,
            .rst_gpio_num = GPIO_NUM_NC,
            .int_gpio_num = GPIO_NUM_NC,
            .levels = {
                .reset = 0,
                .interrupt = 0,
            },
            .flags = {
                .swap_xy = 0,
                .mirror_x = 0,
                .mirror_y = 0,
            },
        };
        if (esp_lcd_touch_new_i2c_gt911(tp_io, &tp_cfg, &s_touch_handle) != ESP_OK) {
            s_touch_handle = NULL;
        }
    }
}

static esp_lcd_panel_handle_t board_rgb_panel_init(void) {
    s_sem_vsync = xSemaphoreCreateBinary();

    const esp_lcd_rgb_panel_config_t panel_cfg = {
        .clk_src = LCD_CLK_SRC_DEFAULT,
        .timings = {
            .pclk_hz = LCD_PCLK_HZ,
            .h_res = LCD_H_RES,
            .v_res = LCD_V_RES,
            .hsync_pulse_width = 4,
            .hsync_back_porch = 8,
            .hsync_front_porch = 8,
            .vsync_pulse_width = 4,
            .vsync_back_porch = 8,
            .vsync_front_porch = 8,
            .flags = {
                .pclk_active_neg = 1,
            },
        },
        .data_width = 16,
        .bits_per_pixel = 16,
        .num_fbs = 2,
        .bounce_buffer_size_px = LCD_H_RES * LCD_BOUNCE_LINES,
        .dma_burst_size = 64,
        .hsync_gpio_num = LCD_PIN_HSYNC,
        .vsync_gpio_num = LCD_PIN_VSYNC,
        .de_gpio_num = LCD_PIN_DE,
        .pclk_gpio_num = LCD_PIN_PCLK,
        .disp_gpio_num = -1,
        .data_gpio_nums = {
            21, 47, 48, 45, 38,
            9, 10, 11, 12, 13, 14,
            7, 17, 18, 3, 46,
        },
        .flags = {
            .fb_in_psram = 1,
        },
    };

    esp_lcd_panel_handle_t panel = NULL;
    ESP_ERROR_CHECK(esp_lcd_new_rgb_panel(&panel_cfg, &panel));

    const esp_lcd_rgb_panel_event_callbacks_t cbs = {
        .on_bounce_frame_finish = rgb_on_bounce_frame_finish,
    };
    ESP_ERROR_CHECK(esp_lcd_rgb_panel_register_event_callbacks(panel, &cbs, s_sem_vsync));
    ESP_ERROR_CHECK(esp_lcd_panel_reset(panel));
    ESP_ERROR_CHECK(esp_lcd_panel_init(panel));
    return panel;
}

/* ---------- FreeRTOS tasks ---------- */

#include <string.h>
#include "wm_probe.h"
#include "audio.h"

static int ext_dispatch(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap) {
    if (method && strcmp(method, "wm.probe") == 0) {
        return wm_probe_handle_rpc(ctx, method, req_json, result_json, cap);
    }
    if (method && strcmp(method, "wm.passthrough") == 0) {
        return wm_passthrough_handle_rpc(ctx, method, req_json, result_json, cap);
    }
    if (method && strncmp(method, "audio.", 6) == 0) {
        return audio_handle_rpc(ctx, method, req_json, result_json, cap);
    }
    return panel_ui_handle_rpc(ctx, method, req_json, result_json, cap);
}

static void lvgl_task(void *arg) {
    (void)arg;
    for (;;) {
        uint32_t delay_ms = 10;
        if (panel_ui_lock(-1)) {
            delay_ms = lv_timer_handler();
            panel_ui_unlock();
        }
        if (delay_ms < 5) {
            delay_ms = 5;
        } else if (delay_ms > 50) {
            delay_ms = 50;
        }
        vTaskDelay(pdMS_TO_TICKS(delay_ms));
    }
}

/* With CONFIG_ESP_CONSOLE_NONE, ESP-IDF does not route UART0 to its pins: the ROM log works,
 * then every application write is dropped. Route TX=GPIO43 / RX=GPIO44 and report setup errors. */
static esp_err_t board_uart_init(void) {
    const uart_config_t cfg = {
        .baud_rate = V4_BAUD,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    esp_err_t err = uart_driver_install(V4_UART, 4096, 2048, 0, NULL, 0);
    if (err != ESP_OK) {
        return err;
    }
    err = uart_param_config(V4_UART, &cfg);
    if (err != ESP_OK) {
        (void)uart_driver_delete(V4_UART);
        return err;
    }
    err = uart_set_pin(V4_UART, 43, 44, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    if (err != ESP_OK) {
        (void)uart_driver_delete(V4_UART);
        return err;
    }
    return ESP_OK;
}

static void proto_task(void *arg) {
    (void)arg;

    if (s_uart_init_err != ESP_OK) {
        ESP_LOGE(TAG, "UART init failed: %s", esp_err_to_name(s_uart_init_err));
        panel_ui_show_notice("Init error", "UART init failed", "USB serial unavailable");
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }

    uart_write_bytes(V4_UART, "OB-DIAG proto start\r\n", 21);
    if (ob_selftest(emit_null, NULL) != 0) {
        panel_ui_show_notice("Self-test failed", "Protocol self-test failed", "Halted");
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }

    /* Sent before every USB handshake attempt (not only at boot): a serial gateway that opens the port after
     * the board has booted drops everything before this marker, so a one-time marker would never be seen. */
    static const char sync_mark[] = "OB-SER-SYNC\r\n";
    static ob_transport_t s_active_transport = OB_TRANSPORT_NONE;

    if (!wifi_link_init()) {
        panel_ui_set_status_text("Wi-Fi init failed; USB only");
    }

    memset(&g_agent, 0, sizeof(g_agent));
    g_agent.read = dual_read;
    g_agent.write = dual_write;
    g_agent.millis = idf_millis;
    g_agent.nonce = idf_nonce;
    g_agent.ctx = (void *)&s_active_transport;
    g_agent.ext = ext_dispatch;
    g_agent.recv_timeout_ms = 60000;
    g_agent.rand = idf_rand;
    /* The sealed core checks its own test vectors (SHA-256, HMAC, HKDF, X25519, a full handshake and a
     * record round trip). If that fails, v5 is not offered and the panel says so; a master that requires
     * v5 then refuses the panel instead of getting a broken channel. */
    uart_write_bytes(V4_UART, "OB-DIAG v5 selftest\r\n", 21);
    g_v5_selftest = sv5_selftest();
    {
        char d[40];
        int n = snprintf(d, sizeof(d), "OB-DIAG v5 rc=%d\r\n", g_v5_selftest);
        uart_write_bytes(V4_UART, d, n);
    }
    g_agent.offer_sealed = (g_v5_selftest == 0);
    if (g_v5_selftest != 0) {
        panel_ui_set_status_text("Encryption self-test failed: v5 not offered");
    }
#ifdef OB_REQUIRE_SEALED
    g_agent.require_sealed = 1;
#endif

    bool first_attempt = true;
    bool ever_connected = false;
    for (;;) {
        wifi_link_tick();
        if (first_attempt) {
            panel_ui_set_link_state(PANEL_LINK_WAITING);
            first_attempt = false;
        }

        /* 1. Try USB Serial UART0 (short 900ms probe when Wi-Fi is configured) */
        s_active_transport = OB_TRANSPORT_USB;
        s_usb_probing = true;
        uart_flush_input(V4_UART);
        uart_write_bytes(V4_UART, sync_mark, sizeof(sync_mark) - 1);
        if (ob_handshake(&g_agent, OB_AGENT_ID, k_ob_psk) == 0) {
            s_usb_probing = false;
            ever_connected = true;
            panel_ui_set_link_state(PANEL_LINK_CONNECTED);
            for (;;) {
                wifi_link_tick();
                if (ob_serve(&g_agent, 1) < 0) {
                    break;
                }
                int pt_baud = wm_passthrough_pending();
                if (pt_baud != 0) {
                    panel_ui_set_status_text("Wireless module passthrough - reset the panel to leave");
                    wm_passthrough_run(pt_baud);
                }
            }
            s_active_transport = OB_TRANSPORT_NONE;
            panel_ui_set_link_state(PANEL_LINK_LOST);
            vTaskDelay(pdMS_TO_TICKS(1000));
            uart_flush_input(V4_UART);
            continue;
        }
        s_usb_probing = false;

        /* 2. Fall back to Wi-Fi STA TCP directly to master (no OB-SER-SYNC prefix) */
        wifi_link_tick();
        if (wifi_link_is_ready()) {
            if (wifi_link_connect_tcp(2500) == 0) {
                s_active_transport = OB_TRANSPORT_WIFI;
                if (ob_handshake(&g_agent, OB_AGENT_ID, k_ob_psk) == 0) {
                    wifi_link_confirm_active_host();
                    ever_connected = true;
                    panel_ui_set_link_state(PANEL_LINK_CONNECTED);
                    for (;;) {
                        wifi_link_tick();
                        if (ob_serve(&g_agent, 1) < 0) {
                            break;
                        }
                    }
                } else {
                    wifi_link_report_tcp_failure();
                }
                wifi_link_disconnect_tcp();
            }
        }

        s_active_transport = OB_TRANSPORT_NONE;
        panel_ui_set_link_state(ever_connected ? PANEL_LINK_LOST : PANEL_LINK_WAITING);
        for (int w = 0; w < 6; w++) {
            wifi_link_tick();
            vTaskDelay(pdMS_TO_TICKS(250));
        }
        uart_flush_input(V4_UART);
    }
}

void app_main(void) {
    board_i2c_and_touch_init();
    esp_lcd_panel_handle_t panel = board_rgb_panel_init();

    void *fb0 = NULL;
    void *fb1 = NULL;
    ESP_ERROR_CHECK(esp_lcd_rgb_panel_get_frame_buffer(panel, 2, &fb0, &fb1));

    lv_init();
    lv_display_t *disp = lv_display_create(LCD_H_RES, LCD_V_RES);
    lv_display_set_color_format(disp, LV_COLOR_FORMAT_RGB565);
    lv_display_set_user_data(disp, panel);
    lv_display_set_buffers(disp, fb0, fb1,
                           (uint32_t)(LCD_H_RES * LCD_V_RES * sizeof(uint16_t)),
                           LV_DISPLAY_RENDER_MODE_DIRECT);
    lv_display_set_flush_cb(disp, lvgl_flush_cb);

    if (s_touch_handle != NULL) {
        lv_indev_t *indev = lv_indev_create();
        lv_indev_set_type(indev, LV_INDEV_TYPE_POINTER);
        lv_indev_set_display(indev, disp);
        lv_indev_set_user_data(indev, s_touch_handle);
        lv_indev_set_read_cb(indev, lvgl_touch_read_cb);
    }

    /* Wi-Fi must grab its static buffers before the UI allocates objects/fonts:
     * with the v2 UI the internal heap was exhausted and esp_wifi_init failed
     * with ESP_ERR_NO_MEM (panel never joined the network). */
    bool wifi_ok = wifi_link_init();

    /* Reserve mandatory internal-RAM resources BEFORE panel_ui_init() (largest
     * block first to limit fragmentation), including the LVGL tick timer handle.
     * Hold a temporary internal-RAM guard across panel_ui_init() so LVGL's malloc()
     * spills to PSRAM instead of draining internal RAM to 0 (preventing wifi:mem fail
     * and ESP_ERR_NO_MEM), while keeping 4 KiB free for panel_ui_init()'s own mutex. */
    StackType_t *proto_stack = (k_ob_psk != NULL && k_ob_psk[0] != '\0')
        ? heap_caps_malloc(PROTO_TASK_STACK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)
        : NULL;
    StackType_t *lvgl_stack = heap_caps_malloc(LVGL_TASK_STACK, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    s_uart_init_err = board_uart_init();

    const esp_timer_create_args_t tick_args = {
        .callback = lvgl_tick_cb,
        .name = "lvgl_tick",
    };
    esp_timer_handle_t tick_timer = NULL;
    esp_err_t tick_err = esp_timer_create(&tick_args, &tick_timer);

    const size_t ui_guard_target = 24 * 1024;
    const size_t ui_init_margin = 4 * 1024;
    void *ui_guard = NULL;
    size_t largest_int = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (largest_int > ui_init_margin) {
        size_t guard_sz = largest_int - ui_init_margin;
        if (guard_sz > ui_guard_target) {
            guard_sz = ui_guard_target;
        }
        ui_guard = heap_caps_malloc(guard_sz, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    }

    panel_ui_init();
    heap_caps_free(ui_guard);

    if (!wifi_ok) {
        panel_ui_set_status_text("Wi-Fi init failed; USB only");
    }

    if (tick_err != ESP_OK ||
        (tick_err = esp_timer_start_periodic(tick_timer, LVGL_TICK_PERIOD_MS * 1000)) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to start LVGL tick timer: %s (internal free=%u largest=%u)",
                 esp_err_to_name(tick_err),
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        if (tick_timer != NULL) {
            (void)esp_timer_delete(tick_timer);
        }
        heap_caps_free(lvgl_stack);
        heap_caps_free(proto_stack);
        panel_ui_show_notice("Init error", "Failed to start UI timer", "Insufficient internal RAM");
        return;
    }

    if (lvgl_stack == NULL ||
        xTaskCreateStaticPinnedToCore(lvgl_task, "lvgl", LVGL_TASK_STACK, NULL,
                                      LVGL_TASK_PRIO, lvgl_stack, &s_lvgl_tcb, 1) == NULL) {
        ESP_LOGE(TAG, "Failed to start UI task (internal free=%u largest=%u)",
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        heap_caps_free(lvgl_stack);
        heap_caps_free(proto_stack);
        panel_ui_show_notice("Init error", "Failed to start UI task", "Insufficient internal RAM");
        return;
    }

    if (k_ob_psk == NULL || k_ob_psk[0] == '\0') {
        panel_ui_show_notice("PSK not set", "PSK not set", "Refusing to start: define -DOB_PSK at build time");
        return;
    }

    if (proto_stack == NULL ||
        xTaskCreateStaticPinnedToCore(proto_task, "ob_proto", PROTO_TASK_STACK, NULL,
                                      PROTO_TASK_PRIO, proto_stack, &s_proto_tcb, 0) == NULL) {
        ESP_LOGE(TAG, "Failed to start proto task (internal free=%u largest=%u)",
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        heap_caps_free(proto_stack);
        panel_ui_show_notice("Init error", "Failed to start proto task", "Insufficient internal RAM");
        return;
    }
}
