#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OB_WIFI_SSID_MAX 32
#define OB_WIFI_PASS_MAX 64
#define OB_WIFI_HOST_MAX 64

typedef enum {
    OB_TRANSPORT_NONE = 0,
    OB_TRANSPORT_USB  = 1,
    OB_TRANSPORT_WIFI = 2,
} ob_transport_t;

typedef struct {
    char ssid[OB_WIFI_SSID_MAX + 1];
    char host[OB_WIFI_HOST_MAX + 1];
    uint16_t port;
    bool has_password;
    bool configured;
    bool sta_connected;
    bool has_ip;
    char ip[16];
} ob_wifi_status_t;

bool wifi_link_init(void);
void wifi_link_tick(void);
bool wifi_link_is_configured(void);
bool wifi_link_is_ready(void);
void wifi_link_get_status(ob_wifi_status_t *out);

int wifi_link_set_config(const char *ssid, const char *password, bool update_password,
                         const char *host, uint16_t port, bool update_port);

int wifi_link_connect_tcp(int timeout_ms);
void wifi_link_disconnect_tcp(void);
bool wifi_link_tcp_connected(void);

int wifi_link_discover_candidates(int timeout_ms);
void wifi_link_confirm_active_host(void);
void wifi_link_report_tcp_failure(void);

int wifi_link_read(void *ctx, unsigned char *buf, int len, int timeout_ms);
int wifi_link_write(void *ctx, const unsigned char *buf, int len);

#ifdef __cplusplus
}
#endif
