#include "wifi_link.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include "nvs.h"
#include "nvs_flash.h"

#ifndef OB_WIFI_DEFAULT_PORT
#define OB_WIFI_DEFAULT_PORT 9876
#endif

#ifndef OB_DISC_PORT
#define OB_DISC_PORT 9878
#endif
#ifndef OB_DISC_FAIL_THRESHOLD
#define OB_DISC_FAIL_THRESHOLD 3
#endif
#ifndef OB_DISC_MAX_CANDIDATES
#define OB_DISC_MAX_CANDIDATES 4
#endif
#ifndef OB_DISC_COOLDOWN_US
#define OB_DISC_COOLDOWN_US (15 * 1000 * 1000LL)
#endif
#define OB_DISC_MAX_PACKET 512

typedef struct {
    char host[OB_WIFI_HOST_MAX + 1];
    uint16_t port;
} ob_disc_candidate_t;

static const char *TAG = "wifi_link";
static const char *NVS_NS = "ob_cfg";

static SemaphoreHandle_t s_mux = NULL;
static bool s_inited = false;
static char s_ssid[OB_WIFI_SSID_MAX + 1];
static char s_pass[OB_WIFI_PASS_MAX + 1];
static char s_host[OB_WIFI_HOST_MAX + 1];
static uint16_t s_port = OB_WIFI_DEFAULT_PORT;

static bool s_sta_started = false;
static bool s_sta_connected = false;
static bool s_has_ip = false;
static char s_ip[16];

static uint32_t s_backoff_ms = 2000;
static int64_t s_next_reconnect_us = 0;
static bool s_apply_pending = false;
static int64_t s_apply_at_us = 0;

static ob_disc_candidate_t s_candidates[OB_DISC_MAX_CANDIDATES];
static int s_candidate_count = 0;
static int s_candidate_idx = 0;
static char s_pending_host[OB_WIFI_HOST_MAX + 1];
static uint16_t s_pending_port = 0;
static bool s_using_candidate = false;
static int s_tcp_fail_streak = 0;
static int64_t s_last_disc_us = 0;

static int s_sock = -1;

static void lock_mux(void) {
    if (s_mux) {
        xSemaphoreTake(s_mux, portMAX_DELAY);
    }
}

static void unlock_mux(void) {
    if (s_mux) {
        xSemaphoreGive(s_mux);
    }
}

static void load_nvs_config(void) {
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t sz = sizeof(s_ssid);
        if (nvs_get_str(h, "ssid", s_ssid, &sz) != ESP_OK) {
            s_ssid[0] = '\0';
        }
        sz = sizeof(s_pass);
        if (nvs_get_str(h, "pass", s_pass, &sz) != ESP_OK) {
            s_pass[0] = '\0';
        }
        sz = sizeof(s_host);
        if (nvs_get_str(h, "host", s_host, &sz) != ESP_OK) {
            s_host[0] = '\0';
        }
        uint16_t p = 0;
        if (nvs_get_u16(h, "port", &p) == ESP_OK && p > 0) {
            s_port = p;
        }
        nvs_close(h);
    }

#ifdef OB_WIFI_SSID
    if (s_ssid[0] == '\0') {
        snprintf(s_ssid, sizeof(s_ssid), "%s", OB_WIFI_SSID);
#ifdef OB_WIFI_PASS
        snprintf(s_pass, sizeof(s_pass), "%s", OB_WIFI_PASS);
#endif
    }
#endif
#ifdef OB_MASTER_HOST
    if (s_host[0] == '\0') {
        snprintf(s_host, sizeof(s_host), "%s", OB_MASTER_HOST);
    }
#endif
#ifdef OB_MASTER_PORT
    if (s_port == 0) {
        s_port = (uint16_t)OB_MASTER_PORT;
    }
#endif
    if (s_port == 0) {
        s_port = OB_WIFI_DEFAULT_PORT;
    }
}

static esp_err_t save_nvs_config(const char *ssid, const char *pass, const char *host, uint16_t port) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    err = nvs_set_str(h, "ssid", ssid);
    if (err == ESP_OK) {
        err = nvs_set_str(h, "pass", pass);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(h, "host", host);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(h, "port", port);
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err;
}

static void apply_sta_config_and_connect(void) {
    char ssid[OB_WIFI_SSID_MAX + 1];
    char pass[OB_WIFI_PASS_MAX + 1];
    bool started = false;

    lock_mux();
    snprintf(ssid, sizeof(ssid), "%s", s_ssid);
    snprintf(pass, sizeof(pass), "%s", s_pass);
    started = s_sta_started;
    s_sta_connected = false;
    s_has_ip = false;
    s_ip[0] = '\0';
    s_next_reconnect_us = 0;
    unlock_mux();

    if (!started || ssid[0] == '\0') {
        return;
    }

    wifi_config_t wcfg;
    memset(&wcfg, 0, sizeof(wcfg));
    size_t slen = strlen(ssid);
    if (slen > sizeof(wcfg.sta.ssid)) {
        slen = sizeof(wcfg.sta.ssid);
    }
    size_t plen = strlen(pass);
    if (plen > sizeof(wcfg.sta.password)) {
        plen = sizeof(wcfg.sta.password);
    }
    memcpy(wcfg.sta.ssid, ssid, slen);
    memcpy(wcfg.sta.password, pass, plen);
    wcfg.sta.pmf_cfg.capable = true;
    wcfg.sta.pmf_cfg.required = false;
    if (pass[0] == '\0') {
        wcfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
    } else {
        wcfg.sta.threshold.authmode = WIFI_AUTH_WPA_PSK;
    }

    esp_wifi_disconnect();
    esp_err_t err = esp_wifi_set_config(WIFI_IF_STA, &wcfg);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_wifi_set_config failed: %s", esp_err_to_name(err));
        return;
    }
    err = esp_wifi_connect();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_wifi_connect failed: %s", esp_err_to_name(err));
    }
}

static void on_wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        bool has_ssid = false;
        lock_mux();
        s_sta_started = true;
        has_ssid = (s_ssid[0] != '\0');
        unlock_mux();
        if (has_ssid) {
            apply_sta_config_and_connect();
        }
        return;
    }
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        lock_mux();
        s_sta_connected = true;
        s_backoff_ms = 2000;
        unlock_mux();
        return;
    }
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        int64_t now = esp_timer_get_time();
        lock_mux();
        s_sta_connected = false;
        s_has_ip = false;
        s_ip[0] = '\0';
        s_using_candidate = false;
        s_candidate_count = 0;
        s_candidate_idx = 0;
        s_pending_host[0] = '\0';
        s_pending_port = 0;
        if (s_ssid[0] != '\0') {
            s_next_reconnect_us = now + (int64_t)s_backoff_ms * 1000LL;
            if (s_backoff_ms < 15000) {
                s_backoff_ms = (s_backoff_ms * 2 > 15000) ? 15000 : (s_backoff_ms * 2);
            }
        }
        unlock_mux();
        return;
    }
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        lock_mux();
        s_sta_connected = true;
        s_has_ip = true;
        s_backoff_ms = 2000;
        s_next_reconnect_us = 0;
        snprintf(s_ip, sizeof(s_ip), IPSTR, IP2STR(&ev->ip_info.ip));
        unlock_mux();
        ESP_LOGI(TAG, "got IP: %s", s_ip);
        return;
    }
}

bool wifi_link_init(void) {
    if (s_inited) {
        return true;
    }
    s_mux = xSemaphoreCreateMutex();
    if (!s_mux) {
        return false;
    }

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_flash_init failed: %s", esp_err_to_name(err));
        return false;
    }

    load_nvs_config();

    err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "esp_netif_init failed: %s", esp_err_to_name(err));
        return false;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "esp_event_loop_create_default failed: %s", esp_err_to_name(err));
        return false;
    }
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_init failed: %s", esp_err_to_name(err));
        return false;
    }
    esp_wifi_set_storage(WIFI_STORAGE_RAM);

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        &on_wifi_event, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        &on_wifi_event, NULL, NULL));

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
    /* Keep Wi-Fi awake so RGB scanout + TCP RPC latency stay deterministic */
    esp_wifi_set_ps(WIFI_PS_NONE);

    s_inited = true;
    return true;
}

void wifi_link_tick(void) {
    if (!s_inited) {
        return;
    }
    int64_t now = esp_timer_get_time();
    bool do_apply = false;
    bool do_reconnect = false;

    lock_mux();
    if (s_apply_pending && now >= s_apply_at_us) {
        s_apply_pending = false;
        do_apply = true;
    } else if (s_sta_started && !s_sta_connected && s_ssid[0] != '\0' &&
               s_next_reconnect_us > 0 && now >= s_next_reconnect_us) {
        s_next_reconnect_us = 0;
        do_reconnect = true;
    }
    unlock_mux();

    if (do_apply) {
        wifi_link_disconnect_tcp();
        apply_sta_config_and_connect();
    } else if (do_reconnect) {
        esp_wifi_connect();
    }
}

bool wifi_link_is_configured(void) {
    bool ok = false;
    lock_mux();
    ok = (s_ssid[0] != '\0' && s_host[0] != '\0' && s_port > 0);
    unlock_mux();
    return ok;
}

bool wifi_link_is_ready(void) {
    bool ready = false;
    lock_mux();
    ready = (s_has_ip && s_ssid[0] != '\0' && s_host[0] != '\0' && s_port > 0);
    unlock_mux();
    return ready;
}

void wifi_link_get_status(ob_wifi_status_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    lock_mux();
    snprintf(out->ssid, sizeof(out->ssid), "%s", s_ssid);
    snprintf(out->host, sizeof(out->host), "%s", s_host);
    out->port = s_port;
    out->has_password = (s_pass[0] != '\0');
    out->configured = (s_ssid[0] != '\0' && s_host[0] != '\0' && s_port > 0);
    out->sta_connected = s_sta_connected;
    out->has_ip = s_has_ip;
    snprintf(out->ip, sizeof(out->ip), "%s", s_ip);
    unlock_mux();
}

int wifi_link_set_config(const char *ssid, const char *password, bool update_password,
                         const char *host, uint16_t port, bool update_port) {
    if (!ssid || ssid[0] == '\0' || strlen(ssid) > OB_WIFI_SSID_MAX) {
        return -1;
    }
    if (update_password && (!password || strlen(password) > OB_WIFI_PASS_MAX)) {
        return -1;
    }
    if (host && strlen(host) > OB_WIFI_HOST_MAX) {
        return -1;
    }

    char next_pass[OB_WIFI_PASS_MAX + 1];
    char next_host[OB_WIFI_HOST_MAX + 1];
    uint16_t next_port;
    bool tcp_active;

    lock_mux();
    if (update_password) {
        snprintf(next_pass, sizeof(next_pass), "%s", password);
    } else {
        snprintf(next_pass, sizeof(next_pass), "%s", s_pass);
    }
    if (host && host[0] != '\0') {
        snprintf(next_host, sizeof(next_host), "%s", host);
    } else {
        snprintf(next_host, sizeof(next_host), "%s", s_host);
    }
    next_port = update_port ? port : s_port;
    if (next_port == 0) {
        next_port = OB_WIFI_DEFAULT_PORT;
    }
    if (next_host[0] == '\0') {
        unlock_mux();
        return -1;
    }

    if (save_nvs_config(ssid, next_pass, next_host, next_port) != ESP_OK) {
        unlock_mux();
        return -1;
    }

    snprintf(s_ssid, sizeof(s_ssid), "%s", ssid);
    snprintf(s_pass, sizeof(s_pass), "%s", next_pass);
    snprintf(s_host, sizeof(s_host), "%s", next_host);
    s_port = next_port;
    s_backoff_ms = 2000;
    s_tcp_fail_streak = 0;
    s_using_candidate = false;
    s_candidate_count = 0;
    s_candidate_idx = 0;
    s_pending_host[0] = '\0';
    s_pending_port = 0;
    s_last_disc_us = 0;
    tcp_active = (s_sock >= 0);
    if (tcp_active) {
        /* Delay disconnect briefly so caller can send the JSON-RPC response first */
        s_apply_pending = true;
        s_apply_at_us = esp_timer_get_time() + 400000LL;
    } else {
        s_apply_pending = false;
    }
    unlock_mux();

    if (!tcp_active) {
        apply_sta_config_and_connect();
    }
    return 0;
}

static const char *disc_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static const char *disc_skip_string(const char *p) {
    if (*p != '"') {
        return NULL;
    }
    p++;
    while (*p != '\0') {
        if (*p == '\\') {
            p++;
            if (*p == '\0') {
                return NULL;
            }
            p++;
            continue;
        }
        if (*p == '"') {
            return p + 1;
        }
        p++;
    }
    return NULL;
}

static const char *disc_skip_value(const char *p) {
    p = disc_skip_ws(p);
    if (*p == '"') {
        return disc_skip_string(p);
    }
    if (*p == '{' || *p == '[') {
        int depth = 1;
        p++;
        while (*p != '\0' && depth > 0) {
            if (*p == '"') {
                p = disc_skip_string(p);
                if (!p) {
                    return NULL;
                }
                continue;
            }
            if (*p == '{' || *p == '[') {
                depth++;
            } else if (*p == '}' || *p == ']') {
                depth--;
            }
            p++;
        }
        return (depth == 0) ? p : NULL;
    }
    if (*p == '\0' || *p == ',' || *p == '}') {
        return NULL;
    }
    while (*p != '\0' && *p != ',' && *p != '}' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

static const char *disc_json_find(const char *json, const char *key) {
    if (!json || !key) {
        return NULL;
    }
    size_t klen = strlen(key);
    const char *p = disc_skip_ws(json);
    if (*p != '{') {
        return NULL;
    }
    p++;
    for (;;) {
        p = disc_skip_ws(p);
        if (*p == '}' || *p == '\0' || *p != '"') {
            return NULL;
        }
        const char *kstart = p + 1;
        const char *kend = disc_skip_string(p);
        if (!kend) {
            return NULL;
        }
        size_t cur_len = (size_t)((kend - 1) - kstart);
        bool match = (cur_len == klen && memcmp(kstart, key, klen) == 0);

        p = disc_skip_ws(kend);
        if (*p != ':') {
            return NULL;
        }
        p = disc_skip_ws(p + 1);
        if (match) {
            return p;
        }
        p = disc_skip_value(p);
        if (!p) {
            return NULL;
        }
        p = disc_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        return NULL;
    }
}

static bool disc_json_match_str(const char *val, const char *expected) {
    if (!val || !expected || *val != '"') {
        return false;
    }
    const char *end = disc_skip_string(val);
    if (!end) {
        return false;
    }
    size_t elen = strlen(expected);
    size_t vlen = (size_t)((end - 1) - (val + 1));
    return (vlen == elen && memcmp(val + 1, expected, elen) == 0);
}

static bool disc_json_parse_port(const char *val, uint16_t *out_port) {
    if (!val || !out_port || *val < '0' || *val > '9') {
        return false;
    }
    uint32_t acc = 0;
    const char *p = val;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10u + (uint32_t)(*p - '0');
        if (acc > 65535u) {
            return false;
        }
        p++;
    }
    if (acc == 0u) {
        return false;
    }
    if (*p != '\0' && *p != ',' && *p != '}' &&
        *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        return false;
    }
    *out_port = (uint16_t)acc;
    return true;
}

int wifi_link_discover_candidates(int timeout_ms) {
    char cur_host[OB_WIFI_HOST_MAX + 1];
    uint16_t cur_port = 0;
    bool has_ip = false;

    lock_mux();
    has_ip = s_has_ip;
    snprintf(cur_host, sizeof(cur_host), "%s", s_host);
    cur_port = s_port;
    unlock_mux();

    if (!has_ip) {
        return -1;
    }
    if (timeout_ms <= 0) {
        timeout_ms = 800;
    } else if (timeout_ms > 1500) {
        timeout_ms = 1500;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        return -1;
    }
    int bcast = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast)) < 0) {
        close(fd);
        return -1;
    }

    char nonce[9];
    snprintf(nonce, sizeof(nonce), "%08" PRIx32, esp_random());

    char req[64];
    int req_len = snprintf(req, sizeof(req), "{\"t\":\"ob_disc\",\"v\":1,\"n\":\"%s\"}", nonce);
    if (req_len <= 0 || req_len >= (int)sizeof(req)) {
        close(fd);
        return -1;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(OB_DISC_PORT);
    dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);

    if (sendto(fd, req, (size_t)req_len, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        ESP_LOGW(TAG, "UDP discovery sendto failed: errno=%d", errno);
        close(fd);
        return -1;
    }

    ob_disc_candidate_t found[OB_DISC_MAX_CANDIDATES];
    int found_count = 0;
    int64_t deadline_us = esp_timer_get_time() + (int64_t)timeout_ms * 1000LL;

    while (found_count < OB_DISC_MAX_CANDIDATES) {
        int64_t rem_us = deadline_us - esp_timer_get_time();
        if (rem_us <= 0) {
            break;
        }
        int rem_ms = (int)((rem_us + 999LL) / 1000LL);
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {
            .tv_sec = rem_ms / 1000,
            .tv_usec = (rem_ms % 1000) * 1000,
        };
        int sr = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (sr == 0) {
            break;
        }

        char rx[OB_DISC_MAX_PACKET + 2];
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        memset(&from, 0, sizeof(from));
        ssize_t n = recvfrom(fd, rx, OB_DISC_MAX_PACKET + 1, 0,
                             (struct sockaddr *)&from, &from_len);
        if (n <= 0 || n > OB_DISC_MAX_PACKET) {
            continue;
        }
        if (from.sin_family != AF_INET || from.sin_addr.s_addr == 0 ||
            from.sin_addr.s_addr == htonl(INADDR_BROADCAST)) {
            continue;
        }
        if (memchr(rx, '\0', (size_t)n) != NULL) {
            continue;
        }
        rx[n] = '\0';

        const char *t_val = disc_json_find(rx, "t");
        const char *n_val = disc_json_find(rx, "n");
        const char *p_val = disc_json_find(rx, "port");
        uint16_t cand_port = 0;
        if (!disc_json_match_str(t_val, "ob_here") ||
            !disc_json_match_str(n_val, nonce) ||
            !disc_json_parse_port(p_val, &cand_port)) {
            continue;
        }

        const char *ip_s = inet_ntoa(from.sin_addr);
        if (!ip_s || ip_s[0] == '\0') {
            continue;
        }
        char src_ip[16];
        snprintf(src_ip, sizeof(src_ip), "%s", ip_s);

        if (strcmp(src_ip, cur_host) == 0 && cand_port == cur_port) {
            continue;
        }

        bool dup = false;
        for (int i = 0; i < found_count; i++) {
            if (found[i].port == cand_port && strcmp(found[i].host, src_ip) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            continue;
        }

        snprintf(found[found_count].host, sizeof(found[found_count].host), "%s", src_ip);
        found[found_count].port = cand_port;
        found_count++;
        ESP_LOGI(TAG, "UDP discovery candidate[%d]: %s:%u",
                 found_count - 1, src_ip, (unsigned)cand_port);
    }

    close(fd);

    lock_mux();
    s_last_disc_us = esp_timer_get_time();
    s_candidate_count = found_count;
    s_candidate_idx = 0;
    s_using_candidate = false;
    if (found_count > 0) {
        memcpy(s_candidates, found, (size_t)found_count * sizeof(ob_disc_candidate_t));
        snprintf(s_pending_host, sizeof(s_pending_host), "%s", found[0].host);
        s_pending_port = found[0].port;
    } else {
        s_pending_host[0] = '\0';
        s_pending_port = 0;
    }
    unlock_mux();
    return found_count;
}

void wifi_link_confirm_active_host(void) {
    bool should_save = false;
    char ssid[OB_WIFI_SSID_MAX + 1];
    char pass[OB_WIFI_PASS_MAX + 1];
    char host[OB_WIFI_HOST_MAX + 1];
    uint16_t port = 0;

    ssid[0] = '\0';
    pass[0] = '\0';
    host[0] = '\0';

    lock_mux();
    s_tcp_fail_streak = 0;
    if (s_using_candidate && s_pending_host[0] != '\0' && s_pending_port > 0) {
        snprintf(s_host, sizeof(s_host), "%s", s_pending_host);
        s_port = s_pending_port;
        if (s_ssid[0] != '\0') {
            snprintf(ssid, sizeof(ssid), "%s", s_ssid);
            snprintf(pass, sizeof(pass), "%s", s_pass);
            snprintf(host, sizeof(host), "%s", s_host);
            port = s_port;
            should_save = true;
        }
    }
    s_using_candidate = false;
    s_candidate_count = 0;
    s_candidate_idx = 0;
    s_pending_host[0] = '\0';
    s_pending_port = 0;
    unlock_mux();

    if (should_save) {
        esp_err_t err = save_nvs_config(ssid, pass, host, port);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "failed to persist discovered host %s:%u: %s",
                     host, (unsigned)port, esp_err_to_name(err));
        } else {
            ESP_LOGI(TAG, "confirmed & persisted discovered host %s:%u",
                     host, (unsigned)port);
        }
    }
}

void wifi_link_report_tcp_failure(void) {
    bool trigger_disc = false;
    int log_mode = 0;
    int log_idx = 0;
    char log_host[OB_WIFI_HOST_MAX + 1];
    uint16_t log_port = 0;
    int64_t now = esp_timer_get_time();

    log_host[0] = '\0';

    lock_mux();
    if (s_using_candidate) {
        s_using_candidate = false;
        s_candidate_idx++;
        if (s_candidate_idx < s_candidate_count) {
            snprintf(s_pending_host, sizeof(s_pending_host), "%s",
                     s_candidates[s_candidate_idx].host);
            s_pending_port = s_candidates[s_candidate_idx].port;
            log_mode = 1;
            log_idx = s_candidate_idx;
            snprintf(log_host, sizeof(log_host), "%s", s_pending_host);
            log_port = s_pending_port;
        } else {
            s_candidate_count = 0;
            s_candidate_idx = 0;
            s_pending_host[0] = '\0';
            s_pending_port = 0;
            log_mode = 2;
            snprintf(log_host, sizeof(log_host), "%s", s_host);
            log_port = s_port;
        }
    } else {
        if (s_tcp_fail_streak < OB_DISC_FAIL_THRESHOLD) {
            s_tcp_fail_streak++;
        }
        if (s_has_ip &&
            s_tcp_fail_streak >= OB_DISC_FAIL_THRESHOLD &&
            (s_last_disc_us == 0 || (now - s_last_disc_us) >= OB_DISC_COOLDOWN_US)) {
            s_last_disc_us = now;
            trigger_disc = true;
        }
    }
    unlock_mux();

    if (log_mode == 1) {
        ESP_LOGW(TAG, "candidate rejected, advancing to candidate[%d]: %s:%u",
                 log_idx, log_host, (unsigned)log_port);
    } else if (log_mode == 2) {
        ESP_LOGW(TAG, "discovery candidates exhausted, falling back to %s:%u",
                 log_host, (unsigned)log_port);
    }

    if (trigger_disc) {
        ESP_LOGI(TAG, "TCP failed %d times, probing LAN UDP %u",
                 OB_DISC_FAIL_THRESHOLD, (unsigned)OB_DISC_PORT);
        (void)wifi_link_discover_candidates(800);
    }
}

int wifi_link_connect_tcp(int timeout_ms) {
    wifi_link_disconnect_tcp();

    char host[OB_WIFI_HOST_MAX + 1];
    uint16_t port = 0;
    lock_mux();
    if (!s_has_ip) {
        unlock_mux();
        return -1;
    }
    if (s_candidate_idx < s_candidate_count &&
        s_pending_host[0] != '\0' && s_pending_port > 0) {
        snprintf(host, sizeof(host), "%s", s_pending_host);
        port = s_pending_port;
        s_using_candidate = true;
    } else if (s_host[0] != '\0' && s_port > 0) {
        snprintf(host, sizeof(host), "%s", s_host);
        port = s_port;
        s_using_candidate = false;
    } else {
        unlock_mux();
        return -1;
    }
    unlock_mux();

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int fd = -1;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        goto fail;
    }

    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        goto fail;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
    int idle = 10;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
    int intvl = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
    int cnt = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif

    int rc = connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    res = NULL;
    if (rc < 0 && errno != EINPROGRESS) {
        goto fail;
    }

    if (rc < 0) {
        if (timeout_ms <= 0) {
            timeout_ms = 2500;
        }
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv = {
            .tv_sec = timeout_ms / 1000,
            .tv_usec = (timeout_ms % 1000) * 1000,
        };
        int sr = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (sr <= 0) {
            goto fail;
        }
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0 || so_err != 0) {
            goto fail;
        }
    }

    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }

    lock_mux();
    s_sock = fd;
    unlock_mux();
    return 0;

fail:
    if (res) {
        freeaddrinfo(res);
    }
    if (fd >= 0) {
        close(fd);
    }
    wifi_link_report_tcp_failure();
    return -1;
}

void wifi_link_disconnect_tcp(void) {
    int fd = -1;
    lock_mux();
    fd = s_sock;
    s_sock = -1;
    unlock_mux();
    if (fd >= 0) {
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
}

bool wifi_link_tcp_connected(void) {
    bool ok = false;
    lock_mux();
    ok = (s_sock >= 0 && s_has_ip);
    unlock_mux();
    return ok;
}

int wifi_link_read(void *ctx, unsigned char *buf, int len, int timeout_ms) {
    (void)ctx;
    if (!buf || len <= 0) {
        return -1;
    }
    if (timeout_ms < 0) {
        timeout_ms = 0;
    }

    int elapsed = 0;
    for (;;) {
        wifi_link_tick();

        int fd = -1;
        bool ready = false;
        lock_mux();
        fd = s_sock;
        ready = s_has_ip;
        unlock_mux();

        if (fd < 0 || !ready) {
            return -1;
        }

        int slice_ms = timeout_ms - elapsed;
        if (slice_ms < 0) {
            slice_ms = 0;
        } else if (slice_ms > 250) {
            slice_ms = 250;
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {
            .tv_sec = slice_ms / 1000,
            .tv_usec = (slice_ms % 1000) * 1000,
        };

        int sr = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (sr > 0) {
            int n = recv(fd, buf, (size_t)len, 0);
            if (n > 0) {
                return n;
            }
            if (n == 0) {
                return -1;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                if (timeout_ms == 0 || elapsed >= timeout_ms) {
                    return 0;
                }
                continue;
            }
            return -1;
        }
        if (sr < 0) {
            if (errno == EINTR) {
                if (timeout_ms == 0 || elapsed >= timeout_ms) {
                    return 0;
                }
                continue;
            }
            return -1;
        }

        elapsed += slice_ms;
        if (elapsed >= timeout_ms) {
            return 0;
        }
    }
}

int wifi_link_write(void *ctx, const unsigned char *buf, int len) {
    (void)ctx;
    int fd = -1;
    lock_mux();
    fd = s_sock;
    unlock_mux();
    if (fd < 0 || len < 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    int sent = 0;
    while (sent < len) {
        int n = send(fd, buf + sent, (size_t)(len - sent), 0);
        if (n > 0) {
            sent += n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
            if (select(fd + 1, NULL, &wfds, NULL, &tv) <= 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return sent;
}
