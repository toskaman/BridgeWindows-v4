#ifndef WM_PROBE_H
#define WM_PROBE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int wm_probe_handle_rpc(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap);

int wm_passthrough_handle_rpc(void *ctx, const char *method, const char *req_json,
                              char *result_json, size_t cap);
int wm_passthrough_pending(void);
void wm_passthrough_run(int baud);

#ifdef __cplusplus
}
#endif

#endif /* WM_PROBE_H */
