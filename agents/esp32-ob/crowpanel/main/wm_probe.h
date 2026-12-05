#ifndef WM_PROBE_H
#define WM_PROBE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int wm_probe_handle_rpc(void *ctx, const char *method, const char *req_json,
                        char *result_json, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* WM_PROBE_H */
