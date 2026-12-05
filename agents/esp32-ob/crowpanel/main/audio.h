#pragma once

#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

esp_err_t board_stc_cmd(uint8_t cmd);

int audio_handle_rpc(void *ctx, const char *method, const char *req_json,
                     char *result_json, size_t cap);
