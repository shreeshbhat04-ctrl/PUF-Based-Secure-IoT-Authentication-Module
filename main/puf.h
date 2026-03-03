#ifndef PUF_H
#define PUF_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#define PUF_SRAM_REGION_SIZE    1024
#define PUF_FINGERPRINT_SIZE    32

typedef struct {
    uint8_t fingerprint[PUF_FINGERPRINT_SIZE];
    bool    valid;
} puf_fingerprint_t;

/**
 * Capture PUF fingerprint from SRAM .noinit region.
 * MUST be called as the very first thing in app_main(),
 * before any heap allocations or Wi-Fi init.
 */
esp_err_t puf_capture_fingerprint(puf_fingerprint_t *out);

/**
 * Get the previously captured fingerprint.
 */
esp_err_t puf_get_fingerprint(puf_fingerprint_t *out);

/**
 * Print the fingerprint as hex to the log.
 */
void puf_print_fingerprint(const puf_fingerprint_t *fp);

#endif
