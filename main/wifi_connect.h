#ifndef WIFI_CONNECT_H
#define WIFI_CONNECT_H

#include "esp_err.h"

/**
 * Initialize Wi-Fi in STA mode and connect to the configured AP.
 * Blocks until connected or max retries exhausted.
 * NVS must be initialized before calling this function.
 */
esp_err_t wifi_connect_sta(void);

#endif
