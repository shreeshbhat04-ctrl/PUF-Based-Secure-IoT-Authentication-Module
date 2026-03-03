#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include "puf.h"
#include "crypto.h"
#include "transport.h"
#include "protocol.h"

static const char *TAG = "MAIN";

static void parse_device_id(const char *hex_str, uint8_t device_id[DEVICE_ID_SIZE])
{
    for (int i = 0; i < DEVICE_ID_SIZE; i++) {
        unsigned int byte;
        sscanf(&hex_str[i * 2], "%2x", &byte);
        device_id[i] = (uint8_t)byte;
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "======================================");
    ESP_LOGI(TAG, "PUF-Based Secure IoT Authentication");
    ESP_LOGI(TAG, "======================================");

    // *** FIRST: Capture PUF fingerprint before any other initialization ***
    puf_fingerprint_t fingerprint;
    ESP_ERROR_CHECK(puf_capture_fingerprint(&fingerprint));
    puf_print_fingerprint(&fingerprint);

    // Initialize NVS (required for Wi-Fi)
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    // Parse device ID from config hex string
    uint8_t device_id[DEVICE_ID_SIZE];
    parse_device_id(CONFIG_PUF_DEVICE_ID, device_id);

    ESP_LOGI(TAG, "Device ID: %s", CONFIG_PUF_DEVICE_ID);

    // Initialize transport (Wi-Fi TCP or UART)
    ret = transport_init();
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Transport initialization failed");
        return;
    }

    // Run the selected protocol
#if defined(CONFIG_PUF_MODE_ENROLL)
    ESP_LOGI(TAG, "=== ENROLLMENT MODE ===");
    ret = protocol_enroll(&fingerprint, device_id);
    if (ret == ESP_OK) {
        ESP_LOGI(TAG, "*** Enrollment SUCCEEDED ***");
    } else {
        ESP_LOGE(TAG, "*** Enrollment FAILED ***");
    }
#elif defined(CONFIG_PUF_MODE_AUTH)
    ESP_LOGI(TAG, "=== AUTHENTICATION MODE ===");
    ret = protocol_authenticate(&fingerprint, device_id);
    if (ret == ESP_OK) {
        ESP_LOGI(TAG, "*** Authentication SUCCEEDED ***");
    } else {
        ESP_LOGE(TAG, "*** Authentication FAILED ***");
    }
#endif

    transport_deinit();

    ESP_LOGI(TAG, "Done. Entering idle loop.");
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
