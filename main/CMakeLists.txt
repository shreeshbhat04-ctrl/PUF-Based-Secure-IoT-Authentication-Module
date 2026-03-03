idf_component_register(
    SRCS "main.c" "puf.c" "crypto.c" "transport.c" "protocol.c" "wifi_connect.c"
    PRIV_REQUIRES esp_wifi nvs_flash esp_netif mbedtls driver esp_event
    INCLUDE_DIRS "."
)
