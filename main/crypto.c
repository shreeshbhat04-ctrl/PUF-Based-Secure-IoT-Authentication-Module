#include "crypto.h"
#include <string.h>
#include "mbedtls/sha256.h"
#include "esp_random.h"
#include "esp_log.h"

static const char *TAG = "CRYPTO";

void crypto_xor(const uint8_t *a, const uint8_t *b, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = a[i] ^ b[i];
    }
}

esp_err_t crypto_sha256(const uint8_t *data, size_t data_len,
                        uint8_t hash[SHA256_HASH_SIZE])
{
    int ret = mbedtls_sha256(data, data_len, hash, 0);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_sha256 failed: -0x%04x", -ret);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t crypto_compute_response(const uint8_t fingerprint[32],
                                  const uint8_t challenge[32],
                                  uint8_t response[32])
{
    uint8_t xored[32];
    crypto_xor(fingerprint, challenge, xored, 32);
    return crypto_sha256(xored, 32, response);
}

esp_err_t crypto_compute_auth_token(const uint8_t response[32],
                                    const uint8_t server_nonce[NONCE_SIZE],
                                    const uint8_t device_nonce[NONCE_SIZE],
                                    uint8_t auth_token[AUTH_TOKEN_SIZE])
{
    // SHA-256(response || server_nonce || device_nonce) = 64 bytes input
    uint8_t concat[32 + NONCE_SIZE + NONCE_SIZE];
    memcpy(concat,      response,     32);
    memcpy(concat + 32, server_nonce, NONCE_SIZE);
    memcpy(concat + 48, device_nonce, NONCE_SIZE);
    return crypto_sha256(concat, sizeof(concat), auth_token);
}

esp_err_t crypto_compute_server_ack(const uint8_t auth_token[AUTH_TOKEN_SIZE],
                                    uint8_t server_ack[SHA256_HASH_SIZE])
{
    // SHA-256(auth_token || "SERVER_ACK")
    const char *ack_str = "SERVER_ACK";
    size_t ack_len = 10;
    uint8_t concat[AUTH_TOKEN_SIZE + 10];
    memcpy(concat, auth_token, AUTH_TOKEN_SIZE);
    memcpy(concat + AUTH_TOKEN_SIZE, ack_str, ack_len);
    return crypto_sha256(concat, AUTH_TOKEN_SIZE + ack_len, server_ack);
}

void crypto_generate_nonce(uint8_t *buf, size_t len)
{
    esp_fill_random(buf, len);
}

bool crypto_secure_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return (result == 0);
}
