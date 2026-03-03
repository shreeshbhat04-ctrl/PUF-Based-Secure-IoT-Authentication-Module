#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "esp_err.h"

#define SHA256_HASH_SIZE    32
#define NONCE_SIZE          16
#define CHALLENGE_SIZE      32
#define RESPONSE_SIZE       32
#define AUTH_TOKEN_SIZE     32

void crypto_xor(const uint8_t *a, const uint8_t *b, uint8_t *out, size_t len);

esp_err_t crypto_sha256(const uint8_t *data, size_t data_len,
                        uint8_t hash[SHA256_HASH_SIZE]);

esp_err_t crypto_compute_response(const uint8_t fingerprint[32],
                                  const uint8_t challenge[32],
                                  uint8_t response[32]);

esp_err_t crypto_compute_auth_token(const uint8_t response[32],
                                    const uint8_t server_nonce[NONCE_SIZE],
                                    const uint8_t device_nonce[NONCE_SIZE],
                                    uint8_t auth_token[AUTH_TOKEN_SIZE]);

esp_err_t crypto_compute_server_ack(const uint8_t auth_token[AUTH_TOKEN_SIZE],
                                    uint8_t server_ack[SHA256_HASH_SIZE]);

void crypto_generate_nonce(uint8_t *buf, size_t len);

bool crypto_secure_compare(const uint8_t *a, const uint8_t *b, size_t len);

#endif
