#include "protocol.h"
#include "crypto.h"
#include "transport.h"
#include "sdkconfig.h"
#include "esp_log.h"
#include <string.h>

static const char *TAG = "PROTOCOL";

esp_err_t protocol_enroll(const puf_fingerprint_t *fp,
                          const uint8_t device_id[DEVICE_ID_SIZE])
{
    transport_frame_t tx, rx;

    // Step 1: Send ENROLL_REQUEST with device_id + num_pairs
    tx.type = MSG_ENROLL_REQUEST;
    tx.length = DEVICE_ID_SIZE + 1;
    memcpy(tx.payload, device_id, DEVICE_ID_SIZE);
    tx.payload[DEVICE_ID_SIZE] = (uint8_t)CONFIG_PUF_NUM_CRP_PAIRS;

    esp_err_t ret = transport_send_frame(&tx);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to send enroll request");
        return ret;
    }
    ESP_LOGI(TAG, "Sent enrollment request for %d CRP pairs",
             CONFIG_PUF_NUM_CRP_PAIRS);

    // Step 2: Receive challenges and send responses
    for (int i = 0; i < CONFIG_PUF_NUM_CRP_PAIRS; i++) {
        ret = transport_recv_frame(&rx, 10000);
        if (ret != ESP_OK) {
            ESP_LOGE(TAG, "Timeout waiting for challenge %d", i);
            return ret;
        }

        if (rx.type == MSG_ERROR) {
            ESP_LOGE(TAG, "Server error during enrollment");
            return ESP_FAIL;
        }

        if (rx.type != MSG_ENROLL_CHALLENGE || rx.length != (1 + CHALLENGE_SIZE)) {
            ESP_LOGE(TAG, "Unexpected message: type=0x%02x len=%u",
                     rx.type, rx.length);
            return ESP_FAIL;
        }

        uint8_t pair_index = rx.payload[0];
        const uint8_t *challenge = &rx.payload[1];

        // Compute response = SHA-256(fingerprint XOR challenge)
        uint8_t response[RESPONSE_SIZE];
        ret = crypto_compute_response(fp->fingerprint, challenge, response);
        if (ret != ESP_OK) {
            ESP_LOGE(TAG, "Failed to compute response for pair %d", i);
            return ret;
        }

        // Send response
        tx.type = MSG_ENROLL_RESPONSE;
        tx.length = 1 + RESPONSE_SIZE;
        tx.payload[0] = pair_index;
        memcpy(&tx.payload[1], response, RESPONSE_SIZE);

        ret = transport_send_frame(&tx);
        if (ret != ESP_OK) {
            ESP_LOGE(TAG, "Failed to send response %d", i);
            return ret;
        }

        ESP_LOGI(TAG, "Enrolled CRP pair %d/%d", i + 1, CONFIG_PUF_NUM_CRP_PAIRS);
    }

    // Step 3: Receive ENROLL_DONE
    ret = transport_recv_frame(&rx, 10000);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Timeout waiting for enroll done");
        return ret;
    }

    if (rx.type != MSG_ENROLL_DONE || rx.payload[0] != 0) {
        ESP_LOGE(TAG, "Enrollment failed on server side (status=%d)", rx.payload[0]);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Enrollment complete: %d CRP pairs stored on server",
             rx.payload[1]);
    return ESP_OK;
}

esp_err_t protocol_authenticate(const puf_fingerprint_t *fp,
                                const uint8_t device_id[DEVICE_ID_SIZE])
{
    transport_frame_t tx, rx;

    // Step 1: Send AUTH_HELLO with device_id
    tx.type = MSG_AUTH_HELLO;
    tx.length = DEVICE_ID_SIZE;
    memcpy(tx.payload, device_id, DEVICE_ID_SIZE);

    esp_err_t ret = transport_send_frame(&tx);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to send auth hello");
        return ret;
    }
    ESP_LOGI(TAG, "Sent authentication request");

    // Step 2: Receive AUTH_CHALLENGE (challenge + server_nonce)
    ret = transport_recv_frame(&rx, 10000);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Timeout waiting for auth challenge");
        return ret;
    }

    if (rx.type == MSG_ERROR) {
        ESP_LOGE(TAG, "Server error: no CRP available or unknown device");
        return ESP_FAIL;
    }

    if (rx.type != MSG_AUTH_CHALLENGE ||
        rx.length != (CHALLENGE_SIZE + NONCE_SIZE)) {
        ESP_LOGE(TAG, "Unexpected auth challenge: type=0x%02x len=%u",
                 rx.type, rx.length);
        return ESP_FAIL;
    }

    const uint8_t *challenge    = rx.payload;
    const uint8_t *server_nonce = rx.payload + CHALLENGE_SIZE;

    // Step 3: Compute response = SHA-256(fingerprint XOR challenge)
    uint8_t response[RESPONSE_SIZE];
    ret = crypto_compute_response(fp->fingerprint, challenge, response);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to compute response");
        return ret;
    }

    // Step 4: Generate device nonce
    uint8_t device_nonce[NONCE_SIZE];
    crypto_generate_nonce(device_nonce, NONCE_SIZE);

    // Step 5: Compute auth_token = SHA-256(response || server_nonce || device_nonce)
    uint8_t auth_token[AUTH_TOKEN_SIZE];
    ret = crypto_compute_auth_token(response, server_nonce, device_nonce,
                                    auth_token);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to compute auth token");
        return ret;
    }

    // Step 6: Send AUTH_TOKEN (auth_token + device_nonce)
    tx.type = MSG_AUTH_TOKEN;
    tx.length = AUTH_TOKEN_SIZE + NONCE_SIZE;
    memcpy(tx.payload, auth_token, AUTH_TOKEN_SIZE);
    memcpy(tx.payload + AUTH_TOKEN_SIZE, device_nonce, NONCE_SIZE);

    ret = transport_send_frame(&tx);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to send auth token");
        return ret;
    }

    // Step 7: Receive AUTH_RESULT
    ret = transport_recv_frame(&rx, 10000);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Timeout waiting for auth result");
        return ret;
    }

    if (rx.type != MSG_AUTH_RESULT) {
        ESP_LOGE(TAG, "Unexpected message type: 0x%02x", rx.type);
        return ESP_FAIL;
    }

    uint8_t result = rx.payload[0];
    if (result != 0) {
        ESP_LOGE(TAG, "Server rejected authentication (result=%d)", result);
        return ESP_FAIL;
    }

    // Step 8: Verify server_ack for mutual authentication
    uint8_t expected_ack[SHA256_HASH_SIZE];
    ret = crypto_compute_server_ack(auth_token, expected_ack);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to compute expected server ack");
        return ret;
    }

    const uint8_t *received_ack = &rx.payload[1];
    if (!crypto_secure_compare(expected_ack, received_ack, SHA256_HASH_SIZE)) {
        ESP_LOGE(TAG, "Server ACK verification FAILED -- possible MITM attack");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Mutual authentication SUCCESSFUL");
    return ESP_OK;
}
