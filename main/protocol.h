#ifndef PROTOCOL_H
#define PROTOCOL_H

#include "esp_err.h"
#include "puf.h"

#define MSG_ENROLL_REQUEST     0x01
#define MSG_ENROLL_CHALLENGE   0x02
#define MSG_ENROLL_RESPONSE    0x03
#define MSG_ENROLL_DONE        0x04
#define MSG_AUTH_HELLO         0x10
#define MSG_AUTH_CHALLENGE     0x11
#define MSG_AUTH_TOKEN         0x12
#define MSG_AUTH_RESULT        0x13
#define MSG_ERROR              0xFF

#define DEVICE_ID_SIZE         16

/**
 * Run the enrollment protocol.
 * Sends device_id, receives challenges, computes and sends PUF responses.
 */
esp_err_t protocol_enroll(const puf_fingerprint_t *fp,
                          const uint8_t device_id[DEVICE_ID_SIZE]);

/**
 * Run the authentication protocol.
 * Challenge-response with mutual authentication via server_ack.
 */
esp_err_t protocol_authenticate(const puf_fingerprint_t *fp,
                                const uint8_t device_id[DEVICE_ID_SIZE]);

#endif
