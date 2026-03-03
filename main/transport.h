#ifndef TRANSPORT_H
#define TRANSPORT_H

#include <stdint.h>
#include <stddef.h>
#include "esp_err.h"

#define FRAME_SOF           0xAA
#define FRAME_MAX_PAYLOAD   512

typedef struct {
    uint8_t  type;
    uint16_t length;
    uint8_t  payload[FRAME_MAX_PAYLOAD];
} transport_frame_t;

esp_err_t transport_init(void);
esp_err_t transport_send_frame(const transport_frame_t *frame);
esp_err_t transport_recv_frame(transport_frame_t *frame, uint32_t timeout_ms);
void transport_deinit(void);

#endif
