#include "transport.h"
#include "sdkconfig.h"
#include "esp_log.h"
#include <string.h>

static const char *TAG = "TRANSPORT";

static uint8_t compute_checksum(uint8_t type, uint16_t len, const uint8_t *payload)
{
    uint8_t chk = type;
    chk ^= (uint8_t)(len & 0xFF);
    chk ^= (uint8_t)(len >> 8);
    for (uint16_t i = 0; i < len; i++) {
        chk ^= payload[i];
    }
    return chk;
}

/* Forward declarations for transport-specific functions */
static esp_err_t raw_send(const uint8_t *data, size_t len);
static int raw_recv_byte(uint32_t timeout_ms);
static int raw_recv(uint8_t *buf, size_t len, uint32_t timeout_ms);

/* ================================================================
 * Wi-Fi TCP transport
 * ================================================================ */
#if defined(CONFIG_PUF_AUTH_TRANSPORT_WIFI)

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include "wifi_connect.h"

static int s_sock = -1;

esp_err_t transport_init(void)
{
    esp_err_t ret = wifi_connect_sta();
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi connection failed");
        return ret;
    }

    struct sockaddr_in dest_addr;
    inet_pton(AF_INET, CONFIG_PUF_SERVER_IP, &dest_addr.sin_addr);
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(CONFIG_PUF_SERVER_PORT);

    s_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (s_sock < 0) {
        ESP_LOGE(TAG, "Socket creation failed: errno %d", errno);
        return ESP_FAIL;
    }

    int err = connect(s_sock, (struct sockaddr *)&dest_addr, sizeof(dest_addr));
    if (err != 0) {
        ESP_LOGE(TAG, "TCP connect to %s:%d failed: errno %d",
                 CONFIG_PUF_SERVER_IP, CONFIG_PUF_SERVER_PORT, errno);
        close(s_sock);
        s_sock = -1;
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Connected to server %s:%d",
             CONFIG_PUF_SERVER_IP, CONFIG_PUF_SERVER_PORT);
    return ESP_OK;
}

static esp_err_t raw_send(const uint8_t *data, size_t len)
{
    int sent = send(s_sock, data, len, 0);
    return (sent == (int)len) ? ESP_OK : ESP_FAIL;
}

static int raw_recv_byte(uint32_t timeout_ms)
{
    struct timeval tv = {
        .tv_sec  = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000
    };
    setsockopt(s_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t byte;
    int r = recv(s_sock, &byte, 1, 0);
    if (r == 1) return (int)byte;
    return -1;
}

static int raw_recv(uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    struct timeval tv = {
        .tv_sec  = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000
    };
    setsockopt(s_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t total = 0;
    while (total < len) {
        int r = recv(s_sock, buf + total, len - total, 0);
        if (r <= 0) return -1;
        total += r;
    }
    return (int)total;
}

void transport_deinit(void)
{
    if (s_sock >= 0) {
        shutdown(s_sock, SHUT_RDWR);
        close(s_sock);
        s_sock = -1;
    }
}

/* ================================================================
 * UART transport
 * ================================================================ */
#elif defined(CONFIG_PUF_AUTH_TRANSPORT_UART)

#include "driver/uart.h"
#include "driver/gpio.h"

#define UART_BUF_SIZE   1024

esp_err_t transport_init(void)
{
    uart_config_t uart_config = {
        .baud_rate  = CONFIG_PUF_UART_BAUD_RATE,
        .data_bits  = UART_DATA_8_BITS,
        .parity     = UART_PARITY_DISABLE,
        .stop_bits  = UART_STOP_BITS_1,
        .flow_ctrl  = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    ESP_ERROR_CHECK(uart_driver_install(CONFIG_PUF_UART_PORT_NUM,
                                        UART_BUF_SIZE * 2, UART_BUF_SIZE * 2,
                                        0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(CONFIG_PUF_UART_PORT_NUM, &uart_config));
    ESP_ERROR_CHECK(uart_set_pin(CONFIG_PUF_UART_PORT_NUM,
                                  CONFIG_PUF_UART_TX_PIN,
                                  CONFIG_PUF_UART_RX_PIN,
                                  UART_PIN_NO_CHANGE,
                                  UART_PIN_NO_CHANGE));

    ESP_LOGI(TAG, "UART%d initialized at %d baud (TX:%d RX:%d)",
             CONFIG_PUF_UART_PORT_NUM, CONFIG_PUF_UART_BAUD_RATE,
             CONFIG_PUF_UART_TX_PIN, CONFIG_PUF_UART_RX_PIN);
    return ESP_OK;
}

static esp_err_t raw_send(const uint8_t *data, size_t len)
{
    int written = uart_write_bytes(CONFIG_PUF_UART_PORT_NUM, data, len);
    return (written == (int)len) ? ESP_OK : ESP_FAIL;
}

static int raw_recv_byte(uint32_t timeout_ms)
{
    uint8_t byte;
    int r = uart_read_bytes(CONFIG_PUF_UART_PORT_NUM, &byte, 1,
                            pdMS_TO_TICKS(timeout_ms));
    if (r == 1) return (int)byte;
    return -1;
}

static int raw_recv(uint8_t *buf, size_t len, uint32_t timeout_ms)
{
    return uart_read_bytes(CONFIG_PUF_UART_PORT_NUM, buf, len,
                           pdMS_TO_TICKS(timeout_ms));
}

void transport_deinit(void)
{
    uart_driver_delete(CONFIG_PUF_UART_PORT_NUM);
}

#endif /* transport selection */

/* ================================================================
 * Common frame send/receive (transport-agnostic)
 * ================================================================ */

esp_err_t transport_send_frame(const transport_frame_t *frame)
{
    uint8_t header[4];
    header[0] = FRAME_SOF;
    header[1] = frame->type;
    header[2] = (uint8_t)(frame->length & 0xFF);
    header[3] = (uint8_t)(frame->length >> 8);

    uint8_t chk = compute_checksum(frame->type, frame->length, frame->payload);

    esp_err_t ret = raw_send(header, 4);
    if (ret != ESP_OK) return ret;

    if (frame->length > 0) {
        ret = raw_send(frame->payload, frame->length);
        if (ret != ESP_OK) return ret;
    }

    return raw_send(&chk, 1);
}

esp_err_t transport_recv_frame(transport_frame_t *frame, uint32_t timeout_ms)
{
    int byte;

    // Scan for SOF
    do {
        byte = raw_recv_byte(timeout_ms);
        if (byte < 0) return ESP_ERR_TIMEOUT;
    } while (byte != FRAME_SOF);

    // Read TYPE + LEN (3 bytes)
    uint8_t hdr[3];
    if (raw_recv(hdr, 3, timeout_ms) != 3) return ESP_ERR_TIMEOUT;

    frame->type   = hdr[0];
    frame->length = (uint16_t)hdr[1] | ((uint16_t)hdr[2] << 8);

    if (frame->length > FRAME_MAX_PAYLOAD) {
        ESP_LOGE(TAG, "Frame too large: %u bytes", frame->length);
        return ESP_ERR_INVALID_SIZE;
    }

    // Read PAYLOAD
    if (frame->length > 0) {
        if (raw_recv(frame->payload, frame->length, timeout_ms) != (int)frame->length) {
            return ESP_ERR_TIMEOUT;
        }
    }

    // Read and verify CHECKSUM
    uint8_t recv_chk;
    if (raw_recv(&recv_chk, 1, timeout_ms) != 1) return ESP_ERR_TIMEOUT;

    uint8_t calc_chk = compute_checksum(frame->type, frame->length, frame->payload);
    if (recv_chk != calc_chk) {
        ESP_LOGE(TAG, "Checksum mismatch: got 0x%02x, expected 0x%02x",
                 recv_chk, calc_chk);
        return ESP_ERR_INVALID_CRC;
    }

    ESP_LOGD(TAG, "Received frame: type=0x%02x len=%u", frame->type, frame->length);
    return ESP_OK;
}
