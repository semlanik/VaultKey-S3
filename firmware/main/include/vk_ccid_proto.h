#pragma once

/*
 * USB CCID 1.1 bulk message layer (one slot, one always-present virtual card).
 * Pure C with no ESP-IDF/TinyUSB dependencies so it can be unit-tested on the host
 * (see firmware/test_host).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VK_CCID_PKT_SIZE        64u
#define VK_CCID_HDR_LEN         10u
#define VK_CCID_MAX_MSG         3072u   /* dwMaxCCIDMessageLength, header included */
#define VK_CCID_MAX_APDU        (VK_CCID_MAX_MSG - VK_CCID_HDR_LEN)

/* Executes one command APDU. Returns response length including SW1 SW2 (2..rsp_cap). */
typedef size_t (*vk_ccid_apdu_cb_t)(const uint8_t *apdu, size_t len, uint8_t *rsp, size_t rsp_cap);
/* Card reset/power-off: drop applet selection and all verified-PIN state. */
typedef void (*vk_ccid_card_reset_cb_t)(void);

typedef struct {
    vk_ccid_apdu_cb_t apdu_cb;
    vk_ccid_card_reset_cb_t reset_cb;
    bool powered;
    size_t rx_len;      /* Bytes stored in rx (never above VK_CCID_MAX_MSG) */
    size_t rx_total;    /* Bytes received for this message, including discarded ones */
    uint8_t rx[VK_CCID_MAX_MSG];
    uint8_t tx[VK_CCID_MAX_MSG];
} vk_ccid_proto_t;

void vk_ccid_proto_init(vk_ccid_proto_t *p, vk_ccid_apdu_cb_t apdu_cb, vk_ccid_card_reset_cb_t reset_cb);
/* USB (re)configuration: unpower the card and drop any partial message. */
void vk_ccid_proto_bus_reset(vk_ccid_proto_t *p);
/* Feeds one bulk OUT packet. Returns true when a message is ready for vk_ccid_proto_process(). */
bool vk_ccid_proto_feed(vk_ccid_proto_t *p, const uint8_t *pkt, size_t len);
/* Handles the pending message; returns the length of the reply in p->tx (0 = nothing to send). */
size_t vk_ccid_proto_process(vk_ccid_proto_t *p);

#ifdef __cplusplus
}
#endif
