#pragma once

/*
 * USB CCID 1.1 bulk message layer (one slot, one virtual card).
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
    bool present;
    bool powered;
    size_t rx_len;      /* Bytes stored in rx (never above VK_CCID_MAX_MSG) */
    size_t rx_total;    /* Bytes received for this message, including discarded ones */
    uint8_t rx[VK_CCID_MAX_MSG];
    uint8_t tx[VK_CCID_MAX_MSG];
} vk_ccid_proto_t;

void vk_ccid_proto_init(vk_ccid_proto_t *p, vk_ccid_apdu_cb_t apdu_cb, vk_ccid_card_reset_cb_t reset_cb);
/* USB (re)configuration: unpower the card and drop any partial message. */
void vk_ccid_proto_bus_reset(vk_ccid_proto_t *p);
/* Puts the card in the slot or takes it out. A card that leaves loses power. Present after init. */
void vk_ccid_proto_set_present(vk_ccid_proto_t *p, bool present);
/* Replaces the finished reply in p->tx: the card left while the command ran. Wipes its data; returns VK_CCID_HDR_LEN. */
size_t vk_ccid_proto_fail_absent(vk_ccid_proto_t *p);
/* Feeds one bulk OUT packet. Returns true when a message is ready for vk_ccid_proto_process(). */
bool vk_ccid_proto_feed(vk_ccid_proto_t *p, const uint8_t *pkt, size_t len);
/* Handles the pending message; returns the length of the reply in p->tx (0 = nothing to send). */
size_t vk_ccid_proto_process(vk_ccid_proto_t *p);

/* Time extension request: RDR_to_PC_DataBlock without data, bStatus 0x80, bError 0x01. Returns VK_CCID_HDR_LEN. */
size_t vk_ccid_proto_build_wtx(uint8_t out[VK_CCID_HDR_LEN], uint8_t slot, uint8_t seq);

/*
 * Decides what goes to the bulk IN endpoint next, so a time extension never collides with the reply.
 * The caller serializes calls and performs the returned action. Start each command with processing = true, all else false.
 */
typedef struct {
    bool processing;        /* An XfrBlock is being worked on */
    bool wtx_in_flight;
    bool reply_pending;     /* The reply waits for the WTX to finish */
    bool reply_in_flight;
    bool zlp_pending;       /* Set by the caller before CCID_IN_EV_REPLY when the reply is a multiple of 64 bytes */
} vk_ccid_in_t;

typedef enum {
    CCID_IN_EV_TICK,        /* 1 s timer */
    CCID_IN_EV_REPLY,       /* The reply is ready in the buffer */
    CCID_IN_EV_COMPLETE,    /* An IN transfer finished */
    CCID_IN_EV_WTX_FAILED,  /* Submitting the WTX failed: no completion will follow */
    CCID_IN_EV_RESET,       /* Bus reset: everything in flight is gone */
} vk_ccid_in_event_t;

typedef enum {
    CCID_IN_NONE,
    CCID_IN_SEND_WTX,
    CCID_IN_SEND_REPLY,
    CCID_IN_SEND_ZLP,
    CCID_IN_DONE,           /* Reply fully sent: wipe the buffers and arm bulk OUT */
} vk_ccid_in_action_t;

vk_ccid_in_action_t vk_ccid_in_next(vk_ccid_in_t *st, vk_ccid_in_event_t ev);

#ifdef __cplusplus
}
#endif
