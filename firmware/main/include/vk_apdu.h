#pragma once

/*
 * ISO 7816-4 APDU layer: parsing, command chaining and GET RESPONSE.
 * Pure C with no ESP-IDF dependencies (host tests: firmware/test_host/test_apdu_*.c).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VK_APDU_CHAIN_MAX   3072u   /* Reassembled command data */
#define VK_APDU_RSP_MAX     3072u   /* Response data without SW */

typedef struct {
    uint8_t cla, ins, p1, p2;
    const uint8_t *data;    /* NULL when lc == 0 */
    size_t lc;
    size_t le;              /* 0 = absent; an encoded zero is 256 (short) or 65536 (extended) */
    bool extended;
} vk_apdu_t;

/* Cases 1..4, short and extended. False when the length does not match exactly. */
bool vk_apdu_parse(const uint8_t *raw, size_t len, vk_apdu_t *out);

/* Returns the status word. rsp receives data only; cap is VK_APDU_RSP_MAX. */
typedef uint16_t (*vk_apdu_handler_t)(const vk_apdu_t *cmd, uint8_t *rsp, size_t cap, size_t *rsp_len);

typedef struct {
    vk_apdu_handler_t handler;
    bool chaining;
    uint8_t chain_ins, chain_p1, chain_p2;
    size_t chain_len;
    size_t rsp_len, rsp_off;    /* Pending response: rsp[rsp_off .. rsp_len) */
    uint16_t rsp_sw;            /* SW sent with the last part */
    uint8_t chain[VK_APDU_CHAIN_MAX];
    uint8_t rsp[VK_APDU_RSP_MAX];
} vk_apdu_layer_t;

void vk_apdu_layer_init(vk_apdu_layer_t *l, vk_apdu_handler_t h);
/* Drops a partial chain and a pending response and zeroizes both buffers. Keeps the handler. */
void vk_apdu_layer_reset(vk_apdu_layer_t *l);
/* Processes one raw command APDU. Returns the response length including SW1 SW2 (2..cap). */
size_t vk_apdu_layer_process(vk_apdu_layer_t *l, const uint8_t *raw, size_t len, uint8_t *out, size_t cap);

#ifdef __cplusplus
}
#endif
