#pragma once

/*
 * PIV card application (NIST SP 800-73-5 Part 2). Holds no secrets: everything goes through vk_piv_ops_t.
 * Pure C with no ESP-IDF dependencies (host tests: firmware/test_host/test_piv_*.c).
 */

#include "vk_apdu.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { VK_PIV_SLOT_9A = 0x9A, VK_PIV_SLOT_9C = 0x9C, VK_PIV_SLOT_9D = 0x9D } vk_piv_slot_t;
typedef enum { VK_PIV_ALG_RSA2048 = 0x07, VK_PIV_ALG_P256 = 0x11, VK_PIV_ALG_P384 = 0x14 } vk_piv_alg_t;

typedef enum {
    VK_PIV_OK = 0,
    VK_PIV_BAD_SECRET,      /* Wrong PIN or PUK; one try used */
    VK_PIV_BLOCKED,         /* No tries left; nothing was compared */
    VK_PIV_NOT_FOUND,       /* Empty slot or no certificate */
    VK_PIV_NOT_READY,       /* Not configured, or PIN not verified */
    VK_PIV_DENIED,          /* VEK does not open this store */
    VK_PIV_TOUCH_TIMEOUT,
    VK_PIV_BAD_ARG,
    VK_PIV_BUSY,            /* State changed during a long operation, or a job is running */
    VK_PIV_FAIL,            /* I/O, NVS or crypto failure */
    VK_PIV_NO_SPACE,        /* Too little free storage; nothing was changed */
} vk_piv_res_t;

typedef struct {
    vk_piv_res_t (*verify_pin)(const uint8_t pin8[8], uint8_t *retries);
    vk_piv_res_t (*change_pin)(const uint8_t old8[8], const uint8_t new8[8], uint8_t *retries);
    vk_piv_res_t (*change_puk)(const uint8_t old8[8], const uint8_t new8[8], uint8_t *retries);
    vk_piv_res_t (*unblock_pin)(const uint8_t puk8[8], const uint8_t new8[8], uint8_t *retries);
    uint8_t      (*pin_retries)(void);
    uint8_t      (*puk_retries)(void);
    bool         (*configured)(void);
    uint32_t     (*pin_session)(void);  /* 0 = PIN not verified; otherwise an id that changes on every verification */
    void         (*logout)(void);
    vk_piv_res_t (*slot_alg)(uint8_t slot, uint8_t *alg);   /* NOT_FOUND when empty */
    /* EC: digest (32/48 bytes) in, DER signature out. RSA: 256-byte block in and out (sign or decrypt). */
    vk_piv_res_t (*sign)(uint8_t slot, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len);
    vk_piv_res_t (*ecdh)(uint8_t slot, const uint8_t *point, size_t len, uint8_t *out, size_t cap, size_t *out_len);
    vk_piv_res_t (*read_cert)(uint8_t slot, uint8_t *out, size_t cap, size_t *len);     /* DER */
    vk_piv_res_t (*guid)(uint8_t out16[16]);
} vk_piv_ops_t;

void vk_piv_init(const vk_piv_ops_t *ops);
/* Card reset or power-off: deselects, logs out and forgets the 9C authorization. */
void vk_piv_card_reset(void);
/* vk_apdu_handler_t for the PIV application. */
uint16_t vk_piv_handle(const vk_apdu_t *cmd, uint8_t *rsp, size_t cap, size_t *rsp_len);

#ifdef __cplusplus
}
#endif
