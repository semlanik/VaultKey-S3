#pragma once

/* PIV keys, certificates, PIN and PUK, encrypted at rest. File layout: vk_piv_store_int.h. */

#include "esp_err.h"
#include "vk_piv.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VK_PIV_PIN_TRIES    5u
#define VK_PIV_PUK_TRIES    3u
#define VK_PIV_SLOT_COUNT   3u
#define VK_PIV_MIN_FREE     (64u * 1024u)   /* Setup, new keys and certificates need this much free storage */

typedef struct { bool present, touch, has_cert; uint8_t alg; uint16_t cert_len; } vk_piv_slot_info_t;
typedef enum { VK_PIV_JOB_IDLE, VK_PIV_JOB_RUNNING, VK_PIV_JOB_DONE, VK_PIV_JOB_FAILED } vk_piv_job_t;
typedef struct {
    bool configured, manageable;
    uint8_t pin_retries, puk_retries;
    vk_piv_job_t job;
    uint8_t job_slot;
    vk_piv_slot_info_t slots[VK_PIV_SLOT_COUNT];    /* 9A, 9C, 9D */
} vk_piv_status_t;

const vk_piv_ops_t *vk_piv_store_ops(void);

esp_err_t vk_piv_store_init(void);
/*
 * Called after the app set up, changed or erased the card, so that the reader can show it to the PC. Runs in the task that made the
 * change, without the store mutex. Not called for changes that the PC makes. Set it before the first change.
 */
void vk_piv_store_set_changed_cb(void (*cb)(void));
/* Ends the PC session: new session epoch, PIV_KEY zeroized, touch wait cancelled. Never blocks on crypto or touch. */
void vk_piv_store_lock(void);
/* Discards the result of a running key generation and aborts it. */
void vk_piv_store_cancel_job(void);
/* CCID reset and ABORT set it; the bulk OUT callback clears it before a new command is processed. */
void vk_piv_store_set_touch_cancel(bool cancel);

/* App management. Calls with a vek return DENIED unless it opens the store; get_status then reports manageable = false, and setup accepts any. */
vk_piv_res_t vk_piv_store_get_status(const uint8_t vek[VK_VEK_LEN], vk_piv_status_t *out);
vk_piv_res_t vk_piv_store_setup(const uint8_t vek[VK_VEK_LEN], const uint8_t pin8[8], const uint8_t puk8[8]);
vk_piv_res_t vk_piv_store_admin_set_pin(const uint8_t vek[VK_VEK_LEN], const uint8_t pin8[8]);
vk_piv_res_t vk_piv_store_admin_set_puk(const uint8_t vek[VK_VEK_LEN], const uint8_t puk8[8]);
bool vk_piv_store_has_space(void);
vk_piv_res_t vk_piv_store_generate_start(const uint8_t vek[VK_VEK_LEN], uint8_t slot, uint8_t alg, bool touch, bool overwrite);
/* digest: 32 bytes for P-256 and RSA (the store adds PKCS#1 v1.5 padding), 48 for P-384. Does not wait for BOOT: the caller has. */
vk_piv_res_t vk_piv_store_admin_sign(const uint8_t vek[VK_VEK_LEN], uint8_t slot, const uint8_t *digest, size_t digest_len,
                                     uint8_t *sig, size_t sig_cap, size_t *sig_len);
/* EC: 04 || X || Y. RSA: 256-byte modulus. */
vk_piv_res_t vk_piv_store_get_pubkey(uint8_t slot, uint8_t *out, size_t cap, size_t *len);
vk_piv_res_t vk_piv_store_put_cert(const uint8_t vek[VK_VEK_LEN], uint8_t slot, const uint8_t *der, size_t len);
vk_piv_res_t vk_piv_store_delete(const uint8_t vek[VK_VEK_LEN], uint8_t slot, bool key, bool cert);
vk_piv_res_t vk_piv_store_reset(void);

#ifdef __cplusplus
}
#endif
