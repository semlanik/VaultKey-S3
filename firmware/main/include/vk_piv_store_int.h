#pragma once

/* Shared by vk_piv_store.c, vk_piv_store_keys.c and vk_piv_store_job.c only. */

#include "vk_piv_store.h"
#include "vk_piv_int.h"
#include "vk_crypto.h"

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#ifndef VK_PIV_DIR
#define VK_PIV_DIR              "/vault"    /* The host tests use a scratch directory */
#endif
#define VK_PIV_META_PATH        VK_PIV_DIR "/piv_meta.bin"
#define VK_PIV_TMP_PATH         VK_PIV_DIR "/piv.tmp"
#define VK_PIV_KEY_PATH_FMT     VK_PIV_DIR "/piv_%02x.key"
#define VK_PIV_CERT_PATH_FMT    VK_PIV_DIR "/piv_%02x.crt"
#define VK_PIV_PATH_MAX         96u         /* The host test directory is longer than /vault */

#define VK_PIV_NVS_NS           "vk_sec"
#define VK_PIV_NVS_PIN          "piv_pin_r"
#define VK_PIV_NVS_PUK          "piv_puk_r"

#define VK_PIV_KEY_LEN          32u
#define VK_PIV_PRIV_MAX         256u        /* RSA P || Q */
#define VK_PIV_PUB_MAX          256u        /* RSA modulus */
#define VK_PIV_GUID_LEN         16u

/* PIV_KEY encrypted under one key-encryption key. salt is unused for the VEK wrap. */
typedef struct __attribute__((packed)) {
    uint8_t salt[VK_SALT_LEN];
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint8_t key[VK_PIV_KEY_LEN];
    uint8_t tag[VK_GCM_TAG_LEN];
} vk_piv_wrap_t;

typedef enum { VK_PIV_WRAP_VEK, VK_PIV_WRAP_PIN, VK_PIV_WRAP_PUK, VK_PIV_WRAP_COUNT } vk_piv_wrap_id_t;

typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint32_t version;
    uint32_t kdf_iters;
    uint8_t guid[VK_PIV_GUID_LEN];
    vk_piv_wrap_t wrap[VK_PIV_WRAP_COUNT];
} vk_piv_meta_t;

/* Key record: this header, the public key, the encrypted private key. The header up to nonce and the public key are the AAD. */
typedef struct __attribute__((packed)) {
    uint8_t magic[4];
    uint8_t version;
    uint8_t slot;
    uint8_t alg;
    uint8_t touch;
    uint16_t pub_len;
    uint16_t priv_len;
    uint8_t nonce[VK_GCM_NONCE_LEN];
    uint8_t tag[VK_GCM_TAG_LEN];
} vk_piv_record_t;

typedef struct {
    vk_piv_slot_info_t info;
    uint32_t generation;        /* Changes whenever the key does */
    uint8_t cert_hash[32];      /* SHA-256, valid while info.has_cert */
    uint8_t pub[VK_PIV_PUB_MAX];
    uint16_t pub_len;
} vk_piv_slot_state_t;

typedef struct {
    SemaphoreHandle_t mutex;
    esp_timer_handle_t idle_timer;
    int64_t last_activity_us;

    bool configured;
    vk_piv_meta_t meta;
    uint32_t meta_generation;
    uint32_t wrap_generation[VK_PIV_WRAP_COUNT];    /* Changes whenever that PIN or PUK does */
    uint32_t card_generation;   /* Changes whenever the app changes the card */
    uint8_t retries[VK_PIV_WRAP_COUNT];     /* [PIN] and [PUK] */

    uint32_t session;           /* 0 = PIN not verified */
    uint32_t last_session;
    uint32_t session_epoch;     /* Changes whenever a session ends */
    uint8_t key[VK_PIV_KEY_LEN];            /* PIV_KEY, valid while session != 0 */
    volatile bool touch_cancel;

    vk_piv_job_t job;
    uint8_t job_slot, job_alg;
    bool job_touch;
    volatile uint32_t job_epoch;            /* Changes when a running job must not store its result */
    uint32_t job_started_epoch;

    vk_piv_slot_state_t slots[VK_PIV_SLOT_COUNT];
} vk_piv_store_t;

extern vk_piv_store_t vk_piv_st;

/* False (without the mutex) when the store must not be used: not initialized, or the crypto self-test failed. */
bool vk_piv_enter(void);
void vk_piv_leave(void);

/* Tells the reader about a change. Not with the mutex: the TinyUSB task takes it too. */
void vk_piv_report_change(void);

/* The functions below need the mutex. */
void vk_piv_end_session_locked(void);
/* The app changed the card: PC operations in progress must not finish. Call vk_piv_report_change() after vk_piv_leave(). */
void vk_piv_card_changed_locked(void);
void vk_piv_touch_activity_locked(void);
/* PIV_KEY through the VEK wrap. NOT_READY when not configured, DENIED when the VEK does not fit. */
vk_piv_res_t vk_piv_unwrap_vek_locked(const uint8_t vek[VK_VEK_LEN], uint8_t key[VK_PIV_KEY_LEN]);

/* Files */
bool vk_piv_write_file(const char *path, const void *a, size_t a_len, const void *b, size_t b_len, const void *c, size_t c_len);
/* Bytes read, or -1 when missing, unreadable or larger than cap. */
int vk_piv_read_file(const char *path, void *buf, size_t cap);
void vk_piv_slot_path(char out[VK_PIV_PATH_MAX], const char *fmt, uint8_t slot);

/* vk_piv_store_keys.c */
int vk_piv_slot_index(uint8_t slot);        /* -1 when unknown */
size_t vk_piv_pub_len(uint8_t alg);         /* 0 when unknown */
size_t vk_piv_priv_len(uint8_t alg);
void vk_piv_load_slots_locked(void);
void vk_piv_erase_slots_locked(void);
/* Encrypts and stores a new key and removes the old certificate. */
bool vk_piv_save_key_locked(const uint8_t key[VK_PIV_KEY_LEN], uint8_t slot, uint8_t alg, bool touch,
                            const uint8_t *priv, const uint8_t *pub);
vk_piv_res_t vk_piv_store_sign(uint8_t slot, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len);
vk_piv_res_t vk_piv_store_ecdh(uint8_t slot, const uint8_t *point, size_t len, uint8_t *out, size_t cap, size_t *out_len);
vk_piv_res_t vk_piv_store_read_cert(uint8_t slot, uint8_t *out, size_t cap, size_t *len);
