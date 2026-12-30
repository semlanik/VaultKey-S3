#pragma once
/* Controls for the host shim. Everything runs on one thread, so races are injected through hooks. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Fresh state: empty NVS and store directory, clock at 1 s, touch succeeds, vault unlocked with SHIM_VEK, self-test passed. */
void shim_reset(void);
extern const uint8_t SHIM_VEK[32];
extern const uint8_t SHIM_OTHER_VEK[32];

/* Clock: moves time forward and fires due esp_timer callbacks. */
void shim_advance_ms(uint32_t ms);

/* NVS */
void shim_nvs_fail_commits(bool fail);
bool shim_nvs_get_u8(const char *key, uint8_t *out);    /* Last committed value; false when never committed */
void shim_nvs_put_u8(const char *key, uint8_t val);

/* BOOT button: result of every following wait. A hook runs once, during the next wait. */
void shim_touch_result(bool touched);
int  shim_touch_count(void);
uint32_t shim_touch_timeout_ms(void);   /* Arguments of the last wait */
bool shim_touch_cyan(void);
void shim_touch_hook(void (*fn)(void));

/* Runs fn once, in the middle of the next PBKDF2, signature, ECDH, RSA private operation or key generation. Aborts if a mutex is held. */
void shim_crypto_hook(void (*fn)(void));
/* Skips the first n such operations before the hook fires. */
void shim_crypto_hook_after(int n, void (*fn)(void));
int  shim_crypto_ops(void);     /* Number of such operations since shim_reset() */
int  shim_rsa_aborts(void);     /* RSA generations ended by the keep_going callback since shim_reset() */
void shim_piv_ok(bool ok);      /* Result of vk_crypto_piv_ok() */

/* VEK returned by vk_storage_copy_vek_if_unlocked(); NULL = vault locked */
void shim_set_vek(const uint8_t *vek);

/* Runs task bodies created so far; returns how many ran. */
int  shim_run_tasks(void);
int  shim_notify_count(void);   /* vk_cmd_notify_lock_changed() calls */
bool shim_mutex_held(void);

/* Result of vk_storage_free_bytes(); 1 MB after shim_reset() */
void shim_set_free_bytes(size_t n);
/* The next store write fails with ENOSPC, as on a full partition. */
void shim_file_fail_next_write(void);

/* Store files, relative to VK_PIV_DIR, for example "piv_9a.key" */
bool shim_file_exists(const char *name);
long shim_file_read(const char *name, uint8_t *buf, size_t cap);    /* -1 when missing */
void shim_file_write(const char *name, const uint8_t *buf, size_t len);

/* Verification with OpenSSL. pub as returned by vk_piv_store_get_pubkey(). */
bool shim_verify_ecdsa(int bits, const uint8_t *pub, size_t pub_len, const uint8_t *hash, size_t hash_len,
                       const uint8_t *der, size_t der_len);
bool shim_rsa_public(const uint8_t n[256], const uint8_t in[256], uint8_t out[256]);    /* in^65537 mod n */

/* Test harness */
extern int shim_failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); shim_failures++; } } while (0)
