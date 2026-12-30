#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t vk_crypto_init(void);
void vk_crypto_zeroize(void *ptr, size_t len);
void vk_crypto_random(void *buf, size_t len);

esp_err_t vk_crypto_sha256(const uint8_t *in, size_t in_len, uint8_t out32[32]);

esp_err_t vk_crypto_hmac_sha1(const uint8_t *key, size_t key_len,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t out20[20]);

esp_err_t vk_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out32[32]);

esp_err_t vk_crypto_aes256_cbc_encrypt_nopad(const uint8_t key[32],
                                             const uint8_t iv[16],
                                             const uint8_t *plain, size_t len,
                                             uint8_t *cipher);

esp_err_t vk_crypto_aes256_cbc_decrypt_nopad(const uint8_t key[32],
                                             const uint8_t iv[16],
                                             const uint8_t *cipher, size_t len,
                                             uint8_t *plain);

esp_err_t vk_crypto_p256_keypair(uint8_t priv32[32], uint8_t pub65[65]);
esp_err_t vk_crypto_p256_public_from_priv(const uint8_t priv32[32], uint8_t pub65[65]);
esp_err_t vk_crypto_p256_ecdh(const uint8_t priv32[32], const uint8_t peer_pub65[65], uint8_t shared32[32]);
esp_err_t vk_crypto_p256_sign_hash_der(const uint8_t priv32[32], const uint8_t hash32[32],
                                       uint8_t *der_out, size_t der_cap, size_t *der_len);

esp_err_t vk_crypto_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                                const uint8_t *ikm, size_t ikm_len,
                                const uint8_t *info, size_t info_len,
                                uint8_t *okm, size_t okm_len);

typedef void (*vk_pbkdf2_progress_cb_t)(void *ctx);

esp_err_t vk_crypto_pbkdf2_sha256(const char *password, size_t password_len,
                                  const uint8_t *salt, size_t salt_len,
                                  uint32_t iterations,
                                  uint8_t *out_key, size_t out_len);

esp_err_t vk_crypto_pbkdf2_sha256_ex(const char *password, size_t password_len,
                                     const uint8_t *salt, size_t salt_len,
                                     uint32_t iterations,
                                     uint8_t *out_key, size_t out_len,
                                     vk_pbkdf2_progress_cb_t progress_cb,
                                     void *progress_ctx);

esp_err_t vk_crypto_gcm_encrypt(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *plain, size_t len,
                                uint8_t *cipher, uint8_t tag[16]);

esp_err_t vk_crypto_gcm_decrypt(const uint8_t key[32],
                                const uint8_t nonce[12],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *cipher, size_t len,
                                const uint8_t tag[16],
                                uint8_t *plain);

/* PIV primitives (vk_crypto_piv.c). Points are 04 || X || Y and are checked to be on the curve. */
esp_err_t vk_crypto_p384_keypair(uint8_t priv48[48], uint8_t pub97[97]);
esp_err_t vk_crypto_p384_ecdh(const uint8_t priv48[48], const uint8_t peer_pub97[97], uint8_t shared48[48]);
esp_err_t vk_crypto_p384_sign_hash_der(const uint8_t priv48[48], const uint8_t hash48[48],
                                       uint8_t *der_out, size_t der_cap, size_t *der_len);   /* der_cap >= 104 */

/* Called often during generation; may yield. Returning false aborts. */
typedef bool (*vk_crypto_keep_going_t)(void *ctx);
/* Private key as P || Q (128 bytes each), public exponent 65537. */
esp_err_t vk_crypto_rsa2048_generate(uint8_t out_pq[256], uint8_t out_n[256], vk_crypto_keep_going_t keep_going, void *ctx);
/* Raw blinded private operation. ESP_ERR_INVALID_ARG when in >= N. */
esp_err_t vk_crypto_rsa2048_private(const uint8_t pq[256], const uint8_t in[256], uint8_t out[256]);

/* False until the self-test has passed; the PIV store refuses to work without it. */
bool vk_crypto_piv_ok(void);
void vk_crypto_piv_self_test(void);

bool vk_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

#ifdef __cplusplus
}
#endif
