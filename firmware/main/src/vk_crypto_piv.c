/* PIV primitives: P-384 through PSA, raw RSA-2048 through the mbedTLS private API (PSA has no raw private operation). */
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "vk_crypto.h"

#include "sdkconfig.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/private/rsa.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "rsa_alt_helpers.h"

#include <string.h>

#define P384_LEN            48u
#define RSA_LEN             256u
#define RSA_PRIME_LEN       128u
#define RSA_EXPONENT        65537
#define NVS_NS              "vk_sec"
#define NVS_PASSED          "piv_selftest"  /* Hash of the firmware image that passed */
#define SELF_TEST_STACK     10240u      /* Same as the key generation task */

static const char *TAG = "vk_crypto_piv";
static volatile bool s_ok;

bool vk_crypto_piv_ok(void)
{
    return s_ok;
}

/* ---- P-384 ---- */

static psa_key_id_t p384_import(const uint8_t priv48[48], psa_key_usage_t usage, psa_algorithm_t alg)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 384);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    psa_key_id_t id = 0;
    return psa_import_key(&attr, priv48, P384_LEN, &id) == PSA_SUCCESS ? id : 0;
}

esp_err_t vk_crypto_p384_keypair(uint8_t priv48[48], uint8_t pub97[97])
{
    if (!priv48 || !pub97 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 384);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_key_id_t id = 0;
    if (psa_generate_key(&attr, &id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    size_t priv_len = 0, pub_len = 0;
    bool ok = psa_export_key(id, priv48, P384_LEN, &priv_len) == PSA_SUCCESS && priv_len == P384_LEN &&
              psa_export_public_key(id, pub97, 2 * P384_LEN + 1, &pub_len) == PSA_SUCCESS && pub_len == 2 * P384_LEN + 1;
    psa_destroy_key(id);
    if (!ok) {
        vk_crypto_zeroize(priv48, P384_LEN);
    }
    return ok ? ESP_OK : ESP_FAIL;
}

esp_err_t vk_crypto_p384_ecdh(const uint8_t priv48[48], const uint8_t peer_pub97[97], uint8_t shared48[48])
{
    if (!priv48 || !peer_pub97 || !shared48 || peer_pub97[0] != 0x04 || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = p384_import(priv48, PSA_KEY_USAGE_DERIVE, PSA_ALG_ECDH);
    if (id == 0) {
        return ESP_FAIL;
    }
    size_t len = 0;
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, id, peer_pub97, 2 * P384_LEN + 1, shared48, P384_LEN, &len);
    psa_destroy_key(id);
    if (st != PSA_SUCCESS || len != P384_LEN) {
        vk_crypto_zeroize(shared48, P384_LEN);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static size_t der_int(const uint8_t *in, size_t len, uint8_t *out)
{
    while (len > 1 && in[0] == 0) {
        in++;
        len--;
    }
    size_t pad = (in[0] & 0x80u) ? 1 : 0;
    out[0] = 0x02;
    out[1] = (uint8_t)(len + pad);
    out[2] = 0;
    memcpy(out + 2 + pad, in, len);
    return 2 + pad + len;
}

esp_err_t vk_crypto_p384_sign_hash_der(const uint8_t priv48[48], const uint8_t hash48[48],
                                       uint8_t *der_out, size_t der_cap, size_t *der_len)
{
    if (!priv48 || !hash48 || !der_out || der_cap < 104 || !der_len || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    psa_key_id_t id = p384_import(priv48, PSA_KEY_USAGE_SIGN_HASH, PSA_ALG_ECDSA(PSA_ALG_SHA_384));
    if (id == 0) {
        return ESP_FAIL;
    }
    uint8_t raw[2 * P384_LEN];
    size_t raw_len = 0;
    psa_status_t st = psa_sign_hash(id, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash48, P384_LEN, raw, sizeof(raw), &raw_len);
    psa_destroy_key(id);
    if (st != PSA_SUCCESS || raw_len != sizeof(raw)) {
        return ESP_FAIL;
    }
    size_t n = 2;                                   /* At most 2 + 2 * 51 = 104, so one length byte is enough */
    n += der_int(raw, P384_LEN, der_out + n);
    n += der_int(raw + P384_LEN, P384_LEN, der_out + n);
    der_out[0] = 0x30;
    der_out[1] = (uint8_t)(n - 2);
    *der_len = n;
    return ESP_OK;
}

/* ---- RSA-2048 ---- */

typedef struct {
    vk_crypto_keep_going_t keep_going;
    void *ctx;
} rng_ctx_t;

/* An error from here aborts the mbedTLS operation at once */
static int rng(void *p, unsigned char *out, size_t len)
{
    const rng_ctx_t *r = p;
    if (r && r->keep_going && !r->keep_going(r->ctx)) {
        return MBEDTLS_ERR_RSA_RNG_FAILED;
    }
    vk_crypto_random(out, len);
    return 0;
}

esp_err_t vk_crypto_rsa2048_generate(uint8_t out_pq[256], uint8_t out_n[256], vk_crypto_keep_going_t keep_going, void *ctx)
{
    if (!out_pq || !out_n || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    rng_ctx_t r = { keep_going, ctx };
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa);
    int rc = mbedtls_rsa_gen_key(&rsa, rng, &r, RSA_LEN * 8, RSA_EXPONENT);
    if (rc == 0) {
        rc = mbedtls_mpi_write_binary(&rsa.N, out_n, RSA_LEN);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_write_binary(&rsa.P, out_pq, RSA_PRIME_LEN);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_write_binary(&rsa.Q, out_pq + RSA_PRIME_LEN, RSA_PRIME_LEN);
    }
    mbedtls_rsa_free(&rsa);
    if (rc != 0) {
        vk_crypto_zeroize(out_pq, 2 * RSA_PRIME_LEN);
        return ESP_FAIL;
    }
    return ESP_OK;
}

/* Rebuilds the full key from the primes. mbedTLS 4 has no import function that takes P and Q alone. */
static int rsa_load(mbedtls_rsa_context *rsa, const uint8_t pq[256])
{
    int ret;
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&rsa->P, pq, RSA_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&rsa->Q, pq + RSA_PRIME_LEN, RSA_PRIME_LEN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&rsa->E, RSA_EXPONENT));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&rsa->N, &rsa->P, &rsa->Q));
    rsa->len = mbedtls_mpi_size(&rsa->N);
    MBEDTLS_MPI_CHK(rsa->len == RSA_LEN ? 0 : MBEDTLS_ERR_RSA_BAD_INPUT_DATA);
    MBEDTLS_MPI_CHK(mbedtls_rsa_deduce_private_exponent(&rsa->P, &rsa->Q, &rsa->E, &rsa->D));
    MBEDTLS_MPI_CHK(mbedtls_rsa_deduce_crt(&rsa->P, &rsa->Q, &rsa->D, &rsa->DP, &rsa->DQ, &rsa->QP));
cleanup:
    return ret;
}

esp_err_t vk_crypto_rsa2048_private(const uint8_t pq[256], const uint8_t in[256], uint8_t out[256])
{
    if (!pq || !in || !out || vk_crypto_init() != ESP_OK) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t n[RSA_LEN];
    esp_err_t err = ESP_FAIL;
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa);
    if (rsa_load(&rsa, pq) == 0 && mbedtls_mpi_write_binary(&rsa.N, n, sizeof(n)) == 0) {
        if (memcmp(in, n, RSA_LEN) >= 0) {
            err = ESP_ERR_INVALID_ARG;
        } else if (mbedtls_rsa_private(&rsa, rng, NULL, in, out) == 0) {   /* Blinded; checks its own result */
            err = ESP_OK;
        }
    }
    mbedtls_rsa_free(&rsa);
    if (err != ESP_OK) {
        vk_crypto_zeroize(out, RSA_LEN);
    }
    return err;
}

/* ---- Self-test ---- */

static const uint8_t KAT_PQ[256] = {
    0xEC, 0x42, 0xF8, 0xC2, 0x66, 0x3D, 0xE4, 0xCB, 0xDD, 0x90, 0x53, 0x72, 0x6B, 0x2C, 0x3A, 0x00,
    0xAB, 0xB8, 0xA4, 0x24, 0x74, 0x56, 0x8C, 0x5F, 0x49, 0x84, 0x6E, 0x77, 0x57, 0xDE, 0xA9, 0xC6,
    0x16, 0x12, 0xF4, 0x3A, 0x97, 0x03, 0xD9, 0x1F, 0x27, 0x90, 0xF5, 0xF2, 0x37, 0x03, 0x24, 0x0A,
    0xF1, 0x31, 0x57, 0x58, 0xE6, 0xCF, 0xEC, 0x30, 0xD7, 0x46, 0x62, 0x77, 0xA8, 0xDB, 0x76, 0x1A,
    0x24, 0xD4, 0xCF, 0x84, 0x5A, 0x3E, 0xC5, 0xFF, 0x89, 0xF7, 0xCB, 0x3B, 0x11, 0xF4, 0x48, 0xDF,
    0x6B, 0x57, 0xB6, 0x71, 0xF1, 0xF2, 0x10, 0x43, 0xF2, 0xD0, 0x9F, 0x2A, 0xB8, 0xAD, 0x3C, 0x09,
    0xD1, 0xA5, 0xC1, 0xE4, 0x7E, 0x44, 0xA7, 0x4B, 0xA8, 0x2A, 0xA3, 0xB3, 0x53, 0x4C, 0x20, 0x82,
    0xB9, 0xF4, 0x3C, 0x0D, 0x69, 0xD6, 0x21, 0xB6, 0x26, 0xD0, 0xAB, 0x68, 0xB2, 0xBC, 0x05, 0xCF,
    0xC9, 0x93, 0xFC, 0x2C, 0xE4, 0x82, 0x24, 0x06, 0xCA, 0xBC, 0xA5, 0xCC, 0x6B, 0x0C, 0x23, 0x52,
    0xC6, 0xA8, 0x7F, 0x77, 0x63, 0x5C, 0x1E, 0x58, 0xC9, 0xBE, 0x38, 0x4D, 0xA0, 0x93, 0xA7, 0xD2,
    0xCE, 0x14, 0x44, 0xB5, 0x43, 0x95, 0x10, 0xDE, 0xFA, 0x27, 0x67, 0x85, 0x21, 0xC1, 0x1B, 0xB5,
    0xDC, 0x1A, 0x4D, 0x9B, 0x14, 0xDE, 0xAD, 0xBE, 0x5E, 0x6E, 0x24, 0xEB, 0x50, 0x6E, 0x38, 0x61,
    0x04, 0xF4, 0x6D, 0x01, 0xDE, 0x58, 0x39, 0xCF, 0x16, 0x77, 0xE1, 0x2D, 0xD7, 0xFB, 0x3B, 0x35,
    0x5A, 0xCB, 0xE6, 0xA0, 0x29, 0xA3, 0xE2, 0xEA, 0x43, 0x05, 0xB4, 0x83, 0xCD, 0xFD, 0x71, 0x0B,
    0x28, 0x91, 0xBF, 0xA3, 0x5C, 0x9A, 0x3C, 0xD6, 0x3C, 0xBD, 0xDC, 0x2D, 0xB7, 0x94, 0x56, 0x75,
    0x90, 0x4D, 0x2B, 0x2D, 0xA9, 0x04, 0x20, 0xEF, 0xCE, 0x79, 0x9F, 0xBB, 0xD4, 0x42, 0x22, 0xE5,
};
/* SHA-256 of the private operation on 00 01 .. FF */
static const uint8_t KAT_RSA_SHA256[32] = {
    0xD6, 0xC0, 0x01, 0xED, 0x8F, 0x8F, 0x5A, 0x8F, 0x14, 0xCF, 0x26, 0x8B, 0xCC, 0xCD, 0xB3, 0x11,
    0x35, 0x62, 0x56, 0x8F, 0xFB, 0x88, 0xD5, 0xDD, 0xA5, 0x85, 0x02, 0xE4, 0x22, 0x6E, 0x5C, 0x13,
};
/* ECDH of the private key 01 02 .. 30 with this point (7G) */
static const uint8_t KAT_P384_POINT[97] = {
    0x04, 0x28, 0x3C, 0x1D, 0x73, 0x65, 0xCE, 0x47, 0x88, 0xF2, 0x9F, 0x8E, 0xBF, 0x23, 0x4E, 0xDF,
    0xFE, 0xAD, 0x6F, 0xE9, 0x97, 0xFB, 0xEA, 0x5F, 0xFA, 0x2D, 0x58, 0xCC, 0x9D, 0xFA, 0x7B, 0x1C,
    0x50, 0x8B, 0x05, 0x52, 0x6F, 0x55, 0xB9, 0xEB, 0xB2, 0x04, 0x0F, 0x05, 0xB4, 0x8F, 0xB6, 0xD0,
    0xE1, 0x94, 0x75, 0xC9, 0x90, 0x61, 0xE4, 0x1B, 0x88, 0xBA, 0x52, 0xEF, 0xDB, 0x8C, 0x16, 0x90,
    0x47, 0x1A, 0x61, 0xD8, 0x67, 0xED, 0x79, 0x97, 0x29, 0xD9, 0xC9, 0x2C, 0xD0, 0x1D, 0xBD, 0x22,
    0x56, 0x30, 0xD8, 0x4E, 0xDE, 0x32, 0xA7, 0x8F, 0x9E, 0x64, 0x66, 0x4C, 0xDA, 0xC5, 0x12, 0xEF,
    0x8C,
};
static const uint8_t KAT_P384_SHARED[48] = {
    0x4F, 0x4C, 0x5F, 0x0B, 0x1F, 0x48, 0x2E, 0xAF, 0x07, 0xA2, 0x6B, 0x5E, 0x74, 0x52, 0xEC, 0xBA,
    0xF1, 0xD2, 0xA5, 0x53, 0x4A, 0xFD, 0x7A, 0x91, 0x92, 0x0A, 0x7F, 0x88, 0xB4, 0x33, 0x1D, 0xA2,
    0x2D, 0xFA, 0x5E, 0x9A, 0x16, 0x8A, 0x12, 0x58, 0x24, 0x07, 0x8B, 0xAF, 0xD8, 0x70, 0x21, 0x3A,
};

static bool test_p384(void)
{
    uint8_t priv[48], shared[48], pub[97], hash[48], der[104], raw[96] = { 0 };
    for (size_t i = 0; i < sizeof(priv); i++) {
        priv[i] = (uint8_t)(i + 1);
        hash[i] = (uint8_t)(0xF0 - i);
    }
    if (vk_crypto_p384_ecdh(priv, KAT_P384_POINT, shared) != ESP_OK || memcmp(shared, KAT_P384_SHARED, 48) != 0) {
        return false;
    }
    uint8_t bad[97];
    memcpy(bad, KAT_P384_POINT, sizeof(bad));
    bad[96] ^= 1;
    if (vk_crypto_p384_ecdh(priv, bad, shared) == ESP_OK) {
        return false;
    }
    size_t n = 0;
    if (vk_crypto_p384_keypair(priv, pub) != ESP_OK || vk_crypto_p384_sign_hash_der(priv, hash, der, sizeof(der), &n) != ESP_OK) {
        return false;
    }
    const uint8_t *p = der + 2;                     /* Back to r || s for PSA */
    for (int i = 0; i < 2; i++) {
        size_t len = p[1];
        const uint8_t *v = p + 2;
        p = v + len;
        if (len > 48) {
            v++;
            len--;
        }
        memcpy(raw + 48 * i + (48 - len), v, len);
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 384);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_384));
    psa_key_id_t id = 0;
    bool ok = p == der + n && psa_import_key(&attr, pub, sizeof(pub), &id) == PSA_SUCCESS &&
              psa_verify_hash(id, PSA_ALG_ECDSA(PSA_ALG_SHA_384), hash, sizeof(hash), raw, sizeof(raw)) == PSA_SUCCESS;
    psa_destroy_key(id);
    vk_crypto_zeroize(priv, sizeof(priv));
    return ok;
}

static bool test_rsa(void)
{
    uint8_t in[RSA_LEN], out[RSA_LEN], digest[32];
    for (size_t i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)i;
    }
    if (vk_crypto_rsa2048_private(KAT_PQ, in, out) != ESP_OK || vk_crypto_sha256(out, sizeof(out), digest) != ESP_OK ||
        memcmp(digest, KAT_RSA_SHA256, sizeof(digest)) != 0) {
        return false;
    }
    memset(in, 0xFF, sizeof(in));
    return vk_crypto_rsa2048_private(KAT_PQ, in, out) == ESP_ERR_INVALID_ARG;
}

static bool test_wrap(void)
{
    uint8_t key[32], nonce[12], tag[16], plain[48], cipher[48], back[48];
    static const uint8_t aad[] = "VKPIV-self-test";
    vk_crypto_random(key, sizeof(key));
    vk_crypto_random(nonce, sizeof(nonce));
    vk_crypto_random(plain, sizeof(plain));
    if (vk_crypto_gcm_encrypt(key, nonce, aad, sizeof(aad), plain, sizeof(plain), cipher, tag) != ESP_OK ||
        vk_crypto_gcm_decrypt(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher), tag, back) != ESP_OK ||
        memcmp(plain, back, sizeof(plain)) != 0) {
        return false;
    }
    return vk_crypto_gcm_decrypt(key, nonce, aad, sizeof(aad) - 1, cipher, sizeof(cipher), tag, back) != ESP_OK;
}

#ifdef CONFIG_VAULTKEY_PIV_RSA_BENCH
static bool bench_yield(void *ctx)
{
    int64_t *last = ctx;
    int64_t now = esp_timer_get_time();
    if (now - *last > 400000) {
        vTaskDelay(1);
        *last = esp_timer_get_time();
    }
    return true;
}

static void bench_rsa(void)
{
    static uint8_t pq[256], n[256];
    for (int i = 1; i <= 5; i++) {
        int64_t start = esp_timer_get_time(), last = start;
        esp_err_t err = vk_crypto_rsa2048_generate(pq, n, bench_yield, &last);
        ESP_LOGW(TAG, "RSA-2048 generation %d/5: %s, %lld ms, stack left %u", i, esp_err_to_name(err),
                 (long long)((esp_timer_get_time() - start) / 1000), (unsigned)uxTaskGetStackHighWaterMark(NULL));
        vk_crypto_zeroize(pq, sizeof(pq));
    }
    int64_t start = esp_timer_get_time();
    static uint8_t in[256];
    vk_crypto_rsa2048_private(KAT_PQ, in, n);
    ESP_LOGW(TAG, "RSA-2048 private operation: %lld ms", (long long)((esp_timer_get_time() - start) / 1000));
}
#endif

static void self_test_task(void *arg)
{
    bool p384 = test_p384(), rsa = test_rsa(), wrap = test_wrap();
    s_ok = p384 && rsa && wrap;
    if (s_ok) {
        ESP_LOGI(TAG, "PIV self-test PASSED (stack left %u)", (unsigned)uxTaskGetStackHighWaterMark(NULL));
    } else {
        ESP_LOGE(TAG, "PIV self-test FAILED (p384=%d rsa=%d wrap=%d); smart card functions are disabled", p384, rsa, wrap);
    }
#ifdef CONFIG_VAULTKEY_PIV_RSA_BENCH
    bench_rsa();
#endif
    xSemaphoreGive((SemaphoreHandle_t)arg);
    vTaskDelete(NULL);
}

/* The test takes over two seconds and depends only on the firmware image, so one pass per image is enough */
static bool passed_before(const uint8_t image[32])
{
    uint8_t saved[32];
    size_t len = sizeof(saved);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    bool same = nvs_get_blob(h, NVS_PASSED, saved, &len) == ESP_OK && len == sizeof(saved) && memcmp(saved, image, sizeof(saved)) == 0;
    nvs_close(h);
    return same;
}

/* Without a saved pass the next boot only runs the test again */
static void remember_pass(const uint8_t image[32])
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    if (nvs_set_blob(h, NVS_PASSED, image, 32) == ESP_OK) {
        nvs_commit(h);
    }
    nvs_close(h);
}

void vk_crypto_piv_self_test(void)
{
    const uint8_t *image = esp_app_get_description()->app_elf_sha256;
#ifndef CONFIG_VAULTKEY_PIV_RSA_BENCH
    if (passed_before(image)) {
        s_ok = true;
        ESP_LOGI(TAG, "PIV self-test passed before with this firmware");
        return;
    }
#endif
    SemaphoreHandle_t done = xSemaphoreCreateBinary();
    if (!done) {
        return;
    }
    if (xTaskCreate(self_test_task, "piv_selftest", SELF_TEST_STACK, done, 1, NULL) == pdPASS) {
        xSemaphoreTake(done, portMAX_DELAY);
        if (s_ok) {
            remember_pass(image);
        }
    } else {
        ESP_LOGE(TAG, "PIV self-test could not start");
    }
    vSemaphoreDelete(done);
}
