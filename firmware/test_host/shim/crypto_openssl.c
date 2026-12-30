/* The parts of vk_crypto.h that the PIV store uses, on host OpenSSL */
#include "test_shim.h"
#include "vk_crypto.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void (*s_hook)(void);
static int s_hook_skip, s_ops, s_rsa_aborts;
static bool s_ok;

void shim_crypto_reset(void) { s_hook = NULL; s_hook_skip = 0; s_ops = s_rsa_aborts = 0; s_ok = true; }
void shim_crypto_hook(void (*fn)(void)) { shim_crypto_hook_after(0, fn); }
void shim_crypto_hook_after(int n, void (*fn)(void)) { s_hook = fn; s_hook_skip = n; }
int shim_crypto_ops(void) { return s_ops; }
int shim_rsa_aborts(void) { return s_rsa_aborts; }
void shim_piv_ok(bool ok) { s_ok = ok; }
bool vk_crypto_piv_ok(void) { return s_ok; }
void vk_crypto_piv_self_test(void) { }

static void slow_op(void)
{
    s_ops++;
    if (shim_mutex_held()) { fprintf(stderr, "shim: slow crypto while a mutex is held\n"); abort(); }
    if (s_hook && s_hook_skip-- == 0) {
        void (*fn)(void) = s_hook;
        s_hook = NULL;
        fn();
    }
}

esp_err_t vk_crypto_init(void) { return ESP_OK; }
void vk_crypto_zeroize(void *ptr, size_t len) { if (ptr && len) OPENSSL_cleanse(ptr, len); }
void vk_crypto_random(void *buf, size_t len) { if (RAND_bytes(buf, (int)len) != 1) abort(); }
bool vk_crypto_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) { return CRYPTO_memcmp(a, b, len) == 0; }
esp_err_t vk_crypto_sha256(const uint8_t *in, size_t in_len, uint8_t out32[32])
{
    return EVP_Digest(in, in_len, out32, NULL, EVP_sha256(), NULL) == 1 ? ESP_OK : ESP_FAIL;
}
esp_err_t vk_crypto_pbkdf2_sha256_ex(const char *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                                     uint32_t iterations, uint8_t *out_key, size_t out_len,
                                     vk_pbkdf2_progress_cb_t progress_cb, void *progress_ctx)
{
    slow_op();
    if (progress_cb) progress_cb(progress_ctx);
    return PKCS5_PBKDF2_HMAC(password, (int)password_len, salt, (int)salt_len, (int)iterations, EVP_sha256(),
                             (int)out_len, out_key) == 1 ? ESP_OK : ESP_FAIL;
}
esp_err_t vk_crypto_pbkdf2_sha256(const char *password, size_t password_len, const uint8_t *salt, size_t salt_len,
                                  uint32_t iterations, uint8_t *out_key, size_t out_len)
{
    return vk_crypto_pbkdf2_sha256_ex(password, password_len, salt, salt_len, iterations, out_key, out_len, NULL, NULL);
}

static esp_err_t gcm(bool enc, const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0;
    bool ok = c && EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce, enc) == 1;
    ok = ok && (aad_len == 0 || EVP_CipherUpdate(c, NULL, &n, aad, (int)aad_len) == 1);
    ok = ok && (len == 0 || EVP_CipherUpdate(c, out, &n, in, (int)len) == 1);
    if (!enc) ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    uint8_t dummy[16];
    ok = ok && EVP_CipherFinal_ex(c, dummy, &n) == 1;
    if (enc) ok = ok && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok && !enc && len) memset(out, 0, len);
    return ok ? ESP_OK : (enc ? ESP_FAIL : ESP_ERR_INVALID_RESPONSE);
}
esp_err_t vk_crypto_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                                const uint8_t *plain, size_t len, uint8_t *cipher, uint8_t tag[16])
{
    return gcm(true, key, nonce, aad, aad_len, plain, len, cipher, tag);
}
esp_err_t vk_crypto_gcm_decrypt(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                                const uint8_t *cipher, size_t len, const uint8_t tag[16], uint8_t *plain)
{
    uint8_t t[16];
    memcpy(t, tag, 16);
    return gcm(false, key, nonce, aad, aad_len, cipher, len, plain, t);
}

/* ---- EC ---- */
static EVP_PKEY *ec_key(int bits, const uint8_t *pub, const uint8_t *priv)
{
    size_t n = (size_t)bits / 8;
    BIGNUM *d = priv ? BN_bin2bn(priv, (int)n, NULL) : NULL;
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, bits == 256 ? "P-256" : "P-384", 0);
    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub, 2 * n + 1);
    if (d) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, d);
    OSSL_PARAM *p = OSSL_PARAM_BLD_to_param(b);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *k = NULL;
    if (EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, p) != 1) k = NULL;
    EVP_PKEY_CTX_free(c);
    OSSL_PARAM_free(p);
    OSSL_PARAM_BLD_free(b);
    BN_clear_free(d);
    return k;
}
static bool ec_pub(int bits, const uint8_t *priv, uint8_t *pub)
{
    size_t n = (size_t)bits / 8;
    EC_GROUP *g = EC_GROUP_new_by_curve_name(bits == 256 ? NID_X9_62_prime256v1 : NID_secp384r1);
    EC_POINT *q = EC_POINT_new(g);
    BIGNUM *d = BN_bin2bn(priv, (int)n, NULL);
    bool ok = !BN_is_zero(d) && BN_cmp(d, EC_GROUP_get0_order(g)) < 0 && EC_POINT_mul(g, q, d, NULL, NULL, NULL) == 1 &&
              EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, pub, 2 * n + 1, NULL) == 2 * n + 1;
    BN_clear_free(d);
    EC_POINT_free(q);
    EC_GROUP_free(g);
    return ok;
}
static esp_err_t ec_gen(int bits, uint8_t *priv, uint8_t *pub)
{
    slow_op();
    do vk_crypto_random(priv, (size_t)bits / 8); while (!ec_pub(bits, priv, pub));
    return ESP_OK;
}
static esp_err_t ec_dh(int bits, const uint8_t *priv, const uint8_t *peer, uint8_t *shared)
{
    slow_op();
    uint8_t pub[97];
    size_t len = (size_t)bits / 8;
    EVP_PKEY *a = ec_pub(bits, priv, pub) ? ec_key(bits, pub, priv) : NULL;
    EVP_PKEY *b = peer[0] == 0x04 ? ec_key(bits, peer, NULL) : NULL;
    EVP_PKEY_CTX *c = a && b ? EVP_PKEY_CTX_new(a, NULL) : NULL;
    bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, b) == 1 && EVP_PKEY_derive(c, shared, &len) == 1;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    return ok ? ESP_OK : ESP_FAIL;
}
static esp_err_t ec_sign(int bits, const uint8_t *priv, const uint8_t *hash, uint8_t *der, size_t cap, size_t *der_len)
{
    slow_op();
    uint8_t pub[97];
    EVP_PKEY *k = ec_pub(bits, priv, pub) ? ec_key(bits, pub, priv) : NULL;
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    size_t n = cap;
    bool ok = c && EVP_PKEY_sign_init(c) == 1 && EVP_PKEY_sign(c, der, &n, hash, (size_t)bits / 8) == 1;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    if (ok) *der_len = n;
    return ok ? ESP_OK : ESP_FAIL;
}
esp_err_t vk_crypto_p256_keypair(uint8_t priv32[32], uint8_t pub65[65]) { return ec_gen(256, priv32, pub65); }
esp_err_t vk_crypto_p384_keypair(uint8_t priv48[48], uint8_t pub97[97]) { return ec_gen(384, priv48, pub97); }
esp_err_t vk_crypto_p256_public_from_priv(const uint8_t priv32[32], uint8_t pub65[65]) { return ec_pub(256, priv32, pub65) ? ESP_OK : ESP_FAIL; }
esp_err_t vk_crypto_p256_ecdh(const uint8_t priv32[32], const uint8_t peer_pub65[65], uint8_t shared32[32]) { return ec_dh(256, priv32, peer_pub65, shared32); }
esp_err_t vk_crypto_p384_ecdh(const uint8_t priv48[48], const uint8_t peer_pub97[97], uint8_t shared48[48]) { return ec_dh(384, priv48, peer_pub97, shared48); }
esp_err_t vk_crypto_p256_sign_hash_der(const uint8_t priv32[32], const uint8_t hash32[32], uint8_t *der_out, size_t der_cap, size_t *der_len)
{
    return der_cap < 72 ? ESP_ERR_INVALID_ARG : ec_sign(256, priv32, hash32, der_out, der_cap, der_len);
}
esp_err_t vk_crypto_p384_sign_hash_der(const uint8_t priv48[48], const uint8_t hash48[48], uint8_t *der_out, size_t der_cap, size_t *der_len)
{
    return der_cap < 104 ? ESP_ERR_INVALID_ARG : ec_sign(384, priv48, hash48, der_out, der_cap, der_len);
}
bool shim_verify_ecdsa(int bits, const uint8_t *pub, size_t pub_len, const uint8_t *hash, size_t hash_len, const uint8_t *der, size_t der_len)
{
    if (pub_len != (size_t)bits / 4 + 1) return false;
    EVP_PKEY *k = ec_key(bits, pub, NULL);
    EVP_PKEY_CTX *c = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    bool ok = c && EVP_PKEY_verify_init(c) == 1 && EVP_PKEY_verify(c, der, der_len, hash, hash_len) == 1;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return ok;
}

/* ---- RSA ---- */
esp_err_t vk_crypto_rsa2048_generate(uint8_t out_pq[256], uint8_t out_n[256], vk_crypto_keep_going_t keep_going, void *ctx)
{
    slow_op();
    if (keep_going && !keep_going(ctx)) { s_rsa_aborts++; return ESP_FAIL; }
    BN_CTX *c = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new(), *r = BN_new(), *e = BN_new();
    BN_set_word(e, 65537);
    do {
        BN_generate_prime_ex(p, 1024, 0, NULL, NULL, NULL);
        BN_generate_prime_ex(q, 1024, 0, NULL, NULL, NULL);
        BN_mul(n, p, q, c);
    } while (BN_num_bits(n) != 2048 || BN_mod_word(p, 65537) == 1 || BN_mod_word(q, 65537) == 1);
    BN_bn2binpad(p, out_pq, 128);
    BN_bn2binpad(q, out_pq + 128, 128);
    BN_bn2binpad(n, out_n, 256);
    BN_clear_free(p); BN_clear_free(q); BN_free(n); BN_free(r); BN_free(e);
    BN_CTX_free(c);
    return ESP_OK;
}
esp_err_t vk_crypto_rsa2048_private(const uint8_t pq[256], const uint8_t in[256], uint8_t out[256])
{
    slow_op();
    BN_CTX *c = BN_CTX_new();
    BIGNUM *p = BN_bin2bn(pq, 128, NULL), *q = BN_bin2bn(pq + 128, 128, NULL), *m = BN_bin2bn(in, 256, NULL);
    BIGNUM *n = BN_new(), *phi = BN_new(), *e = BN_new(), *d = BN_new(), *r = BN_new();
    BN_mul(n, p, q, c);
    BN_sub_word(p, 1);
    BN_sub_word(q, 1);
    BN_mul(phi, p, q, c);
    BN_set_word(e, 65537);
    bool ok = BN_cmp(m, n) < 0;
    ok = ok && BN_mod_inverse(d, e, phi, c) && BN_mod_exp(r, m, d, n, c) == 1 && BN_bn2binpad(r, out, 256) == 256;
    BN_clear_free(p); BN_clear_free(q); BN_free(m); BN_free(n); BN_clear_free(phi); BN_free(e); BN_clear_free(d); BN_free(r);
    BN_CTX_free(c);
    return ok ? ESP_OK : ESP_ERR_INVALID_ARG;
}
bool shim_rsa_public(const uint8_t n_[256], const uint8_t in[256], uint8_t out[256])
{
    BN_CTX *c = BN_CTX_new();
    BIGNUM *n = BN_bin2bn(n_, 256, NULL), *m = BN_bin2bn(in, 256, NULL), *e = BN_new(), *r = BN_new();
    BN_set_word(e, 65537);
    bool ok = !BN_is_zero(n) && BN_is_odd(n) && BN_mod_exp(r, m, e, n, c) == 1 && BN_bn2binpad(r, out, 256) == 256;
    BN_free(n); BN_free(m); BN_free(e); BN_free(r);
    BN_CTX_free(c);
    return ok;
}
