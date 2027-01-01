#include <stdio.h>
#include <string.h>
#include "test_shim.h"
#include "vk_crypto.h"
#include "vk_piv_store.h"
static const uint8_t PIN[8] = {'1','2','3','4','5','6',0xff,0xff};
static const uint8_t PUK[8] = {'1','2','3','4','5','6','7','8'};
static const vk_piv_ops_t *ops;
static void fixture(void) {
    shim_reset(); CHECK(vk_piv_store_init() == ESP_OK); ops = vk_piv_store_ops();
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK);
}
static vk_piv_status_t status(void) {
    vk_piv_status_t s; CHECK(vk_piv_store_get_status(SHIM_VEK, &s) == VK_PIV_OK); return s;
}
static void login(void) { uint8_t r; CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); }
static void gen(uint8_t slot, uint8_t alg, bool touch) {
    CHECK(vk_piv_store_generate_start(SHIM_VEK, slot, alg, touch, false) == VK_PIV_OK);
    CHECK(shim_run_tasks() == 1); CHECK(status().job == VK_PIV_JOB_DONE);
}
static size_t pubkey(uint8_t slot, uint8_t *out) {
    size_t len = 0; CHECK(vk_piv_store_get_pubkey(slot, out, 256, &len) == VK_PIV_OK); return len;
}
static vk_piv_res_t sign32(uint8_t slot, uint8_t *out, size_t *len) {
    uint8_t digest[32] = {0}; return ops->sign(slot, digest, sizeof(digest), out, 256, len);
}
static void test_generate(void) {
    fixture();
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, true, false) == VK_PIV_OK);
    vk_piv_status_t s = status(); CHECK(s.job == VK_PIV_JOB_RUNNING && s.job_slot == 0x9a);
    CHECK(shim_run_tasks() == 1); s = status();
    CHECK(s.job == VK_PIV_JOB_DONE && s.slots[0].present && s.slots[0].alg == VK_PIV_ALG_P256);
    CHECK(s.slots[0].touch && !s.slots[0].has_cert && shim_file_exists("piv_9a.key"));
    gen(0x9c, VK_PIV_ALG_P384, false); gen(0x9d, VK_PIV_ALG_P256, false);
    s = status(); CHECK(s.slots[0].alg == VK_PIV_ALG_P256 && s.slots[0].touch);
    CHECK(s.slots[1].alg == VK_PIV_ALG_P384 && !s.slots[1].touch && s.slots[2].alg == VK_PIV_ALG_P256);
    uint8_t alg = 0; CHECK(ops->slot_alg(0x9a, &alg) == VK_PIV_OK && alg == VK_PIV_ALG_P256);
    CHECK(ops->slot_alg(0x9c, &alg) == VK_PIV_OK && alg == VK_PIV_ALG_P384);
    CHECK(ops->slot_alg(0x9d, &alg) == VK_PIV_OK && alg == VK_PIV_ALG_P256);
}
static void test_pubkeys(void) {
    fixture(); uint8_t alg; CHECK(ops->slot_alg(0x9a, &alg) == VK_PIV_NOT_FOUND);
    gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P384, false); uint8_t pub[256];
    size_t n = pubkey(0x9a, pub); CHECK(n == 65 && pub[0] == 0x04);
    n = pubkey(0x9c, pub); CHECK(n == 97 && pub[0] == 0x04);
}
static void test_sign_ec(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P384, false); login();
    uint8_t d32[32] = {0}, d48[48] = {0}, sig[256], pub[256]; size_t sl, pl;
    CHECK(ops->sign(0x9a, d32, sizeof(d32), sig, sizeof(sig), &sl) == VK_PIV_OK);
    pl = pubkey(0x9a, pub); CHECK(shim_verify_ecdsa(256, pub, pl, d32, sizeof(d32), sig, sl));
    CHECK(ops->sign(0x9c, d48, sizeof(d48), sig, sizeof(sig), &sl) == VK_PIV_OK);
    pl = pubkey(0x9c, pub); CHECK(shim_verify_ecdsa(384, pub, pl, d48, sizeof(d48), sig, sl));
}
static void test_sign_errors(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); uint8_t d[32] = {0}, sig[256]; size_t len;
    CHECK(sign32(0x9a, sig, &len) == VK_PIV_NOT_READY); login();
    CHECK(ops->sign(0x9d, d, sizeof(d), sig, sizeof(sig), &len) == VK_PIV_NOT_FOUND);
    CHECK(ops->sign(0x9a, d, sizeof(d) - 1, sig, sizeof(sig), &len) == VK_PIV_BAD_ARG);
}
static void test_admin_ec(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P384, false);
    uint8_t d[48] = {7}, sig[256], pub[256]; size_t len, n;
    CHECK(vk_piv_store_admin_sign(SHIM_VEK, 0x9a, d, 32, sig, sizeof(sig), &len) == VK_PIV_OK);
    n = pubkey(0x9a, pub); CHECK(shim_verify_ecdsa(256, pub, n, d, 32, sig, len));
    CHECK(vk_piv_store_admin_sign(SHIM_VEK, 0x9c, d, 48, sig, sizeof(sig), &len) == VK_PIV_OK);
    n = pubkey(0x9c, pub); CHECK(shim_verify_ecdsa(384, pub, n, d, 48, sig, len));
    CHECK(ops->pin_session() == 0 && sign32(0x9a, sig, &len) == VK_PIV_NOT_READY);
    CHECK(vk_piv_store_admin_sign(SHIM_OTHER_VEK, 0x9a, d, 32, sig, sizeof(sig), &len) == VK_PIV_DENIED);
}
static void test_rsa(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_RSA2048, false); login(); uint8_t n[256], block[256] = {0}, sig[256], back[256];
    size_t len = pubkey(0x9a, n); CHECK(len == 256); for (int i = 1; i < 256; ++i) block[i] = (uint8_t)i;
    CHECK(ops->sign(0x9a, block, sizeof(block), sig, sizeof(sig), &len) == VK_PIV_OK && len == 256);
    CHECK(shim_rsa_public(n, sig, back) && memcmp(back, block, sizeof(block)) == 0);
    uint8_t ff[256]; memset(ff, 0xff, sizeof(ff));
    CHECK(ops->sign(0x9a, ff, sizeof(ff), sig, sizeof(sig), &len) == VK_PIV_BAD_ARG);
    uint8_t d[32], decoded[256]; for (int i = 0; i < 32; ++i) d[i] = (uint8_t)(i + 1);
    CHECK(vk_piv_store_admin_sign(SHIM_VEK, 0x9a, d, sizeof(d), sig, sizeof(sig), &len) == VK_PIV_OK && len == 256);
    CHECK(shim_rsa_public(n, sig, decoded) && decoded[0] == 0 && decoded[1] == 1 && decoded[2] == 0xff);
    CHECK(memcmp(decoded + 256 - sizeof(d), d, sizeof(d)) == 0);
}
static void ecdh_case(uint8_t alg, size_t n) {
    fixture(); gen(0x9d, alg, false); login();
    uint8_t priv[48], peer[97], card[97], got[48], want[48]; size_t len = 0;
    CHECK((n == 32 ? vk_crypto_p256_keypair(priv, peer) : vk_crypto_p384_keypair(priv, peer)) == ESP_OK);
    CHECK(vk_piv_store_get_pubkey(0x9d, card, sizeof(card), &len) == VK_PIV_OK && len == 2 * n + 1);
    if (len == 0) return;
    CHECK((n == 32 ? vk_crypto_p256_ecdh(priv, card, want) : vk_crypto_p384_ecdh(priv, card, want)) == ESP_OK);
    CHECK(ops->ecdh(0x9d, peer, 2 * n + 1, got, n, &len) == VK_PIV_OK && len == n && memcmp(got, want, n) == 0);
    peer[10] ^= 1; CHECK(ops->ecdh(0x9d, peer, 2 * n + 1, got, n, &len) == VK_PIV_BAD_ARG);
}
static void test_ecdh(void) { ecdh_case(VK_PIV_ALG_P256, 32); ecdh_case(VK_PIV_ALG_P384, 48); }
static void test_ecdh_touch(void) {
    fixture(); gen(0x9d, VK_PIV_ALG_P256, true); login(); uint8_t priv[32], peer[65], out[32]; size_t len;
    CHECK(vk_crypto_p256_keypair(priv, peer) == ESP_OK); int n = shim_notify_count();
    CHECK(ops->ecdh(0x9d, peer, sizeof(peer), out, sizeof(out), &len) == VK_PIV_OK && shim_touch_count() == 1);
    CHECK(shim_notify_count() > n); int m = shim_notify_count(); shim_touch_result(false); n = shim_crypto_ops();
    CHECK(ops->ecdh(0x9d, peer, sizeof(peer), out, sizeof(out), &len) == VK_PIV_TOUCH_TIMEOUT && shim_crypto_ops() == n);
    CHECK(shim_notify_count() > m);
}
static void test_touch(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, true); login(); uint8_t sig[256]; size_t len;
    shim_touch_result(true); int n = shim_touch_count(); int m = shim_notify_count();
    CHECK(sign32(0x9a, sig, &len) == VK_PIV_OK); CHECK(shim_touch_count() == n + 1 && shim_notify_count() > m);
    CHECK(shim_touch_timeout_ms() == 15000 && shim_touch_cyan()); m = shim_notify_count(); shim_touch_result(false); n = shim_crypto_ops(); len = 0;
    CHECK(sign32(0x9a, sig, &len) == VK_PIV_TOUCH_TIMEOUT); CHECK(len == 0 && shim_crypto_ops() == n && shim_notify_count() > m);
}
static void test_touch_bypass(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P256, true); login();
    uint8_t d[32] = {0}, sig[256]; size_t len; int n = shim_touch_count();
    CHECK(sign32(0x9a, sig, &len) == VK_PIV_OK && shim_touch_count() == n);
    CHECK(vk_piv_store_admin_sign(SHIM_VEK, 0x9c, d, sizeof(d), sig, sizeof(sig), &len) == VK_PIV_OK);
    CHECK(shim_touch_count() == n);
}
static void test_overwrite(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); uint8_t old[256], new[256], cert[4] = {0x30,2,5,0}; size_t len;
    size_t oldn = pubkey(0x9a, old); CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_BAD_ARG);
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, true) == VK_PIV_OK);
    uint8_t d[32] = {0}, sig[256]; login(); CHECK(status().job == VK_PIV_JOB_RUNNING);
    CHECK(sign32(0x9a, sig, &len) == VK_PIV_OK && shim_verify_ecdsa(256, old, oldn, d, sizeof(d), sig, len));
    CHECK(shim_run_tasks() == 1); size_t newn = pubkey(0x9a, new);
    CHECK(newn == oldn && memcmp(old, new, oldn) != 0);
    CHECK(ops->read_cert(0x9a, cert, sizeof(cert), &len) == VK_PIV_NOT_FOUND);
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(ops->read_cert(0x9a, cert, sizeof(cert), &len) == VK_PIV_NOT_FOUND);
}
static void test_certs(void) {
    fixture(); uint8_t der[304], out[304], long_der[2801] = {0}; der[0] = 0x30; der[1] = 0x82; der[2] = 0x01; der[3] = 0x2c;
    for (int i = 4; i < 304; ++i) der[i] = (uint8_t)i;
    size_t len;
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, der, sizeof(der)) == VK_PIV_OK);
    CHECK(ops->read_cert(0x9a, out, sizeof(out), &len) == VK_PIV_OK && len == sizeof(der) && memcmp(out, der, sizeof(der)) == 0);
    vk_piv_status_t s = status(); CHECK(s.slots[0].has_cert && s.slots[0].cert_len == sizeof(der));
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(ops->read_cert(0x9a, out, sizeof(out), &len) == VK_PIV_OK && memcmp(out, der, sizeof(der)) == 0);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9c, der, sizeof(der)) == VK_PIV_OK);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9d, long_der, sizeof(long_der)) == VK_PIV_BAD_ARG);
    CHECK(ops->read_cert(0x9d, out, sizeof(out), &len) == VK_PIV_NOT_FOUND);
}
static void test_delete(void) {
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P256, false); uint8_t cert[4] = {0x30,2,5,0}, out[256]; size_t len;
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9c, cert, sizeof(cert)) == VK_PIV_OK); login();
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, true, false) == VK_PIV_OK);
    CHECK(ops->read_cert(0x9a, out, sizeof(out), &len) == VK_PIV_OK); CHECK(sign32(0x9a, out, &len) == VK_PIV_NOT_READY);
    login(); CHECK(sign32(0x9a, out, &len) == VK_PIV_NOT_FOUND);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9c, false, true) == VK_PIV_OK); CHECK(pubkey(0x9c, out) == 65);
    CHECK(ops->read_cert(0x9c, out, sizeof(out), &len) == VK_PIV_NOT_FOUND);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9c, false, false) == VK_PIV_BAD_ARG);
    CHECK(vk_piv_store_init() == ESP_OK); vk_piv_status_t s = status();
    CHECK(!s.slots[0].present && s.slots[0].has_cert && s.slots[1].present && !s.slots[1].has_cert);
}
static void test_records(void) {
    uint8_t rec[4096], sig[256]; size_t len; long n;
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); gen(0x9c, VK_PIV_ALG_P256, false);
    n = shim_file_read("piv_9c.key", rec, sizeof(rec)); CHECK(n > 0); if (n > 0) shim_file_write("piv_9a.key", rec, (size_t)n);
    (void)vk_piv_store_init(); login(); CHECK(sign32(0x9a, sig, &len) != VK_PIV_OK);
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); n = shim_file_read("piv_9a.key", rec, sizeof(rec)); CHECK(n > 0);
    if (n > 0) { rec[n - 1] ^= 1; shim_file_write("piv_9a.key", rec, (size_t)n); }
    (void)vk_piv_store_init(); login(); CHECK(sign32(0x9a, sig, &len) != VK_PIV_OK);
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); CHECK(shim_file_read("piv_9a.key", rec, 10) == 10);
    shim_file_write("piv_9a.key", rec, 10);
    CHECK(vk_piv_store_init() == ESP_OK); login(); CHECK(sign32(0x9a, sig, &len) != VK_PIV_OK);
}
static void test_record_bytes(void) {
    uint8_t rec[4096], sig[256]; size_t len;
    fixture(); gen(0x9a, VK_PIV_ALG_P256, true); long n = shim_file_read("piv_9a.key", rec, sizeof(rec)); CHECK(n > 0);
    for (long off = 0; off < n; ++off) {
        rec[off] ^= 1; shim_file_write("piv_9a.key", rec, (size_t)n); rec[off] ^= 1;
        CHECK(vk_piv_store_init() == ESP_OK); login(); vk_piv_res_t r = sign32(0x9a, sig, &len);
        if (r == VK_PIV_OK) printf("byte %ld of the record is not protected\n", off);
        CHECK(r != VK_PIV_OK);
    }
    shim_file_write("piv_9a.key", rec, n > 0 ? (size_t)n : 0);
    CHECK(vk_piv_store_init() == ESP_OK); login(); CHECK(sign32(0x9a, sig, &len) == VK_PIV_OK);
}
static void test_no_space(void) {
    uint8_t cert[4] = {0x30,2,5,0}, out[256]; size_t len;
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    int ops_before = shim_crypto_ops(); shim_set_free_bytes(VK_PIV_MIN_FREE - 1); CHECK(!vk_piv_store_has_space());
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P384, false, true) == VK_PIV_NO_SPACE);
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9c, VK_PIV_ALG_P256, false, false) == VK_PIV_NO_SPACE);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9c, cert, sizeof(cert)) == VK_PIV_NO_SPACE);
    CHECK(shim_run_tasks() == 0 && shim_crypto_ops() == ops_before && !shim_mutex_held());
    vk_piv_status_t s = status(); CHECK(s.job == VK_PIV_JOB_DONE && s.slots[0].alg == VK_PIV_ALG_P256 && s.slots[0].has_cert);
    CHECK(!s.slots[1].present && !s.slots[1].has_cert);
    login(); CHECK(sign32(0x9a, out, &len) == VK_PIV_OK);                               /* The card stays usable */
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, true, true) == VK_PIV_OK);                /* and can be cleaned up */
    shim_set_free_bytes(VK_PIV_MIN_FREE); gen(0x9a, VK_PIV_ALG_P256, false);
}
static void test_write_failure(void) {
    uint8_t cert[4] = {0x30,2,5,0}, other[4] = {0x30,2,5,1}, before[256], after[256], out[256]; size_t len;
    fixture(); gen(0x9a, VK_PIV_ALG_P256, false); CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    size_t n = pubkey(0x9a, before);
    shim_file_fail_next_write(); CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, other, sizeof(other)) == VK_PIV_FAIL);
    CHECK(!shim_file_exists("piv.tmp"));
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, true) == VK_PIV_OK);
    shim_file_fail_next_write(); CHECK(shim_run_tasks() == 1); CHECK(status().job == VK_PIV_JOB_FAILED);
    CHECK(!shim_file_exists("piv.tmp")); CHECK(vk_piv_store_init() == ESP_OK);          /* The old key and certificate survive a restart */
    CHECK(pubkey(0x9a, after) == n && memcmp(before, after, n) == 0); login(); CHECK(sign32(0x9a, out, &len) == VK_PIV_OK);
    CHECK(ops->read_cert(0x9a, out, sizeof(out), &len) == VK_PIV_OK && len == sizeof(cert) && memcmp(out, cert, len) == 0);
}
int main(void) {
    test_generate(); test_pubkeys(); test_sign_ec(); test_sign_errors(); test_admin_ec(); test_rsa(); test_ecdh(); test_ecdh_touch();
    test_touch(); test_touch_bypass(); test_overwrite(); test_certs(); test_delete(); test_records(); test_record_bytes();
    test_no_space(); test_write_failure();
    printf("test_store_keys: %d failure(s)\n", shim_failures); return shim_failures != 0;
}
