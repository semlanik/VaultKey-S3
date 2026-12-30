#include <stdio.h>
#include <string.h>
#include "esp_timer.h"
#include "test_shim.h"
#include "vk_piv_store.h"
static const uint8_t PIN[8] = {'1','2','3','4','5','6',0xff,0xff};
static const uint8_t PUK[8] = {'1','2','3','4','5','6','7','8'};
static const uint8_t WRONG[8] = {'9','9','9','9','9','9',0xff,0xff};
static const uint8_t OTHER_PIN[8] = {'6','5','4','3','2','1',0xff,0xff};
static const uint8_t ADMIN_PIN[8] = {'7','7','7','7','7','7',0xff,0xff};
static const vk_piv_ops_t *ops;
static void fixture(void) {
    shim_reset(); CHECK(vk_piv_store_init() == ESP_OK); ops = vk_piv_store_ops();
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK);
}
static void login(void) { uint8_t r; CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); }
static void gen(bool touch) {
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, touch, false) == VK_PIV_OK); shim_run_tasks();
}
static vk_piv_res_t sign(void) {
    uint8_t digest[32] = {0}, sig[256]; size_t len;
    return ops->sign(0x9a, digest, sizeof(digest), sig, sizeof(sig), &len);
}
static void closed(void) { CHECK(ops->pin_session() == 0); CHECK(sign() == VK_PIV_NOT_READY); }
static vk_piv_status_t status(const uint8_t *vek) { vk_piv_status_t s; CHECK(vk_piv_store_get_status(vek, &s) == VK_PIV_OK); return s; }
static void lock_hook(void) { vk_piv_store_lock(); }
static void cancel_hook(void) { vk_piv_store_cancel_job(); }
static void admin_hook(void) { (void)vk_piv_store_admin_set_pin(SHIM_VEK, ADMIN_PIN); }
static void wrong_hook(void) { uint8_t r; (void)ops->verify_pin(WRONG, &r); }
static void touch_cancel_hook(void) { vk_piv_store_set_touch_cancel(true); }
static void delete_hook(void) { (void)vk_piv_store_delete(SHIM_VEK, 0x9a, true, false); }
static void lock_status_hook(void) { vk_piv_store_lock(); vk_piv_status_t s; (void)vk_piv_store_get_status(SHIM_VEK, &s); }
static void end_case(int n) {
    fixture(); gen(false); login(); CHECK(sign() == VK_PIV_OK);
    if (n == 0) ops->logout(); else if (n == 1) vk_piv_store_lock();
    else if (n == 2) CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, ADMIN_PIN) == VK_PIV_OK);
    else CHECK(vk_piv_store_reset() == VK_PIV_OK);
    closed();
}
static void test_session_end(void) { for (int i = 0; i < 4; ++i) end_case(i); }
static void test_idle(void) {
    fixture(); gen(false); login(); shim_advance_ms(299000); CHECK(ops->pin_session() != 0); CHECK(sign() == VK_PIV_OK);
    shim_advance_ms(299000); CHECK(ops->pin_session() != 0); shim_advance_ms(301000); closed();
}
static void test_vault_lock(void) {
    fixture(); gen(false); login(); shim_set_vek(NULL); uint8_t r;
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); CHECK(sign() == VK_PIV_OK);
}
static void test_verify_race(void) {
    fixture(); shim_crypto_hook(lock_hook); uint8_t r; CHECK(ops->verify_pin(PIN, &r) == VK_PIV_BUSY); CHECK(ops->pin_session() == 0);
    CHECK(shim_nvs_get_u8("piv_pin_r", &r) && (r == 4 || r == 5)); CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK && r == 5);
    CHECK(shim_nvs_get_u8("piv_pin_r", &r) && r == 5);
}
static void test_sign_race(void) {
    fixture(); gen(false); login(); shim_crypto_hook(lock_hook); vk_piv_res_t r = sign();
    CHECK(r != VK_PIV_OK || ops->pin_session() == 0); CHECK(ops->pin_session() == 0);
}
static void test_pin_race(void) {
    fixture(); shim_crypto_hook(admin_hook); uint8_t r; CHECK(ops->change_pin(PIN, OTHER_PIN, &r) == VK_PIV_BUSY);
    CHECK(ops->verify_pin(ADMIN_PIN, &r) == VK_PIV_OK); CHECK(ops->verify_pin(OTHER_PIN, &r) != VK_PIV_OK);
}
static void test_parallel_wrong(void) {
    fixture(); shim_crypto_hook(wrong_hook); uint8_t r; (void)ops->verify_pin(WRONG, &r);
    CHECK(shim_nvs_get_u8("piv_pin_r", &r) && r == 3);
}
static void test_hook_deadlock(void) { fixture(); shim_crypto_hook(lock_status_hook); uint8_t r; (void)ops->verify_pin(PIN, &r); }
static void test_touch_lock(void) {
    fixture(); gen(true); login(); shim_touch_result(false); shim_touch_hook(lock_hook);
    int64_t t = esp_timer_get_time(); int ops0 = shim_crypto_ops(), n = shim_notify_count();
    CHECK(sign() != VK_PIV_OK); CHECK(esp_timer_get_time() == t); CHECK(shim_crypto_ops() == ops0); CHECK(shim_touch_count() == 1); CHECK(shim_notify_count() > n);
}
static void test_touch_cancel(void) {
    fixture(); gen(true); login(); shim_touch_hook(touch_cancel_hook); int n = shim_notify_count();
    CHECK(sign() == VK_PIV_TOUCH_TIMEOUT); CHECK(ops->pin_session() != 0); CHECK(shim_notify_count() > n);
    vk_piv_store_set_touch_cancel(false); n = shim_notify_count(); CHECK(sign() == VK_PIV_OK); CHECK(shim_notify_count() > n);
}
static void test_touch_delete(void) {
    fixture(); gen(true); login(); shim_touch_hook(delete_hook); int n = shim_notify_count();
    CHECK(sign() != VK_PIV_OK); CHECK(shim_notify_count() > n);
}
static void test_job_busy(void) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9c, VK_PIV_ALG_P256, false, false) == VK_PIV_BUSY); CHECK(status(SHIM_VEK).job == VK_PIV_JOB_RUNNING);
}
static void test_job_cancel(void) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
    vk_piv_store_cancel_job();
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_BUSY); shim_run_tasks(); vk_piv_status_t s = status(SHIM_VEK);
    CHECK(s.job == VK_PIV_JOB_FAILED && !s.slots[0].present); CHECK(!shim_file_exists("piv_9a.key"));
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
}
static void test_job_cancel_hook(void) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
    shim_crypto_hook(cancel_hook); shim_run_tasks(); vk_piv_status_t s = status(SHIM_VEK);
    CHECK(s.job == VK_PIV_JOB_FAILED && !s.slots[0].present); CHECK(!shim_file_exists("piv_9a.key"));
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
}
static void test_job_cancel_rsa(void) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_RSA2048, false, false) == VK_PIV_OK);
    shim_crypto_hook(cancel_hook); shim_run_tasks(); vk_piv_status_t s = status(SHIM_VEK);
    CHECK(shim_rsa_aborts() == 1); CHECK(s.job == VK_PIV_JOB_FAILED && !s.slots[0].present);
}
static void test_job_cancel_overwrite(void) {
    fixture(); gen(false); uint8_t cert[16] = {0x30,14}, pub[65], oldpub[65], oldcert[256]; size_t pl, cl, nl;
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(vk_piv_store_get_pubkey(0x9a, oldpub, sizeof(oldpub), &pl) == VK_PIV_OK); CHECK(ops->read_cert(0x9a, oldcert, sizeof(oldcert), &cl) == VK_PIV_OK);
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, true) == VK_PIV_OK); shim_crypto_hook(cancel_hook); shim_run_tasks();
    CHECK(vk_piv_store_get_pubkey(0x9a, pub, sizeof(pub), &nl) == VK_PIV_OK); CHECK(nl == pl && memcmp(pub, oldpub, pl) == 0);
    CHECK(ops->read_cert(0x9a, cert, sizeof(cert), &nl) == VK_PIV_OK && nl == cl && memcmp(cert, oldcert, cl) == 0);
}
static void bad_vek_job(const uint8_t *vek) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
    shim_set_vek(vek); shim_run_tasks(); vk_piv_status_t s = status(SHIM_VEK); CHECK(s.job == VK_PIV_JOB_FAILED && !s.slots[0].present);
}
static void test_job_vek(void) { bad_vek_job(NULL); bad_vek_job(SHIM_OTHER_VEK); }
static void test_job_reset(void) {
    fixture(); CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) == VK_PIV_OK);
    CHECK(vk_piv_store_reset() == VK_PIV_OK); shim_run_tasks(); CHECK(!shim_file_exists("piv_9a.key"));
}
static void test_wrong_vek(void) {
    fixture(); gen(false); login(); shim_set_vek(SHIM_OTHER_VEK); vk_piv_status_t s = status(SHIM_OTHER_VEK); CHECK(s.configured && !s.manageable); uint8_t cert[2] = {0x30, 0};
    CHECK(vk_piv_store_generate_start(SHIM_OTHER_VEK, 0x9c, VK_PIV_ALG_P256, false, false) == VK_PIV_DENIED);
    CHECK(vk_piv_store_put_cert(SHIM_OTHER_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_DENIED); CHECK(vk_piv_store_delete(SHIM_OTHER_VEK, 0x9a, true, false) == VK_PIV_DENIED);
    CHECK(vk_piv_store_admin_set_puk(SHIM_OTHER_VEK, PUK) == VK_PIV_DENIED); login(); CHECK(sign() == VK_PIV_OK);
}
static void test_reset_guid(void) {
    fixture(); gen(false); uint8_t cert[2] = {0x30, 0}, g1[16], g2[16], g3[16]; CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK); ops->guid(g1);
    CHECK(vk_piv_store_reset() == VK_PIV_OK); CHECK(!ops->configured());
    CHECK(!shim_file_exists("piv_meta.bin") && !shim_file_exists("piv_9a.key") && !shim_file_exists("piv_9a.crt")); uint8_t alg; CHECK(ops->slot_alg(0x9a, &alg) != VK_PIV_OK);
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK); ops->guid(g2); CHECK(memcmp(g1, g2, 16) != 0);
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(vk_piv_store_reset() == VK_PIV_OK); CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK);
    ops->guid(g3); CHECK(memcmp(g2, g3, 16) != 0);
}
int main(void) {
    test_session_end(); test_idle(); test_vault_lock(); test_verify_race(); test_sign_race(); test_pin_race();
    test_parallel_wrong(); test_hook_deadlock(); test_touch_lock(); test_touch_cancel(); test_touch_delete();
    test_job_busy(); test_job_cancel(); test_job_cancel_hook(); test_job_cancel_rsa(); test_job_cancel_overwrite(); test_job_vek();
    test_job_reset(); test_wrong_vek(); test_reset_guid(); printf("test_store_session: %d failure(s)\n", shim_failures); return shim_failures != 0;
}
