#include <stdio.h>
#include <string.h>
#include "test_shim.h"
#include "vk_piv_store.h"
static const uint8_t PIN[8] = {'1','2','3','4','5','6',0xff,0xff};
static const uint8_t PUK[8] = {'1','2','3','4','5','6','7','8'};
static const uint8_t WRONG[8] = {'9','9','9','9','9','9',0xff,0xff};
static const uint8_t NEW_PIN[8] = {'6','5','4','3','2','1',0xff,0xff};
static const uint8_t NEW_PUK[8] = {'8','7','6','5','4','3','2','1'};
static const vk_piv_ops_t *ops;
static int changes;
static bool last_configured;
static uint8_t cert[300];
static void on_change(void) {
    ++changes; CHECK(!shim_mutex_held()); last_configured = ops->configured();
}
static void fresh(void) {
    shim_reset(); CHECK(vk_piv_store_init() == ESP_OK); ops = vk_piv_store_ops();
    memset(cert, 0x30, sizeof(cert));
}
static void setup(void) {
    fresh(); vk_piv_store_set_changed_cb(on_change);
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK); changes = 0;
}
static void gen(uint8_t slot) {
    CHECK(vk_piv_store_generate_start(SHIM_VEK, slot, VK_PIV_ALG_P256, false, true) == VK_PIV_OK);
    shim_run_tasks();
}
static void check_tries(const char *key, uint8_t want) {   /* On flash: they must survive a power cut */
    uint8_t v = 0xff; CHECK(shim_nvs_get_u8(key, &v) && v == want);
}
static void check_guid(const uint8_t *id) {
    CHECK((id[6] & 0xf0) == 0x40); CHECK((id[8] & 0xc0) == 0x80);
}
static void cert_hook(void) { CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK); }
static void admin_pin_hook(void) { CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_OK); }
static void admin_puk_hook(void) { CHECK(vk_piv_store_admin_set_puk(SHIM_VEK, NEW_PUK) == VK_PIV_OK); }
static void reset_hook(void) { CHECK(vk_piv_store_reset() == VK_PIV_OK); }
static void test_fires_once(void) {
    fresh(); vk_piv_store_set_changed_cb(on_change); changes = 0;
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK && changes == 1 && last_configured); changes = 0;
    CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_OK && changes == 1); changes = 0;
    CHECK(vk_piv_store_admin_set_puk(SHIM_VEK, NEW_PUK) == VK_PIV_OK && changes == 1); changes = 0;
    gen(0x9a); CHECK(changes == 1); changes = 0;
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK && changes == 1); changes = 0;
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, false, true) == VK_PIV_OK && changes == 1); changes = 0;
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, true, false) == VK_PIV_OK && changes == 1); changes = 0;
    CHECK(vk_piv_store_reset() == VK_PIV_OK && changes == 1 && !last_configured); changes = 0;
    CHECK(vk_piv_store_reset() == VK_PIV_OK && changes == 1);    /* An erase always fires */
}
static void test_key_job(void) {
    setup();
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, true) == VK_PIV_OK);
    CHECK(changes == 0); shim_run_tasks(); CHECK(changes == 1); changes = 0;
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9c, VK_PIV_ALG_P256, false, true) == VK_PIV_OK);
    vk_piv_store_cancel_job(); shim_run_tasks(); CHECK(changes == 0);
}
static void test_refused(void) {
    setup();
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) != VK_PIV_OK && changes == 0);
    CHECK(vk_piv_store_admin_set_pin(SHIM_OTHER_VEK, NEW_PIN) == VK_PIV_DENIED && changes == 0);
    CHECK(vk_piv_store_put_cert(SHIM_OTHER_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_DENIED && changes == 0);
    CHECK(vk_piv_store_delete(SHIM_OTHER_VEK, 0x9a, true, true) == VK_PIV_DENIED && changes == 0);
    gen(0x9a); changes = 0;
    CHECK(vk_piv_store_generate_start(SHIM_VEK, 0x9a, VK_PIV_ALG_P256, false, false) != VK_PIV_OK && changes == 0);
    shim_set_free_bytes(0);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) != VK_PIV_OK && changes == 0);
    shim_set_free_bytes(1024 * 1024); shim_file_fail_next_write();
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) != VK_PIV_OK && changes == 0);
}
static void test_pc_operations(void) {
    setup(); uint8_t r;
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); CHECK(ops->verify_pin(WRONG, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_OK); CHECK(ops->change_pin(WRONG, NEW_PIN, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_OK); CHECK(ops->unblock_pin(WRONG, NEW_PIN, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_OK); CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET);
    CHECK(changes == 0);
}
static void test_session_ends(void) {
    setup(); uint8_t r;
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK && ops->pin_session() == 0);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); gen(0x9a); CHECK(ops->pin_session() == 0);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, true, false) == VK_PIV_OK && ops->pin_session() == 0);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK);
    CHECK(vk_piv_store_admin_set_puk(SHIM_VEK, NEW_PUK) == VK_PIV_OK && ops->pin_session() == 0);
}
static void test_card_id(void) {
    setup(); uint8_t a[16], b[16], c[16], d[16], e[16];
    CHECK(ops->guid(a) == VK_PIV_OK); gen(0x9a); CHECK(ops->guid(b) == VK_PIV_OK && memcmp(a, b, 16) != 0);
    gen(0x9a); CHECK(ops->guid(c) == VK_PIV_OK && memcmp(b, c, 16) != 0); memcpy(b, c, 16);    /* Same algorithm, other key */
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(ops->guid(c) == VK_PIV_OK && memcmp(b, c, 16) != 0);
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(ops->guid(d) == VK_PIV_OK && memcmp(c, d, 16) == 0);
    CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_OK);
    CHECK(vk_piv_store_admin_set_puk(SHIM_VEK, NEW_PUK) == VK_PIV_OK);
    CHECK(ops->guid(d) == VK_PIV_OK && memcmp(c, d, 16) == 0);
    cert[0] ^= 1; CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9a, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(ops->guid(d) == VK_PIV_OK && memcmp(c, d, 16) != 0);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, false, true) == VK_PIV_OK);
    CHECK(ops->guid(e) == VK_PIV_OK && memcmp(d, e, 16) != 0);
    uint8_t f[16], g[16], h[16];
    gen(0x9c); CHECK(ops->guid(f) == VK_PIV_OK && memcmp(e, f, 16) != 0);
    CHECK(vk_piv_store_put_cert(SHIM_VEK, 0x9d, cert, sizeof(cert)) == VK_PIV_OK);
    CHECK(ops->guid(g) == VK_PIV_OK && memcmp(f, g, 16) != 0);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9a, true, false) == VK_PIV_OK);
    CHECK(ops->guid(h) == VK_PIV_OK && memcmp(g, h, 16) != 0);
    CHECK(vk_piv_store_delete(SHIM_VEK, 0x9c, true, false) == VK_PIV_OK && vk_piv_store_delete(SHIM_VEK, 0x9d, false, true) == VK_PIV_OK);
    CHECK(ops->guid(h) == VK_PIV_OK && memcmp(a, h, 16) == 0);    /* Empty again: the ID of the empty card */
    check_guid(a); check_guid(b); check_guid(c); check_guid(d); check_guid(e);
}
static void test_change_during_pc_operation(void) {
    setup(); gen(0x9a); uint8_t r;
    shim_crypto_hook(cert_hook); CHECK(ops->verify_pin(PIN, &r) == VK_PIV_BUSY);
    CHECK(ops->pin_session() == 0 && ops->pin_retries() == 5 && ops->puk_retries() == 3);
    shim_crypto_hook(cert_hook); CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_BUSY);
    CHECK(ops->pin_session() == 0 && ops->pin_retries() == 5 && ops->puk_retries() == 3);
    shim_crypto_hook(cert_hook); CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_BUSY);
    CHECK(ops->pin_session() == 0 && ops->pin_retries() == 5 && ops->puk_retries() == 3);
    shim_crypto_hook(cert_hook); CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_BUSY);
    CHECK(ops->pin_session() == 0 && ops->pin_retries() == 5 && ops->puk_retries() == 3);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); CHECK(ops->change_puk(PUK, PUK, &r) == VK_PIV_OK);
}
/* The PC's new secret is sealed in a second PBKDF2 */
static void test_change_while_sealing(void) {
    setup(); uint8_t r;
    shim_crypto_hook_after(1, cert_hook); CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_BUSY);
    shim_crypto_hook_after(1, cert_hook); CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_BUSY);
    shim_crypto_hook_after(1, cert_hook); CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_BUSY);
    CHECK(changes == 3 && ops->pin_session() == 0);
    check_tries("piv_pin_r", 5); check_tries("piv_puk_r", 3);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK); CHECK(ops->change_puk(PUK, PUK, &r) == VK_PIV_OK);
}
static void test_wrong_secret_costs_a_try(void) {
    setup(); uint8_t r;
    shim_crypto_hook(cert_hook); CHECK(ops->verify_pin(WRONG, &r) == VK_PIV_BAD_SECRET && r == 4);
    shim_crypto_hook(cert_hook); CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET && r == 2);
    CHECK(changes == 2); check_tries("piv_pin_r", 4); check_tries("piv_puk_r", 2);
}
static void test_last_try(void) {
    setup(); gen(0x9a); uint8_t r;
    for (int i = 0; i < 4; ++i) CHECK(ops->verify_pin(WRONG, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->pin_retries() == 1); shim_crypto_hook(cert_hook);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_BUSY && ops->pin_retries() == 1); check_tries("piv_pin_r", 1);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK);
    for (int i = 0; i < 4; ++i) (void)ops->verify_pin(WRONG, &r);
    shim_crypto_hook(admin_puk_hook); CHECK(ops->verify_pin(PIN, &r) == VK_PIV_BUSY && ops->pin_retries() == 1);
    check_tries("piv_pin_r", 1);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_OK);
    setup(); gen(0x9a); CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET && ops->puk_retries() == 1);
    shim_crypto_hook(admin_pin_hook); CHECK(ops->unblock_pin(PUK, PIN, &r) == VK_PIV_BUSY);
    CHECK(ops->puk_retries() == 1); check_tries("piv_puk_r", 1); CHECK(ops->change_puk(PUK, PUK, &r) == VK_PIV_OK);
}
static void test_replaced_secret(void) {
    setup(); uint8_t r; shim_crypto_hook(admin_pin_hook);
    CHECK(ops->verify_pin(PIN, &r) == VK_PIV_BUSY && ops->pin_session() == 0 && ops->pin_retries() == 5);
    CHECK(ops->verify_pin(NEW_PIN, &r) == VK_PIV_OK);
}
static void test_erase_during_verify(void) {
    setup(); uint8_t r; shim_crypto_hook(reset_hook);
    CHECK(ops->verify_pin(PIN, &r) != VK_PIV_OK); CHECK(ops->pin_session() == 0); CHECK(!ops->configured());
}
int main(void) {
    test_fires_once(); test_key_job(); test_refused(); test_pc_operations(); test_session_ends();
    test_card_id(); test_change_during_pc_operation(); test_change_while_sealing();
    test_wrong_secret_costs_a_try(); test_last_try(); test_replaced_secret(); test_erase_during_verify();
    printf("test_store_card: %d failure(s)\n", shim_failures); return shim_failures != 0;
}
