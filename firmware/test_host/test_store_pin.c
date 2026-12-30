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
static void fresh(void) {
    shim_reset(); CHECK(vk_piv_store_init() == ESP_OK); ops = vk_piv_store_ops();
}
static void setup(void) { fresh(); CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK); }
static vk_piv_status_t status(const uint8_t *vek) {
    vk_piv_status_t s; CHECK(vk_piv_store_get_status(vek, &s) == VK_PIV_OK); return s;
}
static uint8_t counter(const char *key) {
    uint8_t v = 0; CHECK(shim_nvs_get_u8(key, &v)); return v;
}
static vk_piv_res_t verify(const uint8_t *pin, uint8_t *retries) { return ops->verify_pin(pin, retries); }
static void block_pin(void) {
    setup(); uint8_t r;
    for (int i = 0; i < 5; ++i) (void)verify(WRONG, &r);
}
static void test_fresh(void) {
    fresh(); uint8_t r = 0; CHECK(!ops->configured()); CHECK(!status(SHIM_VEK).configured);
    CHECK(verify(PIN, &r) == VK_PIV_NOT_READY);
}
static void test_setup(void) {
    setup(); vk_piv_status_t s = status(SHIM_VEK); uint8_t g1[16], g2[16], zero[16] = {0};
    CHECK(ops->configured() && s.configured && s.manageable);
    CHECK(ops->pin_retries() == 5 && ops->puk_retries() == 3 && ops->pin_session() == 0);
    CHECK(s.pin_retries == 5 && s.puk_retries == 3);
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_BAD_ARG);
    CHECK(ops->guid(g1) == VK_PIV_OK && memcmp(g1, zero, 16) != 0);
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(ops->configured());
    uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK); CHECK(ops->guid(g2) == VK_PIV_OK);
    CHECK(memcmp(g1, g2, 16) == 0);
}
static void test_verify(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK && r == 5);
    uint32_t first = ops->pin_session(); CHECK(first != 0);
    CHECK(verify(PIN, &r) == VK_PIV_OK); CHECK(ops->pin_session() != 0 && ops->pin_session() != first);
}
static void test_wrong_pin(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK);
    CHECK(verify(WRONG, &r) == VK_PIV_BAD_SECRET && r == 4 && ops->pin_session() == 0);
    CHECK(counter("piv_pin_r") == 4); CHECK(verify(PIN, &r) == VK_PIV_OK && counter("piv_pin_r") == 5);
}
static bool hook_ran;
static const char *spent_key;
static uint8_t spent_value;
static void spent_hook(void) { uint8_t v; hook_ran = true; CHECK(shim_nvs_get_u8(spent_key, &v) && v == spent_value); }
static void expect_spent(const char *key, uint8_t value) {
    spent_key = key; spent_value = value; hook_ran = false; shim_crypto_hook(spent_hook);
}
static void test_spent_before_compare(void) {
    setup(); expect_spent("piv_pin_r", 4); uint8_t r;
    CHECK(verify(PIN, &r) == VK_PIV_OK && counter("piv_pin_r") == 5); CHECK(hook_ran);
    expect_spent("piv_pin_r", 4); CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_OK); CHECK(hook_ran);
    expect_spent("piv_puk_r", 2); CHECK(ops->unblock_pin(PUK, PIN, &r) == VK_PIV_OK); CHECK(hook_ran);
    expect_spent("piv_puk_r", 2); CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_OK); CHECK(hook_ran);
    CHECK(counter("piv_pin_r") == 5 && counter("piv_puk_r") == 3);
}
static void test_nvs_failure(void) {
    setup(); shim_nvs_fail_commits(true); int before = shim_crypto_ops(); uint8_t r;
    CHECK(verify(PIN, &r) == VK_PIV_FAIL); CHECK(shim_crypto_ops() == before && ops->pin_session() == 0);
    CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_FAIL); CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_FAIL);
    CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_FAIL); CHECK(shim_crypto_ops() == before);
    shim_nvs_fail_commits(false); CHECK(verify(PIN, &r) == VK_PIV_OK);
}
static void test_blocked(void) {
    setup(); uint8_t r;
    for (int i = 0; i < 5; ++i) CHECK(verify(WRONG, &r) == VK_PIV_BAD_SECRET && r == 4 - i);
    int before = shim_crypto_ops(); CHECK(verify(PIN, &r) == VK_PIV_BLOCKED && shim_crypto_ops() == before);
    CHECK(vk_piv_store_init() == ESP_OK); before = shim_crypto_ops();
    CHECK(verify(PIN, &r) == VK_PIV_BLOCKED && shim_crypto_ops() == before);
}
static void test_unblock(void) {
    block_pin(); uint8_t r; CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_OK);
    CHECK(ops->pin_retries() == 5 && ops->puk_retries() == 3 && ops->pin_session() == 0);
    CHECK(counter("piv_pin_r") == 5 && counter("piv_puk_r") == 3);
    CHECK(verify(NEW_PIN, &r) == VK_PIV_OK); CHECK(verify(PIN, &r) != VK_PIV_OK);
}
static void test_unblock_wrong(void) {
    block_pin(); uint8_t r;
    for (int i = 0; i < 3; ++i) CHECK(ops->unblock_pin(WRONG, NEW_PIN, &r) == VK_PIV_BAD_SECRET && r == 2 - i);
    CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_BLOCKED);
}
static void test_unblock_session(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK);
    CHECK(ops->unblock_pin(WRONG, NEW_PIN, &r) == VK_PIV_BAD_SECRET && r == 2 && ops->pin_session() == 0);
    CHECK(verify(PIN, &r) == VK_PIV_OK); uint32_t session = ops->pin_session();
    CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_OK && session != 0 && ops->pin_session() == session);
    CHECK(counter("piv_pin_r") == 5 && counter("piv_puk_r") == 3);
    for (int i = 0; i < 3; ++i) CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET);
    int before = shim_crypto_ops();
    CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_BLOCKED); CHECK(ops->unblock_pin(PUK, PIN, &r) == VK_PIV_BLOCKED);
    CHECK(shim_crypto_ops() == before && ops->pin_session() == session);
}
static void bad_meta(const uint8_t *meta, size_t len) {
    uint8_t r; shim_file_write("piv_meta.bin", meta, len);
    CHECK(vk_piv_store_init() == ESP_OK && !ops->configured()); CHECK(verify(PIN, &r) == VK_PIV_NOT_READY);
}
static size_t set_iterations(uint8_t *meta, size_t n, uint32_t from, uint32_t to) {
    size_t found = 0;
    for (size_t i = 0; i + 4 <= n; ++i) if (memcmp(meta + i, &from, 4) == 0) { memcpy(meta + i, &to, 4); ++found; }
    return found;
}
static void test_bad_meta(void) {
    setup(); uint8_t meta[1024], r; long n = shim_file_read("piv_meta.bin", meta, sizeof(meta));
    CHECK(n > 10 && n < (long)sizeof(meta)); if (n <= 10) return;
    size_t len = (size_t)n;
    bad_meta(meta, 10); bad_meta(meta, len - 1); bad_meta(meta, 0);
    meta[0] ^= 1; bad_meta(meta, len); meta[0] ^= 1;
    CHECK(set_iterations(meta, len, 100000, 9999) > 0); bad_meta(meta, len);
    CHECK(set_iterations(meta, len, 9999, 200001) > 0); bad_meta(meta, len);
    CHECK(set_iterations(meta, len, 200001, 100000) > 0); shim_file_write("piv_meta.bin", meta, len);
    CHECK(vk_piv_store_init() == ESP_OK && verify(PIN, &r) == VK_PIV_OK);
}
static void test_change_pin(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK); uint32_t old = ops->pin_session();
    CHECK(ops->change_pin(PIN, NEW_PIN, &r) == VK_PIV_OK);
    CHECK(ops->pin_session() != 0 && ops->pin_session() != old);
    CHECK(vk_piv_store_init() == ESP_OK); CHECK(verify(NEW_PIN, &r) == VK_PIV_OK);
}
static void test_change_pin_wrong(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK);
    CHECK(ops->change_pin(WRONG, NEW_PIN, &r) == VK_PIV_BAD_SECRET && r == 4 && ops->pin_session() == 0);
}
static void test_change_puk(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK); uint32_t session = ops->pin_session();
    CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_OK && ops->pin_session() == session);
    for (int i = 0; i < 5; ++i) (void)verify(WRONG, &r);
    CHECK(ops->unblock_pin(NEW_PUK, NEW_PIN, &r) == VK_PIV_OK);
    fresh(); CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK);
    CHECK(ops->change_puk(PUK, NEW_PUK, &r) == VK_PIV_OK && ops->pin_session() == 0);
}
static void test_change_puk_wrong(void) {
    setup(); uint8_t r; CHECK(ops->change_puk(WRONG, NEW_PUK, &r) == VK_PIV_BAD_SECRET && r == 2);
}
static void test_admin(void) {
    setup(); uint8_t r; CHECK(verify(PIN, &r) == VK_PIV_OK);
    CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_OK);
    CHECK(ops->pin_session() == 0 && counter("piv_pin_r") == 5);
    CHECK(verify(NEW_PIN, &r) == VK_PIV_OK);
    block_pin(); CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_OK && counter("piv_pin_r") == 5);
    CHECK(verify(NEW_PIN, &r) == VK_PIV_OK); CHECK(verify(PIN, &r) == VK_PIV_BAD_SECRET);
}
static void test_admin_puk(void) {
    setup(); uint8_t r;
    for (int i = 0; i < 3; ++i) (void)ops->unblock_pin(WRONG, NEW_PIN, &r);
    CHECK(vk_piv_store_admin_set_puk(SHIM_VEK, NEW_PUK) == VK_PIV_OK && counter("piv_puk_r") == 3);
    CHECK(ops->unblock_pin(PUK, NEW_PIN, &r) == VK_PIV_BAD_SECRET);
    CHECK(ops->unblock_pin(NEW_PUK, NEW_PIN, &r) == VK_PIV_OK && verify(NEW_PIN, &r) == VK_PIV_OK);
}
static void test_admin_denied(void) {
    setup(); uint8_t r;
    CHECK(vk_piv_store_admin_set_pin(SHIM_OTHER_VEK, NEW_PIN) == VK_PIV_DENIED);
    CHECK(vk_piv_store_admin_set_puk(SHIM_OTHER_VEK, NEW_PUK) == VK_PIV_DENIED);
    CHECK(verify(PIN, &r) == VK_PIV_OK);
}
static void test_self_test_gate(void) {
    setup(); shim_piv_ok(false); uint8_t r;
    CHECK(vk_piv_store_init() == ESP_OK && !ops->configured());
    CHECK(verify(PIN, &r) == VK_PIV_FAIL);
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_FAIL);
    CHECK(vk_piv_store_admin_set_pin(SHIM_VEK, NEW_PIN) == VK_PIV_FAIL);
}
static void test_setup_no_space(void) {
    shim_reset(); CHECK(vk_piv_store_init() == ESP_OK); ops = vk_piv_store_ops();
    int before = shim_crypto_ops(); shim_set_free_bytes(VK_PIV_MIN_FREE - 1);
    CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_NO_SPACE);
    CHECK(!ops->configured() && shim_crypto_ops() == before && !shim_file_exists("piv_meta.bin"));
    shim_set_free_bytes(VK_PIV_MIN_FREE); CHECK(vk_piv_store_setup(SHIM_VEK, PIN, PUK) == VK_PIV_OK);
}
int main(void) {
    test_fresh(); test_setup(); test_verify(); test_wrong_pin(); test_spent_before_compare(); test_nvs_failure();
    test_blocked(); test_unblock(); test_unblock_wrong(); test_unblock_session(); test_bad_meta(); test_change_pin(); test_change_pin_wrong();
    test_change_puk(); test_change_puk_wrong(); test_admin(); test_admin_puk(); test_admin_denied(); test_self_test_gate();
    test_setup_no_space();
    printf("test_store_pin: %d failure(s)\n", shim_failures); return shim_failures != 0;
}
