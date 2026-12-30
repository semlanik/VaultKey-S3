#include "vk_piv_util.h"

#include <stdio.h>
#include <string.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)

static uint8_t buf[VK_PIV_CERT_MAX], input[VK_PIV_CERT_MAX];
static vk_piv_staging_t s = { .buf = buf };

static size_t der(uint8_t *b, size_t total)
{
    size_t h;
    b[0] = 0x30;
    if (total <= 129) { b[1] = (uint8_t)(total - 2); h = 2; }
    else if (total <= 258) { b[1] = 0x81; b[2] = (uint8_t)(total - 3); h = 3; }
    else { b[1] = 0x82; b[2] = (uint8_t)((total - 4) >> 8); b[3] = (uint8_t)(total - 4); h = 4; }
    memset(b + h, 0xA5, total - h);
    return h;
}

static void fresh(void) { s = (vk_piv_staging_t){ .buf = buf }; }
static int name_is(const char *got, const char *want) { return got && strcmp(got, want) == 0; }

static void start300(void)
{
    fresh(); der(input, 300);
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 300, input, 100) == VK_PIV_STAGE_MORE);
}

static void error_recovers(uint8_t slot, size_t off, size_t total, const uint8_t *data, size_t len)
{
    CHECK(vk_piv_staging_add(&s, slot, off, total, data, len) == VK_PIV_STAGE_ERROR);
    der(input, 300);
    CHECK(vk_piv_staging_add(&s, 0x9A, 100, 300, input + 100, 200) == VK_PIV_STAGE_ERROR);
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 300, input, 300) == VK_PIV_STAGE_COMPLETE);
}

static void test_der(void)
{
    static uint8_t b[VK_PIV_CERT_MAX + 1];
    size_t totals[] = { 2, 100, 129, 200, 258, 300, 2800 };
    for (size_t i = 0; i < sizeof(totals) / sizeof(totals[0]); i++) {
        der(b, totals[i]); CHECK(vk_piv_der_outer_ok(b, totals[i]));
    }
    der(b, 2801); CHECK(!vk_piv_der_outer_ok(b, 2801));
    der(b, 100);
    CHECK(!vk_piv_der_outer_ok(b, 99) && !vk_piv_der_outer_ok(b, 101));
    CHECK(!vk_piv_der_outer_ok(b, 0) && !vk_piv_der_outer_ok(b, 1));
    b[0] = 0x31; CHECK(!vk_piv_der_outer_ok(b, 100));
    der(b, 8); b[1] = 0x80; CHECK(!vk_piv_der_outer_ok(b, 8));
    b[1] = 0x83; b[2] = 0; b[3] = 0; b[4] = 3; CHECK(!vk_piv_der_outer_ok(b, 8));
    b[1] = 0x81; b[2] = 0x05; CHECK(!vk_piv_der_outer_ok(b, 8));
}

static void test_staging(void)
{
    der(input, 2800); fresh();
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 2800, input, 1024) == VK_PIV_STAGE_MORE);
    CHECK(vk_piv_staging_add(&s, 0x9A, 1024, 2800, input + 1024, 1024) == VK_PIV_STAGE_MORE);
    CHECK(vk_piv_staging_add(&s, 0x9A, 2048, 2800, input + 2048, 752) == VK_PIV_STAGE_COMPLETE);
    CHECK(memcmp(buf, input, 2800) == 0);
    der(input, 300); fresh();
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 300, input, 300) == VK_PIV_STAGE_COMPLETE);
    fresh(); der(input, 2800);
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 2800, input, 100) == VK_PIV_STAGE_MORE);
    der(input, 300);
    CHECK(vk_piv_staging_add(&s, 0x9C, 0, 300, input, 100) == VK_PIV_STAGE_MORE);
    CHECK(vk_piv_staging_add(&s, 0x9C, 100, 300, input + 100, 200) == VK_PIV_STAGE_COMPLETE);
    CHECK(memcmp(buf, input, 300) == 0);

    start300(); error_recovers(0x9A, 200, 300, input + 100, 50);
    start300(); error_recovers(0x9A, 50, 300, input + 50, 50);
    start300(); error_recovers(0x9C, 100, 300, input + 100, 50);
    start300(); error_recovers(0x9A, 100, 400, input + 100, 50);
    start300(); error_recovers(0x9A, 100, 300, input + 100, 0);
    start300(); error_recovers(0x9A, 100, 300, input + 100, 201);
    start300(); error_recovers(0x9A, 0, 0, input, 50);
    start300(); error_recovers(0x9A, 0, 2801, input, 50);
    fresh(); error_recovers(0x9A, 1, 300, input, 10);
    memset(input, 0xA5, 300); fresh(); error_recovers(0x9A, 0, 300, input, 300);

    start300(); vk_piv_staging_reset(&s);
    CHECK(s.buf == buf);
    CHECK(vk_piv_staging_add(&s, 0x9A, 100, 300, input + 100, 200) == VK_PIV_STAGE_ERROR);
    fresh(); der(input, 300);
    CHECK(vk_piv_staging_add(&s, 0x9A, 0, 300, input, 300) == VK_PIV_STAGE_COMPLETE);
}

static void test_rsa(void)
{
    uint8_t digest[32], expected[256], out[256];
    static const uint8_t prefix[] = { 0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48,
                                      0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
    for (size_t i = 0; i < 32; i++) digest[i] = (uint8_t)i;
    memset(expected, 0xFF, sizeof(expected));
    expected[0] = 0; expected[1] = 1; expected[204] = 0;
    memcpy(expected + 205, prefix, sizeof(prefix)); memcpy(expected + 224, digest, sizeof(digest));
    vk_piv_rsa_pkcs1_sha256(digest, out);
    CHECK(memcmp(out, expected, sizeof(out)) == 0);
}

static void test_status_and_names(void)
{
    CHECK(vk_piv_to_status(VK_PIV_OK) == 0); CHECK(vk_piv_to_status(VK_PIV_BAD_SECRET) == 2);
    CHECK(vk_piv_to_status(VK_PIV_BLOCKED) == 3); CHECK(vk_piv_to_status(VK_PIV_NOT_FOUND) == 5);
    CHECK(vk_piv_to_status(VK_PIV_NOT_READY) == 5); CHECK(vk_piv_to_status(VK_PIV_DENIED) == 1);
    CHECK(vk_piv_to_status(VK_PIV_TOUCH_TIMEOUT) == 6); CHECK(vk_piv_to_status(VK_PIV_BAD_ARG) == 7);
    CHECK(vk_piv_to_status(VK_PIV_BUSY) == 7); CHECK(vk_piv_to_status(VK_PIV_FAIL) == 8);
    CHECK(vk_piv_to_status(VK_PIV_NO_SPACE) == 9); CHECK(vk_piv_to_status((vk_piv_res_t)99) == 8);
    CHECK(vk_piv_slot_from_name("9a") == 0x9A && vk_piv_slot_from_name("9c") == 0x9C);
    CHECK(vk_piv_slot_from_name("9d") == 0x9D && name_is(vk_piv_slot_name(0x9A), "9a"));
    CHECK(name_is(vk_piv_slot_name(0x9C), "9c") && name_is(vk_piv_slot_name(0x9D), "9d"));
    CHECK(vk_piv_alg_from_name("p256") == 0x11 && vk_piv_alg_from_name("p384") == 0x14);
    CHECK(vk_piv_alg_from_name("rsa2048") == 0x07 && name_is(vk_piv_alg_name(0x11), "p256"));
    CHECK(name_is(vk_piv_alg_name(0x14), "p384") && name_is(vk_piv_alg_name(0x07), "rsa2048"));
    const char *bad[] = { NULL, "", "9A", "9e", "rsa" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(vk_piv_slot_from_name(bad[i]) == 0 && vk_piv_alg_from_name(bad[i]) == 0);
    }
    uint8_t unknown[] = { 0, 0x9E, 0x12 };
    for (size_t i = 0; i < sizeof(unknown); i++) {
        CHECK(vk_piv_slot_name(unknown[i]) == NULL && vk_piv_alg_name(unknown[i]) == NULL);
    }
}

int main(void)
{
    test_der(); test_staging(); test_rsa(); test_status_and_names();
    printf(s_fail ? "%d check(s) failed\n" : "piv_util: all tests passed\n", s_fail);
    return s_fail != 0;
}
