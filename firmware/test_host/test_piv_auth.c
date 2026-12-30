#include "piv_fake_ops.h"

static uint8_t ga_buf[600];

static size_t put_len(uint8_t *p, size_t n) {
    if (n < 128) { p[0] = (uint8_t)n; return 1; }
    if (n < 256) { p[0] = 0x81; p[1] = (uint8_t)n; return 2; }
    p[0] = 0x82; p[1] = (uint8_t)(n >> 8); p[2] = (uint8_t)n; return 3;
}
static uint16_t ga(uint8_t alg, uint8_t slot, uint8_t tag,
                   const uint8_t *in, size_t len, int order_swapped) {
    uint8_t body[600]; size_t b = 0, h;
    if (!order_swapped) { body[b++] = 0x82; body[b++] = 0; }
    body[b++] = tag; b += put_len(body + b, len);
    if (len) memcpy(body + b, in, len);
    b += len;
    if (order_swapped) { body[b++] = 0x82; body[b++] = 0; }
    ga_buf[0] = 0x7c; h = 1 + put_len(ga_buf + 1, b);
    memcpy(ga_buf + h, body, b);
    return piv_send(0x87, alg, slot, ga_buf, h + b);
}
static void setup(void) { piv_fake_reset(); CHECK(piv_select() == 0x9000); }
static void verify(void) {
    static const uint8_t pin[8] = {'1','2','3','4','5','6',0xff,0xff};
    CHECK(piv_send(0x20, 0x00, 0x80, pin, 8) == 0x9000);
}
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = (uint8_t)(i + 1); }
static void good_rsp(const uint8_t *head, size_t h, size_t total) {
    CHECK(fake_rsp_len == total); CHECK(memcmp(fake_rsp, head, h) == 0);
    CHECK(memcmp(fake_rsp + h, fake.out, fake.out_len) == 0);
}

static void test_no_pin(void) {
    uint8_t in[32]; fill(in, 32); const uint8_t slots[] = {0x9a, 0x9c, 0x9d};
    for (size_t i = 0; i < 3; ++i) {
        setup(); CHECK(ga(0x11, slots[i], 0x81, in, 32, 0) == 0x6982);
        CHECK(fake_rsp_len == 0);
        CHECK(fake.sign_calls == 0 || (fake.session == 0 && fake.last_slot == slots[i]));
    }
}
static void test_sign_success(void) {
    uint8_t in[32]; fill(in, 32); const uint8_t head[] = {0x7c,0x48,0x82,0x46};
    setup(); verify();
    CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == 0x9000); good_rsp(head, 4, 74);
    CHECK(fake.last_slot == 0x9a && fake.last_in_len == 32 && memcmp(fake.last_in, in, 32) == 0);
    CHECK(ga(0x11, 0x9a, 0x81, in, 32, 1) == 0x9000); good_rsp(head, 4, 74);
    CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == 0x9000); good_rsp(head, 4, 74);
}
static void test_sizes(void) {
    uint8_t in[48]; fill(in, 48);
    setup(); fake.alg_9a = 0x14; verify();
    CHECK(ga(0x14, 0x9a, 0x81, in, 48, 0) == 0x9000);
    CHECK(ga(0x14, 0x9a, 0x81, in, 32, 0) == 0x6a80); CHECK(fake.sign_calls == 1);
    setup(); verify();
    CHECK(ga(0x11, 0x9a, 0x81, in, 48, 0) == 0x6a80); CHECK(fake.sign_calls == 0);
}
static void test_rsa(void) {
    uint8_t in[256]; fill(in, 256);
    const uint8_t head[] = {0x7c,0x82,0x01,0x04,0x82,0x82,0x01,0x00};
    setup(); fake.alg_9a = 0x07; fake.out_len = 256; verify();
    CHECK(ga(0x07, 0x9a, 0x81, in, 256, 0) == 0x9000); good_rsp(head, 8, 264);
    CHECK(ga(0x07, 0x9a, 0x81, in, 255, 0) == 0x6a80); CHECK(fake.sign_calls == 1);
    setup(); fake.alg_9d = 0x07; fake.out_len = 256; verify();
    CHECK(ga(0x07, 0x9d, 0x81, in, 256, 0) == 0x9000); good_rsp(head, 8, 264);
}
static void test_auth_errors(void) {
    uint8_t in[32]; fill(in, 32);
    setup(); CHECK(ga(0x07, 0x9a, 0x81, in, 32, 0) == 0x6a86);
    setup(); fake.alg_9a = 0; CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == 0x6a88);
    setup(); CHECK(ga(0x11, 0x9e, 0x81, in, 32, 0) == 0x6a88);
    setup(); fake.configured = false; CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == 0x6a88);
}
static void test_9c(void) {
    uint8_t in[32], get[] = {0x5c,0x01,0x7e}; fill(in, 32);
    setup(); verify();
    (void)piv_send(0x20, 0x00, 0x80, NULL, 0); (void)piv_send(0xcb, 0x3f, 0xff, get, 3);
    CHECK(ga(0x11, 0x9c, 0x81, in, 32, 0) == 0x9000);
    CHECK(ga(0x11, 0x9c, 0x81, in, 32, 0) == 0x6982); CHECK(fake.sign_calls == 1);
    verify(); CHECK(ga(0x11, 0x9c, 0x81, in, 32, 0) == 0x9000);
    CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == 0x9000);
}
static uint16_t sign_9c(void) { uint8_t in[32]; fill(in, 32); return ga(0x11, 0x9c, 0x81, in, 32, 0); }
static void test_9c_renewal(void) {
    uint8_t in[31], pins[16] = {'1','2','3','4','5','6',0xff,0xff,'6','5','4','3','2','1',0xff,0xff};
    fill(in, 31);
    setup(); verify(); fake.sign_res = VK_PIV_TOUCH_TIMEOUT; CHECK(sign_9c() == 0x6982);
    fake.sign_res = VK_PIV_OK; CHECK(ga(0x11, 0x9c, 0x81, in, 31, 0) == 0x6a80);
    CHECK(sign_9c() == 0x9000); CHECK(sign_9c() == 0x6982);
    CHECK(piv_send(0x24, 0x00, 0x81, (const uint8_t *)"1234567887654321", 16) == 0x9000); CHECK(sign_9c() == 0x6982);
    CHECK(piv_send(0x24, 0x00, 0x80, pins, 16) == 0x9000); CHECK(sign_9c() == 0x9000); CHECK(sign_9c() == 0x6982);
    setup(); verify(); uint32_t id = fake.session; CHECK(sign_9c() == 0x9000);
    vk_piv_card_reset(); fake.next_session = 0; CHECK(piv_select() == 0x9000); verify();
    CHECK(fake.session == id); CHECK(sign_9c() == 0x9000);
}
static void test_ecdh(void) {
    uint8_t point[97]; fill(point, 97); point[0] = 0x04;
    const uint8_t h256[] = {0x7c,0x22,0x82,0x20}, h384[] = {0x7c,0x32,0x82,0x30};
    setup(); fake.out_len = 32; verify();
    CHECK(ga(0x11, 0x9d, 0x85, point, 65, 0) == 0x9000); good_rsp(h256, 4, 36);
    CHECK(fake.ecdh_calls == 1 && fake.sign_calls == 0);
    CHECK(ga(0x11, 0x9d, 0x85, point, 65, 1) == 0x9000); good_rsp(h256, 4, 36);
    CHECK(ga(0x11, 0x9d, 0x81, point, 32, 0) == 0x9000); CHECK(fake.sign_calls == 1);
    setup(); fake.alg_9d = 0x14; fake.out_len = 48; verify();
    CHECK(ga(0x14, 0x9d, 0x85, point, 97, 0) == 0x9000); good_rsp(h384, 4, 52);
    CHECK(fake.ecdh_calls == 1 && fake.sign_calls == 0);
}
static void test_ecdh_errors(void) {
    uint8_t point[97]; fill(point, 97); point[0] = 0x04;
    setup(); verify();
    CHECK(ga(0x11, 0x9a, 0x85, point, 65, 0) == 0x6a80);
    CHECK(ga(0x11, 0x9c, 0x85, point, 65, 0) == 0x6a80);
    CHECK(fake.ecdh_calls == 0 && fake.sign_calls == 0);
    setup(); fake.alg_9d = 0x07; verify();
    CHECK(ga(0x07, 0x9d, 0x85, point, 65, 0) == 0x6a80); CHECK(fake.ecdh_calls == 0);
    setup(); verify();
    CHECK(ga(0x11, 0x9d, 0x85, point, 64, 0) == 0x6a80);
    point[0] = 0x02; CHECK(ga(0x11, 0x9d, 0x85, point, 65, 0) == 0x6a80);
    CHECK(fake.ecdh_calls == 0 && fake.sign_calls == 0);
}
static void test_store_errors(void) {
    static const struct { vk_piv_res_t res; uint16_t sw; } cases[] = {
        {VK_PIV_TOUCH_TIMEOUT,0x6982}, {VK_PIV_DENIED,0x6982}, {VK_PIV_NOT_READY,0x6982},
        {VK_PIV_BAD_ARG,0x6a80}, {VK_PIV_BUSY,0x6985}, {VK_PIV_FAIL,0x6f00}, {VK_PIV_NOT_FOUND,0x6a88}
    };
    uint8_t in[32]; fill(in, 32);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        setup(); verify(); fake.sign_res = cases[i].res;
        CHECK(ga(0x11, 0x9a, 0x81, in, 32, 0) == cases[i].sw); CHECK(fake_rsp_len == 0);
    }
}
static void malformed(const uint8_t *data, size_t len) {
    CHECK(piv_send(0x87, 0x11, 0x9a, data, len) == 0x6a80);
    CHECK(fake.sign_calls == 0 && fake.ecdh_calls == 0 && fake_rsp_len == 0);
}
static void test_malformed(void) {
    /* Valid command 7C 24 82 00 81 20 <32 bytes>; each case breaks one thing */
    uint8_t ok[38 + 67] = {0x7c,0x24,0x82,0x00,0x81,0x20}, bad[sizeof ok];
    const uint8_t only82[] = {0x7c,0x02,0x82,0x00};
    fill(ok + 6, 32);
    setup(); verify();
    memcpy(bad, ok, 38); bad[0] = 0x7b; malformed(bad, 38);
    memcpy(bad, ok, 38); bad[1] = 0x25; malformed(bad, 38);
    malformed(only82, sizeof only82); malformed(NULL, 0);
    memcpy(bad, ok, 38); bad[38] = 0; malformed(bad, 39);
    bad[1] = 0x22; memcpy(bad + 2, ok + 4, 34); malformed(bad, 36);
    const uint8_t full82[] = {0x7c,0x25,0x82,0x01,0x00}, unknown[] = {0x7c,0x27,0x82,0x00,0x83,0x01,0x00};
    memcpy(bad, full82, 5); memcpy(bad + 5, ok + 4, 34); malformed(bad, 39);
    memcpy(bad, unknown, 7); memcpy(bad + 7, ok + 4, 34); malformed(bad, 41);
    CHECK(piv_send(0x87, 0x11, 0x9a, ok, 38) == 0x9000);
    setup(); verify();
    memcpy(bad, ok, 38); bad[1] = 0x24 + 67; bad[38] = 0x85; bad[39] = 65; fill(bad + 40, 65); bad[40] = 0x04;
    CHECK(piv_send(0x87, 0x11, 0x9d, bad, sizeof bad) == 0x6a80);
    CHECK(fake.sign_calls == 0 && fake.ecdh_calls == 0 && fake_rsp_len == 0);
}

int main(void) {
    test_no_pin(); test_sign_success(); test_sizes(); test_rsa(); test_auth_errors();
    test_9c(); test_9c_renewal(); test_ecdh(); test_ecdh_errors(); test_store_errors(); test_malformed();
    printf("test_piv_auth: %d failure(s)\n", test_failures);
    return test_failures != 0;
}
