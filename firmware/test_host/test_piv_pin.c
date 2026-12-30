#include "piv_fake_ops.h"

static const uint8_t pin8[8] = {'1','2','3','4','5','6',0xff,0xff};
static const uint8_t wrongpin8[8] = {'6','5','4','3','2','1',0xff,0xff};
static const uint8_t puk8[8] = {'1','2','3','4','5','6','7','8'};
static const uint8_t wrongpuk8[8] = {'8','7','6','5','4','3','2','1'};
static const uint8_t newpin8[8] = {'6','5','4','3','2','1',0xff,0xff};
static const uint8_t newpuk8[8] = {0xff,0xfe,0x00,0x01,0x02,0x03,0x04,0x05};
static const uint8_t badpin8[8] = {'1','2','3',0xff,'4','5','6','7'};

static void setup(void) { piv_fake_reset(); (void)piv_select(); }
static void fill8(uint8_t out[8], const char *s) {
    memset(out, 0xff, 8); memcpy(out, s, strlen(s));
}
static void pair(uint8_t out[16], const uint8_t *a, const uint8_t *b) {
    memcpy(out, a, 8); memcpy(out + 8, b, 8);
}
static void no_calls(const piv_fake_t *before) {
    CHECK(fake.verify_calls == before->verify_calls);
    CHECK(fake.change_pin_calls == before->change_pin_calls);
    CHECK(fake.change_puk_calls == before->change_puk_calls);
    CHECK(fake.unblock_calls == before->unblock_calls);
    CHECK(fake.sign_calls == before->sign_calls);
    CHECK(fake.ecdh_calls == before->ecdh_calls);
    CHECK(fake.logout_calls == before->logout_calls);
}

static void test_verify(void) {
    setup();
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    CHECK(fake.session != 0);
    setup();
    CHECK(piv_send(0x20,0x00,0x80,wrongpin8,8) == 0x63c4);
    CHECK(fake.session == 0);
    setup();
    const uint16_t expected[5] = {0x63c4,0x63c3,0x63c2,0x63c1,0x63c0};
    for (size_t i = 0; i < 5; ++i)
        CHECK(piv_send(0x20,0x00,0x80,wrongpin8,8) == expected[i]);
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x6983);
}

static void test_verify_status(void) {
    setup();
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x63c5);
    CHECK(fake.verify_calls == 0 && fake.pin_retries == 5);
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    int calls = fake.verify_calls;
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x9000);
    CHECK(fake.verify_calls == calls && fake.pin_retries == 5);
    fake.pin_retries = 0; fake.session = 0;
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x6983);
    CHECK(fake.verify_calls == calls && fake.pin_retries == 0);
}

static void test_verify_session_params(void) {
    setup();
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    CHECK(piv_send(0x20,0xff,0x80,NULL,0) == 0x9000);
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x63c5);
    setup();
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    uint32_t session = fake.session;
    CHECK(piv_send(0x20,0xff,0x80,pin8,8) == 0x6a80);
    CHECK(fake.session == session);
    setup(); CHECK(piv_send(0x20,0x00,0x00,pin8,8) == 0x6a88);
    setup(); CHECK(piv_send(0x20,0x00,0x81,pin8,8) == 0x6a88);
    setup(); CHECK(piv_send(0x20,0x01,0x80,pin8,8) == 0x6a86);
}

static void bad_pin_data(const uint8_t *data, size_t len) {
    piv_fake_reset(); (void)piv_select(); fake.session = 1;
    CHECK(piv_send(0x20,0x00,0x80,data,len) == 0x6a80);
    CHECK(fake.verify_calls == 0 && fake.pin_retries == 5);
    CHECK(fake.session == 1);
}

static void test_verify_format(void) {
    setup();
    const uint8_t data[9] = {'1','2','3','4','5','6','7','8','9'};
    uint8_t d8[8], pad[8] = {'1','2','3','4','5','6',0,0};
    bad_pin_data(data,7); bad_pin_data(data,9);
    fill8(d8,"12345"); bad_pin_data(d8,8);
    fill8(d8,"12345A"); bad_pin_data(d8,8);
    bad_pin_data(badpin8,8); bad_pin_data(pad,8);
    setup(); fill8(d8,"1234567");
    CHECK(piv_send(0x20,0x00,0x80,d8,8) == 0x63c4);
    CHECK(fake.verify_calls == 1);
    setup(); fill8(d8,"12345678");
    CHECK(piv_send(0x20,0x00,0x80,d8,8) == 0x63c4);
    CHECK(fake.verify_calls == 1);
}

static void test_change_pin(void) {
    uint8_t data[16];
    setup(); pair(data,pin8,newpin8);
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x9000);
    CHECK(memcmp(fake.pin,newpin8,8) == 0 && fake.session != 0);
    setup(); CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    pair(data,wrongpin8,newpin8);
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x63c4);
    CHECK(fake.session == 0);
    setup(); fake.pin_retries = 0; fake.session = 0; pair(data,pin8,newpin8);
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x6983);
    setup(); fake.session = 1; pair(data,pin8,badpin8);
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x6a80);
    CHECK(fake.change_pin_calls == 0 && fake.session == 1);
    setup(); fake.session = 1; pair(data,badpin8,newpin8);      /* A malformed old PIN costs no try */
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x6a80);
    CHECK(fake.change_pin_calls == 0 && fake.session == 1);
}

static void test_change_puk(void) {
    uint8_t data[16];
    setup(); pair(data,puk8,newpuk8);
    CHECK(piv_send(0x24,0x00,0x81,data,16) == 0x9000);
    CHECK(memcmp(fake.puk,newpuk8,8) == 0 && fake.session == 0);
    setup(); CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    uint32_t session = fake.session; pair(data,puk8,newpuk8);
    CHECK(piv_send(0x24,0x00,0x81,data,16) == 0x9000);
    CHECK(fake.session == session);
    setup(); pair(data,wrongpuk8,newpuk8);
    CHECK(piv_send(0x24,0x00,0x81,data,16) == 0x63c2);
}

static void test_change_params(void) {
    uint8_t data[17] = {0};
    setup(); pair(data,pin8,newpin8);
    CHECK(piv_send(0x24,0x00,0x80,data,15) == 0x6a80);
    CHECK(piv_send(0x24,0x00,0x80,data,17) == 0x6a80);
    setup(); CHECK(piv_send(0x24,0x01,0x80,data,16) == 0x6a86);
    setup(); CHECK(piv_send(0x24,0x00,0x00,data,16) == 0x6a88);
}

static void test_unblock(void) {
    uint8_t data[16];
    setup(); fake.pin_retries = 0; pair(data,puk8,newpin8);
    CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x9000);
    CHECK(memcmp(fake.pin,newpin8,8) == 0 && fake.pin_retries == 5);
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x63c5);
    setup(); pair(data,wrongpuk8,newpin8);
    const uint16_t expected[4] = {0x63c2,0x63c1,0x63c0,0x6983};
    for (size_t i = 0; i < 4; ++i)
        CHECK(piv_send(0x2c,0x00,0x80,data,16) == expected[i]);
    setup(); pair(data,puk8,badpin8);
    CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x6a80);
    CHECK(fake.unblock_calls == 0);
    setup(); pair(data,puk8,newpin8);
    CHECK(piv_send(0x2c,0x00,0x80,data,15) == 0x6a80);
    setup(); CHECK(piv_send(0x2c,0x01,0x80,data,16) == 0x6a86);
    setup(); CHECK(piv_send(0x2c,0x00,0x81,data,16) == 0x6a88);
}

static void test_unblock_session(void) {
    uint8_t data[16], puks[16];
    setup(); CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000);
    pair(data,wrongpuk8,newpin8); CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x63c2);
    CHECK(fake.session == 0 && fake.puk_retries == 2);
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x9000); uint32_t session = fake.session;
    pair(data,puk8,newpin8); CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x9000);
    CHECK(fake.session == session && session != 0 && fake.puk_retries == 3);
    fake.puk_retries = 0; pair(puks,puk8,newpuk8);
    CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x6983); CHECK(piv_send(0x24,0x00,0x81,puks,16) == 0x6983);
    CHECK(fake.session == session);
}

static void test_store_errors(void) {
    static const struct { vk_piv_res_t res; uint16_t sw; } cases[] = {{VK_PIV_FAIL,0x6f00}, {VK_PIV_BUSY,0x6985}};
    uint8_t pins[16], puks[16], unblock[16];
    pair(pins,pin8,newpin8); pair(puks,puk8,newpuk8); pair(unblock,puk8,newpin8);
    for (size_t i = 0; i < 2; ++i) {
        setup(); fake.pin_res = cases[i].res;
        CHECK(piv_send(0x20,0x00,0x80,pin8,8) == cases[i].sw);
        CHECK(piv_send(0x24,0x00,0x80,pins,16) == cases[i].sw);
        CHECK(piv_send(0x24,0x00,0x81,puks,16) == cases[i].sw);
        CHECK(piv_send(0x2c,0x00,0x80,unblock,16) == cases[i].sw);
    }
}

static void test_not_configured(void) {
    setup(); fake.configured = false;
    uint8_t data[16]; pair(data,pin8,newpin8);
    piv_fake_t before = fake;
    CHECK(piv_send(0x20,0x00,0x80,pin8,8) == 0x6a88);
    CHECK(piv_send(0x20,0x00,0x80,NULL,0) == 0x6a88);
    CHECK(piv_send(0x24,0x00,0x80,data,16) == 0x6a88);
    CHECK(piv_send(0x2c,0x00,0x80,data,16) == 0x6a88);
    no_calls(&before);
}

int main(void) {
    test_verify(); test_verify_status(); test_verify_session_params();
    test_verify_format(); test_change_pin(); test_change_puk();
    test_change_params(); test_unblock(); test_unblock_session(); test_store_errors(); test_not_configured();
    printf("test_piv_pin: %d failure(s)\n", test_failures);
    return test_failures != 0;
}
