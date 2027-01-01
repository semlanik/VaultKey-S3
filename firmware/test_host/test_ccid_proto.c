/* Host tests for the CCID message layer. Run: make -C firmware/test_host */
#include "vk_ccid_proto.h"

#include <stdio.h>
#include <string.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)

static vk_ccid_proto_t p;
static size_t s_apdu_len, s_rsp_len;
static int s_resets;

static size_t apdu_cb(const uint8_t *a, size_t len, uint8_t *rsp, size_t cap)
{
    (void)a;
    (void)cap;
    s_apdu_len = len;
    memset(rsp, 0xAB, s_rsp_len > cap ? cap : s_rsp_len);
    return s_rsp_len;
}
static void reset_cb(void) { s_resets++; }

static void setup(void)
{
    vk_ccid_proto_init(&p, apdu_cb, reset_cb);
    s_apdu_len = 0;
    s_rsp_len = 2;
    s_resets = 0;
}

/* Sends a message as 64-byte packets; declared may differ from the real data length */
static size_t xfer(uint8_t cmd, uint8_t slot, uint8_t seq, uint8_t b7, uint8_t b8, uint32_t declared, size_t real)
{
    static uint8_t m[8192];
    memset(m, 0, sizeof(m));
    m[0] = cmd;
    for (int i = 0; i < 4; i++) m[1 + i] = (uint8_t)(declared >> (8 * i));
    m[5] = slot; m[6] = seq; m[7] = b7; m[8] = b8;
    size_t total = 10 + real, off = 0;
    bool ready = false;
    while (off < total && !ready) {
        size_t n = total - off > 64 ? 64 : total - off;
        ready = vk_ccid_proto_feed(&p, m + off, n);
        off += n;
    }
    if (!ready) ready = vk_ccid_proto_feed(&p, m, 0); /* trailing ZLP */
    CHECK(ready && off == total);
    return vk_ccid_proto_process(&p);
}

static void test_power_and_atr(void)
{
    setup();
    CHECK(xfer(0x65, 0, 1, 0, 0, 0, 0) == 10);
    CHECK(p.tx[0] == 0x81 && p.tx[6] == 1 && p.tx[7] == 0x01);
    size_t n = xfer(0x62, 0, 2, 0, 0, 0, 0);
    CHECK(p.tx[0] == 0x80 && p.tx[7] == 0 && p.tx[1] == n - 10);
    CHECK(p.tx[10] == 0x3B && (p.tx[11] & 0x0F) == n - 10 - 4);
    uint8_t x = 0;
    for (size_t i = 11; i < n; i++) x ^= p.tx[i];
    CHECK(x == 0);
    CHECK(s_resets == 1);
    xfer(0x63, 0, 3, 0, 0, 0, 0);
    CHECK(p.tx[0] == 0x81 && p.tx[7] == 0x01 && s_resets == 2);
}

static void test_apdu(void)
{
    setup();
    CHECK(xfer(0x6F, 0, 1, 0, 0, 5, 5) == 10); /* unpowered */
    CHECK(p.tx[7] == 0x41 && p.tx[8] == 0xFE && s_apdu_len == 0);
    xfer(0x62, 0, 2, 0, 0, 0, 0);
    size_t sizes[] = { 5, 54, 55, 118, 261, VK_CCID_MAX_APDU }; /* 54/118: exact packet multiples */
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        CHECK(xfer(0x6F, 0, 9, 0, 0, (uint32_t)sizes[i], sizes[i]) == 12);
        CHECK(s_apdu_len == sizes[i] && p.tx[0] == 0x80 && p.tx[6] == 9 && p.tx[7] == 0);
    }
    s_rsp_len = VK_CCID_MAX_APDU;
    CHECK(xfer(0x6F, 0, 1, 0, 0, 5, 5) == VK_CCID_MAX_MSG);
    s_rsp_len = VK_CCID_MAX_APDU + 1; /* misbehaving applet */
    CHECK(xfer(0x6F, 0, 1, 0, 0, 5, 5) == 12 && p.tx[10] == 0x6F);
    xfer(0x6F, 0, 1, 0, 1, 5, 5);
    CHECK(p.tx[7] == 0x40 && p.tx[8] == 8);
}

static void test_malformed(void)
{
    setup();
    xfer(0x62, 0, 1, 0, 0, 0, 0);
    uint32_t bad[] = { 100, 0xFFFFFFFFu, 0xFFFFFFF6u, VK_CCID_MAX_APDU + 1 };
    for (size_t i = 0; i < 4; i++) {
        CHECK(xfer(0x6F, 0, 5, 0, 0, bad[i], 5) == 10);
        CHECK(p.tx[7] == 0x40 && p.tx[8] == 1 && p.tx[6] == 5);
    }
    CHECK(xfer(0x6F, 0, 6, 0, 0, 5000, 5000) == 10); /* oversized but honest */
    CHECK(p.tx[8] == 1 && s_apdu_len == 0);
    CHECK(xfer(0x65, 0, 7, 0, 0, 0, 0) == 10 && p.tx[7] == 0); /* recovered */
    CHECK(!vk_ccid_proto_feed(&p, p.rx, 0));
    CHECK(!vk_ccid_proto_feed(&p, p.rx, 4));
    CHECK(vk_ccid_proto_process(&p) == 0);
    xfer(0x65, 1, 8, 0, 0, 0, 0);
    CHECK(p.tx[7] == 0x42 && p.tx[8] == 5);
}

static void test_params_and_unsupported(void)
{
    setup();
    CHECK(xfer(0x6C, 0, 1, 0, 0, 0, 0) == 17 && p.tx[0] == 0x82 && p.tx[9] == 1);
    CHECK(xfer(0x61, 0, 1, 1, 0, 7, 7) == 17);
    CHECK(xfer(0x61, 0, 1, 0, 0, 5, 5) == 10 && p.tx[8] == 7);
    CHECK(xfer(0x6B, 0, 1, 0, 0, 0, 0) == 10 && p.tx[0] == 0x83 && p.tx[7] == 0x41 && p.tx[8] == 0);
    CHECK(xfer(0x72, 0, 1, 0, 0, 0, 0) == 10 && p.tx[0] == 0x81);
}

static void test_bus_reset_drops_partial(void)
{
    setup();
    xfer(0x62, 0, 1, 0, 0, 0, 0);
    uint8_t pkt[64] = { 0x6F, 200 };
    CHECK(!vk_ccid_proto_feed(&p, pkt, 64));
    vk_ccid_proto_bus_reset(&p);
    CHECK(xfer(0x65, 0, 2, 0, 0, 0, 0) == 10 && p.tx[6] == 2 && p.tx[7] == 0x01);
}

static void test_absent(void)
{
    setup();
    xfer(0x62, 0, 1, 0, 0, 0, 0);
    vk_ccid_proto_set_present(&p, false);
    CHECK(!p.powered && s_resets == 2); /* power on, then leaving the slot */
    CHECK(xfer(0x65, 0, 2, 0, 0, 0, 0) == 10 && p.tx[0] == 0x81 && p.tx[7] == 0x02 && p.tx[8] == 0);
    CHECK(xfer(0x62, 0, 3, 0, 0, 0, 0) == 10 && p.tx[0] == 0x80 && p.tx[7] == 0x42 && p.tx[8] == 0xFE);
    CHECK(s_resets == 2 && !p.powered);
    CHECK(xfer(0x6F, 0, 4, 0, 0, 5, 5) == 10 && p.tx[7] == 0x42 && p.tx[8] == 0xFE && s_apdu_len == 0);
    vk_ccid_proto_set_present(&p, true);
    xfer(0x65, 0, 5, 0, 0, 0, 0);
    CHECK(p.tx[7] == 0x01); /* a new card starts without power */
    CHECK(xfer(0x62, 0, 6, 0, 0, 0, 0) > 10 && p.tx[7] == 0);
}

static void test_fail_absent(void)
{
    setup();
    xfer(0x62, 0, 1, 0, 0, 0, 0);
    s_rsp_len = 300;
    CHECK(xfer(0x6F, 0, 7, 0, 0, 5, 5) == 310);
    CHECK(vk_ccid_proto_fail_absent(&p) == 10);
    const uint8_t want[10] = { 0x80, 0, 0, 0, 0, 0, 7, 0x42, 0xFE, 0 };
    CHECK(memcmp(p.tx, want, sizeof(want)) == 0);
    for (size_t i = 10; i < 310; i++) CHECK(p.tx[i] == 0);
    xfer(0x65, 0, 8, 0, 0, 0, 0);
    CHECK(vk_ccid_proto_fail_absent(&p) == 10 && p.tx[0] == 0x81 && p.tx[7] == 0x02 && p.tx[8] == 0);
    xfer(0x6C, 0, 9, 0, 0, 0, 0);
    CHECK(p.tx[9] == 1 && vk_ccid_proto_fail_absent(&p) == 10 && p.tx[7] == 0x02 && p.tx[9] == 0);
}

int main(void)
{
    test_absent();
    test_fail_absent();
    test_power_and_atr();
    test_apdu();
    test_malformed();
    test_params_and_unsupported();
    test_bus_reset_drops_partial();
    printf(s_fail ? "%d check(s) failed\n" : "ccid_proto: all tests passed\n", s_fail);
    return s_fail != 0;
}
