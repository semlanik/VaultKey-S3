#include "vk_apdu.h"
#include <stdio.h>
#include <string.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)

static vk_apdu_layer_t l;
static uint8_t out[4096], s_data[VK_APDU_CHAIN_MAX];
static size_t s_h_len, s_cmd_lc;
static uint16_t s_h_sw;
static int s_calls;
static uint8_t s_ins, s_p1, s_p2;

static bool pattern_at(const uint8_t *p, size_t n, size_t off) {
    for (size_t i = 0; i < n; i++) if (p[i] != (uint8_t)(off + i)) return false;
    return true;
}
static uint16_t record(const vk_apdu_t *cmd, uint8_t *rsp, size_t cap, size_t *rsp_len) {
    (void)cap;
    s_calls++; s_ins = cmd->ins; s_p1 = cmd->p1; s_p2 = cmd->p2; s_cmd_lc = cmd->lc;
    if (cmd->lc) memcpy(s_data, cmd->data, cmd->lc);
    for (size_t i = 0; i < s_h_len; i++) rsp[i] = (uint8_t)i;
    *rsp_len = s_h_len;
    return s_h_sw;
}
static void setup(void) {
    memset(&l, 0, sizeof l); memset(s_data, 0, sizeof s_data);
    s_calls = 0; s_cmd_lc = 0; s_h_len = 10; s_h_sw = 0x9000;
    vk_apdu_layer_init(&l, record);
}
static size_t send(const uint8_t *raw, size_t len) {
    return vk_apdu_layer_process(&l, raw, len, out, sizeof out);
}
static size_t short_send(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                         const uint8_t *data, size_t lc, int le) {
    uint8_t raw[261]; size_t n = 4;
    raw[0] = cla; raw[1] = ins; raw[2] = p1; raw[3] = p2;
    if (lc) { raw[n++] = (uint8_t)lc; memcpy(raw + n, data, lc); n += lc; }
    if (le >= 0) raw[n++] = (uint8_t)le;
    return send(raw, n);
}
static size_t get_response(uint8_t le) {
    uint8_t raw[5] = {0x00, 0xC0, 0, 0, le};
    return send(raw, sizeof raw);
}
static bool chain_zero(void) {
    for (size_t i = 0; i < sizeof l.chain; i++) if (l.chain[i]) return false;
    return true;
}
static bool buffers_zero(void) {
    if (!chain_zero()) return false;
    for (size_t i = 0; i < sizeof l.rsp; i++) if (l.rsp[i]) return false;
    return true;
}

static void test_basic(void) {
    setup();
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, 0) == 12);
    CHECK(s_calls == 1 && s_ins == 0xA4 && s_p1 == 0 && s_p2 == 0 && s_cmd_lc == 0);
    CHECK(pattern_at(out, 10, 0) && out[10] == 0x90 && out[11] == 0);
    s_h_len = 0; s_h_sw = 0x6A82;
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, 0) == 2 && out[0] == 0x6A && out[1] == 0x82);
    uint8_t bad[3] = {0, 0xA4, 0};
    CHECK(send(bad, sizeof bad) == 2 && out[0] == 0x67 && out[1] == 0 && s_calls == 2);
    for (int i = 0; i < 2; i++) {
        uint8_t cla = i ? 0x0C : 0x80;
        CHECK(short_send(cla, 0xA4, 0, 0, NULL, 0, -1) == 2 && out[0] == 0x6E && out[1] == 0 && s_calls == 2);
    }
}

static void test_chaining(void) {
    uint8_t a[255], b[255], c[10], all[520], d[255];
    for (size_t i = 0; i < 255; i++) { a[i] = (uint8_t)i; b[i] = (uint8_t)(0x80 + i); }
    for (size_t i = 0; i < 10; i++) c[i] = (uint8_t)(0x40 + i);
    setup();
    CHECK(short_send(0x10, 0xA4, 1, 2, a, 255, -1) == 2 && out[0] == 0x90 && out[1] == 0 && s_calls == 0);
    CHECK(short_send(0x10, 0xA4, 1, 2, b, 255, -1) == 2 && s_calls == 0);
    CHECK(short_send(0, 0xA4, 1, 2, c, 10, -1) == 12);
    CHECK(s_calls == 1 && s_cmd_lc == sizeof all && s_ins == 0xA4 && s_p1 == 1 && s_p2 == 2);
    memcpy(all, a, 255); memcpy(all + 255, b, 255); memcpy(all + 510, c, 10);
    CHECK(!memcmp(s_data, all, sizeof all)); CHECK(buffers_zero());
    setup(); s_h_len = 300;
    CHECK(short_send(0x10, 0xA4, 1, 2, a, 4, -1) == 2 && short_send(0, 0xA4, 1, 2, c, 10, 100) == 102);
    CHECK(s_calls == 1 && s_cmd_lc == 14 && out[100] == 0x61 && out[101] == 200); CHECK(chain_zero());
    for (int n = 0; n < 6; n++) {
        int which = n % 3; uint8_t cla = n < 3 ? 0x10 : 0x00;
        setup();
        CHECK(short_send(0x10, 0xA4, 1, 2, a, 4, -1) == 2 && s_calls == 0);
        uint8_t ins = which == 0 ? 0xA5 : 0xA4, p1 = which == 1 ? 2 : 1, p2 = which == 2 ? 3 : 2;
        CHECK(short_send(cla, ins, p1, p2, a, 4, -1) == 2 && out[0] == 0x68 && out[1] == 0x83 && s_calls == 0);
        CHECK(buffers_zero());
        CHECK(short_send(0, 0xA5, 4, 5, c, 3, -1) == 12);
        CHECK(s_calls == 1 && s_cmd_lc == 3 && !memcmp(s_data, c, 3));
    }
    for (int bad_cla = 0; bad_cla < 2; bad_cla++) {
        setup();
        CHECK(short_send(0x10, 0xA4, 1, 2, a, 4, -1) == 2);
        size_t n = bad_cla ? short_send(0x80, 0xA4, 1, 2, a, 4, -1) : vk_apdu_layer_process(&l, a, 3, out, sizeof out);
        CHECK(n == 2 && out[0] == (bad_cla ? 0x6E : 0x67) && s_calls == 0); CHECK(buffers_zero());
    }
    setup(); memset(d, 0x5A, sizeof d);
    for (int i = 0; i < 11; i++) CHECK(short_send(0x10, 0xA4, 1, 2, d, 255, -1) == 2 && s_calls == 0);
    CHECK(short_send(0, 0xA4, 1, 2, d, 255, -1) == 12 && s_calls == 1 && s_cmd_lc == 3060);
    setup(); memset(d, 0x5A, sizeof d);
    for (int i = 0; i < 12; i++) CHECK(short_send(0x10, 0xA4, 1, 2, d, 255, -1) == 2 && s_calls == 0);
    CHECK(short_send(0x10, 0xA4, 1, 2, d, 255, -1) == 2 && out[0] == 0x67 && out[1] == 0 && s_calls == 0);
    CHECK(buffers_zero());
    CHECK(short_send(0, 0xA5, 4, 5, c, 3, -1) == 12);
    CHECK(s_calls == 1 && s_cmd_lc == 3 && !memcmp(s_data, c, 3));
}

static void test_responses(void) {
    uint8_t all[600];
    setup(); CHECK(get_response(0) == 2 && out[0] == 0x69 && out[1] == 0x85);
    setup(); s_h_len = 600;
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, 0) == 258);
    CHECK(pattern_at(out, 256, 0) && out[256] == 0x61 && out[257] == 0);
    memcpy(all, out, 256);
    CHECK(get_response(0) == 258);
    CHECK(pattern_at(out, 256, 256) && out[256] == 0x61 && out[257] == 0x58);
    memcpy(all + 256, out, 256);
    CHECK(get_response(0x58) == 90);
    CHECK(pattern_at(out, 88, 512) && out[88] == 0x90 && out[89] == 0);
    memcpy(all + 512, out, 88);
    CHECK(pattern_at(all, 600, 0)); CHECK(buffers_zero());
    CHECK(get_response(0) == 2 && out[0] == 0x69 && out[1] == 0x85);
    setup(); s_h_len = 300; s_h_sw = 0x6282;
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, -1) == 258);
    CHECK(pattern_at(out, 256, 0) && out[256] == 0x61 && out[257] == 44);
    CHECK(get_response(44) == 46);
    CHECK(pattern_at(out, 44, 256) && out[44] == 0x62 && out[45] == 0x82);
    setup(); s_h_len = 300;
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, 1) == 3 && out[1] == 0x61 && out[2] == 0);
    s_h_len = 10;
    CHECK(short_send(0, 0xA5, 0, 0, NULL, 0, -1) == 12); CHECK(buffers_zero());
    CHECK(get_response(0) == 2 && out[0] == 0x69 && out[1] == 0x85);
}

static void test_extended_reset(void) {
    uint8_t raw[8] = {0, 0xA4, 4, 0, 0, 0, 0, 0};
    uint8_t ext3[8] = {0, 0xA4, 4, 0, 0, 0, 1, 0xAA};
    setup(); s_h_len = 3000;
    CHECK(send(raw, 7) == 3002 && pattern_at(out, 3000, 0) && out[3000] == 0x90 && out[3001] == 0);
    CHECK(send(ext3, sizeof ext3) == 3002 && pattern_at(out, 3000, 0) && out[3000] == 0x90 && out[3001] == 0);
    CHECK(s_calls == 2 && s_cmd_lc == 1 && s_data[0] == 0xAA);
    setup(); s_h_len = 300;
    CHECK(short_send(0, 0xA4, 0, 0, NULL, 0, 0) == 258);
    vk_apdu_layer_reset(&l);
    CHECK(buffers_zero());
    CHECK(get_response(0) == 2 && out[0] == 0x69 && out[1] == 0x85);
    setup();
    CHECK(short_send(0x10, 0xA4, 1, 2, raw, 4, -1) == 2);
    vk_apdu_layer_reset(&l);
    CHECK(buffers_zero());
    CHECK(short_send(0, 0xA5, 4, 5, raw, 3, -1) == 12);
    CHECK(s_calls == 1 && s_cmd_lc == 3 && !memcmp(s_data, raw, 3));
}

int main(void) {
    test_basic(); test_chaining(); test_responses(); test_extended_reset();
    printf(s_fail ? "%d check(s) failed\n" : "apdu_layer: all tests passed\n", s_fail);
    return s_fail != 0;
}
