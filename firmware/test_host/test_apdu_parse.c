/* Host tests for ISO 7816-4 APDU parsing. */
#include "vk_apdu.h"

#include <stdio.h>
#include <string.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)

static bool parse(const uint8_t *raw, size_t len, vk_apdu_t *out)
{
    memset(out, 0, sizeof(*out));
    bool ok = vk_apdu_parse(raw, len, out);
    CHECK(ok);
    return ok;
}

static void valid(const uint8_t *raw, size_t len, size_t lc, size_t le,
                  size_t data_off, bool extended)
{
    vk_apdu_t out;
    if (!parse(raw, len, &out)) return;
    CHECK(out.cla == raw[0] && out.ins == raw[1]);
    CHECK(out.p1 == raw[2] && out.p2 == raw[3]);
    CHECK(out.lc == lc && out.le == le && out.extended == extended);
    if (lc == 0) {
        CHECK(out.data == NULL);
        return;
    }
    CHECK(out.data == raw + data_off);
    if (out.data == raw + data_off) {
        for (size_t i = 0; i < lc; i++) CHECK(out.data[i] == raw[data_off + i]);
    }
}

static void reject(const uint8_t *raw, size_t len)
{
    vk_apdu_t out = {0};
    CHECK(!vk_apdu_parse(raw, len, &out));
}

static void test_short_valid(void)
{
    uint8_t raw[512];
    memset(raw, 0xA5, sizeof(raw));
    raw[0] = 0x00; raw[1] = 0xA4; raw[2] = 0x04; raw[3] = 0x00;
    valid(raw, 4, 0, 0, 0, false);
    raw[4] = 0;
    valid(raw, 5, 0, 256, 0, false);
    raw[4] = 0x42;
    valid(raw, 5, 0, 0x42, 0, false);
    size_t lcs[] = {1, 255};
    for (size_t i = 0; i < 2; i++) {
        size_t lc = lcs[i];
        raw[4] = (uint8_t)lc;
        valid(raw, 5 + lc, lc, 0, 5, false);
        raw[5 + lc] = 0;
        valid(raw, 6 + lc, lc, 256, 5, false);
        raw[5 + lc] = 0x42;
        valid(raw, 6 + lc, lc, 0x42, 5, false);
    }
}

static void test_extended_valid(void)
{
    uint8_t raw[512];
    memset(raw, 0xA5, sizeof(raw));
    raw[0] = 0x00; raw[1] = 0xA4; raw[2] = 0x04; raw[3] = 0x00;
    raw[4] = 0; raw[5] = 0; raw[6] = 0;
    valid(raw, 7, 0, 65536, 0, true);
    raw[5] = 0x12; raw[6] = 0x34;
    valid(raw, 7, 0, 0x1234, 0, true);
    size_t lcs[] = {1, 300};
    for (size_t i = 0; i < 2; i++) {
        size_t lc = lcs[i];
        raw[5] = (uint8_t)(lc >> 8); raw[6] = (uint8_t)lc;
        valid(raw, 7 + lc, lc, 0, 7, true);
        raw[7 + lc] = 0; raw[8 + lc] = 0;
        valid(raw, 9 + lc, lc, 65536, 7, true);
        raw[7 + lc] = 0x12; raw[8 + lc] = 0x34;
        valid(raw, 9 + lc, lc, 0x1234, 7, true);
    }
}

static void test_invalid(void)
{
    uint8_t raw[512] = {0};
    vk_apdu_t out = {0};
    for (size_t len = 0; len < 4; len++) CHECK(!vk_apdu_parse(raw, len, &out));
    raw[4] = 2;
    reject(raw, 6);
    raw[4] = 1;
    reject(raw, 8);
    raw[4] = 0;
    reject(raw, 6);
    raw[5] = 0; raw[6] = 2;
    reject(raw, 8);
    raw[6] = 1;
    reject(raw, 9);
    reject(raw, 11);
    raw[5] = 0; raw[6] = 0;
    reject(raw, 8);
}

int main(void)
{
    test_short_valid();
    test_extended_valid();
    test_invalid();
    printf(s_fail ? "%d check(s) failed\n" : "apdu_parse: all tests passed\n", s_fail);
    return s_fail != 0;
}
