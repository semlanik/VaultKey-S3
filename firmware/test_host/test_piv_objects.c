#include "vk_piv_int.h"
#include <stdio.h>
#include <string.h>
static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)
static const uint8_t guid[16] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F };
static void test_tlv_len(void)
{
    CHECK(vk_tlv_len_size(0) == 1 && vk_tlv_len_size(127) == 1);
    CHECK(vk_tlv_len_size(128) == 2 && vk_tlv_len_size(255) == 2);
    CHECK(vk_tlv_len_size(256) == 3 && vk_tlv_len_size(3000) == 3);
}
static void put_case(uint32_t tag, const uint8_t *data, size_t len, const uint8_t *h, size_t hn)
{
    uint8_t buf[512] = { 0 }; vk_tlv_t w;
    vk_tlv_init(&w, buf, sizeof buf); vk_tlv_put(&w, tag, data, len);
    CHECK(w.ok && w.len == hn + len);
    CHECK(memcmp(buf, h, hn) == 0 && memcmp(buf + hn, data, len) == 0);
}
static void test_tlv_put(void)
{
    uint8_t data[300]; for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)i;
    put_case(0x50, data, 3, (const uint8_t[]){ 0x50,0x03 }, 2);
    put_case(0x5F2F, data, 2, (const uint8_t[]){ 0x5F,0x2F,0x02 }, 3);
    put_case(0x53, data, 200, (const uint8_t[]){ 0x53,0x81,0xC8 }, 3);
    put_case(0x53, data, 300, (const uint8_t[]){ 0x53,0x82,0x01,0x2C }, 4);
}
static void test_tlv_overflow(void)
{
    uint8_t buf[5] = { 0 }, data[3] = { 1,2,3 }; vk_tlv_t w; buf[4] = 0xA5;
    vk_tlv_init(&w, buf, 4); vk_tlv_put(&w, 0x50, data, 3);
    CHECK(!w.ok && buf[4] == 0xA5);
    vk_tlv_put(&w, 0x50, data, 1);
    CHECK(!w.ok && buf[4] == 0xA5);
}
static void read_reject(const uint8_t *buf, size_t len)
{
    size_t off = 0, n; uint32_t tag; const uint8_t *val;
    CHECK(!vk_tlv_read(buf, len, &off, &tag, &val, &n));
}
static void test_tlv_read(void)
{
    uint8_t two[] = { 0x81,0x02,0xAA,0xBB,0x5F,0xC1,0x02,0x01,0xCC }, big[304] = { 0x53,0x82,0x01,0x2C };
    uint8_t past[] = { 0x81,0x02,0xAA }, indef[] = { 0x81,0x80 }, longform[] = { 0x81,0x84,0,0,0,0 };
    size_t off = 0, n; uint32_t tag; const uint8_t *val;
    CHECK(vk_tlv_read(two, sizeof two, &off, &tag, &val, &n));
    CHECK(tag == 0x81 && val == two + 2 && n == 2 && off == 4);
    CHECK(vk_tlv_read(two, sizeof two, &off, &tag, &val, &n));
    CHECK(tag == 0x5FC102 && val == two + 8 && n == 1 && off == 9);
    off = 0; CHECK(vk_tlv_read(big, sizeof big, &off, &tag, &val, &n));
    CHECK(tag == 0x53 && val == big + 4 && n == 300 && off == sizeof big);
    read_reject(two, 0); read_reject(past, sizeof past); read_reject(indef, sizeof indef);
    read_reject(longform, sizeof longform);
}
static void test_apt(void)
{
    static const uint8_t want[33] = { 0x61,0x1F,0x4F,0x06,0x00,0x00,0x10,0x00,0x01,0x00,0x79,0x07,0x4F,0x05,0xA0,0x00,0x00,0x03,0x08,0x50,0x0C,0x56,0x61,0x75,0x6C,0x74,0x4B,0x65,0x79,0x20,0x50,0x49,0x56 };
    uint8_t out[33] = { 0 };
    CHECK(vk_piv_build_apt(out, sizeof out) == sizeof want); CHECK(memcmp(out, want, sizeof want) == 0);
    CHECK(vk_piv_build_apt(out, sizeof out - 1) == 0);
}
static void test_discovery(void)
{
    static const uint8_t want[20] = { 0x7E,0x12,0x4F,0x0B,0xA0,0x00,0x00,0x03,0x08,0x00,0x00,0x10,0x00,0x01,0x00,0x5F,0x2F,0x02,0x40,0x00 };
    uint8_t out[20] = { 0 };
    CHECK(vk_piv_build_discovery(out, sizeof out) == sizeof want); CHECK(memcmp(out, want, sizeof want) == 0);
    CHECK(vk_piv_build_discovery(out, sizeof out - 1) == 0);
}
static void test_chuid(void)
{
    static const uint8_t want[61] = { 0x53,0x3B,0x30,0x19,0xD4,0xE7,0x39,0xDA,0x73,0x9C,0xED,0x39,0xCE,0x73,0x9D,0x83,0x68,0x58,0x21,0x08,0x42,0x10,0x84,0x21,0xC8,0x42,0x10,0xC3,0xEB,0x34,0x10,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x35,0x08,0x32,0x30,0x39,0x39,0x31,0x32,0x33,0x31,0x3E,0x00,0xFE,0x00 };
    uint8_t out[61] = { 0 };
    CHECK(vk_piv_build_chuid(guid, out, sizeof out) == sizeof want); CHECK(memcmp(out, want, sizeof want) == 0);
    CHECK(vk_piv_build_chuid(guid, out, sizeof out - 1) == 0);
}
static void test_ccc(void)
{
    static const uint8_t want[53] = { 0x53,0x33,0xF0,0x15,0xA0,0x00,0x00,0x01,0x16,0xFF,0x02,0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0xF1,0x01,0x21,0xF2,0x01,0x21,0xF3,0x00,0xF4,0x01,0x00,0xF5,0x01,0x10,0xF6,0x00,0xF7,0x00,0xFA,0x00,0xFB,0x00,0xFC,0x00,0xFD,0x00,0xFE,0x00 };
    uint8_t out[53] = { 0 };
    CHECK(vk_piv_build_ccc(guid, out, sizeof out) == sizeof want); CHECK(memcmp(out, want, sizeof want) == 0);
    CHECK(vk_piv_build_ccc(guid, out, sizeof out - 1) == 0);
}
static void cert_case(size_t n, size_t total, const uint8_t *prefix, size_t pn)
{
    static const uint8_t suffix[] = { 0x71,0x01,0x00,0xFE,0x00 };
    uint8_t der[VK_PIV_CERT_MAX], out[VK_PIV_CERT_MAX + 13], want[VK_PIV_CERT_MAX + 13] = { 0 };
    for (size_t i = 0; i < n; i++) der[i] = (uint8_t)i;
    memcpy(want, prefix, pn); memcpy(want + pn, der, n); memcpy(want + pn + n, suffix, sizeof suffix);
    CHECK(vk_piv_build_cert_object(der, n, out, sizeof out) == total); CHECK(memcmp(out, want, total) == 0);
    CHECK(vk_piv_build_cert_object(der, n, out, total - 1) == 0);
}
static void test_cert(void)
{
    static const uint8_t p100[] = { 0x53,0x6B,0x70,0x64 }, p300[] = { 0x53,0x82,0x01,0x35,0x70,0x82,0x01,0x2C };
    static const uint8_t p2800[] = { 0x53,0x82,0x0A,0xF9,0x70,0x82,0x0A,0xF0 };
    cert_case(100, 109, p100, sizeof p100); cert_case(300, 313, p300, sizeof p300);
    cert_case(2800, 2813, p2800, sizeof p2800);
}
int main(void)
{
    test_tlv_len(); test_tlv_put(); test_tlv_overflow(); test_tlv_read();
    test_apt(); test_discovery(); test_chuid(); test_ccc(); test_cert();
    printf(s_fail ? "%d check(s) failed\n" : "piv_objects: all tests passed\n", s_fail);
    return s_fail != 0;
}
