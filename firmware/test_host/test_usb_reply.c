/* Host tests for the USB reply buffer. Run: make -C firmware/test_host */
#include "vk_usb_reply.h"
#include "vk_protocol.h"

#include <stdio.h>
#include <string.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)
static void fill(uint8_t *buf, size_t len, unsigned seed)
{
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(i * 7 + seed);
}
static size_t prefix(const uint8_t *out) { return out[0] | out[1] << 8; }

static void test_empty(void)
{
    vk_usb_reply_clear();
    uint8_t out[512]; CHECK(vk_usb_reply_read(out, sizeof out, false) == 2 && prefix(out) == 0);
}

static void test_split(void)
{
    vk_usb_reply_clear();
    uint8_t data[1000], out[512];
    fill(data, sizeof data, 1); CHECK(vk_usb_reply_write(data, sizeof data) == sizeof data);
    size_t n = vk_usb_reply_read(out, sizeof out, false); CHECK(n == 512 && prefix(out) == 490 && memcmp(out + 2, data, 510) == 0);
    n = vk_usb_reply_read(out, sizeof out, false); CHECK(n == 492 && prefix(out) == 0);
    CHECK(n == 492 && memcmp(out + 2, data + 510, 490) == 0);
    CHECK(vk_usb_reply_read(out, sizeof out, false) == 2);
}

static void test_small_cap(void)
{
    vk_usb_reply_clear();
    uint8_t data[10], out[512];
    fill(data, sizeof data, 2); CHECK(vk_usb_reply_write(data, sizeof data) == sizeof data);
    CHECK(vk_usb_reply_read(out, 0, false) == 0 && vk_usb_reply_read(out, 1, false) == 0);
    size_t n = vk_usb_reply_read(out, 2, false); CHECK(n == 2 && prefix(out) == sizeof data);
    n = vk_usb_reply_read(out, 3, false); CHECK(n == 3 && prefix(out) == 9 && out[2] == data[0]);
    n = vk_usb_reply_read(out, sizeof out, false);
    CHECK(n == 11 && prefix(out) == 0 && memcmp(out + 2, data + 1, 9) == 0);
}

static void test_full(void)
{
    vk_usb_reply_clear();
    uint8_t data[VK_MAX_FRAME_LEN + 20], out[VK_MAX_FRAME_LEN + 2];
    fill(data, sizeof data, 3);
    CHECK(vk_usb_reply_write(data, VK_MAX_FRAME_LEN) == VK_MAX_FRAME_LEN && vk_usb_reply_write(data + VK_MAX_FRAME_LEN, 1) == 0);
    size_t n = vk_usb_reply_read(out, 12, false); CHECK(n == 12 && prefix(out) == VK_MAX_FRAME_LEN - 10);
    CHECK(n == 12 && memcmp(out + 2, data, 10) == 0);
    CHECK(vk_usb_reply_write(data + VK_MAX_FRAME_LEN, 20) == 10);
    n = vk_usb_reply_read(out, sizeof out, false); CHECK(n == sizeof out && prefix(out) == 0);
    CHECK(n == sizeof out && memcmp(out + 2, data + 10, VK_MAX_FRAME_LEN - 10) == 0);
    CHECK(n == sizeof out && memcmp(out + 2 + VK_MAX_FRAME_LEN - 10, data + VK_MAX_FRAME_LEN, 10) == 0);
}

static void test_wrap(void)
{
    vk_usb_reply_clear();
    uint8_t data[1111], out[64];
    for (unsigned round = 0; round < 50; round++) {
        fill(data, sizeof data, round + 1);
        CHECK(vk_usb_reply_write(data, sizeof data) == sizeof data);
        size_t off = 0;
        while (off < sizeof data) {
            size_t n = vk_usb_reply_read(out, sizeof out, false);
            CHECK(n >= 2 && n <= sizeof out);
            if (n < 2 || n > sizeof out || n == 2 || n - 2 > sizeof data - off) break;
            size_t take = n - 2, left = sizeof data - off;
            CHECK(prefix(out) == left - take);
            CHECK(take == (left > 62 ? 62 : left));
            CHECK(memcmp(out + 2, data + off, take) == 0);
            off += take;
        }
        CHECK(off == sizeof data && vk_usb_reply_read(out, sizeof out, false) == 2);
    }
}

static void test_drop(void)
{
    vk_usb_reply_clear();
    uint8_t data[100], out[512];
    fill(data, sizeof data, 4); CHECK(vk_usb_reply_write(data, sizeof data) == sizeof data);
    size_t n = vk_usb_reply_read(out, sizeof out, true);
    CHECK(n == 2 && prefix(out) == 0);
    fill(data, 5, 5);
    CHECK(vk_usb_reply_write(data, 5) == 5);
    n = vk_usb_reply_read(out, sizeof out, false);
    CHECK(n == 7 && prefix(out) == 0 && memcmp(out + 2, data, 5) == 0);
}

static void test_clear(void)
{
    vk_usb_reply_clear();
    uint8_t data[100], out[512];
    fill(data, sizeof data, 6); CHECK(vk_usb_reply_write(data, sizeof data) == sizeof data); vk_usb_reply_clear();
    CHECK(vk_usb_reply_read(out, sizeof out, false) == 2);
    CHECK(vk_usb_reply_write(data, 3) == 3);
    size_t n = vk_usb_reply_read(out, sizeof out, false);
    CHECK(n == 5 && prefix(out) == 0 && memcmp(out + 2, data, 3) == 0);
}

int main(void)
{
    test_empty(); test_split(); test_small_cap(); test_full(); test_wrap(); test_drop(); test_clear();
    printf(s_fail ? "%d check(s) failed\n" : "usb_reply: all tests passed\n", s_fail);
    return s_fail != 0;
}
