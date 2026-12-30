#include "vk_ccid_proto.h"
#include <stdio.h>
#include <string.h>
static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)
static void step(vk_ccid_in_t *st, vk_ccid_in_event_t ev, vk_ccid_in_action_t want)
{
    CHECK(vk_ccid_in_next(st, ev) == want);
}
static void flags(const vk_ccid_in_t *st, bool p, bool w, bool rp, bool ri, bool z)
{
    CHECK(st->processing == p && st->wtx_in_flight == w && st->reply_pending == rp &&
          st->reply_in_flight == ri && st->zlp_pending == z);
}
static void clear(const vk_ccid_in_t *st) { flags(st, false, false, false, false, false); }
static void done(vk_ccid_in_t *st)
{
    step(st, CCID_IN_EV_COMPLETE, CCID_IN_DONE);
    clear(st);
}
static void test_build_wtx(void)
{
    uint8_t out[VK_CCID_HDR_LEN];
    memset(out, 0xFF, sizeof(out));
    const uint8_t want[VK_CCID_HDR_LEN] = {0x80, 0, 0, 0, 0, 0, 0x5A, 0x80, 1, 0};
    CHECK(vk_ccid_proto_build_wtx(out, 0, 0x5A) == 10);
    CHECK(memcmp(out, want, sizeof(out)) == 0);
    CHECK(vk_ccid_proto_build_wtx(out, 3, 7) == 10 && out[5] == 3 && out[6] == 7);
}
static void test_sequences(void)
{
    vk_ccid_in_t st = {.processing = true};
    step(&st, CCID_IN_EV_REPLY, CCID_IN_SEND_REPLY); done(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_NONE);
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_NONE);
    step(&st, CCID_IN_EV_REPLY, CCID_IN_SEND_REPLY); done(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_REPLY, CCID_IN_NONE);
    flags(&st, false, true, true, false, false);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_SEND_REPLY); done(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_TICK, CCID_IN_NONE);
    flags(&st, true, true, false, false, false);
}
static void test_zlp_and_ticks(void)
{
    vk_ccid_in_t st = {.processing = true, .zlp_pending = true};
    step(&st, CCID_IN_EV_REPLY, CCID_IN_SEND_REPLY);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_SEND_ZLP); done(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX); st.zlp_pending = true;
    step(&st, CCID_IN_EV_REPLY, CCID_IN_NONE);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_SEND_REPLY);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_SEND_ZLP); done(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_REPLY, CCID_IN_SEND_REPLY);
    step(&st, CCID_IN_EV_TICK, CCID_IN_NONE);
    flags(&st, false, false, false, true, false);
    done(&st); step(&st, CCID_IN_EV_TICK, CCID_IN_NONE); clear(&st);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_REPLY, CCID_IN_NONE);
    step(&st, CCID_IN_EV_TICK, CCID_IN_NONE);
    flags(&st, false, true, true, false, false);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_SEND_REPLY); done(&st);
}
static void reset_case(vk_ccid_in_t st)
{
    step(&st, CCID_IN_EV_RESET, CCID_IN_NONE); clear(&st);
    step(&st, CCID_IN_EV_COMPLETE, CCID_IN_NONE);
    step(&st, CCID_IN_EV_REPLY, CCID_IN_NONE); clear(&st);
}
static void test_failures_and_reset(void)
{
    vk_ccid_in_t st = {.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_WTX_FAILED, CCID_IN_NONE);
    flags(&st, true, false, false, false, false);
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    flags(&st, true, true, false, false, false);
    st = (vk_ccid_in_t){.processing = true};
    step(&st, CCID_IN_EV_TICK, CCID_IN_SEND_WTX);
    step(&st, CCID_IN_EV_REPLY, CCID_IN_NONE);
    step(&st, CCID_IN_EV_WTX_FAILED, CCID_IN_SEND_REPLY);
    flags(&st, false, false, false, true, false); done(&st);
    reset_case((vk_ccid_in_t){.processing = true});
    reset_case((vk_ccid_in_t){.processing = true, .wtx_in_flight = true});
    reset_case((vk_ccid_in_t){.wtx_in_flight = true, .reply_pending = true});
    reset_case((vk_ccid_in_t){.reply_in_flight = true});
    reset_case((vk_ccid_in_t){.reply_in_flight = true, .zlp_pending = true});
}
static vk_ccid_in_event_t event(unsigned n)
{
    switch (n) {
    case 0: return CCID_IN_EV_TICK;
    case 1: return CCID_IN_EV_REPLY;
    case 2: return CCID_IN_EV_COMPLETE;
    default: return CCID_IN_EV_WTX_FAILED;
    }
}
static void test_property(void)
{
    for (unsigned code = 0; code < 4096; code++) {
        vk_ccid_in_t st = {.processing = true};
        unsigned n = code;
        bool reply_used = false;
        int replies = 0;
        vk_ccid_in_action_t last = CCID_IN_NONE;
        for (int pos = 0; pos < 6; pos++) {
            vk_ccid_in_event_t ev = event(n & 3u); n >>= 2;
            bool valid = ev != CCID_IN_EV_REPLY || !reply_used;
            if (ev == CCID_IN_EV_WTX_FAILED) valid = last == CCID_IN_SEND_WTX;
            if (ev == CCID_IN_EV_COMPLETE) valid = st.wtx_in_flight || st.reply_in_flight;
            if (!valid) continue;
            if (ev == CCID_IN_EV_REPLY) reply_used = true;
            vk_ccid_in_action_t a = vk_ccid_in_next(&st, ev);
            if (a == CCID_IN_SEND_REPLY) {
                replies++;
                CHECK(replies <= 1 && !st.wtx_in_flight);
            }
            if (a == CCID_IN_SEND_WTX) CHECK(!st.reply_in_flight && !st.reply_pending);
            last = a;
        }
    }
}
int main(void)
{
    test_build_wtx(); test_sequences(); test_zlp_and_ticks();
    test_failures_and_reset(); test_property();
    printf(s_fail ? "%d check(s) failed\n" : "ccid_wtx: all tests passed\n", s_fail);
    return s_fail != 0;
}
