/* Host tests for the CCID reader slot. Run: make -C firmware/test_host */
#include "vk_ccid_slot.h"
#include <stdio.h>

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); s_fail++; } } while (0)

static void test_message(void)
{
    uint8_t out[VK_CCID_SLOT_MSG_LEN] = {0};
    CHECK(vk_ccid_slot_message(true, out) == VK_CCID_SLOT_MSG_LEN);
    CHECK(out[0] == 0x50 && out[1] == 0x03);
    CHECK(vk_ccid_slot_message(false, out) == VK_CCID_SLOT_MSG_LEN);
    CHECK(out[0] == 0x50 && out[1] == 0x02);
}
static void test_erase(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, true);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, false);
    CHECK(a.notify && !a.notify_present && !s.present && a.timer_ms == VK_CCID_UNREAD_MS);
    a = vk_ccid_slot_sent(&s);
    CHECK(!a.notify && a.timer_ms == VK_CCID_SWAP_MS);
    a = vk_ccid_slot_timer(&s);
    CHECK(!a.notify && !s.present);
}
static void test_replace(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, true);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, true);
    CHECK(a.notify && !a.notify_present && !s.present && s.wanted && a.timer_ms == 2000);
    a = vk_ccid_slot_sent(&s);
    CHECK(!a.notify && a.timer_ms == 300 && !s.present);
    a = vk_ccid_slot_timer(&s);
    CHECK(a.notify && a.notify_present && s.present);
    a = vk_ccid_slot_sent(&s);
    CHECK(!a.notify && a.timer_ms == 0);
}
static void test_insert(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, false);
    CHECK(!s.present);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, true);
    CHECK(a.notify && a.notify_present && s.present && a.timer_ms == 0);
}
static void test_erase_then_setup(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, true);
    vk_ccid_slot_changed(&s, false);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, true);
    CHECK(!a.notify && !s.present);
    a = vk_ccid_slot_sent(&s);
    CHECK(a.timer_ms == VK_CCID_SWAP_MS);
    a = vk_ccid_slot_timer(&s);
    CHECK(a.notify && a.notify_present);
}
static void test_replace_then_erase(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, true);
    vk_ccid_slot_changed(&s, true);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, false);
    CHECK(!a.notify);
    a = vk_ccid_slot_sent(&s);
    CHECK(!a.notify);
    a = vk_ccid_slot_timer(&s);
    CHECK(!a.notify && !s.present);
}
static void test_change_while_insertion_unread(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, false);
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, true);
    CHECK(a.notify && a.notify_present);
    a = vk_ccid_slot_changed(&s, true);
    CHECK(!a.notify && !s.present && a.timer_ms == 2000);
    a = vk_ccid_slot_sent(&s);
    CHECK(a.notify && !a.notify_present);
    a = vk_ccid_slot_sent(&s);
    CHECK(a.timer_ms == 300);
    a = vk_ccid_slot_timer(&s);
    CHECK(a.notify && a.notify_present);
}
static void test_unread(void)
{
    vk_ccid_slot_t s = {0}; vk_ccid_slot_open(&s, true);
    vk_ccid_slot_changed(&s, true);
    vk_ccid_slot_action_t a = vk_ccid_slot_timer(&s);
    CHECK(!a.notify && s.present);
    a = vk_ccid_slot_sent(&s);
    CHECK(a.notify && a.notify_present);
    a = vk_ccid_slot_sent(&s);
    CHECK(!a.notify);
}
static void test_closed(void)
{
    vk_ccid_slot_t s = {0};
    vk_ccid_slot_action_t a = vk_ccid_slot_changed(&s, true);
    CHECK(!a.notify && a.timer_ms == 0);
    vk_ccid_slot_open(&s, true);
    CHECK(s.present);
    vk_ccid_slot_close(&s);
    a = vk_ccid_slot_changed(&s, false);
    CHECK(!a.notify);
}
/* Messages alternate and match the slot, and the card stays out for a while after every removal */
static void check_message(const vk_ccid_slot_t *s, vk_ccid_slot_action_t a, bool last)
{
    CHECK(a.notify_present == !last && a.notify_present == s->present);
    CHECK(a.notify_present || (s->timer_armed && a.timer_ms == VK_CCID_UNREAD_MS));
}

static void test_sequences(void)
{
    vk_ccid_slot_t s = {0};
    for (unsigned start = 0; start < 2; start++) {
        for (unsigned code = 0; code < 65536; code++) {
            s = (vk_ccid_slot_t){0}; vk_ccid_slot_open(&s, start != 0);
            bool last = start != 0, in_flight = false; unsigned bits = code;
            for (int i = 0; i < 8; i++) {
                unsigned event = bits & 3u; bits >>= 2;
                vk_ccid_slot_action_t a;
                if (event == 0) a = vk_ccid_slot_changed(&s, true);
                else if (event == 1) a = vk_ccid_slot_changed(&s, false);
                else if (event == 2) { if (!in_flight) continue; in_flight = false; a = vk_ccid_slot_sent(&s); }
                else { if (!s.timer_armed) continue; a = vk_ccid_slot_timer(&s); }
                if (a.notify) { CHECK(!in_flight); in_flight = true; check_message(&s, a, last); last = a.notify_present; }
            }
            for (int n = 0; n < 20 && (in_flight || s.timer_armed); n++) {
                vk_ccid_slot_action_t a = in_flight ? vk_ccid_slot_sent(&s) : vk_ccid_slot_timer(&s);
                in_flight = a.notify;
                if (a.notify) { check_message(&s, a, last); last = a.notify_present; }
            }
            CHECK(!in_flight && !s.in_flight && !s.timer_armed); CHECK(s.present == s.wanted); CHECK(last == s.present);
            if (s_fail) return;
        }
    }
}

int main(void)
{
    test_message(); test_erase(); test_replace(); test_insert(); test_erase_then_setup();
    test_replace_then_erase(); test_change_while_insertion_unread(); test_unread();
    test_closed(); test_sequences();
    printf(s_fail ? "%d check(s) failed\n" : "ccid_slot: all tests passed\n", s_fail);
    return s_fail != 0;
}
