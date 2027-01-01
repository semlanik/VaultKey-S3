#include "vk_ccid_slot.h"

#define RDR_NOTIFY_SLOT_CHANGE  0x50u
#define SLOT0_PRESENT           0x01u
#define SLOT0_CHANGED           0x02u

/* Sends the oldest thing the host does not know yet, one message at a time */
static void tell(vk_ccid_slot_t *s, vk_ccid_slot_action_t *a)
{
    if (s->in_flight || (!s->removal_due && s->told == s->present)) {
        return;
    }
    a->notify = true;
    a->notify_present = !s->removal_due && s->present;
    s->told = a->notify_present;
    s->removal_due = false;
    s->in_flight = true;
    if (!a->notify_present) {       /* Also when a late message follows a card that is back already */
        s->present = false;
        s->timer_armed = true;
        a->timer_ms = VK_CCID_UNREAD_MS;
    }
}

void vk_ccid_slot_open(vk_ccid_slot_t *s, bool has_card)
{
    *s = (vk_ccid_slot_t){ .open = true, .present = has_card, .wanted = has_card, .told = has_card };
}

void vk_ccid_slot_close(vk_ccid_slot_t *s)
{
    *s = (vk_ccid_slot_t){ .present = s->wanted, .wanted = s->wanted, .told = s->wanted };
}

vk_ccid_slot_action_t vk_ccid_slot_changed(vk_ccid_slot_t *s, bool has_card)
{
    vk_ccid_slot_action_t a = { 0 };
    s->wanted = has_card;
    if (!s->open) {
        s->present = s->told = has_card;
        return a;
    }
    if (s->present) {
        s->present = false;
        s->removal_due = s->told;   /* A card the host never heard of leaves silently */
        s->timer_armed = true;
        a.timer_ms = VK_CCID_UNREAD_MS;
    } else if (has_card && !s->timer_armed) {
        s->present = true;
    }
    tell(s, &a);
    return a;
}

vk_ccid_slot_action_t vk_ccid_slot_sent(vk_ccid_slot_t *s)
{
    vk_ccid_slot_action_t a = { 0 };
    if (!s->in_flight) {
        return a;
    }
    s->in_flight = false;
    if (!s->told && !s->removal_due && s->timer_armed) {
        a.timer_ms = VK_CCID_SWAP_MS;
    }
    tell(s, &a);
    return a;
}

vk_ccid_slot_action_t vk_ccid_slot_timer(vk_ccid_slot_t *s)
{
    vk_ccid_slot_action_t a = { 0 };
    if (!s->timer_armed) {
        return a;
    }
    s->timer_armed = false;
    s->present = s->wanted;
    tell(s, &a);
    return a;
}

size_t vk_ccid_slot_message(bool present, uint8_t out[VK_CCID_SLOT_MSG_LEN])
{
    out[0] = RDR_NOTIFY_SLOT_CHANGE;
    out[1] = (uint8_t)(SLOT0_CHANGED | (present ? SLOT0_PRESENT : 0u));
    return VK_CCID_SLOT_MSG_LEN;
}
