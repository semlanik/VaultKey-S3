#pragma once

/*
 * Decides when the virtual card is in the reader and what the host is told about it (RDR_to_PC_NotifySlotChange).
 * Pure C, tested on the host. The caller serializes all calls and performs the returned action.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VK_CCID_SWAP_MS     300u    /* The card stays out at least this long after the host has read the removal */
#define VK_CCID_UNREAD_MS   2000u   /* Or this long after the removal when the host does not read it */
#define VK_CCID_SLOT_MSG_LEN 2u

typedef struct {
    bool open;          /* The host has configured the reader */
    bool present;       /* What the host sees in the slot */
    bool wanted;        /* Whether a card belongs in the slot once pending changes are done */
    bool told;          /* State in the last message, or at open() */
    bool in_flight;     /* A message has not been read yet */
    bool timer_armed;
    bool removal_due;   /* The card left, but the message could not be sent yet */
} vk_ccid_slot_t;

typedef struct {
    bool notify;                /* Send vk_ccid_slot_message(notify_present). If that fails, call sent(). */
    bool notify_present;
    uint32_t timer_ms;          /* Restart the timer with this time; 0 = leave it alone */
} vk_ccid_slot_action_t;

/* The host asks for the state itself after configuration, so this sends nothing. */
void vk_ccid_slot_open(vk_ccid_slot_t *s, bool has_card);
void vk_ccid_slot_close(vk_ccid_slot_t *s);
/* The card was set up, changed or erased. A card in the slot always leaves first. */
vk_ccid_slot_action_t vk_ccid_slot_changed(vk_ccid_slot_t *s, bool has_card);
/* The host has read the message in flight. */
vk_ccid_slot_action_t vk_ccid_slot_sent(vk_ccid_slot_t *s);
vk_ccid_slot_action_t vk_ccid_slot_timer(vk_ccid_slot_t *s);

/* Returns VK_CCID_SLOT_MSG_LEN. */
size_t vk_ccid_slot_message(bool present, uint8_t out[VK_CCID_SLOT_MSG_LEN]);

#ifdef __cplusplus
}
#endif
