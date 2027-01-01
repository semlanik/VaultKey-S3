#include "vk_usb_reply.h"
#include "vk_protocol.h"

#include <stdatomic.h>

#define RING_LEN    (VK_MAX_FRAME_LEN + 1u)     /* One byte stays free to tell full from empty */

static uint8_t s_ring[RING_LEN];
static atomic_size_t s_head;    /* Next byte to write; changed by the writer only */
static atomic_size_t s_tail;    /* Next byte to read; changed by the reader only */

static size_t waiting(size_t head, size_t tail)
{
    return (head + RING_LEN - tail) % RING_LEN;
}

size_t vk_usb_reply_write(const uint8_t *data, size_t len)
{
    size_t head = atomic_load_explicit(&s_head, memory_order_relaxed);
    size_t room = RING_LEN - 1u - waiting(head, atomic_load_explicit(&s_tail, memory_order_acquire));
    size_t n = len < room ? len : room;
    for (size_t i = 0; i < n; i++) {
        s_ring[head] = data[i];
        head = (head + 1u) % RING_LEN;
    }
    atomic_store_explicit(&s_head, head, memory_order_release);
    return n;
}

size_t vk_usb_reply_read(uint8_t *out, size_t cap, bool drop_unread)
{
    if (cap < VK_USB_REPLY_PREFIX_LEN) {
        return 0;
    }
    if (drop_unread) {
        vk_usb_reply_clear();
    }
    size_t tail = atomic_load_explicit(&s_tail, memory_order_relaxed);
    size_t total = waiting(atomic_load_explicit(&s_head, memory_order_acquire), tail);
    size_t n = cap - VK_USB_REPLY_PREFIX_LEN < total ? cap - VK_USB_REPLY_PREFIX_LEN : total;
    size_t left = total - n;
    vk_write_u16_le(out, (uint16_t)left);
    for (size_t i = 0; i < n; i++) {
        out[VK_USB_REPLY_PREFIX_LEN + i] = s_ring[tail];
        tail = (tail + 1u) % RING_LEN;
    }
    atomic_store_explicit(&s_tail, tail, memory_order_release);
    return VK_USB_REPLY_PREFIX_LEN + n;
}

void vk_usb_reply_clear(void)
{
    atomic_store_explicit(&s_tail, atomic_load_explicit(&s_head, memory_order_acquire), memory_order_release);
}
