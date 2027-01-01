#pragma once

/*
 * Replies to the phone wait here until it reads them with a control request, because the ESP32-S3 has no IN endpoint left.
 * Lock-free: one writer (vk_cmd task) and one reader (TinyUSB task, which also calls clear()).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VK_USB_REPLY_PREFIX_LEN 2u

/* Returns the number of bytes taken: less than len when the buffer is full. It holds VK_MAX_FRAME_LEN bytes. */
size_t vk_usb_reply_write(const uint8_t *data, size_t len);
/*
 * Writes the number of bytes that still wait after this answer (2 bytes, little-endian), then up to cap - 2 bytes of data.
 * drop_unread discards everything first. Returns the length of the answer, or 0 when cap is below 2.
 */
size_t vk_usb_reply_read(uint8_t *out, size_t cap, bool drop_unread);
void vk_usb_reply_clear(void);

#ifdef __cplusplus
}
#endif
