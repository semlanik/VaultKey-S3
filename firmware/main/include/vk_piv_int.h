#pragma once

/* Internal to the PIV application: data object builders (vk_piv_objects.c) used by vk_piv.c. Pure C. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VK_PIV_CERT_MAX     2800u   /* DER certificate */

/* Full PIV AID, 11 bytes: A0 00 00 03 08 00 00 10 00 01 00 */
#define VK_PIV_AID_LEN      11u
#define VK_PIV_AID_MIN_LEN  5u      /* Shortest right-truncated AID that is accepted */
extern const uint8_t VK_PIV_AID[VK_PIV_AID_LEN];

/* Bounded BER-TLV writer. After an overflow, ok stays false and nothing more is written. */
typedef struct { uint8_t *buf; size_t cap; size_t len; bool ok; } vk_tlv_t;

void vk_tlv_init(vk_tlv_t *w, uint8_t *buf, size_t cap);
/* Bytes a length field takes: 1 (<128), 2 (<256) or 3. */
size_t vk_tlv_len_size(size_t len);
/* Tag of one to three bytes, for example 0x53, 0x5F2F; most significant byte first, no leading zeros. */
void vk_tlv_header(vk_tlv_t *w, uint32_t tag, size_t len);
void vk_tlv_raw(vk_tlv_t *w, const uint8_t *data, size_t len);
void vk_tlv_put(vk_tlv_t *w, uint32_t tag, const uint8_t *data, size_t len);

/* Reads one TLV at *off. False on truncation, an indefinite length or a length over three bytes. Advances *off. */
bool vk_tlv_read(const uint8_t *buf, size_t len, size_t *off, uint32_t *tag, const uint8_t **val, size_t *val_len);

/* Builders return the encoded length, or 0 when cap is too small. Layouts: NIST SP 800-73-5 part 1. */
size_t vk_piv_build_apt(uint8_t *out, size_t cap);
size_t vk_piv_build_discovery(uint8_t *out, size_t cap);
/* FASC-N: D4 E7 39 DA 73 9C ED 39 CE 73 9D 83 68 58 21 08 42 10 84 21 C8 42 10 C3 EB (non-federal, all nines) */
size_t vk_piv_build_chuid(const uint8_t guid[16], uint8_t *out, size_t cap);
size_t vk_piv_build_ccc(const uint8_t guid[16], uint8_t *out, size_t cap);
size_t vk_piv_build_cert_object(const uint8_t *der, size_t der_len, uint8_t *out, size_t cap);
