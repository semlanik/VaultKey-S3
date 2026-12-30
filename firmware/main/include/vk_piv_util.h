#pragma once

/* Pure helpers behind the companion PIV commands (vk_cmd_piv.c). Host tests: test_piv_util.c */

#include "vk_piv.h"
#include "vk_piv_int.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* True when der starts with 0x30 and its outer DER length covers exactly len bytes (len <= VK_PIV_CERT_MAX). */
bool vk_piv_der_outer_ok(const uint8_t *der, size_t len);

/* Certificate upload. The caller owns buf (VK_PIV_CERT_MAX bytes). */
typedef struct { uint8_t *buf; size_t total; size_t got; uint8_t slot; bool active; } vk_piv_staging_t;
typedef enum { VK_PIV_STAGE_MORE, VK_PIV_STAGE_COMPLETE, VK_PIV_STAGE_ERROR } vk_piv_stage_res_t;

void vk_piv_staging_reset(vk_piv_staging_t *s);     /* Keeps buf; forgets everything else */
/*
 * Offset 0 always starts over. Later chunks need the same slot and total and offset == got. An empty chunk, a chunk past total,
 * total == 0 or total > VK_PIV_CERT_MAX is an error. COMPLETE also requires vk_piv_der_outer_ok(). Any error resets the staging.
 */
vk_piv_stage_res_t vk_piv_staging_add(vk_piv_staging_t *s, uint8_t slot, size_t offset, size_t total,
                                      const uint8_t *data, size_t len);

/* EMSA-PKCS1-v1_5 block for a SHA-256 digest: 00 01 FF.. 00 DigestInfo digest (256 bytes). */
void vk_piv_rsa_pkcs1_sha256(const uint8_t digest32[32], uint8_t out256[256]);

vk_status_t vk_piv_to_status(vk_piv_res_t r);       /* Status for the companion app */

/* "9a" "9c" "9d" and "p256" "p384" "rsa2048"; 0 or NULL when unknown */
uint8_t vk_piv_slot_from_name(const char *name);
const char *vk_piv_slot_name(uint8_t slot);
uint8_t vk_piv_alg_from_name(const char *name);
const char *vk_piv_alg_name(uint8_t alg);

#ifdef __cplusplus
}
#endif
