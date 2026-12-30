#pragma once

#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"
#include "vk_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* BOOT confirmation, at most 10 s; false on timeout or disconnect. */
typedef bool (*vk_cmd_piv_presence_t)(vk_transport_id_t transport);

/*
 * Runs one PIV command (0x70..0x77) for an unlocked, owning session. Returns the status and a new body in *rsp (may stay NULL);
 * the caller sends and deletes it. Runs only in the vk_cmd task.
 */
vk_status_t vk_cmd_piv_dispatch(vk_transport_id_t transport, uint8_t opcode, const cJSON *req,
                                vk_cmd_piv_presence_t wait_presence, cJSON **rsp);

/* Marks a partial certificate upload as stale. Callable from any task; vk_cmd frees it before the next use. */
void vk_cmd_piv_staging_reset(void);

#ifdef __cplusplus
}
#endif
