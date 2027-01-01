#pragma once

#include "esp_err.h"
#include "vk_ccid_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VK_CCID_U32(v)  (uint8_t)((v) & 0xFFu), (uint8_t)(((v) >> 8) & 0xFFu), \
                        (uint8_t)(((v) >> 16) & 0xFFu), (uint8_t)(((v) >> 24) & 0xFFu)

/* Interface (9) + CCID functional (54) + Bulk OUT (7) + Bulk IN (7) + Interrupt IN (7) */
#define VK_CCID_DESC_LEN    84
#define VK_CCID_INT_SIZE    8

#define VK_CCID_DESCRIPTOR(itf, stridx, ep_out, ep_in, ep_int) \
    9, TUSB_DESC_INTERFACE, itf, 0, 3, TUSB_CLASS_SMART_CARD, 0x00, 0x00, stridx, \
    54, 0x21, 0x10, 0x01,           /* bcdCCID 1.10 */ \
    0,                              /* bMaxSlotIndex */ \
    0x07,                           /* bVoltageSupport: 5V/3V/1.8V */ \
    VK_CCID_U32(0x00000002u),       /* dwProtocols: T=1 */ \
    VK_CCID_U32(4000u),             /* dwDefaultClock (kHz, nominal) */ \
    VK_CCID_U32(4000u),             /* dwMaximumClock */ \
    0,                              /* bNumClockSupported */ \
    VK_CCID_U32(307200u),           /* dwDataRate (nominal) */ \
    VK_CCID_U32(307200u),           /* dwMaxDataRate */ \
    0,                              /* bNumDataRatesSupported */ \
    VK_CCID_U32(VK_CCID_MAX_APDU),  /* dwMaxIFSD */ \
    VK_CCID_U32(0u),                /* dwSynchProtocols */ \
    VK_CCID_U32(0u),                /* dwMechanical */ \
    VK_CCID_U32(0x000400FEu),       /* dwFeatures: all automatic, short + extended APDU level */ \
    VK_CCID_U32(VK_CCID_MAX_MSG),   /* dwMaxCCIDMessageLength */ \
    0xFF, 0xFF,                     /* bClassGetResponse, bClassEnvelope: echo */ \
    0x00, 0x00,                     /* wLcdLayout */ \
    0x00,                           /* bPINSupport */ \
    1,                              /* bMaxCCIDBusySlots */ \
    7, TUSB_DESC_ENDPOINT, ep_out, TUSB_XFER_BULK, VK_CCID_PKT_SIZE, 0, 0, \
    7, TUSB_DESC_ENDPOINT, ep_in, TUSB_XFER_BULK, VK_CCID_PKT_SIZE, 0, 0, \
    7, TUSB_DESC_ENDPOINT, ep_int, TUSB_XFER_INTERRUPT, VK_CCID_INT_SIZE, 0, 16    /* Card removed or inserted */

/* The card was set up, changed or erased: shows the PC a removal, an insertion, or both. Call it from any task. */
void vk_ccid_card_changed(void);
/* Starts the CCID worker task. Call before vk_usb_init(). */
esp_err_t vk_ccid_init(void);

#ifdef __cplusplus
}
#endif
