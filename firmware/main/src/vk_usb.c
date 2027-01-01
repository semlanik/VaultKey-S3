#include "vk_usb.h"
#include "vk_ctaphid.h"
#include "vk_hid_keyboard.h"
#include "vk_protocol.h"
#include "vk_usb_reply.h"
#include "board_config.h"
#ifdef CONFIG_VAULTKEY_CCID
#include "vk_ccid.h"
#endif

#include "class/hid/hid_device.h"
#include "class/vendor/vendor_device.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tinyusb.h"
#include "tinyusb_default_config.h"
#include "tusb.h"

#include <stdio.h>
#include <string.h>

static const char *TAG = "vk_usb";

static vk_usb_rx_cb_t s_rx_cb = NULL;
static vk_usb_conn_cb_t s_conn_cb = NULL;
static volatile bool s_usb_mounted = false;
static char s_serial_str[17] = "000000000000";

/*
 * Interface & Endpoint Allocation (ESP32-S3 DWC2 max 5 active IN EPs / 5 TX FIFOs):
 * - EP0 IN/OUT: Control (1st IN FIFO)
 * - Interface 0 (HID Keyboard):     EP1 IN (0x81)                  -> 2nd IN FIFO
 * - Interface 1 (Vendor Bulk):      EP2 OUT (0x02); the phone reads replies with control requests on EP0
 * - Interface 2 (FIDO2 CTAPHID):    EP3 OUT (0x03), EP3 IN (0x83)  -> 3rd IN FIFO
 * - Interface 3 (CCID smart card):  EP4 OUT (0x04), EP4 IN (0x84)  -> 4th IN FIFO
 *                                   EP2 IN (0x82), interrupt       -> 5th IN FIFO
 * Windows never asks for the slot state itself, so CCID needs the interrupt endpoint to report card removal.
 * Interface 3 exists only with CONFIG_VAULTKEY_CCID.
 */
enum {
    ITF_NUM_HID = 0,
    ITF_NUM_VENDOR = 1,
    ITF_NUM_FIDO2 = 2,
#ifdef CONFIG_VAULTKEY_CCID
    ITF_NUM_CCID,
#endif
    ITF_NUM_TOTAL
};

#define HID_INSTANCE_KBD    0
#define HID_INSTANCE_FIDO2  1

#define EPNUM_HID_IN        0x81
#define EPNUM_VENDOR_OUT    0x02
#define EPNUM_FIDO2_OUT     0x03
#define EPNUM_FIDO2_IN      0x83
#define EPNUM_CCID_OUT      0x04
#define EPNUM_CCID_IN       0x84
#define EPNUM_CCID_INT      0x82

#define VENDOR_REQ_READ     0x01    /* bRequest: read waiting replies; wValue 1 drops older ones first */
#define VENDOR_READ_MAX     512

enum {
    STRID_LANGID = 0,
    STRID_MANUFACTURER,
    STRID_PRODUCT,
    STRID_SERIAL,
    STRID_HID,
    STRID_VENDOR,
    STRID_FIDO2,
    STRID_CCID,
};

/* Instance 0: Boot-protocol 8-byte Keyboard Report Descriptor (no Report ID prefix) */
static const uint8_t s_hid_kbd_report_desc[] = {
    TUD_HID_REPORT_DESC_KEYBOARD()
};

/* Instance 1: FIDO Alliance CTAPHID Report Descriptor (Usage Page 0xF1D0, 64B In/Out) */
static const uint8_t s_hid_fido_report_desc[] = {
    TUD_HID_REPORT_DESC_FIDO_U2F(VK_CTAPHID_PKT_SIZE)
};

/* One revision per interface set: Windows caches descriptors per revision */
#ifdef CONFIG_VAULTKEY_CCID
#define VK_USB_BCD_DEVICE       0x0130
#else
#define VK_USB_BCD_DEVICE       0x0131
#endif

static const tusb_desc_device_t s_device_desc = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = 0x0200,
    .bDeviceClass       = 0x00,
    .bDeviceSubClass    = 0x00,
    .bDeviceProtocol    = 0x00,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor           = VK_USB_VID,
    .idProduct          = VK_USB_PID,
    .bcdDevice          = VK_USB_BCD_DEVICE,
    .iManufacturer      = STRID_MANUFACTURER,
    .iProduct           = STRID_PRODUCT,
    .iSerialNumber      = STRID_SERIAL,
    .bNumConfigurations = 0x01
};

static const char *s_string_desc[] = {
    (const char[]){0x09, 0x04},     /* 0: English (0x0409) */
    "VaultKey-S3",                  /* 1: Manufacturer */
    "VaultKey-S3 Security Key",     /* 2: Product */
    s_serial_str,                   /* 3: Serial Number */
    "VaultKey HID Keyboard",        /* 4: Interface 0 */
    "VaultKey Vendor Bulk",         /* 5: Interface 1 */
    "VaultKey FIDO2 CTAP2",         /* 6: Interface 2 */
#ifdef CONFIG_VAULTKEY_CCID
    "VaultKey Smart Card",          /* 7: Interface 3 */
#endif
};

#define VK_VENDOR_RAW_DESC_LEN  16
#ifdef CONFIG_VAULTKEY_CCID
#define VK_CCID_LEN             VK_CCID_DESC_LEN
#else
#define VK_CCID_LEN             0
#endif
#define VK_CONFIG_TOTAL_LEN     (TUD_CONFIG_DESC_LEN + TUD_HID_DESC_LEN + VK_VENDOR_RAW_DESC_LEN + TUD_HID_INOUT_DESC_LEN + VK_CCID_LEN)

static const uint8_t s_config_desc[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, VK_CONFIG_TOTAL_LEN, TUSB_DESC_CONFIG_ATT_REMOTE_WAKEUP, 100),

    /* Interface 0: Boot HID Keyboard (EP1 IN, 8 bytes, 5ms polling) */
    TUD_HID_DESCRIPTOR(ITF_NUM_HID, STRID_HID, HID_ITF_PROTOCOL_KEYBOARD,
                       sizeof(s_hid_kbd_report_desc), EPNUM_HID_IN, 8, 5),

    /* Interface 1: Vendor Bulk (Class 0xFF, SubClass 0x56, Protocol 0x01) */
    9, TUSB_DESC_INTERFACE, ITF_NUM_VENDOR, 0, 1,
    VK_USB_VENDOR_CLASS, VK_USB_VENDOR_SUBCLASS, VK_USB_VENDOR_PROTOCOL, STRID_VENDOR,

    /* Endpoint 2 Bulk OUT (64B Full-Speed) */
    7, TUSB_DESC_ENDPOINT, EPNUM_VENDOR_OUT, TUSB_XFER_BULK,
    (uint8_t)(VK_USB_VENDOR_EP_SIZE & 0xFFu), (uint8_t)((VK_USB_VENDOR_EP_SIZE >> 8) & 0xFFu), 0,

    /* Interface 2: FIDO2 CTAPHID (EP3 OUT + EP3 IN, 64B Interrupt, 5ms polling) */
    TUD_HID_INOUT_DESCRIPTOR(ITF_NUM_FIDO2, STRID_FIDO2, HID_ITF_PROTOCOL_NONE,
                             sizeof(s_hid_fido_report_desc), EPNUM_FIDO2_OUT, EPNUM_FIDO2_IN,
                             VK_CTAPHID_PKT_SIZE, 5),

#ifdef CONFIG_VAULTKEY_CCID
    /* Interface 3: CCID smart card (EP4 OUT + EP4 IN, 64B Bulk; EP2 IN, 8B Interrupt) */
    VK_CCID_DESCRIPTOR(ITF_NUM_CCID, STRID_CCID, EPNUM_CCID_OUT, EPNUM_CCID_IN, EPNUM_CCID_INT),
#endif
};
_Static_assert(sizeof(s_config_desc) == VK_CONFIG_TOTAL_LEN, "USB configuration descriptor length mismatch");

/* TinyUSB HID Callbacks */
uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
{
    if (instance == HID_INSTANCE_FIDO2) {
        return s_hid_fido_report_desc;
    }
    return s_hid_kbd_report_desc;
}

uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer, uint16_t reqlen)
{
    (void)instance;
    (void)report_id;
    (void)report_type;
    (void)buffer;
    (void)reqlen;
    return 0;
}

void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type,
                           uint8_t const *buffer, uint16_t bufsize)
{
    (void)report_id;
    if (!buffer || bufsize == 0) {
        return;
    }
    if (instance == HID_INSTANCE_KBD) {
        /* Boot keyboard output report byte: bit 0 = NumLock, bit 1 = CapsLock */
        if (report_type == HID_REPORT_TYPE_OUTPUT) {
            vk_hid_keyboard_set_led_state(buffer[0]);
        }
    } else if (instance == HID_INSTANCE_FIDO2) {
        if (report_type == HID_REPORT_TYPE_OUTPUT || report_type == HID_REPORT_TYPE_INVALID) {
            vk_ctaphid_on_rx(buffer, bufsize);
        }
    }
}

void tud_hid_report_complete_cb(uint8_t instance, uint8_t const *report, uint16_t len)
{
    (void)report;
    (void)len;
    if (instance == HID_INSTANCE_FIDO2) {
        vk_ctaphid_on_tx_complete();
    }
}

/* TinyUSB Vendor Bulk RX Callback (runs in TinyUSB task context) */
void tud_vendor_rx_cb(uint8_t itf, uint8_t const *buffer, uint16_t bufsize)
{
    (void)buffer;
    (void)bufsize;
    uint8_t rx_tmp[VK_USB_VENDOR_EP_SIZE];

    while (tud_vendor_n_available(itf) > 0) {
        uint32_t count = tud_vendor_n_read(itf, rx_tmp, sizeof(rx_tmp));
        if (count > 0 && s_rx_cb) {
            s_rx_cb(rx_tmp, count);
        }
    }
}

/* The phone reads replies here (runs in the TinyUSB task) */
bool tud_vendor_control_xfer_cb(uint8_t rhport, uint8_t stage, tusb_control_request_t const *req)
{
    static uint8_t answer[VENDOR_READ_MAX];     /* Sent after this function returns */
    if (req->bmRequestType_bit.direction != TUSB_DIR_IN || req->bmRequestType_bit.type != TUSB_REQ_TYPE_VENDOR ||
        req->bmRequestType_bit.recipient != TUSB_REQ_RCPT_INTERFACE || req->bRequest != VENDOR_REQ_READ ||
        req->wIndex != ITF_NUM_VENDOR || req->wValue > 1 || req->wLength < VK_USB_REPLY_PREFIX_LEN) {
        return false;
    }
    if (stage != CONTROL_STAGE_SETUP) {
        return true;
    }
    size_t cap = req->wLength < sizeof(answer) ? req->wLength : sizeof(answer);
    return tud_control_xfer(rhport, req, answer, (uint16_t)vk_usb_reply_read(answer, cap, req->wValue == 1));
}

static void vk_usb_event_cb(tinyusb_event_t *event, void *arg)
{
    (void)arg;
    switch (event->id) {
    case TINYUSB_EVENT_ATTACHED:
        vk_usb_reply_clear();
        s_usb_mounted = true;
        ESP_LOGI(TAG, "USB composite attached/mounted");
        if (s_conn_cb) {
            s_conn_cb(true);
        }
        break;
    case TINYUSB_EVENT_DETACHED:
        vk_usb_reply_clear();
        s_usb_mounted = false;
        ESP_LOGI(TAG, "USB detached");
        if (s_conn_cb) {
            s_conn_cb(false);
        }
        break;
    default:
        break;
    }
}

esp_err_t vk_usb_init(vk_usb_rx_cb_t rx_cb, vk_usb_conn_cb_t conn_cb)
{
    s_rx_cb = rx_cb;
    s_conn_cb = conn_cb;

    uint8_t mac[6] = {0};
    if (esp_read_mac(mac, ESP_MAC_BT) == ESP_OK) {
        snprintf(s_serial_str, sizeof(s_serial_str),
                 "%02X%02X%02X%02X%02X%02X",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG();
    tusb_cfg.event_cb = vk_usb_event_cb;
    tusb_cfg.descriptor.device = &s_device_desc;
    tusb_cfg.descriptor.string = s_string_desc;
    tusb_cfg.descriptor.string_count = sizeof(s_string_desc) / sizeof(s_string_desc[0]);
    tusb_cfg.descriptor.full_speed_config = s_config_desc;

    esp_err_t err = tinyusb_driver_install(&tusb_cfg);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "TinyUSB composite initialized (%d interfaces)", ITF_NUM_TOTAL);
    }
    return err;
}

esp_err_t vk_usb_vendor_send(const uint8_t *data, size_t len)
{
    if (!data || len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!tud_mounted()) {
        return ESP_ERR_INVALID_STATE;
    }

    size_t sent = 0;
    uint32_t waited_ms = 0;
    while (sent < len) {
        if (!tud_mounted()) {
            return ESP_ERR_INVALID_STATE;
        }
        size_t taken = vk_usb_reply_write(data + sent, len - sent);
        if (taken > 0) {
            sent += taken;
            waited_ms = 0;
        } else {
            if (waited_ms >= 2000) {
                ESP_LOGW(TAG, "USB vendor TX timeout after %u/%u bytes", (unsigned)sent, (unsigned)len);
                return ESP_ERR_TIMEOUT;
            }
            vTaskDelay(pdMS_TO_TICKS(1));
            waited_ms++;
        }
    }
    return ESP_OK;
}

esp_err_t vk_usb_fido_send(const uint8_t *report, size_t len)
{
    if (!report || len == 0 || len > VK_CTAPHID_PKT_SIZE) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!tud_mounted()) {
        return ESP_ERR_INVALID_STATE;
    }
    uint32_t waited_ms = 0;
    while (!tud_hid_n_ready(HID_INSTANCE_FIDO2)) {
        if (!tud_mounted()) {
            return ESP_ERR_INVALID_STATE;
        }
        if (waited_ms >= 500) {
            ESP_LOGW(TAG, "USB FIDO2 TX ready timeout");
            return ESP_ERR_TIMEOUT;
        }
        vTaskDelay(pdMS_TO_TICKS(1));
        waited_ms++;
    }
    return tud_hid_n_report(HID_INSTANCE_FIDO2, 0, report, (uint16_t)len)
           ? ESP_OK
           : ESP_FAIL;
}

bool vk_usb_is_mounted(void)
{
    return s_usb_mounted && tud_mounted();
}
