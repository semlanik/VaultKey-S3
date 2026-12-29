#include "vk_ccid.h"
#include "vk_crypto.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tusb.h"
#include "device/usbd_pvt.h"

static const char *TAG = "vk_ccid";

#define CCID_REQ_ABORT  0x01

/*
 * The buffers have one owner at a time:
 *   RECEIVING  -> TinyUSB task (bulk OUT armed)
 *   PROCESSING -> vk_ccid task (bulk OUT not armed, so the host is held off)
 *   SENDING    -> USB hardware (bulk IN in flight)
 */
typedef enum { CCID_RECEIVING, CCID_PROCESSING, CCID_SENDING } ccid_state_t;

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static ccid_state_t s_state = CCID_RECEIVING;
static bool s_open = false;
static uint32_t s_generation = 0;   /* Bumped on every bus reset / configuration */
static uint8_t s_rhport = 0;
static uint8_t s_itf = 0;
static uint8_t s_ep_out = 0;
static uint8_t s_ep_in = 0;
static bool s_zlp_pending = false;
static TaskHandle_t s_task = NULL;

/* Internal SRAM on purpose: PINs and imported keys will pass through these buffers */
static vk_ccid_proto_t s_proto;
CFG_TUD_MEM_SECTION CFG_TUD_MEM_ALIGN static uint8_t s_out_pkt[VK_CCID_PKT_SIZE];

/* No applets yet: a well-formed card that contains no applications */
static size_t card_apdu(const uint8_t *apdu, size_t len, uint8_t *rsp, size_t rsp_cap)
{
    (void)rsp_cap;
    uint16_t sw = 0x6D00;       /* INS not supported */
    if (len < 4) {
        sw = 0x6700;            /* Wrong length */
    } else if (apdu[1] == 0xA4) {
        sw = 0x6A82;            /* SELECT: application not found */
    }
    rsp[0] = (uint8_t)(sw >> 8);
    rsp[1] = (uint8_t)(sw & 0xFFu);
    return 2;
}

static void arm_out(void)
{
    /* Claim fails harmlessly if the endpoint is already armed */
    if (usbd_edpt_claim(s_rhport, s_ep_out)) {
        if (!usbd_edpt_xfer(s_rhport, s_ep_out, s_out_pkt, sizeof(s_out_pkt), false)) {
            usbd_edpt_release(s_rhport, s_ep_out);
        }
    }
}

static void wipe_buffers(void)
{
    vk_crypto_zeroize(s_proto.rx, sizeof(s_proto.rx));
    vk_crypto_zeroize(s_proto.tx, sizeof(s_proto.tx));
}

static void vk_ccid_task(void *arg)
{
    (void)arg;
    while (1) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

        taskENTER_CRITICAL(&s_lock);
        bool pending = (s_state == CCID_PROCESSING);
        uint32_t generation = s_generation;
        taskEXIT_CRITICAL(&s_lock);
        if (!pending) {
            continue;
        }

        size_t len = vk_ccid_proto_process(&s_proto);

        taskENTER_CRITICAL(&s_lock);
        bool send = s_open && generation == s_generation && len > 0;
        if (send) {
            s_state = CCID_SENDING;
            s_zlp_pending = (len % VK_CCID_PKT_SIZE) == 0;
        }
        taskEXIT_CRITICAL(&s_lock);

        if (send && usbd_edpt_claim(s_rhport, s_ep_in)) {
            if (usbd_edpt_xfer(s_rhport, s_ep_in, s_proto.tx, (uint16_t)len, false)) {
                continue; /* ccid_xfer_cb() takes over */
            }
            usbd_edpt_release(s_rhport, s_ep_in);
        }

        /* The bus was reset while we were working: the reply belongs to nobody */
        ESP_LOGW(TAG, "Reply dropped (USB reset or endpoint error)");
        vk_ccid_proto_bus_reset(&s_proto);
        wipe_buffers();
        taskENTER_CRITICAL(&s_lock);
        s_state = CCID_RECEIVING;
        bool rearm = s_open;
        taskEXIT_CRITICAL(&s_lock);
        if (rearm) {
            arm_out();
        }
    }
}

/* ---- TinyUSB class driver (callbacks run in the TinyUSB task) ---- */

static void ccid_init(void)
{
}

static bool ccid_deinit(void)
{
    return true;
}

static void ccid_reset(uint8_t rhport)
{
    (void)rhport;
    taskENTER_CRITICAL(&s_lock);
    s_open = false;
    s_generation++;
    bool idle = (s_state != CCID_PROCESSING);
    if (idle) {
        s_state = CCID_RECEIVING;
    }
    taskEXIT_CRITICAL(&s_lock);
    if (idle) { /* Otherwise vk_ccid_task cleans up when it notices the new generation */
        vk_ccid_proto_bus_reset(&s_proto);
        wipe_buffers();
    }
}

static uint16_t ccid_open(uint8_t rhport, tusb_desc_interface_t const *itf, uint16_t max_len)
{
    TU_VERIFY(itf->bInterfaceClass == TUSB_CLASS_SMART_CARD, 0);
    TU_ASSERT(max_len >= VK_CCID_DESC_LEN && itf->bNumEndpoints == 2, 0);

    uint8_t const *ep = tu_desc_next(tu_desc_next(itf)); /* Skip the CCID functional descriptor */
    uint8_t ep_out = 0, ep_in = 0;
    TU_ASSERT(usbd_open_edpt_pair(rhport, ep, 2, TUSB_XFER_BULK, &ep_out, &ep_in), 0);

    taskENTER_CRITICAL(&s_lock);
    s_rhport = rhport;
    s_itf = itf->bInterfaceNumber;
    s_ep_out = ep_out;
    s_ep_in = ep_in;
    s_open = true;
    bool idle = (s_state != CCID_PROCESSING);
    taskEXIT_CRITICAL(&s_lock);
    if (idle) {
        arm_out();
    }
    return VK_CCID_DESC_LEN;
}

static bool ccid_control_xfer_cb(uint8_t rhport, uint8_t stage, tusb_control_request_t const *req)
{
    if (req->bmRequestType_bit.type != TUSB_REQ_TYPE_CLASS ||
        req->bmRequestType_bit.recipient != TUSB_REQ_RCPT_INTERFACE ||
        tu_u16_low(req->wIndex) != s_itf || req->bRequest != CCID_REQ_ABORT) {
        return false; /* Stall: we advertise no clock or data-rate tables */
    }
    /* The matching PC_to_RDR_Abort is answered once the current command has finished */
    return (stage == CONTROL_STAGE_SETUP) ? tud_control_status(rhport, req) : true;
}

static bool ccid_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t result, uint32_t len)
{
    if (ep_addr == s_ep_out) {
        if (s_state != CCID_RECEIVING) {
            return true;
        }
        bool ready = result == XFER_RESULT_SUCCESS && vk_ccid_proto_feed(&s_proto, s_out_pkt, len);
        vk_crypto_zeroize(s_out_pkt, sizeof(s_out_pkt));
        if (ready) {
            taskENTER_CRITICAL(&s_lock);
            s_state = CCID_PROCESSING;
            taskEXIT_CRITICAL(&s_lock);
            xTaskNotifyGive(s_task);
        } else {
            arm_out();
        }
        return true;
    }

    if (ep_addr == s_ep_in && s_state == CCID_SENDING) {
        /* A reply that is a multiple of 64 bytes needs a ZLP so the host sees its end */
        if (s_zlp_pending) {
            s_zlp_pending = false;
            if (usbd_edpt_claim(rhport, s_ep_in)) {
                if (usbd_edpt_xfer(rhport, s_ep_in, NULL, 0, false)) {
                    return true;
                }
                usbd_edpt_release(rhport, s_ep_in);
            }
        }
        wipe_buffers();
        taskENTER_CRITICAL(&s_lock);
        s_state = CCID_RECEIVING;
        taskEXIT_CRITICAL(&s_lock);
        arm_out();
    }
    return true;
}

static const usbd_class_driver_t s_ccid_driver = {
    .name = "CCID",
    .init = ccid_init,
    .deinit = ccid_deinit,
    .reset = ccid_reset,
    .open = ccid_open,
    .control_xfer_cb = ccid_control_xfer_cb,
    .xfer_cb = ccid_xfer_cb,
};

/* Overrides TinyUSB's weak default to register the CCID class driver */
usbd_class_driver_t const *usbd_app_driver_get_cb(uint8_t *driver_count)
{
    *driver_count = 1;
    return &s_ccid_driver;
}

esp_err_t vk_ccid_init(void)
{
    vk_ccid_proto_init(&s_proto, card_apdu, NULL);
    /* Below vk_fido/vk_cmd (5) so card work never delays a passkey login */
    if (xTaskCreate(vk_ccid_task, "vk_ccid", 4096, NULL, 4, &s_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "CCID smart card interface ready (EP4 IN/OUT 64B, no applets)");
    return ESP_OK;
}
