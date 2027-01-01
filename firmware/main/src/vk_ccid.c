#include "vk_ccid.h"
#include "vk_apdu.h"
#include "vk_ccid_slot.h"
#include "vk_crypto.h"
#include "sdkconfig.h"
#ifdef CONFIG_VAULTKEY_PIV
#include "vk_piv.h"
#include "vk_piv_store.h"
#endif

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tusb.h"
#include "device/usbd_pvt.h"

static const char *TAG = "vk_ccid";

#define CCID_REQ_ABORT  0x01
#define PC_XFR_BLOCK    0x6F
#define WTX_PERIOD_US   1000000     /* Well below the 5 s after which hosts give up */
#define CCID_STACK      10240       /* PBKDF2, RSA and file access run in this task, as in vk_cmd and vk_fido */

/*
 * The buffers have one owner at a time:
 *   RECEIVING  -> TinyUSB task (bulk OUT armed)
 *   PROCESSING -> vk_ccid task (bulk OUT not armed, so the host is held off)
 *   SENDING    -> USB hardware (bulk IN in flight, or waiting for a time extension to leave)
 * s_in decides what may go to the bulk IN endpoint; only the time extension uses its own buffer.
 *
 * All state below changes in the TinyUSB task only, where bus reset, transfer callbacks and deferred functions run one
 * after the other. The vk_ccid task and the timer hand over with usbd_defer_func(), so a bus reset cannot come between.
 */
typedef enum { CCID_RECEIVING, CCID_PROCESSING, CCID_SENDING } ccid_state_t;

static ccid_state_t s_state = CCID_RECEIVING;
static bool s_open = false;
static uint32_t s_generation = 0;   /* Bumped on every bus reset / configuration */
static uint8_t s_rhport = 0;
static uint8_t s_itf = 0;
static uint8_t s_ep_out = 0;
static uint8_t s_ep_in = 0;
static uint8_t s_ep_int = 0;
static vk_ccid_slot_t s_slot;
static int64_t s_slot_due_us = 0;
static bool s_cmd_removed = false;  /* The card left while the vk_ccid task worked on a command */
static vk_ccid_in_t s_in;
static size_t s_reply_len = 0;      /* Written by the vk_ccid task before it hands over */
static uint32_t s_cmd_generation = 0;
static bool s_cmd_is_apdu = false;
static uint8_t s_cmd_slot = 0, s_cmd_seq = 0;
static TaskHandle_t s_task = NULL;
static esp_timer_handle_t s_wtx_timer = NULL;
static esp_timer_handle_t s_slot_timer = NULL;

/* Internal SRAM on purpose: PINs and imported keys will pass through these buffers */
static vk_ccid_proto_t s_proto;
CFG_TUD_MEM_SECTION CFG_TUD_MEM_ALIGN static uint8_t s_out_pkt[VK_CCID_PKT_SIZE];
CFG_TUD_MEM_SECTION CFG_TUD_MEM_ALIGN static uint8_t s_wtx[VK_CCID_PKT_SIZE];
CFG_TUD_MEM_SECTION CFG_TUD_MEM_ALIGN static uint8_t s_slot_msg[VK_CCID_INT_SIZE];
static vk_apdu_layer_t s_apdu;

/* ---- The application on the card ---- */

#ifdef CONFIG_VAULTKEY_PIV
static void app_init(void) { vk_piv_init(vk_piv_store_ops()); }
static bool app_has_card(void) { return vk_piv_store_ops()->configured(); }
static void app_card_reset(void) { vk_piv_card_reset(); }
static void app_end_session(void) { vk_piv_store_lock(); }
static void app_cancel_touch(bool cancel) { vk_piv_store_set_touch_cancel(cancel); }
#define app_handle  vk_piv_handle
#define APP_NAME    "PIV"
#else
static void app_init(void) { }
static bool app_has_card(void) { return true; }
static void app_card_reset(void) { }
static void app_end_session(void) { }
static void app_cancel_touch(bool cancel) { (void)cancel; }
static uint16_t app_handle(const vk_apdu_t *cmd, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    (void)rsp;
    (void)cap;
    *rsp_len = 0;
    return cmd->ins == 0xA4 ? 0x6A82 : 0x6D00;      /* SELECT: application not found. Others: not supported */
}
#define APP_NAME    "no applications"
#endif

static size_t card_apdu(const uint8_t *apdu, size_t len, uint8_t *rsp, size_t rsp_cap)
{
    return vk_apdu_layer_process(&s_apdu, apdu, len, rsp, rsp_cap);
}

static void card_reset(void)
{
    vk_apdu_layer_reset(&s_apdu);
    app_card_reset();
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

static bool submit(uint8_t ep, uint8_t *buf, size_t len)
{
    if (!usbd_edpt_claim(s_rhport, ep)) {
        return false;
    }
    if (!usbd_edpt_xfer(s_rhport, ep, buf, (uint16_t)len, false)) {
        usbd_edpt_release(s_rhport, ep);
        return false;
    }
    return true;
}

static bool submit_in(uint8_t *buf, size_t len)
{
    return submit(s_ep_in, buf, len);
}

/* Gives the buffers back to the receiver */
static void finish_command(void)
{
    wipe_buffers();
    s_in = (vk_ccid_in_t){ 0 };
    s_state = CCID_RECEIVING;
    s_cmd_removed = false;
    vk_ccid_proto_set_present(&s_proto, s_slot.present);
    if (s_open) {
        arm_out();
    }
}

static void drop_reply(void)
{
    ESP_LOGW(TAG, "Reply dropped (USB reset or endpoint error)");
    vk_ccid_proto_bus_reset(&s_proto);
    finish_command();
}

static void send_reply(void)
{
    if (!submit_in(s_proto.tx, s_reply_len)) {
        drop_reply();
    }
}

/* A slow command (PBKDF2, RSA, waiting for BOOT) must ask the host for more time, or the host resets the card.
 * Runs in the TinyUSB task. A tick that comes late finds nothing to extend, or extends the next command early. */
static void on_wtx_tick(void *arg)
{
    (void)arg;
    if (!s_open || !s_cmd_is_apdu || vk_ccid_in_next(&s_in, CCID_IN_EV_TICK) != CCID_IN_SEND_WTX) {
        return;
    }
    vk_ccid_proto_build_wtx(s_wtx, s_cmd_slot, s_cmd_seq);
    if (!submit_in(s_wtx, VK_CCID_HDR_LEN)) {
        vk_ccid_in_next(&s_in, CCID_IN_EV_WTX_FAILED);  /* No reply can be pending yet: it would come from this task */
    }
}

static void wtx_timer_cb(void *arg)
{
    usbd_defer_func(on_wtx_tick, arg, false);
}

/* The vk_ccid task has finished the command. Runs in the TinyUSB task. */
static void on_processed(void *arg)
{
    (void)arg;
    if (!s_open || s_cmd_generation != s_generation || s_reply_len == 0) {
        drop_reply();       /* The bus was reset while we were working: the reply belongs to nobody */
        return;
    }
    if (s_cmd_removed) {
        vk_ccid_proto_set_present(&s_proto, false);
        s_reply_len = vk_ccid_proto_fail_absent(&s_proto);
    }
    s_state = CCID_SENDING;
    s_in.zlp_pending = (s_reply_len % VK_CCID_PKT_SIZE) == 0;
    if (vk_ccid_in_next(&s_in, CCID_IN_EV_REPLY) == CCID_IN_SEND_REPLY) {
        send_reply();       /* Otherwise ccid_xfer_cb() sends it after the time extension */
    }
}

/* Woken once per command, while the state is PROCESSING. It stays so until on_processed() has run. */
static void vk_ccid_task(void *arg)
{
    (void)arg;
    while (1) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        bool is_apdu = s_cmd_is_apdu;
        if (is_apdu) {
            esp_timer_start_periodic(s_wtx_timer, WTX_PERIOD_US);
        }
        s_reply_len = vk_ccid_proto_process(&s_proto);
        if (is_apdu) {
            esp_timer_stop(s_wtx_timer);
        }
        usbd_defer_func(on_processed, NULL, false);
    }
}

/* ---- Card removal and insertion (TinyUSB task) ---- */

static void restart_slot_timer(uint32_t ms)
{
    esp_timer_stop(s_slot_timer);
    s_slot_due_us = esp_timer_get_time() + (int64_t)ms * 1000;
    esp_timer_start_once(s_slot_timer, (uint64_t)ms * 1000);
}

#define ANSWER_RETRY_MS 50

static void perform(vk_ccid_slot_action_t a)
{
    while (1) {
        if (a.timer_ms != 0) {
            restart_slot_timer(a.timer_ms);
        }
        if (!a.notify) {
            break;
        }
        ESP_LOGI(TAG, "Card %s", a.notify_present ? "inserted" : "removed");
        if (submit(s_ep_int, s_slot_msg, vk_ccid_slot_message(a.notify_present, s_slot_msg))) {
            break;
        }
        a = vk_ccid_slot_sent(&s_slot);     /* This message is lost, but later ones must still go out */
    }
    if (s_state != CCID_PROCESSING) {
        vk_ccid_proto_set_present(&s_proto, s_slot.present);
    } else if (s_proto.present && !s_slot.present) {    /* The vk_ccid task uses s_proto; finish_command() catches up */
        s_cmd_removed = true;
        app_cancel_touch(true);
    }
}

static void on_card_changed(void *arg)
{
    (void)arg;
    perform(vk_ccid_slot_changed(&s_slot, app_has_card()));
}

static void on_slot_timer(void *arg)
{
    (void)arg;
    if (!s_slot.timer_armed || esp_timer_get_time() < s_slot_due_us) {
        return;             /* Restarted or stopped after this call was queued */
    }
    if (s_state != CCID_RECEIVING) {    /* The PC must get the answer, which may say that there is no card, first */
        restart_slot_timer(ANSWER_RETRY_MS);
        return;
    }
    perform(vk_ccid_slot_timer(&s_slot));
}

static void slot_timer_cb(void *arg)
{
    usbd_defer_func(on_slot_timer, arg, false);
}

void vk_ccid_card_changed(void)
{
    usbd_defer_func(on_card_changed, NULL, false);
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
    s_open = false;
    s_generation++;
    vk_ccid_in_next(&s_in, CCID_IN_EV_RESET);   /* Time extension ticks do nothing from here on */
    vk_ccid_slot_close(&s_slot);
    esp_timer_stop(s_slot_timer);
    app_end_session();      /* Also ends a BOOT wait of the command in progress */
    if (s_state != CCID_PROCESSING) {   /* Otherwise on_processed() cleans up when it notices the new generation */
        s_state = CCID_RECEIVING;
        vk_ccid_proto_bus_reset(&s_proto);
        wipe_buffers();
    }
}

static uint16_t ccid_open(uint8_t rhport, tusb_desc_interface_t const *itf, uint16_t max_len)
{
    TU_VERIFY(itf->bInterfaceClass == TUSB_CLASS_SMART_CARD, 0);
    TU_ASSERT(max_len >= VK_CCID_DESC_LEN && itf->bNumEndpoints == 3, 0);

    uint8_t const *ep = tu_desc_next(tu_desc_next(itf)); /* Skip the CCID functional descriptor */
    uint8_t ep_out = 0, ep_in = 0;
    TU_ASSERT(usbd_open_edpt_pair(rhport, ep, 2, TUSB_XFER_BULK, &ep_out, &ep_in), 0);
    tusb_desc_endpoint_t const *ep_int = (tusb_desc_endpoint_t const *)tu_desc_next(tu_desc_next(ep));
    TU_ASSERT(usbd_edpt_open(rhport, ep_int), 0);

    s_rhport = rhport;
    s_itf = itf->bInterfaceNumber;
    s_ep_out = ep_out;
    s_ep_in = ep_in;
    s_ep_int = ep_int->bEndpointAddress;
    s_open = true;
    vk_ccid_slot_open(&s_slot, app_has_card());
    if (s_state != CCID_PROCESSING) {
        vk_ccid_proto_set_present(&s_proto, s_slot.present);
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
    /* The matching PC_to_RDR_Abort is answered once the current command has finished; do not wait for BOOT until then */
    app_cancel_touch(true);
    return (stage == CONTROL_STAGE_SETUP) ? tud_control_status(rhport, req) : true;
}

static bool ccid_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t result, uint32_t len)
{
    (void)rhport;
    if (ep_addr == s_ep_out) {
        if (s_state != CCID_RECEIVING) {
            return true;
        }
        bool ready = result == XFER_RESULT_SUCCESS && vk_ccid_proto_feed(&s_proto, s_out_pkt, len);
        vk_crypto_zeroize(s_out_pkt, sizeof(s_out_pkt));
        if (ready) {
            app_cancel_touch(false);    /* Same task as reset and ABORT, so neither can be lost here */
            s_in = (vk_ccid_in_t){ .processing = true };
            s_cmd_generation = s_generation;
            s_cmd_is_apdu = s_proto.rx[0] == PC_XFR_BLOCK;
            s_cmd_slot = s_proto.rx[5];
            s_cmd_seq = s_proto.rx[6];
            s_cmd_removed = false;
            s_state = CCID_PROCESSING;
            xTaskNotifyGive(s_task);
        } else {
            arm_out();
        }
        return true;
    }

    if (ep_addr == s_ep_int) {
        perform(vk_ccid_slot_sent(&s_slot));
        return true;
    }

    if (ep_addr == s_ep_in) {
        switch (vk_ccid_in_next(&s_in, CCID_IN_EV_COMPLETE)) {
        case CCID_IN_SEND_REPLY:
            send_reply();
            break;
        case CCID_IN_SEND_ZLP:      /* A reply that is a multiple of 64 bytes needs one so the host sees its end */
            if (!submit_in(NULL, 0)) {
                finish_command();
            }
            break;
        case CCID_IN_DONE:
            finish_command();
            break;
        default:
            break;
        }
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
    const esp_timer_create_args_t timer = { .callback = wtx_timer_cb, .name = "ccid_wtx" };
    vk_apdu_layer_init(&s_apdu, app_handle);
    app_init();
    vk_ccid_proto_init(&s_proto, card_apdu, card_reset);
    const esp_timer_create_args_t slot_timer = { .callback = slot_timer_cb, .name = "ccid_slot" };
    if (esp_timer_create(&timer, &s_wtx_timer) != ESP_OK || esp_timer_create(&slot_timer, &s_slot_timer) != ESP_OK) {
        return ESP_ERR_NO_MEM;
    }
    /* Below vk_fido/vk_cmd (5) so card work never delays a passkey login */
    if (xTaskCreate(vk_ccid_task, "vk_ccid", CCID_STACK, NULL, 4, &s_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "CCID smart card interface ready (EP4 IN/OUT 64B, EP2 IN 8B, " APP_NAME ")");
    return ESP_OK;
}
