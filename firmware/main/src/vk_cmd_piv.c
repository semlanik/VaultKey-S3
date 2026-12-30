/* Companion commands 0x70..0x77: PIV administration. Runs only in the vk_cmd task. */
#include "vk_cmd_piv.h"

#include "vk_crypto.h"
#include "vk_piv_store.h"
#include "vk_piv_util.h"
#include "vk_storage.h"

#include "esp_heap_caps.h"
#include "mbedtls/base64.h"

#include <stdatomic.h>
#include <string.h>

#define CHUNK_MAX       1024u
#define B64_LEN(n)      (4u * (((n) + 2u) / 3u) + 1u)       /* With the terminating NUL */

static const uint8_t SLOTS[VK_PIV_SLOT_COUNT] = { VK_PIV_SLOT_9A, VK_PIV_SLOT_9C, VK_PIV_SLOT_9D };

/* ---- Certificate upload ---- */

static vk_piv_staging_t s_staging;
static vk_transport_id_t s_staging_transport;
static atomic_uint s_staging_wanted;        /* Bumped by vk_cmd_piv_staging_reset() */
static unsigned s_staging_seen;

void vk_cmd_piv_staging_reset(void)
{
    atomic_fetch_add(&s_staging_wanted, 1u);
}

static void staging_free(void)
{
    if (s_staging.buf) {
        vk_crypto_zeroize(s_staging.buf, VK_PIV_CERT_MAX);
        heap_caps_free(s_staging.buf);
    }
    s_staging = (vk_piv_staging_t){ 0 };
}

static bool staging_alloc(void)
{
    if (!s_staging.buf) {
        s_staging.buf = heap_caps_malloc(VK_PIV_CERT_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (!s_staging.buf) {
        s_staging.buf = heap_caps_malloc(VK_PIV_CERT_MAX, MALLOC_CAP_8BIT);
    }
    return s_staging.buf != NULL;
}

/* ---- JSON helpers ---- */

static const char *get_string(const cJSON *req, const char *name)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(req, name);
    return cJSON_IsString(i) && i->valuestring[0] ? i->valuestring : NULL;
}

static uint8_t get_slot(const cJSON *req)
{
    const char *name = get_string(req, "slot");
    return name ? vk_piv_slot_from_name(name) : 0;
}

/* Missing means false; anything but a boolean is an error */
static bool get_bool(const cJSON *req, const char *name, bool *out)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(req, name);
    *out = cJSON_IsTrue(i);
    return !i || cJSON_IsBool(i);
}

static bool get_size(const cJSON *req, const char *name, size_t *out)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(req, name);
    if (!cJSON_IsNumber(i) || i->valuedouble < 0 || i->valuedouble > VK_PIV_CERT_MAX || i->valuedouble != (double)i->valueint) {
        return false;
    }
    *out = (size_t)i->valueint;
    return true;
}

static bool add_base64(cJSON *obj, const char *name, const uint8_t *data, size_t len)
{
    char text[B64_LEN(CHUNK_MAX)];
    size_t n = 0;
    return mbedtls_base64_encode((unsigned char *)text, sizeof(text), &n, data, len) == 0 &&
           cJSON_AddStringToObject(obj, name, text) != NULL;
}

/* digits, min..8 long, padded with FF */
static bool get_digits(const char *text, size_t min, uint8_t out8[8])
{
    size_t n = strlen(text);
    if (n < min || n > 8 || strspn(text, "0123456789") != n) {
        return false;
    }
    memset(out8, 0xFF, 8);
    memcpy(out8, text, n);
    return true;
}

/* ---- Commands ---- */

static vk_status_t get_status(const uint8_t *vek, cJSON *rsp)
{
    static const char *const JOB[] = { "idle", "running", "done", "failed" };
    vk_piv_status_t st;
    vk_piv_res_t r = vk_piv_store_get_status(vek, &st);
    if (r != VK_PIV_OK) {
        return vk_piv_to_status(r);
    }
    cJSON_AddBoolToObject(rsp, "configured", st.configured);
    cJSON_AddBoolToObject(rsp, "manageable", st.manageable);
    cJSON_AddNumberToObject(rsp, "pin_retries", st.pin_retries);
    cJSON_AddNumberToObject(rsp, "puk_retries", st.puk_retries);
    cJSON *job = cJSON_AddObjectToObject(rsp, "job");
    cJSON_AddStringToObject(job, "state", JOB[st.job]);
    const char *job_slot = vk_piv_slot_name(st.job_slot);
    if (job_slot) {
        cJSON_AddStringToObject(job, "slot", job_slot);
    }
    cJSON *slots = cJSON_AddArrayToObject(rsp, "slots");
    for (size_t i = 0; i < VK_PIV_SLOT_COUNT; i++) {
        const vk_piv_slot_info_t *s = &st.slots[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddItemToArray(slots, o);
        cJSON_AddStringToObject(o, "slot", vk_piv_slot_name(SLOTS[i]));
        if (s->present) {
            cJSON_AddStringToObject(o, "alg", vk_piv_alg_name(s->alg));
        } else {
            cJSON_AddNullToObject(o, "alg");
        }
        cJSON_AddBoolToObject(o, "touch", s->touch);
        cJSON_AddBoolToObject(o, "has_cert", s->has_cert);
        cJSON_AddNumberToObject(o, "cert_len", s->cert_len);
        uint8_t pub[256];
        size_t n = 0;
        if (s->present && vk_piv_store_get_pubkey(SLOTS[i], pub, sizeof(pub), &n) == VK_PIV_OK && !add_base64(o, "pubkey", pub, n)) {
            return VK_STATUS_ERR_STORAGE;
        }
    }
    if (st.job == VK_PIV_JOB_RUNNING) {
        vk_storage_touch_activity();        /* RSA generation may outlast the auto-lock timeout while the app polls */
    }
    return VK_STATUS_OK;
}

static vk_status_t check_master(vk_transport_id_t transport, const cJSON *req, cJSON *rsp)
{
    const char *password = get_string(req, "master_password");
    if (!password) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    uint32_t retry_after = 0;
    vk_status_t s = vk_storage_verify_master_password(transport, password, &retry_after);
    if (s == VK_STATUS_ERR_BAD_PASS || s == VK_STATUS_ERR_RATE_LIMIT) {
        cJSON_AddNumberToObject(rsp, "retry_after_sec", retry_after);
    }
    return s;
}

static vk_status_t set_pin(vk_transport_id_t transport, const uint8_t *vek, const cJSON *req, cJSON *rsp)
{
    const char *pin = get_string(req, "new_pin"), *puk = get_string(req, "new_puk");
    uint8_t pin8[8], puk8[8];
    vk_status_t s;
    if ((!pin && !puk) || (pin && !get_digits(pin, 6, pin8)) || (puk && !get_digits(puk, 8, puk8))) {
        s = VK_STATUS_ERR_BAD_FORMAT;
    } else if (vk_piv_store_ops()->configured()) {
        s = pin && puk ? VK_STATUS_ERR_BAD_FORMAT : check_master(transport, req, rsp);
        if (s == VK_STATUS_OK) {
            s = vk_piv_to_status(pin ? vk_piv_store_admin_set_pin(vek, pin8) : vk_piv_store_admin_set_puk(vek, puk8));
        }
    } else {
        s = pin && puk ? vk_piv_to_status(vk_piv_store_setup(vek, pin8, puk8)) : VK_STATUS_ERR_BAD_FORMAT;
    }
    vk_crypto_zeroize(pin8, sizeof(pin8));
    vk_crypto_zeroize(puk8, sizeof(puk8));
    if (s == VK_STATUS_OK) {
        cJSON_AddNumberToObject(rsp, "pin_retries", vk_piv_store_ops()->pin_retries());
        cJSON_AddNumberToObject(rsp, "puk_retries", vk_piv_store_ops()->puk_retries());
    }
    return s;
}

static vk_status_t generate_key(vk_transport_id_t transport, const uint8_t *vek, const cJSON *req, vk_cmd_piv_presence_t presence)
{
    const char *alg_name = get_string(req, "alg");
    uint8_t slot = get_slot(req), alg = alg_name ? vk_piv_alg_from_name(alg_name) : 0, current = 0;
    bool touch, overwrite;
    if (!slot || !alg || !get_bool(req, "touch", &touch) || !get_bool(req, "overwrite", &overwrite)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!vk_piv_store_ops()->configured()) {
        return vk_piv_to_status(VK_PIV_NOT_READY);
    }
    if (!overwrite && vk_piv_store_ops()->slot_alg(slot, &current) == VK_PIV_OK) {
        return VK_STATUS_ERR_BAD_FORMAT;                    /* No point in asking for the button */
    }
    if (!vk_piv_store_has_space()) {
        return vk_piv_to_status(VK_PIV_NO_SPACE);
    }
    if (!presence(transport)) {
        return VK_STATUS_ERR_TOUCH_TMO;
    }
    return vk_piv_to_status(vk_piv_store_generate_start(vek, slot, alg, touch, overwrite));
}

static vk_status_t sign(vk_transport_id_t transport, const uint8_t *vek, const cJSON *req, vk_cmd_piv_presence_t presence, cJSON *rsp)
{
    const char *text = get_string(req, "digest");
    uint8_t slot = get_slot(req), alg = 0, digest[48], sig[256];
    size_t digest_len = 0, sig_len = 0;
    if (!slot || !text ||
        mbedtls_base64_decode(digest, sizeof(digest), &digest_len, (const unsigned char *)text, strlen(text)) != 0) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    vk_piv_res_t r = vk_piv_store_ops()->slot_alg(slot, &alg);
    if (r != VK_PIV_OK) {
        return vk_piv_to_status(r);
    }
    if (digest_len != (alg == VK_PIV_ALG_P384 ? 48u : 32u)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!presence(transport)) {
        return VK_STATUS_ERR_TOUCH_TMO;
    }
    r = vk_piv_store_admin_sign(vek, slot, digest, digest_len, sig, sizeof(sig), &sig_len);
    if (r != VK_PIV_OK) {
        return vk_piv_to_status(r);
    }
    return add_base64(rsp, "signature", sig, sig_len) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

static vk_status_t put_cert(vk_transport_id_t transport, const uint8_t *vek, const cJSON *req)
{
    const char *text = get_string(req, "data");
    uint8_t slot = get_slot(req);
    size_t offset = 0, total = 0, len = 0;
    static uint8_t chunk[CHUNK_MAX];
    if (!slot || !text || !get_size(req, "offset", &offset) || !get_size(req, "total", &total) ||
        mbedtls_base64_decode(chunk, sizeof(chunk), &len, (const unsigned char *)text, strlen(text)) != 0) {
        staging_free();
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (offset == 0) {
        s_staging_transport = transport;
    } else if (transport != s_staging_transport || !s_staging.buf) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (!staging_alloc()) {
        return VK_STATUS_ERR_STORAGE;
    }
    vk_status_t s = VK_STATUS_OK;
    switch (vk_piv_staging_add(&s_staging, slot, offset, total, chunk, len)) {
    case VK_PIV_STAGE_MORE:
        return VK_STATUS_OK;
    case VK_PIV_STAGE_COMPLETE:
        s = vk_piv_to_status(vk_piv_store_put_cert(vek, slot, s_staging.buf, total));
        break;
    default:
        s = VK_STATUS_ERR_BAD_FORMAT;
        break;
    }
    staging_free();
    return s;
}

static vk_status_t get_cert(const cJSON *req, cJSON *rsp)
{
    uint8_t slot = get_slot(req);
    size_t offset = 0, total = 0;
    static uint8_t der[VK_PIV_CERT_MAX];
    if (!slot || !get_size(req, "offset", &offset)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    vk_piv_res_t r = vk_piv_store_ops()->read_cert(slot, der, sizeof(der), &total);
    if (r != VK_PIV_OK) {
        return vk_piv_to_status(r);
    }
    if (offset >= total) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    size_t n = total - offset > CHUNK_MAX ? CHUNK_MAX : total - offset;
    cJSON_AddNumberToObject(rsp, "total", (double)total);
    return add_base64(rsp, "data", der + offset, n) ? VK_STATUS_OK : VK_STATUS_ERR_STORAGE;
}

static vk_status_t delete_slot(vk_transport_id_t transport, const uint8_t *vek, const cJSON *req, vk_cmd_piv_presence_t presence)
{
    uint8_t slot = get_slot(req);
    bool key, cert;
    if (!slot || !get_bool(req, "key", &key) || !get_bool(req, "cert", &cert) || (!key && !cert)) {
        return VK_STATUS_ERR_BAD_FORMAT;
    }
    if (key && !presence(transport)) {
        return VK_STATUS_ERR_TOUCH_TMO;
    }
    return vk_piv_to_status(vk_piv_store_delete(vek, slot, key, cert));
}

static vk_status_t reset(vk_transport_id_t transport, const cJSON *req, vk_cmd_piv_presence_t presence, cJSON *rsp)
{
    vk_status_t s = check_master(transport, req, rsp);
    if (s != VK_STATUS_OK) {
        return s;
    }
    if (!presence(transport)) {
        return VK_STATUS_ERR_TOUCH_TMO;
    }
    staging_free();
    return vk_piv_to_status(vk_piv_store_reset());
}

vk_status_t vk_cmd_piv_dispatch(vk_transport_id_t transport, uint8_t opcode, const cJSON *req,
                                vk_cmd_piv_presence_t wait_presence, cJSON **rsp)
{
    unsigned wanted = atomic_load(&s_staging_wanted);
    if (wanted != s_staging_seen) {
        s_staging_seen = wanted;
        staging_free();
    }
    uint8_t vek[VK_VEK_LEN];
    if (!vk_storage_copy_vek_if_unlocked(vek)) {
        return VK_STATUS_ERR_LOCKED;
    }
    if (!vk_crypto_piv_ok()) {      /* Otherwise the store looks as if it were not set up */
        vk_crypto_zeroize(vek, sizeof(vek));
        return VK_STATUS_ERR_STORAGE;
    }
    *rsp = cJSON_CreateObject();
    vk_status_t s;
    switch (opcode) {
    case VK_CMD_PIV_GET_STATUS:   s = get_status(vek, *rsp); break;
    case VK_CMD_PIV_SET_PIN:      s = set_pin(transport, vek, req, *rsp); break;
    case VK_CMD_PIV_GENERATE_KEY: s = generate_key(transport, vek, req, wait_presence); break;
    case VK_CMD_PIV_SIGN:         s = sign(transport, vek, req, wait_presence, *rsp); break;
    case VK_CMD_PIV_PUT_CERT:     s = put_cert(transport, vek, req); break;
    case VK_CMD_PIV_GET_CERT:     s = get_cert(req, *rsp); break;
    case VK_CMD_PIV_DELETE:       s = delete_slot(transport, vek, req, wait_presence); break;
    case VK_CMD_PIV_RESET:        s = reset(transport, req, wait_presence, *rsp); break;
    default:                      s = VK_STATUS_ERR_BAD_FORMAT; break;
    }
    vk_crypto_zeroize(vek, sizeof(vek));
    if (opcode != VK_CMD_PIV_GET_STATUS) {
        vk_storage_touch_activity();
    }
    return s;
}
