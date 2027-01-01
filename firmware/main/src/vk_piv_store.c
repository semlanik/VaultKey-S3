/* PIV store: metadata, PIN and PUK, session. Keys and certificates: vk_piv_store_keys.c. Generation: vk_piv_store_job.c. */
#include "vk_piv_store_int.h"

#include "board_config.h"
#include "esp_log.h"
#include "nvs.h"
#include "vk_storage.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define META_MAGIC          "VKPM"
#define META_VERSION        1u
#define KDF_ITERS           100000u
#define KDF_MIN             (KDF_ITERS / 10u)
#define KDF_MAX             (2u * KDF_ITERS)
#define IDLE_US             ((int64_t)VK_AUTO_LOCK_TIMEOUT_SEC * 1000000)

static const char *TAG = "vk_piv_store";

vk_piv_store_t vk_piv_st;
#define st vk_piv_st

static void (*s_changed_cb)(void);

bool vk_piv_enter(void)
{
    if (!st.mutex || !vk_crypto_piv_ok()) {
        return false;
    }
    xSemaphoreTake(st.mutex, portMAX_DELAY);
    return true;
}

void vk_piv_leave(void)
{
    xSemaphoreGive(st.mutex);
}

/* ---- Files and NVS ---- */

bool vk_piv_write_file(const char *path, const void *a, size_t a_len, const void *b, size_t b_len, const void *c, size_t c_len)
{
    FILE *f = fopen(VK_PIV_TMP_PATH, "wb");
    if (!f) {
        return false;
    }
    bool ok = fwrite(a, 1, a_len, f) == a_len && (b_len == 0 || fwrite(b, 1, b_len, f) == b_len) &&
              (c_len == 0 || fwrite(c, 1, c_len, f) == c_len) && fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = fclose(f) == 0 && ok;
    ok = ok && rename(VK_PIV_TMP_PATH, path) == 0;
    if (!ok) {
        unlink(VK_PIV_TMP_PATH);
    }
    return ok;
}

int vk_piv_read_file(const char *path, void *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return -1;
    }
    size_t n = fread(buf, 1, cap, f);
    bool ok = !ferror(f) && fgetc(f) == EOF;
    fclose(f);
    return ok ? (int)n : -1;
}

void vk_piv_slot_path(char out[VK_PIV_PATH_MAX], const char *fmt, uint8_t slot)
{
    snprintf(out, VK_PIV_PATH_MAX, fmt, slot);
}

static const char *counter_name(vk_piv_wrap_id_t id)
{
    return id == VK_PIV_WRAP_PIN ? VK_PIV_NVS_PIN : VK_PIV_NVS_PUK;
}

static uint8_t max_tries(vk_piv_wrap_id_t id)
{
    return id == VK_PIV_WRAP_PIN ? VK_PIV_PIN_TRIES : VK_PIV_PUK_TRIES;
}

/* The RAM value follows only a successful commit, except that a failed one never leaves more tries than before */
static bool save_counter_locked(vk_piv_wrap_id_t id, uint8_t value)
{
    nvs_handle_t h;
    if (nvs_open(VK_PIV_NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return false;
    }
    bool ok = nvs_set_u8(h, counter_name(id), value) == ESP_OK && nvs_commit(h) == ESP_OK;
    nvs_close(h);
    if (ok) {
        st.retries[id] = value;
    }
    return ok;
}

static void load_counter_locked(vk_piv_wrap_id_t id)
{
    uint8_t v = 0;      /* An unreadable counter blocks the reference; the app can still reset it */
    nvs_handle_t h;
    if (nvs_open(VK_PIV_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        esp_err_t err = nvs_get_u8(h, counter_name(id), &v);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            v = max_tries(id);
        } else if (err != ESP_OK) {
            v = 0;
        }
        nvs_close(h);
    }
    st.retries[id] = v > max_tries(id) ? max_tries(id) : v;
}

/* ---- Session ---- */

void vk_piv_end_session_locked(void)
{
    vk_crypto_zeroize(st.key, sizeof(st.key));
    st.session = 0;
    st.session_epoch++;
    if (st.idle_timer) {
        esp_timer_stop(st.idle_timer);
    }
}

void vk_piv_card_changed_locked(void)
{
    st.card_generation++;
    vk_piv_end_session_locked();
}

void vk_piv_report_change(void)
{
    if (s_changed_cb) {
        s_changed_cb();
    }
}

void vk_piv_touch_activity_locked(void)
{
    st.last_activity_us = esp_timer_get_time();
    if (st.idle_timer) {
        esp_timer_stop(st.idle_timer);
        esp_timer_start_once(st.idle_timer, (uint64_t)IDLE_US);
    }
}

static void start_session_locked(const uint8_t key[VK_PIV_KEY_LEN])
{
    vk_piv_end_session_locked();
    memcpy(st.key, key, sizeof(st.key));
    if (++st.last_session == 0) {
        st.last_session = 1;
    }
    st.session = st.last_session;
    vk_piv_touch_activity_locked();
}

static void idle_cb(void *arg)
{
    (void)arg;
    if (!vk_piv_enter()) {
        return;
    }
    if (st.session != 0) {
        int64_t left = st.last_activity_us + IDLE_US - esp_timer_get_time();
        if (left > 0) {             /* An operation restarted the timer while this callback waited for the mutex */
            esp_timer_stop(st.idle_timer);
            esp_timer_start_once(st.idle_timer, (uint64_t)left);
        } else {
            vk_piv_end_session_locked();
        }
    }
    vk_piv_leave();
}

void vk_piv_store_lock(void)
{
    if (!vk_piv_enter()) {
        return;
    }
    vk_piv_end_session_locked();    /* New epoch first, then the flag: a wait that ends now sees the new epoch */
    vk_piv_leave();
    st.touch_cancel = true;
}

void vk_piv_store_set_touch_cancel(bool cancel)
{
    st.touch_cancel = cancel;
}

/* ---- PIV_KEY wraps ---- */

static const char *const WRAP_LABEL[VK_PIV_WRAP_COUNT] = { "VKPIV-VEK-v1", "VKPIV-PIN-v1", "VKPIV-PUK-v1" };

/* RFC 9562 version and variant bits */
static void make_uuid_v4(uint8_t id[16])
{
    id[6] = (uint8_t)((id[6] & 0x0F) | 0x40);
    id[8] = (uint8_t)((id[8] & 0x3F) | 0x80);
}

typedef struct { char label[12]; uint8_t guid[VK_PIV_GUID_LEN]; } wrap_aad_t;

static void make_aad(vk_piv_wrap_id_t id, const uint8_t guid[VK_PIV_GUID_LEN], wrap_aad_t *aad)
{
    memcpy(aad->label, WRAP_LABEL[id], sizeof(aad->label));
    memcpy(aad->guid, guid, sizeof(aad->guid));
}

static bool derive_kek(const uint8_t secret8[8], const uint8_t salt[VK_SALT_LEN], uint32_t iters, uint8_t kek[32])
{
    return vk_crypto_pbkdf2_sha256((const char *)secret8, 8, salt, VK_SALT_LEN, iters, kek, 32) == ESP_OK;
}

static bool seal(vk_piv_wrap_id_t id, const uint8_t kek[32], const uint8_t guid[VK_PIV_GUID_LEN],
                 const uint8_t key[VK_PIV_KEY_LEN], vk_piv_wrap_t *w)
{
    wrap_aad_t aad;
    make_aad(id, guid, &aad);
    vk_crypto_random(w->nonce, sizeof(w->nonce));
    return vk_crypto_gcm_encrypt(kek, w->nonce, (const uint8_t *)&aad, sizeof(aad), key, VK_PIV_KEY_LEN, w->key, w->tag) == ESP_OK;
}

static esp_err_t open_wrap(vk_piv_wrap_id_t id, const uint8_t kek[32], const vk_piv_meta_t *m, uint8_t key[VK_PIV_KEY_LEN])
{
    wrap_aad_t aad;
    make_aad(id, m->guid, &aad);
    const vk_piv_wrap_t *w = &m->wrap[id];
    return vk_crypto_gcm_decrypt(kek, w->nonce, (const uint8_t *)&aad, sizeof(aad), w->key, VK_PIV_KEY_LEN, w->tag, key);
}

/* Slow: a new salt and PBKDF2. Never call it with the mutex. */
static bool seal_secret(vk_piv_wrap_id_t id, const uint8_t secret8[8], uint32_t iters, const uint8_t guid[VK_PIV_GUID_LEN],
                        const uint8_t key[VK_PIV_KEY_LEN], vk_piv_wrap_t *w)
{
    uint8_t kek[32];
    vk_crypto_random(w->salt, sizeof(w->salt));
    bool ok = derive_kek(secret8, w->salt, iters, kek) && seal(id, kek, guid, key, w);
    vk_crypto_zeroize(kek, sizeof(kek));
    return ok;
}

vk_piv_res_t vk_piv_unwrap_vek_locked(const uint8_t vek[VK_VEK_LEN], uint8_t key[VK_PIV_KEY_LEN])
{
    if (!st.configured) {
        return VK_PIV_NOT_READY;
    }
    return open_wrap(VK_PIV_WRAP_VEK, vek, &st.meta, key) == ESP_OK ? VK_PIV_OK : VK_PIV_DENIED;
}

/* Replaces one wrap on flash, then in RAM */
static bool commit_wrap_locked(vk_piv_wrap_id_t id, const vk_piv_wrap_t *w)
{
    vk_piv_meta_t m = st.meta;
    m.wrap[id] = *w;
    if (!vk_piv_write_file(VK_PIV_META_PATH, &m, sizeof(m), NULL, 0, NULL, 0)) {
        return false;
    }
    st.meta = m;
    st.meta_generation++;
    st.wrap_generation[id]++;
    return true;
}

/* ---- PIN and PUK ---- */

/*
 * Common part of every PIN or PUK check. Spends one try on flash before the secret is looked at, then opens the wrap without the
 * mutex. On OK the caller owns *key and must confirm the snapshot before it commits anything.
 */
typedef struct { vk_piv_meta_t meta; uint32_t card, wrap, epoch; } snapshot_t;

static vk_piv_res_t check_secret(vk_piv_wrap_id_t id, const uint8_t secret8[8], bool wrong_ends_session, uint8_t *retries,
                                 uint8_t key[VK_PIV_KEY_LEN], snapshot_t *snap)
{
    *retries = 0;
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    if (!st.configured) {
        vk_piv_leave();
        return VK_PIV_NOT_READY;
    }
    if (st.retries[id] == 0) {
        vk_piv_leave();
        return VK_PIV_BLOCKED;
    }
    if (!save_counter_locked(id, (uint8_t)(st.retries[id] - 1))) {
        vk_piv_end_session_locked();
        vk_piv_leave();
        return VK_PIV_FAIL;
    }
    *snap = (snapshot_t){ st.meta, st.card_generation, st.wrap_generation[id], st.session_epoch };
    vk_piv_leave();

    uint8_t kek[32];
    esp_err_t err = ESP_FAIL;
    if (derive_kek(secret8, snap->meta.wrap[id].salt, snap->meta.kdf_iters, kek)) {
        err = open_wrap(id, kek, &snap->meta, key);
    }
    vk_crypto_zeroize(kek, sizeof(kek));
    if (err == ESP_OK) {
        return VK_PIV_OK;
    }
    vk_crypto_zeroize(key, VK_PIV_KEY_LEN);
    if (vk_piv_enter()) {
        *retries = st.retries[id];
        if (wrong_ends_session) {
            vk_piv_end_session_locked();
        }
        vk_piv_leave();
    }
    return err == ESP_ERR_INVALID_RESPONSE ? VK_PIV_BAD_SECRET : VK_PIV_FAIL;
}

/* A correct secret whose operation was overtaken gets its try back, unless that secret was replaced: it might be the last one */
static void return_try_locked(vk_piv_wrap_id_t id, const snapshot_t *snap)
{
    if (st.configured && snap->wrap == st.wrap_generation[id]) {
        save_counter_locked(id, (uint8_t)(st.retries[id] + 1));
    }
}

static vk_piv_res_t store_verify_pin(const uint8_t pin8[8], uint8_t *retries)
{
    uint8_t key[VK_PIV_KEY_LEN];
    snapshot_t snap;
    vk_piv_res_t r = check_secret(VK_PIV_WRAP_PIN, pin8, true, retries, key, &snap);
    if (r != VK_PIV_OK) {
        return r;
    }
    if (!vk_piv_enter()) {
        r = VK_PIV_FAIL;
    } else {
        if (snap.card != st.card_generation || snap.epoch != st.session_epoch) {
            return_try_locked(VK_PIV_WRAP_PIN, &snap);
            r = VK_PIV_BUSY;
        } else if (!save_counter_locked(VK_PIV_WRAP_PIN, VK_PIV_PIN_TRIES)) {
            vk_piv_end_session_locked();
            r = VK_PIV_FAIL;
        } else {
            start_session_locked(key);
        }
        *retries = st.retries[VK_PIV_WRAP_PIN];
        vk_piv_leave();
    }
    vk_crypto_zeroize(key, sizeof(key));
    return r;
}

/* Proves knowledge of `with` and rewraps PIV_KEY under a new PIN or PUK (`target`) */
static vk_piv_res_t replace_secret(vk_piv_wrap_id_t with, const uint8_t old8[8], vk_piv_wrap_id_t target, const uint8_t new8[8],
                                   uint8_t *retries)
{
    bool pin_change = with == VK_PIV_WRAP_PIN;
    bool puk_change = with == VK_PIV_WRAP_PUK && target == VK_PIV_WRAP_PUK;
    uint8_t key[VK_PIV_KEY_LEN];
    snapshot_t snap;
    vk_piv_res_t r = check_secret(with, old8, !puk_change, retries, key, &snap);
    if (r != VK_PIV_OK) {
        return r;
    }
    vk_piv_wrap_t w;
    if (!seal_secret(target, new8, snap.meta.kdf_iters, snap.meta.guid, key, &w) || !vk_piv_enter()) {
        vk_crypto_zeroize(key, sizeof(key));
        return VK_PIV_FAIL;
    }
    if (snap.card != st.card_generation || (pin_change && snap.epoch != st.session_epoch)) {
        return_try_locked(with, &snap);
        r = VK_PIV_BUSY;
    } else if (!commit_wrap_locked(target, &w) || !save_counter_locked(with, max_tries(with)) ||
               !save_counter_locked(target, max_tries(target))) {
        r = VK_PIV_FAIL;
    } else if (pin_change) {
        start_session_locked(key);
    }
    *retries = st.retries[with];
    vk_piv_leave();
    vk_crypto_zeroize(key, sizeof(key));
    return r;
}

static vk_piv_res_t store_change_pin(const uint8_t old8[8], const uint8_t new8[8], uint8_t *retries)
{
    return replace_secret(VK_PIV_WRAP_PIN, old8, VK_PIV_WRAP_PIN, new8, retries);
}

static vk_piv_res_t store_change_puk(const uint8_t old8[8], const uint8_t new8[8], uint8_t *retries)
{
    return replace_secret(VK_PIV_WRAP_PUK, old8, VK_PIV_WRAP_PUK, new8, retries);
}

static vk_piv_res_t store_unblock_pin(const uint8_t puk8[8], const uint8_t new8[8], uint8_t *retries)
{
    return replace_secret(VK_PIV_WRAP_PUK, puk8, VK_PIV_WRAP_PIN, new8, retries);
}

static uint8_t get_retries(vk_piv_wrap_id_t id)
{
    uint8_t v = 0;
    if (vk_piv_enter()) {
        v = st.configured ? st.retries[id] : 0;
        vk_piv_leave();
    }
    return v;
}

static uint8_t store_pin_retries(void) { return get_retries(VK_PIV_WRAP_PIN); }
static uint8_t store_puk_retries(void) { return get_retries(VK_PIV_WRAP_PUK); }

static bool store_configured(void)
{
    bool v = false;
    if (vk_piv_enter()) {
        v = st.configured;
        vk_piv_leave();
    }
    return v;
}

static uint32_t store_pin_session(void)
{
    uint32_t v = 0;
    if (vk_piv_enter()) {
        v = st.session;
        vk_piv_leave();
    }
    return v;
}

static void store_logout(void)
{
    if (vk_piv_enter()) {
        vk_piv_end_session_locked();
        vk_piv_leave();
    }
}

static vk_piv_res_t store_slot_alg(uint8_t slot, uint8_t *alg)
{
    int i = vk_piv_slot_index(slot);
    *alg = 0;
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    bool present = i >= 0 && st.slots[i].info.present;
    if (present) {
        *alg = st.slots[i].info.alg;
    }
    vk_piv_leave();
    return present ? VK_PIV_OK : VK_PIV_NOT_FOUND;
}

/* The ID follows the contents: a PC caches certificates by it, so a card with other contents must look like another card */
static bool card_id_locked(uint8_t out16[16])
{
    typedef struct { uint8_t alg, has_cert, pub[VK_PIV_PUB_MAX], cert_hash[32]; } slot_id_t;
    static struct { uint8_t guid[VK_PIV_GUID_LEN]; slot_id_t slots[VK_PIV_SLOT_COUNT]; } id;     /* Bytes only: no padding */
    uint8_t hash[32];
    memset(&id, 0, sizeof(id));
    memcpy(id.guid, st.meta.guid, sizeof(id.guid));
    for (size_t i = 0; i < VK_PIV_SLOT_COUNT; i++) {
        const vk_piv_slot_state_t *s = &st.slots[i];
        id.slots[i].alg = s->info.alg;
        memcpy(id.slots[i].pub, s->pub, s->pub_len);
        if (s->info.has_cert) {
            id.slots[i].has_cert = 1;
            memcpy(id.slots[i].cert_hash, s->cert_hash, sizeof(s->cert_hash));
        }
    }
    if (vk_crypto_sha256((const uint8_t *)&id, sizeof(id), hash) != ESP_OK) {
        return false;
    }
    memcpy(out16, hash, VK_PIV_GUID_LEN);
    make_uuid_v4(out16);
    return true;
}

static vk_piv_res_t store_guid(uint8_t out16[16])
{
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    vk_piv_res_t r = !st.configured ? VK_PIV_NOT_READY : card_id_locked(out16) ? VK_PIV_OK : VK_PIV_FAIL;
    vk_piv_leave();
    return r;
}

static const vk_piv_ops_t s_ops = {
    .verify_pin = store_verify_pin,
    .change_pin = store_change_pin,
    .change_puk = store_change_puk,
    .unblock_pin = store_unblock_pin,
    .pin_retries = store_pin_retries,
    .puk_retries = store_puk_retries,
    .configured = store_configured,
    .pin_session = store_pin_session,
    .logout = store_logout,
    .slot_alg = store_slot_alg,
    .sign = vk_piv_store_sign,
    .ecdh = vk_piv_store_ecdh,
    .read_cert = vk_piv_store_read_cert,
    .guid = store_guid,
};

const vk_piv_ops_t *vk_piv_store_ops(void)
{
    return &s_ops;
}

/* ---- App management ---- */

vk_piv_res_t vk_piv_store_get_status(const uint8_t vek[VK_VEK_LEN], vk_piv_status_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    uint8_t key[VK_PIV_KEY_LEN];
    out->configured = st.configured;
    out->manageable = vk_piv_unwrap_vek_locked(vek, key) == VK_PIV_OK;
    vk_crypto_zeroize(key, sizeof(key));
    if (st.configured) {
        out->pin_retries = st.retries[VK_PIV_WRAP_PIN];
        out->puk_retries = st.retries[VK_PIV_WRAP_PUK];
    }
    out->job = st.job;
    out->job_slot = st.job_slot;
    for (size_t i = 0; i < VK_PIV_SLOT_COUNT; i++) {
        out->slots[i] = st.slots[i].info;
    }
    vk_piv_leave();
    return VK_PIV_OK;
}

/* Removes the metadata first: without it the remaining files cannot be decrypted */
static void erase_all_locked(void)
{
    unlink(VK_PIV_META_PATH);
    unlink(VK_PIV_TMP_PATH);
    vk_piv_erase_slots_locked();
    vk_crypto_zeroize(&st.meta, sizeof(st.meta));
    st.configured = false;
    st.meta_generation++;
    for (size_t i = 0; i < VK_PIV_WRAP_COUNT; i++) {
        st.wrap_generation[i]++;
    }
    vk_piv_card_changed_locked();
}

bool vk_piv_store_has_space(void)
{
    return vk_storage_free_bytes() >= VK_PIV_MIN_FREE;
}

vk_piv_res_t vk_piv_store_setup(const uint8_t vek[VK_VEK_LEN], const uint8_t pin8[8], const uint8_t puk8[8])
{
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    bool configured = st.configured;
    uint32_t gen = st.meta_generation;
    vk_piv_leave();
    if (configured) {
        return VK_PIV_BAD_ARG;
    }
    if (!vk_piv_store_has_space()) {
        return VK_PIV_NO_SPACE;
    }

    uint8_t key[VK_PIV_KEY_LEN];
    vk_piv_meta_t m = { .version = META_VERSION, .kdf_iters = KDF_ITERS };
    memcpy(m.magic, META_MAGIC, sizeof(m.magic));
    vk_crypto_random(m.guid, sizeof(m.guid));
    make_uuid_v4(m.guid);
    vk_crypto_random(key, sizeof(key));
    bool ok = seal(VK_PIV_WRAP_VEK, vek, m.guid, key, &m.wrap[VK_PIV_WRAP_VEK]) &&
              seal_secret(VK_PIV_WRAP_PIN, pin8, m.kdf_iters, m.guid, key, &m.wrap[VK_PIV_WRAP_PIN]) &&
              seal_secret(VK_PIV_WRAP_PUK, puk8, m.kdf_iters, m.guid, key, &m.wrap[VK_PIV_WRAP_PUK]);
    vk_crypto_zeroize(key, sizeof(key));
    if (!ok || !vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    vk_piv_res_t r = VK_PIV_OK;
    if (st.configured || gen != st.meta_generation) {
        r = VK_PIV_BUSY;
    } else {
        erase_all_locked();
        if (save_counter_locked(VK_PIV_WRAP_PIN, VK_PIV_PIN_TRIES) && save_counter_locked(VK_PIV_WRAP_PUK, VK_PIV_PUK_TRIES) &&
            vk_piv_write_file(VK_PIV_META_PATH, &m, sizeof(m), NULL, 0, NULL, 0)) {
            st.meta = m;
            st.configured = true;
        } else {
            r = VK_PIV_FAIL;
        }
    }
    vk_piv_leave();
    if (r == VK_PIV_OK) {
        vk_piv_report_change();
    }
    return r;
}

static vk_piv_res_t admin_set_secret(const uint8_t vek[VK_VEK_LEN], vk_piv_wrap_id_t id, const uint8_t secret8[8])
{
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    uint8_t key[VK_PIV_KEY_LEN], guid[VK_PIV_GUID_LEN];
    vk_piv_res_t r = vk_piv_unwrap_vek_locked(vek, key);
    uint32_t gen = st.meta_generation, iters = st.meta.kdf_iters;
    memcpy(guid, st.meta.guid, sizeof(guid));
    vk_piv_leave();
    if (r != VK_PIV_OK) {
        vk_crypto_zeroize(key, sizeof(key));
        return r;
    }
    vk_piv_wrap_t w;
    bool ok = seal_secret(id, secret8, iters, guid, key, &w);
    vk_crypto_zeroize(key, sizeof(key));
    if (!ok || !vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    bool committed = false;
    if (gen != st.meta_generation) {
        r = VK_PIV_BUSY;
    } else {
        committed = commit_wrap_locked(id, &w);
        r = committed && save_counter_locked(id, max_tries(id)) ? VK_PIV_OK : VK_PIV_FAIL;
    }
    if (committed) {
        vk_piv_card_changed_locked();
    } else if (id == VK_PIV_WRAP_PIN) {
        vk_piv_end_session_locked();
    }
    vk_piv_leave();
    if (committed) {
        vk_piv_report_change();
    }
    return r;
}

vk_piv_res_t vk_piv_store_admin_set_pin(const uint8_t vek[VK_VEK_LEN], const uint8_t pin8[8])
{
    return admin_set_secret(vek, VK_PIV_WRAP_PIN, pin8);
}

vk_piv_res_t vk_piv_store_admin_set_puk(const uint8_t vek[VK_VEK_LEN], const uint8_t puk8[8])
{
    return admin_set_secret(vek, VK_PIV_WRAP_PUK, puk8);
}

vk_piv_res_t vk_piv_store_reset(void)
{
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    st.job_epoch++;
    erase_all_locked();
    if (st.job != VK_PIV_JOB_RUNNING) {
        st.job = VK_PIV_JOB_IDLE;
    }
    bool gone = access(VK_PIV_META_PATH, F_OK) != 0;
    vk_piv_leave();
    st.touch_cancel = true;
    vk_piv_report_change();
    return gone ? VK_PIV_OK : VK_PIV_FAIL;
}

void vk_piv_store_set_changed_cb(void (*cb)(void))
{
    s_changed_cb = cb;
}

esp_err_t vk_piv_store_init(void)
{
    if (!st.mutex) {
        st.mutex = xSemaphoreCreateMutex();
        const esp_timer_create_args_t args = { .callback = idle_cb, .name = "piv_idle" };
        if (!st.mutex || esp_timer_create(&args, &st.idle_timer) != ESP_OK) {
            return ESP_ERR_NO_MEM;
        }
    }
    if (!vk_piv_enter()) {
        ESP_LOGE(TAG, "Smart card store disabled: crypto self-test did not pass");
        return ESP_OK;
    }
    vk_piv_end_session_locked();
    st.touch_cancel = false;
    st.job = VK_PIV_JOB_IDLE;
    st.job_slot = 0;
    st.configured = vk_piv_read_file(VK_PIV_META_PATH, &st.meta, sizeof(st.meta)) == (int)sizeof(st.meta) &&
                    memcmp(st.meta.magic, META_MAGIC, sizeof(st.meta.magic)) == 0 && st.meta.version == META_VERSION &&
                    st.meta.kdf_iters >= KDF_MIN && st.meta.kdf_iters <= KDF_MAX;
    st.meta_generation++;
    load_counter_locked(VK_PIV_WRAP_PIN);
    load_counter_locked(VK_PIV_WRAP_PUK);
    vk_piv_load_slots_locked();
    ESP_LOGI(TAG, "PIV store ready (configured=%d, pin=%u, puk=%u)", st.configured,
             (unsigned)st.retries[VK_PIV_WRAP_PIN], (unsigned)st.retries[VK_PIV_WRAP_PUK]);
    vk_piv_leave();
    return ESP_OK;
}
