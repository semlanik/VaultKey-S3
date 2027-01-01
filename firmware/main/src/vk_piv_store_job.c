/* PIV store: background key generation */
#include "vk_piv_store_int.h"

#include "esp_log.h"
#include "freertos/task.h"
#include "vk_cmd_handler.h"
#include "vk_storage.h"

#define st vk_piv_st

#define JOB_STACK           10240u
#define JOB_PRIORITY        1u
#define YIELD_US            400000      /* The idle task must run at least every 5 s to feed the watchdog */

static const char *TAG = "vk_piv_job";

void vk_piv_store_cancel_job(void)
{
    if (vk_piv_enter()) {
        st.job_epoch++;
        vk_piv_leave();
    }
}

typedef struct { uint32_t epoch; int64_t last_yield_us; } progress_t;

static bool keep_going(void *ctx)
{
    progress_t *p = ctx;
    if (esp_timer_get_time() - p->last_yield_us > YIELD_US) {
        vTaskDelay(1);
        p->last_yield_us = esp_timer_get_time();
    }
    return p->epoch == st.job_epoch;
}

static esp_err_t generate(uint8_t alg, uint8_t priv[VK_PIV_PRIV_MAX], uint8_t pub[VK_PIV_PUB_MAX], progress_t *p)
{
    switch (alg) {
    case VK_PIV_ALG_P256: return vk_crypto_p256_keypair(priv, pub);
    case VK_PIV_ALG_P384: return vk_crypto_p384_keypair(priv, pub);
    default:              return vk_crypto_rsa2048_generate(priv, pub, keep_going, p);
    }
}

static void job_task(void *arg)
{
    (void)arg;
    uint8_t priv[VK_PIV_PRIV_MAX], pub[VK_PIV_PUB_MAX], vek[VK_VEK_LEN], key[VK_PIV_KEY_LEN];
    /* Fixed while the job is RUNNING */
    uint8_t slot = st.job_slot, alg = st.job_alg;
    bool touch = st.job_touch;
    progress_t p = { st.job_started_epoch, esp_timer_get_time() };

    bool ok = generate(alg, priv, pub, &p) == ESP_OK;
    ok = ok && vk_storage_copy_vek_if_unlocked(vek);        /* Before the store mutex: lock order */
    xSemaphoreTake(st.mutex, portMAX_DELAY);
    ok = ok && p.epoch == st.job_epoch && vk_piv_unwrap_vek_locked(vek, key) == VK_PIV_OK &&
         vk_piv_save_key_locked(key, slot, alg, touch, priv, pub);
    if (ok) {
        vk_piv_card_changed_locked();
    }
    st.job = ok ? VK_PIV_JOB_DONE : VK_PIV_JOB_FAILED;
    xSemaphoreGive(st.mutex);
    if (ok) {
        vk_piv_report_change();
    }

    vk_crypto_zeroize(priv, sizeof(priv));
    vk_crypto_zeroize(vek, sizeof(vek));
    vk_crypto_zeroize(key, sizeof(key));
    ESP_LOGI(TAG, "Key generation for slot %02x %s (stack left %u)", slot, ok ? "done" : "failed or cancelled",
             (unsigned)uxTaskGetStackHighWaterMark(NULL));
    vk_cmd_notify_lock_changed();
    vTaskDelete(NULL);
}

vk_piv_res_t vk_piv_store_generate_start(const uint8_t vek[VK_VEK_LEN], uint8_t slot, uint8_t alg, bool touch, bool overwrite)
{
    int i = vk_piv_slot_index(slot);
    if (i < 0 || vk_piv_pub_len(alg) == 0) {
        return VK_PIV_BAD_ARG;
    }
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    uint8_t key[VK_PIV_KEY_LEN];
    vk_piv_res_t r = vk_piv_unwrap_vek_locked(vek, key);
    vk_crypto_zeroize(key, sizeof(key));
    if (r == VK_PIV_OK && st.job == VK_PIV_JOB_RUNNING) {
        r = VK_PIV_BUSY;
    }
    if (r == VK_PIV_OK && st.slots[i].info.present && !overwrite) {
        r = VK_PIV_BAD_ARG;
    }
    if (r == VK_PIV_OK && !vk_piv_store_has_space()) {
        r = VK_PIV_NO_SPACE;
    }
    if (r == VK_PIV_OK) {
        st.job = VK_PIV_JOB_RUNNING;
        st.job_slot = slot;
        st.job_alg = alg;
        st.job_touch = touch;
        st.job_started_epoch = st.job_epoch;
        if (xTaskCreate(job_task, "piv_keygen", JOB_STACK, NULL, JOB_PRIORITY, NULL) != pdPASS) {
            st.job = VK_PIV_JOB_FAILED;
            r = VK_PIV_FAIL;
        }
    }
    vk_piv_leave();
    return r;
}
