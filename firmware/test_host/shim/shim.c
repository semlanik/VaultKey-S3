#include "test_shim.h"
#include "esp_timer.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"
#include "vk_cmd_handler.h"
#include "vk_storage.h"
#include "vk_ux.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const uint8_t SHIM_VEK[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
const uint8_t SHIM_OTHER_VEK[32] = { 0xEE, 0xDD };
int shim_failures;

static void die(const char *msg) { fprintf(stderr, "shim: %s\n", msg); abort(); }

/* ---- clock and timers ---- */
struct shim_timer { esp_timer_create_args_t a; bool on; int64_t due; };
static struct shim_timer s_timers[8];
static int s_timer_n;
static int64_t s_now;

int64_t esp_timer_get_time(void) { return s_now; }
esp_err_t esp_timer_create(const esp_timer_create_args_t *args, esp_timer_handle_t *out)
{
    if (s_timer_n == 8) die("too many timers");
    s_timers[s_timer_n] = (struct shim_timer){ .a = *args };
    *out = &s_timers[s_timer_n++];
    return ESP_OK;
}
esp_err_t esp_timer_start_once(esp_timer_handle_t t, uint64_t us)
{
    if (t->on) return ESP_ERR_INVALID_STATE;
    t->on = true;
    t->due = s_now + (int64_t)us;
    return ESP_OK;
}
esp_err_t esp_timer_stop(esp_timer_handle_t t)
{
    if (!t->on) return ESP_ERR_INVALID_STATE;
    t->on = false;
    return ESP_OK;
}
void shim_advance_ms(uint32_t ms)
{
    int64_t end = s_now + (int64_t)ms * 1000;
    for (;;) {
        struct shim_timer *next = NULL;
        for (int i = 0; i < s_timer_n; i++) {
            if (s_timers[i].on && s_timers[i].due <= end && (!next || s_timers[i].due < next->due)) next = &s_timers[i];
        }
        if (!next) break;
        s_now = next->due > s_now ? next->due : s_now;
        next->on = false;
        next->a.callback(next->a.arg);
    }
    s_now = end;
}

/* ---- NVS ---- */
typedef struct { char key[16]; uint8_t val; bool used, committed; uint8_t cval; } nvs_item_t;
static nvs_item_t s_nvs[16];
static bool s_nvs_fail;

static nvs_item_t *nvs_find(const char *key, bool create)
{
    for (int i = 0; i < 16; i++) if (s_nvs[i].key[0] && strcmp(s_nvs[i].key, key) == 0) return &s_nvs[i];
    if (!create) return NULL;
    if (strlen(key) > 15) die("NVS key longer than 15 characters");
    for (int i = 0; i < 16; i++) if (!s_nvs[i].key[0]) { strcpy(s_nvs[i].key, key); return &s_nvs[i]; }
    die("NVS full");
    return NULL;
}
esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out) { (void)ns; *out = mode == NVS_READWRITE ? 2 : 1; return ESP_OK; }
esp_err_t nvs_get_u8(nvs_handle_t h, const char *key, uint8_t *out)
{
    (void)h;
    nvs_item_t *i = nvs_find(key, false);
    if (!i || !i->used) return ESP_ERR_NVS_NOT_FOUND;
    *out = i->val;
    return ESP_OK;
}
esp_err_t nvs_set_u8(nvs_handle_t h, const char *key, uint8_t val)
{
    if (h != 2) return ESP_ERR_NVS_READ_ONLY;
    nvs_item_t *i = nvs_find(key, true);
    i->val = val;
    i->used = true;
    return ESP_OK;
}
esp_err_t nvs_erase_key(nvs_handle_t h, const char *key)
{
    if (h != 2) return ESP_ERR_NVS_READ_ONLY;
    nvs_item_t *i = nvs_find(key, false);
    if (!i || !i->used) return ESP_ERR_NVS_NOT_FOUND;
    i->used = false;
    return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h)
{
    (void)h;
    for (int i = 0; i < 16; i++) {
        if (s_nvs_fail) { /* The write is lost, as after a power cut */
            s_nvs[i].val = s_nvs[i].cval;
            s_nvs[i].used = s_nvs[i].committed;
        } else {
            s_nvs[i].cval = s_nvs[i].val;
            s_nvs[i].committed = s_nvs[i].used;
        }
    }
    return s_nvs_fail ? ESP_FAIL : ESP_OK;
}
void nvs_close(nvs_handle_t h) { (void)h; }
void shim_nvs_fail_commits(bool fail) { s_nvs_fail = fail; }
bool shim_nvs_get_u8(const char *key, uint8_t *out)
{
    nvs_item_t *i = nvs_find(key, false);
    if (!i || !i->committed) return false;
    *out = i->cval;
    return true;
}
void shim_nvs_put_u8(const char *key, uint8_t val)
{
    nvs_item_t *i = nvs_find(key, true);
    i->val = i->cval = val;
    i->used = i->committed = true;
}

/* ---- FreeRTOS ---- */
struct shim_mutex { bool held; };
static struct shim_mutex s_mutexes[4];
static int s_mutex_n;
SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    if (s_mutex_n == 4) die("too many mutexes");
    return &s_mutexes[s_mutex_n++];
}
BaseType_t xSemaphoreTake(SemaphoreHandle_t m, TickType_t ticks)
{
    (void)ticks;
    if (m->held) die("deadlock: mutex taken twice");
    m->held = true;
    return pdTRUE;
}
BaseType_t xSemaphoreGive(SemaphoreHandle_t m)
{
    if (!m->held) die("mutex given but not held");
    m->held = false;
    return pdTRUE;
}
bool shim_mutex_held(void)
{
    for (int i = 0; i < s_mutex_n; i++) if (s_mutexes[i].held) return true;
    return false;
}
struct shim_task { TaskFunction_t fn; void *arg; };
static struct shim_task s_tasks[4];
static int s_task_n;
BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg, UBaseType_t prio, TaskHandle_t *out)
{
    (void)name; (void)stack; (void)prio;
    if (s_task_n == 4) die("too many tasks");
    s_tasks[s_task_n] = (struct shim_task){ fn, arg };
    if (out) *out = &s_tasks[s_task_n];
    s_task_n++;
    return pdPASS;
}
void vTaskDelete(TaskHandle_t t) { (void)t; }
void vTaskDelay(TickType_t ticks) { s_now += (int64_t)ticks * 1000; }
UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t t) { (void)t; return 4096; }
int shim_run_tasks(void)
{
    int n = s_task_n;
    struct shim_task run[4];
    memcpy(run, s_tasks, sizeof(run));
    s_task_n = 0;
    for (int i = 0; i < n; i++) run[i].fn(run[i].arg);
    return n;
}

/* ---- touch ---- */
static bool s_touch;
static int s_touch_n;
static uint32_t s_touch_ms;
static bool s_touch_cyan;
static void (*s_touch_hook)(void);
void shim_touch_result(bool touched) { s_touch = touched; }
int shim_touch_count(void) { return s_touch_n; }
uint32_t shim_touch_timeout_ms(void) { return s_touch_ms; }
bool shim_touch_cyan(void) { return s_touch_cyan; }
void shim_touch_hook(void (*fn)(void)) { s_touch_hook = fn; }
bool vk_ux_wait_for_touch_cancellable(uint32_t timeout_ms, bool fido_cyan_led, volatile bool *cancel_flag,
                                      vk_ux_keepalive_cb_t keepalive_cb, void *keepalive_ctx)
{
    if (shim_mutex_held()) die("touch wait while a mutex is held");
    s_touch_n++;
    s_touch_ms = timeout_ms;
    s_touch_cyan = fido_cyan_led;
    void (*hook)(void) = s_touch_hook;
    s_touch_hook = NULL;
    if (hook) hook();
    if (keepalive_cb) keepalive_cb(keepalive_ctx);
    if (cancel_flag && *cancel_flag) return false;
    if (!s_touch) s_now += (int64_t)timeout_ms * 1000;
    return s_touch;
}

/* ---- vault and command handler ---- */
static const uint8_t *s_vek;
static int s_notify;
void shim_set_vek(const uint8_t *vek) { s_vek = vek; }
bool vk_storage_copy_vek_if_unlocked(uint8_t out_vek[VK_VEK_LEN])
{
    if (shim_mutex_held()) die("lock order: VEK fetched while the store mutex is held");
    if (!s_vek) return false;
    memcpy(out_vek, s_vek, 32);
    return true;
}
static size_t s_free;
size_t vk_storage_free_bytes(void) { return s_free; }
void shim_set_free_bytes(size_t n) { s_free = n; }
void vk_cmd_notify_lock_changed(void) { s_notify++; }
int shim_notify_count(void) { return s_notify; }

/* ---- files ---- */
static const char *path_of(const char *name)
{
    static char p[256];
    snprintf(p, sizeof(p), "%s/%s", VK_PIV_DIR, name);
    return p;
}
bool shim_file_exists(const char *name) { struct stat st; return stat(path_of(name), &st) == 0; }
long shim_file_read(const char *name, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path_of(name), "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return (long)n;
}
void shim_file_write(const char *name, const uint8_t *buf, size_t len)
{
    FILE *f = fopen(path_of(name), "wb");
    if (!f || fwrite(buf, 1, len, f) != len) die("cannot write store file");
    fclose(f);
}

void shim_file_fail_next_write(void)
{
    if (symlink("/dev/full", path_of("piv.tmp")) != 0) die("cannot simulate a full partition");
}

void shim_crypto_reset(void);
void shim_reset(void)
{
    static const char *const files[] = { "piv_meta.bin", "piv.tmp", "piv_9a.key", "piv_9c.key", "piv_9d.key",
                                         "piv_9a.crt", "piv_9c.crt", "piv_9d.crt" };
    if (shim_mutex_held()) die("a mutex is still held at the end of a test");
    mkdir(VK_PIV_DIR, 0700);
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) unlink(path_of(files[i]));
    memset(s_nvs, 0, sizeof(s_nvs));
    /* Handles stay valid, as the code under test keeps them in static storage */
    for (int i = 0; i < s_timer_n; i++) s_timers[i].on = false;
    s_nvs_fail = false;
    s_free = 1024u * 1024u;
    s_task_n = s_touch_n = s_notify = 0;
    s_now = 1000000;
    s_touch = true;
    s_touch_hook = NULL;
    s_vek = SHIM_VEK;
    shim_crypto_reset();
}
