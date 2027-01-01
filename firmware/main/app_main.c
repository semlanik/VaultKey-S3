#include "board_config.h"
#include "vk_ble.h"
#include "vk_cmd_handler.h"
#include "vk_crypto.h"
#include "vk_ctaphid.h"
#include "vk_fido_store.h"
#include "vk_storage.h"
#include "vk_usb.h"
#include "vk_ux.h"
#ifdef CONFIG_VAULTKEY_PIV
#include "vk_piv_store.h"
#endif
#ifdef CONFIG_VAULTKEY_CCID
#include "vk_ccid.h"
#define VK_CCID_NAME " + CCID"
#else
#define VK_CCID_NAME ""
#endif

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_psram.h"
#include "nvs_flash.h"

static const char *TAG = "vaultkey_main";

static void on_usb_rx(const uint8_t *data, size_t len)
{
    vk_cmd_on_transport_rx(VK_TRANSPORT_USB, data, len);
}

static void on_usb_conn(bool mounted)
{
    if (!mounted) {
#ifdef CONFIG_VAULTKEY_PIV
        vk_piv_store_lock();        /* Unplugging need not trigger a CCID class reset */
#endif
    }
    vk_cmd_on_transport_state(VK_TRANSPORT_USB, mounted);
}

static void on_ble_rx(const uint8_t *data, size_t len)
{
    vk_cmd_on_transport_rx(VK_TRANSPORT_BLE, data, len);
}

static void on_ble_conn(bool connected)
{
    vk_cmd_on_transport_state(VK_TRANSPORT_BLE, connected);
}

static void on_boot_long_press_lock(void)
{
    vk_storage_lock();
#ifdef CONFIG_VAULTKEY_PIV
    vk_piv_store_lock();            /* The card session is independent of the vault lock */
#endif
    vk_cmd_notify_lock_changed();
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    ESP_ERROR_CHECK(vk_crypto_init());

    if (esp_psram_is_initialized()) {
        ESP_LOGI(TAG, "PSRAM detected: %u KB", (unsigned)(esp_psram_get_size() / 1024u));
    } else {
        ESP_LOGW(TAG, "PSRAM not initialized; staging buffers will fall back to internal heap");
    }

    ESP_ERROR_CHECK(vk_ux_init(on_boot_long_press_lock));
    ESP_ERROR_CHECK(vk_storage_init());
    ESP_ERROR_CHECK(vk_fido_store_init());
#ifdef CONFIG_VAULTKEY_PIV
    ESP_ERROR_CHECK(vk_piv_store_init());
#endif
    ESP_ERROR_CHECK(vk_cmd_handler_init());
    ESP_ERROR_CHECK(vk_ctaphid_init());
#ifdef CONFIG_VAULTKEY_CCID
    ESP_ERROR_CHECK(vk_ccid_init());
#ifdef CONFIG_VAULTKEY_PIV
    vk_piv_store_set_changed_cb(vk_ccid_card_changed);
#endif
#endif
    ESP_ERROR_CHECK(vk_usb_init(on_usb_rx, on_usb_conn));
    ESP_ERROR_CHECK(vk_ble_init(on_ble_rx, on_ble_conn));

    ESP_LOGI(TAG, "VaultKey-S3 v%u.%u.%u firmware ready (HID Kbd + Vendor Bulk + FIDO2 CTAP2" VK_CCID_NAME ", lock_state=%d)",
             (unsigned)VK_FW_VER_MAJOR, (unsigned)VK_FW_VER_MINOR, (unsigned)VK_FW_VER_PATCH,
             (int)vk_storage_get_lock_state());
    ESP_LOGI(TAG, "Free internal heap: %u bytes (largest block %u)",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}
