#include "vk_piv_util.h"

#include <string.h>

bool vk_piv_der_outer_ok(const uint8_t *der, size_t len)
{
    size_t header;
    size_t value;

    if (der == NULL || len < 2 || len > VK_PIV_CERT_MAX) {
        return false;
    }
    if (der[0] != 0x30) {
        return false;
    }

    if (der[1] < 0x80) {
        header = 2;
        value = der[1];
    } else if (der[1] == 0x81) {
        if (len < 3) {
            return false;
        }
        header = 3;
        value = der[2];
        if (value < 0x80) {
            return false;
        }
    } else if (der[1] == 0x82) {
        if (len < 4) {
            return false;
        }
        header = 4;
        value = ((size_t)der[2] << 8) | der[3];
        if (value < 0x100) {
            return false;
        }
    } else {
        return false;
    }

    return value == len - header;
}

void vk_piv_staging_reset(vk_piv_staging_t *s)
{
    if (s == NULL) {
        return;
    }
    s->total = 0;
    s->got = 0;
    s->slot = 0;
    s->active = false;
}

vk_piv_stage_res_t vk_piv_staging_add(vk_piv_staging_t *s, uint8_t slot, size_t offset, size_t total,
                                      const uint8_t *data, size_t len)
{
    size_t got = 0;
    size_t new_got;

    if (s == NULL) {
        return VK_PIV_STAGE_ERROR;
    }
    if (total == 0 || total > VK_PIV_CERT_MAX || len == 0 || data == NULL || s->buf == NULL) {
        goto error;
    }

    if (offset != 0) {
        if (!s->active || s->slot != slot || s->total != total || offset != s->got) {
            goto error;
        }
        got = s->got;
    }
    if (got > total || len > total - got) {
        goto error;
    }

    new_got = got + len;
    memcpy(s->buf + offset, data, len);
    s->total = total;
    s->got = new_got;
    s->slot = slot;

    if (new_got < total) {
        s->active = true;
        return VK_PIV_STAGE_MORE;
    }
    if (!vk_piv_der_outer_ok(s->buf, total)) {
        goto error;
    }
    s->active = false;
    return VK_PIV_STAGE_COMPLETE;

error:
    vk_piv_staging_reset(s);
    return VK_PIV_STAGE_ERROR;
}

void vk_piv_rsa_pkcs1_sha256(const uint8_t digest32[32], uint8_t out256[256])
{
    static const uint8_t prefix[] = {
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
    };

    memset(out256, 0xFF, 256);
    out256[0] = 0x00;
    out256[1] = 0x01;
    out256[204] = 0x00;
    memcpy(out256 + 205, prefix, sizeof(prefix));
    memcpy(out256 + 224, digest32, 32);
}

vk_status_t vk_piv_to_status(vk_piv_res_t r)
{
    switch (r) {
    case VK_PIV_OK:
        return VK_STATUS_OK;
    case VK_PIV_DENIED:
        return VK_STATUS_ERR_LOCKED;
    case VK_PIV_BAD_SECRET:
        return VK_STATUS_ERR_BAD_PASS;
    case VK_PIV_BLOCKED:
        return VK_STATUS_ERR_RATE_LIMIT;
    case VK_PIV_NOT_FOUND:
    case VK_PIV_NOT_READY:
        return VK_STATUS_ERR_NOT_FOUND;
    case VK_PIV_TOUCH_TIMEOUT:
        return VK_STATUS_ERR_TOUCH_TMO;
    case VK_PIV_BAD_ARG:
    case VK_PIV_BUSY:
        return VK_STATUS_ERR_BAD_FORMAT;
    case VK_PIV_NO_SPACE:
        return VK_STATUS_ERR_NO_SPACE;
    case VK_PIV_FAIL:
    default:
        return VK_STATUS_ERR_STORAGE;
    }
}

typedef struct {
    const char *name;
    uint8_t value;
} vk_piv_name_value_t;

static const vk_piv_name_value_t s_slot_names[] = {
    { "9a", VK_PIV_SLOT_9A },
    { "9c", VK_PIV_SLOT_9C },
    { "9d", VK_PIV_SLOT_9D }
};

static const vk_piv_name_value_t s_alg_names[] = {
    { "p256", VK_PIV_ALG_P256 },
    { "p384", VK_PIV_ALG_P384 },
    { "rsa2048", VK_PIV_ALG_RSA2048 }
};

static uint8_t vk_piv_name_to_value(const char *name, const vk_piv_name_value_t *table, size_t count)
{
    if (name == NULL) {
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, table[i].name) == 0) {
            return table[i].value;
        }
    }
    return 0;
}

static const char *vk_piv_value_to_name(uint8_t value, const vk_piv_name_value_t *table, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (table[i].value == value) {
            return table[i].name;
        }
    }
    return NULL;
}

uint8_t vk_piv_slot_from_name(const char *name)
{
    return vk_piv_name_to_value(name, s_slot_names, sizeof(s_slot_names) / sizeof(s_slot_names[0]));
}

const char *vk_piv_slot_name(uint8_t slot)
{
    return vk_piv_value_to_name(slot, s_slot_names, sizeof(s_slot_names) / sizeof(s_slot_names[0]));
}

uint8_t vk_piv_alg_from_name(const char *name)
{
    return vk_piv_name_to_value(name, s_alg_names, sizeof(s_alg_names) / sizeof(s_alg_names[0]));
}

const char *vk_piv_alg_name(uint8_t alg)
{
    return vk_piv_value_to_name(alg, s_alg_names, sizeof(s_alg_names) / sizeof(s_alg_names[0]));
}
