#include "vk_piv_int.h"

const uint8_t VK_PIV_AID[VK_PIV_AID_LEN] = { 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };

static size_t tag_size(uint32_t tag)
{
    if (tag <= 0xFFu) {
        return 1;
    }
    if (tag <= 0xFFFFu) {
        return 2;
    }
    return 3;
}

static size_t tlv_size(uint32_t tag, size_t len)
{
    return tag_size(tag) + vk_tlv_len_size(len) + len;
}

void vk_tlv_init(vk_tlv_t *w, uint8_t *buf, size_t cap) { w->buf = buf; w->cap = cap; w->len = 0; w->ok = true; }
size_t vk_tlv_len_size(size_t len) { return len < 128u ? 1u : (len < 256u ? 2u : 3u); }

void vk_tlv_header(vk_tlv_t *w, uint32_t tag, size_t len)
{
    size_t tag_len = tag_size(tag);
    size_t length_len = vk_tlv_len_size(len);
    size_t needed = tag_len + length_len;

    if (!w->ok) {
        return;
    }
    if (w->len > w->cap || needed > w->cap - w->len) {
        w->ok = false;
        return;
    }

    for (size_t i = tag_len; i > 0; i--) {
        w->buf[w->len++] = (uint8_t)(tag >> ((i - 1u) * 8u));
    }
    if (length_len == 1u) {
        w->buf[w->len++] = (uint8_t)len;
    } else if (length_len == 2u) {
        w->buf[w->len++] = 0x81u;
        w->buf[w->len++] = (uint8_t)len;
    } else {
        w->buf[w->len++] = 0x82u;
        w->buf[w->len++] = (uint8_t)(len >> 8u);
        w->buf[w->len++] = (uint8_t)len;
    }
}

void vk_tlv_raw(vk_tlv_t *w, const uint8_t *data, size_t len)
{
    if (!w->ok) {
        return;
    }
    if (w->len > w->cap || len > w->cap - w->len) {
        w->ok = false;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        w->buf[w->len++] = data[i];
    }
}

void vk_tlv_put(vk_tlv_t *w, uint32_t tag, const uint8_t *data, size_t len)
{
    size_t header_len = tag_size(tag) + vk_tlv_len_size(len);

    if (!w->ok) {
        return;
    }
    if (w->len > w->cap || header_len > w->cap - w->len ||
        len > w->cap - w->len - header_len) {
        w->ok = false;
        return;
    }
    vk_tlv_header(w, tag, len);
    vk_tlv_raw(w, data, len);
}

bool vk_tlv_read(const uint8_t *buf, size_t len, size_t *off, uint32_t *tag, const uint8_t **val, size_t *val_len)
{
    size_t p = *off;
    size_t tag_len = 1;
    size_t value_len;
    uint32_t read_tag;
    uint8_t first;

    if (p >= len) {
        return false;
    }
    first = buf[p++];
    read_tag = first;
    if ((first & 0x1Fu) == 0x1Fu) {
        for (;;) {
            uint8_t next;

            if (p >= len || tag_len >= 3u) {
                return false;
            }
            next = buf[p++];
            read_tag = (read_tag << 8u) | next;
            tag_len++;
            if ((next & 0x80u) == 0u) {
                break;
            }
        }
    }

    if (p >= len) {
        return false;
    }
    first = buf[p++];
    if (first < 0x80u) {
        value_len = first;
    } else {
        size_t length_bytes;

        if (first == 0x80u || first >= 0x84u) {
            return false;
        }
        length_bytes = first - 0x80u;
        if (length_bytes > len - p) {
            return false;
        }
        value_len = 0;
        for (size_t i = 0; i < length_bytes; i++) {
            value_len = (value_len << 8u) | buf[p++];
        }
    }
    if (value_len > len - p) {
        return false;
    }

    *tag = read_tag;
    *val = buf + p;
    *val_len = value_len;
    *off = p + value_len;
    return true;
}

size_t vk_piv_build_apt(uint8_t *out, size_t cap)
{
    static const uint8_t aid[] = { 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
    static const uint8_t name[] = "VaultKey PIV";
    size_t nested_len = tlv_size(0x4F, 5);
    size_t content_len = tlv_size(0x4F, sizeof aid) + tlv_size(0x79, nested_len) +
                         tlv_size(0x50, sizeof name - 1);
    vk_tlv_t w;

    vk_tlv_init(&w, out, cap);
    vk_tlv_header(&w, 0x61, content_len);
    vk_tlv_put(&w, 0x4F, aid, sizeof aid);
    vk_tlv_header(&w, 0x79, nested_len);
    vk_tlv_put(&w, 0x4F, VK_PIV_AID, 5);
    vk_tlv_put(&w, 0x50, name, sizeof name - 1);
    return w.ok ? w.len : 0;
}

size_t vk_piv_build_discovery(uint8_t *out, size_t cap)
{
    static const uint8_t version[] = { 0x40, 0x00 };
    size_t content_len = tlv_size(0x4F, VK_PIV_AID_LEN) + tlv_size(0x5F2F, sizeof version);
    vk_tlv_t w;

    vk_tlv_init(&w, out, cap);
    vk_tlv_header(&w, 0x7E, content_len);
    vk_tlv_put(&w, 0x4F, VK_PIV_AID, VK_PIV_AID_LEN);
    vk_tlv_put(&w, 0x5F2F, version, sizeof version);
    return w.ok ? w.len : 0;
}

size_t vk_piv_build_chuid(const uint8_t guid[16], uint8_t *out, size_t cap)
{
    static const uint8_t fascn[] = {
        0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE,
        0x73, 0x9D, 0x83, 0x68, 0x58, 0x21, 0x08, 0x42, 0x10,
        0x84, 0x21, 0xC8, 0x42, 0x10, 0xC3, 0xEB
    };
    static const uint8_t expiry[] = "20991231";
    size_t content_len = tlv_size(0x30, sizeof fascn) + tlv_size(0x34, 16) +
                         tlv_size(0x35, sizeof expiry - 1) + tlv_size(0x3E, 0) + tlv_size(0xFE, 0);
    vk_tlv_t w;

    vk_tlv_init(&w, out, cap);
    vk_tlv_header(&w, 0x53, content_len);
    vk_tlv_put(&w, 0x30, fascn, sizeof fascn);
    vk_tlv_put(&w, 0x34, guid, 16);
    vk_tlv_put(&w, 0x35, expiry, sizeof expiry - 1);
    vk_tlv_header(&w, 0x3E, 0);
    vk_tlv_header(&w, 0xFE, 0);
    return w.ok ? w.len : 0;
}

size_t vk_piv_build_ccc(const uint8_t guid[16], uint8_t *out, size_t cap)
{
    uint8_t f0[21] = { 0xA0, 0x00, 0x00, 0x01, 0x16, 0xFF, 0x02 };
    const uint8_t version = 0x21;
    const uint8_t zero = 0x00;
    const uint8_t ten = 0x10;
    size_t content_len = tlv_size(0xF0, sizeof f0);
    vk_tlv_t w;

    for (size_t i = 0; i < 14; i++) {
        f0[7 + i] = guid[i];
    }
    content_len += tlv_size(0xF1, 1) + tlv_size(0xF2, 1) + tlv_size(0xF3, 0) +
                   tlv_size(0xF4, 1) + tlv_size(0xF5, 1) + tlv_size(0xF6, 0) +
                   tlv_size(0xF7, 0) + tlv_size(0xFA, 0) + tlv_size(0xFB, 0) +
                   tlv_size(0xFC, 0) + tlv_size(0xFD, 0) + tlv_size(0xFE, 0);

    vk_tlv_init(&w, out, cap);
    vk_tlv_header(&w, 0x53, content_len);
    vk_tlv_put(&w, 0xF0, f0, sizeof f0);
    vk_tlv_put(&w, 0xF1, &version, 1);
    vk_tlv_put(&w, 0xF2, &version, 1);
    vk_tlv_header(&w, 0xF3, 0);
    vk_tlv_put(&w, 0xF4, &zero, 1);
    vk_tlv_put(&w, 0xF5, &ten, 1);
    vk_tlv_header(&w, 0xF6, 0);
    vk_tlv_header(&w, 0xF7, 0);
    vk_tlv_header(&w, 0xFA, 0);
    vk_tlv_header(&w, 0xFB, 0);
    vk_tlv_header(&w, 0xFC, 0);
    vk_tlv_header(&w, 0xFD, 0);
    vk_tlv_header(&w, 0xFE, 0);
    return w.ok ? w.len : 0;
}

size_t vk_piv_build_cert_object(const uint8_t *der, size_t der_len, uint8_t *out, size_t cap)
{
    const uint8_t zero = 0x00;
    size_t content_len = tlv_size(0x70, der_len) + tlv_size(0x71, 1) + tlv_size(0xFE, 0);
    vk_tlv_t w;

    vk_tlv_init(&w, out, cap);
    vk_tlv_header(&w, 0x53, content_len);
    vk_tlv_put(&w, 0x70, der, der_len);
    vk_tlv_put(&w, 0x71, &zero, 1);
    vk_tlv_header(&w, 0xFE, 0);
    return w.ok ? w.len : 0;
}
