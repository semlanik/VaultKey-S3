#include "vk_piv.h"
#include "vk_piv_int.h"

#include <string.h>

#define SW_OK               0x9000u
#define SW_SECURITY         0x6982u
#define SW_BLOCKED          0x6983u
#define SW_CONDITIONS       0x6985u
#define SW_BAD_DATA         0x6A80u
#define SW_NOT_FOUND        0x6A82u
#define SW_BAD_P1P2         0x6A86u
#define SW_NO_REFERENCE     0x6A88u
#define SW_BAD_INS          0x6D00u
#define SW_FAIL             0x6F00u

#define REF_PIN             0x80u
#define REF_PUK             0x81u

static const vk_piv_ops_t *s_ops;
static bool s_selected;
static uint32_t s_9c_used;                  /* pin_session() of the last 9C signature */
static uint8_t s_cert[VK_PIV_CERT_MAX];     /* Public data */

void vk_piv_init(const vk_piv_ops_t *ops)
{
    s_ops = ops;
    s_selected = false;
    s_9c_used = 0;
}

void vk_piv_card_reset(void)
{
    s_selected = false;
    s_9c_used = 0;
    if (s_ops) {
        s_ops->logout();
    }
}

static uint16_t retries_sw(uint8_t left)
{
    return (uint16_t)(0x63C0u | (left > 15 ? 15 : left));
}

static uint16_t res_to_sw(vk_piv_res_t r, uint8_t retries)
{
    switch (r) {
    case VK_PIV_OK:             return SW_OK;
    case VK_PIV_BAD_SECRET:     return retries_sw(retries);
    case VK_PIV_BLOCKED:        return SW_BLOCKED;
    case VK_PIV_NOT_FOUND:      return SW_NO_REFERENCE;
    case VK_PIV_NOT_READY:
    case VK_PIV_DENIED:
    case VK_PIV_TOUCH_TIMEOUT:  return SW_SECURITY;
    case VK_PIV_BAD_ARG:        return SW_BAD_DATA;
    case VK_PIV_BUSY:           return SW_CONDITIONS;
    default:                    return SW_FAIL;
    }
}

/* 6 to 8 ASCII digits, padded with FF */
static bool pin_well_formed(const uint8_t pin8[8])
{
    size_t n = 0;
    while (n < 8 && pin8[n] >= '0' && pin8[n] <= '9') {
        n++;
    }
    if (n < 6) {
        return false;
    }
    for (; n < 8; n++) {
        if (pin8[n] != 0xFF) {
            return false;
        }
    }
    return true;
}

static uint16_t cmd_select(const vk_apdu_t *c, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    if (c->p1 != 0x04 || c->p2 != 0x00) {
        return SW_BAD_P1P2;
    }
    if (c->lc < VK_PIV_AID_MIN_LEN || c->lc > VK_PIV_AID_LEN || memcmp(c->data, VK_PIV_AID, c->lc) != 0) {
        return SW_NOT_FOUND;
    }
    s_ops->logout();
    s_9c_used = 0;
    *rsp_len = vk_piv_build_apt(rsp, cap);
    s_selected = *rsp_len != 0;
    return s_selected ? SW_OK : SW_FAIL;
}

static uint16_t get_cert(uint8_t slot, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    size_t len = 0;
    vk_piv_res_t r = s_ops->read_cert(slot, s_cert, sizeof(s_cert), &len);
    if (r != VK_PIV_OK) {
        return r == VK_PIV_NOT_FOUND ? SW_NOT_FOUND : res_to_sw(r, 0);
    }
    *rsp_len = vk_piv_build_cert_object(s_cert, len, rsp, cap);
    return *rsp_len ? SW_OK : SW_FAIL;
}

static uint16_t cmd_get_data(const vk_apdu_t *c, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    if (c->p1 != 0x3F || c->p2 != 0xFF) {
        return SW_BAD_P1P2;
    }
    size_t off = 0, n = 0;
    uint32_t tag = 0;
    const uint8_t *id = NULL;
    if (!vk_tlv_read(c->data, c->lc, &off, &tag, &id, &n) || tag != 0x5C || off != c->lc) {
        return SW_BAD_DATA;
    }
    if (n == 1 && id[0] == 0x7E) {
        *rsp_len = vk_piv_build_discovery(rsp, cap);
        return *rsp_len ? SW_OK : SW_FAIL;
    }
    if (n != 3 || id[0] != 0x5F || id[1] != 0xC1 || !s_ops->configured()) {
        return SW_NOT_FOUND;
    }
    uint8_t guid[16];
    switch (id[2]) {
    case 0x02:
    case 0x07: {
        vk_piv_res_t r = s_ops->guid(guid);
        if (r != VK_PIV_OK) {
            return r == VK_PIV_NOT_READY ? SW_NOT_FOUND : res_to_sw(r, 0);
        }
        *rsp_len = id[2] == 0x02 ? vk_piv_build_chuid(guid, rsp, cap) : vk_piv_build_ccc(guid, rsp, cap);
        return *rsp_len ? SW_OK : SW_FAIL;
    }
    case 0x05: return get_cert(VK_PIV_SLOT_9A, rsp, cap, rsp_len);
    case 0x0A: return get_cert(VK_PIV_SLOT_9C, rsp, cap, rsp_len);
    case 0x0B: return get_cert(VK_PIV_SLOT_9D, rsp, cap, rsp_len);
    default:   return SW_NOT_FOUND;
    }
}

static uint16_t cmd_verify(const vk_apdu_t *c)
{
    if (c->p1 != 0x00 && c->p1 != 0xFF) {
        return SW_BAD_P1P2;
    }
    if (c->p2 != REF_PIN || !s_ops->configured()) {
        return SW_NO_REFERENCE;
    }
    if (c->p1 == 0xFF) {
        if (c->lc != 0) {
            return SW_BAD_DATA;
        }
        s_ops->logout();
        return SW_OK;
    }
    uint8_t retries = s_ops->pin_retries();
    if (c->lc == 0) {
        if (s_ops->pin_session() != 0) {
            return SW_OK;
        }
        return retries ? retries_sw(retries) : SW_BLOCKED;
    }
    if (c->lc != 8 || !pin_well_formed(c->data)) {
        return SW_BAD_DATA;
    }
    vk_piv_res_t r = s_ops->verify_pin(c->data, &retries);
    return res_to_sw(r, retries);
}

/* CHANGE REFERENCE DATA (24) and RESET RETRY COUNTER (2C): two 8-byte values */
static uint16_t cmd_change(const vk_apdu_t *c)
{
    bool unblock = c->ins == 0x2C;
    if (c->p1 != 0x00) {
        return SW_BAD_P1P2;
    }
    if (!(c->p2 == REF_PIN || (c->p2 == REF_PUK && !unblock)) || !s_ops->configured()) {
        return SW_NO_REFERENCE;
    }
    bool new_is_pin = c->p2 == REF_PIN;
    bool old_is_pin = new_is_pin && !unblock;
    if (c->lc != 16 || (old_is_pin && !pin_well_formed(c->data)) || (new_is_pin && !pin_well_formed(c->data + 8))) {
        return SW_BAD_DATA;
    }
    uint8_t retries = 0;
    vk_piv_res_t r = unblock ? s_ops->unblock_pin(c->data, c->data + 8, &retries)
                   : new_is_pin ? s_ops->change_pin(c->data, c->data + 8, &retries)
                   : s_ops->change_puk(c->data, c->data + 8, &retries);
    return res_to_sw(r, retries);
}

/* Dynamic authentication template: an empty 82 and exactly one of 81 (challenge) or 85 (point), in any order */
static bool parse_template(const vk_apdu_t *c, bool *is_ecdh, const uint8_t **in, size_t *in_len)
{
    size_t off = 0, body_len = 0;
    uint32_t tag = 0;
    const uint8_t *body = NULL;
    if (!vk_tlv_read(c->data, c->lc, &off, &tag, &body, &body_len) || tag != 0x7C || off != c->lc) {
        return false;
    }
    bool have_response = false;
    *in = NULL;
    for (off = 0; off < body_len;) {
        const uint8_t *val = NULL;
        size_t len = 0;
        if (!vk_tlv_read(body, body_len, &off, &tag, &val, &len)) {
            return false;
        }
        if (tag == 0x82 && len == 0 && !have_response) {
            have_response = true;
        } else if ((tag == 0x81 || tag == 0x85) && len != 0 && !*in) {
            *is_ecdh = tag == 0x85;
            *in = val;
            *in_len = len;
        } else {
            return false;
        }
    }
    return have_response && *in;
}

static uint16_t cmd_authenticate(const vk_apdu_t *c, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    uint8_t slot = c->p2, alg = 0;
    if ((slot != VK_PIV_SLOT_9A && slot != VK_PIV_SLOT_9C && slot != VK_PIV_SLOT_9D) || !s_ops->configured()) {
        return SW_NO_REFERENCE;
    }
    vk_piv_res_t r = s_ops->slot_alg(slot, &alg);
    if (r != VK_PIV_OK) {
        return res_to_sw(r, 0);
    }
    if (c->p1 != alg) {
        return SW_BAD_P1P2;
    }
    bool is_ecdh = false;
    const uint8_t *in = NULL;
    size_t in_len = 0;
    if (!parse_template(c, &is_ecdh, &in, &in_len)) {
        return SW_BAD_DATA;
    }
    size_t field = alg == VK_PIV_ALG_P256 ? 32 : alg == VK_PIV_ALG_P384 ? 48 : 256;
    if (is_ecdh) {
        if (slot != VK_PIV_SLOT_9D || alg == VK_PIV_ALG_RSA2048 || in_len != 2 * field + 1 || in[0] != 0x04) {
            return SW_BAD_DATA;
        }
    } else if (in_len != field) {
        return SW_BAD_DATA;
    }

    uint32_t session = s_ops->pin_session();
    if (session == 0 || (slot == VK_PIV_SLOT_9C && session == s_9c_used)) {
        return SW_SECURITY;
    }

    uint8_t out[256];
    size_t out_len = 0;
    r = is_ecdh ? s_ops->ecdh(slot, in, in_len, out, sizeof(out), &out_len)
                : s_ops->sign(slot, in, in_len, out, sizeof(out), &out_len);
    uint16_t sw = res_to_sw(r, 0);
    if (r == VK_PIV_OK) {
        if (slot == VK_PIV_SLOT_9C) {
            s_9c_used = session;
        }
        vk_tlv_t w;
        vk_tlv_init(&w, rsp, cap);
        vk_tlv_header(&w, 0x7C, 1 + vk_tlv_len_size(out_len) + out_len);
        vk_tlv_put(&w, 0x82, out, out_len);
        *rsp_len = w.ok ? w.len : 0;
        sw = w.ok ? SW_OK : SW_FAIL;
    }
    volatile uint8_t *wipe = out;   /* May hold a decrypted block or a shared secret */
    for (size_t i = 0; i < sizeof(out); i++) {
        wipe[i] = 0;
    }
    return sw;
}

uint16_t vk_piv_handle(const vk_apdu_t *cmd, uint8_t *rsp, size_t cap, size_t *rsp_len)
{
    *rsp_len = 0;
    if (!s_ops) {
        return SW_FAIL;
    }
    if (cmd->ins == 0xA4) {
        return cmd_select(cmd, rsp, cap, rsp_len);
    }
    if (!s_selected) {
        return SW_CONDITIONS;
    }
    switch (cmd->ins) {
    case 0xCB: return cmd_get_data(cmd, rsp, cap, rsp_len);
    case 0x20: return cmd_verify(cmd);
    case 0x24:
    case 0x2C: return cmd_change(cmd);
    case 0x87: return cmd_authenticate(cmd, rsp, cap, rsp_len);
    case 0xDB:
    case 0x47: return SW_SECURITY;      /* Administration is in the app only */
    default:   return SW_BAD_INS;
    }
}
