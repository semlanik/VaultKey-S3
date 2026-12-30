#include "piv_fake_ops.h"

piv_fake_t fake;
uint8_t fake_rsp[VK_APDU_RSP_MAX];
size_t fake_rsp_len;
int test_failures;

static vk_piv_res_t check(const uint8_t *given, const uint8_t *want, uint8_t *left, uint8_t *retries)
{
    if (fake.pin_res != VK_PIV_OK) { *retries = *left; return fake.pin_res; }
    if (*left == 0) { *retries = 0; return VK_PIV_BLOCKED; }
    if (memcmp(given, want, 8) != 0) { *retries = --*left; fake.session = 0; return VK_PIV_BAD_SECRET; }
    return VK_PIV_OK;
}
static vk_piv_res_t f_verify(const uint8_t p[8], uint8_t *r)
{
    fake.verify_calls++;
    if (!fake.configured) return VK_PIV_NOT_READY;
    vk_piv_res_t s = check(p, fake.pin, &fake.pin_retries, r);
    if (s == VK_PIV_OK) { fake.session = ++fake.next_session; *r = fake.pin_retries = 5; }
    return s;
}
static vk_piv_res_t f_change_pin(const uint8_t o[8], const uint8_t n[8], uint8_t *r)
{
    fake.change_pin_calls++;
    vk_piv_res_t s = check(o, fake.pin, &fake.pin_retries, r);
    if (s == VK_PIV_OK) { memcpy(fake.pin, n, 8); fake.session = ++fake.next_session; *r = fake.pin_retries = 5; }
    return s;
}
static vk_piv_res_t f_change_puk(const uint8_t o[8], const uint8_t n[8], uint8_t *r)
{
    fake.change_puk_calls++;
    uint32_t keep = fake.session;
    vk_piv_res_t s = check(o, fake.puk, &fake.puk_retries, r);
    fake.session = keep;
    if (s == VK_PIV_OK) { memcpy(fake.puk, n, 8); *r = fake.puk_retries = 3; }
    return s;
}
static vk_piv_res_t f_unblock(const uint8_t p[8], const uint8_t n[8], uint8_t *r)
{
    fake.unblock_calls++;
    vk_piv_res_t s = check(p, fake.puk, &fake.puk_retries, r);
    if (s == VK_PIV_OK) { memcpy(fake.pin, n, 8); *r = fake.puk_retries = 3; fake.pin_retries = 5; }
    return s;
}
static uint8_t f_pin_retries(void) { return fake.pin_retries; }
static uint8_t f_puk_retries(void) { return fake.puk_retries; }
static bool f_configured(void) { return fake.configured; }
static uint32_t f_session(void) { return fake.session; }
static void f_logout(void) { fake.logout_calls++; fake.session = 0; }
static vk_piv_res_t f_alg(uint8_t slot, uint8_t *alg)
{
    *alg = slot == 0x9A ? fake.alg_9a : slot == 0x9C ? fake.alg_9c : slot == 0x9D ? fake.alg_9d : 0;
    return *alg ? VK_PIV_OK : VK_PIV_NOT_FOUND;
}
static vk_piv_res_t run(uint8_t slot, const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *out_len, vk_piv_res_t res)
{
    fake.last_slot = slot;
    fake.last_in_len = n;
    memcpy(fake.last_in, in, n < sizeof(fake.last_in) ? n : sizeof(fake.last_in));
    *out_len = 0;
    if (!fake.session) return VK_PIV_NOT_READY;
    if (res != VK_PIV_OK) return res;
    if (cap < fake.out_len) return VK_PIV_FAIL;
    memcpy(out, fake.out, fake.out_len);
    *out_len = fake.out_len;
    return VK_PIV_OK;
}
static vk_piv_res_t f_sign(uint8_t slot, const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *out_len)
{
    fake.sign_calls++;
    return run(slot, in, n, out, cap, out_len, fake.sign_res);
}
static vk_piv_res_t f_ecdh(uint8_t slot, const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *out_len)
{
    fake.ecdh_calls++;
    return run(slot, in, n, out, cap, out_len, fake.ecdh_res);
}
static vk_piv_res_t f_cert(uint8_t slot, uint8_t *out, size_t cap, size_t *len)
{
    *len = slot == 0x9A ? fake.cert_len_9a : slot == 0x9C ? fake.cert_len_9c : slot == 0x9D ? fake.cert_len_9d : 0;
    if (!*len) return VK_PIV_NOT_FOUND;
    if (cap < *len) return VK_PIV_FAIL;
    memcpy(out, fake.cert, *len);
    return VK_PIV_OK;
}
static vk_piv_res_t f_guid(uint8_t g[16])
{
    if (!fake.configured) return VK_PIV_NOT_READY;
    memcpy(g, fake.guid, 16);
    return VK_PIV_OK;
}
const vk_piv_ops_t piv_fake_ops = {
    .verify_pin = f_verify, .change_pin = f_change_pin, .change_puk = f_change_puk, .unblock_pin = f_unblock,
    .pin_retries = f_pin_retries, .puk_retries = f_puk_retries, .configured = f_configured, .pin_session = f_session,
    .logout = f_logout, .slot_alg = f_alg, .sign = f_sign, .ecdh = f_ecdh, .read_cert = f_cert, .guid = f_guid,
};

void piv_fake_reset(void)
{
    memset(&fake, 0, sizeof(fake));
    fake.configured = true;
    memcpy(fake.pin, "123456\xFF\xFF", 8);
    memcpy(fake.puk, "12345678", 8);
    fake.pin_retries = 5;
    fake.puk_retries = 3;
    fake.alg_9a = fake.alg_9c = fake.alg_9d = VK_PIV_ALG_P256;
    for (int i = 0; i < 16; i++) fake.guid[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof(fake.cert); i++) fake.cert[i] = (uint8_t)(i * 7);
    for (size_t i = 0; i < sizeof(fake.out); i++) fake.out[i] = (uint8_t)(0xA0 + i);
    fake.out_len = 70;
    vk_piv_init(&piv_fake_ops);
    vk_piv_card_reset();
    fake.logout_calls = 0;
}
uint16_t piv_send(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc)
{
    vk_apdu_t a = { .cla = 0, .ins = ins, .p1 = p1, .p2 = p2, .data = lc ? data : NULL, .lc = lc, .le = 256 };
    fake_rsp_len = 0;
    return vk_piv_handle(&a, fake_rsp, sizeof(fake_rsp), &fake_rsp_len);
}
uint16_t piv_select(void) { return piv_send(0xA4, 0x04, 0x00, VK_PIV_AID, VK_PIV_AID_LEN); }
