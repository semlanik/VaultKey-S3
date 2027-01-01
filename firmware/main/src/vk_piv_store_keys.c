/* PIV store: key records, certificates and private key operations */
#include "vk_piv_store_int.h"

#include "vk_cmd_handler.h"
#include "vk_piv_util.h"
#include "vk_ux.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define st vk_piv_st

#define RECORD_MAGIC        "VKPK"
#define RECORD_VERSION      1u
#define TOUCH_WAIT_MS       15000u

static const uint8_t SLOTS[VK_PIV_SLOT_COUNT] = { VK_PIV_SLOT_9A, VK_PIV_SLOT_9C, VK_PIV_SLOT_9D };

typedef struct __attribute__((packed)) {
    vk_piv_record_t h;
    uint8_t body[VK_PIV_PUB_MAX + VK_PIV_PRIV_MAX];
} record_file_t;

int vk_piv_slot_index(uint8_t slot)
{
    for (int i = 0; i < (int)VK_PIV_SLOT_COUNT; i++) {
        if (SLOTS[i] == slot) {
            return i;
        }
    }
    return -1;
}

size_t vk_piv_pub_len(uint8_t alg)
{
    return alg == VK_PIV_ALG_P256 ? 65 : alg == VK_PIV_ALG_P384 ? 97 : alg == VK_PIV_ALG_RSA2048 ? 256 : 0;
}

size_t vk_piv_priv_len(uint8_t alg)
{
    return alg == VK_PIV_ALG_P256 ? 32 : alg == VK_PIV_ALG_P384 ? 48 : alg == VK_PIV_ALG_RSA2048 ? 256 : 0;
}

/* ---- Records ---- */

/* AAD: the record header up to the nonce, then the public key */
static size_t record_aad(const vk_piv_record_t *h, const uint8_t *pub, uint8_t out[offsetof(vk_piv_record_t, nonce) + VK_PIV_PUB_MAX])
{
    size_t n = offsetof(vk_piv_record_t, nonce);
    memcpy(out, h, n);
    memcpy(out + n, pub, h->pub_len);
    return n + h->pub_len;
}

static bool read_record_locked(uint8_t slot, record_file_t *f)
{
    char path[VK_PIV_PATH_MAX];
    vk_piv_slot_path(path, VK_PIV_KEY_PATH_FMT, slot);
    int n = vk_piv_read_file(path, f, sizeof(*f));
    return n >= (int)sizeof(f->h) && memcmp(f->h.magic, RECORD_MAGIC, sizeof(f->h.magic)) == 0 && f->h.version == RECORD_VERSION &&
           f->h.slot == slot && f->h.touch <= 1 && vk_piv_pub_len(f->h.alg) != 0 && f->h.pub_len == vk_piv_pub_len(f->h.alg) &&
           f->h.priv_len == vk_piv_priv_len(f->h.alg) && (size_t)n == sizeof(f->h) + f->h.pub_len + f->h.priv_len;
}

static bool load_private_locked(const uint8_t key[VK_PIV_KEY_LEN], int i, uint8_t priv[VK_PIV_PRIV_MAX])
{
    record_file_t f;
    uint8_t aad[offsetof(vk_piv_record_t, nonce) + VK_PIV_PUB_MAX];
    if (!read_record_locked(SLOTS[i], &f) || f.h.alg != st.slots[i].info.alg || (f.h.touch != 0) != st.slots[i].info.touch) {
        return false;
    }
    size_t aad_len = record_aad(&f.h, f.body, aad);
    return vk_crypto_gcm_decrypt(key, f.h.nonce, aad, aad_len, f.body + f.h.pub_len, f.h.priv_len, f.h.tag, priv) == ESP_OK;
}

bool vk_piv_save_key_locked(const uint8_t key[VK_PIV_KEY_LEN], uint8_t slot, uint8_t alg, bool touch,
                            const uint8_t *priv, const uint8_t *pub)
{
    int i = vk_piv_slot_index(slot);
    vk_piv_record_t h = { .version = RECORD_VERSION, .slot = slot, .alg = alg, .touch = touch,
                          .pub_len = (uint16_t)vk_piv_pub_len(alg), .priv_len = (uint16_t)vk_piv_priv_len(alg) };
    uint8_t aad[offsetof(vk_piv_record_t, nonce) + VK_PIV_PUB_MAX], cipher[VK_PIV_PRIV_MAX];
    char path[VK_PIV_PATH_MAX];
    memcpy(h.magic, RECORD_MAGIC, sizeof(h.magic));
    vk_crypto_random(h.nonce, sizeof(h.nonce));
    size_t aad_len = record_aad(&h, pub, aad);
    if (vk_crypto_gcm_encrypt(key, h.nonce, aad, aad_len, priv, h.priv_len, cipher, h.tag) != ESP_OK) {
        return false;
    }
    vk_piv_slot_path(path, VK_PIV_KEY_PATH_FMT, slot);
    if (!vk_piv_write_file(path, &h, sizeof(h), pub, h.pub_len, cipher, h.priv_len)) {
        return false;
    }
    vk_piv_slot_path(path, VK_PIV_CERT_PATH_FMT, slot);
    unlink(path);

    vk_piv_slot_state_t *s = &st.slots[i];
    s->info = (vk_piv_slot_info_t){ .present = true, .touch = touch, .alg = alg };
    memcpy(s->pub, pub, h.pub_len);
    s->pub_len = h.pub_len;
    s->generation++;
    return true;
}

void vk_piv_load_slots_locked(void)
{
    for (int i = 0; i < (int)VK_PIV_SLOT_COUNT; i++) {
        vk_piv_slot_state_t *s = &st.slots[i];
        record_file_t f;
        char path[VK_PIV_PATH_MAX];
        s->info = (vk_piv_slot_info_t){ 0 };
        s->pub_len = 0;
        s->generation++;
        if (!st.configured) {
            continue;
        }
        if (read_record_locked(SLOTS[i], &f)) {
            s->info.present = true;
            s->info.alg = f.h.alg;
            s->info.touch = f.h.touch != 0;
            s->pub_len = f.h.pub_len;
            memcpy(s->pub, f.body, f.h.pub_len);
        }
        struct stat sb;
        vk_piv_slot_path(path, VK_PIV_CERT_PATH_FMT, SLOTS[i]);
        if (stat(path, &sb) == 0 && sb.st_size > 0 && sb.st_size <= (long)VK_PIV_CERT_MAX) {
            static uint8_t der[VK_PIV_CERT_MAX];
            int n = vk_piv_read_file(path, der, sizeof(der));
            memset(s->cert_hash, 0, sizeof(s->cert_hash));      /* An unreadable certificate still has a fixed hash */
            if (n > 0) {
                (void)vk_crypto_sha256(der, (size_t)n, s->cert_hash);
            }
            s->info.has_cert = true;
            s->info.cert_len = (uint16_t)sb.st_size;
        }
    }
}

static void erase_key_locked(int i)
{
    char path[VK_PIV_PATH_MAX];
    vk_piv_slot_path(path, VK_PIV_KEY_PATH_FMT, SLOTS[i]);
    unlink(path);
    st.slots[i].info.present = false;
    st.slots[i].info.touch = false;
    st.slots[i].info.alg = 0;
    st.slots[i].pub_len = 0;
    st.slots[i].generation++;
}

static void erase_cert_locked(int i)
{
    char path[VK_PIV_PATH_MAX];
    vk_piv_slot_path(path, VK_PIV_CERT_PATH_FMT, SLOTS[i]);
    unlink(path);
    st.slots[i].info.has_cert = false;
    st.slots[i].info.cert_len = 0;
}

void vk_piv_erase_slots_locked(void)
{
    for (int i = 0; i < (int)VK_PIV_SLOT_COUNT; i++) {
        erase_key_locked(i);
        erase_cert_locked(i);
    }
}

/* ---- Private key operations ---- */

typedef enum { OP_SIGN, OP_ECDH } op_t;

static vk_piv_res_t compute(op_t op, uint8_t alg, const uint8_t *priv, const uint8_t *in, uint8_t *out, size_t cap, size_t *out_len)
{
    esp_err_t err;
    size_t n = 0;
    if (alg == VK_PIV_ALG_RSA2048) {
        n = 256;
        err = vk_crypto_rsa2048_private(priv, in, out);
        if (err == ESP_ERR_INVALID_ARG) {
            return VK_PIV_BAD_ARG;                      /* Input not below the modulus */
        }
    } else if (op == OP_ECDH) {
        n = alg == VK_PIV_ALG_P256 ? 32 : 48;
        err = alg == VK_PIV_ALG_P256 ? vk_crypto_p256_ecdh(priv, in, out) : vk_crypto_p384_ecdh(priv, in, out);
        if (err != ESP_OK) {
            return VK_PIV_BAD_ARG;                      /* Point not on the curve */
        }
    } else {
        err = alg == VK_PIV_ALG_P256 ? vk_crypto_p256_sign_hash_der(priv, in, out, cap, &n)
                                     : vk_crypto_p384_sign_hash_der(priv, in, out, cap, &n);
    }
    if (err != ESP_OK) {
        return VK_PIV_FAIL;
    }
    *out_len = n;
    return VK_PIV_OK;
}

static size_t input_len(op_t op, uint8_t alg)
{
    if (op == OP_ECDH) {
        return alg == VK_PIV_ALG_RSA2048 ? 0 : vk_piv_pub_len(alg);
    }
    return alg == VK_PIV_ALG_P256 ? 32 : alg == VK_PIV_ALG_P384 ? 48 : 256;
}

static size_t output_max(op_t op, uint8_t alg)
{
    if (alg == VK_PIV_ALG_RSA2048) {
        return 256;
    }
    if (op == OP_ECDH) {
        return alg == VK_PIV_ALG_P256 ? 32 : 48;
    }
    return alg == VK_PIV_ALG_P256 ? 72 : 104;
}

/* vek == NULL: card operation, needs the PIN session and, for a touch key, BOOT. Otherwise an app operation. */
static vk_piv_res_t private_op(op_t op, const uint8_t *vek, uint8_t slot, const uint8_t *in, size_t in_len,
                               uint8_t *out, size_t cap, size_t *out_len)
{
    int i = vk_piv_slot_index(slot);
    uint8_t key[VK_PIV_KEY_LEN], priv[VK_PIV_PRIV_MAX];
    *out_len = 0;
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    vk_piv_res_t r = VK_PIV_OK;
    if (vek) {
        r = vk_piv_unwrap_vek_locked(vek, key);
    } else if (st.session == 0) {
        r = VK_PIV_NOT_READY;
    }
    if (r == VK_PIV_OK && (i < 0 || !st.slots[i].info.present)) {
        r = VK_PIV_NOT_FOUND;
    }
    uint8_t alg = r == VK_PIV_OK ? st.slots[i].info.alg : 0;
    if (r == VK_PIV_OK && (in_len != input_len(op, alg) || cap < output_max(op, alg))) {
        r = VK_PIV_BAD_ARG;
    }
    if (r != VK_PIV_OK) {
        vk_piv_leave();
        vk_crypto_zeroize(key, sizeof(key));
        return r;
    }
    uint32_t epoch = st.session_epoch, generation = st.slots[i].generation;
    if (!vek) {
        vk_piv_touch_activity_locked();
        if (st.slots[i].info.touch) {
            vk_piv_leave();
            bool touched = vk_ux_wait_for_touch_cancellable(TOUCH_WAIT_MS, true, &st.touch_cancel, NULL, NULL);
            vk_cmd_notify_lock_changed();               /* Restores the status LED */
            if (!touched) {
                return VK_PIV_TOUCH_TIMEOUT;
            }
            if (!vk_piv_enter()) {
                return VK_PIV_FAIL;
            }
            if (epoch != st.session_epoch || generation != st.slots[i].generation) {
                vk_piv_leave();
                return VK_PIV_BUSY;
            }
        }
        memcpy(key, st.key, sizeof(key));
    }
    bool loaded = load_private_locked(key, i, priv);
    vk_piv_leave();
    vk_crypto_zeroize(key, sizeof(key));

    r = loaded ? compute(op, alg, priv, in, out, cap, out_len) : VK_PIV_FAIL;
    vk_crypto_zeroize(priv, sizeof(priv));

    if (r == VK_PIV_OK && !vek) {                       /* The card was reset or locked meanwhile: no result */
        bool same = false;
        if (vk_piv_enter()) {
            same = epoch == st.session_epoch;
            if (same) {
                vk_piv_touch_activity_locked();
            }
            vk_piv_leave();
        }
        if (!same) {
            r = VK_PIV_BUSY;
        }
    }
    if (r != VK_PIV_OK) {
        vk_crypto_zeroize(out, cap);
        *out_len = 0;
    }
    return r;
}

vk_piv_res_t vk_piv_store_sign(uint8_t slot, const uint8_t *in, size_t in_len, uint8_t *out, size_t cap, size_t *out_len)
{
    return private_op(OP_SIGN, NULL, slot, in, in_len, out, cap, out_len);
}

vk_piv_res_t vk_piv_store_ecdh(uint8_t slot, const uint8_t *point, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    return private_op(OP_ECDH, NULL, slot, point, len, out, cap, out_len);
}

vk_piv_res_t vk_piv_store_admin_sign(const uint8_t vek[VK_VEK_LEN], uint8_t slot, const uint8_t *digest, size_t digest_len,
                                     uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    *sig_len = 0;
    int i = vk_piv_slot_index(slot);
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    bool rsa = i >= 0 && st.slots[i].info.present && st.slots[i].info.alg == VK_PIV_ALG_RSA2048;
    vk_piv_leave();
    if (!rsa) {
        return private_op(OP_SIGN, vek, slot, digest, digest_len, sig, sig_cap, sig_len);
    }
    if (digest_len != 32) {
        return VK_PIV_BAD_ARG;
    }
    uint8_t block[256];
    vk_piv_rsa_pkcs1_sha256(digest, block);
    return private_op(OP_SIGN, vek, slot, block, sizeof(block), sig, sig_cap, sig_len);
}

/* ---- Public key and certificates ---- */

vk_piv_res_t vk_piv_store_get_pubkey(uint8_t slot, uint8_t *out, size_t cap, size_t *len)
{
    int i = vk_piv_slot_index(slot);
    *len = 0;
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    vk_piv_res_t r = VK_PIV_NOT_FOUND;
    if (i >= 0 && st.slots[i].info.present) {
        r = cap < st.slots[i].pub_len ? VK_PIV_BAD_ARG : VK_PIV_OK;
        if (r == VK_PIV_OK) {
            memcpy(out, st.slots[i].pub, st.slots[i].pub_len);
            *len = st.slots[i].pub_len;
        }
    }
    vk_piv_leave();
    return r;
}

vk_piv_res_t vk_piv_store_read_cert(uint8_t slot, uint8_t *out, size_t cap, size_t *len)
{
    int i = vk_piv_slot_index(slot);
    *len = 0;
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    vk_piv_res_t r = VK_PIV_NOT_FOUND;
    if (i >= 0 && st.slots[i].info.has_cert) {
        char path[VK_PIV_PATH_MAX];
        vk_piv_slot_path(path, VK_PIV_CERT_PATH_FMT, slot);
        int n = vk_piv_read_file(path, out, cap);
        r = n > 0 ? VK_PIV_OK : VK_PIV_FAIL;
        *len = n > 0 ? (size_t)n : 0;
    }
    vk_piv_leave();
    return r;
}

/* Common start of the changing app calls: checks the slot and that the VEK opens the store. On OK the mutex is held. */
static vk_piv_res_t enter_admin(const uint8_t vek[VK_VEK_LEN], uint8_t slot)
{
    if (vk_piv_slot_index(slot) < 0) {
        return VK_PIV_BAD_ARG;
    }
    if (!vk_piv_enter()) {
        return VK_PIV_FAIL;
    }
    uint8_t key[VK_PIV_KEY_LEN];
    vk_piv_res_t r = vk_piv_unwrap_vek_locked(vek, key);
    vk_crypto_zeroize(key, sizeof(key));
    if (r != VK_PIV_OK) {
        vk_piv_leave();
    }
    return r;
}

vk_piv_res_t vk_piv_store_put_cert(const uint8_t vek[VK_VEK_LEN], uint8_t slot, const uint8_t *der, size_t len)
{
    if (!der || len == 0 || len > VK_PIV_CERT_MAX) {
        return VK_PIV_BAD_ARG;
    }
    vk_piv_res_t r = enter_admin(vek, slot);
    if (r != VK_PIV_OK) {
        return r;
    }
    char path[VK_PIV_PATH_MAX];
    uint8_t hash[32];
    vk_piv_slot_path(path, VK_PIV_CERT_PATH_FMT, slot);
    if (!vk_piv_store_has_space()) {
        r = VK_PIV_NO_SPACE;
    } else if (vk_crypto_sha256(der, len, hash) == ESP_OK && vk_piv_write_file(path, der, len, NULL, 0, NULL, 0)) {
        vk_piv_slot_state_t *s = &st.slots[vk_piv_slot_index(slot)];
        s->info.has_cert = true;
        s->info.cert_len = (uint16_t)len;
        memcpy(s->cert_hash, hash, sizeof(hash));
        vk_piv_card_changed_locked();
    } else {
        r = VK_PIV_FAIL;
    }
    vk_piv_leave();
    if (r == VK_PIV_OK) {
        vk_piv_report_change();
    }
    return r;
}

vk_piv_res_t vk_piv_store_delete(const uint8_t vek[VK_VEK_LEN], uint8_t slot, bool key, bool cert)
{
    if (!key && !cert) {
        return VK_PIV_BAD_ARG;
    }
    vk_piv_res_t r = enter_admin(vek, slot);
    if (r != VK_PIV_OK) {
        return r;
    }
    int i = vk_piv_slot_index(slot);
    if (key) {
        erase_key_locked(i);
    }
    if (cert) {
        erase_cert_locked(i);
    }
    vk_piv_card_changed_locked();
    vk_piv_leave();
    vk_piv_report_change();
    return VK_PIV_OK;
}
