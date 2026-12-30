#pragma once
/* Scripted vk_piv_ops_t for the applet tests. No cryptography: results come from fake. */
#include <stdio.h>
#include <string.h>
#include "vk_piv.h"
#include "vk_piv_int.h"

typedef struct {
    bool configured;            /* Default true */
    uint8_t pin[8], puk[8];     /* "123456" FF FF and "12345678" */
    uint8_t pin_retries, puk_retries;   /* 5 and 3 */
    uint32_t session;           /* 0 = PIN not verified */
    uint32_t next_session;
    uint8_t alg_9a, alg_9c, alg_9d;     /* 0 = empty; default P-256 in all three */
    uint8_t guid[16];           /* 00 01 02 .. 0F */
    uint8_t cert[VK_PIV_CERT_MAX];
    size_t cert_len_9a, cert_len_9c, cert_len_9d;   /* 0 = none */
    uint8_t out[256];           /* Copied to the caller by sign and ecdh */
    size_t out_len;             /* Default 70 */
    vk_piv_res_t pin_res;       /* Not OK: every PIN and PUK operation returns it and changes nothing */
    vk_piv_res_t sign_res, ecdh_res;    /* Default OK. The fake itself returns NOT_READY without a session */
    /* Observed */
    int verify_calls, change_pin_calls, change_puk_calls, unblock_calls, sign_calls, ecdh_calls, logout_calls;
    uint8_t last_slot;
    uint8_t last_in[256];
    size_t last_in_len;
} piv_fake_t;

extern piv_fake_t fake;
extern const vk_piv_ops_t piv_fake_ops;

/* Defaults above, then vk_piv_init() and vk_piv_card_reset(). */
void piv_fake_reset(void);

/* Sends one command to vk_piv_handle(). Response data in fake_rsp / fake_rsp_len; returns SW. */
extern uint8_t fake_rsp[VK_APDU_RSP_MAX];
extern size_t fake_rsp_len;
uint16_t piv_send(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc);
uint16_t piv_select(void);      /* SELECT with the full AID */

extern int test_failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d %s\n", __func__, __LINE__, #c); test_failures++; } } while (0)
