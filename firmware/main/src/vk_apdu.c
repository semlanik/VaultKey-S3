#include "vk_apdu.h"

#include <string.h>

static size_t apdu_status(uint8_t *out, uint16_t sw)
{
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)sw;
    return 2;
}

static void wipe_buffer(uint8_t *buffer, size_t len)
{
    volatile uint8_t *p = buffer;

    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static void clear_chain(vk_apdu_layer_t *l)
{
    wipe_buffer(l->chain, sizeof l->chain);
    l->chaining = false;
    l->chain_len = 0;
}

static void clear_response(vk_apdu_layer_t *l)
{
    wipe_buffer(l->rsp, sizeof l->rsp);
    l->rsp_len = 0;
    l->rsp_off = 0;
    l->rsp_sw = 0;
}

bool vk_apdu_parse(const uint8_t *raw, size_t len, vk_apdu_t *out)
{
    vk_apdu_t parsed = {0};
    size_t n;

    if (len < 4) {
        return false;
    }

    parsed.cla = raw[0];
    parsed.ins = raw[1];
    parsed.p1 = raw[2];
    parsed.p2 = raw[3];
    n = len - 4;

    if (n == 0) {
        *out = parsed;
        return true;
    }

    if (n == 1) {
        parsed.le = raw[4] == 0 ? 256u : raw[4];
        *out = parsed;
        return true;
    }

    if (raw[4] != 0) {
        parsed.lc = raw[4];
        if (n != parsed.lc + 1 && n != parsed.lc + 2) {
            return false;
        }
        parsed.data = raw + 5;
        if (n == parsed.lc + 2) {
            parsed.le = raw[5 + parsed.lc];
            if (parsed.le == 0) {
                parsed.le = 256;
            }
        }
        *out = parsed;
        return true;
    }

    parsed.extended = true;
    if (n == 3) {
        parsed.le = ((size_t)raw[5] << 8) | raw[6];
        if (parsed.le == 0) {
            parsed.le = 65536u;
        }
        *out = parsed;
        return true;
    }

    if (n < 4) {
        return false;
    }

    parsed.lc = ((size_t)raw[5] << 8) | raw[6];
    if (parsed.lc == 0 || (n != parsed.lc + 3 && n != parsed.lc + 5)) {
        return false;
    }
    parsed.data = raw + 7;
    if (n == parsed.lc + 5) {
        parsed.le = ((size_t)raw[7 + parsed.lc] << 8) | raw[8 + parsed.lc];
        if (parsed.le == 0) {
            parsed.le = 65536u;
        }
    }
    *out = parsed;
    return true;
}

void vk_apdu_layer_init(vk_apdu_layer_t *l, vk_apdu_handler_t h)
{
    l->handler = h;
    vk_apdu_layer_reset(l);
}

void vk_apdu_layer_reset(vk_apdu_layer_t *l)
{
    clear_chain(l);
    clear_response(l);
}

static size_t send_response_part(vk_apdu_layer_t *l, const vk_apdu_t *cmd,
                                 uint8_t *out, size_t cap)
{
    size_t available = cap - 2;
    size_t limit;
    size_t remaining;
    uint16_t sw;

    if (cmd->le != 0) {
        limit = cmd->le;
    } else if (cmd->extended) {
        limit = available;
    } else {
        limit = 256u;
    }
    if (limit > available) {
        limit = available;
    }

    remaining = l->rsp_len - l->rsp_off;
    if (limit > remaining) {
        limit = remaining;
    }
    if (limit != 0) {
        memcpy(out, l->rsp + l->rsp_off, limit);
        l->rsp_off += limit;
        out += limit;
    }

    remaining = l->rsp_len - l->rsp_off;
    if (remaining != 0) {
        sw = 0x6100u;
        if (remaining < 256u) {
            sw |= (uint16_t)remaining;
        }
        out[0] = (uint8_t)(sw >> 8);
        out[1] = (uint8_t)sw;
        return limit + 2;
    }

    sw = l->rsp_sw;
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)sw;
    clear_response(l);
    return limit + 2;
}

size_t vk_apdu_layer_process(vk_apdu_layer_t *l, const uint8_t *raw, size_t len,
                             uint8_t *out, size_t cap)
{
    vk_apdu_t cmd;
    uint16_t sw;

    if (!vk_apdu_parse(raw, len, &cmd)) {
        vk_apdu_layer_reset(l);
        return apdu_status(out, 0x6700);
    }
    if (cmd.cla != 0x00 && cmd.cla != 0x10) {
        vk_apdu_layer_reset(l);
        return apdu_status(out, 0x6E00);
    }

    if (cmd.cla == 0x00 && cmd.ins == 0xC0 && !l->chaining) {
        if (l->rsp_off == l->rsp_len) {
            return apdu_status(out, 0x6985);
        }
        return send_response_part(l, &cmd, out, cap);
    }

    clear_response(l);

    if (l->chaining &&
        (cmd.ins != l->chain_ins || cmd.p1 != l->chain_p1 || cmd.p2 != l->chain_p2)) {
        clear_chain(l);
        return apdu_status(out, 0x6883);
    }

    if (cmd.cla == 0x10) {
        if (!l->chaining) {
            l->chaining = true;
            l->chain_ins = cmd.ins;
            l->chain_p1 = cmd.p1;
            l->chain_p2 = cmd.p2;
        }
        if (cmd.lc > VK_APDU_CHAIN_MAX - l->chain_len) {
            clear_chain(l);
            return apdu_status(out, 0x6700);
        }
        if (cmd.lc != 0) {
            memcpy(l->chain + l->chain_len, cmd.data, cmd.lc);
            l->chain_len += cmd.lc;
        }
        return apdu_status(out, 0x9000);
    }

    if (l->chaining) {
        if (cmd.lc > VK_APDU_CHAIN_MAX - l->chain_len) {
            clear_chain(l);
            return apdu_status(out, 0x6700);
        }
        if (cmd.lc != 0) {
            memcpy(l->chain + l->chain_len, cmd.data, cmd.lc);
            l->chain_len += cmd.lc;
        }
        cmd.data = l->chain_len == 0 ? NULL : l->chain;
        cmd.lc = l->chain_len;
    }

    sw = l->handler(&cmd, l->rsp, VK_APDU_RSP_MAX, &l->rsp_len);
    l->rsp_off = 0;
    l->rsp_sw = sw;
    clear_chain(l);
    return send_response_part(l, &cmd, out, cap);
}
