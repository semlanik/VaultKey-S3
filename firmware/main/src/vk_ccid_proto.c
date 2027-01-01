#include "vk_ccid_proto.h"

#include <string.h>

/* PC_to_RDR (bulk OUT) */
#define PC_SET_PARAMETERS       0x61
#define PC_ICC_POWER_ON         0x62
#define PC_ICC_POWER_OFF        0x63
#define PC_GET_SLOT_STATUS      0x65
#define PC_SECURE               0x69
#define PC_ESCAPE               0x6B
#define PC_GET_PARAMETERS       0x6C
#define PC_RESET_PARAMETERS     0x6D
#define PC_XFR_BLOCK            0x6F
#define PC_ABORT                0x72
#define PC_SET_DATA_RATE        0x73

/* RDR_to_PC (bulk IN) */
#define RDR_DATA_BLOCK          0x80
#define RDR_SLOT_STATUS         0x81
#define RDR_PARAMETERS          0x82
#define RDR_ESCAPE              0x83
#define RDR_DATA_RATE           0x84

#define ICC_ACTIVE              0x00
#define ICC_INACTIVE            0x01
#define ICC_ABSENT              0x02
#define CMD_FAILED              0x40

/* bError: small values are the offset of the offending header field */
#define ERR_CMD_NOT_SUPPORTED   0x00
#define ERR_BAD_LENGTH          0x01
#define ERR_BAD_SLOT            0x05
#define ERR_BAD_PROTOCOL        0x07
#define ERR_BAD_LEVEL           0x08
#define ERR_ICC_MUTE            0xFE

/* T=1 card. Historical bytes: capabilities (extended Lc/Le) + issuer data "VaultKey". */
static const uint8_t s_atr[] = {
    0x3B, 0x8E, 0x01,
    0x80, 0x73, 0xC0, 0x01, 0x40,
    0x58, 'V', 'a', 'u', 'l', 't', 'K', 'e', 'y',
    0xA8 /* TCK: XOR of everything after 0x3B */
};

/* abProtocolDataStructure for T=1: Fi/Di, TCCKS, guard time, BWI/CWI, clock stop, IFSC, NAD */
static const uint8_t s_t1_params[] = { 0x11, 0x10, 0x00, 0x45, 0x00, 0xFE, 0x00 };

static uint32_t get_le32(const uint8_t *b)
{
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static void card_power(vk_ccid_proto_t *p, bool on)
{
    p->powered = on;
    if (p->reset_cb) {
        p->reset_cb();
    }
}

static size_t finish(vk_ccid_proto_t *p, uint8_t type, size_t data_len,
                     uint8_t cmd_status, uint8_t error, uint8_t specific)
{
    uint8_t slot = p->rx[5];
    uint8_t icc = (slot != 0 || !p->present) ? ICC_ABSENT : (p->powered ? ICC_ACTIVE : ICC_INACTIVE);
    p->tx[0] = type;
    p->tx[1] = (uint8_t)(data_len & 0xFFu);
    p->tx[2] = (uint8_t)((data_len >> 8) & 0xFFu);
    p->tx[3] = 0;
    p->tx[4] = 0;
    p->tx[5] = slot;
    p->tx[6] = p->rx[6];
    p->tx[7] = (uint8_t)(cmd_status | icc);
    p->tx[8] = error;
    p->tx[9] = specific;
    return VK_CCID_HDR_LEN + data_len;
}

static uint8_t reply_type_for(uint8_t cmd)
{
    switch (cmd) {
    case PC_ICC_POWER_ON:
    case PC_XFR_BLOCK:
    case PC_SECURE:
        return RDR_DATA_BLOCK;
    case PC_GET_PARAMETERS:
    case PC_RESET_PARAMETERS:
    case PC_SET_PARAMETERS:
        return RDR_PARAMETERS;
    case PC_ESCAPE:
        return RDR_ESCAPE;
    case PC_SET_DATA_RATE:
        return RDR_DATA_RATE;
    default:
        return RDR_SLOT_STATUS;
    }
}

void vk_ccid_proto_init(vk_ccid_proto_t *p, vk_ccid_apdu_cb_t apdu_cb, vk_ccid_card_reset_cb_t reset_cb)
{
    memset(p, 0, sizeof(*p));
    p->apdu_cb = apdu_cb;
    p->reset_cb = reset_cb;
    p->present = true;
}

void vk_ccid_proto_bus_reset(vk_ccid_proto_t *p)
{
    p->rx_len = 0;
    p->rx_total = 0;
    card_power(p, false);
}

void vk_ccid_proto_set_present(vk_ccid_proto_t *p, bool present)
{
    if (!present && p->powered) {
        card_power(p, false);
    }
    p->present = present;
}

size_t vk_ccid_proto_fail_absent(vk_ccid_proto_t *p)
{
    memset(p->tx + 1, 0, 4);        /* dwLength */
    bool needs_card = p->tx[0] == RDR_DATA_BLOCK;   /* Asking for the slot status works without a card */
    p->tx[7] = needs_card ? CMD_FAILED | ICC_ABSENT : ICC_ABSENT;
    p->tx[8] = needs_card ? ERR_ICC_MUTE : 0;
    p->tx[9] = 0;
    memset(p->tx + VK_CCID_HDR_LEN, 0, sizeof(p->tx) - VK_CCID_HDR_LEN);
    return VK_CCID_HDR_LEN;
}

bool vk_ccid_proto_feed(vk_ccid_proto_t *p, const uint8_t *pkt, size_t len)
{
    size_t room = VK_CCID_MAX_MSG - p->rx_len;
    size_t take = (len < room) ? len : room;
    if (take > 0) {
        memcpy(p->rx + p->rx_len, pkt, take);
        p->rx_len += take;
    }
    /* Saturate: a host streaming garbage must not wrap the counter */
    p->rx_total = (len > SIZE_MAX - p->rx_total) ? SIZE_MAX : p->rx_total + len;

    /* A short packet always ends a message, which also resynchronises after a bad length */
    if (len < VK_CCID_PKT_SIZE) {
        if (p->rx_len < VK_CCID_HDR_LEN) {
            p->rx_len = 0; /* Stray ZLP or runt: no header to answer */
            p->rx_total = 0;
            return false;
        }
        return true;
    }
    uint32_t data_len = get_le32(p->rx + 1);
    return data_len <= VK_CCID_MAX_APDU && p->rx_total >= VK_CCID_HDR_LEN + data_len;
}

size_t vk_ccid_proto_process(vk_ccid_proto_t *p)
{
    if (p->rx_len < VK_CCID_HDR_LEN) {
        return 0;
    }
    const uint8_t cmd = p->rx[0];
    const uint8_t type = reply_type_for(cmd);
    const uint32_t data_len = get_le32(p->rx + 1);
    const size_t total = p->rx_total;
    uint8_t *out = p->tx + VK_CCID_HDR_LEN;

    p->rx_len = 0;
    p->rx_total = 0;

    if (data_len > VK_CCID_MAX_APDU || total != VK_CCID_HDR_LEN + data_len) {
        return finish(p, type, 0, CMD_FAILED, ERR_BAD_LENGTH, 0);
    }
    if (p->rx[5] != 0) {
        return finish(p, type, 0, CMD_FAILED, ERR_BAD_SLOT, 0);
    }

    if (!p->present && (cmd == PC_ICC_POWER_ON || cmd == PC_XFR_BLOCK)) {
        return finish(p, type, 0, CMD_FAILED, ERR_ICC_MUTE, 0);
    }

    switch (cmd) {
    case PC_ICC_POWER_ON:
        card_power(p, true);
        memcpy(out, s_atr, sizeof(s_atr));
        return finish(p, type, sizeof(s_atr), 0, 0, 0);

    case PC_ICC_POWER_OFF:
        card_power(p, false);
        return finish(p, type, 0, 0, 0, 0);

    case PC_GET_SLOT_STATUS:
    case PC_ABORT: /* One command at a time: nothing is left to abort once this is read */
        return finish(p, type, 0, 0, 0, 0);

    case PC_XFR_BLOCK: {
        if (!p->powered) {
            return finish(p, type, 0, CMD_FAILED, ERR_ICC_MUTE, 0);
        }
        /* Any APDU we accept fits in one message, so CCID-level chaining is refused */
        if (p->rx[8] != 0 || p->rx[9] != 0) {
            return finish(p, type, 0, CMD_FAILED, ERR_BAD_LEVEL, 0);
        }
        if (data_len == 0) {
            return finish(p, type, 0, CMD_FAILED, ERR_BAD_LENGTH, 0);
        }
        size_t n = p->apdu_cb(p->rx + VK_CCID_HDR_LEN, data_len, out, VK_CCID_MAX_APDU);
        if (n < 2 || n > VK_CCID_MAX_APDU) {
            out[0] = 0x6F; /* No precise diagnosis */
            out[1] = 0x00;
            n = 2;
        }
        return finish(p, type, n, 0, 0, 0);
    }

    case PC_SET_PARAMETERS:
        if (p->rx[7] != 1) {
            return finish(p, type, 0, CMD_FAILED, ERR_BAD_PROTOCOL, 0);
        }
        /* Timing is meaningless for a virtual card: report the fixed values */
        /* fall through */
    case PC_GET_PARAMETERS:
    case PC_RESET_PARAMETERS:
        memcpy(out, s_t1_params, sizeof(s_t1_params));
        return finish(p, type, sizeof(s_t1_params), 0, 0, 1 /* T=1 */);

    default:
        return finish(p, type, 0, CMD_FAILED, ERR_CMD_NOT_SUPPORTED, 0);
    }
}

size_t vk_ccid_proto_build_wtx(uint8_t out[VK_CCID_HDR_LEN], uint8_t slot, uint8_t seq)
{
    out[0] = RDR_DATA_BLOCK;
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    out[4] = 0;
    out[5] = slot;
    out[6] = seq;
    out[7] = 0x80;
    out[8] = 0x01;
    out[9] = 0;
    return VK_CCID_HDR_LEN;
}

static vk_ccid_in_action_t send_pending_reply(vk_ccid_in_t *st)
{
    if (st->reply_pending) {
        st->reply_pending = false;
        st->reply_in_flight = true;
        return CCID_IN_SEND_REPLY;
    }
    return CCID_IN_NONE;
}

vk_ccid_in_action_t vk_ccid_in_next(vk_ccid_in_t *st, vk_ccid_in_event_t ev)
{
    switch (ev) {
    case CCID_IN_EV_TICK:
        if (st->processing && !st->wtx_in_flight && !st->reply_pending && !st->reply_in_flight) {
            st->wtx_in_flight = true;
            return CCID_IN_SEND_WTX;
        }
        return CCID_IN_NONE;

    case CCID_IN_EV_REPLY:
        if (!st->processing) {
            return CCID_IN_NONE;
        }
        st->processing = false;
        if (st->wtx_in_flight) {
            st->reply_pending = true;
            return CCID_IN_NONE;
        }
        st->reply_in_flight = true;
        return CCID_IN_SEND_REPLY;

    case CCID_IN_EV_COMPLETE:
        if (st->wtx_in_flight) {
            st->wtx_in_flight = false;
            return send_pending_reply(st);
        }
        if (st->reply_in_flight) {
            if (st->zlp_pending) {
                st->zlp_pending = false;
                return CCID_IN_SEND_ZLP;
            }
            st->reply_in_flight = false;
            return CCID_IN_DONE;
        }
        return CCID_IN_NONE;

    case CCID_IN_EV_WTX_FAILED:
        st->wtx_in_flight = false;
        return send_pending_reply(st);

    case CCID_IN_EV_RESET:
        st->processing = false;
        st->wtx_in_flight = false;
        st->reply_pending = false;
        st->reply_in_flight = false;
        st->zlp_pending = false;
        return CCID_IN_NONE;
    }
    return CCID_IN_NONE;
}
