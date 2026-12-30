#include "piv_fake_ops.h"

static void expect(uint16_t actual, uint16_t sw, const uint8_t *rsp, size_t len)
{
    CHECK(actual == sw);
    if (rsp) {
        CHECK(fake_rsp_len == len);
        if (len && fake_rsp_len == len) CHECK(memcmp(fake_rsp, rsp, len) == 0);
    }
}

static void get_expect(const uint8_t *data, size_t len, uint16_t sw,
                       const uint8_t *rsp, size_t rsp_len)
{
    expect(piv_send(0xCB, 0x3F, 0xFF, data, len), sw, rsp, rsp_len);
}

static void test_select_aid(void)
{
    piv_fake_reset();
    uint8_t out[256], aid[VK_PIV_AID_LEN + 1];
    size_t n = vk_piv_build_apt(out, sizeof(out));
    CHECK(n != 0);
    memcpy(aid, VK_PIV_AID, VK_PIV_AID_LEN);
    aid[VK_PIV_AID_LEN] = 0;
    const size_t accepted[] = {11, 5, 6, 9};
    for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++)
        expect(piv_send(0xA4, 0x04, 0x00, aid, accepted[i]), 0x9000, out, n);
    expect(piv_send(0xA4, 0x04, 0x00, aid, 4), 0x6A82, NULL, 0);
    aid[VK_PIV_AID_LEN - 1] ^= 1;
    expect(piv_send(0xA4, 0x04, 0x00, aid, VK_PIV_AID_LEN), 0x6A82, NULL, 0);
    aid[VK_PIV_AID_LEN - 1] = VK_PIV_AID[VK_PIV_AID_LEN - 1];
    expect(piv_send(0xA4, 0x04, 0x00, aid, VK_PIV_AID_LEN + 1), 0x6A82, NULL, 0);
}

static void test_select_session(void)
{
    piv_fake_reset();
    fake.session = 7;
    expect(piv_select(), 0x9000, NULL, 0);
    CHECK(fake.session == 0);
    piv_fake_reset();
    CHECK(piv_select() == 0x9000);
    fake.session = 7;
    uint8_t wrong[VK_PIV_AID_LEN];
    memcpy(wrong, VK_PIV_AID, sizeof(wrong));
    wrong[VK_PIV_AID_LEN - 1] ^= 1;
    expect(piv_send(0xA4, 0x04, 0x00, wrong, sizeof(wrong)), 0x6A82, NULL, 0);
    CHECK(fake.session == 7);
    const uint8_t discovery[] = {0x5C, 0x01, 0x7E};
    uint8_t out[256];
    size_t n = vk_piv_build_discovery(out, sizeof(out));
    CHECK(n != 0);
    get_expect(discovery, sizeof(discovery), 0x9000, out, n);
}

static void test_before_select(void)
{
    const uint8_t discovery[] = {0x5C, 0x01, 0x7E};
    piv_fake_reset();
    CHECK(piv_send(0xCB, 0x3F, 0xFF, discovery, sizeof(discovery)) != 0x9000);
    CHECK(piv_select() == 0x9000);
    fake.session = 7;
    vk_piv_card_reset();
    CHECK(fake.session == 0 && fake.logout_calls > 0);
    CHECK(piv_send(0xCB, 0x3F, 0xFF, discovery, sizeof(discovery)) != 0x9000);
}

static void test_get_objects(void)
{
    piv_fake_reset();
    piv_select();
    uint8_t out[256];
    const uint8_t discovery[] = {0x5C, 0x01, 0x7E};
    size_t n = vk_piv_build_discovery(out, sizeof(out));
    CHECK(n != 0);
    get_expect(discovery, sizeof(discovery), 0x9000, out, n);
    const uint8_t chuid[] = {0x5C, 0x03, 0x5F, 0xC1, 0x02};
    n = vk_piv_build_chuid(fake.guid, out, sizeof(out));
    CHECK(n != 0);
    get_expect(chuid, sizeof(chuid), 0x9000, out, n);
    const uint8_t ccc[] = {0x5C, 0x03, 0x5F, 0xC1, 0x07};
    n = vk_piv_build_ccc(fake.guid, out, sizeof(out));
    CHECK(n != 0);
    get_expect(ccc, sizeof(ccc), 0x9000, out, n);
}

static void test_get_certificates(void)
{
    piv_fake_reset();
    piv_select();
    uint8_t out[VK_PIV_CERT_MAX + 32];
    const uint8_t tags[] = {0x05, 0x0A, 0x0B};
    size_t *lens[] = {&fake.cert_len_9a, &fake.cert_len_9c, &fake.cert_len_9d};
    const size_t values[] = {700, 1200, 2800};
    for (size_t i = 0; i < 3; i++) {
        *lens[i] = values[i];
        uint8_t data[] = {0x5C, 0x03, 0x5F, 0xC1, tags[i]};
        size_t n = vk_piv_build_cert_object(fake.cert, values[i], out, sizeof(out));
        CHECK(n != 0);
        get_expect(data, sizeof(data), 0x9000, out, n);
        *lens[i] = 0;
        get_expect(data, sizeof(data), 0x6A82, NULL, 0);
    }
}

static void test_get_errors(void)
{
    piv_fake_reset();
    piv_select();
    const uint8_t unknown[] = {0x5C, 0x03, 0x5F, 0xC1, 0x01};
    const uint8_t discovery[] = {0x5C, 0x01, 0x7E};
    const uint8_t missing[] = {0x53, 0x00};
    const uint8_t past[] = {0x5C, 0x05, 0x5F, 0xC1, 0x02};
    get_expect(unknown, sizeof(unknown), 0x6A82, NULL, 0);
    expect(piv_send(0xCB, 0x3E, 0xFF, discovery, sizeof(discovery)), 0x6A86, NULL, 0);
    expect(piv_send(0xCB, 0x3F, 0xFE, discovery, sizeof(discovery)), 0x6A86, NULL, 0);
    get_expect(missing, sizeof(missing), 0x6A80, NULL, 0);
    get_expect(past, sizeof(past), 0x6A80, NULL, 0);
    get_expect(NULL, 0, 0x6A80, NULL, 0);
}

static void test_not_configured(void)
{
    piv_fake_reset();
    piv_select();
    fake.configured = false;
    fake.cert_len_9a = 700;
    expect(piv_select(), 0x9000, NULL, 0);
    const uint8_t discovery[] = {0x5C, 0x01, 0x7E};
    uint8_t out[256];
    size_t n = vk_piv_build_discovery(out, sizeof(out));
    CHECK(n != 0);
    get_expect(discovery, sizeof(discovery), 0x9000, out, n);
    const uint8_t objects[][5] = {
        {0x5C, 0x03, 0x5F, 0xC1, 0x02}, {0x5C, 0x03, 0x5F, 0xC1, 0x07},
        {0x5C, 0x03, 0x5F, 0xC1, 0x05}
    };
    for (size_t i = 0; i < sizeof(objects) / sizeof(objects[0]); i++)
        get_expect(objects[i], sizeof(objects[i]), 0x6A82, NULL, 0);
}

static void test_admin(void)
{
    piv_fake_reset();
    piv_select();
    const uint8_t data[] = {1, 2, 3};
    expect(piv_send(0xDB, 0x3F, 0xFF, data, sizeof(data)), 0x6982, NULL, 0);
    expect(piv_send(0x47, 0x00, 0x9A, data, sizeof(data)), 0x6982, NULL, 0);
    expect(piv_send(0x01, 0, 0, NULL, 0), 0x6D00, NULL, 0);
}

int main(void)
{
    test_select_aid();
    test_select_session();
    test_before_select();
    test_get_objects();
    test_get_certificates();
    test_get_errors();
    test_not_configured();
    test_admin();
    printf("test_piv_select: %d failure(s)\n", test_failures);
    return test_failures != 0;
}
