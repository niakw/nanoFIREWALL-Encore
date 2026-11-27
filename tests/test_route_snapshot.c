#include "../src/route_snapshot.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum {
    H_MSG_LEN = 0,
    H_VERSION = 2,
    H_TYPE = 3,
    H_INDEX = 4,
    H_FLAGS = 8,
    H_ADDRS = 12,
    H_SIZE = 16,
    RTA_DST_T = 1,
    RTA_GW_T = 2,
    RTA_MASK_T = 4,
    RTF_GW_T = 2,
    AF4_T = 2,
    AF6_T = 28,
};

static nf_route_wire_layout layout(void) {
    nf_route_wire_layout l = {
        H_SIZE, H_MSG_LEN, H_VERSION, H_TYPE, H_INDEX,
        H_FLAGS, H_ADDRS, 8, 5, 4, AF4_T, AF6_T,
        RTA_DST_T, RTA_GW_T, RTA_MASK_T, 0xff, RTF_GW_T
    };
    return l;
}

static size_t sockaddr_write(uint8_t *p, uint8_t family,
                             const uint8_t *payload, size_t payload_len) {
    size_t logical = 2 + payload_len;
    size_t span = (logical + 7u) & ~7u;
    memset(p, 0, span);
    p[0] = (uint8_t)logical;
    p[1] = family;
    if (payload_len) memcpy(p + 2, payload, payload_len);
    return span;
}

static size_t route_message(uint8_t *out, uint8_t family,
                            int destination_nonzero, int mask_nonzero,
                            int gateway, uint16_t index) {
    memset(out, 0, 128);
    out[H_VERSION] = 5;
    out[H_TYPE] = 4;
    memcpy(out + H_INDEX, &index, sizeof(index));
    uint32_t flags = gateway ? RTF_GW_T : 0;
    uint32_t addrs = RTA_DST_T | RTA_MASK_T | (gateway ? RTA_GW_T : 0);
    memcpy(out + H_FLAGS, &flags, sizeof(flags));
    memcpy(out + H_ADDRS, &addrs, sizeof(addrs));
    size_t off = H_SIZE;
    uint8_t body[14] = {0};
    if (destination_nonzero) body[sizeof(body) - 1] = 1;
    off += sockaddr_write(out + off, family, body,
                          family == AF4_T ? 14 : sizeof(body));
    if (gateway) {
        memset(body, 0, sizeof(body));
        body[sizeof(body)-1] = 1;
        off += sockaddr_write(out + off, family, body,
                              family == AF4_T ? 14 : sizeof(body));
    }
    memset(body, 0, sizeof(body));
    if (mask_nonzero) body[0] = 0xff;
    off += sockaddr_write(out + off, 0, body, 6);
    uint16_t len = (uint16_t)off;
    memcpy(out + H_MSG_LEN, &len, sizeof(len));
    return off;
}

static void classifies_without_auto_trusting_lan(void) {
    uint8_t data[256];
    size_t a = route_message(data, AF4_T, 0, 0, 1, 7);
    size_t b = route_message(data + a, AF6_T, 1, 1, 0, 8);
    nf_route out[4];
    size_t count = 0;
    nf_route_wire_layout l = layout();
    assert(nf_parse_route_snapshot(data, a+b, &l, out, 4, &count) == NF_ROUTE_PARSE_OK);
    assert(count == 2);
    assert(out[0].family == NF_AF_IPV4);
    assert(out[0].kind == NF_ROUTE_DEFAULT);
    assert(out[0].mutable_by_native_backend == 1);
    assert(out[1].family == NF_AF_IPV6);
    assert(out[1].kind == NF_ROUTE_CONNECTED);
    assert(out[1].trusted_lan == 0);
    assert(out[1].mutable_by_native_backend == 0);
    assert(out[1].local_scope_verified == 0);
}

static void link_layer_gateway_field_without_gateway_flag_stays_connected(void) {
    uint8_t data[128];
    size_t n = route_message(data, AF4_T, 1, 1, 1, 6);
    uint32_t flags = 0;
    memcpy(data + H_FLAGS, &flags, sizeof(flags));
    nf_route out[2];
    size_t count = 0;
    nf_route_wire_layout l = layout();
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count)==NF_ROUTE_PARSE_OK);
    assert(count==1);
    assert(out[0].kind==NF_ROUTE_CONNECTED);
    assert(out[0].trusted_lan==0);
}

static void gateway_specific_is_never_treated_as_default(void) {
    uint8_t data[128];
    size_t n = route_message(data, AF4_T, 1, 1, 1, 9);
    nf_route out[2];
    size_t count = 0;
    nf_route_wire_layout l = layout();
    assert(nf_parse_route_snapshot(data, n, &l, out, 2, &count) == NF_ROUTE_PARSE_OK);
    assert(count == 1);
    assert(out[0].kind == NF_ROUTE_GATEWAY_SPECIFIC);
    assert(out[0].mutable_by_native_backend == 0);
}

static void rejects_malformed_and_unknown_input(void) {
    uint8_t data[128];
    nf_route out[2];
    size_t count;
    nf_route_wire_layout l = layout();
    size_t n = route_message(data, AF4_T, 0, 0, 1, 1);

    data[H_VERSION] = 4;
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count) == NF_ROUTE_PARSE_BAD_VERSION);
    data[H_VERSION] = 5;

    uint32_t addrs = RTA_DST_T | 0x100u;
    memcpy(data + H_ADDRS, &addrs, sizeof(addrs));
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count) == NF_ROUTE_PARSE_UNKNOWN_ADDRESS_BITS);

    n = route_message(data, AF4_T, 0, 0, 1, 1);
    data[H_SIZE] = 1;
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count) == NF_ROUTE_PARSE_BAD_SOCKADDR);

    n = route_message(data, 99, 0, 0, 0, 1);
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count) == NF_ROUTE_PARSE_UNSUPPORTED_FAMILY);

    n = route_message(data, AF4_T, 0, 0, 0, 1);
    assert(nf_parse_route_snapshot(data,n-1,&l,out,2,&count) == NF_ROUTE_PARSE_TRUNCATED);
}

static uint32_t prng = 0x12345678u;
static uint32_t next_u32(void) {
    prng ^= prng << 13;
    prng ^= prng >> 17;
    prng ^= prng << 5;
    return prng;
}

static void malformed_corpus_never_overruns(void) {
    nf_route_wire_layout l = layout();
    uint8_t data[256];
    nf_route out[8];
    for (int case_no = 0; case_no < 20000; ++case_no) {
        size_t len = next_u32() % sizeof(data);
        for (size_t i = 0; i < len; ++i)
            data[i] = (uint8_t)next_u32();
        size_t count = 999;
        nf_route_parse_result r =
            nf_parse_route_snapshot(data, len, &l, out, 8, &count);
        assert(count <= 8 || r != NF_ROUTE_PARSE_OK);
    }
}

int main(void) {
    classifies_without_auto_trusting_lan();
    link_layer_gateway_field_without_gateway_flag_stays_connected();
    gateway_specific_is_never_treated_as_default();
    rejects_malformed_and_unknown_input();
    malformed_corpus_never_overruns();
    puts("route snapshot parser tests: PASS");
    return 0;
}
