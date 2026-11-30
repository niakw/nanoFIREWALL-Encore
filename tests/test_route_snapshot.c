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
    RTF_HOST_T = 4,
    AF4_T = 2,
    AF6_T = 28,
};

static nf_route_wire_layout layout(void) {
    nf_route_wire_layout l = {
        .header_size=H_SIZE,
        .off_msglen=H_MSG_LEN,
        .off_version=H_VERSION,
        .off_type=H_TYPE,
        .off_index=H_INDEX,
        .off_flags=H_FLAGS,
        .off_addrs=H_ADDRS,
        .sockaddr_align=8,
        .version=5,
        .type_get=4,
        .af_ipv4=AF4_T,
        .af_ipv6=AF6_T,
        .rta_dst=RTA_DST_T,
        .rta_gateway=RTA_GW_T,
        .rta_netmask=RTA_MASK_T,
        .rta_known_mask=0xff,
        .rtf_gateway=RTF_GW_T,
        .ipv4_addr_offset=4,
        .ipv6_addr_offset=8,
        .rtf_host=RTF_HOST_T,
        .rtf_lldata=0x400,
        .af_link=18,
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

static size_t ip_sockaddr_write(uint8_t *p, uint8_t family,
                                const uint8_t *address) {
    size_t logical = family == AF4_T ? 16u : 28u;
    size_t addr_offset = family == AF4_T ? 4u : 8u;
    size_t addr_bytes = family == AF4_T ? 4u : 16u;
    size_t span = (logical + 7u) & ~7u;
    memset(p, 0, span);
    p[0]=(uint8_t)logical;
    p[1]=family;
    memcpy(p+addr_offset,address,addr_bytes);
    return span;
}

static size_t mask_sockaddr_write(uint8_t *p, uint8_t family,
                                  uint8_t prefix) {
    size_t logical = family == AF4_T ? 16u : 28u;
    size_t addr_offset = family == AF4_T ? 4u : 8u;
    size_t addr_bytes = family == AF4_T ? 4u : 16u;
    size_t span = (logical + 7u) & ~7u;
    memset(p,0,span);
    p[0]=(uint8_t)logical;
    p[1]=0;
    for(size_t i=0;i<addr_bytes;++i) {
        unsigned bits = prefix >= 8 ? 8u : prefix;
        p[addr_offset+i] = bits == 0 ? 0 :
                           (uint8_t)(0xffu << (8u-bits));
        prefix = prefix > bits ? (uint8_t)(prefix-bits) : 0;
    }
    return span;
}

static size_t detailed_route_message(uint8_t *out, uint8_t family,
                                     const uint8_t *network, uint8_t prefix,
                                     int gateway, int host, uint16_t index) {
    memset(out,0,256);
    out[H_VERSION]=5;
    out[H_TYPE]=4;
    memcpy(out+H_INDEX,&index,sizeof(index));
    uint32_t flags=(gateway?RTF_GW_T:0)|(host?RTF_HOST_T:0);
    uint32_t addrs=RTA_DST_T | (host ? 0 : RTA_MASK_T) |
                   (gateway ? RTA_GW_T : 0);
    memcpy(out+H_FLAGS,&flags,sizeof(flags));
    memcpy(out+H_ADDRS,&addrs,sizeof(addrs));
    size_t off=H_SIZE;
    off+=ip_sockaddr_write(out+off,family,network);
    if(gateway) {
        uint8_t gw[16]={0};
        gw[(family==AF4_T?4:16)-1]=1;
        off+=ip_sockaddr_write(out+off,family,gw);
    }
    if(!host)
        off+=mask_sockaddr_write(out+off,family,prefix);
    uint16_t len=(uint16_t)off;
    memcpy(out+H_MSG_LEN,&len,sizeof(len));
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

static void detailed_default_route_does_not_require_private_prefix_detail(void) {
    uint8_t data[128];
    size_t n = route_message(data, AF4_T, 0, 0, 1, 7);
    nf_route route;
    nf_route_network_detail detail;
    size_t count = 0;
    nf_route_wire_layout l = layout();

    assert(nf_parse_route_snapshot_detailed(
        data,n,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
    assert(count==1);
    assert(route.kind==NF_ROUTE_DEFAULT);
    assert(detail.valid==0);
}

static void detailed_ipv4_and_ipv6_networks_are_canonical(void) {
    uint8_t data[512];
    uint8_t net4[4]={192,168,50,0};
    uint8_t net6[16]={0x20,0x01,0x0d,0xb8,0x12,0x34,0x56,0x78};
    size_t a=detailed_route_message(data,AF4_T,net4,24,0,0,7);
    size_t b=detailed_route_message(data+a,AF6_T,net6,64,0,0,8);
    nf_route routes[4];
    nf_route_network_detail details[4];
    size_t count=0;
    nf_route_wire_layout l=layout();

    assert(nf_parse_route_snapshot_detailed(
        data,a+b,&l,routes,details,4,&count)==NF_ROUTE_PARSE_OK);
    assert(count==2);
    assert(details[0].valid && details[0].prefix_length==24);
    assert(memcmp(details[0].network,net4,4)==0);
    assert(details[1].valid && details[1].prefix_length==64);
    assert(memcmp(details[1].network,net6,16)==0);
}

static void detailed_host_route_without_mask_gets_full_prefix(void) {
    uint8_t data[256];
    uint8_t host4[4]={192,168,50,42};
    size_t n=detailed_route_message(data,AF4_T,host4,32,0,1,7);
    nf_route route;
    nf_route_network_detail detail;
    size_t count=0;
    nf_route_wire_layout l=layout();
    assert(nf_parse_route_snapshot_detailed(
        data,n,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
    assert(count==1 && detail.valid && detail.prefix_length==32);
    assert(memcmp(detail.network,host4,4)==0);
}

static void detailed_noncanonical_network_and_bad_mask_fail(void) {
    uint8_t data[256];
    uint8_t badnet[4]={192,168,50,1};
    size_t n=detailed_route_message(data,AF4_T,badnet,24,0,0,7);
    nf_route route;
    nf_route_network_detail detail;
    size_t count=0;
    nf_route_wire_layout l=layout();
    assert(nf_parse_route_snapshot_detailed(
        data,n,&l,&route,&detail,1,&count)==
        NF_ROUTE_PARSE_NONCANONICAL_NETWORK);

    uint8_t goodnet[4]={192,168,50,0};
    n=detailed_route_message(data,AF4_T,goodnet,24,0,0,7);
    /* Flip a zero bit after the /24 boundary back to one -> noncontiguous. */
    size_t mask_start=H_SIZE+16;
    data[mask_start+7]=0x01;
    assert(nf_parse_route_snapshot_detailed(
        data,n,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_BAD_NETMASK);
}

static void detailed_prefix_matrix_accepts_all_canonical_lengths(void) {
    nf_route_wire_layout l=layout();
    for(uint8_t family_index=0; family_index<2; ++family_index) {
        uint8_t family=family_index==0?AF4_T:AF6_T;
        unsigned max_prefix=family==AF4_T?32u:128u;
        for(unsigned prefix=1; prefix<=max_prefix; ++prefix) {
            uint8_t data[256], network[16]={0};
            /* Keep the destination non-zero while remaining canonical for
             * every tested prefix. */
            network[0]=0x80;
            size_t n=detailed_route_message(
                data,family,network,(uint8_t)prefix,0,0,7);
            nf_route route; nf_route_network_detail detail; size_t count=0;
            assert(nf_parse_route_snapshot_detailed(
                data,n,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
            assert(count==1);
            assert(route.kind==NF_ROUTE_CONNECTED);
            assert(detail.valid);
            assert(detail.prefix_length==prefix);
        }
    }
}

static void detailed_short_bsd_destination_is_zero_extended(void) {
    nf_route_wire_layout l=layout();
    uint8_t data[256]={0};
    data[H_VERSION]=5; data[H_TYPE]=4;
    uint16_t index=7; memcpy(data+H_INDEX,&index,sizeof(index));
    uint32_t addrs=RTA_DST_T|RTA_MASK_T;
    memcpy(data+H_ADDRS,&addrs,sizeof(addrs));

    size_t off=H_SIZE;
    uint8_t *dst=data+off;
    memset(dst,0,8);
    dst[0]=7; /* addr offset 4 + 192.168.50, trailing .0 omitted */
    dst[1]=AF4_T;
    dst[4]=192; dst[5]=168; dst[6]=50;
    off+=8;

    off+=mask_sockaddr_write(data+off,AF4_T,24);
    uint16_t len=(uint16_t)off; memcpy(data+H_MSG_LEN,&len,sizeof(len));

    nf_route route; nf_route_network_detail detail; size_t count=0;
    uint8_t expected[4]={192,168,50,0};
    assert(nf_parse_route_snapshot_detailed(
        data,off,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
    assert(count==1 && detail.valid && detail.prefix_length==24);
    assert(memcmp(detail.network,expected,4)==0);
}

static void detailed_short_bsd_netmask_is_zero_extended(void) {
    nf_route_wire_layout l=layout();
    uint8_t data[256]={0};
    data[H_VERSION]=5; data[H_TYPE]=4;
    uint16_t index=7; memcpy(data+H_INDEX,&index,sizeof(index));
    uint32_t addrs=RTA_DST_T|RTA_MASK_T;
    memcpy(data+H_ADDRS,&addrs,sizeof(addrs));
    uint8_t network[4]={192,168,50,0};
    size_t off=H_SIZE;
    off+=ip_sockaddr_write(data+off,AF4_T,network);

    /* sockaddr netmask with only the three /24 mask bytes present after the
     * IPv4 address offset. Missing trailing bytes are BSD-style zeroes. */
    uint8_t *mask=data+off;
    memset(mask,0,8);
    mask[0]=7; /* addr offset 4 + three mask bytes */
    mask[1]=0;
    mask[4]=0xff; mask[5]=0xff; mask[6]=0xff;
    off+=8;
    uint16_t len=(uint16_t)off; memcpy(data+H_MSG_LEN,&len,sizeof(len));

    nf_route route; nf_route_network_detail detail; size_t count=0;
    assert(nf_parse_route_snapshot_detailed(
        data,off,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
    assert(count==1 && detail.valid && detail.prefix_length==24);
    assert(memcmp(detail.network,network,4)==0);
}

static void rejects_ambiguous_or_impossible_layout(void) {
    uint8_t data[128];
    size_t n=route_message(data,AF4_T,0,0,1,1);
    nf_route out[2]; size_t count=0;
    nf_route_wire_layout l=layout();

    l.rta_gateway=l.rta_dst;
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count)==
           NF_ROUTE_PARSE_BAD_LAYOUT);

    l=layout(); l.rta_known_mask &= ~l.rta_netmask;
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count)==
           NF_ROUTE_PARSE_BAD_LAYOUT);

    l=layout(); l.af_ipv6=l.af_ipv4;
    assert(nf_parse_route_snapshot(data,n,&l,out,2,&count)==
           NF_ROUTE_PARSE_BAD_LAYOUT);

    nf_route_network_detail detail;
    l=layout(); l.ipv6_addr_offset=UINT8_MAX;
    assert(nf_parse_route_snapshot_detailed(
        data,n,&l,out,&detail,2,&count)==NF_ROUTE_PARSE_BAD_LAYOUT);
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
    nf_route_network_detail details[8];
    for (int case_no = 0; case_no < 20000; ++case_no) {
        size_t len = next_u32() % sizeof(data);
        for (size_t i = 0; i < len; ++i)
            data[i] = (uint8_t)next_u32();
        size_t count = 999;
        nf_route_parse_result r =
            nf_parse_route_snapshot(data, len, &l, out, 8, &count);
        assert(count <= 8 || r != NF_ROUTE_PARSE_OK);

        count=999;
        r=nf_parse_route_snapshot_detailed(
            data,len,&l,out,details,8,&count);
        assert(count<=8 || r!=NF_ROUTE_PARSE_OK);
    }
}

static void sony_neighbor_records_are_not_connected_subnets(void) {
    nf_route_wire_layout l=layout();
    for(unsigned i=0;i<2;++i) {
        uint8_t b[256]={0},ip[16]={0x20,1,0x0d,0xb8};
        uint8_t family=i?AF6_T:AF4_T;
        b[H_VERSION]=5;b[H_TYPE]=4;
        uint16_t idx=3;memcpy(b+H_INDEX,&idx,2);
        uint32_t flags=0x401,addrs=0x13;
        memcpy(b+H_FLAGS,&flags,4);memcpy(b+H_ADDRS,&addrs,4);
        size_t pos=H_SIZE+ip_sockaddr_write(b+H_SIZE,family,ip);
        uint8_t link[54]={0};
        pos+=sockaddr_write(b+pos,18,link,sizeof(link));
        pos+=sockaddr_write(b+pos,18,link,sizeof(link));
        uint16_t len=(uint16_t)pos;memcpy(b+H_MSG_LEN,&len,2);
        nf_route route;nf_route_network_detail detail;size_t count=0;
        assert(nf_parse_route_snapshot_detailed(b,pos,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_OK);
        assert(count==1&&route.kind==NF_ROUTE_OTHER&&!route.trusted_lan&&!route.mutable_by_native_backend&&!detail.valid);
        flags=1;memcpy(b+H_FLAGS,&flags,4);
        assert(nf_parse_route_snapshot_detailed(b,pos,&l,&route,&detail,1,&count)==NF_ROUTE_PARSE_BAD_NETMASK);
    }
}
int main(void) {
    sony_neighbor_records_are_not_connected_subnets();
    classifies_without_auto_trusting_lan();
    link_layer_gateway_field_without_gateway_flag_stays_connected();
    gateway_specific_is_never_treated_as_default();
    detailed_default_route_does_not_require_private_prefix_detail();
    detailed_ipv4_and_ipv6_networks_are_canonical();
    detailed_host_route_without_mask_gets_full_prefix();
    detailed_noncanonical_network_and_bad_mask_fail();
    detailed_prefix_matrix_accepts_all_canonical_lengths();
    detailed_short_bsd_destination_is_zero_extended();
    detailed_short_bsd_netmask_is_zero_extended();
    rejects_ambiguous_or_impossible_layout();
    rejects_malformed_and_unknown_input();
    malformed_corpus_never_overruns();
    puts("route snapshot parser tests: PASS");
    return 0;
}
