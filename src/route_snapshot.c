#include "route_snapshot.h"
#include <string.h>

typedef struct {
    const uint8_t *data;
    size_t logical_len;
} sockaddr_view;

static int field_fits(size_t offset, size_t size, size_t header_size) {
    return offset <= header_size && size <= header_size - offset;
}

static uint16_t load_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t load_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static int layout_valid(const nf_route_wire_layout *l) {
    if (!l || l->header_size == 0 || l->sockaddr_align == 0 ||
        (l->sockaddr_align & (l->sockaddr_align - 1)) != 0)
        return 0;
    if (!field_fits(l->off_msglen, sizeof(uint16_t), l->header_size) ||
        !field_fits(l->off_version, sizeof(uint8_t), l->header_size) ||
        !field_fits(l->off_type, sizeof(uint8_t), l->header_size) ||
        !field_fits(l->off_index, sizeof(uint16_t), l->header_size) ||
        !field_fits(l->off_flags, sizeof(uint32_t), l->header_size) ||
        !field_fits(l->off_addrs, sizeof(uint32_t), l->header_size))
        return 0;
    if (l->rta_dst == 0 || (l->rta_dst & (l->rta_dst - 1)) != 0 ||
        l->rta_gateway == 0 || (l->rta_gateway & (l->rta_gateway - 1)) != 0 ||
        l->rta_netmask == 0 || (l->rta_netmask & (l->rta_netmask - 1)) != 0)
        return 0;
    return 1;
}

static int all_zero_after_family(const sockaddr_view *v) {
    if (!v || !v->data || v->logical_len < 2)
        return 1;
    for (size_t i = 2; i < v->logical_len; ++i)
        if (v->data[i] != 0)
            return 0;
    return 1;
}

static nf_route_parse_result parse_sockaddrs(
    const uint8_t *message,
    size_t message_length,
    size_t start,
    uint32_t addrs,
    const nf_route_wire_layout *layout,
    sockaddr_view *dst,
    sockaddr_view *gateway,
    sockaddr_view *netmask) {
    size_t cursor = start;

    if ((addrs & ~layout->rta_known_mask) != 0)
        return NF_ROUTE_PARSE_UNKNOWN_ADDRESS_BITS;

    for (unsigned bit = 0; bit < 32; ++bit) {
        uint32_t flag = (uint32_t)1u << bit;
        if ((addrs & flag) == 0)
            continue;
        if (cursor > message_length || message_length - cursor < 2)
            return NF_ROUTE_PARSE_TRUNCATED;

        size_t logical = message[cursor];
        size_t span;
        if (logical == 0) {
            span = layout->sockaddr_align;
        } else {
            if (logical < 2)
                return NF_ROUTE_PARSE_BAD_SOCKADDR;
            if (logical > message_length - cursor)
                return NF_ROUTE_PARSE_TRUNCATED;
            if (logical > SIZE_MAX - (layout->sockaddr_align - 1))
                return NF_ROUTE_PARSE_BAD_SOCKADDR;
            span = (logical + layout->sockaddr_align - 1) &
                   ~(layout->sockaddr_align - 1);
        }
        if (span < 2 || span > message_length - cursor)
            return NF_ROUTE_PARSE_TRUNCATED;

        sockaddr_view view = {
            .data = message + cursor,
            .logical_len = logical == 0 ? 0 : logical,
        };
        if (flag == layout->rta_dst)
            *dst = view;
        else if (flag == layout->rta_gateway)
            *gateway = view;
        else if (flag == layout->rta_netmask)
            *netmask = view;

        cursor += span;
    }

    if (cursor > message_length)
        return NF_ROUTE_PARSE_TRUNCATED;
    return NF_ROUTE_PARSE_OK;
}

nf_route_parse_result nf_parse_route_snapshot(
    const uint8_t *buffer,
    size_t length,
    const nf_route_wire_layout *layout,
    nf_route *routes,
    size_t route_capacity,
    size_t *route_count) {
    size_t offset = 0;
    size_t produced = 0;

    if (route_count)
        *route_count = 0;
    if (!buffer || !layout || !route_count || (route_capacity && !routes) ||
        !layout_valid(layout))
        return NF_ROUTE_PARSE_BAD_LAYOUT;

    while (offset < length) {
        if (length - offset < layout->header_size)
            return NF_ROUTE_PARSE_TRUNCATED;

        const uint8_t *msg = buffer + offset;
        uint16_t msglen = load_u16(msg + layout->off_msglen);
        uint8_t version = msg[layout->off_version];
        uint8_t type = msg[layout->off_type];
        uint16_t index = load_u16(msg + layout->off_index);
        uint32_t flags = load_u32(msg + layout->off_flags);
        uint32_t addrs = load_u32(msg + layout->off_addrs);
        sockaddr_view dst = {0}, gateway = {0}, netmask = {0};

        if (msglen < layout->header_size)
            return NF_ROUTE_PARSE_BAD_MESSAGE_LENGTH;
        if (msglen > length - offset)
            return NF_ROUTE_PARSE_TRUNCATED;
        if (version != layout->version)
            return NF_ROUTE_PARSE_BAD_VERSION;
        if (type != layout->type_get)
            return NF_ROUTE_PARSE_UNEXPECTED_TYPE;

        nf_route_parse_result pr = parse_sockaddrs(
            msg, msglen, layout->header_size, addrs, layout,
            &dst, &gateway, &netmask);
        if (pr != NF_ROUTE_PARSE_OK)
            return pr;
        if (!dst.data || dst.logical_len < 2)
            return NF_ROUTE_PARSE_MISSING_DESTINATION;

        uint8_t family = dst.data[1];
        nf_family nfam;
        if (family == layout->af_ipv4)
            nfam = NF_AF_IPV4;
        else if (family == layout->af_ipv6)
            nfam = NF_AF_IPV6;
        else
            return NF_ROUTE_PARSE_UNSUPPORTED_FAMILY;

        int is_default = all_zero_after_family(&dst) &&
                         (!netmask.data || all_zero_after_family(&netmask));
        nf_route_kind kind;
        if (is_default)
            kind = NF_ROUTE_DEFAULT;
        else if ((flags & layout->rtf_gateway) != 0 || gateway.data)
            kind = NF_ROUTE_GATEWAY_SPECIFIC;
        else
            kind = NF_ROUTE_CONNECTED;

        if (produced >= route_capacity)
            return NF_ROUTE_PARSE_OUTPUT_FULL;

        routes[produced++] = (nf_route){
            .family = nfam,
            .kind = kind,
            .interface_id = index,
            .trusted_lan = 0,
            .mutable_by_native_backend = kind == NF_ROUTE_DEFAULT ? 1 : 0,
        };

        offset += msglen;
    }

    *route_count = produced;
    return NF_ROUTE_PARSE_OK;
}

const char *nf_route_parse_result_name(nf_route_parse_result result) {
    switch (result) {
    case NF_ROUTE_PARSE_OK: return "OK";
    case NF_ROUTE_PARSE_BAD_LAYOUT: return "BAD_LAYOUT";
    case NF_ROUTE_PARSE_TRUNCATED: return "TRUNCATED";
    case NF_ROUTE_PARSE_BAD_MESSAGE_LENGTH: return "BAD_MESSAGE_LENGTH";
    case NF_ROUTE_PARSE_BAD_VERSION: return "BAD_VERSION";
    case NF_ROUTE_PARSE_UNEXPECTED_TYPE: return "UNEXPECTED_TYPE";
    case NF_ROUTE_PARSE_UNKNOWN_ADDRESS_BITS: return "UNKNOWN_ADDRESS_BITS";
    case NF_ROUTE_PARSE_BAD_SOCKADDR: return "BAD_SOCKADDR";
    case NF_ROUTE_PARSE_MISSING_DESTINATION: return "MISSING_DESTINATION";
    case NF_ROUTE_PARSE_UNSUPPORTED_FAMILY: return "UNSUPPORTED_FAMILY";
    case NF_ROUTE_PARSE_OUTPUT_FULL: return "OUTPUT_FULL";
    default: return "UNKNOWN";
    }
}
