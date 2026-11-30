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
    if (l->rta_dst == l->rta_gateway ||
        l->rta_dst == l->rta_netmask ||
        l->rta_gateway == l->rta_netmask)
        return 0;
    uint32_t required =
        l->rta_dst | l->rta_gateway | l->rta_netmask;
    if ((l->rta_known_mask & required) != required)
        return 0;
    if (l->af_ipv4 == 0 || l->af_ipv6 == 0 ||
        l->af_ipv4 == l->af_ipv6)
        return 0;
    return 1;
}

static int detail_layout_valid(const nf_route_wire_layout *l) {
    if (!layout_valid(l) || l->ipv4_addr_offset < 2 ||
        l->ipv6_addr_offset < 2 || l->rtf_host == 0)
        return 0;
    if (l->ipv4_addr_offset > UINT8_MAX - 4u ||
        l->ipv6_addr_offset > UINT8_MAX - 16u)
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

static int mask_prefix(const uint8_t *mask, size_t bytes, uint8_t *prefix) {
    unsigned count = 0;
    int saw_zero = 0;

    for (size_t i = 0; i < bytes; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            int one = (mask[i] & (uint8_t)(0x80u >> bit)) != 0;
            if (one) {
                if (saw_zero)
                    return -1;
                ++count;
            } else {
                saw_zero = 1;
            }
        }
    }

    *prefix = (uint8_t)count;
    return 0;
}

static int addr_is_zero(const uint8_t *addr, size_t bytes) {
    for (size_t i = 0; i < bytes; ++i)
        if (addr[i] != 0)
            return 0;
    return 1;
}

static nf_route_parse_result build_network_detail(
    const sockaddr_view *dst,
    const sockaddr_view *netmask,
    nf_family family,
    uint32_t flags,
    const nf_route_wire_layout *layout,
    nf_route_network_detail *detail) {
    size_t address_offset =
        family == NF_AF_IPV4 ? layout->ipv4_addr_offset :
                               layout->ipv6_addr_offset;
    size_t address_bytes = family == NF_AF_IPV4 ? 4u : 16u;

    memset(detail, 0, sizeof(*detail));

    if (!dst || !dst->data || dst->logical_len < 2)
        return NF_ROUTE_PARSE_BAD_SOCKADDR;

    uint8_t destination[16] = {0};
    uint8_t mask[16] = {0};
    /*
     * BSD route dumps may shorten destination sockaddrs by trimming trailing
     * zero bytes. Zero-extend the omitted address suffix exactly like we do
     * for compact netmasks; requiring a full sockaddr rejects valid network
     * routes such as 192.168.50.0/24 or 2001:db8::/32.
     */
    if (dst->logical_len > address_offset) {
        size_t available = dst->logical_len - address_offset;
        size_t copy = available < address_bytes ? available : address_bytes;
        memcpy(destination, dst->data + address_offset, copy);
    }

    if (!netmask || !netmask->data) {
        if ((flags & layout->rtf_host) != 0) {
            memset(mask, 0xff, address_bytes);
        } else if (addr_is_zero(destination, address_bytes)) {
            memset(mask, 0, address_bytes);
        } else {
            return NF_ROUTE_PARSE_BAD_NETMASK;
        }
    } else if (netmask->logical_len != 0) {
        /*
         * BSD route masks are allowed to be short: omitted trailing bytes are
         * zero. The address starts at the same sockaddr_in/sockaddr_in6
         * offset even when sa_family is AF_UNSPEC.
         */
        if (netmask->logical_len > address_offset) {
            size_t available = netmask->logical_len - address_offset;
            size_t copy = available < address_bytes ? available : address_bytes;
            memcpy(mask, netmask->data + address_offset, copy);

            if (available > address_bytes) {
                const uint8_t *extra =
                    netmask->data + address_offset + address_bytes;
                for (size_t i = address_bytes; i < available; ++i)
                    if (extra[i - address_bytes] != 0)
                        return NF_ROUTE_PARSE_BAD_NETMASK;
            }
        }
    }

    uint8_t prefix = 0;
    if (mask_prefix(mask, address_bytes, &prefix) != 0)
        return NF_ROUTE_PARSE_BAD_NETMASK;

    for (size_t i = 0; i < address_bytes; ++i) {
        if ((destination[i] & mask[i]) != destination[i])
            return NF_ROUTE_PARSE_NONCANONICAL_NETWORK;
    }

    memcpy(detail->network, destination, address_bytes);
    detail->prefix_length = prefix;
    detail->valid = 1;
    return NF_ROUTE_PARSE_OK;
}

static nf_route_parse_result parse_internal(
    const uint8_t *buffer,
    size_t length,
    const nf_route_wire_layout *layout,
    nf_route *routes,
    nf_route_network_detail *details,
    size_t route_capacity,
    size_t *route_count) {
    size_t offset = 0;
    size_t produced = 0;
    int detailed = details != NULL;

    if (route_count)
        *route_count = 0;
    if (!buffer || !layout || !route_count || (route_capacity && !routes) ||
        !layout_valid(layout) || (detailed && !detail_layout_valid(layout)))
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
        /* RTF_LLDATA/LLINFO entries describe link-layer neighbors, not
         * connected subnet routes. Preserve them as OTHER so strict route
         * isolation still refuses ambiguous egress; never grant LAN scope.
         * Restrict to the observed no-mask, AF_LINK, non-gateway form. */
        int neighbor=layout->rtf_lldata && layout->af_link &&
            (flags & layout->rtf_lldata) && !(flags & layout->rtf_gateway) &&
            !netmask.data && gateway.data && gateway.logical_len>=8 &&
            gateway.data[1]==layout->af_link && !is_default;
        if (neighbor)
            kind = NF_ROUTE_OTHER;
        else if (is_default)
            kind = NF_ROUTE_DEFAULT;
        else if ((flags & layout->rtf_gateway) != 0)
            kind = NF_ROUTE_GATEWAY_SPECIFIC;
        else
            kind = NF_ROUTE_CONNECTED;

        if (produced >= route_capacity)
            return NF_ROUTE_PARSE_OUTPUT_FULL;

        nf_route route = {
            .family = nfam,
            .kind = kind,
            .interface_id = index,
            .trusted_lan = 0,
            .mutable_by_native_backend = kind == NF_ROUTE_DEFAULT ? 1 : 0,
            .local_scope_verified = 0,
        };

        nf_route_network_detail detail = {0};
        if (detailed && kind == NF_ROUTE_CONNECTED) {
            pr = build_network_detail(
                &dst, &netmask, nfam, flags, layout, &detail);
            if (pr != NF_ROUTE_PARSE_OK)
                return pr;
        }

        routes[produced] = route;
        if (detailed)
            details[produced] = detail;
        ++produced;
        offset += msglen;
    }

    *route_count = produced;
    return NF_ROUTE_PARSE_OK;
}

nf_route_parse_result nf_parse_route_snapshot(
    const uint8_t *buffer,
    size_t length,
    const nf_route_wire_layout *layout,
    nf_route *routes,
    size_t route_capacity,
    size_t *route_count) {
    return parse_internal(
        buffer, length, layout, routes, NULL, route_capacity, route_count);
}

nf_route_parse_result nf_parse_route_snapshot_detailed(
    const uint8_t *buffer,
    size_t length,
    const nf_route_wire_layout *layout,
    nf_route *routes,
    nf_route_network_detail *details,
    size_t route_capacity,
    size_t *route_count) {
    if (!details && route_capacity)
        return NF_ROUTE_PARSE_BAD_LAYOUT;
    return parse_internal(
        buffer, length, layout, routes, details, route_capacity, route_count);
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
    case NF_ROUTE_PARSE_BAD_NETMASK: return "BAD_NETMASK";
    case NF_ROUTE_PARSE_NONCANONICAL_NETWORK: return "NONCANONICAL_NETWORK";
    case NF_ROUTE_PARSE_OUTPUT_FULL: return "OUTPUT_FULL";
    default: return "UNKNOWN";
    }
}
