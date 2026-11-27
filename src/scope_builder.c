#include "scope_builder.h"
#include <string.h>

static size_t family_bytes(nf_family family) {
    if (family == NF_AF_IPV4) return 4;
    if (family == NF_AF_IPV6) return 16;
    return 0;
}

static int address_in_prefix(const uint8_t *network,
                             const uint8_t *address,
                             size_t bytes,
                             uint8_t prefix_length) {
    unsigned bits_left = prefix_length;
    if ((unsigned)prefix_length > bytes * 8u)
        return 0;

    for (size_t i = 0; i < bytes; ++i) {
        unsigned used = bits_left >= 8u ? 8u : bits_left;
        uint8_t mask = used == 0 ? 0 :
            (uint8_t)(0xffu << (8u - used));
        if ((network[i] & mask) != (address[i] & mask))
            return 0;
        bits_left = bits_left > used ? bits_left - used : 0;
    }
    return 1;
}

nf_scope_build_result nf_build_scope_evidence(
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_interface_address_record *addresses,
    size_t address_count,
    nf_scope_evidence *evidence,
    size_t evidence_capacity,
    size_t *evidence_count) {
    size_t produced = 0;

    if (evidence_count)
        *evidence_count = 0;
    if (!evidence_count || (!routes && route_count) ||
        (!details && route_count) || (!addresses && address_count) ||
        (!evidence && evidence_capacity))
        return NF_SCOPE_BUILD_BAD_INPUT;

    for (size_t i = 0; i < route_count; ++i) {
        const nf_route *route = &routes[i];

        if (route->kind != NF_ROUTE_CONNECTED || !route->trusted_lan)
            continue;
        if (!details[i].valid || family_bytes(route->family) == 0)
            return NF_SCOPE_BUILD_MISSING_ROUTE_DETAIL;

        size_t bytes = family_bytes(route->family);
        if (details[i].prefix_length > bytes * 8u)
            return NF_SCOPE_BUILD_BAD_ADDRESS_PREFIX;

        const nf_interface_address_record *match = NULL;
        for (size_t j = 0; j < address_count; ++j) {
            if (!addresses[j].present ||
                addresses[j].family != route->family ||
                addresses[j].route_ifindex != route->interface_id)
                continue;
            if (addresses[j].prefix_length > bytes * 8u)
                return NF_SCOPE_BUILD_BAD_ADDRESS_PREFIX;
            if (addresses[j].prefix_length != details[i].prefix_length)
                continue;
            if (!address_in_prefix(details[i].network, addresses[j].address,
                                   bytes, details[i].prefix_length))
                continue;
            if (!match || memcmp(addresses[j].address, match->address, bytes) < 0)
                match = &addresses[j];
        }
        if (!match)
            return NF_SCOPE_BUILD_NO_MATCHING_INTERFACE_ADDRESS;
        if (produced >= evidence_capacity)
            return NF_SCOPE_BUILD_OUTPUT_FULL;

        nf_scope_evidence *out = &evidence[produced++];
        memset(out, 0, sizeof(*out));
        out->route_index = i;
        out->family = route->family;
        out->interface_id = route->interface_id;
        memcpy(out->network, details[i].network, bytes);
        memcpy(out->interface_address, match->address, bytes);
        out->prefix_length = details[i].prefix_length;
    }

    *evidence_count = produced;
    return NF_SCOPE_BUILD_OK;
}

const char *nf_scope_build_result_name(nf_scope_build_result result) {
    switch (result) {
    case NF_SCOPE_BUILD_OK: return "OK";
    case NF_SCOPE_BUILD_BAD_INPUT: return "BAD_INPUT";
    case NF_SCOPE_BUILD_BAD_ADDRESS_PREFIX: return "BAD_ADDRESS_PREFIX";
    case NF_SCOPE_BUILD_MISSING_ROUTE_DETAIL: return "MISSING_ROUTE_DETAIL";
    case NF_SCOPE_BUILD_NO_MATCHING_INTERFACE_ADDRESS:
        return "NO_MATCHING_INTERFACE_ADDRESS";
    case NF_SCOPE_BUILD_OUTPUT_FULL: return "OUTPUT_FULL";
    default: return "UNKNOWN";
    }
}
