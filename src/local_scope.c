#include "local_scope.h"
#include <string.h>

static size_t family_bytes(nf_family family) {
    if (family == NF_AF_IPV4) return 4;
    if (family == NF_AF_IPV6) return 16;
    return 0;
}

static int bit_mask(unsigned bits) {
    return bits == 0 ? 0 : (0xff << (8 - bits)) & 0xff;
}

static int canonical_and_contains(const nf_scope_evidence *e) {
    size_t bytes = family_bytes(e->family);
    unsigned max_bits = (unsigned)(bytes * 8u);
    if (!bytes || e->prefix_length > max_bits)
        return -1;

    for (size_t i = 0; i < bytes; ++i) {
        unsigned start = (unsigned)(i * 8u);
        unsigned remaining = e->prefix_length > start ?
                             (unsigned)e->prefix_length - start : 0u;
        unsigned used = remaining >= 8u ? 8u : remaining;
        uint8_t mask = (uint8_t)bit_mask(used);
        if ((e->network[i] & (uint8_t)~mask) != 0)
            return -2;
        if ((e->interface_address[i] & mask) != e->network[i])
            return -3;
    }
    return 0;
}

nf_scope_result nf_apply_local_scope_evidence(
    nf_route *routes,
    size_t route_count,
    const nf_scope_evidence *evidence,
    size_t evidence_count) {
    if ((!routes && route_count) || (!evidence && evidence_count))
        return NF_SCOPE_BAD_ROUTE;

    for (size_t i = 0; i < route_count; ++i)
        routes[i].local_scope_verified = 0;

    for (size_t i = 0; i < evidence_count; ++i) {
        const nf_scope_evidence *e = &evidence[i];
        if (e->route_index >= route_count)
            return NF_SCOPE_BAD_ROUTE;
        nf_route *route = &routes[e->route_index];
        if (route->kind != NF_ROUTE_CONNECTED ||
            route->interface_id != e->interface_id)
            return NF_SCOPE_BAD_ROUTE;
        if (route->family != e->family || family_bytes(e->family) == 0)
            return NF_SCOPE_BAD_FAMILY;

        for (size_t j = 0; j < i; ++j)
            if (evidence[j].route_index == e->route_index)
                return NF_SCOPE_DUPLICATE_EVIDENCE;

        int relation = canonical_and_contains(e);
        if (relation == -1) return NF_SCOPE_BAD_PREFIX;
        if (relation == -2) return NF_SCOPE_NONCANONICAL_NETWORK;
        if (relation == -3) return NF_SCOPE_ADDRESS_OUTSIDE_NETWORK;

        route->local_scope_verified = 1;
    }
    return NF_SCOPE_OK;
}

const char *nf_scope_result_name(nf_scope_result result) {
    switch (result) {
    case NF_SCOPE_OK: return "OK";
    case NF_SCOPE_BAD_ROUTE: return "BAD_ROUTE";
    case NF_SCOPE_BAD_FAMILY: return "BAD_FAMILY";
    case NF_SCOPE_BAD_PREFIX: return "BAD_PREFIX";
    case NF_SCOPE_NONCANONICAL_NETWORK: return "NONCANONICAL_NETWORK";
    case NF_SCOPE_ADDRESS_OUTSIDE_NETWORK: return "ADDRESS_OUTSIDE_NETWORK";
    case NF_SCOPE_DUPLICATE_EVIDENCE: return "DUPLICATE_EVIDENCE";
    default: return "UNKNOWN";
    }
}
