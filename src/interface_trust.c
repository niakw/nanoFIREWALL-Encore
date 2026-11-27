#include "interface_trust.h"

static const nf_interface_meta *find_interface(
    const nf_interface_meta *interfaces, size_t count, uint32_t id) {
    const nf_interface_meta *found = NULL;
    for (size_t i = 0; i < count; ++i) {
        if (!interfaces[i].present || interfaces[i].interface_id != id)
            continue;
        if (found)
            return NULL;
        found = &interfaces[i];
    }
    return found;
}

static int trusted_id(const uint32_t *ids, size_t count, uint32_t id) {
    for (size_t i = 0; i < count; ++i)
        if (ids[i] == id)
            return 1;
    return 0;
}

nf_trust_result nf_apply_interface_trust(
    nf_route *routes,
    size_t route_count,
    const nf_interface_meta *interfaces,
    size_t interface_count,
    const uint32_t *trusted_interface_ids,
    size_t trusted_count) {
    if ((!routes && route_count) || (!interfaces && interface_count) ||
        (!trusted_interface_ids && trusted_count))
        return NF_TRUST_MISSING_INTERFACE;

    for (size_t i = 0; i < interface_count; ++i) {
        if (!interfaces[i].present)
            continue;
        if (interfaces[i].interface_id == 0)
            return NF_TRUST_INVALID_INTERFACE_ID;
        for (size_t j = i + 1; j < interface_count; ++j)
            if (interfaces[j].present &&
                interfaces[i].interface_id == interfaces[j].interface_id)
                return NF_TRUST_DUPLICATE_INTERFACE;
    }

    for (size_t i = 0; i < trusted_count; ++i) {
        if (trusted_interface_ids[i] == 0)
            return NF_TRUST_INVALID_INTERFACE_ID;
        const nf_interface_meta *meta =
            find_interface(interfaces, interface_count, trusted_interface_ids[i]);
        if (!meta)
            return NF_TRUST_MISSING_INTERFACE;
        if (!meta->up)
            return NF_TRUST_INTERFACE_DOWN;
        if (meta->point_to_point)
            return NF_TRUST_POINT_TO_POINT;
        if (meta->loopback)
            return NF_TRUST_MISSING_INTERFACE;
        for (size_t j = i + 1; j < trusted_count; ++j)
            if (trusted_interface_ids[i] == trusted_interface_ids[j])
                return NF_TRUST_DUPLICATE_INTERFACE;
    }

    for (size_t i = 0; i < route_count; ++i) {
        nf_route *route = &routes[i];
        if (route->kind != NF_ROUTE_CONNECTED)
            continue;

        const nf_interface_meta *meta =
            find_interface(interfaces, interface_count, route->interface_id);
        if (!meta)
            return NF_TRUST_UNKNOWN_ROUTE_INTERFACE;

        route->trusted_lan = 0;
        if (meta->loopback) {
            route->kind = NF_ROUTE_LOOPBACK;
            route->trusted_lan = 1;
            continue;
        }

        if (trusted_id(trusted_interface_ids, trusted_count,
                       route->interface_id)) {
            if (!meta->up)
                return NF_TRUST_INTERFACE_DOWN;
            if (meta->point_to_point)
                return NF_TRUST_POINT_TO_POINT;
            route->trusted_lan = 1;
        }
    }

    return NF_TRUST_OK;
}

const char *nf_trust_result_name(nf_trust_result result) {
    switch (result) {
    case NF_TRUST_OK: return "OK";
    case NF_TRUST_MISSING_INTERFACE: return "MISSING_INTERFACE";
    case NF_TRUST_INVALID_INTERFACE_ID: return "INVALID_INTERFACE_ID";
    case NF_TRUST_INTERFACE_DOWN: return "INTERFACE_DOWN";
    case NF_TRUST_POINT_TO_POINT: return "POINT_TO_POINT";
    case NF_TRUST_DUPLICATE_INTERFACE: return "DUPLICATE_INTERFACE";
    case NF_TRUST_UNKNOWN_ROUTE_INTERFACE: return "UNKNOWN_ROUTE_INTERFACE";
    default: return "UNKNOWN";
    }
}
