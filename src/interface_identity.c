#include "interface_identity.h"
#include <string.h>

static int identity_name_valid(const char *name) {
    if (!name) return 0;
    size_t n = 0;
    while (n <= NF_CONFIG_INTERFACE_NAME_MAX && name[n] != '\0')
        ++n;
    return n > 0 && n <= NF_CONFIG_INTERFACE_NAME_MAX;
}

nf_identity_result nf_identity_validate(const nf_interface_identity *items,
                                        size_t count) {
    if (!items && count) return NF_IDENTITY_BAD_NAME;

    for (size_t i = 0; i < count; ++i) {
        if (!items[i].present) continue;
        if (!identity_name_valid(items[i].name))
            return NF_IDENTITY_BAD_NAME;
        /* Native Sony interface ID 0 is allowed; PF_ROUTE/if_nametoindex 0
         * is the failure/sentinel value and never a usable interface key. */
        if (items[i].route_ifindex == 0)
            return NF_IDENTITY_BAD_ROUTE_IFINDEX;

        for (size_t j = i + 1; j < count; ++j) {
            if (!items[j].present) continue;
            if (strcmp(items[i].name, items[j].name) == 0)
                return NF_IDENTITY_DUPLICATE_NAME;
            if (items[i].native_interface_id == items[j].native_interface_id)
                return NF_IDENTITY_DUPLICATE_NATIVE_ID;
            if (items[i].route_ifindex == items[j].route_ifindex)
                return NF_IDENTITY_DUPLICATE_ROUTE_IFINDEX;
        }
    }
    return NF_IDENTITY_OK;
}

nf_identity_result nf_resolve_trusted_route_ifindices(
    const nf_config *config,
    const nf_interface_identity *items,
    size_t count,
    uint32_t *route_ifindices,
    size_t capacity,
    size_t *out_count) {
    if (!config || !out_count || (!route_ifindices && capacity))
        return NF_IDENTITY_OUTPUT_FULL;

    *out_count = 0;
    nf_identity_result valid = nf_identity_validate(items, count);
    if (valid != NF_IDENTITY_OK)
        return valid;

    if (config->trusted_interface_count > capacity)
        return NF_IDENTITY_OUTPUT_FULL;

    for (size_t n = 0; n < config->trusted_interface_count; ++n) {
        const nf_interface_identity *found = NULL;
        for (size_t i = 0; i < count; ++i) {
            if (!items[i].present) continue;
            if (strcmp(config->trusted_interfaces[n], items[i].name) == 0) {
                found = &items[i];
                break;
            }
        }
        if (!found)
            return NF_IDENTITY_TRUSTED_NAME_NOT_FOUND;
        route_ifindices[(*out_count)++] = found->route_ifindex;
    }

    return NF_IDENTITY_OK;
}

nf_identity_result nf_route_ifindex_to_native_id(
    const nf_interface_identity *items,
    size_t count,
    uint32_t route_ifindex,
    uint32_t *native_interface_id) {
    if (!native_interface_id)
        return NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND;

    nf_identity_result valid = nf_identity_validate(items, count);
    if (valid != NF_IDENTITY_OK)
        return valid;

    for (size_t i = 0; i < count; ++i) {
        if (items[i].present && items[i].route_ifindex == route_ifindex) {
            *native_interface_id = items[i].native_interface_id;
            return NF_IDENTITY_OK;
        }
    }
    return NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND;
}

const char *nf_identity_result_name(nf_identity_result result) {
    switch (result) {
    case NF_IDENTITY_OK: return "OK";
    case NF_IDENTITY_BAD_NAME: return "BAD_NAME";
    case NF_IDENTITY_BAD_ROUTE_IFINDEX: return "BAD_ROUTE_IFINDEX";
    case NF_IDENTITY_DUPLICATE_NAME: return "DUPLICATE_NAME";
    case NF_IDENTITY_DUPLICATE_NATIVE_ID: return "DUPLICATE_NATIVE_ID";
    case NF_IDENTITY_DUPLICATE_ROUTE_IFINDEX: return "DUPLICATE_ROUTE_IFINDEX";
    case NF_IDENTITY_TRUSTED_NAME_NOT_FOUND: return "TRUSTED_NAME_NOT_FOUND";
    case NF_IDENTITY_OUTPUT_FULL: return "OUTPUT_FULL";
    case NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND: return "ROUTE_IFINDEX_NOT_FOUND";
    default: return "UNKNOWN";
    }
}
