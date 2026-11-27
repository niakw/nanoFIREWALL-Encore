#include "environment_builder.h"
#include <string.h>

static int supported_family(nf_family family) {
    return family == NF_AF_IPV4 || family == NF_AF_IPV6;
}

nf_env_build_result nf_build_environment(
    const nf_route *routes,
    size_t route_count,
    const nf_interface_address_record *addresses,
    size_t address_count,
    int ipv4_route_snapshot_complete,
    int ipv6_route_snapshot_complete,
    int address_snapshot_complete,
    uint32_t routing_domain_count,
    nf_environment *env) {
    if (!env || (!routes && route_count) || (!addresses && address_count))
        return NF_ENV_BUILD_BAD_INPUT;

    memset(env, 0, sizeof(*env));

    if (!ipv4_route_snapshot_complete || !ipv6_route_snapshot_complete)
        return NF_ENV_BUILD_INCOMPLETE_ROUTE_SNAPSHOT;
    if (!address_snapshot_complete)
        return NF_ENV_BUILD_INCOMPLETE_ADDRESS_SNAPSHOT;
    if (routing_domain_count == 0)
        return NF_ENV_BUILD_UNKNOWN_ROUTING_DOMAIN;

    for (size_t i = 0; i < route_count; ++i) {
        if (!supported_family(routes[i].family))
            return NF_ENV_BUILD_UNSUPPORTED_FAMILY;
        if (routes[i].family == NF_AF_IPV4)
            env->ipv4_active = 1;
        else
            env->ipv6_active = 1;
    }

    for (size_t i = 0; i < address_count; ++i) {
        const nf_interface_address_record *record = &addresses[i];
        if (!record->present)
            continue;
        if (!supported_family(record->family))
            return NF_ENV_BUILD_UNSUPPORTED_FAMILY;
        if (record->route_ifindex == 0)
            return NF_ENV_BUILD_INVALID_ADDRESS_RECORD;
        if ((record->family == NF_AF_IPV4 && record->prefix_length > 32) ||
            (record->family == NF_AF_IPV6 && record->prefix_length > 128))
            return NF_ENV_BUILD_INVALID_ADDRESS_RECORD;
        if (record->family == NF_AF_IPV4)
            env->ipv4_active = 1;
        else
            env->ipv6_active = 1;
    }

    env->ipv4_inventory_complete = 1;
    env->ipv6_inventory_complete = 1;
    env->multiple_routing_domains = routing_domain_count > 1 ? 1 : 0;
    return NF_ENV_BUILD_OK;
}

const char *nf_env_build_result_name(nf_env_build_result result) {
    switch (result) {
    case NF_ENV_BUILD_OK: return "OK";
    case NF_ENV_BUILD_BAD_INPUT: return "BAD_INPUT";
    case NF_ENV_BUILD_INCOMPLETE_ROUTE_SNAPSHOT:
        return "INCOMPLETE_ROUTE_SNAPSHOT";
    case NF_ENV_BUILD_INCOMPLETE_ADDRESS_SNAPSHOT:
        return "INCOMPLETE_ADDRESS_SNAPSHOT";
    case NF_ENV_BUILD_UNSUPPORTED_FAMILY: return "UNSUPPORTED_FAMILY";
    case NF_ENV_BUILD_INVALID_ADDRESS_RECORD: return "INVALID_ADDRESS_RECORD";
    case NF_ENV_BUILD_UNKNOWN_ROUTING_DOMAIN:
        return "UNKNOWN_ROUTING_DOMAIN";
    default: return "UNKNOWN";
    }
}
