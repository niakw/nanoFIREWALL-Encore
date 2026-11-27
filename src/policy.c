#include "policy.h"

static int family_supported(nf_family family) {
    return family == NF_AF_IPV4 || family == NF_AF_IPV6;
}

static int family_active(const nf_environment *env, nf_family family) {
    return family == NF_AF_IPV4 ? env->ipv4_active : env->ipv6_active;
}

static int family_complete(const nf_environment *env, nf_family family) {
    return family == NF_AF_IPV4 ? env->ipv4_inventory_complete : env->ipv6_inventory_complete;
}

nf_plan_result nf_plan_strict(const nf_environment *env,
                              const nf_route *routes,
                              size_t route_count,
                              nf_plan_summary *summary) {
    nf_plan_summary local = {0, 0, 0};
    int seen_default_v4 = 0;
    int seen_default_v6 = 0;

    if (!env || (!routes && route_count))
        return NF_PLAN_INCOMPLETE_INVENTORY;
    if (env->multiple_routing_domains)
        return NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN;
    if ((env->ipv4_active && !env->ipv4_inventory_complete) ||
        (env->ipv6_active && !env->ipv6_inventory_complete))
        return NF_PLAN_INCOMPLETE_INVENTORY;

    for (size_t i = 0; i < route_count; ++i) {
        const nf_route *r = &routes[i];

        if (!family_supported(r->family))
            return NF_PLAN_UNSUPPORTED_FAMILY;
        if (!family_active(env, r->family))
            return NF_PLAN_INCONSISTENT_FAMILY_STATE;
        if (!family_complete(env, r->family))
            return NF_PLAN_INCOMPLETE_INVENTORY;

        switch (r->kind) {
        case NF_ROUTE_LOOPBACK:
            local.keep_routes++;
            break;
        case NF_ROUTE_CONNECTED:
            /*
             * Never infer "LAN" from RFC1918/ULA alone. A route is kept only
             * after discovery/configuration has explicitly classified it as a
             * trusted local path.
             */
            if (!r->trusted_lan)
                return NF_PLAN_UNTRUSTED_CONNECTED_ROUTE;
            if (!r->local_scope_verified)
                return NF_PLAN_UNVERIFIED_CONNECTED_SCOPE;
            local.keep_routes++;
            break;
        case NF_ROUTE_DEFAULT: {
            int *seen = r->family == NF_AF_IPV4 ?
                        &seen_default_v4 : &seen_default_v6;
            if (*seen)
                return NF_PLAN_MULTIPLE_DEFAULTS;
            *seen = 1;
            local.external_routes++;
            if (!r->mutable_by_native_backend)
                return NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE;
            local.remove_routes++;
            break;
        }
        case NF_ROUTE_GATEWAY_SPECIFIC:
        case NF_ROUTE_OTHER:
            /*
             * Removing only default routes is not sufficient when a more
             * specific egress path exists. Until the typed native backend can
             * safely own/restore such a route, strict mode must refuse to
             * claim isolation.
             */
            local.external_routes++;
            return NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE;
        default:
            return NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE;
        }
    }

    if (local.external_routes == 0)
        return NF_PLAN_NO_ROUTED_WAN_PATH_FOUND;

    if (summary)
        *summary = local;
    return NF_PLAN_OK;
}

const char *nf_plan_result_name(nf_plan_result result) {
    switch (result) {
    case NF_PLAN_OK: return "OK";
    case NF_PLAN_INCOMPLETE_INVENTORY: return "INCOMPLETE_INVENTORY";
    case NF_PLAN_INCONSISTENT_FAMILY_STATE: return "INCONSISTENT_FAMILY_STATE";
    case NF_PLAN_UNSUPPORTED_FAMILY: return "UNSUPPORTED_FAMILY";
    case NF_PLAN_UNTRUSTED_CONNECTED_ROUTE: return "UNTRUSTED_CONNECTED_ROUTE";
    case NF_PLAN_UNVERIFIED_CONNECTED_SCOPE: return "UNVERIFIED_CONNECTED_SCOPE";
    case NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE: return "UNSUPPORTED_EXTERNAL_ROUTE";
    case NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN: return "UNSUPPORTED_ROUTING_DOMAIN";
    case NF_PLAN_MULTIPLE_DEFAULTS: return "MULTIPLE_DEFAULTS";
    case NF_PLAN_NO_ROUTED_WAN_PATH_FOUND: return "NO_WAN_PATH_FOUND";
    default: return "UNKNOWN";
    }
}
