#include "verify_snapshot.h"

nf_verify_result nf_verify_route_isolated_snapshot(
    const nf_environment *env,
    const nf_route *routes,
    size_t route_count) {
    nf_plan_result plan = nf_plan_strict(env, routes, route_count, NULL);

    switch (plan) {
    case NF_PLAN_NO_ROUTED_WAN_PATH_FOUND:
        return NF_VERIFY_OK;
    case NF_PLAN_INCOMPLETE_INVENTORY:
        return NF_VERIFY_INCOMPLETE;
    case NF_PLAN_INCONSISTENT_FAMILY_STATE:
        return NF_VERIFY_INCONSISTENT_FAMILY_STATE;
    case NF_PLAN_UNSUPPORTED_FAMILY:
        return NF_VERIFY_UNSUPPORTED_FAMILY;
    case NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN:
        return NF_VERIFY_UNSUPPORTED_ROUTING_DOMAIN;
    case NF_PLAN_UNTRUSTED_CONNECTED_ROUTE:
    case NF_PLAN_UNVERIFIED_CONNECTED_SCOPE:
        return NF_VERIFY_UNSAFE_CONNECTED_PATH;
    case NF_PLAN_OK:
    case NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE:
    case NF_PLAN_MULTIPLE_DEFAULTS:
    default:
        return NF_VERIFY_ROUTED_WAN_PATH_PRESENT;
    }
}

const char *nf_verify_result_name(nf_verify_result result) {
    switch (result) {
    case NF_VERIFY_OK: return "OK";
    case NF_VERIFY_INCOMPLETE: return "INCOMPLETE";
    case NF_VERIFY_INCONSISTENT_FAMILY_STATE:
        return "INCONSISTENT_FAMILY_STATE";
    case NF_VERIFY_UNSUPPORTED_FAMILY: return "UNSUPPORTED_FAMILY";
    case NF_VERIFY_ROUTED_WAN_PATH_PRESENT: return "WAN_PATH_PRESENT";
    case NF_VERIFY_UNSAFE_CONNECTED_PATH: return "UNSAFE_CONNECTED_PATH";
    case NF_VERIFY_UNSUPPORTED_ROUTING_DOMAIN:
        return "UNSUPPORTED_ROUTING_DOMAIN";
    default: return "UNKNOWN";
    }
}
