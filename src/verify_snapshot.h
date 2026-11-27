#ifndef NANOFIREWALL_VERIFY_SNAPSHOT_H
#define NANOFIREWALL_VERIFY_SNAPSHOT_H

#include "policy.h"
#include <stddef.h>

typedef enum {
    NF_VERIFY_OK = 0,
    NF_VERIFY_INCOMPLETE,
    NF_VERIFY_INCONSISTENT_FAMILY_STATE,
    NF_VERIFY_UNSUPPORTED_FAMILY,
    NF_VERIFY_ROUTED_WAN_PATH_PRESENT,
    NF_VERIFY_UNSAFE_CONNECTED_PATH,
    NF_VERIFY_UNSUPPORTED_ROUTING_DOMAIN
} nf_verify_result;

/*
 * Verify a FRESH, fully classified route snapshot after enforcement.
 * This never mutates routes. A snapshot is isolated only when the strict
 * planner sees no WAN path at all and every connected path has explicit
 * interface trust plus route-specific local-scope proof.
 */
nf_verify_result nf_verify_route_isolated_snapshot(
    const nf_environment *env,
    const nf_route *routes,
    size_t route_count);

const char *nf_verify_result_name(nf_verify_result result);

#endif
