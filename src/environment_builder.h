#ifndef NANOFIREWALL_ENVIRONMENT_BUILDER_H
#define NANOFIREWALL_ENVIRONMENT_BUILDER_H

#include "policy.h"
#include "scope_builder.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
    NF_ENV_BUILD_OK = 0,
    NF_ENV_BUILD_BAD_INPUT,
    NF_ENV_BUILD_INCOMPLETE_ROUTE_SNAPSHOT,
    NF_ENV_BUILD_INCOMPLETE_ADDRESS_SNAPSHOT,
    NF_ENV_BUILD_UNSUPPORTED_FAMILY,
    NF_ENV_BUILD_INVALID_ADDRESS_RECORD,
    NF_ENV_BUILD_UNKNOWN_ROUTING_DOMAIN
} nf_env_build_result;

/*
 * Derive active IP families only from complete read-only evidence.
 * A family is active when either a route or a present interface address exists
 * for it. Both IPv4 and IPv6 route snapshots plus the interface-address
 * snapshot must have completed successfully before strict mode can proceed.
 *
 * routing_domain_count must be known and >=1. Values >1 are preserved into
 * env->multiple_routing_domains so the strict planner rejects them.
 */
nf_env_build_result nf_build_environment(
    const nf_route *routes,
    size_t route_count,
    const nf_interface_address_record *addresses,
    size_t address_count,
    int ipv4_route_snapshot_complete,
    int ipv6_route_snapshot_complete,
    int address_snapshot_complete,
    uint32_t routing_domain_count,
    nf_environment *env);

const char *nf_env_build_result_name(nf_env_build_result result);

#endif
