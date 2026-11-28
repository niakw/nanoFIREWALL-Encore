#include "snapshot_prepare.h"

#include "local_scope.h"
#include <stdlib.h>

nf_prepare_result nf_prepare_local_scope(
    nf_route *routes,
    nf_route_network_detail *details,
    size_t route_count,
    const nf_interface_meta *interfaces,
    size_t interface_count,
    const uint32_t *trusted_route_ifindices,
    size_t trusted_count,
    const nf_interface_address_record *addresses,
    size_t address_count) {
    if ((!routes && route_count) || (!details && route_count) ||
        (!interfaces && interface_count) ||
        (!trusted_route_ifindices && trusted_count) ||
        (!addresses && address_count))
        return NF_PREPARE_BAD_INPUT;

    nf_trust_result trust = nf_apply_interface_trust(
        routes, route_count,
        interfaces, interface_count,
        trusted_route_ifindices, trusted_count);
    if (trust != NF_TRUST_OK)
        return NF_PREPARE_TRUST_FAILED;

    nf_scope_evidence *evidence =
        calloc(route_count ? route_count : 1u, sizeof(*evidence));
    if (!evidence)
        return NF_PREPARE_SCOPE_BUILD_FAILED;

    size_t evidence_count = 0;
    nf_scope_build_result built = nf_build_scope_evidence(
        routes, details, route_count,
        addresses, address_count,
        evidence, route_count, &evidence_count);
    if (built != NF_SCOPE_BUILD_OK) {
        free(evidence);
        return NF_PREPARE_SCOPE_BUILD_FAILED;
    }

    nf_scope_result scoped = nf_apply_local_scope_evidence(
        routes, route_count, evidence, evidence_count);
    free(evidence);
    if (scoped != NF_SCOPE_OK)
        return NF_PREPARE_SCOPE_APPLY_FAILED;

    return NF_PREPARE_OK;
}

nf_prepare_result nf_prepare_snapshot(
    nf_route *routes, nf_route_network_detail *details, size_t route_count,
    const nf_interface_meta *interfaces, size_t interface_count,
    const uint32_t *trusted_route_ifindices, size_t trusted_count,
    const nf_interface_address_record *addresses, size_t address_count,
    uint32_t routing_domain_count, nf_environment *environment) {
    if(!environment)return NF_PREPARE_BAD_INPUT;
    nf_prepare_result local=nf_prepare_local_scope(routes,details,route_count,
        interfaces,interface_count,trusted_route_ifindices,trusted_count,addresses,address_count);
    if(local!=NF_PREPARE_OK)return local;
    nf_env_build_result env = nf_build_environment(
        routes, route_count,
        addresses, address_count,
        1, 1, 1, routing_domain_count,
        environment);
    if (env != NF_ENV_BUILD_OK)
        return NF_PREPARE_ENVIRONMENT_FAILED;

    return NF_PREPARE_OK;
}

const char *nf_prepare_result_name(nf_prepare_result result) {
    switch (result) {
    case NF_PREPARE_OK: return "OK";
    case NF_PREPARE_BAD_INPUT: return "BAD_INPUT";
    case NF_PREPARE_TRUST_FAILED: return "TRUST_FAILED";
    case NF_PREPARE_SCOPE_BUILD_FAILED: return "SCOPE_BUILD_FAILED";
    case NF_PREPARE_SCOPE_APPLY_FAILED: return "SCOPE_APPLY_FAILED";
    case NF_PREPARE_ENVIRONMENT_FAILED: return "ENVIRONMENT_FAILED";
    default: return "UNKNOWN";
    }
}
