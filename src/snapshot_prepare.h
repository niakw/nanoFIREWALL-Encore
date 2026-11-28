#ifndef NANOFIREWALL_SNAPSHOT_PREPARE_H
#define NANOFIREWALL_SNAPSHOT_PREPARE_H

#include "environment_builder.h"
#include "interface_trust.h"
#include "route_snapshot.h"
#include "scope_builder.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
    NF_PREPARE_OK = 0,
    NF_PREPARE_BAD_INPUT,
    NF_PREPARE_TRUST_FAILED,
    NF_PREPARE_SCOPE_BUILD_FAILED,
    NF_PREPARE_SCOPE_APPLY_FAILED,
    NF_PREPARE_ENVIRONMENT_FAILED
} nf_prepare_result;

/*
 * Mutates routes only by applying trust/local-scope flags. Address bytes stay
 * in caller-owned private evidence and are never copied into nf_route.
 */
/* Scope evidence only: does not assert complete routing-domain inventory. */
nf_prepare_result nf_prepare_local_scope(
    nf_route *, nf_route_network_detail *, size_t,
    const nf_interface_meta *, size_t, const uint32_t *, size_t,
    const nf_interface_address_record *, size_t);

/* Packet path only: without explicit interfaces, admit proven private on-link prefixes. */
nf_prepare_result nf_prepare_packet_local_scope(
    nf_route *, nf_route_network_detail *, size_t,
    const nf_interface_meta *, size_t, const uint32_t *, size_t,
    const nf_interface_address_record *, size_t);

nf_prepare_result nf_prepare_snapshot(
    nf_route *routes,
    nf_route_network_detail *details,
    size_t route_count,
    const nf_interface_meta *interfaces,
    size_t interface_count,
    const uint32_t *trusted_route_ifindices,
    size_t trusted_count,
    const nf_interface_address_record *addresses,
    size_t address_count,
    uint32_t routing_domain_count,
    nf_environment *environment);

const char *nf_prepare_result_name(nf_prepare_result result);

#endif
