#ifndef NANOFIREWALL_SCOPE_BUILDER_H
#define NANOFIREWALL_SCOPE_BUILDER_H

#include "local_scope.h"
#include "route_snapshot.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    nf_family family;
    uint32_t route_ifindex;
    uint8_t address[16];
    uint8_t prefix_length;
    uint8_t present;
} nf_interface_address_record;

typedef enum {
    NF_SCOPE_BUILD_OK = 0,
    NF_SCOPE_BUILD_BAD_INPUT,
    NF_SCOPE_BUILD_BAD_ADDRESS_PREFIX,
    NF_SCOPE_BUILD_MISSING_ROUTE_DETAIL,
    NF_SCOPE_BUILD_NO_MATCHING_INTERFACE_ADDRESS,
    NF_SCOPE_BUILD_OUTPUT_FULL
} nf_scope_build_result;

/*
 * Build route-specific scope evidence for trusted connected routes.
 * Address bytes stay in caller-owned private records/evidence and are not
 * copied into nf_route or logged by this module.
 */
nf_scope_build_result nf_build_scope_evidence(
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_interface_address_record *addresses,
    size_t address_count,
    nf_scope_evidence *evidence,
    size_t evidence_capacity,
    size_t *evidence_count);

const char *nf_scope_build_result_name(nf_scope_build_result result);

#endif
