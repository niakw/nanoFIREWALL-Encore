#ifndef NANOFIREWALL_LOCAL_SCOPE_H
#define NANOFIREWALL_LOCAL_SCOPE_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
    NF_SCOPE_OK = 0,
    NF_SCOPE_BAD_ROUTE,
    NF_SCOPE_BAD_FAMILY,
    NF_SCOPE_BAD_PREFIX,
    NF_SCOPE_NONCANONICAL_NETWORK,
    NF_SCOPE_ADDRESS_OUTSIDE_NETWORK,
    NF_SCOPE_DUPLICATE_EVIDENCE
} nf_scope_result;

typedef struct {
    size_t route_index;
    nf_family family;
    uint32_t interface_id;
    uint8_t network[16];
    uint8_t interface_address[16];
    uint8_t prefix_length;
} nf_scope_evidence;

/*
 * Correlate a connected route with an address actually assigned to the same
 * interface. No address bytes are logged or retained by nf_route. Explicit
 * interface trust alone is not sufficient for strict mode.
 */
nf_scope_result nf_apply_local_scope_evidence(
    nf_route *routes,
    size_t route_count,
    const nf_scope_evidence *evidence,
    size_t evidence_count);

const char *nf_scope_result_name(nf_scope_result result);

#endif
