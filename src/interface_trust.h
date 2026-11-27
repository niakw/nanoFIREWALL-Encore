#ifndef NANOFIREWALL_INTERFACE_TRUST_H
#define NANOFIREWALL_INTERFACE_TRUST_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t interface_id;
    uint8_t present;
    uint8_t up;
    uint8_t loopback;
    uint8_t point_to_point;
} nf_interface_meta;

typedef enum {
    NF_TRUST_OK = 0,
    NF_TRUST_MISSING_INTERFACE,
    NF_TRUST_INVALID_INTERFACE_ID,
    NF_TRUST_INTERFACE_DOWN,
    NF_TRUST_POINT_TO_POINT,
    NF_TRUST_DUPLICATE_INTERFACE,
    NF_TRUST_UNKNOWN_ROUTE_INTERFACE
} nf_trust_result;

/*
 * Classify connected routes using independently discovered interface
 * metadata. Loopback routes are always local. Other connected routes are
 * eligible for trust only when their interface ID was explicitly resolved from a
 * configured trusted interface name. This function does NOT prove the route's
 * address scope; strict mode additionally requires route-specific prefix/address
 * correlation through local_scope.
 */
nf_trust_result nf_apply_interface_trust(
    nf_route *routes,
    size_t route_count,
    const nf_interface_meta *interfaces,
    size_t interface_count,
    const uint32_t *trusted_interface_ids,
    size_t trusted_count);

const char *nf_trust_result_name(nf_trust_result result);

#endif
