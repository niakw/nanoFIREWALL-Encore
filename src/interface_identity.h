#ifndef NANOFIREWALL_INTERFACE_IDENTITY_H
#define NANOFIREWALL_INTERFACE_IDENTITY_H

#include "config.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char name[NF_CONFIG_INTERFACE_NAME_MAX + 1u];
    uint32_t native_interface_id;
    uint32_t route_ifindex;
    uint8_t present;
} nf_interface_identity;

typedef enum {
    NF_IDENTITY_OK = 0,
    NF_IDENTITY_BAD_NAME,
    NF_IDENTITY_BAD_ROUTE_IFINDEX,
    NF_IDENTITY_DUPLICATE_NAME,
    NF_IDENTITY_DUPLICATE_NATIVE_ID,
    NF_IDENTITY_DUPLICATE_ROUTE_IFINDEX,
    NF_IDENTITY_TRUSTED_NAME_NOT_FOUND,
    NF_IDENTITY_OUTPUT_FULL,
    NF_IDENTITY_ROUTE_IFINDEX_NOT_FOUND
} nf_identity_result;

nf_identity_result nf_identity_validate(const nf_interface_identity *items,
                                        size_t count);

nf_identity_result nf_resolve_trusted_route_ifindices(
    const nf_config *config,
    const nf_interface_identity *items,
    size_t count,
    uint32_t *route_ifindices,
    size_t capacity,
    size_t *out_count);

nf_identity_result nf_route_ifindex_to_native_id(
    const nf_interface_identity *items,
    size_t count,
    uint32_t route_ifindex,
    uint32_t *native_interface_id);

const char *nf_identity_result_name(nf_identity_result result);

#endif
