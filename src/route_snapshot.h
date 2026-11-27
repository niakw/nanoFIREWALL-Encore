#ifndef NANOFIREWALL_ROUTE_SNAPSHOT_H
#define NANOFIREWALL_ROUTE_SNAPSHOT_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t header_size;
    size_t off_msglen;
    size_t off_version;
    size_t off_type;
    size_t off_index;
    size_t off_flags;
    size_t off_addrs;
    size_t sockaddr_align;
    uint8_t version;
    uint8_t type_get;
    uint8_t af_ipv4;
    uint8_t af_ipv6;
    uint32_t rta_dst;
    uint32_t rta_gateway;
    uint32_t rta_netmask;
    uint32_t rta_known_mask;
    uint32_t rtf_gateway;
} nf_route_wire_layout;

typedef enum {
    NF_ROUTE_PARSE_OK = 0,
    NF_ROUTE_PARSE_BAD_LAYOUT,
    NF_ROUTE_PARSE_TRUNCATED,
    NF_ROUTE_PARSE_BAD_MESSAGE_LENGTH,
    NF_ROUTE_PARSE_BAD_VERSION,
    NF_ROUTE_PARSE_UNEXPECTED_TYPE,
    NF_ROUTE_PARSE_UNKNOWN_ADDRESS_BITS,
    NF_ROUTE_PARSE_BAD_SOCKADDR,
    NF_ROUTE_PARSE_MISSING_DESTINATION,
    NF_ROUTE_PARSE_UNSUPPORTED_FAMILY,
    NF_ROUTE_PARSE_OUTPUT_FULL
} nf_route_parse_result;

/*
 * Parse a native PF_ROUTE dump into the conservative policy representation.
 * No address bytes are copied to logs or retained. Connected routes are never
 * auto-trusted; only default routes are marked mutable at this stage.
 */
nf_route_parse_result nf_parse_route_snapshot(
    const uint8_t *buffer,
    size_t length,
    const nf_route_wire_layout *layout,
    nf_route *routes,
    size_t route_capacity,
    size_t *route_count);

const char *nf_route_parse_result_name(nf_route_parse_result result);

#endif
