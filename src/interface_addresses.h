#ifndef NANOFIREWALL_INTERFACE_ADDRESSES_H
#define NANOFIREWALL_INTERFACE_ADDRESSES_H

#include "scope_builder.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum {
    NF_ADDR_OK = 0,
    NF_ADDR_SKIP_UNSUPPORTED,
    NF_ADDR_BAD_INPUT,
    NF_ADDR_BAD_NETMASK,
    NF_ADDR_OUTPUT_FULL,
    NF_ADDR_GETIFADDRS_FAILED,
    NF_ADDR_IFINDEX_FAILED
} nf_address_result;

/*
 * Convert one address/netmask pair into private scope evidence. No logging.
 * The netmask must be contiguous and match the address family.
 */
nf_address_result nf_interface_address_from_sockaddrs(
    uint32_t route_ifindex,
    const struct sockaddr *address,
    const struct sockaddr *netmask,
    nf_interface_address_record *record);

/*
 * Read current interface addresses through getifaddrs(). Records remain
 * caller-owned private memory and contain no interface names.
 */
nf_address_result nf_collect_interface_address_records(
    nf_interface_address_record *records,
    size_t capacity,
    size_t *count);

const char *nf_address_result_name(nf_address_result result);

#endif
