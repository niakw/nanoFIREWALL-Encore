#include "interface_addresses.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>

static int mask_prefix(const uint8_t *mask, size_t bytes, uint8_t *prefix) {
    unsigned count = 0;
    int saw_zero = 0;

    for (size_t i = 0; i < bytes; ++i) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            int one = (mask[i] & (uint8_t)(0x80u >> bit)) != 0;
            if (one) {
                if (saw_zero)
                    return -1;
                ++count;
            } else {
                saw_zero = 1;
            }
        }
    }

    *prefix = (uint8_t)count;
    return 0;
}

nf_address_result nf_interface_address_from_sockaddrs(
    uint32_t route_ifindex,
    const struct sockaddr *address,
    const struct sockaddr *netmask,
    nf_interface_address_record *record) {
    if (!route_ifindex || !address || !netmask || !record)
        return NF_ADDR_BAD_INPUT;

    memset(record, 0, sizeof(*record));

    if (address->sa_family == AF_INET) {
        if (netmask->sa_family != AF_INET)
            return NF_ADDR_BAD_NETMASK;
        const struct sockaddr_in *a =
            (const struct sockaddr_in *)(const void *)address;
        const struct sockaddr_in *m =
            (const struct sockaddr_in *)(const void *)netmask;
        memcpy(record->address, &a->sin_addr, 4);
        uint8_t mask[4];
        memcpy(mask, &m->sin_addr, 4);
        if (mask_prefix(mask, sizeof(mask), &record->prefix_length) != 0)
            return NF_ADDR_BAD_NETMASK;
        record->family = NF_AF_IPV4;
    } else if (address->sa_family == AF_INET6) {
        if (netmask->sa_family != AF_INET6)
            return NF_ADDR_BAD_NETMASK;
        const struct sockaddr_in6 *a =
            (const struct sockaddr_in6 *)(const void *)address;
        const struct sockaddr_in6 *m =
            (const struct sockaddr_in6 *)(const void *)netmask;
        memcpy(record->address, &a->sin6_addr, 16);
        uint8_t mask[16];
        memcpy(mask, &m->sin6_addr, 16);
        if (mask_prefix(mask, sizeof(mask), &record->prefix_length) != 0)
            return NF_ADDR_BAD_NETMASK;
        record->family = NF_AF_IPV6;
    } else {
        return NF_ADDR_SKIP_UNSUPPORTED;
    }

    record->route_ifindex = route_ifindex;
    record->present = 1;
    return NF_ADDR_OK;
}

static int same_record(const nf_interface_address_record *a,
                       const nf_interface_address_record *b) {
    size_t bytes = a->family == NF_AF_IPV4 ? 4u : 16u;
    return a->present && b->present &&
           a->family == b->family &&
           a->route_ifindex == b->route_ifindex &&
           a->prefix_length == b->prefix_length &&
           memcmp(a->address, b->address, bytes) == 0;
}

nf_address_result nf_collect_interface_address_records(
    nf_interface_address_record *records,
    size_t capacity,
    size_t *count) {
    if (count)
        *count = 0;
    if (!count || (!records && capacity))
        return NF_ADDR_BAD_INPUT;

    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0)
        return NF_ADDR_GETIFADDRS_FAILED;

    size_t produced = 0;
    nf_address_result result = NF_ADDR_OK;

    for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr || !ifa->ifa_netmask)
            continue;
        if (ifa->ifa_addr->sa_family != AF_INET &&
            ifa->ifa_addr->sa_family != AF_INET6)
            continue;

        unsigned int index = if_nametoindex(ifa->ifa_name);
        if (index == 0) {
            result = NF_ADDR_IFINDEX_FAILED;
            break;
        }

        nf_interface_address_record candidate;
        result = nf_interface_address_from_sockaddrs(
            index, ifa->ifa_addr, ifa->ifa_netmask, &candidate);
        if (result == NF_ADDR_SKIP_UNSUPPORTED) {
            result = NF_ADDR_OK;
            continue;
        }
        if (result != NF_ADDR_OK)
            break;

        int duplicate = 0;
        for (size_t i = 0; i < produced; ++i) {
            if (same_record(&records[i], &candidate)) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;

        if (produced >= capacity) {
            result = NF_ADDR_OUTPUT_FULL;
            break;
        }
        records[produced++] = candidate;
    }

    freeifaddrs(list);
    if (result == NF_ADDR_OK)
        *count = produced;
    else
        *count = 0;
    return result;
}

const char *nf_address_result_name(nf_address_result result) {
    switch (result) {
    case NF_ADDR_OK: return "OK";
    case NF_ADDR_SKIP_UNSUPPORTED: return "SKIP_UNSUPPORTED";
    case NF_ADDR_BAD_INPUT: return "BAD_INPUT";
    case NF_ADDR_BAD_NETMASK: return "BAD_NETMASK";
    case NF_ADDR_OUTPUT_FULL: return "OUTPUT_FULL";
    case NF_ADDR_GETIFADDRS_FAILED: return "GETIFADDRS_FAILED";
    case NF_ADDR_IFINDEX_FAILED: return "IFINDEX_FAILED";
    default: return "UNKNOWN";
    }
}
