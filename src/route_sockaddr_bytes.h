#ifndef NF_ROUTE_SOCKADDR_BYTES_H
#define NF_ROUTE_SOCKADDR_BYTES_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* BSD routing entries can be compact or full-size, zero-padded sockaddrs.
 * Refuse nonzero extension/scope bytes rather than silently truncating. */
static inline int nf_route_sockaddr_copy_address(const uint8_t *sa,
    size_t logical_len, size_t address_offset, uint8_t *out,
    size_t address_bytes, size_t struct_bytes) {
    if (!sa || !out || logical_len < 2u || address_offset < 2u ||
        address_bytes == 0u || address_bytes > 16u ||
        struct_bytes < address_offset + address_bytes ||
        logical_len > struct_bytes) return -1;
    memset(out, 0, address_bytes);
    if (logical_len <= address_offset) return 0;
    size_t available = logical_len - address_offset;
    size_t copy = available < address_bytes ? available : address_bytes;
    memcpy(out, sa + address_offset, copy);
    for (size_t i = address_bytes; i < available; ++i)
        if (sa[address_offset + i] != 0u) return -1;
    return 0;
}
#endif
