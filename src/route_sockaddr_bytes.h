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
/*
 * A full BSD sockaddr_in6 can carry a nonzero sin6_scope_id in its final
 * four bytes. This is legitimate only for an interface-scoped destination,
 * not for a public IPv6 address. The scope is never part of the CIDR used
 * for ownership or deletion. Netmasks still require a zero tail.
 */
static inline int nf_route_sockaddr_copy_ipv6_destination(
    const uint8_t *sa, size_t logical_len, size_t address_offset,
    uint8_t out[16], size_t struct_bytes) {
    if (nf_route_sockaddr_copy_address(sa,logical_len,address_offset,
                                      out,16u,struct_bytes)==0)
        return 0;
    if (!sa || !out || address_offset < 2u ||
        struct_bytes != address_offset + 20u ||
        logical_len != struct_bytes)
        return -1;
    const uint8_t *ip=sa+address_offset;
    int local_link=(ip[0]==0xfeu && (ip[1]&0xc0u)==0x80u);
    int local_multicast=(ip[0]==0xffu &&
                         (ip[1]&0x0fu)>=1u && (ip[1]&0x0fu)<=5u);
    if (!local_link && !local_multicast)
        return -1;
    int has_scope=0;
    for(size_t i=0;i<4u;++i)
        if(sa[address_offset+16u+i]!=0u)has_scope=1;
    if(!has_scope)return -1;
    memcpy(out,ip,16u);
    return 0;
}
#endif
