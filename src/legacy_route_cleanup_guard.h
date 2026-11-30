#ifndef NF_LEGACY_ROUTE_CLEANUP_GUARD_H
#define NF_LEGACY_ROUTE_CLEANUP_GUARD_H
#include <stdint.h>

/* Historical nanoFirewall PF_ROUTE reject routes used a loopback gateway,
 * RTF_PROTO1/REJECT/STATIC/GATEWAY/UP and (for full-host CIDRs) RTF_HOST.
 * This is a strict whitelist, not a claim of cryptographic ownership.
 * Unknown route bits, non-loopback interfaces and non-public CIDRs fail closed. */
static inline int nf_legacy_route_cleanup_allowed(
    uint32_t observed_flags, uint32_t owner_flags, uint32_t up_flag,
    uint32_t host_flag, unsigned observed_ifindex, unsigned loopback_ifindex,
    unsigned prefix_bits, unsigned family_bits, int public_target) {
    if (!public_target || !observed_ifindex || !loopback_ifindex ||
        observed_ifindex != loopback_ifindex ||
        !prefix_bits || !family_bits || prefix_bits > family_bits)
        return 0;
    uint32_t allowed_flags = owner_flags | up_flag | host_flag;
    if ((observed_flags & owner_flags) != owner_flags ||
        (observed_flags & up_flag) != up_flag ||
        (observed_flags & ~allowed_flags) != 0u)
        return 0;
    int host = (observed_flags & host_flag) != 0u;
    return host == (prefix_bits == family_bits);
}
#endif
