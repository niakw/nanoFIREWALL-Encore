#ifndef NANOFIREWALL_ROUTE_PREFLIGHT_H
#define NANOFIREWALL_ROUTE_PREFLIGHT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Portable, side-effect-free admission of one family's fresh PF_ROUTE state.
 *
 * A native default-route delete API without an interface selector cannot
 * safely choose among multiple defaults. Nor is removing just a default
 * sufficient when a more-specific external gateway route still exists.
 * Interface ID must come from the route itself, never a hardcoded Wi-Fi name.
 */
typedef enum {
    NF_ROUTE_PREFLIGHT_ABSENT = 0,
    NF_ROUTE_PREFLIGHT_REMOVE,
    NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY,
    NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS,
    NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE
} nf_route_preflight_decision;

static inline nf_route_preflight_decision nf_route_preflight_check(
    size_t default_count, size_t gateway_specific_count, uint32_t default_ifindex) {
    if (gateway_specific_count)
        return NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY;
    if (default_count > 1u)
        return NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS;
    if (!default_count)
        return NF_ROUTE_PREFLIGHT_ABSENT;
    if (!default_ifindex)
        return NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE;
    return NF_ROUTE_PREFLIGHT_REMOVE;
}

static inline const char *nf_route_preflight_name(nf_route_preflight_decision d) {
    switch (d) {
    case NF_ROUTE_PREFLIGHT_ABSENT: return "NO_DEFAULT";
    case NF_ROUTE_PREFLIGHT_REMOVE: return "ONE_DEFAULT";
    case NF_ROUTE_PREFLIGHT_ESCAPING_GATEWAY: return "GATEWAY_SPECIFIC_ESCAPE";
    case NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS: return "MULTIPLE_DEFAULTS";
    case NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE: return "UNKNOWN_INTERFACE";
    default: return "INVALID_DECISION";
    }
}

#endif
