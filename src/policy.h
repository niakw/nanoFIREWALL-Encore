#ifndef NANOFIREWALL_POLICY_H
#define NANOFIREWALL_POLICY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NF_AF_IPV4 = 4,
    NF_AF_IPV6 = 6
} nf_family;

typedef enum {
    NF_ROUTE_LOOPBACK = 0,
    NF_ROUTE_CONNECTED = 1,
    NF_ROUTE_DEFAULT = 2,
    NF_ROUTE_GATEWAY_SPECIFIC = 3,
    NF_ROUTE_OTHER = 4
} nf_route_kind;

typedef struct {
    nf_family family;
    nf_route_kind kind;
    uint32_t interface_id;
    uint8_t trusted_lan;
    uint8_t mutable_by_native_backend;
    uint8_t local_scope_verified;
} nf_route;

typedef struct {
    uint8_t ipv4_active;
    uint8_t ipv6_active;
    uint8_t ipv4_inventory_complete;
    uint8_t ipv6_inventory_complete;
    uint8_t multiple_routing_domains;
} nf_environment;

typedef enum {
    NF_PLAN_OK = 0,
    NF_PLAN_INCOMPLETE_INVENTORY,
    NF_PLAN_INCONSISTENT_FAMILY_STATE,
    NF_PLAN_UNSUPPORTED_FAMILY,
    NF_PLAN_UNTRUSTED_CONNECTED_ROUTE,
    NF_PLAN_UNVERIFIED_CONNECTED_SCOPE,
    NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE,
    NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN,
    NF_PLAN_MULTIPLE_DEFAULTS,
    NF_PLAN_NO_ROUTED_WAN_PATH_FOUND
} nf_plan_result;

typedef struct {
    size_t keep_routes;
    size_t remove_routes;
    size_t external_routes;
} nf_plan_summary;

nf_plan_result nf_plan_strict(const nf_environment *env,
                              const nf_route *routes,
                              size_t route_count,
                              nf_plan_summary *summary);
const char *nf_plan_result_name(nf_plan_result result);

#ifdef __cplusplus
}
#endif

#endif
