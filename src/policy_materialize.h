#ifndef NANOFIREWALL_POLICY_MATERIALIZE_H
#define NANOFIREWALL_POLICY_MATERIALIZE_H

#include "dynamic_ipset.h"
#include "policy_file.h"
#include "route_snapshot.h"
#include <stddef.h>
#include <stdint.h>

typedef enum {
    NF_MATERIALIZE_OK = 0,
    NF_MATERIALIZE_BAD_INPUT,
    NF_MATERIALIZE_UNPROVEN_LOCAL_ROUTE,
    NF_MATERIALIZE_TOO_MANY_RULES,
    NF_MATERIALIZE_OOM
} nf_materialize_result;

/*
 * Builds the effective packet policy:
 *   simple profiles: proven LAN allows -> user CIDRs -> live DNS IP set
 *                    -> profile defaults
 *   advanced rules: exact user rule order/defaults, no implicit LAN rewrite.
 */
nf_materialize_result nf_materialize_policy(
    const nf_firewall_policy *policy,
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_dynamic_ipset *dynamic_ips,
    uint64_t now_ms,
    nf_rule_set *effective);

nf_materialize_result nf_materialize_policy_split(const nf_firewall_policy *,const nf_route *,const nf_route_network_detail *,size_t,const nf_dynamic_ipset *,uint64_t,nf_rule_set *,size_t *static_count);

/* Database-backed fixed prefix: LAN, nanoDNS bootstrap and explicit static
 * user rules only. No official/custom address-table allocation occurs. */
nf_materialize_result nf_materialize_policy_fixed(
    const nf_firewall_policy *,const nf_route *,const nf_route_network_detail *,
    size_t,nf_rule_set *);

/* Database-backed fast path: materialize true fixed rules and return the
 * official+custom destination set as compact CIDRs for native table use. */
nf_materialize_result nf_materialize_policy_table(
    const nf_firewall_policy *,const nf_route *,const nf_route_network_detail *,
    size_t,const nf_dynamic_ipset *,uint64_t,nf_rule_set *,
    nf_cidr **,size_t *,nf_action *);

const char *nf_materialize_result_name(nf_materialize_result result);

#endif
