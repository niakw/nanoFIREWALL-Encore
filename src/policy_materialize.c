#include "policy_materialize.h"

#include <string.h>
#include <stdlib.h>

static nf_materialize_result add(nf_rule_set *set,
                                 const nf_filter_rule *rule) {
    nf_rule_result result = nf_rule_set_add(set, rule);
    if (result == NF_RULE_TOO_MANY)
        return NF_MATERIALIZE_TOO_MANY_RULES;
    if (result != NF_RULE_OK)
        return NF_MATERIALIZE_OOM;
    return NF_MATERIALIZE_OK;
}

static nf_cidr cidr_from_detail(nf_family family,
                                const nf_route_network_detail *detail) {
    nf_cidr cidr;
    memset(&cidr, 0, sizeof(cidr));
    cidr.family = family == NF_AF_IPV4 ?
                  NF_RULE_AF_IPV4 : NF_RULE_AF_IPV6;
    cidr.prefix_length = detail->prefix_length;
    memcpy(cidr.address, detail->network,
           cidr.family == NF_RULE_AF_IPV4 ? 4u : 16u);
    return cidr;
}

static nf_materialize_result add_local_pair(
    nf_rule_set *set,
    const nf_route *route,
    const nf_route_network_detail *detail) {
    if (!detail->valid)
        return NF_MATERIALIZE_UNPROVEN_LOCAL_ROUTE;

    nf_cidr network = cidr_from_detail(route->family, detail);

    nf_filter_rule out;
    memset(&out, 0, sizeof(out));
    out.action = NF_ACTION_ALLOW;
    out.direction = NF_DIR_OUT;
    out.family = network.family;
    out.protocol = NF_PROTO_ANY;
    out.source.any = 1;
    out.source.family = NF_RULE_AF_ANY;
    out.source_ports.any = 1;
    out.destination = network;
    out.destination_ports.any = 1;
    out.any_interface = 1;

    nf_materialize_result result = add(set, &out);
    if (result != NF_MATERIALIZE_OK)
        return result;

    nf_filter_rule in = out;
    in.direction = NF_DIR_IN;
    in.source = network;
    memset(&in.destination, 0, sizeof(in.destination));
    in.destination.any = 1;
    in.destination.family = NF_RULE_AF_ANY;
    return add(set, &in);
}

static nf_materialize_result add_nanodns_upstream_rules(
    nf_rule_set *set) {
    static const uint8_t upstreams[][4] = {
        {76,76,2,0},
        {76,76,10,0},
        {94,140,14,140},
        {94,140,14,141},
    };

    for (size_t i = 0; i < sizeof(upstreams) / sizeof(upstreams[0]); ++i) {
        nf_filter_rule rule;
        memset(&rule, 0, sizeof(rule));
        rule.action = NF_ACTION_ALLOW;
        rule.direction = NF_DIR_OUT;
        rule.family = NF_RULE_AF_IPV4;
        rule.protocol = NF_PROTO_UDP;
        rule.source.any = 1;
        rule.source.family = NF_RULE_AF_ANY;
        rule.source_ports.any = 1;
        rule.destination.family = NF_RULE_AF_IPV4;
        rule.destination.prefix_length = 32;
        memcpy(rule.destination.address, upstreams[i], 4);
        rule.destination_ports.first = 53;
        rule.destination_ports.last = 53;
        rule.any_interface = 1;

        nf_materialize_result result = add(set, &rule);
        if (result != NF_MATERIALIZE_OK)
            return result;
    }
    return NF_MATERIALIZE_OK;
}

static nf_materialize_result add_policy_rules(
    nf_rule_set *set,
    const nf_rule_set *source) {
    for (size_t i = 0; i < source->rule_count; ++i) {
        nf_materialize_result result = add(set, &source->rules[i]);
        if (result != NF_MATERIALIZE_OK)
            return result;
    }
    return NF_MATERIALIZE_OK;
}

static nf_materialize_result add_dynamic_ips(
    nf_rule_set *set,
    const nf_dynamic_ipset *dynamic_ips,
    uint64_t now_ms,
    nf_action action,const nf_firewall_policy *policy) {
    if (!dynamic_ips || !dynamic_ips->count)
        return NF_MATERIALIZE_OK;
    if (!dynamic_ips->items || dynamic_ips->count>NF_DYNAMIC_IP_MAX)
        return NF_MATERIALIZE_BAD_INPUT;

    /* Index only live eligible custom addresses. Slots reference the
     * materialized rules by index, so rule-set reallocations are safe. */
    size_t slots=1;
    while(slots<dynamic_ips->count*2u)slots*=2u;
    size_t *index=calloc(slots,sizeof(*index));
    if(!index)return NF_MATERIALIZE_OOM;
    nf_materialize_result result=NF_MATERIALIZE_OK;
    for (size_t i = 0; i < dynamic_ips->count; ++i) {
        const nf_dynamic_ip *item = &dynamic_ips->items[i];
        if (item->expires_at_ms <= now_ms ||
            (policy->domain_database_loaded&&!nf_policy_custom_eligible(policy,item->domain_index)))
            continue;

        nf_filter_rule rule;
        memset(&rule, 0, sizeof(rule));
        rule.action = action;
        rule.direction = NF_DIR_OUT;
        rule.family = item->family;
        rule.protocol = NF_PROTO_ANY;
        rule.source.any = 1;
        rule.source.family = NF_RULE_AF_ANY;
        rule.source_ports.any = 1;
        rule.destination.family = item->family;
        rule.destination.prefix_length =
            item->family == NF_RULE_AF_IPV4 ? 32u : 128u;
        memcpy(rule.destination.address, item->address,
               item->family == NF_RULE_AF_IPV4 ? 4u : 16u);
        rule.destination_ports.any = 1;
        rule.any_interface = 1;

        uint32_t hash=(UINT32_C(2166136261)^(uint32_t)rule.family)*UINT32_C(16777619);
        for(size_t j=0;j<16u;++j)
            hash=(hash^rule.destination.address[j])*UINT32_C(16777619);
        size_t slot=(size_t)hash&(slots-1u);
        while(index[slot]){
            const nf_filter_rule *prior=&set->rules[index[slot]-1u];
            if(prior->family==rule.family&&!memcmp(prior->destination.address,rule.destination.address,16))break;
            slot=(slot+1u)&(slots-1u);
        }
        if(index[slot])continue;
        result=add(set,&rule);
        if(result!=NF_MATERIALIZE_OK)break;
        index[slot]=set->rule_count;
    }
    free(index);
    return result;
}

nf_materialize_result nf_materialize_policy_split(
    const nf_firewall_policy *policy,
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_dynamic_ipset *dynamic_ips,
    uint64_t now_ms,
    nf_rule_set *effective,size_t *static_count) {
    if (!policy || !effective ||
        (!routes && route_count) || (!details && route_count))
        return NF_MATERIALIZE_BAD_INPUT;

    nf_rule_set candidate;
    nf_rule_set_init(&candidate,
                     policy->filters.default_in,
                     policy->filters.default_out);

    if (policy->runtime.mode == NF_MODE_RULES) {
        nf_materialize_result result =
            add_policy_rules(&candidate, &policy->filters);
        if (result != NF_MATERIALIZE_OK) {
            nf_rule_set_free(&candidate);
            return result;
        }
        if(static_count)*static_count=candidate.rule_count;
        *effective = candidate;
        return NF_MATERIALIZE_OK;
    }

    if (policy->runtime.mode != NF_MODE_OBSERVE) {
        for (size_t i = 0; i < route_count; ++i) {
            const nf_route *route = &routes[i];
            int local = route->kind == NF_ROUTE_LOOPBACK ||
                        (route->kind == NF_ROUTE_CONNECTED &&
                         route->trusted_lan &&
                         route->local_scope_verified);
            if (!local)
                continue;
            nf_materialize_result result =
                add_local_pair(&candidate, route, &details[i]);
            if (result != NF_MATERIALIZE_OK) {
                nf_rule_set_free(&candidate);
                return result;
            }
        }
    }

    nf_materialize_result result = NF_MATERIALIZE_OK;

    /*
     * Domain-backed BLOCK mode needs nanoDNS to remain able to resolve exact
     * concrete names. Permit only nanoDNS-Encore's current unfiltered UDP/53
     * upstreams; this does not authorize subsequent web connections.
     */
    if (policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT &&
        policy->allow_domains.count != 0) {
        result = add_nanodns_upstream_rules(&candidate);
        if (result != NF_MATERIALIZE_OK) {
            nf_rule_set_free(&candidate);
            return result;
        }
    }

    size_t prefix=candidate.rule_count;
    result = add_policy_rules(&candidate, &policy->filters);
    if (result != NF_MATERIALIZE_OK) {
        nf_rule_set_free(&candidate);
        return result;
    }

    if(static_count)*static_count=policy->domain_database_loaded?prefix+policy->base_rule_start:candidate.rule_count;
    if (policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ||
        policy->runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT) {
        nf_action dynamic_action =
            policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ?
            NF_ACTION_ALLOW : NF_ACTION_DENY;
        result = add_dynamic_ips(&candidate, dynamic_ips, now_ms,
                                 dynamic_action,policy);
        if (result != NF_MATERIALIZE_OK) {
            nf_rule_set_free(&candidate);
            return result;
        }
    }

    *effective = candidate;
    return NF_MATERIALIZE_OK;
}

nf_materialize_result nf_materialize_policy(const nf_firewall_policy *p,const nf_route *r,const nf_route_network_detail *d,size_t n,const nf_dynamic_ipset *ips,uint64_t now,nf_rule_set *out) {
    return nf_materialize_policy_split(p,r,d,n,ips,now,out,NULL);
}

const char *nf_materialize_result_name(nf_materialize_result result) {
    switch (result) {
    case NF_MATERIALIZE_OK: return "OK";
    case NF_MATERIALIZE_BAD_INPUT: return "BAD_INPUT";
    case NF_MATERIALIZE_UNPROVEN_LOCAL_ROUTE:
        return "UNPROVEN_LOCAL_ROUTE";
    case NF_MATERIALIZE_TOO_MANY_RULES: return "TOO_MANY_RULES";
    case NF_MATERIALIZE_OOM: return "OOM";
    default: return "UNKNOWN";
    }
}
