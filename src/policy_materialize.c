#include "policy_materialize.h"

#include <string.h>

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
    nf_action action) {
    if (!dynamic_ips)
        return NF_MATERIALIZE_OK;

    for (size_t i = 0; i < dynamic_ips->count; ++i) {
        const nf_dynamic_ip *item = &dynamic_ips->items[i];
        if (item->expires_at_ms <= now_ms)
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

        nf_materialize_result result = add(set, &rule);
        if (result != NF_MATERIALIZE_OK)
            return result;
    }
    return NF_MATERIALIZE_OK;
}

nf_materialize_result nf_materialize_policy(
    const nf_firewall_policy *policy,
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_dynamic_ipset *dynamic_ips,
    uint64_t now_ms,
    nf_rule_set *effective) {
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

    nf_materialize_result result =
        add_policy_rules(&candidate, &policy->filters);
    if (result != NF_MATERIALIZE_OK) {
        nf_rule_set_free(&candidate);
        return result;
    }

    if (policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ||
        policy->runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT) {
        nf_action dynamic_action =
            policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ?
            NF_ACTION_ALLOW : NF_ACTION_DENY;
        result = add_dynamic_ips(&candidate, dynamic_ips, now_ms,
                                 dynamic_action);
        if (result != NF_MATERIALIZE_OK) {
            nf_rule_set_free(&candidate);
            return result;
        }
    }

    *effective = candidate;
    return NF_MATERIALIZE_OK;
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
