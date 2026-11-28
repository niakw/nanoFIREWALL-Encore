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

static nf_materialize_result add_base_cidrs(
    nf_rule_set *set,const nf_firewall_policy *policy) {
    if(!policy->domain_database_loaded)return NF_MATERIALIZE_OK;
    if(policy->base_rule_start!=policy->filters.rule_count||
       (policy->base_cidr_count&&!policy->base_cidrs))
        return NF_MATERIALIZE_BAD_INPUT;
    nf_action action=policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT?
                     NF_ACTION_ALLOW:NF_ACTION_DENY;
    for(size_t i=0;i<policy->base_cidr_count;++i){
        const nf_cidr *cidr=&policy->base_cidrs[i];
        nf_filter_rule rule={0};
        rule.action=action;rule.direction=NF_DIR_OUT;rule.family=cidr->family;
        rule.protocol=NF_PROTO_ANY;rule.source.any=1;rule.source.family=NF_RULE_AF_ANY;
        rule.source_ports.any=1;rule.destination=*cidr;rule.destination_ports.any=1;rule.any_interface=1;
        nf_materialize_result result=add(set,&rule);
        if(result!=NF_MATERIALIZE_OK)return result;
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

static int compact_cidr_valid(const nf_cidr *c) {
    if(!c||c->any)return 0;
    unsigned bits=c->family==NF_RULE_AF_IPV4?32u:c->family==NF_RULE_AF_IPV6?128u:0u;
    if(!bits||!c->prefix_length||c->prefix_length>bits)return 0;
    for(unsigned i=c->prefix_length;i<128u;++i)
        if(c->address[i/8u]&(1u<<(7u-i%8u)))return 0;
    return 1;
}

static int compact_cidr_order(const void *left,const void *right) {
    const nf_cidr *a=left,*b=right;
    if(a->family!=b->family)return a->family<b->family?-1:1;
    int r=memcmp(a->address,b->address,16);
    if(r)return r;
    return (a->prefix_length>b->prefix_length)-(a->prefix_length<b->prefix_length);
}
static int compact_cidr_contains(const nf_cidr *a,const nf_cidr *b) {
    if(a->family!=b->family||a->prefix_length>b->prefix_length)return 0;
    size_t bytes=a->prefix_length/8u;unsigned rem=a->prefix_length%8u;
    if(memcmp(a->address,b->address,bytes))return 0;
    return !rem||!((a->address[bytes]^b->address[bytes])&(0xffu<<(8u-rem)));
}
static int compact_cidr_merge(nf_cidr *a,const nf_cidr *b) {
    if(a->family!=b->family||a->prefix_length!=b->prefix_length||a->prefix_length<=1u)return 0;
    unsigned bit=a->prefix_length-1u;size_t byte=bit/8u;unsigned mask=1u<<(7u-bit%8u);
    if((a->address[byte]&mask)||!(b->address[byte]&mask))return 0;
    nf_cidr parent=*a;--parent.prefix_length;
    if(!compact_cidr_contains(&parent,b))return 0;
    *a=parent;return 1;
}
static size_t compact_cidr_table(nf_cidr *table,size_t count) {
    if(!count)return 0;
    qsort(table,count,sizeof(*table),compact_cidr_order);
    size_t out=0;
    for(size_t i=0;i<count;++i){
        nf_cidr item=table[i];
        if(out&&compact_cidr_contains(&table[out-1u],&item))continue;
        table[out++]=item;
        while(out>1u&&compact_cidr_merge(&table[out-2u],&table[out-1u]))--out;
    }
    return out;
}

nf_materialize_result nf_materialize_policy_fixed(
    const nf_firewall_policy *policy,
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    nf_rule_set *fixed) {
    if(!policy||!fixed||(!routes&&route_count)||(!details&&route_count)||
       !policy->domain_database_loaded||
       (policy->runtime.mode!=NF_MODE_BLOCK_INTERNET_EXCEPT&&
        policy->runtime.mode!=NF_MODE_ALLOW_INTERNET_EXCEPT)||
       policy->base_rule_start!=policy->filters.rule_count)
        return NF_MATERIALIZE_BAD_INPUT;

    nf_rule_set candidate;
    nf_rule_set_init(&candidate,policy->filters.default_in,policy->filters.default_out);
    for(size_t i=0;i<route_count;++i){
        const nf_route *route=&routes[i];
        int local=route->kind==NF_ROUTE_LOOPBACK||
                  (route->kind==NF_ROUTE_CONNECTED&&route->trusted_lan&&route->local_scope_verified);
        if(!local)continue;
        nf_materialize_result result=add_local_pair(&candidate,route,&details[i]);
        if(result!=NF_MATERIALIZE_OK){nf_rule_set_free(&candidate);return result;}
    }
    if(policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT&&policy->allow_domains.count){
        nf_materialize_result result=add_nanodns_upstream_rules(&candidate);
        if(result!=NF_MATERIALIZE_OK){nf_rule_set_free(&candidate);return result;}
    }
    nf_materialize_result result=add_policy_rules(&candidate,&policy->filters);
    if(result!=NF_MATERIALIZE_OK){nf_rule_set_free(&candidate);return result;}
    *fixed=candidate;return NF_MATERIALIZE_OK;
}

nf_materialize_result nf_materialize_policy_table(
    const nf_firewall_policy *policy,
    const nf_route *routes,
    const nf_route_network_detail *details,
    size_t route_count,
    const nf_dynamic_ipset *dynamic_ips,
    uint64_t now_ms,
    nf_rule_set *fixed,
    nf_cidr **entries,
    size_t *entry_count,
    nf_action *table_action) {
    if(!policy||!fixed||!entries||!entry_count||!table_action||
       (!routes&&route_count)||(!details&&route_count)||
       !policy->domain_database_loaded||
       (policy->runtime.mode!=NF_MODE_BLOCK_INTERNET_EXCEPT&&
        policy->runtime.mode!=NF_MODE_ALLOW_INTERNET_EXCEPT)||
       policy->base_rule_start!=policy->filters.rule_count||
       (policy->base_cidr_count&&!policy->base_cidrs)||
       (dynamic_ips&&dynamic_ips->count&&(!dynamic_ips->items||dynamic_ips->count>NF_DYNAMIC_IP_MAX)))
        return NF_MATERIALIZE_BAD_INPUT;

    nf_rule_set candidate={0};
    nf_materialize_result fixed_result=nf_materialize_policy_fixed(
        policy,routes,details,route_count,&candidate);
    if(fixed_result!=NF_MATERIALIZE_OK)return fixed_result;

    nf_cidr *table=NULL;
    size_t used=0, dynamic_count=dynamic_ips?dynamic_ips->count:0;
    if(policy->base_cidr_count>SIZE_MAX-dynamic_count)goto bad;
    size_t capacity=policy->base_cidr_count+dynamic_count;
    if(capacity){
        table=calloc(capacity,sizeof(*table));
        if(!table)goto oom;
    }

    for(size_t i=0;i<policy->base_cidr_count;++i){
        if(!compact_cidr_valid(&policy->base_cidrs[i]))goto bad_candidate;
        table[used++]=policy->base_cidrs[i];
    }

    if(dynamic_ips)for(size_t i=0;i<dynamic_ips->count;++i){
        const nf_dynamic_ip *item=&dynamic_ips->items[i];
        if(item->expires_at_ms<=now_ms||!nf_policy_custom_eligible(policy,item->domain_index))
            continue;
        nf_cidr cidr={0};
        cidr.family=item->family;
        cidr.prefix_length=item->family==NF_RULE_AF_IPV4?32u:
                           item->family==NF_RULE_AF_IPV6?128u:0u;
        if(!cidr.prefix_length)goto bad_candidate;
        memcpy(cidr.address,item->address,item->family==NF_RULE_AF_IPV4?4u:16u);
        if(!compact_cidr_valid(&cidr))goto bad_candidate;
        table[used++]=cidr;
    }

    used=compact_cidr_table(table,used);
    if(used>NF_CIDR_TABLE_MAX_ENTRIES)goto bad_candidate;
    *fixed=candidate;*entries=table;*entry_count=used;
    *table_action=policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT?
                  NF_ACTION_ALLOW:NF_ACTION_DENY;
    return NF_MATERIALIZE_OK;
bad_candidate:
    nf_rule_set_free(&candidate);free(table);return NF_MATERIALIZE_BAD_INPUT;
bad:
    nf_rule_set_free(&candidate);free(table);return NF_MATERIALIZE_BAD_INPUT;
oom:
    nf_rule_set_free(&candidate);return NF_MATERIALIZE_OOM;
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
    if(policy->domain_database_loaded){
        result=add_base_cidrs(&candidate,policy);
        if(result!=NF_MATERIALIZE_OK){
            nf_rule_set_free(&candidate);
            return result;
        }
    }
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
