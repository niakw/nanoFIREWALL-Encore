#include "filter_caps.h"

static int has(uint32_t caps,uint32_t bit){return (caps&bit)==bit;}
static int default_supported(nf_action action,uint32_t caps){
    if(action==NF_ACTION_ALLOW)return has(caps,NF_FILTER_CAP_DEFAULT_ALLOW);
    if(action==NF_ACTION_DENY)return has(caps,NF_FILTER_CAP_DEFAULT_DENY);
    return 0;
}
static int full_prefix(const nf_cidr *c){
    if(c->any)return 1;
    return (c->family==NF_RULE_AF_IPV4&&c->prefix_length==32)||
           (c->family==NF_RULE_AF_IPV6&&c->prefix_length==128);
}
static nf_filter_compile_result family_supported(nf_rule_family family,uint32_t caps){
    if(family==NF_RULE_AF_IPV4)
        return has(caps,NF_FILTER_CAP_IPV4)?NF_FILTER_COMPILE_OK:NF_FILTER_COMPILE_FAMILY_UNSUPPORTED;
    if(family==NF_RULE_AF_IPV6)
        return has(caps,NF_FILTER_CAP_IPV6)?NF_FILTER_COMPILE_OK:NF_FILTER_COMPILE_FAMILY_UNSUPPORTED;
    if(family==NF_RULE_AF_ANY)
        return has(caps,NF_FILTER_CAP_IPV4|NF_FILTER_CAP_IPV6)?NF_FILTER_COMPILE_OK:NF_FILTER_COMPILE_FAMILY_UNSUPPORTED;
    return NF_FILTER_COMPILE_BAD_POLICY;
}
nf_filter_compile_result nf_filter_policy_supported(const nf_rule_set *set,const nf_filter_backend_caps *backend){
    if(!set||!backend)return NF_FILTER_COMPILE_BAD_POLICY;
    uint32_t caps=backend->capabilities;
    if(!default_supported(set->default_in,caps)||!default_supported(set->default_out,caps))
        return NF_FILTER_COMPILE_DEFAULT_UNSUPPORTED;
    if(set->rule_count>1&&!has(caps,NF_FILTER_CAP_ORDERED_RULES))
        return NF_FILTER_COMPILE_ORDER_UNSUPPORTED;
    for(size_t i=0;i<set->rule_count;++i){
        const nf_filter_rule *r=&set->rules[i];
        if(r->direction==NF_DIR_IN&&!has(caps,NF_FILTER_CAP_INBOUND))
            return NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED;
        if(r->direction==NF_DIR_OUT&&!has(caps,NF_FILTER_CAP_OUTBOUND))
            return NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED;
        nf_filter_compile_result fr=family_supported(r->family,caps);
        if(fr!=NF_FILTER_COMPILE_OK)return fr;
        if(!r->source.any){fr=family_supported(r->source.family,caps);if(fr!=NF_FILTER_COMPILE_OK)return fr;}
        if(!r->destination.any){fr=family_supported(r->destination.family,caps);if(fr!=NF_FILTER_COMPILE_OK)return fr;}
        if(r->protocol!=NF_PROTO_ANY&&!has(caps,NF_FILTER_CAP_PROTOCOL))
            return NF_FILTER_COMPILE_PROTOCOL_UNSUPPORTED;
        if((!r->source_ports.any||!r->destination_ports.any)&&!has(caps,NF_FILTER_CAP_PORTS))
            return NF_FILTER_COMPILE_PORT_UNSUPPORTED;
        if((!full_prefix(&r->source)||!full_prefix(&r->destination))&&!has(caps,NF_FILTER_CAP_PREFIX))
            return NF_FILTER_COMPILE_PREFIX_UNSUPPORTED;
        if(!r->any_interface&&!has(caps,NF_FILTER_CAP_INTERFACE))
            return NF_FILTER_COMPILE_INTERFACE_UNSUPPORTED;
    }
    return NF_FILTER_COMPILE_OK;
}
nf_filter_compile_result nf_filter_table_supported(
    const nf_cidr *entries,size_t count,const nf_filter_backend_caps *backend){
    if(!backend||(count&&!entries))return NF_FILTER_COMPILE_BAD_POLICY;
    uint32_t caps=backend->capabilities;
    if(count&&!has(caps,NF_FILTER_CAP_INBOUND|NF_FILTER_CAP_OUTBOUND))
        return NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED;
    if(count&&!has(caps,NF_FILTER_CAP_ORDERED_RULES))
        return NF_FILTER_COMPILE_ORDER_UNSUPPORTED;
    for(size_t i=0;i<count;++i){
        const nf_cidr *c=&entries[i];
        if(c->any||!c->prefix_length)return NF_FILTER_COMPILE_BAD_POLICY;
        nf_filter_compile_result fr=family_supported(c->family,caps);
        if(fr!=NF_FILTER_COMPILE_OK)return fr;
        unsigned bits=c->family==NF_RULE_AF_IPV4?32u:c->family==NF_RULE_AF_IPV6?128u:0u;
        if(!bits||c->prefix_length>bits)return NF_FILTER_COMPILE_BAD_POLICY;
        for(unsigned bit=c->prefix_length;bit<128u;++bit)
            if(c->address[bit/8u]&(1u<<(7u-bit%8u)))return NF_FILTER_COMPILE_BAD_POLICY;
        if(!full_prefix(c)&&!has(caps,NF_FILTER_CAP_PREFIX))
            return NF_FILTER_COMPILE_PREFIX_UNSUPPORTED;
    }
    return NF_FILTER_COMPILE_OK;
}
const char *nf_filter_compile_result_name(nf_filter_compile_result r){
    switch(r){
    case NF_FILTER_COMPILE_OK:return"OK";case NF_FILTER_COMPILE_BAD_POLICY:return"BAD_POLICY";
    case NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED:return"DIRECTION_UNSUPPORTED";
    case NF_FILTER_COMPILE_FAMILY_UNSUPPORTED:return"FAMILY_UNSUPPORTED";
    case NF_FILTER_COMPILE_PROTOCOL_UNSUPPORTED:return"PROTOCOL_UNSUPPORTED";
    case NF_FILTER_COMPILE_PORT_UNSUPPORTED:return"PORT_UNSUPPORTED";
    case NF_FILTER_COMPILE_PREFIX_UNSUPPORTED:return"PREFIX_UNSUPPORTED";
    case NF_FILTER_COMPILE_INTERFACE_UNSUPPORTED:return"INTERFACE_UNSUPPORTED";
    case NF_FILTER_COMPILE_ORDER_UNSUPPORTED:return"ORDER_UNSUPPORTED";
    case NF_FILTER_COMPILE_DEFAULT_UNSUPPORTED:return"DEFAULT_UNSUPPORTED";
    default:return"UNKNOWN";}
}
