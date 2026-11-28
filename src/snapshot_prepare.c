#include "snapshot_prepare.h"

#include "local_scope.h"
#include <stdlib.h>
#include <string.h>

static int private_prefix(nf_family family,const nf_route_network_detail *d) {
    if(!d->valid)return 0;
    const uint8_t *a=d->network;unsigned bits=d->prefix_length;
    if(family==NF_AF_IPV4&&bits<=32u)
        return (bits>=8u&&a[0]==10u)||
               (bits>=12u&&a[0]==172u&&(a[1]&0xf0u)==16u)||
               (bits>=16u&&a[0]==192u&&a[1]==168u)||
               (bits>=16u&&a[0]==169u&&a[1]==254u);
    if(family==NF_AF_IPV6&&bits<=128u)
        return (bits>=7u&&(a[0]&0xfeu)==0xfcu)||
               (bits>=10u&&a[0]==0xfeu&&(a[1]&0xc0u)==0x80u);
    return 0;
}

static int prefix_matches(const uint8_t *a,const uint8_t *b,unsigned bits) {
    unsigned bytes=bits/8u,rem=bits%8u;
    return !memcmp(a,b,bytes)&&(!rem||!((a[bytes]^b[bytes])&(0xffu<<(8u-rem))));
}

static nf_prepare_result prepare_local_scope(
    int automatic,
    nf_route *routes,
    nf_route_network_detail *details,
    size_t route_count,
    const nf_interface_meta *interfaces,
    size_t interface_count,
    const uint32_t *trusted_route_ifindices,
    size_t trusted_count,
    const nf_interface_address_record *addresses,
    size_t address_count) {
    if ((!routes && route_count) || (!details && route_count) ||
        (!interfaces && interface_count) ||
        (!trusted_route_ifindices && trusted_count) ||
        (!addresses && address_count))
        return NF_PREPARE_BAD_INPUT;

    nf_trust_result trust = nf_apply_interface_trust(
        routes, route_count,
        interfaces, interface_count,
        trusted_route_ifindices, trusted_count);
    if (trust != NF_TRUST_OK)
        return NF_PREPARE_TRUST_FAILED;

    if(automatic&&!trusted_count)for(size_t i=0;i<route_count;++i){
        nf_route *route=&routes[i];
        if(route->kind!=NF_ROUTE_CONNECTED||!private_prefix(route->family,&details[i]))continue;
        int usable=0;
        for(size_t j=0;j<interface_count;++j)
            if(interfaces[j].present&&interfaces[j].interface_id==route->interface_id&&
               interfaces[j].up&&!interfaces[j].loopback&&!interfaces[j].point_to_point)usable=1;
        if(!usable)continue;
        for(size_t j=0;j<address_count;++j){
            const nf_interface_address_record *a=&addresses[j];
            if(a->present&&a->family==route->family&&a->route_ifindex==route->interface_id&&
               a->prefix_length==details[i].prefix_length&&
               prefix_matches(a->address,details[i].network,a->prefix_length)){
                route->trusted_lan=1;break;
            }
        }
    }

    nf_scope_evidence *evidence =
        calloc(route_count ? route_count : 1u, sizeof(*evidence));
    if (!evidence)
        return NF_PREPARE_SCOPE_BUILD_FAILED;

    size_t evidence_count = 0;
    nf_scope_build_result built = nf_build_scope_evidence(
        routes, details, route_count,
        addresses, address_count,
        evidence, route_count, &evidence_count);
    if (built != NF_SCOPE_BUILD_OK) {
        free(evidence);
        return NF_PREPARE_SCOPE_BUILD_FAILED;
    }

    nf_scope_result scoped = nf_apply_local_scope_evidence(
        routes, route_count, evidence, evidence_count);
    free(evidence);
    if (scoped != NF_SCOPE_OK)
        return NF_PREPARE_SCOPE_APPLY_FAILED;

    return NF_PREPARE_OK;
}

nf_prepare_result nf_prepare_local_scope(nf_route *r,nf_route_network_detail *d,size_t n,
    const nf_interface_meta *i,size_t ni,const uint32_t *t,size_t nt,
    const nf_interface_address_record *a,size_t na) {
    return prepare_local_scope(0,r,d,n,i,ni,t,nt,a,na);
}
nf_prepare_result nf_prepare_packet_local_scope(nf_route *r,nf_route_network_detail *d,size_t n,
    const nf_interface_meta *i,size_t ni,const uint32_t *t,size_t nt,
    const nf_interface_address_record *a,size_t na) {
    return prepare_local_scope(1,r,d,n,i,ni,t,nt,a,na);
}

nf_prepare_result nf_prepare_snapshot(
    nf_route *routes, nf_route_network_detail *details, size_t route_count,
    const nf_interface_meta *interfaces, size_t interface_count,
    const uint32_t *trusted_route_ifindices, size_t trusted_count,
    const nf_interface_address_record *addresses, size_t address_count,
    uint32_t routing_domain_count, nf_environment *environment) {
    if(!environment)return NF_PREPARE_BAD_INPUT;
    nf_prepare_result local=nf_prepare_local_scope(routes,details,route_count,
        interfaces,interface_count,trusted_route_ifindices,trusted_count,addresses,address_count);
    if(local!=NF_PREPARE_OK)return local;
    nf_env_build_result env = nf_build_environment(
        routes, route_count,
        addresses, address_count,
        1, 1, 1, routing_domain_count,
        environment);
    if (env != NF_ENV_BUILD_OK)
        return NF_PREPARE_ENVIRONMENT_FAILED;

    return NF_PREPARE_OK;
}

const char *nf_prepare_result_name(nf_prepare_result result) {
    switch (result) {
    case NF_PREPARE_OK: return "OK";
    case NF_PREPARE_BAD_INPUT: return "BAD_INPUT";
    case NF_PREPARE_TRUST_FAILED: return "TRUST_FAILED";
    case NF_PREPARE_SCOPE_BUILD_FAILED: return "SCOPE_BUILD_FAILED";
    case NF_PREPARE_SCOPE_APPLY_FAILED: return "SCOPE_APPLY_FAILED";
    case NF_PREPARE_ENVIRONMENT_FAILED: return "ENVIRONMENT_FAILED";
    default: return "UNKNOWN";
    }
}
