#include "../src/local_scope.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void ipv4_prefix_correlation(void) {
    nf_route route = {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,0};
    nf_scope_evidence e = {.route_index=0,.family=NF_AF_IPV4,.interface_id=2,.prefix_length=24};
    uint8_t net[4]={192,168,50,0}, addr[4]={192,168,50,42};
    memcpy(e.network,net,4); memcpy(e.interface_address,addr,4);
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_OK);
    assert(route.local_scope_verified==1);
}

static void ipv6_prefix_correlation(void) {
    nf_route route = {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,0};
    nf_scope_evidence e = {.route_index=0,.family=NF_AF_IPV6,.interface_id=7,.prefix_length=64};
    uint8_t net[16]={0x20,0x01,0x0d,0xb8,0x12,0x34,0x56,0x78};
    uint8_t addr[16]={0x20,0x01,0x0d,0xb8,0x12,0x34,0x56,0x78,0,0,0,0,0,0,0,9};
    memcpy(e.network,net,16); memcpy(e.interface_address,addr,16);
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_OK);
    assert(route.local_scope_verified==1);
}

static void wrong_or_noncanonical_scope_fails_closed(void) {
    nf_route route = {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1};
    nf_scope_evidence e = {.route_index=0,.family=NF_AF_IPV4,.interface_id=2,.prefix_length=24};
    uint8_t badnet[4]={192,168,50,1}, addr[4]={192,168,50,42};
    memcpy(e.network,badnet,4); memcpy(e.interface_address,addr,4);
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_NONCANONICAL_NETWORK);
    assert(route.local_scope_verified==0);

    uint8_t net[4]={192,168,51,0};
    memcpy(e.network,net,4);
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_ADDRESS_OUTSIDE_NETWORK);
    assert(route.local_scope_verified==0);
}

static void interface_or_family_mismatch_fails(void) {
    nf_route route = {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,0};
    nf_scope_evidence e = {.route_index=0,.family=NF_AF_IPV4,.interface_id=3,.prefix_length=24};
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_BAD_ROUTE);
    e.interface_id=2; e.family=NF_AF_IPV6; e.prefix_length=64;
    assert(nf_apply_local_scope_evidence(&route,1,&e,1)==NF_SCOPE_BAD_FAMILY);
}

static void trusted_name_without_scope_is_not_enough(void) {
    nf_environment env={1,0,1,1,0};
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0}
    };
    assert(nf_plan_strict(&env,routes,2,NULL)==NF_PLAN_UNVERIFIED_CONNECTED_SCOPE);
}

int main(void) {
    ipv4_prefix_correlation();
    ipv6_prefix_correlation();
    wrong_or_noncanonical_scope_fails_closed();
    interface_or_family_mismatch_fails();
    trusted_name_without_scope_is_not_enough();
    puts("local scope tests: PASS");
    return 0;
}
