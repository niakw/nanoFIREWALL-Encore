#include "../src/scope_builder.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void complete_dual_stack_evidence_applies(void) {
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,0},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,0},
    };
    nf_route_network_detail details[2] = {0};
    details[0].valid=1; details[0].prefix_length=24;
    uint8_t n4[4]={192,168,50,0}; memcpy(details[0].network,n4,4);
    details[1].valid=1; details[1].prefix_length=64;
    uint8_t n6[16]={0xfd,0x12,0x34,0x56,0,0,0,0};
    memcpy(details[1].network,n6,16);

    nf_interface_address_record addresses[2] = {0};
    addresses[0].family=NF_AF_IPV4; addresses[0].route_ifindex=7;
    uint8_t a4[4]={192,168,50,42}; memcpy(addresses[0].address,a4,4);
    addresses[1].family=NF_AF_IPV6; addresses[1].route_ifindex=7;
    uint8_t a6[16]={0xfd,0x12,0x34,0x56,0,0,0,0,0,0,0,0,0,0,0,9};
    memcpy(addresses[1].address,a6,16);

    nf_scope_evidence evidence[2];
    size_t count=0;
    assert(nf_build_scope_evidence(routes,details,2,addresses,2,
                                   evidence,2,&count)==NF_SCOPE_BUILD_OK);
    assert(count==2);
    assert(nf_apply_local_scope_evidence(routes,2,evidence,count)==NF_SCOPE_OK);
    assert(routes[0].local_scope_verified && routes[1].local_scope_verified);
}

static void wrong_interface_or_prefix_fails(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,0};
    nf_route_network_detail detail={0};
    detail.valid=1; detail.prefix_length=24;
    uint8_t net[4]={192,168,50,0}; memcpy(detail.network,net,4);
    nf_interface_address_record address={0};
    address.family=NF_AF_IPV4; address.route_ifindex=8;
    uint8_t addr[4]={192,168,50,42}; memcpy(address.address,addr,4);
    nf_scope_evidence ev;
    size_t count=99;
    assert(nf_build_scope_evidence(&route,&detail,1,&address,1,
                                   &ev,1,&count)==
           NF_SCOPE_BUILD_NO_MATCHING_INTERFACE_ADDRESS);
    assert(count==0);

    address.route_ifindex=7;
    uint8_t other[4]={192,168,51,42}; memcpy(address.address,other,4);
    assert(nf_build_scope_evidence(&route,&detail,1,&address,1,
                                   &ev,1,&count)==
           NF_SCOPE_BUILD_NO_MATCHING_INTERFACE_ADDRESS);
}

static void invalid_detail_and_capacity_fail_closed(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,0};
    nf_route_network_detail detail={0};
    nf_interface_address_record address={.family=NF_AF_IPV4,.route_ifindex=7};
    nf_scope_evidence ev;
    size_t count=0;
    assert(nf_build_scope_evidence(&route,&detail,1,&address,1,
                                   &ev,1,&count)==
           NF_SCOPE_BUILD_MISSING_ROUTE_DETAIL);

    detail.valid=1; detail.prefix_length=24;
    uint8_t net[4]={10,20,30,0}, addr[4]={10,20,30,4};
    memcpy(detail.network,net,4); memcpy(address.address,addr,4);
    assert(nf_build_scope_evidence(&route,&detail,1,&address,1,
                                   NULL,0,&count)==NF_SCOPE_BUILD_OUTPUT_FULL);
}

static void untrusted_route_does_not_generate_evidence(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0};
    nf_route_network_detail detail={.valid=1,.prefix_length=24};
    nf_scope_evidence ev;
    size_t count=99;
    assert(nf_build_scope_evidence(&route,&detail,1,NULL,0,
                                   &ev,1,&count)==NF_SCOPE_BUILD_OK);
    assert(count==0);
}

int main(void) {
    complete_dual_stack_evidence_applies();
    wrong_interface_or_prefix_fails();
    invalid_detail_and_capacity_fail_closed();
    untrusted_route_does_not_generate_evidence();
    puts("scope evidence builder tests: PASS");
    return 0;
}
