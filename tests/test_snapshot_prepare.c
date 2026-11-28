#include "../src/snapshot_prepare.h"
#include "../src/policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void valid_dual_stack_pipeline(void) {
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV6,NF_ROUTE_DEFAULT,7,0,1,0},
    };
    nf_route_network_detail details[4]={0};
    details[0].valid=1; details[0].prefix_length=24;
    uint8_t net4[4]={192,168,50,0}; memcpy(details[0].network,net4,4);
    details[2].valid=1; details[2].prefix_length=64;
    uint8_t net6[16]={0xfd,0x12,0x34,0x56};
    memcpy(details[2].network,net6,16);

    nf_interface_meta meta={7,1,1,0,0};
    uint32_t trusted=7;

    nf_interface_address_record addresses[2]={0};
    addresses[0].family=NF_AF_IPV4; addresses[0].route_ifindex=7;
    addresses[0].prefix_length=24; addresses[0].present=1;
    uint8_t a4[4]={192,168,50,10}; memcpy(addresses[0].address,a4,4);
    addresses[1].family=NF_AF_IPV6; addresses[1].route_ifindex=7;
    addresses[1].prefix_length=64; addresses[1].present=1;
    uint8_t a6[16]={0xfd,0x12,0x34,0x56,0,0,0,0,0,0,0,0,0,0,0,9};
    memcpy(addresses[1].address,a6,16);

    nf_environment env;
    assert(nf_prepare_packet_local_scope(routes,details,4,&meta,1,NULL,0,addresses,2)==NF_PREPARE_OK);
    assert(routes[0].trusted_lan&&routes[0].local_scope_verified);
    assert(routes[2].trusted_lan&&routes[2].local_scope_verified);
    assert(!routes[1].trusted_lan&&!routes[3].trusted_lan);
    assert(nf_prepare_local_scope(routes,details,4,&meta,1,&trusted,1,addresses,2)==NF_PREPARE_OK);
    assert(routes[0].local_scope_verified&&routes[2].local_scope_verified);
    assert(nf_prepare_snapshot(routes,details,4,&meta,1,&trusted,1,addresses,2,0,&env)==NF_PREPARE_ENVIRONMENT_FAILED);
    assert(nf_prepare_snapshot(routes,details,4,&meta,1,&trusted,1,
                               addresses,2,1,&env)==NF_PREPARE_OK);
    assert(routes[0].trusted_lan && routes[0].local_scope_verified);
    assert(routes[2].trusted_lan && routes[2].local_scope_verified);
    assert(env.ipv4_active && env.ipv6_active);
    assert(nf_plan_strict(&env,routes,4,NULL)==NF_PLAN_OK);
}

static void missing_scope_fails_closed(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0};
    nf_route_network_detail detail={0};
    detail.valid=1; detail.prefix_length=24;
    uint8_t net[4]={192,168,50,0}; memcpy(detail.network,net,4);
    nf_interface_meta meta={7,1,1,0,0}; uint32_t trusted=7;
    nf_interface_address_record address={0};
    address.family=NF_AF_IPV4; address.route_ifindex=7;
    address.prefix_length=24; address.present=1;
    uint8_t wrong[4]={192,168,51,2}; memcpy(address.address,wrong,4);
    nf_environment env;
    assert(nf_prepare_snapshot(&route,&detail,1,&meta,1,&trusted,1,
                               &address,1,1,&env)==
           NF_PREPARE_SCOPE_BUILD_FAILED);
}

static void multiple_fibs_survive_to_policy_rejection(void) {
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0}
    };
    nf_route_network_detail details[2]={0};
    details[0].valid=1; details[0].prefix_length=24;
    uint8_t net[4]={10,0,0,0}; memcpy(details[0].network,net,4);
    nf_interface_meta meta={7,1,1,0,0}; uint32_t trusted=7;
    nf_interface_address_record address={0};
    address.family=NF_AF_IPV4; address.route_ifindex=7;
    address.prefix_length=24; address.present=1;
    uint8_t a[4]={10,0,0,2}; memcpy(address.address,a,4);
    nf_environment env;
    assert(nf_prepare_snapshot(routes,details,2,&meta,1,&trusted,1,
                               &address,1,2,&env)==NF_PREPARE_OK);
    assert(env.multiple_routing_domains);
    assert(nf_plan_strict(&env,routes,2,NULL)==
           NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN);
}

static void automatic_scope_rejects_public_or_unproven_network(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0};
    nf_route_network_detail d={.valid=1,.prefix_length=24,.network={8,8,8,0}};
    nf_interface_meta meta={7,1,1,0,0};
    nf_interface_address_record a={.family=NF_AF_IPV4,.route_ifindex=7,.prefix_length=24,.present=1,.address={8,8,8,2}};
    assert(nf_prepare_packet_local_scope(&route,&d,1,&meta,1,NULL,0,&a,1)==NF_PREPARE_OK);
    assert(!route.trusted_lan&&!route.local_scope_verified);
    d.network[0]=192;d.network[1]=168;d.network[2]=1;
    assert(nf_prepare_packet_local_scope(&route,&d,1,&meta,1,NULL,0,&a,1)==NF_PREPARE_OK);
    assert(!route.trusted_lan&&!route.local_scope_verified);
}
int main(void) {
    automatic_scope_rejects_public_or_unproven_network();
    valid_dual_stack_pipeline();
    missing_scope_fails_closed();
    multiple_fibs_survive_to_policy_rejection();
    puts("snapshot prepare tests: PASS");
    return 0;
}
