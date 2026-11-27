#include "../src/environment_builder.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void active_families_are_derived_from_complete_evidence(void) {
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1},
    };
    nf_interface_address_record addresses[2]={0};
    addresses[0].present=1;
    addresses[0].family=NF_AF_IPV4;
    addresses[0].route_ifindex=7;
    addresses[0].prefix_length=24;
    addresses[1].present=1;
    addresses[1].family=NF_AF_IPV6;
    addresses[1].route_ifindex=7;
    addresses[1].prefix_length=64;

    nf_environment env;
    assert(nf_build_environment(
        routes,1,addresses,2,1,1,1,1,&env)==NF_ENV_BUILD_OK);
    assert(env.ipv4_active==1);
    assert(env.ipv6_active==1);
    assert(env.ipv4_inventory_complete==1);
    assert(env.ipv6_inventory_complete==1);
    assert(env.multiple_routing_domains==0);
}

static void a_route_alone_makes_family_active(void) {
    nf_route route={NF_AF_IPV6,NF_ROUTE_DEFAULT,7,0,1,0};
    nf_environment env;
    assert(nf_build_environment(
        &route,1,NULL,0,1,1,1,1,&env)==NF_ENV_BUILD_OK);
    assert(env.ipv4_active==0);
    assert(env.ipv6_active==1);
}

static void empty_complete_evidence_proves_both_families_inactive(void) {
    nf_environment env;
    assert(nf_build_environment(
        NULL,0,NULL,0,1,1,1,1,&env)==NF_ENV_BUILD_OK);
    assert(env.ipv4_active==0 && env.ipv6_active==0);
    assert(env.ipv4_inventory_complete && env.ipv6_inventory_complete);
}

static void any_incomplete_snapshot_fails_closed(void) {
    nf_environment env;
    assert(nf_build_environment(
        NULL,0,NULL,0,0,1,1,1,&env)==
        NF_ENV_BUILD_INCOMPLETE_ROUTE_SNAPSHOT);
    assert(nf_build_environment(
        NULL,0,NULL,0,1,0,1,1,&env)==
        NF_ENV_BUILD_INCOMPLETE_ROUTE_SNAPSHOT);
    assert(nf_build_environment(
        NULL,0,NULL,0,1,1,0,1,&env)==
        NF_ENV_BUILD_INCOMPLETE_ADDRESS_SNAPSHOT);
}

static void unknown_or_multiple_routing_domains_are_not_hidden(void) {
    nf_environment env;
    assert(nf_build_environment(
        NULL,0,NULL,0,1,1,1,0,&env)==
        NF_ENV_BUILD_UNKNOWN_ROUTING_DOMAIN);
    assert(nf_build_environment(
        NULL,0,NULL,0,1,1,1,2,&env)==NF_ENV_BUILD_OK);
    assert(env.multiple_routing_domains==1);
    assert(nf_plan_strict(&env,NULL,0,NULL)==
           NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN);
}

static void invalid_family_or_address_record_fails(void) {
    nf_environment env;
    nf_route route={(nf_family)99,NF_ROUTE_CONNECTED,7,1,0,1};
    assert(nf_build_environment(
        &route,1,NULL,0,1,1,1,1,&env)==
        NF_ENV_BUILD_UNSUPPORTED_FAMILY);

    nf_interface_address_record address={0};
    address.present=1; address.family=NF_AF_IPV4;
    address.route_ifindex=0; address.prefix_length=24;
    assert(nf_build_environment(
        NULL,0,&address,1,1,1,1,1,&env)==
        NF_ENV_BUILD_INVALID_ADDRESS_RECORD);

    address.route_ifindex=7; address.prefix_length=33;
    assert(nf_build_environment(
        NULL,0,&address,1,1,1,1,1,&env)==
        NF_ENV_BUILD_INVALID_ADDRESS_RECORD);
}

int main(void) {
    active_families_are_derived_from_complete_evidence();
    a_route_alone_makes_family_active();
    empty_complete_evidence_proves_both_families_inactive();
    any_incomplete_snapshot_fails_closed();
    unknown_or_multiple_routing_domains_are_not_hidden();
    invalid_family_or_address_record_fails();
    puts("environment builder tests: PASS");
    return 0;
}
