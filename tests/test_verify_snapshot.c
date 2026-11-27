#include "../src/verify_snapshot.h"
#include <assert.h>
#include <stdio.h>

static void isolated_dual_stack_passes(void) {
    nf_environment env={1,1,1,1,0};
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_LOOPBACK,1,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,2,1,0,1},
    };
    assert(nf_verify_route_isolated_snapshot(&env,routes,3)==NF_VERIFY_OK);
}

static void any_default_or_specific_gateway_fails(void) {
    nf_environment env={1,0,1,1,0};
    nf_route def[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    assert(nf_verify_route_isolated_snapshot(&env,def,2)==NF_VERIFY_ROUTED_WAN_PATH_PRESENT);

    nf_route specific[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_GATEWAY_SPECIFIC,2,0,0,0},
    };
    assert(nf_verify_route_isolated_snapshot(&env,specific,2)==NF_VERIFY_ROUTED_WAN_PATH_PRESENT);
}

static void connected_path_requires_both_proofs(void) {
    nf_environment env={1,0,1,1,0};
    nf_route no_trust[]={{NF_AF_IPV4,NF_ROUTE_CONNECTED,2,0,0,1}};
    assert(nf_verify_route_isolated_snapshot(&env,no_trust,1)==
           NF_VERIFY_UNSAFE_CONNECTED_PATH);

    nf_route no_scope[]={{NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,0}};
    assert(nf_verify_route_isolated_snapshot(&env,no_scope,1)==
           NF_VERIFY_UNSAFE_CONNECTED_PATH);
}

static void unknown_family_never_passes(void) {
    nf_environment env={1,1,1,1,0};
    nf_route route={(nf_family)99,NF_ROUTE_CONNECTED,2,1,0,1};
    assert(nf_verify_route_isolated_snapshot(&env,&route,1)==
           NF_VERIFY_UNSUPPORTED_FAMILY);
}

static void route_in_inactive_family_never_passes(void) {
    nf_environment env={1,0,1,1,0};
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,3,1,0,1},
    };
    assert(nf_verify_route_isolated_snapshot(&env,routes,2)==
           NF_VERIFY_INCONSISTENT_FAMILY_STATE);
}

static void incomplete_or_multi_domain_never_passes(void) {
    nf_environment incomplete={1,1,1,0,0};
    nf_route local[]={{NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1}};
    assert(nf_verify_route_isolated_snapshot(&incomplete,local,1)==
           NF_VERIFY_INCOMPLETE);

    nf_environment multi={1,0,1,1,1};
    assert(nf_verify_route_isolated_snapshot(&multi,local,1)==
           NF_VERIFY_UNSUPPORTED_ROUTING_DOMAIN);
}

static void removable_wan_is_still_not_isolated(void) {
    nf_environment env={1,0,1,1,0};
    nf_route routes[]={{NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0}};
    /* NF_PLAN_OK means it could be removed, not that it is already gone. */
    assert(nf_plan_strict(&env,routes,1,NULL)==NF_PLAN_OK);
    assert(nf_verify_route_isolated_snapshot(&env,routes,1)==NF_VERIFY_ROUTED_WAN_PATH_PRESENT);
}

int main(void) {
    isolated_dual_stack_passes();
    any_default_or_specific_gateway_fails();
    connected_path_requires_both_proofs();
    unknown_family_never_passes();
    route_in_inactive_family_never_passes();
    incomplete_or_multi_domain_never_passes();
    removable_wan_is_still_not_isolated();
    puts("fresh snapshot verification tests: PASS");
    return 0;
}
