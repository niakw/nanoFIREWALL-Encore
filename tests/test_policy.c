#include "../src/policy.h"
#include <assert.h>
#include <stdio.h>

static nf_environment dual_stack(void) {
    nf_environment env = {1, 1, 1, 1, 0};
    return env;
}

static void accepts_only_accounted_dual_stack(void) {
    nf_environment env = dual_stack();
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_LOOPBACK,1,1,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
        {NF_AF_IPV6,NF_ROUTE_LOOPBACK,1,1,0,0},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    nf_plan_summary summary = {0};

    assert(nf_plan_strict(&env, routes, sizeof routes / sizeof routes[0], &summary) == NF_PLAN_OK);
    assert(summary.keep_routes == 4);
    assert(summary.remove_routes == 2);
    assert(summary.external_routes == 2);
}

static void rejects_specific_gateway_escape(void) {
    nf_environment env = dual_stack();
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
        {NF_AF_IPV4,NF_ROUTE_GATEWAY_SPECIFIC,2,0,0,0},
        {NF_AF_IPV6,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    assert(nf_plan_strict(&env, routes, sizeof routes / sizeof routes[0], NULL) ==
           NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE);
}

static void rejects_unapproved_onlink_network(void) {
    nf_environment env = {1, 0, 1, 1, 0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    assert(nf_plan_strict(&env, routes, 2, NULL) == NF_PLAN_UNTRUSTED_CONNECTED_ROUTE);
}

static void rejects_incomplete_ipv6_inventory(void) {
    nf_environment env = {1, 1, 1, 0, 0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    assert(nf_plan_strict(&env, routes, 1, NULL) == NF_PLAN_INCOMPLETE_INVENTORY);
}

static void rejects_unknown_route_family(void) {
    nf_environment env = {1,1,1,1,0};
    nf_route route = {(nf_family)99,NF_ROUTE_CONNECTED,2,1,0,1};
    assert(nf_plan_strict(&env,&route,1,NULL)==NF_PLAN_UNSUPPORTED_FAMILY);
}

static void rejects_routes_in_family_marked_inactive(void) {
    nf_environment env = {1,0,1,1,0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,3,1,0,1},
    };
    assert(nf_plan_strict(&env,routes,2,NULL)==
           NF_PLAN_INCONSISTENT_FAMILY_STATE);
}

static void rejects_multiple_routing_domains(void) {
    nf_environment env = {1, 0, 1, 1, 1};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    assert(nf_plan_strict(&env, routes, 1, NULL) == NF_PLAN_UNSUPPORTED_ROUTING_DOMAIN);
}

static void rejects_unowned_default_route(void) {
    nf_environment env = {1, 0, 1, 1, 0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,0,0},
    };
    assert(nf_plan_strict(&env, routes, 1, NULL) == NF_PLAN_UNSUPPORTED_EXTERNAL_ROUTE);
}

static void rejects_multiple_defaults_in_one_family(void) {
    nf_environment env = {1,0,1,1,0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,3,0,1,0},
    };
    assert(nf_plan_strict(&env, routes, 2, NULL) == NF_PLAN_MULTIPLE_DEFAULTS);
}

static void rejects_false_success_when_no_wan_path_was_seen(void) {
    nf_environment env = {1, 0, 1, 1, 0};
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_LOOPBACK,1,1,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
    };
    assert(nf_plan_strict(&env, routes, 2, NULL) == NF_PLAN_NO_ROUTED_WAN_PATH_FOUND);
}

int main(void) {
    accepts_only_accounted_dual_stack();
    rejects_specific_gateway_escape();
    rejects_unapproved_onlink_network();
    rejects_incomplete_ipv6_inventory();
    rejects_unknown_route_family();
    rejects_routes_in_family_marked_inactive();
    rejects_multiple_routing_domains();
    rejects_unowned_default_route();
    rejects_multiple_defaults_in_one_family();
    rejects_false_success_when_no_wan_path_was_seen();
    puts("policy tests: PASS");
    return 0;
}
