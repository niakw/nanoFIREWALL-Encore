#include "../src/policy.h"
#include <assert.h>
#include <stdio.h>

static int route_is_safe_when_ok(const nf_environment *env, const nf_route *r) {
    int active = r->family == NF_AF_IPV4 ? env->ipv4_active : env->ipv6_active;
    if (!active) return 0;
    switch (r->kind) {
    case NF_ROUTE_LOOPBACK:
        return 1;
    case NF_ROUTE_CONNECTED:
        return r->trusted_lan != 0 && r->local_scope_verified != 0;
    case NF_ROUTE_DEFAULT:
        return r->mutable_by_native_backend != 0;
    case NF_ROUTE_GATEWAY_SPECIFIC:
    case NF_ROUTE_OTHER:
    default:
        return 0;
    }
}

int main(void) {
    const nf_route_kind kinds[] = {
        NF_ROUTE_LOOPBACK, NF_ROUTE_CONNECTED, NF_ROUTE_DEFAULT,
        NF_ROUTE_GATEWAY_SPECIFIC, NF_ROUTE_OTHER
    };
    size_t cases = 0, accepted = 0;

    for (int v4 = 0; v4 <= 1; ++v4)
    for (int v6 = 0; v6 <= 1; ++v6)
    for (int c4 = 0; c4 <= 1; ++c4)
    for (int c6 = 0; c6 <= 1; ++c6)
    for (int multi = 0; multi <= 1; ++multi)
    for (size_t k0 = 0; k0 < sizeof(kinds)/sizeof(kinds[0]); ++k0)
    for (size_t k1 = 0; k1 < sizeof(kinds)/sizeof(kinds[0]); ++k1)
    for (int trust0 = 0; trust0 <= 1; ++trust0)
    for (int trust1 = 0; trust1 <= 1; ++trust1)
    for (int own0 = 0; own0 <= 1; ++own0)
    for (int own1 = 0; own1 <= 1; ++own1)
    for (int scope0 = 0; scope0 <= 1; ++scope0)
    for (int scope1 = 0; scope1 <= 1; ++scope1) {
        nf_environment env = {(unsigned char)v4,(unsigned char)v6,
                              (unsigned char)c4,(unsigned char)c6,
                              (unsigned char)multi};
        nf_route routes[2] = {
            {NF_AF_IPV4, kinds[k0], 2, (unsigned char)trust0, (unsigned char)own0, (unsigned char)scope0},
            {NF_AF_IPV6, kinds[k1], 2, (unsigned char)trust1, (unsigned char)own1, (unsigned char)scope1},
        };
        nf_plan_summary summary = {0};
        nf_plan_result result = nf_plan_strict(&env, routes, 2, &summary);
        ++cases;
        if (result == NF_PLAN_OK) {
            ++accepted;
            assert(!env.multiple_routing_domains);
            assert(env.ipv4_active && env.ipv6_active);
            assert(!env.ipv4_active || env.ipv4_inventory_complete);
            assert(!env.ipv6_active || env.ipv6_inventory_complete);
            assert(route_is_safe_when_ok(&env, &routes[0]));
            assert(route_is_safe_when_ok(&env, &routes[1]));
            assert(summary.external_routes > 0);
            assert(summary.remove_routes == summary.external_routes);
        }
    }

    assert(cases > 10000);
    assert(accepted > 0);
    printf("policy property matrix: PASS (%zu cases, %zu accepted)\n", cases, accepted);
    return 0;
}
