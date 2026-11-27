#include "../src/controller.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int fail_remove_at;
    int unknown_remove_at;
    int fail_restore_at;
    int invalid_token_at;
    int verify_result;
    int remove_calls;
    int restore_calls;
    size_t removed[16];
    size_t restored[16];
    size_t token_value_base;
} fake_ctx;

static int remove_route(void *opaque, const nf_route *route,
                        nf_restore_token *token) {
    fake_ctx *c = opaque;
    if (!route || route->kind != NF_ROUTE_DEFAULT)
        return NF_REMOVE_FAILED_NO_CHANGE;
    size_t idx = route->family == NF_AF_IPV4 ? 1u :
                 route->family == NF_AF_IPV6 ? 3u : (size_t)-1;
    if (idx == (size_t)-1)
        return NF_REMOVE_FAILED_NO_CHANGE;
    int call = c->remove_calls++;
    if (call == c->fail_remove_at) return NF_REMOVE_FAILED_NO_CHANGE;
    if (call == c->unknown_remove_at) return NF_REMOVE_FAILED_UNKNOWN;
    c->removed[call] = idx;
    if (call != c->invalid_token_at) {
        size_t identity = c->token_value_base + idx;
        memcpy(token->bytes, &identity, sizeof(identity));
        token->length = sizeof(identity);
    }
    return 0;
}

static int restore_route(void *opaque, const nf_restore_token *token) {
    fake_ctx *c = opaque;
    int call = c->restore_calls++;
    size_t identity = (size_t)-1;
    assert(token->length == sizeof(identity));
    memcpy(&identity, token->bytes, sizeof(identity));
    c->restored[call] = identity;
    return call == c->fail_restore_at ? -1 : 0;
}

static int verify_route_isolation(void *opaque) {
    return ((fake_ctx *)opaque)->verify_result;
}

static void fixture(nf_environment *env, nf_route routes[4]) {
    *env = (nf_environment){1, 1, 1, 1, 0};
    routes[0] = (nf_route){NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1};
    routes[1] = (nf_route){NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0};
    routes[2] = (nf_route){NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,1};
    routes[3] = (nf_route){NF_AF_IPV6,NF_ROUTE_DEFAULT,7,0,1,0};
}

static nf_backend backend(fake_ctx *ctx) {
    nf_backend b = {remove_route, restore_route, verify_route_isolation, ctx};
    return b;
}

static fake_ctx defaults(void) {
    fake_ctx c;
    memset(&c, 0, sizeof(c));
    c.fail_remove_at = -1;
    c.unknown_remove_at = -1;
    c.fail_restore_at = -1;
    c.invalid_token_at = -1;
    c.verify_result = 1;
    return c;
}

static void success_keeps_tokens_until_explicit_restore(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);
    assert(s.state==NF_STATE_VERIFIED);
    assert(s.has_ipv4_restore && s.has_ipv6_restore);
    assert(s.order_count==2);
    assert(ctx.restore_calls==0);

    assert(nf_session_restore(&s,&b,&r)==0);
    assert(s.state==NF_STATE_RESTORED);
    assert(!s.has_ipv4_restore && !s.has_ipv6_restore);
    assert(s.order_count==0);
    assert(ctx.restore_calls==2);
    assert(ctx.restored[0]==ctx.removed[1]);
    assert(ctx.restored[1]==ctx.removed[0]);
}

static void partial_apply_failure_does_not_reopen_wan(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults(); ctx.fail_remove_at=1;
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.has_ipv4_restore && !s.has_ipv6_restore);
    assert(ctx.restore_calls==0);

    ctx.fail_remove_at=-1;
    assert(nf_session_restore(&s,&b,&r)==0);
    assert(ctx.restore_calls==1);
}

static void ambiguous_remove_failure_permanently_blocks_restored_claim(void) {
    nf_environment env; nf_route routes[4]; fixture(&env,routes);
    fake_ctx ctx=defaults(); ctx.unknown_remove_at=1;
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.recovery_compromised);
    assert(s.has_ipv4_restore);
    assert(nf_session_restore(&s,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(ctx.restore_calls==1);
    assert(s.order_count==0);
}

static void noncompromised_observation_gap_can_recover_on_reconcile(void) {
    nf_environment env; nf_route routes[4]; fixture(&env,routes);
    fake_ctx ctx=defaults();
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);
    assert(s.state==NF_STATE_VERIFIED);
    assert(nf_session_mark_observation_gap(&s)==0);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.observation_recovery_allowed);

    nf_route isolated[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,1},
    };
    int removes=ctx.remove_calls;
    assert(nf_session_reconcile_strict(&s,&env,isolated,2,&b,&r)==0);
    assert(s.state==NF_STATE_VERIFIED);
    assert(!s.observation_recovery_allowed);
    assert(ctx.remove_calls==removes);
}

static void verification_failure_is_fail_closed_until_explicit_restore(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults(); ctx.verify_result=0;
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.has_ipv4_restore && s.has_ipv6_restore);
    assert(ctx.restore_calls==0);

    assert(nf_session_restore(&s,&b,&r)==0);
    assert(s.state==NF_STATE_RESTORED);
}

static void restore_failure_preserves_token_for_retry(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);
    ctx.fail_restore_at=0;
    assert(nf_session_restore(&s,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.order_count==1);
    assert(s.has_ipv6_restore || s.has_ipv4_restore);

    ctx.fail_restore_at=-1;
    ctx.restore_calls=0;
    assert(nf_session_restore(&s,&b,&r)==0);
    assert(s.state==NF_STATE_RESTORED);
    assert(s.order_count==0);
}

static void recreated_default_replaces_stale_restore_token(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults(); ctx.token_value_base=100;
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);
    size_t old_v4;
    memcpy(&old_v4,s.ipv4_restore.bytes,sizeof(old_v4));

    /* Fresh complete snapshot after DHCP: only a recreated IPv4 default. */
    nf_environment env2={1,0,1,1,0};
    nf_route fresh[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0}
    };
    ctx.token_value_base=900;
    assert(nf_session_reconcile_strict(&s,&env2,fresh,2,&b,&r)==0);
    size_t new_v4;
    memcpy(&new_v4,s.ipv4_restore.bytes,sizeof(new_v4));
    assert(new_v4!=old_v4);
    assert(new_v4==901);
    assert(s.state==NF_STATE_VERIFIED);
}

static void already_isolated_reconcile_can_remain_verified(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    nf_backend b = backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;
    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);

    nf_environment env2={1,1,1,1,0};
    nf_route isolated[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,1}
    };
    assert(nf_session_reconcile_strict(&s,&env2,isolated,2,&b,&r)==0);
    assert(r.plan_result==NF_PLAN_NO_ROUTED_WAN_PATH_FOUND);
    assert(s.state==NF_STATE_VERIFIED);
    assert(ctx.restore_calls==0);
}

static void invalid_plan_never_calls_mutation_backend(void) {
    nf_environment env={1,1,1,0,0};
    nf_route routes[]={{NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0}};
    fake_ctx ctx=defaults();
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;
    assert(nf_session_enforce_strict(&s,&env,routes,1,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(ctx.remove_calls==0 && ctx.restore_calls==0);
}

static void only_explicit_observation_gap_can_reconcile_from_degraded(void) {
    nf_environment env; nf_route routes[4]; fixture(&env,routes);
    fake_ctx ctx=defaults();
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==0);
    assert(s.state==NF_STATE_VERIFIED);

    assert(nf_session_mark_observation_gap(&s)==0);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.observation_recovery_allowed);
    nf_route isolated[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,1},
    };
    assert(nf_session_reconcile_strict(&s,&env,isolated,2,&b,&r)==0);
    assert(s.state==NF_STATE_VERIFIED);
    assert(!s.observation_recovery_allowed);

    s.state=NF_STATE_DEGRADED;
    s.observation_recovery_allowed=0;
    assert(nf_session_reconcile_strict(&s,&env,isolated,2,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
}

static void corrupted_restore_family_never_falls_through_to_ipv6(void) {
    fake_ctx ctx=defaults();
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;

    s.state=NF_STATE_VERIFIED;
    s.order[0]=(nf_family)99;
    s.order_count=1;
    s.has_ipv6_restore=1;
    memset(&s.ipv6_restore,0,sizeof(s.ipv6_restore));
    size_t marker=1234;
    memcpy(s.ipv6_restore.bytes,&marker,sizeof(marker));
    s.ipv6_restore.length=sizeof(marker);

    assert(nf_session_restore(&s,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.recovery_compromised);
    assert(ctx.restore_calls==0);
    assert(s.has_ipv6_restore);
}

static void success_without_restore_token_is_degraded(void) {
    nf_environment env; nf_route routes[4]; fixture(&env,routes);
    fake_ctx ctx=defaults(); ctx.invalid_token_at=0;
    nf_backend b=backend(&ctx);
    nf_session s; nf_session_init(&s);
    nf_controller_result r;
    assert(nf_session_enforce_strict(&s,&env,routes,4,&b,&r)==-2);
    assert(s.state==NF_STATE_DEGRADED);
    assert(s.recovery_compromised);
    assert(ctx.restore_calls==0);
    assert(nf_session_restore(&s,&b,&r)==-1);
    assert(s.state==NF_STATE_DEGRADED);
}

int main(void) {
    success_keeps_tokens_until_explicit_restore();
    partial_apply_failure_does_not_reopen_wan();
    ambiguous_remove_failure_permanently_blocks_restored_claim();
    noncompromised_observation_gap_can_recover_on_reconcile();
    verification_failure_is_fail_closed_until_explicit_restore();
    restore_failure_preserves_token_for_retry();
    recreated_default_replaces_stale_restore_token();
    already_isolated_reconcile_can_remain_verified();
    invalid_plan_never_calls_mutation_backend();
    only_explicit_observation_gap_can_reconcile_from_degraded();
    corrupted_restore_family_never_falls_through_to_ipv6();
    success_without_restore_token_is_degraded();
    puts("controller persistent-session fault-injection tests: PASS");
    return 0;
}
