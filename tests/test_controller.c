#include "../src/controller.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int fail_remove_at;
    int fail_restore_at;
    int invalid_token_at;
    int verify_result;
    int remove_calls;
    int restore_calls;
    size_t removed[8];
    size_t restored[8];
} fake_ctx;

static int remove_route(void *opaque, size_t idx, nf_restore_token *token) {
    fake_ctx *c = opaque;
    int call = c->remove_calls++;
    if (call == c->fail_remove_at) return -1;
    c->removed[call] = idx;

    /*
     * Model the required backend contract: capture immutable restoration
     * state before reporting successful mutation.
     */
    if (call != c->invalid_token_at) {
        memcpy(token->bytes, &idx, sizeof(idx));
        token->length = sizeof(idx);
    }
    return 0;
}

static int restore_route(void *opaque, const nf_restore_token *token) {
    fake_ctx *c = opaque;
    int call = c->restore_calls++;
    size_t idx = (size_t)-1;
    assert(token->length == sizeof(idx));
    memcpy(&idx, token->bytes, sizeof(idx));
    c->restored[call] = idx;
    return call == c->fail_restore_at ? -1 : 0;
}

static int verify_no_wan(void *opaque) {
    return ((fake_ctx *)opaque)->verify_result;
}

static void fixture(nf_environment *env, nf_route routes[4]) {
    *env = (nf_environment){1, 1, 1, 1, 0};
    routes[0] = (nf_route){NF_AF_IPV4, NF_ROUTE_CONNECTED, 2, 1, 0};
    routes[1] = (nf_route){NF_AF_IPV4, NF_ROUTE_DEFAULT, 2, 0, 1};
    routes[2] = (nf_route){NF_AF_IPV6, NF_ROUTE_CONNECTED, 2, 1, 0};
    routes[3] = (nf_route){NF_AF_IPV6, NF_ROUTE_DEFAULT, 2, 0, 1};
}

static nf_backend backend(fake_ctx *ctx) {
    nf_backend b = {remove_route, restore_route, verify_no_wan, ctx};
    return b;
}

static fake_ctx defaults(void) {
    fake_ctx c;
    memset(&c, 0, sizeof(c));
    c.fail_remove_at = -1;
    c.fail_restore_at = -1;
    c.invalid_token_at = -1;
    c.verify_result = 1;
    return c;
}

static void success_requires_post_apply_verification(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    nf_backend b = backend(&ctx);
    nf_controller_result r;
    assert(nf_apply_strict(&env, routes, 4, &b, &r) == 0);
    assert(r.state == NF_STATE_VERIFIED);
    assert(r.removed_count == 2);
    assert(ctx.remove_calls == 2);
    assert(ctx.restore_calls == 0);
}

static void every_apply_failure_rolls_back_owned_tokens(void) {
    for (int failure = 0; failure < 2; ++failure) {
        nf_environment env; nf_route routes[4]; fixture(&env, routes);
        fake_ctx ctx = defaults();
        ctx.fail_remove_at = failure;
        nf_backend b = backend(&ctx);
        nf_controller_result r;
        assert(nf_apply_strict(&env, routes, 4, &b, &r) == -1);
        assert(r.state == NF_STATE_RESTORED);
        assert(ctx.restore_calls == failure);
        if (failure == 1) assert(ctx.restored[0] == ctx.removed[0]);
    }
}

static void verification_failure_restores_tokens_in_reverse_order(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    ctx.verify_result = 0;
    nf_backend b = backend(&ctx);
    nf_controller_result r;
    assert(nf_apply_strict(&env, routes, 4, &b, &r) == -1);
    assert(r.state == NF_STATE_RESTORED);
    assert(ctx.restore_calls == 2);
    assert(ctx.restored[0] == ctx.removed[1]);
    assert(ctx.restored[1] == ctx.removed[0]);
}

static void rollback_failure_is_never_reported_as_restored_or_verified(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    ctx.fail_remove_at = 1;
    ctx.fail_restore_at = 0;
    nf_backend b = backend(&ctx);
    nf_controller_result r;
    assert(nf_apply_strict(&env, routes, 4, &b, &r) == -2);
    assert(r.state == NF_STATE_DEGRADED);
    assert(r.rollback_failures == 1);
}

static void success_without_restore_token_is_degraded(void) {
    nf_environment env; nf_route routes[4]; fixture(&env, routes);
    fake_ctx ctx = defaults();
    ctx.invalid_token_at = 0;
    nf_backend b = backend(&ctx);
    nf_controller_result r;
    assert(nf_apply_strict(&env, routes, 4, &b, &r) == -2);
    assert(r.state == NF_STATE_DEGRADED);
    assert(ctx.restore_calls == 0);
}

static void invalid_plan_never_calls_mutation_backend(void) {
    nf_environment env = {1,1,1,0,0};
    nf_route routes[] = {{NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1}};
    fake_ctx ctx = defaults();
    nf_backend b = backend(&ctx);
    nf_controller_result r;
    assert(nf_apply_strict(&env, routes, 1, &b, &r) == -1);
    assert(r.state == NF_STATE_OBSERVE);
    assert(ctx.remove_calls == 0);
    assert(ctx.restore_calls == 0);
}

int main(void) {
    success_requires_post_apply_verification();
    every_apply_failure_rolls_back_owned_tokens();
    verification_failure_restores_tokens_in_reverse_order();
    rollback_failure_is_never_reported_as_restored_or_verified();
    success_without_restore_token_is_degraded();
    invalid_plan_never_calls_mutation_backend();
    puts("controller restoration-token fault-injection tests: PASS");
    return 0;
}
