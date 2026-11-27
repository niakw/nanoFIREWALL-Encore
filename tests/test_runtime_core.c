#include "../src/runtime_core.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    nf_route routes[4];
    size_t count;
    nf_environment env;
    int collect_fail;
    int collect_calls;
    int verify;
    int ambiguous;
    int publish_fail;
    int publish_calls;
    int remove_calls;
    int restore_calls;
} fake_ctx;

static void fixture(fake_ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->env = (nf_environment){1,0,1,1,0};
    ctx->routes[0] =
        (nf_route){NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1};
    ctx->routes[1] =
        (nf_route){NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0};
    ctx->count = 2;
    ctx->verify = 1;
}

static int collect_snapshot(void *opaque, nf_runtime_snapshot *snapshot) {
    fake_ctx *ctx = opaque;
    ++ctx->collect_calls;
    if (ctx->collect_fail)
        return -1;
    snapshot->env = ctx->env;
    snapshot->routes = ctx->routes;
    snapshot->route_count = ctx->count;
    return 0;
}

static int remove_route(void *opaque,
                        const nf_route *route,
                        nf_restore_token *token) {
    fake_ctx *ctx = opaque;
    ++ctx->remove_calls;
    if (ctx->ambiguous)
        return NF_REMOVE_FAILED_UNKNOWN;

    token->bytes[0] = (uint8_t)route->family;
    token->length = 1;
    ctx->routes[1] =
        (nf_route){NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1};
    return NF_REMOVE_OK;
}

static int restore_route(void *opaque, const nf_restore_token *token) {
    fake_ctx *ctx = opaque;
    ++ctx->restore_calls;
    if (!token || token->length != 1)
        return -1;
    ctx->routes[1] =
        (nf_route){NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0};
    return 0;
}

static int verify_route_isolation(void *opaque) {
    return ((fake_ctx *)opaque)->verify;
}

static int publish_status(void *opaque,
                          nf_controller_state state,
                          nf_runtime_result reason,
                          uint64_t sequence) {
    fake_ctx *ctx = opaque;
    (void)state;
    (void)reason;
    assert(sequence > 0);
    ++ctx->publish_calls;
    return ctx->publish_fail ? -1 : 0;
}

static nf_qualification_profile qualification(void) {
    return (nf_qualification_profile){
        .schema = NF_QUALIFICATION_SCHEMA,
        .firmware_major = 13,
        .firmware_minor = 60,
        .capabilities = NF_QUAL_READONLY_GETTERS |
                        NF_QUAL_ROUTE_SNAPSHOT |
                        NF_QUAL_INTERFACE_MAPPING |
                        NF_QUAL_MUTATE_DEFAULTS |
                        NF_QUAL_RESTORE_DEFAULTS,
        .evidence_id = 1,
        .native_abi = {
            .schema = NF_NATIVE_ABI_PROFILE_SCHEMA,
            .hardware_qualified = 1,
            .firmware_major = 13,
            .firmware_minor = 60,
            .success_known = {1,1,1,1,1,1,1,1},
            .success_raw = {99,100,101,102,103,104,105,106},
        },
    };
}

static nf_runtime make_runtime(fake_ctx *ctx,
                               nf_mode mode,
                               const nf_qualification_profile *qualification) {
    nf_config config = {0};
    config.mode = mode;
    config.reconcile_ms = 250;

    nf_backend backend = {
        remove_route,
        restore_route,
        verify_route_isolation,
        ctx,
    };
    nf_runtime_ops ops = {
        collect_snapshot,
        publish_status,
        ctx,
    };

    nf_runtime runtime;
    assert(nf_runtime_init(&runtime,
                           &config,
                           qualification,
                           13,
                           60,
                           &backend,
                           &ops) == 0);
    return runtime;
}

static void current_source_cannot_mutate(void) {
    fake_ctx ctx;
    fixture(&ctx);
    nf_runtime runtime =
        make_runtime(&ctx, NF_MODE_STRICT, nf_qualification_current());

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_UNQUALIFIED);
    assert(runtime.session.state == NF_STATE_DEGRADED);
    assert(ctx.remove_calls == 0);
}

static void observe_mode_never_mutates(void) {
    fake_ctx ctx;
    fixture(&ctx);
    nf_runtime runtime =
        make_runtime(&ctx, NF_MODE_OBSERVE, nf_qualification_current());

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_OBSERVE);
    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_OBSERVE);
    assert(ctx.remove_calls == 0);
    assert(ctx.collect_calls == 2);
    assert(ctx.publish_calls == 2);
}

static void qualified_runtime_enforces_and_explicitly_restores(void) {
    fake_ctx ctx;
    fixture(&ctx);
    nf_qualification_profile q = qualification();
    nf_runtime runtime = make_runtime(&ctx, NF_MODE_STRICT, &q);

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_OK);
    assert(runtime.session.state == NF_STATE_VERIFIED);
    assert(ctx.remove_calls == 1);

    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_OK);
    assert(runtime.session.state == NF_STATE_VERIFIED);

    assert(nf_runtime_restore(&runtime) == NF_RUNTIME_STOPPED);
    assert(runtime.session.state == NF_STATE_RESTORED);
    assert(ctx.restore_calls == 1);
}

static void transient_snapshot_failure_recovers_only_when_safe(void) {
    fake_ctx ctx;
    fixture(&ctx);
    nf_qualification_profile q = qualification();
    nf_runtime runtime = make_runtime(&ctx, NF_MODE_STRICT, &q);

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_OK);

    ctx.collect_fail = 1;
    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_SNAPSHOT_FAILED);
    assert(runtime.session.state == NF_STATE_DEGRADED);
    assert(!runtime.session.recovery_compromised);

    ctx.collect_fail = 0;
    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_OK);
    assert(runtime.session.state == NF_STATE_VERIFIED);
}

static void ambiguous_mutation_never_self_recovers(void) {
    fake_ctx ctx;
    fixture(&ctx);
    ctx.ambiguous = 1;
    nf_qualification_profile q = qualification();
    nf_runtime runtime = make_runtime(&ctx, NF_MODE_STRICT, &q);

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_COMPROMISED);
    assert(runtime.session.recovery_compromised);
    assert(ctx.remove_calls == 1);

    ctx.ambiguous = 0;
    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_COMPROMISED);
    assert(ctx.remove_calls == 1);
}

static void verification_failure_cannot_use_observation_recovery(void) {
    fake_ctx ctx;
    fixture(&ctx);
    ctx.verify=0;
    nf_qualification_profile q=qualification();
    nf_runtime runtime=make_runtime(&ctx,NF_MODE_STRICT,&q);

    assert(nf_runtime_start(&runtime)==NF_RUNTIME_ENFORCEMENT_FAILED);
    assert(runtime.session.state==NF_STATE_DEGRADED);
    assert(!runtime.session.observation_recovery_allowed);
    assert(runtime.session.has_ipv4_restore);

    ctx.verify=1;
    assert(nf_runtime_tick(&runtime)==NF_RUNTIME_ENFORCEMENT_FAILED);
    assert(runtime.session.state==NF_STATE_DEGRADED);
    assert(ctx.remove_calls==1);
}

static void status_failure_drops_verified_claim(void) {
    fake_ctx ctx;
    fixture(&ctx);
    ctx.publish_fail = 1;
    nf_qualification_profile q = qualification();
    nf_runtime runtime = make_runtime(&ctx, NF_MODE_STRICT, &q);

    assert(nf_runtime_start(&runtime) == NF_RUNTIME_STATUS_FAILED);
    /* Route isolation is still internally verified; external consumers see
     * no fresh status and therefore cannot accept the claim. */
    assert(runtime.session.state == NF_STATE_VERIFIED);
    assert(ctx.remove_calls == 1);

    ctx.publish_fail = 0;
    assert(nf_runtime_tick(&runtime) == NF_RUNTIME_OK);
    assert(runtime.session.state == NF_STATE_VERIFIED);
}

int main(void) {
    current_source_cannot_mutate();
    observe_mode_never_mutates();
    qualified_runtime_enforces_and_explicitly_restores();
    transient_snapshot_failure_recovers_only_when_safe();
    ambiguous_mutation_never_self_recovers();
    verification_failure_cannot_use_observation_recovery();
    status_failure_drops_verified_claim();
    puts("runtime core tests: PASS");
    return 0;
}
