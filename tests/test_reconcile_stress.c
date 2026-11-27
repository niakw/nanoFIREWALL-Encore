#include "../src/controller.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t generation;
    uint64_t restored_generation;
    size_t removes;
    size_t restores;
    int verify;
} stress_ctx;

static int remove_route(void *opaque, const nf_route *route,
                        nf_restore_token *token) {
    stress_ctx *c = opaque;
    assert(route && route->kind==NF_ROUTE_DEFAULT);
    ++c->removes;
    uint64_t g = c->generation;
    memcpy(token->bytes, &g, sizeof(g));
    token->length = sizeof(g);
    return 0;
}

static int restore_route(void *opaque, const nf_restore_token *token) {
    stress_ctx *c = opaque;
    assert(token->length == sizeof(uint64_t));
    memcpy(&c->restored_generation, token->bytes, sizeof(uint64_t));
    ++c->restores;
    return 0;
}

static int verify_route_isolation(void *opaque) {
    return ((stress_ctx *)opaque)->verify;
}

int main(void) {
    nf_environment env = {1,0,1,1,0};
    nf_route with_default[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    nf_route isolated[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
    };

    stress_ctx ctx = {.generation=1,.verify=1};
    nf_backend backend = {remove_route,restore_route,verify_route_isolation,&ctx};
    nf_session session; nf_session_init(&session);
    nf_controller_result result;

    assert(nf_session_enforce_strict(
        &session,&env,with_default,2,&backend,&result)==0);
    assert(session.state==NF_STATE_VERIFIED);
    assert(session.order_count==1);

    for (uint64_t cycle=2; cycle<=1000; ++cycle) {
        /* No default route while isolation holds. */
        assert(nf_session_reconcile_strict(
            &session,&env,isolated,1,&backend,&result)==0);
        assert(session.state==NF_STATE_VERIFIED);
        assert(session.order_count==1);

        /* DHCP/RA-equivalent recreation: capture latest state and delete it. */
        ctx.generation=cycle;
        assert(nf_session_reconcile_strict(
            &session,&env,with_default,2,&backend,&result)==0);
        assert(session.state==NF_STATE_VERIFIED);
        assert(session.order_count==1);
        assert(session.has_ipv4_restore);
        assert(!session.has_ipv6_restore);
    }

    assert(ctx.removes==1000);
    assert(ctx.restores==0);
    assert(nf_session_restore(&session,&backend,&result)==0);
    assert(session.state==NF_STATE_RESTORED);
    assert(ctx.restores==1);
    assert(ctx.restored_generation==1000);
    assert(session.order_count==0);

    puts("reconcile stress: PASS (1000 route recreations, latest token restored)");
    return 0;
}
