#include "../src/config.h"
#include "../src/interface_identity.h"
#include "../src/interface_trust.h"
#include "../src/local_scope.h"
#include "../src/default_route_backend.h"
#include "../src/controller.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const nf_interface_identity *ids;
    size_t id_count;
    uint32_t v4_gateway;
    uint8_t v6_gateway[16];
    uint32_t restored_v4;
    uint8_t restored_v6[16];
    uint32_t restored_v6_native_id;
    int get4_calls, del4_calls, set4_calls;
    int get6_calls, del6_calls, set6_calls;
    int map_calls, verify_calls;
    int verify_result;
} e2e_ctx;

static int get4(void *opaque, uint32_t *gateway) {
    e2e_ctx *c=opaque; ++c->get4_calls; *gateway=c->v4_gateway; return 0;
}
static int del4(void *opaque) {
    e2e_ctx *c=opaque; ++c->del4_calls; return 0;
}
static int set4(void *opaque, const uint32_t *gateway) {
    e2e_ctx *c=opaque; ++c->set4_calls; c->restored_v4=*gateway; return 0;
}
static int get6(void *opaque, uint8_t gateway[16]) {
    e2e_ctx *c=opaque; ++c->get6_calls; memcpy(gateway,c->v6_gateway,16); return 0;
}
static int del6(void *opaque) {
    e2e_ctx *c=opaque; ++c->del6_calls; return 0;
}
static int set6(void *opaque, uint32_t native_id, const uint8_t gateway[16]) {
    e2e_ctx *c=opaque; ++c->set6_calls;
    c->restored_v6_native_id=native_id;
    memcpy(c->restored_v6,gateway,16);
    return 0;
}
static int map_interface(void *opaque, uint32_t route_ifindex, uint32_t *native_id) {
    e2e_ctx *c=opaque; ++c->map_calls;
    return nf_route_ifindex_to_native_id(
        c->ids,c->id_count,route_ifindex,native_id)==NF_IDENTITY_OK ? 0 : -1;
}
static int verify_route_isolation(void *opaque) {
    e2e_ctx *c=opaque; ++c->verify_calls; return c->verify_result;
}

static nf_default_route_backend bind_backend(
    e2e_ctx *ctx, const nf_route *routes, size_t route_count) {
    (void)routes;
    (void)route_count;
    nf_default_route_backend backend={
        .ops={get4,del4,set4,get6,del6,set6,map_interface,ctx},
        .verify_route_isolation=verify_route_isolation,
        .verify_ctx=ctx,
    };
    return backend;
}

static void prepare_interfaces(
    nf_config *config,
    nf_interface_identity ids[2],
    nf_interface_meta meta[2],
    uint32_t trusted_route_ids[4],
    size_t *trusted_count) {
    const char *text=
        "[firewall]\n"
        "mode=strict\n"
        "trusted_interface=eth0\n"
        "reconcile_ms=100\n";
    assert(nf_config_parse(text,strlen(text),config)==NF_CONFIG_OK);

    ids[0]=(nf_interface_identity){"lo0",0,2,1};
    ids[1]=(nf_interface_identity){"eth0",1,7,1};
    assert(nf_identity_validate(ids,2)==NF_IDENTITY_OK);
    assert(nf_resolve_trusted_route_ifindices(
        config,ids,2,trusted_route_ids,4,trusted_count)==NF_IDENTITY_OK);
    assert(*trusted_count==1 && trusted_route_ids[0]==7);

    meta[0]=(nf_interface_meta){2,1,1,1,0};
    meta[1]=(nf_interface_meta){7,1,1,0,0};
}

static void complete_strict_flow_roundtrips_exact_state(void) {
    nf_config config;
    nf_interface_identity ids[2];
    nf_interface_meta meta[2];
    uint32_t trusted[4];
    size_t trusted_count=0;
    prepare_interfaces(&config,ids,meta,trusted,&trusted_count);

    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0},
        {NF_AF_IPV6,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV6,NF_ROUTE_DEFAULT,7,0,1,0},
    };
    assert(nf_apply_interface_trust(
        routes,5,meta,2,trusted,trusted_count)==NF_TRUST_OK);
    assert(routes[0].kind==NF_ROUTE_LOOPBACK);
    assert(routes[1].trusted_lan==1);
    assert(routes[3].trusted_lan==1);
    nf_scope_evidence scope[] = {
        {.route_index=1,.family=NF_AF_IPV4,.interface_id=7,.network={192,168,1,0},.interface_address={192,168,1,10},.prefix_length=24},
        {.route_index=3,.family=NF_AF_IPV6,.interface_id=7,.network={0xfd,0x12,0x34,0x56,0,0,0,0},.interface_address={0xfd,0x12,0x34,0x56,0,0,0,0,0,0,0,0,0,0,0x01,0x23},.prefix_length=64},
    };
    assert(nf_apply_local_scope_evidence(routes,5,scope,2)==NF_SCOPE_OK);

    nf_environment env={1,1,1,1,0};
    nf_plan_summary summary={0};
    assert(nf_plan_strict(&env,routes,5,&summary)==NF_PLAN_OK);
    assert(summary.remove_routes==2);

    e2e_ctx ctx={
        .ids=ids,.id_count=2,
        .v4_gateway=0x11223344u,
        .verify_result=1,
    };
    for(int i=0;i<16;++i) ctx.v6_gateway[i]=(uint8_t)(0xa0+i);

    nf_default_route_backend db=bind_backend(&ctx,routes,5);
    nf_backend backend=nf_default_backend_bind(&db);
    nf_session session; nf_session_init(&session);
    nf_controller_result result;

    assert(nf_session_enforce_strict(
        &session,&env,routes,5,&backend,&result)==0);
    assert(session.state==NF_STATE_VERIFIED);
    assert(result.removed_count==2);
    assert(ctx.get4_calls==1 && ctx.del4_calls==1);
    assert(ctx.get6_calls==1 && ctx.del6_calls==1);
    assert(ctx.map_calls==1 && ctx.verify_calls==1);
    assert(ctx.set4_calls==0 && ctx.set6_calls==0);

    assert(nf_session_restore(&session,&backend,&result)==0);
    assert(session.state==NF_STATE_RESTORED);
    assert(ctx.restored_v4==ctx.v4_gateway);
    assert(ctx.restored_v6_native_id==1);
    assert(memcmp(ctx.restored_v6,ctx.v6_gateway,16)==0);
}

static void untrusted_second_interface_blocks_before_mutation(void) {
    nf_config config;
    nf_interface_identity ids[2];
    nf_interface_meta meta[3];
    uint32_t trusted[4];
    size_t trusted_count=0;
    nf_interface_meta base[2];
    prepare_interfaces(&config,ids,base,trusted,&trusted_count);
    meta[0]=base[0]; meta[1]=base[1];
    meta[2]=(nf_interface_meta){11,1,1,0,0};

    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,11,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0},
    };
    assert(nf_apply_interface_trust(
        routes,3,meta,3,trusted,trusted_count)==NF_TRUST_OK);
    assert(routes[1].trusted_lan==0);
    nf_scope_evidence scope = {.route_index=0,.family=NF_AF_IPV4,.interface_id=7,.network={192,168,1,0},.interface_address={192,168,1,10},.prefix_length=24};
    assert(nf_apply_local_scope_evidence(routes,3,&scope,1)==NF_SCOPE_OK);

    nf_environment env={1,0,1,1,0};
    e2e_ctx ctx={.ids=ids,.id_count=2,.verify_result=1};
    nf_default_route_backend db=bind_backend(&ctx,routes,3);
    nf_backend backend=nf_default_backend_bind(&db);
    nf_session session; nf_session_init(&session);
    nf_controller_result result;

    assert(nf_session_enforce_strict(
        &session,&env,routes,3,&backend,&result)==-1);
    assert(result.plan_result==NF_PLAN_UNTRUSTED_CONNECTED_ROUTE);
    assert(ctx.get4_calls==0 && ctx.del4_calls==0);
    assert(ctx.verify_calls==0);
}

static void unknown_configured_interface_blocks_before_policy(void) {
    const char *text=
        "[firewall]\nmode=strict\ntrusted_interface=gbe0\n";
    nf_config config;
    assert(nf_config_parse(text,strlen(text),&config)==NF_CONFIG_OK);
    nf_interface_identity ids[]={{"eth0",1,7,1}};
    uint32_t trusted[4]; size_t count=0;
    assert(nf_resolve_trusted_route_ifindices(
        &config,ids,1,trusted,4,&count)==NF_IDENTITY_TRUSTED_NAME_NOT_FOUND);
    assert(count==0);
}

static void verification_failure_stays_fail_closed(void) {
    nf_config config;
    nf_interface_identity ids[2];
    nf_interface_meta meta[2];
    uint32_t trusted[4];
    size_t trusted_count=0;
    prepare_interfaces(&config,ids,meta,trusted,&trusted_count);

    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0},
    };
    assert(nf_apply_interface_trust(
        routes,2,meta,2,trusted,trusted_count)==NF_TRUST_OK);
    nf_scope_evidence scope = {.route_index=0,.family=NF_AF_IPV4,.interface_id=7,.network={192,168,1,0},.interface_address={192,168,1,10},.prefix_length=24};
    assert(nf_apply_local_scope_evidence(routes,2,&scope,1)==NF_SCOPE_OK);

    nf_environment env={1,0,1,1,0};
    e2e_ctx ctx={
        .ids=ids,.id_count=2,.v4_gateway=0x55667788u,.verify_result=0
    };
    nf_default_route_backend db=bind_backend(&ctx,routes,2);
    nf_backend backend=nf_default_backend_bind(&db);
    nf_session session; nf_session_init(&session);
    nf_controller_result result;

    assert(nf_session_enforce_strict(
        &session,&env,routes,2,&backend,&result)==-1);
    assert(session.state==NF_STATE_DEGRADED);
    assert(ctx.del4_calls==1);
    assert(ctx.set4_calls==0);
    assert(session.has_ipv4_restore);

    assert(nf_session_restore(&session,&backend,&result)==0);
    assert(ctx.set4_calls==1);
    assert(ctx.restored_v4==ctx.v4_gateway);
}

int main(void) {
    complete_strict_flow_roundtrips_exact_state();
    untrusted_second_interface_blocks_before_mutation();
    unknown_configured_interface_blocks_before_policy();
    verification_failure_stays_fail_closed();
    puts("offline end-to-end strict pipeline: PASS");
    return 0;
}
