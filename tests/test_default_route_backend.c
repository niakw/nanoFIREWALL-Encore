#include "../src/default_route_backend.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t v4_gateway;
    uint8_t v6_gateway[16];
    uint32_t restored_v4;
    uint8_t restored_v6[16];
    uint32_t restored_v6_interface;
    int del4_calls, del6_calls, set4_calls, set6_calls;
    int fail_get4, fail_get6, fail_del4, fail_del6, fail_set4, fail_set6;
    int verify;
    int fail_map;
    uint32_t mapped_native_id;
    uint32_t mapped_route_ifindex;
} fake_native;

static int get4(void *o, uint32_t *g) {
    fake_native *f=o; if(f->fail_get4) return -1; *g=f->v4_gateway; return 0;
}
static int del4(void *o) {
    fake_native *f=o; ++f->del4_calls; return f->fail_del4 ? -1 : 0;
}
static int set4(void *o, const uint32_t *g) {
    fake_native *f=o; ++f->set4_calls; if(f->fail_set4) return -1; f->restored_v4=*g; return 0;
}
static int get6(void *o, uint8_t g[16]) {
    fake_native *f=o; if(f->fail_get6) return -1; memcpy(g,f->v6_gateway,16); return 0;
}
static int del6(void *o) {
    fake_native *f=o; ++f->del6_calls; return f->fail_del6 ? -1 : 0;
}
static int set6(void *o, uint32_t iface, const uint8_t g[16]) {
    fake_native *f=o; ++f->set6_calls; if(f->fail_set6) return -1;
    f->restored_v6_interface=iface; memcpy(f->restored_v6,g,16); return 0;
}
static int map_ifindex(void *o, uint32_t route_ifindex, uint32_t *native_id) {
    fake_native *f=o;
    f->mapped_route_ifindex=route_ifindex;
    if(f->fail_map) return -1;
    *native_id=f->mapped_native_id;
    return 0;
}
static int verify(void *o) { return ((fake_native*)o)->verify; }

static nf_default_route_backend fixture(fake_native *f, nf_route routes[4]) {
    routes[0]=(nf_route){NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1};
    routes[1]=(nf_route){NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0};
    routes[2]=(nf_route){NF_AF_IPV6,NF_ROUTE_CONNECTED,7,1,0,1};
    routes[3]=(nf_route){NF_AF_IPV6,NF_ROUTE_DEFAULT,7,0,1,0};
    nf_default_route_backend b = {
        .routes=routes,.route_count=4,
        .ops={get4,del4,set4,get6,del6,set6,map_ifindex,f},
        .verify_no_wan=verify,.verify_ctx=f
    };
    return b;
}

static void exact_gateway_roundtrip_on_verification_failure(void) {
    nf_route routes[4];
    fake_native f={0};
    f.v4_gateway=0x11223344u;
    f.mapped_native_id=4;
    for(int i=0;i<16;i++) f.v6_gateway[i]=(uint8_t)(i*7+3);
    f.verify=0;
    nf_default_route_backend db=fixture(&f,routes);
    nf_backend b=nf_default_backend_bind(&db);
    nf_environment env={1,1,1,1,0};
    nf_session session; nf_session_init(&session);
    nf_controller_result result;
    assert(nf_session_enforce_strict(&session,&env,routes,4,&b,&result)==-1);
    assert(result.state==NF_STATE_DEGRADED);
    assert(f.del4_calls==1 && f.del6_calls==1);
    assert(f.set4_calls==0 && f.set6_calls==0);
    assert(nf_session_restore(&session,&b,&result)==0);
    assert(result.state==NF_STATE_RESTORED);
    assert(f.set4_calls==1 && f.restored_v4==f.v4_gateway);
    assert(f.mapped_route_ifindex==7);
    assert(f.set6_calls==1 && f.restored_v6_interface==4);
    assert(memcmp(f.restored_v6,f.v6_gateway,16)==0);
}

static void delete_failure_does_not_publish_restore_token(void) {
    nf_route routes[4];
    fake_native f={0};
    f.v4_gateway=0xaabbccddu; f.fail_del4=1; f.verify=1;
    nf_default_route_backend db=fixture(&f,routes);
    nf_restore_token token;
    memset(&token,0xaa,sizeof(token));
    assert(nf_default_backend_remove(&db,1,&token)==NF_REMOVE_FAILED_UNKNOWN);
    assert(token.length>0);
    /* Gateway was captured before the ambiguous delete result, so an
     * explicit recovery path still has exact restoration material. */
    assert(nf_default_backend_restore(&db,&token)==0);
    assert(f.set4_calls==1 && f.restored_v4==f.v4_gateway);
}

static void getter_failure_never_mutates(void) {
    nf_route routes[4];
    fake_native f={0};
    f.fail_get4=1;
    nf_default_route_backend db=fixture(&f,routes);
    nf_restore_token token={0};
    assert(nf_default_backend_remove(&db,1,&token)==NF_REMOVE_FAILED_NO_CHANGE);
    assert(f.del4_calls==0);
}

static void missing_ipv6_mapping_fails_before_get_or_delete(void) {
    nf_route routes[4];
    fake_native f={0};
    f.mapped_native_id=4;
    nf_default_route_backend db=fixture(&f,routes);
    db.ops.route_ifindex_to_native_id=NULL;
    nf_restore_token token={0};
    assert(nf_default_backend_remove(&db,3,&token)==NF_REMOVE_FAILED_NO_CHANGE);
    assert(f.del6_calls==0);
    assert(token.length==0);
}

static void failed_ipv6_mapping_fails_before_get_or_delete(void) {
    nf_route routes[4];
    fake_native f={0};
    f.fail_map=1;
    nf_default_route_backend db=fixture(&f,routes);
    nf_restore_token token={0};
    assert(nf_default_backend_remove(&db,3,&token)==-1);
    assert(f.del6_calls==0);
    assert(token.length==0);
}

static void unknown_family_token_is_rejected_without_setter(void) {
    nf_route routes[4];
    fake_native f={0}; f.v4_gateway=0x01020304u;
    nf_default_route_backend db=fixture(&f,routes);
    nf_restore_token token={0};
    assert(nf_default_backend_remove(&db,1,&token)==NF_REMOVE_OK);
    assert(token.length>0);
    token.bytes[4]=99;
    assert(nf_default_backend_restore(&db,&token)==-1);
    assert(f.set4_calls==0 && f.set6_calls==0);
}

static void malformed_token_is_rejected_without_setter(void) {
    nf_route routes[4];
    fake_native f={0};
    nf_default_route_backend db=fixture(&f,routes);
    nf_restore_token token={0};
    token.length=14;
    assert(nf_default_backend_restore(&db,&token)==-1);
    assert(f.set4_calls==0 && f.set6_calls==0);
}

static void controller_keeps_ambiguous_backend_token_but_never_claims_restored(void) {
    nf_route routes[4];
    fake_native f={0};
    f.v4_gateway=0x01020304u; f.fail_del4=1; f.verify=1;
    nf_default_route_backend db=fixture(&f,routes);
    nf_backend b=nf_default_backend_bind(&db);
    nf_environment env={1,0,1,1,0};
    nf_route v4routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,2,0,1,0},
    };
    db.routes=v4routes; db.route_count=2;
    nf_session session; nf_session_init(&session);
    nf_controller_result result;
    assert(nf_session_enforce_strict(
        &session,&env,v4routes,2,&b,&result)==-1);
    assert(session.state==NF_STATE_DEGRADED);
    assert(session.recovery_compromised);
    assert(session.has_ipv4_restore);
    assert(nf_session_restore(&session,&b,&result)==-1);
    assert(f.set4_calls==1 && f.restored_v4==f.v4_gateway);
    assert(session.state==NF_STATE_DEGRADED);
}

int main(void) {
    exact_gateway_roundtrip_on_verification_failure();
    delete_failure_does_not_publish_restore_token();
    getter_failure_never_mutates();
    missing_ipv6_mapping_fails_before_get_or_delete();
    failed_ipv6_mapping_fails_before_get_or_delete();
    unknown_family_token_is_rejected_without_setter();
    malformed_token_is_rejected_without_setter();
    controller_keeps_ambiguous_backend_token_but_never_claims_restored();
    puts("default route backend tests: PASS");
    return 0;
}
