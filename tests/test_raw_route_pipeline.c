#include "../src/route_snapshot.h"
#include "../src/interface_trust.h"
#include "../src/scope_builder.h"
#include "../src/local_scope.h"
#include "../src/verify_snapshot.h"
#include "../src/controller.h"
#include "../src/environment_builder.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum {
    H_MSG_LEN=0,H_VERSION=2,H_TYPE=3,H_INDEX=4,H_FLAGS=8,H_ADDRS=12,H_SIZE=16,
    RTA_DST_T=1,RTA_GW_T=2,RTA_MASK_T=4,RTF_GW_T=2,RTF_HOST_T=4,
    AF4_T=2,AF6_T=28
};

static nf_route_wire_layout layout(void) {
    nf_route_wire_layout l={
        .header_size=H_SIZE,.off_msglen=H_MSG_LEN,.off_version=H_VERSION,
        .off_type=H_TYPE,.off_index=H_INDEX,.off_flags=H_FLAGS,
        .off_addrs=H_ADDRS,.sockaddr_align=8,.version=5,.type_get=4,
        .af_ipv4=AF4_T,.af_ipv6=AF6_T,.rta_dst=RTA_DST_T,
        .rta_gateway=RTA_GW_T,.rta_netmask=RTA_MASK_T,
        .rta_known_mask=0xff,.rtf_gateway=RTF_GW_T,
        .ipv4_addr_offset=4,.ipv6_addr_offset=8,.rtf_host=RTF_HOST_T
    };
    return l;
}

static size_t ip_sa(uint8_t *p,uint8_t family,const uint8_t *addr) {
    size_t logical=family==AF4_T?16u:28u;
    size_t off=family==AF4_T?4u:8u, bytes=family==AF4_T?4u:16u;
    size_t span=(logical+7u)&~7u;
    memset(p,0,span); p[0]=(uint8_t)logical; p[1]=family;
    memcpy(p+off,addr,bytes); return span;
}
static size_t mask_sa(uint8_t *p,uint8_t family,uint8_t prefix) {
    size_t logical=family==AF4_T?16u:28u;
    size_t off=family==AF4_T?4u:8u, bytes=family==AF4_T?4u:16u;
    size_t span=(logical+7u)&~7u;
    memset(p,0,span); p[0]=(uint8_t)logical;
    for(size_t i=0;i<bytes;++i) {
        unsigned used=prefix>=8?8u:prefix;
        p[off+i]=used? (uint8_t)(0xffu<<(8u-used)) : 0;
        prefix=prefix>used?(uint8_t)(prefix-used):0;
    }
    return span;
}
static size_t message(uint8_t *out,uint8_t family,const uint8_t *network,
                      uint8_t prefix,int gateway,uint16_t index) {
    memset(out,0,256); out[H_VERSION]=5; out[H_TYPE]=4;
    memcpy(out+H_INDEX,&index,sizeof(index));
    uint32_t flags=gateway?RTF_GW_T:0;
    uint32_t addrs=RTA_DST_T|RTA_MASK_T|(gateway?RTA_GW_T:0);
    memcpy(out+H_FLAGS,&flags,sizeof(flags)); memcpy(out+H_ADDRS,&addrs,sizeof(addrs));
    size_t off=H_SIZE; off+=ip_sa(out+off,family,network);
    if(gateway) {
        uint8_t gw[16]={0}; gw[(family==AF4_T?4:16)-1]=1;
        off+=ip_sa(out+off,family,gw);
    }
    off+=mask_sa(out+off,family,prefix);
    uint16_t len=(uint16_t)off; memcpy(out+H_MSG_LEN,&len,sizeof(len));
    return off;
}

typedef struct {
    nf_route *routes;
    size_t count;
    const nf_interface_address_record *addresses;
    size_t address_count;
    uint8_t removed[8];
    size_t remove_calls;
} fake_runtime;

static int remove_route(void *opaque,const nf_route *route,nf_restore_token *token) {
    fake_runtime *ctx=opaque;
    if(!route || route->kind!=NF_ROUTE_DEFAULT)
        return NF_REMOVE_FAILED_NO_CHANGE;
    size_t route_index=(size_t)-1;
    for(size_t i=0;i<ctx->count;++i) {
        if(ctx->routes[i].kind==NF_ROUTE_DEFAULT &&
           ctx->routes[i].family==route->family) {
            route_index=i; break;
        }
    }
    if(route_index==(size_t)-1) return NF_REMOVE_FAILED_NO_CHANGE;
    ctx->removed[route_index]=1; ++ctx->remove_calls;
    memcpy(token->bytes,&route_index,sizeof(route_index));
    token->length=sizeof(route_index);
    return 0;
}
static int restore_route(void *opaque,const nf_restore_token *token) {
    fake_runtime *ctx=opaque; size_t index;
    if(token->length!=sizeof(index)) return -1;
    memcpy(&index,token->bytes,sizeof(index));
    if(index>=ctx->count) return -1;
    ctx->removed[index]=0; return 0;
}
static int verify_route_isolation(void *opaque) {
    fake_runtime *ctx=opaque;
    nf_route fresh[8]; size_t n=0;
    for(size_t i=0;i<ctx->count;++i)
        if(!ctx->removed[i]) fresh[n++]=ctx->routes[i];
    nf_environment env;
    if (nf_build_environment(
            fresh,n,ctx->addresses,ctx->address_count,
            1,1,1,1,&env)!=NF_ENV_BUILD_OK)
        return 0;
    return nf_verify_route_isolated_snapshot(&env,fresh,n)==NF_VERIFY_OK ? 1 : 0;
}

int main(void) {
    uint8_t dump[1024]; size_t len=0;
    uint8_t net4[4]={192,168,50,0}, zero4[4]={0};
    uint8_t net6[16]={0xfd,0x12,0x34,0x56,0,0,0,0}, zero6[16]={0};
    len+=message(dump+len,AF4_T,net4,24,0,7);
    len+=message(dump+len,AF4_T,zero4,0,1,7);
    len+=message(dump+len,AF6_T,net6,64,0,7);
    len+=message(dump+len,AF6_T,zero6,0,1,7);

    nf_route routes[8]; nf_route_network_detail details[8]; size_t count=0;
    nf_route_wire_layout wire=layout();
    assert(nf_parse_route_snapshot_detailed(
        dump,len,&wire,routes,details,8,&count)==NF_ROUTE_PARSE_OK);
    assert(count==4);

    nf_interface_meta meta={7,1,1,0,0}; uint32_t trusted=7;
    assert(nf_apply_interface_trust(
        routes,count,&meta,1,&trusted,1)==NF_TRUST_OK);

    nf_interface_address_record addresses[2]={0};
    addresses[0].family=NF_AF_IPV4; addresses[0].route_ifindex=7;
    addresses[0].prefix_length=24; addresses[0].present=1;
    uint8_t a4[4]={192,168,50,42}; memcpy(addresses[0].address,a4,4);
    addresses[1].family=NF_AF_IPV6; addresses[1].route_ifindex=7;
    addresses[1].prefix_length=64; addresses[1].present=1;
    uint8_t a6[16]={0xfd,0x12,0x34,0x56,0,0,0,0,0,0,0,0,0,0,0,9};
    memcpy(addresses[1].address,a6,16);

    nf_scope_evidence evidence[8]; size_t evidence_count=0;
    assert(nf_build_scope_evidence(routes,details,count,addresses,2,
                                   evidence,8,&evidence_count)==NF_SCOPE_BUILD_OK);
    assert(evidence_count==2);
    assert(nf_apply_local_scope_evidence(
        routes,count,evidence,evidence_count)==NF_SCOPE_OK);

    nf_environment env; nf_plan_summary summary={0};
    assert(nf_build_environment(
        routes,count,addresses,2,1,1,1,1,&env)==NF_ENV_BUILD_OK);
    assert(env.ipv4_active && env.ipv6_active);
    assert(nf_plan_strict(&env,routes,count,&summary)==NF_PLAN_OK);
    assert(summary.remove_routes==2);

    fake_runtime runtime={
        .routes=routes,.count=count,
        .addresses=addresses,.address_count=2
    };
    nf_backend backend={remove_route,restore_route,verify_route_isolation,&runtime};
    nf_session session; nf_session_init(&session);
    nf_controller_result result;
    assert(nf_session_enforce_strict(
        &session,&env,routes,count,&backend,&result)==0);
    assert(session.state==NF_STATE_VERIFIED);
    assert(runtime.remove_calls==2);
    assert(result.removed_count==2);

    /* A fresh synthesized snapshot after deletion is independently accepted. */
    assert(verify_route_isolation(&runtime)==1);

    assert(nf_session_restore(&session,&backend,&result)==0);
    assert(session.state==NF_STATE_RESTORED);
    assert(runtime.removed[1]==0 && runtime.removed[3]==0);

    puts("raw-route to VERIFIED pipeline: PASS");
    return 0;
}
