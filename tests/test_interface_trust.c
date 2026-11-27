#include "../src/interface_trust.h"
#include <assert.h>
#include <stdio.h>

static void explicit_trust_and_loopback_only(void) {
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,1,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,2,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,1,0,1,0},
    };
    nf_interface_meta meta[] = {
        {1,1,1,0,0},
        {2,1,1,1,0},
    };
    uint32_t trusted[] = {1};
    assert(nf_apply_interface_trust(routes,3,meta,2,trusted,1)==NF_TRUST_OK);
    assert(routes[0].kind==NF_ROUTE_CONNECTED && routes[0].trusted_lan==1);
    assert(routes[0].local_scope_verified==0);
    assert(routes[1].kind==NF_ROUTE_LOOPBACK && routes[1].trusted_lan==1);
    assert(routes[2].kind==NF_ROUTE_DEFAULT && routes[2].trusted_lan==0);
}

static void unlisted_connected_path_stays_untrusted(void) {
    nf_route routes[] = {
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,1,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,3,0,0,0},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,1,0,1,0},
    };
    nf_interface_meta meta[]={{1,1,1,0,0},{3,1,1,0,0}};
    uint32_t trusted[]={1};
    assert(nf_apply_interface_trust(routes,3,meta,2,trusted,1)==NF_TRUST_OK);
    assert(routes[0].trusted_lan==1);
    assert(routes[1].trusted_lan==0);
    /* Scope proof is a separate stage; prove only the trusted route here so
     * the second connected route remains the intended rejection cause. */
    routes[0].local_scope_verified=1;
    nf_environment env={1,0,1,1,0};
    assert(nf_plan_strict(&env,routes,3,NULL)==NF_PLAN_UNTRUSTED_CONNECTED_ROUTE);
}

static void point_to_point_cannot_be_trusted(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,5,0,0,0};
    nf_interface_meta meta={5,1,1,0,1};
    uint32_t trusted=5;
    assert(nf_apply_interface_trust(&route,1,&meta,1,&trusted,1)==
           NF_TRUST_POINT_TO_POINT);
    assert(route.trusted_lan==0);
}

static void down_or_unknown_interface_fails_closed(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,5,0,0,0};
    nf_interface_meta down={5,1,0,0,0};
    uint32_t trusted=5;
    assert(nf_apply_interface_trust(&route,1,&down,1,&trusted,1)==
           NF_TRUST_INTERFACE_DOWN);

    nf_interface_meta other={7,1,1,0,0};
    assert(nf_apply_interface_trust(&route,1,&other,1,NULL,0)==
           NF_TRUST_UNKNOWN_ROUTE_INTERFACE);
}

static void zero_route_interface_id_is_rejected(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,0,0,0,0};
    nf_interface_meta meta={0,1,1,0,0};
    uint32_t trusted=0;
    assert(nf_apply_interface_trust(&route,1,&meta,1,&trusted,1)==
           NF_TRUST_INVALID_INTERFACE_ID);
}

static void duplicate_metadata_or_config_is_rejected(void) {
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,1,0,0,0};
    nf_interface_meta meta[]={{1,1,1,0,0},{1,1,1,0,0}};
    uint32_t trusted=1;
    assert(nf_apply_interface_trust(&route,1,meta,2,&trusted,1)==
           NF_TRUST_DUPLICATE_INTERFACE);

    nf_interface_meta one={1,1,1,0,0};
    uint32_t duplicate[]={1,1};
    assert(nf_apply_interface_trust(&route,1,&one,1,duplicate,2)==
           NF_TRUST_DUPLICATE_INTERFACE);
}

int main(void) {
    explicit_trust_and_loopback_only();
    unlisted_connected_path_stays_untrusted();
    point_to_point_cannot_be_trusted();
    down_or_unknown_interface_fails_closed();
    zero_route_interface_id_is_rejected();
    duplicate_metadata_or_config_is_rejected();
    puts("interface trust tests: PASS");
    return 0;
}
