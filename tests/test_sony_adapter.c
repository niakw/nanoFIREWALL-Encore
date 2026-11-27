#include "../src/sony_adapter.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int rc_init = 1, rc_term = 2;
static int rc_get4 = 11, rc_del4 = 12, rc_set4 = 13;
static int rc_get6 = 21, rc_del6 = 22, rc_set6 = 23;
static int map_values[NF_SONY_INTERFACE_SCAN_MAX];

static int net_init(void) { return rc_init; }
static int net_term(void) { return rc_term; }
static int get4(uint32_t *g) { *g = 0x11223344u; return rc_get4; }
static int del4(void) { return rc_del4; }
static int set4(const uint32_t *g) { return g ? rc_set4 : -999; }
static int get6(uint8_t g[16]) {
    for (int i = 0; i < 16; ++i) g[i] = (uint8_t)(i + 1);
    return rc_get6;
}
static int del6(void) { return rc_del6; }
static int set6(int id, const uint8_t g[16]) {
    return id >= 0 && g ? rc_set6 : -999;
}
static int name_to_index(uint32_t id) {
    return id < NF_SONY_INTERFACE_SCAN_MAX ? map_values[id] : -1;
}

static nf_qualification_profile qualified(void) {
    return (nf_qualification_profile){
        .schema=NF_QUALIFICATION_SCHEMA,
        .firmware_major=13,
        .firmware_minor=60,
        .capabilities=NF_QUAL_READONLY_GETTERS |
                      NF_QUAL_ROUTE_SNAPSHOT |
                      NF_QUAL_INTERFACE_MAPPING |
                      NF_QUAL_MUTATE_DEFAULTS |
                      NF_QUAL_RESTORE_DEFAULTS,
        .evidence_id=0xabc,
        .native_abi={
            .schema=NF_NATIVE_ABI_PROFILE_SCHEMA,
            .hardware_qualified=1,
            .firmware_major=13,
            .firmware_minor=60,
            .success_known={1,1,1,1,1,1,1,1},
            .success_raw={1,2,11,12,13,21,22,23},
        },
    };
}

static nf_sony_adapter fake_adapter(void) {
    nf_sony_adapter a;
    memset(&a, 0, sizeof(a));
    a.qualification = qualified();
    a.net_init=net_init; a.net_term=net_term; a.net_initialized=1;
    a.get4=get4; a.del4=del4; a.set4=set4;
    a.get6=get6; a.del6=del6; a.set6=set6;
    a.name_to_index=name_to_index;
    return a;
}

static void exact_return_codes_are_required(void) {
    nf_sony_adapter a=fake_adapter();
    nf_default_route_ops ops=nf_sony_adapter_ops(&a);
    uint32_t g4=0;
    uint8_t g6[16]={0};
    assert(ops.get_default_v4(ops.ctx,&g4)==0);
    assert(g4==0x11223344u);
    assert(ops.del_default_v4(ops.ctx)==0);
    assert(ops.set_default_v4(ops.ctx,&g4)==0);
    assert(ops.get_default_v6(ops.ctx,g6)==0);
    assert(ops.del_default_v6(ops.ctx)==0);
    assert(ops.set_default_v6(ops.ctx,3,g6)==0);

    rc_del4=99;
    assert(ops.del_default_v4(ops.ctx)!=0);
    rc_del4=12;
    rc_get6=99;
    assert(ops.get_default_v6(ops.ctx,g6)!=0);
    rc_get6=21;
}

static void interface_mapping_requires_exactly_one_match(void) {
    memset(map_values,0xff,sizeof(map_values));
    map_values[3]=7;
    nf_sony_adapter a=fake_adapter();
    nf_default_route_ops ops=nf_sony_adapter_ops(&a);
    uint32_t native=99;
    assert(ops.route_ifindex_to_native_id(ops.ctx,7,&native)==0);
    assert(native==3);

    map_values[4]=7;
    assert(ops.route_ifindex_to_native_id(ops.ctx,7,&native)!=0);
    map_values[4]=-1;
    assert(ops.route_ifindex_to_native_id(ops.ctx,8,&native)!=0);
}

static void incomplete_profile_is_not_mutation_qualified(void) {
    nf_qualification_profile q=qualified();
    q.native_abi.success_known[NF_NATIVE_OP_DEL_DEFAULT6]=0;
    assert(!nf_qualification_allows_mutation(&q,13,60));
}

int main(void) {
    exact_return_codes_are_required();
    interface_mapping_requires_exactly_one_match();
    incomplete_profile_is_not_mutation_qualified();
    puts("sony adapter tests: PASS");
    return 0;
}
