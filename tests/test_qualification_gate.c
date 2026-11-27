#include "../src/qualification_gate.h"
#include <assert.h>
#include <stdio.h>

static nf_qualification_profile complete(uint32_t extra) {
    nf_qualification_profile profile = {0};
    profile.schema = NF_QUALIFICATION_SCHEMA;
    profile.firmware_major = 13;
    profile.firmware_minor = 60;
    profile.capabilities =
        NF_QUAL_READONLY_GETTERS |
        NF_QUAL_ROUTE_SNAPSHOT |
        NF_QUAL_INTERFACE_MAPPING |
        NF_QUAL_MUTATE_DEFAULTS |
        NF_QUAL_RESTORE_DEFAULTS |
        extra;
    profile.evidence_id = 0x1360u;

    profile.native_abi.schema = NF_NATIVE_ABI_PROFILE_SCHEMA;
    profile.native_abi.hardware_qualified = 1;
    profile.native_abi.firmware_major = 13;
    profile.native_abi.firmware_minor = 60;
    for (unsigned i = 0; i < NF_NATIVE_OP_COUNT; ++i) {
        profile.native_abi.success_known[i] = 1;
        profile.native_abi.success_raw[i] = (int32_t)(100 + i);
    }
    return profile;
}

int main(void) {
    const nf_qualification_profile *current = nf_qualification_current();
    assert(!nf_qualification_allows_mutation(current, 13, 60));
    assert(!nf_qualification_allows_release(current, 13, 60));

    nf_qualification_profile profile = complete(0);
    assert(nf_qualification_allows_mutation(&profile, 13, 60));
    assert(!nf_qualification_allows_mutation(&profile, 11, 60));
    assert(!nf_qualification_allows_release(&profile, 13, 60));

    profile.native_abi.success_known[NF_NATIVE_OP_DEL_DEFAULT6] = 0;
    assert(!nf_qualification_allows_mutation(&profile, 13, 60));
    profile = complete(NF_QUAL_LIFECYCLE | NF_QUAL_EXTERNAL_CAPTURE);
    assert(nf_qualification_allows_release(&profile, 13, 60));

    profile.evidence_id = 0;
    assert(!nf_qualification_allows_mutation(&profile, 13, 60));

    puts("qualification gate tests: PASS");
    return 0;
}
