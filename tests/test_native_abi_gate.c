#include "../src/native_abi_gate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static nf_native_abi_profile complete(void) {
    nf_native_abi_profile p={0};
    p.schema=NF_NATIVE_ABI_PROFILE_SCHEMA;
    p.hardware_qualified=1;
    p.firmware_major=13;
    p.firmware_minor=60;
    for(unsigned i=0;i<NF_NATIVE_OP_COUNT;++i) {
        p.success_known[i]=1;
        p.success_raw[i]=(int32_t)(100+i);
    }
    return p;
}

static void absent_or_partial_evidence_cannot_enable_mutation(void) {
    nf_native_abi_profile p={0};
    p.schema=NF_NATIVE_ABI_PROFILE_SCHEMA;
    p.firmware_major=13; p.firmware_minor=60;
    /* Read-only calibration might establish lifecycle/getter behavior only. */
    p.success_known[NF_NATIVE_OP_NET_INIT]=1;
    p.success_raw[NF_NATIVE_OP_NET_INIT]=0;
    p.success_known[NF_NATIVE_OP_NET_TERM]=1;
    p.success_raw[NF_NATIVE_OP_NET_TERM]=0;
    p.success_known[NF_NATIVE_OP_GET_DEFAULT4]=1;
    p.success_raw[NF_NATIVE_OP_GET_DEFAULT4]=1;
    assert(nf_native_abi_validate_for_1360(&p)==
           NF_NATIVE_ABI_NOT_HARDWARE_QUALIFIED);

    p.hardware_qualified=1;
    assert(nf_native_abi_validate_for_1360(&p)==NF_NATIVE_ABI_INCOMPLETE);
}

static void every_operation_is_required(void) {
    for(unsigned missing=0;missing<NF_NATIVE_OP_COUNT;++missing) {
        nf_native_abi_profile p=complete();
        p.success_known[missing]=0;
        assert(nf_native_abi_validate_for_1360(&p)==NF_NATIVE_ABI_INCOMPLETE);
    }
}

static void wrong_firmware_or_schema_is_rejected(void) {
    nf_native_abi_profile p=complete();
    p.firmware_minor=61;
    assert(nf_native_abi_validate_for_1360(&p)==NF_NATIVE_ABI_WRONG_FIRMWARE);
    p=complete(); p.schema=99;
    assert(nf_native_abi_validate_for_1360(&p)==NF_NATIVE_ABI_BAD_SCHEMA);
}

static void raw_success_is_exact_not_zero_assumed(void) {
    nf_native_abi_profile p=complete();
    p.success_raw[NF_NATIVE_OP_GET_DEFAULT4]=1;
    assert(nf_native_abi_raw_success(
        &p,NF_NATIVE_OP_GET_DEFAULT4,1)==1);
    assert(nf_native_abi_raw_success(
        &p,NF_NATIVE_OP_GET_DEFAULT4,0)==0);

    p.success_known[NF_NATIVE_OP_DEL_DEFAULT4]=0;
    assert(nf_native_abi_raw_success(
        &p,NF_NATIVE_OP_DEL_DEFAULT4,0)==0);
}

int main(void) {
    absent_or_partial_evidence_cannot_enable_mutation();
    every_operation_is_required();
    wrong_firmware_or_schema_is_rejected();
    raw_success_is_exact_not_zero_assumed();
    puts("native ABI qualification gate tests: PASS");
    return 0;
}
