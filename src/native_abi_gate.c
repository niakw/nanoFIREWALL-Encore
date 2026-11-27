#include "native_abi_gate.h"

nf_native_abi_result nf_native_abi_validate_for_1360(
    const nf_native_abi_profile *profile) {
    if (!profile) return NF_NATIVE_ABI_BAD_INPUT;
    if (profile->schema != NF_NATIVE_ABI_PROFILE_SCHEMA)
        return NF_NATIVE_ABI_BAD_SCHEMA;
    if (profile->hardware_qualified != 1)
        return NF_NATIVE_ABI_NOT_HARDWARE_QUALIFIED;
    if (profile->firmware_major != 13 || profile->firmware_minor != 60)
        return NF_NATIVE_ABI_WRONG_FIRMWARE;
    for (unsigned i = 0; i < NF_NATIVE_OP_COUNT; ++i)
        if (profile->success_known[i] != 1)
            return NF_NATIVE_ABI_INCOMPLETE;
    return NF_NATIVE_ABI_OK;
}

int nf_native_abi_raw_success(
    const nf_native_abi_profile *profile,
    nf_native_operation operation,
    int32_t raw) {
    if (!profile || operation < 0 || operation >= NF_NATIVE_OP_COUNT)
        return 0;
    if (profile->success_known[operation] != 1)
        return 0;
    return raw == profile->success_raw[operation] ? 1 : 0;
}

const char *nf_native_abi_result_name(nf_native_abi_result result) {
    switch (result) {
    case NF_NATIVE_ABI_OK: return "OK";
    case NF_NATIVE_ABI_BAD_INPUT: return "BAD_INPUT";
    case NF_NATIVE_ABI_BAD_SCHEMA: return "BAD_SCHEMA";
    case NF_NATIVE_ABI_NOT_HARDWARE_QUALIFIED:
        return "NOT_HARDWARE_QUALIFIED";
    case NF_NATIVE_ABI_WRONG_FIRMWARE: return "WRONG_FIRMWARE";
    case NF_NATIVE_ABI_INCOMPLETE: return "INCOMPLETE";
    default: return "UNKNOWN";
    }
}
