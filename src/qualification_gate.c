#include "qualification_gate.h"

static const nf_qualification_profile CURRENT = {
    .schema = NF_QUALIFICATION_SCHEMA,
    .firmware_major = 13,
    .firmware_minor = 60,
    .capabilities = 0,
    .evidence_id = 0,
    .native_abi = {
        .schema = NF_NATIVE_ABI_PROFILE_SCHEMA,
        .hardware_qualified = 0,
        .firmware_major = 13,
        .firmware_minor = 60,
    },
};

const nf_qualification_profile *nf_qualification_current(void) {
    return &CURRENT;
}

static int identity_valid(const nf_qualification_profile *profile,
                          uint16_t firmware_major,
                          uint16_t firmware_minor) {
    return profile &&
           profile->schema == NF_QUALIFICATION_SCHEMA &&
           profile->firmware_major == firmware_major &&
           profile->firmware_minor == firmware_minor &&
           profile->evidence_id != 0;
}

int nf_qualification_allows_mutation(
    const nf_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    const uint32_t required =
        NF_QUAL_READONLY_GETTERS |
        NF_QUAL_ROUTE_SNAPSHOT |
        NF_QUAL_INTERFACE_MAPPING |
        NF_QUAL_MUTATE_DEFAULTS |
        NF_QUAL_RESTORE_DEFAULTS;

    if (!identity_valid(profile, firmware_major, firmware_minor))
        return 0;
    if ((profile->capabilities & required) != required)
        return 0;

    /* v1 deliberately supports one qualified native profile: PS5 13.60. */
    if (firmware_major != 13 || firmware_minor != 60)
        return 0;
    return nf_native_abi_validate_for_1360(&profile->native_abi) ==
           NF_NATIVE_ABI_OK;
}

int nf_qualification_allows_release(
    const nf_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    const uint32_t release_required =
        NF_QUAL_LIFECYCLE | NF_QUAL_EXTERNAL_CAPTURE;

    return nf_qualification_allows_mutation(
               profile, firmware_major, firmware_minor) &&
           (profile->capabilities & release_required) == release_required;
}
