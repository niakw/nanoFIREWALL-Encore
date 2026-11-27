#include "mutation_probe_profile.h"

static const nf_mutation_probe_profile CURRENT = {
    .schema = NF_MUTATION_PROBE_PROFILE_SCHEMA,
    .enabled = 0,
    .firmware_major = 13,
    .firmware_minor = 60,
    .evidence_id = 0,
};

const nf_mutation_probe_profile *nf_mutation_probe_profile_current(void) {
    return &CURRENT;
}

int nf_mutation_probe_profile_ready(
    const nf_mutation_probe_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    return profile &&
           profile->schema == NF_MUTATION_PROBE_PROFILE_SCHEMA &&
           profile->enabled == 1 &&
           profile->firmware_major == firmware_major &&
           profile->firmware_minor == firmware_minor &&
           profile->evidence_id != 0 &&
           profile->init_known == 1 &&
           profile->term_known == 1 &&
           profile->get4_known == 1 &&
           profile->get6_known == 1;
}
