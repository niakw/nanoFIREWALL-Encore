#include "qualification_gate.h"

static const nf_qualification_profile CURRENT = {
    .schema = NF_QUALIFICATION_SCHEMA,
    .firmware_major = 13,
    .firmware_minor = 60,
    .capabilities = 0,
    .evidence_id = 0,
    .get_v4_success = NF_QUAL_RC_UNKNOWN,
    .del_v4_success = NF_QUAL_RC_UNKNOWN,
    .set_v4_success = NF_QUAL_RC_UNKNOWN,
    .get_v6_success = NF_QUAL_RC_UNKNOWN,
    .del_v6_success = NF_QUAL_RC_UNKNOWN,
    .set_v6_success = NF_QUAL_RC_UNKNOWN,
};

const nf_qualification_profile *nf_qualification_current(void) {
    return &CURRENT;
}

static int identity_valid(const nf_qualification_profile *p,
                          uint16_t major,
                          uint16_t minor) {
    return p && p->schema == NF_QUALIFICATION_SCHEMA &&
           p->firmware_major == major &&
           p->firmware_minor == minor &&
           p->evidence_id != 0;
}

int nf_qualification_allows_mutation(const nf_qualification_profile *p,
                                     uint16_t major,
                                     uint16_t minor) {
    const uint32_t required =
        NF_QUAL_READONLY_GETTERS |
        NF_QUAL_ROUTE_SNAPSHOT |
        NF_QUAL_INTERFACE_MAPPING |
        NF_QUAL_MUTATE_DEFAULTS |
        NF_QUAL_RESTORE_DEFAULTS;
    return identity_valid(p, major, minor) &&
           (p->capabilities & required) == required &&
           p->get_v4_success != NF_QUAL_RC_UNKNOWN &&
           p->del_v4_success != NF_QUAL_RC_UNKNOWN &&
           p->set_v4_success != NF_QUAL_RC_UNKNOWN &&
           p->get_v6_success != NF_QUAL_RC_UNKNOWN &&
           p->del_v6_success != NF_QUAL_RC_UNKNOWN &&
           p->set_v6_success != NF_QUAL_RC_UNKNOWN;
}

int nf_qualification_allows_release(const nf_qualification_profile *p,
                                    uint16_t major,
                                    uint16_t minor) {
    const uint32_t required =
        NF_QUAL_READONLY_GETTERS |
        NF_QUAL_ROUTE_SNAPSHOT |
        NF_QUAL_INTERFACE_MAPPING |
        NF_QUAL_MUTATE_DEFAULTS |
        NF_QUAL_RESTORE_DEFAULTS |
        NF_QUAL_LIFECYCLE |
        NF_QUAL_EXTERNAL_CAPTURE;
    return identity_valid(p, major, minor) &&
           (p->capabilities & required) == required;
}
