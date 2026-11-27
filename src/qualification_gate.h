#ifndef NANOFIREWALL_QUALIFICATION_GATE_H
#define NANOFIREWALL_QUALIFICATION_GATE_H

#include <stdint.h>

#define NF_QUALIFICATION_SCHEMA 1u

enum {
    NF_QUAL_READONLY_GETTERS = 1u << 0,
    NF_QUAL_ROUTE_SNAPSHOT = 1u << 1,
    NF_QUAL_INTERFACE_MAPPING = 1u << 2,
    NF_QUAL_MUTATE_DEFAULTS = 1u << 3,
    NF_QUAL_RESTORE_DEFAULTS = 1u << 4,
    NF_QUAL_LIFECYCLE = 1u << 5,
    NF_QUAL_EXTERNAL_CAPTURE = 1u << 6
};

#define NF_QUAL_RC_UNKNOWN ((int32_t)(-2147483647 - 1))

typedef struct {
    uint32_t schema;
    uint16_t firmware_major;
    uint16_t firmware_minor;
    uint32_t capabilities;
    uint64_t evidence_id;
    int32_t get_v4_success;
    int32_t del_v4_success;
    int32_t set_v4_success;
    int32_t get_v6_success;
    int32_t del_v6_success;
    int32_t set_v6_success;
} nf_qualification_profile;

const nf_qualification_profile *nf_qualification_current(void);
int nf_qualification_allows_mutation(const nf_qualification_profile *profile,
                                     uint16_t firmware_major,
                                     uint16_t firmware_minor);
int nf_qualification_allows_release(const nf_qualification_profile *profile,
                                    uint16_t firmware_major,
                                    uint16_t firmware_minor);

#endif
