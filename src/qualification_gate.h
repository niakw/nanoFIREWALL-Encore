#ifndef NANOFIREWALL_QUALIFICATION_GATE_H
#define NANOFIREWALL_QUALIFICATION_GATE_H

#include "native_abi_gate.h"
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

typedef struct {
    uint32_t schema;
    uint16_t firmware_major;
    uint16_t firmware_minor;
    uint32_t capabilities;
    uint64_t evidence_id;
    nf_native_abi_profile native_abi;
} nf_qualification_profile;

/*
 * The checked-in profile is deliberately locked. It may describe target
 * firmware 13.60, but it carries no hardware qualification/evidence and
 * therefore cannot unlock Sony route mutation.
 */
const nf_qualification_profile *nf_qualification_current(void);

int nf_qualification_allows_mutation(
    const nf_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor);

int nf_qualification_allows_release(
    const nf_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor);

#endif
