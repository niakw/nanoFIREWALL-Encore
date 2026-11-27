#ifndef NANOFIREWALL_MUTATION_PROBE_PROFILE_H
#define NANOFIREWALL_MUTATION_PROBE_PROFILE_H

#include <stdint.h>

#define NF_MUTATION_PROBE_PROFILE_SCHEMA 1u

typedef struct {
    uint32_t schema;
    uint8_t enabled;
    uint8_t firmware_major;
    uint8_t firmware_minor;
    uint8_t init_known;
    uint8_t term_known; /* optional pre-known value; probe can measure it */
    uint8_t get4_known;
    uint8_t get6_known;
    int32_t init_success_raw;
    int32_t term_success_raw;
    int32_t get4_success_raw;
    int32_t get6_success_raw;
    uint64_t evidence_id;
} nf_mutation_probe_profile;

/* Checked-in profile is intentionally disabled until the manual read-only
 * calibration has been reviewed for the exact 13.60 console. */
const nf_mutation_probe_profile *nf_mutation_probe_profile_current(void);
int nf_mutation_probe_profile_ready(
    const nf_mutation_probe_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor);

#endif
