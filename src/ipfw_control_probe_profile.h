#ifndef NANOFIREWALL_IPFW_CONTROL_PROBE_PROFILE_H
#define NANOFIREWALL_IPFW_CONTROL_PROBE_PROFILE_H
#include <stdint.h>
#define NF_IPFW_CONTROL_PROBE_PROFILE_SCHEMA 1u
typedef struct {
    uint32_t schema;
    uint16_t firmware_major;
    uint16_t firmware_minor;
    uint8_t enabled;
    uint64_t evidence_id;
} nf_ipfw_control_probe_profile;
const nf_ipfw_control_probe_profile *nf_ipfw_control_probe_profile_current(void);
int nf_ipfw_control_probe_profile_ready(const nf_ipfw_control_probe_profile *,
                                        uint16_t,uint16_t);
#endif
