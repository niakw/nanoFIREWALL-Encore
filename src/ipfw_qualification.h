#ifndef NANOFIREWALL_IPFW_QUALIFICATION_H
#define NANOFIREWALL_IPFW_QUALIFICATION_H

#include "filter_caps.h"
#include <stdint.h>

#define NF_IPFW_QUAL_SCHEMA 1u

enum {
    NF_IPFW_QUAL_READ_SYSCTLS       = 1u << 0,
    NF_IPFW_QUAL_LEGACY_GET         = 1u << 1,
    NF_IPFW_QUAL_CTL3_DISCOVERY     = 1u << 2,
    NF_IPFW_QUAL_ADD_BATCH          = 1u << 3,
    NF_IPFW_QUAL_DELETE_RANGE       = 1u << 4,
    NF_IPFW_QUAL_SET_ENABLE         = 1u << 5,
    NF_IPFW_QUAL_SET_SWAP           = 1u << 6,
    NF_IPFW_QUAL_DUMP_VERIFY        = 1u << 7,
    NF_IPFW_QUAL_IPV4_EFFECT        = 1u << 8,
    NF_IPFW_QUAL_IPV6_EFFECT        = 1u << 9,
    NF_IPFW_QUAL_PROTO_PORT_EFFECT  = 1u << 10,
    NF_IPFW_QUAL_ORDER_DEFAULT      = 1u << 11,
    NF_IPFW_QUAL_LIFECYCLE          = 1u << 12,
    NF_IPFW_QUAL_EXTERNAL_CAPTURE   = 1u << 13
};

typedef struct {
    uint32_t schema;
    uint16_t firmware_major;
    uint16_t firmware_minor;
    uint32_t evidence_id;
    uint32_t capabilities;
    nf_filter_backend_caps filter_caps;
} nf_ipfw_qualification_profile;

/* Current main deliberately returns a zero-evidence, zero-capability profile. */
const nf_ipfw_qualification_profile *nf_ipfw_qualification_current(void);

int nf_ipfw_qualification_allows_runtime(
    const nf_ipfw_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor);

int nf_ipfw_qualification_allows_autoload(
    const nf_ipfw_qualification_profile *profile,
    uint16_t firmware_major,
    uint16_t firmware_minor);

int nf_ipfw_allows_manual_resident(uint16_t major,uint16_t minor);
nf_filter_backend_caps nf_ipfw_manual_caps(void);

#endif
