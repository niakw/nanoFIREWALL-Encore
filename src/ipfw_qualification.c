#include "ipfw_qualification.h"

static const nf_ipfw_qualification_profile CURRENT={
    .schema=NF_IPFW_QUAL_SCHEMA,
    .firmware_major=13,
    .firmware_minor=60,
    .evidence_id=0,
    .capabilities=0,
    .filter_caps={0},
};

const nf_ipfw_qualification_profile *nf_ipfw_qualification_current(void) {
    return &CURRENT;
}

static int identity_ok(const nf_ipfw_qualification_profile *profile,
                       uint16_t major,uint16_t minor) {
    return profile &&
           profile->schema==NF_IPFW_QUAL_SCHEMA &&
           profile->firmware_major==major &&
           profile->firmware_minor==minor &&
           major==13 && minor==60 &&
           profile->evidence_id!=0;
}

int nf_ipfw_qualification_allows_runtime(
    const nf_ipfw_qualification_profile *profile,
    uint16_t major,uint16_t minor) {
    const uint32_t required=
        NF_IPFW_QUAL_READ_SYSCTLS |
        NF_IPFW_QUAL_LEGACY_GET |
        NF_IPFW_QUAL_CTL3_DISCOVERY |
        NF_IPFW_QUAL_ADD_BATCH |
        NF_IPFW_QUAL_DELETE_RANGE |
        NF_IPFW_QUAL_SET_ENABLE |
        NF_IPFW_QUAL_SET_SWAP |
        NF_IPFW_QUAL_DUMP_VERIFY |
        NF_IPFW_QUAL_IPV4_EFFECT |
        NF_IPFW_QUAL_IPV6_EFFECT |
        NF_IPFW_QUAL_PROTO_PORT_EFFECT |
        NF_IPFW_QUAL_ORDER_DEFAULT;

    if(!identity_ok(profile,major,minor) ||
       (profile->capabilities&required)!=required)
        return 0;

    const uint32_t filter_required=
        NF_FILTER_CAP_INBOUND |
        NF_FILTER_CAP_OUTBOUND |
        NF_FILTER_CAP_IPV4 |
        NF_FILTER_CAP_IPV6 |
        NF_FILTER_CAP_PROTOCOL |
        NF_FILTER_CAP_PORTS |
        NF_FILTER_CAP_PREFIX |
        NF_FILTER_CAP_ORDERED_RULES |
        NF_FILTER_CAP_DEFAULT_ALLOW |
        NF_FILTER_CAP_DEFAULT_DENY;

    return (profile->filter_caps.capabilities&filter_required)==filter_required;
}

int nf_ipfw_qualification_allows_autoload(
    const nf_ipfw_qualification_profile *profile,
    uint16_t major,uint16_t minor) {
    const uint32_t extra=
        NF_IPFW_QUAL_LIFECYCLE |
        NF_IPFW_QUAL_EXTERNAL_CAPTURE;
    return nf_ipfw_qualification_allows_runtime(profile,major,minor) &&
           (profile->capabilities&extra)==extra;
}

/* Manual resident admission is firmware-agnostic. Compatibility is proven
 * at runtime by read-only baseline discovery plus transactional staging and
 * exact readback before global hooks are activated. This never changes the
 * versioned release/autoload qualification profile. */
int nf_ipfw_allows_manual_resident(void){
    return 1;
}
nf_filter_backend_caps nf_ipfw_manual_caps(void){
    return (nf_filter_backend_caps){NF_FILTER_CAP_INBOUND|NF_FILTER_CAP_OUTBOUND|
        NF_FILTER_CAP_IPV4|NF_FILTER_CAP_IPV6|NF_FILTER_CAP_PROTOCOL|NF_FILTER_CAP_PORTS|
        NF_FILTER_CAP_PREFIX|NF_FILTER_CAP_ORDERED_RULES|NF_FILTER_CAP_DEFAULT_ALLOW|NF_FILTER_CAP_DEFAULT_DENY};
}
