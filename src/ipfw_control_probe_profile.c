#include "ipfw_control_probe_profile.h"
static const nf_ipfw_control_probe_profile CURRENT={
    .schema=NF_IPFW_CONTROL_PROBE_PROFILE_SCHEMA,
    .firmware_major=13,.firmware_minor=60,
    /* Reviewed read-only PS5 13.60 inventory, 2026-11-28 08:49:54 UTC.
     * Manual disabled-set probe only; production profile remains locked. */
    .enabled=1,.evidence_id=20261128u,
};
const nf_ipfw_control_probe_profile *nf_ipfw_control_probe_profile_current(void){
    return &CURRENT;
}
int nf_ipfw_control_probe_profile_ready(const nf_ipfw_control_probe_profile *p,
                                        uint16_t major,uint16_t minor){
    return p && p->schema==NF_IPFW_CONTROL_PROBE_PROFILE_SCHEMA &&
           p->enabled==1 && p->evidence_id!=0 &&
           p->firmware_major==13 && p->firmware_minor==60 &&
           major==13 && minor==60;
}
