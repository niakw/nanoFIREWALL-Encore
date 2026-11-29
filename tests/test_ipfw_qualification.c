#include "../src/ipfw_qualification.h"
#include <assert.h>
#include <stdio.h>

static nf_ipfw_qualification_profile complete_for(uint16_t major,uint16_t minor,uint32_t extra) {
    return (nf_ipfw_qualification_profile){
        .schema=NF_IPFW_QUAL_SCHEMA,
        .firmware_major=major,.firmware_minor=minor,
        .evidence_id=0x1360,
        .capabilities=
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
            NF_IPFW_QUAL_ORDER_DEFAULT |
            extra,
        .filter_caps={
            .capabilities=
                NF_FILTER_CAP_INBOUND |
                NF_FILTER_CAP_OUTBOUND |
                NF_FILTER_CAP_IPV4 |
                NF_FILTER_CAP_IPV6 |
                NF_FILTER_CAP_PROTOCOL |
                NF_FILTER_CAP_PORTS |
                NF_FILTER_CAP_PREFIX |
                NF_FILTER_CAP_ORDERED_RULES |
                NF_FILTER_CAP_DEFAULT_ALLOW |
                NF_FILTER_CAP_DEFAULT_DENY
        }
    };
}

int main(void) {
    const nf_ipfw_qualification_profile *current=
        nf_ipfw_qualification_current();
    assert(!nf_ipfw_qualification_allows_runtime(current,13,60));
    assert(nf_ipfw_allows_manual_resident());
    assert(!nf_ipfw_qualification_allows_autoload(current,13,60));

    nf_ipfw_qualification_profile p=complete_for(13,60,0);
    assert(nf_ipfw_qualification_allows_runtime(&p,13,60));
    assert(!nf_ipfw_qualification_allows_runtime(&p,13,59));
    assert(!nf_ipfw_qualification_allows_autoload(&p,13,60));

    p.capabilities|=NF_IPFW_QUAL_LIFECYCLE|
                    NF_IPFW_QUAL_EXTERNAL_CAPTURE;
    assert(nf_ipfw_qualification_allows_autoload(&p,13,60));

    p.filter_caps.capabilities&=~NF_FILTER_CAP_IPV6;
    assert(!nf_ipfw_qualification_allows_runtime(&p,13,60));

    nf_ipfw_qualification_profile future=complete_for(14,20,0);
    assert(nf_ipfw_qualification_allows_runtime(&future,14,20));
    assert(!nf_ipfw_qualification_allows_runtime(&future,13,60));

    puts("ipfw qualification tests: PASS");
    return 0;
}
