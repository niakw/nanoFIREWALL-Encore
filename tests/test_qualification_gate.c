#include "../src/qualification_gate.h"
#include <assert.h>
#include <stdio.h>

static nf_qualification_profile complete(uint32_t extra) {
    return (nf_qualification_profile){
        .schema = NF_QUALIFICATION_SCHEMA,
        .firmware_major = 13,
        .firmware_minor = 60,
        .capabilities = NF_QUAL_READONLY_GETTERS |
                        NF_QUAL_ROUTE_SNAPSHOT |
                        NF_QUAL_INTERFACE_MAPPING |
                        NF_QUAL_MUTATE_DEFAULTS |
                        NF_QUAL_RESTORE_DEFAULTS |
                        extra,
        .evidence_id = 0x1360u,
    };
}

int main(void) {
    const nf_qualification_profile *current = nf_qualification_current();
    assert(!nf_qualification_allows_mutation(current, 13, 60));
    assert(!nf_qualification_allows_release(current, 13, 60));

    nf_qualification_profile p = complete(0);
    assert(nf_qualification_allows_mutation(&p, 13, 60));
    assert(!nf_qualification_allows_mutation(&p, 11, 60));
    assert(!nf_qualification_allows_release(&p, 13, 60));

    p.capabilities |= NF_QUAL_LIFECYCLE | NF_QUAL_EXTERNAL_CAPTURE;
    assert(nf_qualification_allows_release(&p, 13, 60));

    p.evidence_id = 0;
    assert(!nf_qualification_allows_mutation(&p, 13, 60));

    puts("qualification gate tests: PASS");
    return 0;
}
