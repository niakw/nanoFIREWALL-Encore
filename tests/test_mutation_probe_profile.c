#include "../src/mutation_probe_profile.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    const nf_mutation_probe_profile *current =
        nf_mutation_probe_profile_current();
    assert(!nf_mutation_probe_profile_ready(current,13,60));

    nf_mutation_probe_profile p = {
        .schema=NF_MUTATION_PROBE_PROFILE_SCHEMA,
        .enabled=1,
        .firmware_major=13,
        .firmware_minor=60,
        .init_known=1,
        .term_known=0,
        .get4_known=1,
        .get6_known=1,
        .init_success_raw=7,
        .get4_success_raw=11,
        .get6_success_raw=21,
        .evidence_id=0x1360u,
    };
    /* Term is deliberately an output of the armed probe, not a prerequisite. */
    assert(nf_mutation_probe_profile_ready(&p,13,60));
    assert(!nf_mutation_probe_profile_ready(&p,11,60));
    p.get6_known=0;
    assert(!nf_mutation_probe_profile_ready(&p,13,60));
    puts("mutation probe profile tests: PASS");
    return 0;
}
