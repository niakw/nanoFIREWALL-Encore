#include "../src/selective_probe_errno.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    assert(nf_selective_probe_reject_errno(EHOSTUNREACH));
    assert(nf_selective_probe_reject_errno(ENETUNREACH));
    assert(!nf_selective_probe_reject_errno(0));
    assert(!nf_selective_probe_reject_errno(ENETDOWN));
    assert(!nf_selective_probe_reject_errno(EACCES));
    assert(!nf_selective_probe_reject_errno(ETIMEDOUT));
    assert(!nf_selective_probe_reject_errno(EAGAIN));
    assert(!nf_selective_probe_reject_errno(ECONNREFUSED));
    puts("BSD selective route reject errno: PASS");
    return 0;
}
