#ifndef NF_SELECTIVE_PROBE_ERRNO_H
#define NF_SELECTIVE_PROBE_ERRNO_H
#include <errno.h>

/* BSD routing rejection of a destination may report EHOSTUNREACH for a
 * host route and ENETUNREACH for a network route. The error by itself is
 * never proof: the caller must first observe successful sending to the
 * same destination with unchanged IPFW state, install and read back its
 * exact owned RTF_REJECT routes, and then observe the send failure. */
static inline int nf_selective_probe_reject_errno(int error_code) {
    return error_code == EHOSTUNREACH || error_code == ENETUNREACH;
}
#endif
