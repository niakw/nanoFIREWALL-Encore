#ifndef NF_SAFEGUARD_STATE_H
#define NF_SAFEGUARD_STATE_H
#include "config.h"
#include <stddef.h>

#define NF_SAFEGUARD_MODE_RECORD_SIZE 40u
#define NF_SAFEGUARD_BASE_RECORD_SIZE 44u

/* Checksums detect damaged local state; they are not signatures or a
 * substitute for verified distribution/update provenance. */
int nf_safeguard_mode_encode(nf_mode mode, unsigned char out[NF_SAFEGUARD_MODE_RECORD_SIZE]);
int nf_safeguard_mode_decode(const void *data, size_t length, nf_mode *mode);
int nf_safeguard_base_encode(nf_mode mode,const void *base,size_t base_size,
                             unsigned char out[NF_SAFEGUARD_BASE_RECORD_SIZE]);
int nf_safeguard_base_matches(nf_mode mode,const void *base,size_t base_size,
                              const void *record,size_t record_size);
#endif
