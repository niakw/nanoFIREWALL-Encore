#ifndef NANOFIREWALL_SELECTIVE_ROUTE_PS5_H
#define NANOFIREWALL_SELECTIVE_ROUTE_PS5_H

#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int fd;
    uint32_t sequence;
    nf_cidr *owned;
    size_t owned_count;
    size_t owned_capacity;
    uint8_t active;
    uint8_t compromised;
} nf_selective_route_ps5;

int nf_selective_route_ps5_open(nf_selective_route_ps5 *ctx);
int nf_selective_route_ps5_recover_current_orphans(
                                   nf_selective_route_ps5 *ctx,
                                   const nf_cidr *entries,
                                   size_t count);
int nf_selective_route_ps5_enforce(nf_selective_route_ps5 *ctx,
                                   const nf_cidr *entries,
                                   size_t count);
int nf_selective_route_ps5_verify(nf_selective_route_ps5 *ctx);
int nf_selective_route_ps5_reconcile(nf_selective_route_ps5 *ctx);
int nf_selective_route_ps5_restore(nf_selective_route_ps5 *ctx);
int nf_selective_route_ps5_close(nf_selective_route_ps5 *ctx);

#endif
