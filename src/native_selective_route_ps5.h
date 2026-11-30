#ifndef NANOFIREWALL_NATIVE_SELECTIVE_ROUTE_PS5_H
#define NANOFIREWALL_NATIVE_SELECTIVE_ROUTE_PS5_H

#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

/*
 * Selective deny routing through libSceNet, with PF_ROUTE used only for
 * independent readback. Native return values are never enforcement proof.
 */
typedef struct {
    void *opaque;
    uint8_t opened;
    uint8_t active;
    uint8_t compromised;
} nf_native_selective_route_ps5;

int nf_native_selective_route_ps5_open(nf_native_selective_route_ps5 *ctx);
int nf_native_selective_route_ps5_qualify(
    nf_native_selective_route_ps5 *ctx,
    const nf_cidr *targets,size_t count,int need4,int need6);
int nf_native_selective_route_ps5_enforce(
    nf_native_selective_route_ps5 *ctx,
    const nf_cidr *entries,size_t count);
int nf_native_selective_route_ps5_reconcile(nf_native_selective_route_ps5 *ctx);
int nf_native_selective_route_ps5_restore(nf_native_selective_route_ps5 *ctx);
int nf_native_selective_route_ps5_close(nf_native_selective_route_ps5 *ctx);

#endif
