#ifndef NANOFIREWALL_DEFAULT_ROUTE_BACKEND_H
#define NANOFIREWALL_DEFAULT_ROUTE_BACKEND_H

#include "controller.h"
#include <stddef.h>
#include <stdint.h>

/*
 * Normalized native operations. These are NOT direct Sony ABI declarations:
 * adapters translate native return codes into 0=success, nonzero=failure.
 * This lets the controller/backend be exhaustively tested without guessing
 * firmware-specific result semantics.
 */
typedef struct {
    int (*get_default_v4)(void *ctx, uint32_t *gateway);
    int (*del_default_v4)(void *ctx);
    int (*set_default_v4)(void *ctx, const uint32_t *gateway);

    int (*get_default_v6)(void *ctx, uint8_t gateway[16]);
    int (*del_default_v6)(void *ctx);
    int (*set_default_v6)(void *ctx, uint32_t native_interface_id,
                          const uint8_t gateway[16]);

    /*
     * PF_ROUTE rtm_index and Sony's libSceNet interfaceId are separate
     * namespaces. The live adapter must prove/map the relationship.
     */
    int (*route_ifindex_to_native_id)(void *ctx, uint32_t route_ifindex,
                                      uint32_t *native_interface_id);

    void *ctx;
} nf_default_route_ops;

typedef struct {
    nf_default_route_ops ops;
    int (*verify_route_isolation)(void *ctx);
    void *verify_ctx;
} nf_default_route_backend;

int nf_default_backend_remove(void *ctx, const nf_route *route,
                              nf_restore_token *token);
int nf_default_backend_restore(void *ctx, const nf_restore_token *token);
int nf_default_backend_verify_route_isolation(void *ctx);
nf_backend nf_default_backend_bind(nf_default_route_backend *backend);

#endif
