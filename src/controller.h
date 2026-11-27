#ifndef NANOFIREWALL_CONTROLLER_H
#define NANOFIREWALL_CONTROLLER_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

#define NF_RESTORE_TOKEN_BYTES 64u

typedef enum {
    NF_STATE_OBSERVE = 0,
    NF_STATE_APPLYING,
    NF_STATE_VERIFYING,
    NF_STATE_VERIFIED,
    NF_STATE_RESTORING,
    NF_STATE_RESTORED,
    NF_STATE_DEGRADED
} nf_controller_state;

/*
 * Opaque, backend-owned restoration data. A successful remove_route() MUST
 * populate a non-empty token before it mutates the live route. The controller
 * never interprets or logs token bytes.
 */
typedef struct {
    uint8_t bytes[NF_RESTORE_TOKEN_BYTES];
    size_t length;
} nf_restore_token;

typedef struct {
    int (*remove_route)(void *ctx, size_t route_index, nf_restore_token *token);
    int (*restore_route)(void *ctx, const nf_restore_token *token);
    int (*verify_no_wan)(void *ctx);
    void *ctx;
} nf_backend;

typedef struct {
    nf_controller_state state;
    size_t removed_count;
    size_t rollback_failures;
    nf_plan_result plan_result;
} nf_controller_result;

int nf_apply_strict(const nf_environment *env,
                    const nf_route *routes,
                    size_t route_count,
                    const nf_backend *backend,
                    nf_controller_result *result);
const char *nf_controller_state_name(nf_controller_state state);

#endif
