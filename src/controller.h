#ifndef NANOFIREWALL_CONTROLLER_H
#define NANOFIREWALL_CONTROLLER_H

#include "policy.h"
#include <stddef.h>

typedef enum {
    NF_STATE_OBSERVE = 0,
    NF_STATE_APPLYING,
    NF_STATE_VERIFYING,
    NF_STATE_VERIFIED,
    NF_STATE_RESTORING,
    NF_STATE_RESTORED,
    NF_STATE_DEGRADED
} nf_controller_state;

typedef struct {
    int (*remove_route)(void *ctx, size_t route_index);
    int (*restore_route)(void *ctx, size_t route_index);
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
