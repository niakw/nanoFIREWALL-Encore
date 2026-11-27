#include "controller.h"
#include <stdlib.h>
#include <string.h>

static void init_result(nf_controller_result *r) {
    memset(r, 0, sizeof(*r));
    r->state = NF_STATE_OBSERVE;
    r->plan_result = NF_PLAN_OK;
}

static int token_valid(const nf_restore_token *token) {
    return token && token->length > 0 &&
           token->length <= NF_RESTORE_TOKEN_BYTES;
}

static int rollback(const nf_backend *backend, const nf_restore_token *owned,
                    size_t owned_count, nf_controller_result *result) {
    result->state = NF_STATE_RESTORING;
    for (size_t n = owned_count; n > 0; --n) {
        if (!token_valid(&owned[n - 1]) ||
            backend->restore_route(backend->ctx, &owned[n - 1]) != 0)
            ++result->rollback_failures;
    }
    if (result->rollback_failures) {
        result->state = NF_STATE_DEGRADED;
        return -1;
    }
    result->state = NF_STATE_RESTORED;
    return 0;
}

int nf_apply_strict(const nf_environment *env,
                    const nf_route *routes,
                    size_t route_count,
                    const nf_backend *backend,
                    nf_controller_result *result) {
    nf_plan_summary summary;
    nf_plan_result plan;
    nf_restore_token *owned = NULL;
    size_t owned_count = 0;

    if (!result || !backend || !backend->remove_route ||
        !backend->restore_route || !backend->verify_no_wan)
        return -1;

    init_result(result);
    plan = nf_plan_strict(env, routes, route_count, &summary);
    result->plan_result = plan;
    if (plan != NF_PLAN_OK)
        return -1;

    owned = calloc(summary.remove_routes ? summary.remove_routes : 1,
                   sizeof(*owned));
    if (!owned) {
        result->state = NF_STATE_DEGRADED;
        return -1;
    }

    result->state = NF_STATE_APPLYING;
    for (size_t i = 0; i < route_count; ++i) {
        if (routes[i].kind != NF_ROUTE_DEFAULT ||
            !(routes[i].family == NF_AF_IPV4 ? env->ipv4_active : env->ipv6_active))
            continue;

        nf_restore_token token;
        memset(&token, 0, sizeof(token));
        if (backend->remove_route(backend->ctx, i, &token) != 0) {
            int rr = rollback(backend, owned, owned_count, result);
            free(owned);
            return rr == 0 ? -1 : -2;
        }

        /*
         * Success without restoration state is a backend contract violation.
         * At this point a live mutation may already have occurred, therefore
         * do not claim RESTORED or VERIFIED.
         */
        if (!token_valid(&token)) {
            result->state = NF_STATE_DEGRADED;
            free(owned);
            return -2;
        }

        owned[owned_count++] = token;
        result->removed_count = owned_count;
    }

    result->state = NF_STATE_VERIFYING;
    if (backend->verify_no_wan(backend->ctx) != 1) {
        int rr = rollback(backend, owned, owned_count, result);
        free(owned);
        return rr == 0 ? -1 : -2;
    }

    result->state = NF_STATE_VERIFIED;
    free(owned);
    return 0;
}

const char *nf_controller_state_name(nf_controller_state state) {
    switch (state) {
    case NF_STATE_OBSERVE: return "OBSERVE";
    case NF_STATE_APPLYING: return "APPLYING";
    case NF_STATE_VERIFYING: return "VERIFYING";
    case NF_STATE_VERIFIED: return "VERIFIED";
    case NF_STATE_RESTORING: return "RESTORING";
    case NF_STATE_RESTORED: return "RESTORED";
    case NF_STATE_DEGRADED: return "DEGRADED";
    default: return "UNKNOWN";
    }
}
