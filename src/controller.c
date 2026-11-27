#include "controller.h"
#include <string.h>

static int token_valid(const nf_restore_token *token) {
    return token && token->length > 0 &&
           token->length <= NF_RESTORE_TOKEN_BYTES;
}

static int valid_family(nf_family family) {
    return family == NF_AF_IPV4 || family == NF_AF_IPV6;
}

static nf_restore_token *token_slot(nf_session *session, nf_family family) {
    if (!session || !valid_family(family)) return NULL;
    return family == NF_AF_IPV4 ?
           &session->ipv4_restore : &session->ipv6_restore;
}

static uint8_t *token_flag(nf_session *session, nf_family family) {
    if (!session || !valid_family(family)) return NULL;
    return family == NF_AF_IPV4 ?
           &session->has_ipv4_restore : &session->has_ipv6_restore;
}

static int session_has_family(const nf_session *session, nf_family family) {
    if (!session || !valid_family(family)) return 0;
    return family == NF_AF_IPV4 ?
           session->has_ipv4_restore : session->has_ipv6_restore;
}

static int remember_token(nf_session *session, nf_family family,
                          const nf_restore_token *token) {
    if (!session || !valid_family(family) || !token_valid(token))
        return -1;

    nf_restore_token *slot = token_slot(session, family);
    uint8_t *flag = token_flag(session, family);
    int existed = *flag != 0;
    *slot = *token;
    *flag = 1;

    if (!existed) {
        if (session->order_count >= NF_SESSION_MAX_TOKENS)
            return -1;
        session->order[session->order_count++] = family;
    }
    return 0;
}

static int clear_family(nf_session *session, nf_family family) {
    nf_restore_token *slot = token_slot(session, family);
    uint8_t *flag = token_flag(session, family);
    if (!slot || !flag) return -1;
    memset(slot, 0, sizeof(*slot));
    *flag = 0;
    return 0;
}

static void compact_order(nf_session *session) {
    size_t out = 0;
    for (size_t i = 0; i < session->order_count; ++i) {
        nf_family family = session->order[i];
        if (!valid_family(family)) {
            session->recovery_compromised = 1;
            continue;
        }
        if (session_has_family(session, family))
            session->order[out++] = family;
    }
    session->order_count = out;
}

static void init_result(nf_controller_result *r, const nf_session *session) {
    memset(r, 0, sizeof(*r));
    r->state = session ? session->state : NF_STATE_OBSERVE;
    r->plan_result = NF_PLAN_OK;
}

void nf_session_init(nf_session *session) {
    if (!session) return;
    memset(session, 0, sizeof(*session));
    session->state = NF_STATE_OBSERVE;
}

int nf_session_mark_observation_gap(nf_session *session) {
    if (!session || session->recovery_compromised)
        return -1;
    session->observation_recovery_allowed =
        session->state == NF_STATE_VERIFIED ? 1 : 0;
    session->state = NF_STATE_DEGRADED;
    return 0;
}

static int enforce_plan(nf_session *session,
                        const nf_environment *env,
                        const nf_route *routes,
                        size_t route_count,
                        const nf_backend *backend,
                        nf_controller_result *result,
                        int allow_already_isolated) {
    nf_plan_summary summary = {0};
    nf_plan_result plan = nf_plan_strict(env, routes, route_count, &summary);
    result->plan_result = plan;

    if (plan == NF_PLAN_NO_ROUTED_WAN_PATH_FOUND && allow_already_isolated) {
        session->state = NF_STATE_VERIFYING;
        if (backend->verify_route_isolation(backend->ctx) == 1) {
            session->state = NF_STATE_VERIFIED;
            session->observation_recovery_allowed = 0;
            result->state = session->state;
            return 0;
        }
        session->state = NF_STATE_DEGRADED;
        session->observation_recovery_allowed = 0;
        result->state = session->state;
        return -1;
    }

    if (plan != NF_PLAN_OK) {
        session->state = NF_STATE_DEGRADED;
        session->observation_recovery_allowed = 0;
        result->state = session->state;
        return -1;
    }

    session->state = NF_STATE_APPLYING;
    result->state = session->state;

    for (size_t i = 0; i < route_count; ++i) {
        const nf_route *route = &routes[i];
        if (route->kind != NF_ROUTE_DEFAULT ||
            !(route->family == NF_AF_IPV4 ? env->ipv4_active : env->ipv6_active))
            continue;

        nf_restore_token token;
        memset(&token, 0, sizeof(token));
        int remove_rc = backend->remove_route(backend->ctx, route, &token);
        if (remove_rc != NF_REMOVE_OK) {
            if (remove_rc != NF_REMOVE_FAILED_NO_CHANGE) {
                session->recovery_compromised = 1;
                /* A backend may still provide pre-mutation restoration data
                 * for an ambiguous native result. Preserve it for explicit
                 * recovery, but never clear the compromised flag here. */
                if (token_valid(&token))
                    (void)remember_token(session, route->family, &token);
            }
            session->state = NF_STATE_DEGRADED;
            session->observation_recovery_allowed = 0;
            result->state = session->state;
            return -1;
        }

        if (!token_valid(&token) ||
            remember_token(session, route->family, &token) != 0) {
            session->recovery_compromised = 1;
            /*
             * A successful mutation without recoverable state is never safe
             * to paper over. Keep the firewall session degraded and require
             * explicit operator recovery.
             */
            session->state = NF_STATE_DEGRADED;
            session->observation_recovery_allowed = 0;
            result->state = session->state;
            return -2;
        }

        ++result->removed_count;
    }

    session->state = NF_STATE_VERIFYING;
    result->state = session->state;
    if (backend->verify_route_isolation(backend->ctx) != 1) {
        /*
         * Fail closed: do NOT automatically restore routes in strict mode.
         * Keep captured tokens so an explicit stop/recovery can restore them.
         */
        session->state = NF_STATE_DEGRADED;
        session->observation_recovery_allowed = 0;
        result->state = session->state;
        return -1;
    }

    session->state = NF_STATE_VERIFIED;
    session->observation_recovery_allowed = 0;
    result->state = session->state;
    return 0;
}

int nf_session_enforce_strict(nf_session *session,
                              const nf_environment *env,
                              const nf_route *routes,
                              size_t route_count,
                              const nf_backend *backend,
                              nf_controller_result *result) {
    if (!session || !result || !backend || !backend->remove_route ||
        !backend->restore_route || !backend->verify_route_isolation)
        return -1;

    init_result(result, session);
    if (session->recovery_compromised ||
        session->has_ipv4_restore || session->has_ipv6_restore ||
        session->order_count != 0) {
        session->state = NF_STATE_DEGRADED;
        result->state = session->state;
        return -1;
    }

    return enforce_plan(session, env, routes, route_count,
                        backend, result, 0);
}

int nf_session_reconcile_strict(nf_session *session,
                                const nf_environment *env,
                                const nf_route *routes,
                                size_t route_count,
                                const nf_backend *backend,
                                nf_controller_result *result) {
    if (!session || !result || !backend || !backend->remove_route ||
        !backend->restore_route || !backend->verify_route_isolation)
        return -1;

    init_result(result, session);
    if ((session->state != NF_STATE_VERIFIED &&
         !(session->state == NF_STATE_DEGRADED &&
           session->observation_recovery_allowed)) ||
        session->recovery_compromised) {
        if (session->recovery_compromised)
            session->state = NF_STATE_DEGRADED;
        result->state = session->state;
        return -1;
    }
    return enforce_plan(session, env, routes, route_count,
                        backend, result, 1);
}

int nf_session_restore(nf_session *session,
                       const nf_backend *backend,
                       nf_controller_result *result) {
    if (!session || !backend || !backend->restore_route || !result)
        return -1;

    init_result(result, session);
    session->state = NF_STATE_RESTORING;
    result->state = session->state;

    for (size_t n = session->order_count; n > 0; --n) {
        nf_family family = session->order[n - 1];
        if (!valid_family(family)) {
            ++result->restore_failures;
            session->recovery_compromised = 1;
            continue;
        }
        nf_restore_token *token = token_slot(session, family);
        if (!session_has_family(session, family))
            continue;
        if (!token_valid(token) ||
            backend->restore_route(backend->ctx, token) != 0) {
            ++result->restore_failures;
            continue;
        }
        if (clear_family(session, family) != 0) {
            ++result->restore_failures;
            session->recovery_compromised = 1;
        }
    }

    compact_order(session);
    if (result->restore_failures || session->order_count != 0 ||
        session->recovery_compromised) {
        session->state = NF_STATE_DEGRADED;
        result->state = session->state;
        return -1;
    }

    session->state = NF_STATE_RESTORED;
    session->observation_recovery_allowed = 0;
    result->state = session->state;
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
