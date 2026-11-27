#ifndef NANOFIREWALL_CONTROLLER_H
#define NANOFIREWALL_CONTROLLER_H

#include "policy.h"
#include <stddef.h>
#include <stdint.h>

#define NF_RESTORE_TOKEN_BYTES 64u
#define NF_SESSION_MAX_TOKENS 2u

/* remove_route() result contract. UNKNOWN means the backend cannot prove
 * whether the live route changed and permanently compromises in-session
 * restoration claims until external recovery/reinitialization. */
#define NF_REMOVE_OK 0
#define NF_REMOVE_FAILED_NO_CHANGE (-1)
#define NF_REMOVE_FAILED_UNKNOWN (-2)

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
 * Opaque, backend-owned restoration data. A successful remove_route() receives the exact route from the current validated
 * snapshot and MUST populate a non-empty token before it mutates the live route. It returns
 * NF_REMOVE_FAILED_NO_CHANGE only when it can prove no mutation happened;
 * ambiguous native outcomes return NF_REMOVE_FAILED_UNKNOWN. The controller
 * never interprets or logs token bytes.
 */
typedef struct {
    uint8_t bytes[NF_RESTORE_TOKEN_BYTES];
    size_t length;
} nf_restore_token;

typedef struct {
    int (*remove_route)(void *ctx, const nf_route *route, nf_restore_token *token);
    int (*restore_route)(void *ctx, const nf_restore_token *token);
    int (*verify_route_isolation)(void *ctx);
    void *ctx;
} nf_backend;

/*
 * Long-lived enforcement state. At most one default route per family is
 * accepted by the strict planner, so one latest restoration token per family
 * is sufficient. Tokens survive VERIFIED/DEGRADED states until explicit
 * restoration.
 */
typedef struct {
    nf_controller_state state;
    nf_restore_token ipv4_restore;
    nf_restore_token ipv6_restore;
    uint8_t has_ipv4_restore;
    uint8_t has_ipv6_restore;
    nf_family order[NF_SESSION_MAX_TOKENS];
    size_t order_count;
    uint8_t recovery_compromised;
    uint8_t observation_recovery_allowed;
} nf_session;

typedef struct {
    nf_controller_state state;
    size_t removed_count;
    size_t restore_failures;
    nf_plan_result plan_result;
} nf_controller_result;

void nf_session_init(nf_session *session);

/* Drop the VERIFIED claim because a fresh route snapshot could not be
 * obtained. Automatic reconciliation may later recover only from this
 * explicitly marked observation gap, never from an enforcement failure. */
int nf_session_mark_observation_gap(nf_session *session);

int nf_session_enforce_strict(nf_session *session,
                              const nf_environment *env,
                              const nf_route *routes,
                              size_t route_count,
                              const nf_backend *backend,
                              nf_controller_result *result);

/*
 * Re-evaluate a fresh complete route snapshot. If a default route was
 * recreated by DHCP/RA, capture its latest restoration state and remove it.
 * Unsupported escape routes move the session to DEGRADED and are never
 * presented as VERIFIED.
 */
int nf_session_reconcile_strict(nf_session *session,
                                const nf_environment *env,
                                const nf_route *routes,
                                size_t route_count,
                                const nf_backend *backend,
                                nf_controller_result *result);

/* Explicit user/lifecycle recovery only. Never called automatically on an
 * enforcement failure in strict mode, because doing so would reopen WAN. */
int nf_session_restore(nf_session *session,
                       const nf_backend *backend,
                       nf_controller_result *result);

const char *nf_controller_state_name(nf_controller_state state);

#endif
