#include "filter_runtime.h"
#include <string.h>

void nf_filter_session_init(nf_filter_session *session) {
    if (!session)
        return;
    memset(session, 0, sizeof(*session));
    session->state = NF_STATE_OBSERVE;
}

static int backend_valid(const nf_filter_backend *backend) {
    return backend && backend->apply && backend->verify && backend->restore;
}

nf_filter_runtime_result nf_filter_session_apply(
    nf_filter_session *session,
    const nf_rule_set *rules,
    const nf_filter_backend *backend) {
    if (!session || !rules || !backend_valid(backend))
        return NF_FILTER_RUNTIME_APPLY_FAILED;

    if (!backend->hardware_qualified) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_UNQUALIFIED;
    }

    if (nf_filter_policy_supported(rules, &backend->caps) !=
        NF_FILTER_COMPILE_OK) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_UNSUPPORTED_POLICY;
    }

    if (session->recovery_compromised) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_COMPROMISED;
    }

    nf_filter_restore_token token;
    memset(&token, 0, sizeof(token));

    session->state = NF_STATE_APPLYING;
    nf_filter_apply_result applied =
        backend->apply(backend->ctx, rules, &token);

    if (applied == NF_FILTER_APPLY_FAILED_UNKNOWN) {
        session->recovery_compromised = 1;
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_COMPROMISED;
    }
    if (applied != NF_FILTER_APPLY_OK) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_APPLY_FAILED;
    }
    if (token.length == 0 || token.length > NF_FILTER_TOKEN_MAX) {
        session->recovery_compromised = 1;
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_COMPROMISED;
    }

    session->restore_token = token;
    session->has_restore_token = 1;
    ++session->generation;

    session->state = NF_STATE_VERIFYING;
    int verified = backend->verify(backend->ctx, rules);
    if (verified != 1) {
        session->state = NF_STATE_DEGRADED;
        return verified < 0 ?
               NF_FILTER_RUNTIME_COMPROMISED :
               NF_FILTER_RUNTIME_VERIFY_FAILED;
    }

    session->state = NF_STATE_VERIFIED;
    return NF_FILTER_RUNTIME_OK;
}

nf_filter_runtime_result nf_filter_session_verify(
    nf_filter_session *session,
    const nf_rule_set *rules,
    const nf_filter_backend *backend) {
    if (!session || !rules || !backend_valid(backend))
        return NF_FILTER_RUNTIME_VERIFY_FAILED;

    if (session->recovery_compromised) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_COMPROMISED;
    }

    if (!backend->hardware_qualified) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_UNQUALIFIED;
    }

    if (nf_filter_policy_supported(rules, &backend->caps) !=
        NF_FILTER_COMPILE_OK) {
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_UNSUPPORTED_POLICY;
    }

    session->state = NF_STATE_VERIFYING;
    int verified = backend->verify(backend->ctx, rules);
    if (verified == 1) {
        session->state = NF_STATE_VERIFIED;
        return NF_FILTER_RUNTIME_OK;
    }

    session->state = NF_STATE_DEGRADED;
    return verified < 0 ?
           NF_FILTER_RUNTIME_COMPROMISED :
           NF_FILTER_RUNTIME_VERIFY_FAILED;
}

nf_filter_runtime_result nf_filter_session_restore(
    nf_filter_session *session,
    const nf_filter_backend *backend) {
    if (!session || !backend_valid(backend))
        return NF_FILTER_RUNTIME_COMPROMISED;

    if (!session->has_restore_token) {
        session->state = NF_STATE_RESTORED;
        return NF_FILTER_RUNTIME_RESTORED;
    }

    session->state = NF_STATE_RESTORING;
    if (backend->restore(backend->ctx, &session->restore_token) != 0) {
        session->recovery_compromised = 1;
        session->state = NF_STATE_DEGRADED;
        return NF_FILTER_RUNTIME_COMPROMISED;
    }

    memset(&session->restore_token, 0, sizeof(session->restore_token));
    session->has_restore_token = 0;
    session->state = NF_STATE_RESTORED;
    return NF_FILTER_RUNTIME_RESTORED;
}

const char *nf_filter_runtime_result_name(nf_filter_runtime_result result) {
    switch (result) {
    case NF_FILTER_RUNTIME_OK: return "OK";
    case NF_FILTER_RUNTIME_UNQUALIFIED: return "UNQUALIFIED";
    case NF_FILTER_RUNTIME_UNSUPPORTED_POLICY: return "UNSUPPORTED_POLICY";
    case NF_FILTER_RUNTIME_APPLY_FAILED: return "APPLY_FAILED";
    case NF_FILTER_RUNTIME_VERIFY_FAILED: return "VERIFY_FAILED";
    case NF_FILTER_RUNTIME_COMPROMISED: return "COMPROMISED";
    case NF_FILTER_RUNTIME_RESTORED: return "RESTORED";
    default: return "UNKNOWN";
    }
}
