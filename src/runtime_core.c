#include "runtime_core.h"
#include <string.h>

static int publish(nf_runtime *runtime, nf_runtime_result reason) {
    ++runtime->sequence;
    if (runtime->ops.publish &&
        runtime->ops.publish(runtime->ops.ctx,
                             runtime->session.state,
                             reason,
                             runtime->sequence) != 0) {
        /* Publication failure invalidates the external heartbeat, not the
         * already verified route state. Consumers reject stale status. */
        return -1;
    }
    return 0;
}

static nf_runtime_result collect_snapshot(nf_runtime *runtime,
                                          nf_runtime_snapshot *snapshot) {
    memset(snapshot, 0, sizeof(*snapshot));
    if (!runtime->ops.collect ||
        runtime->ops.collect(runtime->ops.ctx, snapshot) != 0 ||
        (!snapshot->routes && snapshot->route_count)) {
        if (runtime->config.mode == NF_MODE_STRICT)
            (void)nf_session_mark_observation_gap(&runtime->session);
        (void)publish(runtime, NF_RUNTIME_SNAPSHOT_FAILED);
        return NF_RUNTIME_SNAPSHOT_FAILED;
    }
    return NF_RUNTIME_OK;
}

int nf_runtime_init(nf_runtime *runtime,
                    const nf_config *config,
                    const nf_qualification_profile *qualification,
                    uint16_t firmware_major,
                    uint16_t firmware_minor,
                    const nf_backend *backend,
                    const nf_runtime_ops *ops) {
    if (!runtime || !config || !backend || !ops || !ops->collect ||
        !backend->remove_route || !backend->restore_route ||
        !backend->verify_route_isolation)
        return -1;

    memset(runtime, 0, sizeof(*runtime));
    nf_session_init(&runtime->session);
    runtime->config = *config;
    runtime->qualification = qualification;
    runtime->firmware_major = firmware_major;
    runtime->firmware_minor = firmware_minor;
    runtime->backend = *backend;
    runtime->ops = *ops;
    return 0;
}

nf_runtime_result nf_runtime_start(nf_runtime *runtime) {
    if (!runtime || runtime->started)
        return NF_RUNTIME_ENFORCEMENT_FAILED;
    runtime->started = 1;

    if (runtime->config.mode == NF_MODE_OBSERVE) {
        runtime->session.state = NF_STATE_OBSERVE;
        nf_runtime_snapshot snapshot;
        nf_runtime_result collected = collect_snapshot(runtime, &snapshot);
        if (collected != NF_RUNTIME_OK)
            return collected;
        ++runtime->cycles;
        return publish(runtime, NF_RUNTIME_OBSERVE) == 0 ?
               NF_RUNTIME_OBSERVE : NF_RUNTIME_STATUS_FAILED;
    }

    if (!nf_qualification_allows_mutation(runtime->qualification,
                                          runtime->firmware_major,
                                          runtime->firmware_minor)) {
        runtime->session.state = NF_STATE_DEGRADED;
        (void)publish(runtime, NF_RUNTIME_UNQUALIFIED);
        return NF_RUNTIME_UNQUALIFIED;
    }

    nf_runtime_snapshot snapshot;
    nf_runtime_result collected = collect_snapshot(runtime, &snapshot);
    if (collected != NF_RUNTIME_OK)
        return collected;

    nf_controller_result result;
    if (nf_session_enforce_strict(&runtime->session,
                                  &snapshot.env,
                                  snapshot.routes,
                                  snapshot.route_count,
                                  &runtime->backend,
                                  &result) != 0) {
        (void)publish(runtime, NF_RUNTIME_ENFORCEMENT_FAILED);
        return runtime->session.recovery_compromised ?
               NF_RUNTIME_COMPROMISED :
               NF_RUNTIME_ENFORCEMENT_FAILED;
    }

    ++runtime->cycles;
    return publish(runtime, NF_RUNTIME_OK) == 0 ?
           NF_RUNTIME_OK : NF_RUNTIME_STATUS_FAILED;
}

nf_runtime_result nf_runtime_tick(nf_runtime *runtime) {
    if (!runtime || !runtime->started)
        return NF_RUNTIME_ENFORCEMENT_FAILED;

    if (runtime->config.mode == NF_MODE_OBSERVE) {
        nf_runtime_snapshot snapshot;
        nf_runtime_result collected = collect_snapshot(runtime, &snapshot);
        if (collected != NF_RUNTIME_OK)
            return collected;
        ++runtime->cycles;
        return publish(runtime, NF_RUNTIME_OBSERVE) == 0 ?
               NF_RUNTIME_OBSERVE : NF_RUNTIME_STATUS_FAILED;
    }

    if (runtime->session.recovery_compromised) {
        runtime->session.state = NF_STATE_DEGRADED;
        (void)publish(runtime, NF_RUNTIME_COMPROMISED);
        return NF_RUNTIME_COMPROMISED;
    }

    nf_runtime_snapshot snapshot;
    nf_runtime_result collected = collect_snapshot(runtime, &snapshot);
    if (collected != NF_RUNTIME_OK)
        return collected;

    nf_controller_result result;
    int rc;
    if (runtime->session.state == NF_STATE_VERIFIED ||
        runtime->session.observation_recovery_allowed) {
        rc = nf_session_reconcile_strict(&runtime->session,
                                         &snapshot.env,
                                         snapshot.routes,
                                         snapshot.route_count,
                                         &runtime->backend,
                                         &result);
    } else if (runtime->session.has_ipv4_restore ||
               runtime->session.has_ipv6_restore) {
        runtime->session.state = NF_STATE_DEGRADED;
        rc = -1;
    } else {
        rc = nf_session_enforce_strict(&runtime->session,
                                       &snapshot.env,
                                       snapshot.routes,
                                       snapshot.route_count,
                                       &runtime->backend,
                                       &result);
    }

    ++runtime->cycles;
    if (rc != 0) {
        (void)publish(runtime, NF_RUNTIME_ENFORCEMENT_FAILED);
        return runtime->session.recovery_compromised ?
               NF_RUNTIME_COMPROMISED :
               NF_RUNTIME_ENFORCEMENT_FAILED;
    }

    return publish(runtime, NF_RUNTIME_OK) == 0 ?
           NF_RUNTIME_OK : NF_RUNTIME_STATUS_FAILED;
}

nf_runtime_result nf_runtime_restore(nf_runtime *runtime) {
    if (!runtime || !runtime->started ||
        runtime->config.mode != NF_MODE_STRICT)
        return NF_RUNTIME_STOPPED;

    nf_controller_result result;
    if (nf_session_restore(&runtime->session,
                           &runtime->backend,
                           &result) != 0) {
        (void)publish(runtime, NF_RUNTIME_COMPROMISED);
        return NF_RUNTIME_COMPROMISED;
    }

    return publish(runtime, NF_RUNTIME_STOPPED) == 0 ?
           NF_RUNTIME_STOPPED : NF_RUNTIME_STATUS_FAILED;
}

const char *nf_runtime_result_name(nf_runtime_result result) {
    switch (result) {
    case NF_RUNTIME_OK: return "OK";
    case NF_RUNTIME_OBSERVE: return "OBSERVE";
    case NF_RUNTIME_UNQUALIFIED: return "UNQUALIFIED";
    case NF_RUNTIME_SNAPSHOT_FAILED: return "SNAPSHOT_FAILED";
    case NF_RUNTIME_ENFORCEMENT_FAILED: return "ENFORCEMENT_FAILED";
    case NF_RUNTIME_STATUS_FAILED: return "STATUS_FAILED";
    case NF_RUNTIME_COMPROMISED: return "COMPROMISED";
    case NF_RUNTIME_STOPPED: return "STOPPED";
    default: return "UNKNOWN";
    }
}
