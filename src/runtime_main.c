/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Resident candidate. Current checked-in qualification is intentionally
 * mutation-locked; do not autoload until the hardware gate is complete.
 */
#include "default_route_backend.h"
#include "firmware.h"
#include "ps5_runtime_io.h"
#include "ps5_snapshot_source.h"
#include "qualification_gate.h"
#include "runtime_core.h"
#include "sony_adapter.h"

#include <ps5/kernel.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef struct {
    nf_ps5_snapshot_source snapshot;
    nf_ps5_status_context status;
} app_context;

static volatile sig_atomic_t g_running = 1;

static void on_signal(int signal_number) {
    (void)signal_number;
    g_running = 0;
}

static int collect_wrapper(void *opaque, nf_runtime_snapshot *snapshot) {
    app_context *app = opaque;
    return nf_ps5_collect_snapshot(&app->snapshot, snapshot);
}

static int publish_wrapper(void *opaque,
                           nf_controller_state state,
                           nf_runtime_result reason,
                           uint64_t sequence) {
    app_context *app = opaque;
    int rc = nf_ps5_publish_status(&app->status, state, reason, sequence);
    if (rc != 0) {
        /* Fail closed for external consumers: do not leave a previously
         * VERIFIED heartbeat visible after publication has failed. */
        nf_ps5_status_remove(&app->status);
        return rc;
    }
    if (rc == 0) {
        printf("[nanofirewall] state=%s runtime=%s sequence=%llu\n",
               nf_controller_state_name(state),
               nf_runtime_result_name(reason),
               (unsigned long long)sequence);
    }
    return rc;
}

static int stub_remove(void *ctx,
                       const nf_route *route,
                       nf_restore_token *token) {
    (void)ctx; (void)route;
    if (token)
        memset(token, 0, sizeof(*token));
    return NF_REMOVE_FAILED_NO_CHANGE;
}

static int stub_restore(void *ctx, const nf_restore_token *token) {
    (void)ctx; (void)token;
    return -1;
}

static int stub_verify(void *ctx) {
    (void)ctx;
    return -1;
}

static void sleep_ms(uint32_t milliseconds) {
    struct timespec requested = {
        .tv_sec = (time_t)(milliseconds / 1000u),
        .tv_nsec = (long)(milliseconds % 1000u) * 1000000L,
    };
    while (g_running && nanosleep(&requested, &requested) != 0) {
        if (errno != EINTR)
            break;
    }
}

int main(void) {
    puts("nanoFirewall-Encore resident candidate");
    puts("Current main is mutation-locked until exact firmware qualification.");

    nf_firewall_policy policy;
    nf_firewall_policy_init(&policy);
    if (nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) != 0) {
        puts("[nanofirewall] policy=invalid-or-unavailable");
        nf_firewall_policy_free(&policy);
        return 2;
    }
    nf_config config = policy.runtime;

    if (config.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ||
        config.mode == NF_MODE_ALLOW_INTERNET_EXCEPT ||
        config.mode == NF_MODE_RULES) {
        /*
         * Never reinterpret a selective policy as NO_INTERNET. The current
         * qualified backend only knows whole-default-route isolation.
         * Selective modes stay fail-closed until a separate backend is
         * hardware-qualified for every capability the policy requires.
         */
        puts("[nanofirewall] selective-backend=not-qualified");
        nf_firewall_policy_free(&policy);
        return 11;
    }

    int lock_fd = -1;
    if (nf_ps5_lock_acquire(NF_PS5_LOCK_PATH, &lock_fd) != 0) {
        puts("[nanofirewall] singleton=already-running-or-lock-failed");
        nf_firewall_policy_free(&policy);
        return 3;
    }

    uint32_t raw_firmware = kernel_get_fw_version();
    nf_firmware_version firmware;
    if (nf_firmware_decode(raw_firmware, &firmware) != 0) {
        puts("[nanofirewall] firmware=unreadable");
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 4;
    }
    printf("[nanofirewall] firmware=%u.%02u raw=0x%08x\n",
           (unsigned)firmware.major,
           (unsigned)firmware.minor,
           raw_firmware);

    app_context app;
    memset(&app, 0, sizeof(app));
    nf_ps5_snapshot_source_init(&app.snapshot, &policy.runtime);
    if (nf_ps5_status_init(&app.status,
                           NF_PS5_STATUS_PATH,
                           policy.runtime.reconcile_ms) != 0) {
        puts("[nanofirewall] status=init-failed");
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 5;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    const nf_qualification_profile *qualification =
        nf_qualification_current();

    if (policy.runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ||
        policy.runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT ||
        policy.runtime.mode == NF_MODE_RULES) {
        puts("[nanofirewall] filter_backend=not-hardware-qualified");
        puts("[nanofirewall] policy parsed successfully; no fallback to route kill-switch.");
        nf_ps5_status_remove(&app.status);
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 11;
    }

    nf_backend backend = {
        .remove_route = stub_remove,
        .restore_route = stub_restore,
        .verify_route_isolation = stub_verify,
        .ctx = NULL,
    };

    nf_sony_adapter sony;
    memset(&sony, 0, sizeof(sony));
    nf_default_route_backend default_backend;
    memset(&default_backend, 0, sizeof(default_backend));
    int sony_open = 0;

    if (policy.runtime.mode == NF_MODE_NO_INTERNET &&
        nf_qualification_allows_mutation(
            qualification, firmware.major, firmware.minor)) {
        nf_sony_adapter_result opened = nf_sony_adapter_open(
            &sony, qualification, firmware.major, firmware.minor);
        if (opened != NF_SONY_ADAPTER_OK) {
            printf("[nanofirewall] sony_adapter=%s\n",
                   nf_sony_adapter_result_name(opened));
            nf_ps5_status_remove(&app.status);
            nf_ps5_lock_release(&lock_fd);
            nf_firewall_policy_free(&policy);
            return 6;
        }
        sony_open = 1;
        default_backend.ops = nf_sony_adapter_ops(&sony);
        default_backend.verify_route_isolation =
            nf_ps5_verify_route_isolation;
        default_backend.verify_ctx = &app.snapshot;
        backend = nf_default_backend_bind(&default_backend);
    }

    nf_runtime_ops runtime_ops = {
        .collect = collect_wrapper,
        .publish = publish_wrapper,
        .ctx = &app,
    };
    nf_runtime runtime;
    if (nf_runtime_init(&runtime,
                        &policy.runtime,
                        qualification,
                        firmware.major,
                        firmware.minor,
                        &backend,
                        &runtime_ops) != 0) {
        puts("[nanofirewall] runtime=init-failed");
        if (sony_open)
            (void)nf_sony_adapter_close(&sony);
        nf_ps5_status_remove(&app.status);
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 7;
    }

    nf_runtime_result result = nf_runtime_start(&runtime);
    if (result == NF_RUNTIME_UNQUALIFIED) {
        puts("[nanofirewall] strict=refused-unqualified-firmware-profile");
        nf_ps5_status_remove(&app.status);
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 8;
    }

    while (g_running) {
        sleep_ms(policy.runtime.reconcile_ms);
        if (!g_running)
            break;

        result = nf_runtime_tick(&runtime);
        /*
         * Never exit after a possibly successful mutation merely because
         * verification/status failed: restoration tokens live in this
         * process. Keep publishing DEGRADED/COMPROMISED until explicit stop.
         */
        if (policy.runtime.mode == NF_MODE_OBSERVE &&
            result != NF_RUNTIME_OBSERVE &&
            result != NF_RUNTIME_SNAPSHOT_FAILED &&
            result != NF_RUNTIME_STATUS_FAILED) {
            break;
        }
    }

    int exit_code = 0;
    if (policy.runtime.mode == NF_MODE_NO_INTERNET &&
        (runtime.session.has_ipv4_restore ||
         runtime.session.has_ipv6_restore ||
         runtime.session.state == NF_STATE_VERIFIED ||
         runtime.session.state == NF_STATE_DEGRADED)) {
        nf_runtime_result restored = nf_runtime_restore(&runtime);
        if (restored != NF_RUNTIME_STOPPED) {
            puts("[nanofirewall] restore=failed-or-compromised");
            exit_code = 9;
        } else {
            puts("[nanofirewall] restore=complete");
        }
    }

    if (sony_open && nf_sony_adapter_close(&sony) != 0) {
        puts("[nanofirewall] sceNetTerm=unexpected-result");
        if (exit_code == 0)
            exit_code = 10;
    }

    nf_ps5_status_remove(&app.status);
    nf_ps5_lock_release(&lock_fd);
    nf_firewall_policy_free(&policy);
    return exit_code;
}
