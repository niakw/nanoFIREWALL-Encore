#ifndef NANOFIREWALL_RUNTIME_CORE_H
#define NANOFIREWALL_RUNTIME_CORE_H

#include "config.h"
#include "controller.h"
#include "qualification_gate.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    nf_environment env;
    const nf_route *routes;
    size_t route_count;
} nf_runtime_snapshot;

typedef enum {
    NF_RUNTIME_OK = 0,
    NF_RUNTIME_OBSERVE,
    NF_RUNTIME_UNQUALIFIED,
    NF_RUNTIME_SNAPSHOT_FAILED,
    NF_RUNTIME_ENFORCEMENT_FAILED,
    NF_RUNTIME_STATUS_FAILED,
    NF_RUNTIME_COMPROMISED,
    NF_RUNTIME_STOPPED
} nf_runtime_result;

typedef int (*nf_runtime_collect_fn)(void *ctx, nf_runtime_snapshot *snapshot);
typedef int (*nf_runtime_publish_fn)(void *ctx,
                                     nf_controller_state state,
                                     nf_runtime_result reason,
                                     uint64_t sequence);

typedef struct {
    nf_runtime_collect_fn collect;
    nf_runtime_publish_fn publish;
    void *ctx;
} nf_runtime_ops;

typedef struct {
    nf_session session;
    nf_config config;
    const nf_qualification_profile *qualification;
    nf_backend backend;
    nf_runtime_ops ops;
    uint16_t firmware_major;
    uint16_t firmware_minor;
    uint64_t sequence;
    uint64_t cycles;
    uint8_t started;
} nf_runtime;

int nf_runtime_init(nf_runtime *runtime,
                    const nf_config *config,
                    const nf_qualification_profile *qualification,
                    uint16_t firmware_major,
                    uint16_t firmware_minor,
                    const nf_backend *backend,
                    const nf_runtime_ops *ops);

nf_runtime_result nf_runtime_start(nf_runtime *runtime);
nf_runtime_result nf_runtime_tick(nf_runtime *runtime);
nf_runtime_result nf_runtime_restore(nf_runtime *runtime);
const char *nf_runtime_result_name(nf_runtime_result result);

#endif
