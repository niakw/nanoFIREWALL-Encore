#ifndef NANOFIREWALL_FILTER_RUNTIME_H
#define NANOFIREWALL_FILTER_RUNTIME_H

#include "controller.h"
#include "filter_caps.h"
#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

#define NF_FILTER_TOKEN_MAX 256u

typedef struct {
    uint8_t bytes[NF_FILTER_TOKEN_MAX];
    size_t length;
} nf_filter_restore_token;

typedef enum {
    NF_FILTER_APPLY_OK=0,
    NF_FILTER_APPLY_FAILED_NO_CHANGE,
    NF_FILTER_APPLY_FAILED_UNKNOWN
} nf_filter_apply_result;

typedef nf_filter_apply_result (*nf_filter_apply_fn)(
    void *ctx,
    const nf_rule_set *rules,
    nf_filter_restore_token *token);
typedef int (*nf_filter_verify_fn)(
    void *ctx,
    const nf_rule_set *rules);
typedef int (*nf_filter_restore_fn)(
    void *ctx,
    const nf_filter_restore_token *token);

typedef struct {
    nf_filter_backend_caps caps;
    nf_filter_apply_fn apply;
    nf_filter_verify_fn verify;
    nf_filter_restore_fn restore;
    void *ctx;
    uint8_t hardware_qualified;
} nf_filter_backend;

typedef struct {
    nf_controller_state state;
    nf_filter_restore_token restore_token;
    uint8_t has_restore_token;
    uint8_t recovery_compromised;
    uint64_t generation;
} nf_filter_session;

typedef enum {
    NF_FILTER_RUNTIME_OK=0,
    NF_FILTER_RUNTIME_UNQUALIFIED,
    NF_FILTER_RUNTIME_UNSUPPORTED_POLICY,
    NF_FILTER_RUNTIME_APPLY_FAILED,
    NF_FILTER_RUNTIME_VERIFY_FAILED,
    NF_FILTER_RUNTIME_COMPROMISED,
    NF_FILTER_RUNTIME_RESTORED
} nf_filter_runtime_result;

void nf_filter_session_init(nf_filter_session *session);

nf_filter_runtime_result nf_filter_session_apply(
    nf_filter_session *session,
    const nf_rule_set *rules,
    const nf_filter_backend *backend);

nf_filter_runtime_result nf_filter_session_verify(
    nf_filter_session *session,
    const nf_rule_set *rules,
    const nf_filter_backend *backend);

nf_filter_runtime_result nf_filter_session_restore(
    nf_filter_session *session,
    const nf_filter_backend *backend);

const char *nf_filter_runtime_result_name(nf_filter_runtime_result result);

#endif
