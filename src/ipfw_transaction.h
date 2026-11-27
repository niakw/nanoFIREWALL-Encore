#ifndef NANOFIREWALL_IPFW_TRANSACTION_H
#define NANOFIREWALL_IPFW_TRANSACTION_H

#include "ipfw_plan.h"
#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_STAGING_SET 29u
#define NF_IPFW_ACTIVE_SET 30u

typedef struct {
    uint32_t enabled_mask;
    size_t active_rule_count;
    size_t staging_rule_count;
} nf_ipfw_tx_snapshot;

typedef int (*nf_ipfw_tx_snapshot_fn)(void *ctx,
                                      nf_ipfw_tx_snapshot *snapshot);
typedef int (*nf_ipfw_tx_set_state_fn)(void *ctx,
                                       uint32_t disable_mask,
                                       uint32_t enable_mask);
typedef int (*nf_ipfw_tx_add_plan_fn)(void *ctx,
                                      uint8_t set,
                                      const nf_ipfw_plan *plan);
typedef int (*nf_ipfw_tx_swap_fn)(void *ctx,
                                  uint8_t first_set,
                                  uint8_t second_set);
typedef int (*nf_ipfw_tx_delete_set_fn)(void *ctx,uint8_t set);
typedef int (*nf_ipfw_tx_verify_fn)(void *ctx,
                                    uint8_t set,
                                    const nf_ipfw_plan *plan);

typedef struct {
    nf_ipfw_tx_snapshot_fn snapshot;
    nf_ipfw_tx_set_state_fn set_state;
    nf_ipfw_tx_add_plan_fn add_plan;
    nf_ipfw_tx_swap_fn swap_sets;
    nf_ipfw_tx_delete_set_fn delete_set;
    nf_ipfw_tx_verify_fn verify_plan;
    void *ctx;
} nf_ipfw_tx_backend;

typedef enum {
    NF_IPFW_TX_IDLE=0,
    NF_IPFW_TX_PREPARING,
    NF_IPFW_TX_STAGED,
    NF_IPFW_TX_SWAPPED,
    NF_IPFW_TX_VERIFIED,
    NF_IPFW_TX_DEGRADED,
    NF_IPFW_TX_RESTORED
} nf_ipfw_tx_state;

typedef struct {
    nf_ipfw_tx_state state;
    uint32_t original_enabled_mask;
    uint64_t generation;
    uint8_t owns_sets;
    uint8_t recovery_compromised;
} nf_ipfw_tx_session;

typedef enum {
    NF_IPFW_TX_OK=0,
    NF_IPFW_TX_BAD_INPUT,
    NF_IPFW_TX_COLLISION,
    NF_IPFW_TX_PREPARE_FAILED,
    NF_IPFW_TX_STAGE_FAILED,
    NF_IPFW_TX_STAGE_VERIFY_FAILED,
    NF_IPFW_TX_SWAP_FAILED,
    NF_IPFW_TX_ACTIVE_VERIFY_FAILED,
    NF_IPFW_TX_CLEANUP_FAILED,
    NF_IPFW_TX_COMPROMISED,
    NF_IPFW_TX_RESTORED_OK
} nf_ipfw_tx_result;

void nf_ipfw_tx_session_init(nf_ipfw_tx_session *session);

nf_ipfw_tx_result nf_ipfw_tx_apply(
    nf_ipfw_tx_session *session,
    const nf_ipfw_plan *plan,
    const nf_ipfw_tx_backend *backend);

nf_ipfw_tx_result nf_ipfw_tx_restore(
    nf_ipfw_tx_session *session,
    const nf_ipfw_tx_backend *backend);

const char *nf_ipfw_tx_result_name(nf_ipfw_tx_result result);

#endif
