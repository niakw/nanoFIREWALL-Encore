#ifndef NANOFIREWALL_PACKET_RUNTIME_H
#define NANOFIREWALL_PACKET_RUNTIME_H

#include "dns_observation.h"
#include "ipfw_transaction.h"
#include "policy_materialize.h"
#include "policy_requirements.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const nf_route *routes;
    const nf_route_network_detail *details;
    size_t route_count;
} nf_packet_snapshot;

typedef enum {
    NF_PACKET_RUNTIME_OK=0,
    NF_PACKET_RUNTIME_UNQUALIFIED,
    NF_PACKET_RUNTIME_REQUIREMENTS_FAILED,
    NF_PACKET_RUNTIME_SNAPSHOT_FAILED,
    NF_PACKET_RUNTIME_MATERIALIZE_FAILED,
    NF_PACKET_RUNTIME_PLAN_FAILED,
    NF_PACKET_RUNTIME_APPLY_FAILED,
    NF_PACKET_RUNTIME_VERIFY_FAILED,
    NF_PACKET_RUNTIME_COMPROMISED,
    NF_PACKET_RUNTIME_RESTORED
} nf_packet_runtime_result;

typedef int (*nf_packet_collect_fn)(void *ctx,
                                    nf_packet_snapshot *snapshot);
typedef int (*nf_packet_companion_fn)(void *ctx);

typedef struct {
    nf_packet_collect_fn collect;
    nf_packet_companion_fn dns_companion_available;
    void *ctx;
} nf_packet_runtime_ops;

typedef struct {
    const nf_firewall_policy *policy;
    nf_filter_backend_caps effective_caps;
    nf_ipfw_tx_backend tx_backend;
    nf_ipfw_tx_session tx_session;
    nf_packet_runtime_ops ops;
    nf_dynamic_ipset dynamic_ips;
    nf_ipfw_plan active_plan;
    nf_cidr *prepared_table;
    size_t prepared_table_count;
    nf_action prepared_table_action;
    const nf_firewall_policy *prepared_policy;
    uint8_t prepared_table_ready;
    uint8_t hardware_qualified;
    uint8_t started;
    uint64_t cycles;
} nf_packet_runtime;

int nf_packet_runtime_init(
    nf_packet_runtime *runtime,
    const nf_firewall_policy *policy,
    nf_filter_backend_caps effective_caps,
    int hardware_qualified,
    const nf_ipfw_tx_backend *tx_backend,
    const nf_packet_runtime_ops *ops);

void nf_packet_runtime_fini(nf_packet_runtime *runtime);

/* Takes ownership of an already canonical final table. Only valid before
 * startup and only for the runtime's current database-backed policy. */
int nf_packet_runtime_adopt_prepared_table(
    nf_packet_runtime *,nf_cidr **entries,size_t count,nf_action action);

/* Read-only plan preflight; never mutates native rules or consumes a prepared table. */
nf_packet_runtime_result nf_packet_runtime_preflight(nf_packet_runtime *,const nf_firewall_policy *,uint64_t);

nf_packet_runtime_result nf_packet_runtime_start(
    nf_packet_runtime *runtime,
    uint64_t now_ms);

nf_packet_runtime_result nf_packet_runtime_tick(
    nf_packet_runtime *runtime,
    uint64_t now_ms);

nf_dns_observation_result nf_packet_runtime_observe_dns(
    nf_packet_runtime *runtime,
    const char *hostname,
    uint64_t now_ms,
    nf_dns_resolve_fn resolver,
    void *resolver_ctx);

nf_packet_runtime_result nf_packet_runtime_restore(
    nf_packet_runtime *runtime);

const char *nf_packet_runtime_result_name(
    nf_packet_runtime_result result);

#endif
