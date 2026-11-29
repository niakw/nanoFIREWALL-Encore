#ifndef NANOFIREWALL_IPFW_BACKEND_PS5_H
#define NANOFIREWALL_IPFW_BACKEND_PS5_H

#include "ipfw_qualification.h"
#include "ipfw_transaction.h"
#include "reject_counters.h"
#include "ipfw_table_plan.h"
#include <stdint.h>

#define NF_IPFW_QUAL_SHADOW_MAX 64u

typedef enum {
    NF_IPFW_BACKEND_OK=0,
    NF_IPFW_BACKEND_UNQUALIFIED,
    NF_IPFW_BACKEND_SOCKET_FAILED
} nf_ipfw_backend_result;

typedef struct {
    int fd;
    int verbose_original;
    uint8_t verbose_touched,trace_enabled;
    uint32_t log_quota;
    int original_enable[3];
    uint8_t enable_present[3],enable_touched[3],live;
    uint8_t link_hook_requested;
    nf_ipfw_qualification_profile qualification;
    nf_ipfw_table_plan table;
    uint32_t table_index;
    uint8_t table_owned,table_rule_set,table_verified;
    uint8_t table_namespace_checked,table_namespace_allowed,table_namespace_observed;
    nf_cidr qualification_shadow_targets[NF_IPFW_QUAL_SHADOW_MAX];
    uint16_t qualification_shadow_rules[NF_IPFW_QUAL_SHADOW_MAX];
    size_t qualification_shadow_count;
    uint8_t qualification_shadows_requested,qualification_shadows_installed;
} nf_ipfw_backend_ps5;

/* Qualification is checked before any socket/control-plane access. */
nf_ipfw_backend_result nf_ipfw_backend_ps5_open(
    nf_ipfw_backend_ps5 *backend,
    const nf_ipfw_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor);

int nf_ipfw_backend_ps5_enable_trace(nf_ipfw_backend_ps5 *);
int nf_ipfw_backend_ps5_request_link_hook(nf_ipfw_backend_ps5 *,int);
int nf_ipfw_backend_ps5_set_qualification_shadows(nf_ipfw_backend_ps5 *,const nf_cidr *,size_t);
int nf_ipfw_backend_ps5_activate(nf_ipfw_backend_ps5 *);
int nf_ipfw_backend_ps5_deactivate(nf_ipfw_backend_ps5 *);
void nf_ipfw_backend_ps5_close(nf_ipfw_backend_ps5 *backend);

nf_ipfw_tx_backend nf_ipfw_backend_ps5_transaction_ops(
    nf_ipfw_backend_ps5 *backend);

int nf_ipfw_backend_ps5_table_contains(nf_ipfw_backend_ps5 *,const nf_cidr *);
int nf_ipfw_backend_ps5_rule_counter(nf_ipfw_backend_ps5 *,uint16_t,uint64_t *,uint64_t *);
int nf_ipfw_backend_ps5_reject_sample(nf_ipfw_backend_ps5 *,const nf_ipfw_plan *,uint64_t,
    nf_reject_tracker *,nf_reject_emit,void *,nf_reject_summary *);
const char *nf_ipfw_backend_result_name(nf_ipfw_backend_result result);

#endif
