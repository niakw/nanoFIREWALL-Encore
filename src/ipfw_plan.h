#ifndef NANOFIREWALL_IPFW_PLAN_H
#define NANOFIREWALL_IPFW_PLAN_H

#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

#define NF_IPFW_RULE_BASE 10000u
#define NF_IPFW_RULE_STEP 10u
#define NF_IPFW_RULE_MAX 65000u
#define NF_IPFW_OPS_PER_RULE_MAX 10u
#define NF_IPFW_DYNAMIC_BASE 51000u
#define NF_IPFW_DYNAMIC_END 64998u
#define NF_IPFW_DELTA_MAX 64u

typedef enum {
    NF_IPFW_OP_DIRECTION=1,
    NF_IPFW_OP_FAMILY,
    NF_IPFW_OP_PROTOCOL,
    NF_IPFW_OP_SOURCE,
    NF_IPFW_OP_SOURCE_PORT,
    NF_IPFW_OP_DESTINATION,
    NF_IPFW_OP_DESTINATION_PORT,
    NF_IPFW_OP_INTERFACE,
    NF_IPFW_OP_ACTION
} nf_ipfw_plan_opcode;

typedef struct {
    nf_ipfw_plan_opcode opcode;
    union {
        nf_direction direction;
        nf_rule_family family;
        nf_protocol protocol;
        nf_cidr cidr;
        nf_port_range ports;
        uint32_t interface_id;
        nf_action action;
    } value;
} nf_ipfw_plan_op;

typedef struct {
    uint16_t rule_number;
    nf_ipfw_plan_op ops[NF_IPFW_OPS_PER_RULE_MAX];
    size_t op_count;
    uint8_t is_default;
} nf_ipfw_plan_rule;

typedef struct {
    nf_ipfw_plan_rule *rules;
    size_t count;
    size_t capacity;
    /* Optional compact table projection. Fixed rules remain in rules[];
     * generated address matches live here instead of as one pseudo-rule/IP. */
    nf_cidr *table_entries;
    size_t table_count;
    size_t table_capacity;
    uint16_t table_lookup_number;
    nf_action table_action;
} nf_ipfw_plan;

typedef enum {
    NF_IPFW_PLAN_OK=0,
    NF_IPFW_PLAN_BAD_INPUT,
    NF_IPFW_PLAN_TOO_MANY_RULES,
    NF_IPFW_PLAN_TOO_MANY_OPS,
    NF_IPFW_PLAN_BAD_RULE,
    NF_IPFW_PLAN_OOM
} nf_ipfw_plan_result;

void nf_ipfw_plan_init(nf_ipfw_plan *plan);
void nf_ipfw_plan_free(nf_ipfw_plan *plan);

nf_ipfw_plan_result nf_ipfw_plan_build(const nf_rule_set *policy,
                                       nf_ipfw_plan *plan);

/* Replaces the optional compact table projection. Input may contain exact
 * duplicates; output is canonical sorted unique CIDRs. */
int nf_ipfw_plan_set_table(nf_ipfw_plan *plan,const nf_cidr *entries,size_t count,
                           uint16_t lookup_number,nf_action action);
/* Faster path for already canonical (strictly sorted unique) CIDRs. */
int nf_ipfw_plan_set_table_canonical(nf_ipfw_plan *plan,const nf_cidr *entries,size_t count,
                                     uint16_t lookup_number,nf_action action);
int nf_ipfw_plan_table_canonical(const nf_cidr *entries,size_t count);
int nf_ipfw_plan_take_table_canonical(nf_ipfw_plan *plan,nf_cidr **entries,size_t count,
                                      uint16_t lookup_number,nf_action action);

/* Pin the static prefix and defaults; reuse dynamic IDs by semantic equality.
 * Initial installation passes NULL for old. Later batches never change the
 * static prefix, defaults or unchanged dynamic rule identities. */
int nf_ipfw_plan_pin_dynamic(nf_ipfw_plan *candidate,size_t static_count,const nf_ipfw_plan *old);
int nf_ipfw_plan_delta_batch(const nf_ipfw_plan *old,const nf_ipfw_plan *desired,nf_action action,nf_ipfw_plan *next);
int nf_ipfw_plan_rule_equal(const nf_ipfw_plan_rule *a,const nf_ipfw_plan_rule *b);
const nf_ipfw_plan_rule *nf_ipfw_plan_find_number(const nf_ipfw_plan *plan,uint16_t number);

int nf_ipfw_plan_equal(const nf_ipfw_plan *a,
                       const nf_ipfw_plan *b);

const char *nf_ipfw_plan_result_name(nf_ipfw_plan_result result);

#endif
