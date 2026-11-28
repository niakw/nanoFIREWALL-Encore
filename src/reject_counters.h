#ifndef NF_REJECT_COUNTERS_H
#define NF_REJECT_COUNTERS_H
#include "ipfw_dump.h"
#include "ipfw_plan.h"
typedef struct {uint32_t id;uint16_t number;uint64_t fingerprint,packets,bytes;} nf_reject_sample;
typedef struct {uint64_t generation;size_t count;int valid;nf_reject_sample samples[NF_RULE_MAX_ENTRIES+4u];} nf_reject_tracker;
typedef void (*nf_reject_emit)(void *,const nf_ipfw_plan_rule *,uint64_t,uint64_t);
typedef struct {uint64_t packets,bytes;size_t matched;int baseline_reset;size_t rebased_rules;uint64_t accepted_packets,accepted_bytes,default_allow_packets,default_allow_bytes;uint64_t blocked_packets_total,blocked_bytes_total,accepted_packets_total,accepted_bytes_total;} nf_reject_summary;
/* Caller must independently verify dump matches active plan. */
int nf_reject_collect(nf_reject_tracker *,uint64_t,const nf_ipfw_plan *,const nf_ipfw_dump *,uint8_t,nf_reject_emit,void *,nf_reject_summary *);
#endif
