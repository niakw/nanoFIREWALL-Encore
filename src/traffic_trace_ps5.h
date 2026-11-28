#ifndef NF_TRAFFIC_TRACE_PS5_H
#define NF_TRAFFIC_TRACE_PS5_H
#include "ipfw_table_plan.h"
#include "policy_file.h"
void nf_traffic_trace_start(void);
void nf_traffic_trace_poll(const nf_ipfw_table_plan *,const nf_firewall_policy *,uint64_t);
void nf_traffic_trace_stop(void);
#endif
