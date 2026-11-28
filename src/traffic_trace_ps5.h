#ifndef NF_TRAFFIC_TRACE_PS5_H
#define NF_TRAFFIC_TRACE_PS5_H
#include "ipfw_table_plan.h"
void nf_traffic_trace_start(void);
void nf_traffic_trace_poll(const nf_ipfw_table_plan *,uint64_t);
void nf_traffic_trace_stop(void);
#endif
