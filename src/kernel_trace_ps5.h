#ifndef NF_KERNEL_TRACE_PS5_H
#define NF_KERNEL_TRACE_PS5_H
#include "ipfw_table_plan.h"
#define NF_KERNEL_EVIDENCE_ALLOW 1u
#define NF_KERNEL_EVIDENCE_BLOCK 2u
int nf_kernel_trace_start(void);
unsigned nf_kernel_trace_poll(const nf_ipfw_table_plan *,uint64_t);
void nf_kernel_trace_stop(void);
#endif
