#ifndef NF_IPFW_TABLE_PLAN_H
#define NF_IPFW_TABLE_PLAN_H
#include "ipfw_plan.h"
/* Pure preparation, no kernel access. Fixed rules keep their exact order.
 * The table replaces only the contiguous generated suffix. */
typedef struct {
    nf_ipfw_plan fixed;
    nf_cidr *entries;
    size_t count;
    uint16_t lookup_number;
    nf_action action;
} nf_ipfw_table_plan;
void nf_ipfw_table_plan_free(nf_ipfw_table_plan *);
int nf_ipfw_table_plan_build(const nf_ipfw_plan *,nf_action,nf_ipfw_table_plan *);
int nf_ipfw_table_cidr_valid(const nf_cidr *);
#endif
