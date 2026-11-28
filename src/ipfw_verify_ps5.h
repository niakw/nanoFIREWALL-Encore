#ifndef NANOFIREWALL_IPFW_VERIFY_PS5_H
#define NANOFIREWALL_IPFW_VERIFY_PS5_H

#include "ipfw_dump.h"
#include "ipfw_plan.h"
#include <stdint.h>

typedef enum {
    NF_IPFW_VERIFY_OK=0,
    NF_IPFW_VERIFY_BAD_INPUT,
    NF_IPFW_VERIFY_COUNT_MISMATCH,
    NF_IPFW_VERIFY_RULE_MISSING,
    NF_IPFW_VERIFY_ENCODE_FAILED,
    NF_IPFW_VERIFY_HEADER_MISMATCH,
    NF_IPFW_VERIFY_COMMAND_MISMATCH,
    NF_IPFW_VERIFY_EXTRA_MANAGED_RULE
} nf_ipfw_verify_result;

nf_ipfw_verify_result nf_ipfw_verify_plan_dump_ps5_log(const nf_ipfw_dump *,uint8_t,const nf_ipfw_plan *,uint32_t);

nf_ipfw_verify_result nf_ipfw_verify_plan_dump_ps5(
    const nf_ipfw_dump *dump,
    uint8_t ipfw_set,
    const nf_ipfw_plan *plan);

const char *nf_ipfw_verify_result_name(nf_ipfw_verify_result result);

#endif
