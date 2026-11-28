#include "ipfw_verify_ps5.h"

#include "ipfw_encode_ps5.h"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <stddef.h>
#include <string.h>

nf_ipfw_verify_result nf_ipfw_verify_plan_dump_ps5_log(
    const nf_ipfw_dump *dump,
    uint8_t ipfw_set,
    const nf_ipfw_plan *plan,uint32_t quota) {
    if (!dump || !plan || !plan->rules || plan->count == 0 ||
        ipfw_set >= RESVD_SET)
        return NF_IPFW_VERIFY_BAD_INPUT;

    if (nf_ipfw_dump_count_set(dump, ipfw_set) != plan->count)
        return NF_IPFW_VERIFY_COUNT_MISMATCH;

    for (size_t i = 0; i < plan->count; ++i) {
        const nf_ipfw_plan_rule *expected_plan = &plan->rules[i];
        const nf_ipfw_dump_rule_view *actual =
            nf_ipfw_dump_find(dump, ipfw_set,
                              expected_plan->rule_number);
        if (!actual)
            return NF_IPFW_VERIFY_RULE_MISSING;

        uint8_t encoded[NF_IPFW_ENCODE_MAX_BYTES];
        size_t encoded_size = 0;
        nf_ipfw_encode_result encoded_result =
            nf_ipfw_encode_rule_ps5_set(
                expected_plan, ipfw_set,
                encoded, sizeof(encoded), &encoded_size);
        if (encoded_result != NF_IPFW_ENCODE_OK) {
            memset(encoded, 0, sizeof(encoded));
            return NF_IPFW_VERIFY_ENCODE_FAILED;
        }

        const struct ip_fw_rule *expected =
            (const struct ip_fw_rule *)encoded;
        size_t log_words=quota?F_INSN_SIZE(ipfw_insn_log):0;
        if (actual->act_ofs != expected->act_ofs ||
            actual->cmd_len != expected->cmd_len+log_words ||
            actual->set != expected->set ||
            actual->flags != expected->flags ||
            actual->rule_number != expected->rulenum) {
            memset(encoded, 0, sizeof(encoded));
            return NF_IPFW_VERIFY_HEADER_MISMATCH;
        }

        size_t command_bytes =
            (size_t)expected->cmd_len * sizeof(uint32_t);
        size_t off=(size_t)expected->act_ofs*4u;
        int same=actual->command_bytes==command_bytes+log_words*4u;
        if(same&&quota){
            ipfw_insn_log log;memcpy(&log,actual->commands+off,sizeof(log));
            same=log.o.opcode==O_LOG&&log.o.len==log_words&&!log.o.arg1&&log.max_log==quota&&log.log_left<=quota&&
                 !memcmp(actual->commands,expected->cmd,off)&&
                 !memcmp(actual->commands+off+sizeof(log),(const uint8_t *)expected->cmd+off,command_bytes-off);
        }else if(same)same=!memcmp(actual->commands,expected->cmd,command_bytes);
        if (!same) {
            memset(encoded, 0, sizeof(encoded));
            return NF_IPFW_VERIFY_COMMAND_MISMATCH;
        }

        memset(encoded, 0, sizeof(encoded));
        (void)encoded_size;
    }

    /* Count equality plus unique (set,rulenum) lookup prevents hidden
     * additional rules in the managed set. */
    return NF_IPFW_VERIFY_OK;
}

nf_ipfw_verify_result nf_ipfw_verify_plan_dump_ps5(const nf_ipfw_dump *d,uint8_t set,const nf_ipfw_plan *p){
    return nf_ipfw_verify_plan_dump_ps5_log(d,set,p,0);
}

const char *nf_ipfw_verify_result_name(
    nf_ipfw_verify_result result) {
    switch (result) {
    case NF_IPFW_VERIFY_OK: return "OK";
    case NF_IPFW_VERIFY_BAD_INPUT: return "BAD_INPUT";
    case NF_IPFW_VERIFY_COUNT_MISMATCH: return "COUNT_MISMATCH";
    case NF_IPFW_VERIFY_RULE_MISSING: return "RULE_MISSING";
    case NF_IPFW_VERIFY_ENCODE_FAILED: return "ENCODE_FAILED";
    case NF_IPFW_VERIFY_HEADER_MISMATCH: return "HEADER_MISMATCH";
    case NF_IPFW_VERIFY_COMMAND_MISMATCH: return "COMMAND_MISMATCH";
    case NF_IPFW_VERIFY_EXTRA_MANAGED_RULE: return "EXTRA_MANAGED_RULE";
    default: return "UNKNOWN";
    }
}
