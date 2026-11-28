#include "ipfw_request_ps5.h"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <stddef.h>
#include <string.h>

static size_t align8(size_t value) {
    if (value > SIZE_MAX - 7u)
        return 0;
    return (value + 7u) & ~(size_t)7u;
}

static int valid_set(uint8_t set) {
    return set < RESVD_SET;
}

static nf_ipfw_request_result init_range_request(
    uint16_t opcode,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size,
    ipfw_range_header **header) {
    if (request_size)
        *request_size = 0;
    if (!buffer || !request_size || !header)
        return NF_IPFW_REQUEST_BAD_INPUT;
    if (capacity < sizeof(ipfw_range_header))
        return NF_IPFW_REQUEST_BUFFER_TOO_SMALL;

    memset(buffer, 0, sizeof(ipfw_range_header));
    ipfw_range_header *request = (ipfw_range_header *)buffer;
    request->opheader.opcode = opcode;
    request->opheader.version = 0;
    request->range.head.type = IPFW_TLV_RANGE;
    request->range.head.length = sizeof(request->range);
    *header = request;
    *request_size = sizeof(*request);
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_add_plan_request_ps5(
    const nf_ipfw_plan *plan,
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (request_size)
        *request_size = 0;
    if (!plan || !plan->rules || plan->count == 0 ||
        !buffer || !request_size || !valid_set(ipfw_set))
        return NF_IPFW_REQUEST_BAD_INPUT;
    if (capacity > NF_IPFW_REQUEST_MAX_BYTES)
        capacity = NF_IPFW_REQUEST_MAX_BYTES;

    const size_t prefix =
        sizeof(ip_fw3_opheader) + sizeof(ipfw_obj_ctlv);
    if (capacity < prefix)
        return NF_IPFW_REQUEST_BUFFER_TOO_SMALL;

    memset(buffer, 0, prefix);
    ip_fw3_opheader *op = (ip_fw3_opheader *)buffer;
    op->opcode = IP_FW_XADD;
    op->version = 0;

    ipfw_obj_ctlv *rules = (ipfw_obj_ctlv *)(op + 1);
    rules->head.type = IPFW_TLV_RULE_LIST;
    rules->count = (uint32_t)plan->count;
    rules->objsize = 0;
    rules->version = 0;
    rules->flags = 0;

    size_t offset = prefix;
    uint16_t previous = 0;
    for (size_t i = 0; i < plan->count; ++i) {
        const nf_ipfw_plan_rule *plan_rule = &plan->rules[i];
        if (plan_rule->rule_number == 0 ||
            plan_rule->rule_number >= IPFW_DEFAULT_RULE ||
            (i && plan_rule->rule_number <= previous))
            return NF_IPFW_REQUEST_BAD_INPUT;
        previous = plan_rule->rule_number;

        uint8_t encoded[NF_IPFW_ENCODE_MAX_BYTES];
        size_t encoded_size = 0;
        nf_ipfw_encode_result er =
            nf_ipfw_encode_rule_ps5_set(plan_rule, ipfw_set,
                                        encoded, sizeof(encoded),
                                        &encoded_size);
        if (er != NF_IPFW_ENCODE_OK) {
            memset(encoded, 0, sizeof(encoded));
            return NF_IPFW_REQUEST_ENCODE_FAILED;
        }

        size_t aligned = align8(encoded_size);
        if (aligned == 0 || offset > capacity ||
            aligned > capacity - offset) {
            memset(encoded, 0, sizeof(encoded));
            return NF_IPFW_REQUEST_BUFFER_TOO_SMALL;
        }
        memcpy(buffer + offset, encoded, encoded_size);
        memset(buffer + offset + encoded_size, 0,
               aligned - encoded_size);
        memset(encoded, 0, sizeof(encoded));
        offset += aligned;
    }

    if (offset > UINT32_MAX ||
        offset - sizeof(ip_fw3_opheader) > UINT32_MAX)
        return NF_IPFW_REQUEST_OVERFLOW;

    rules->head.length =
        (uint32_t)(offset - sizeof(ip_fw3_opheader));
    *request_size = offset;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_add_request_ps5(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (!plan_rule)
        return NF_IPFW_REQUEST_BAD_INPUT;
    nf_ipfw_plan plan = {
        .rules = (nf_ipfw_plan_rule *)plan_rule,
        .count = 1,
        .capacity = 1,
    };
    return nf_ipfw_build_add_plan_request_ps5(
        &plan, 0, buffer, capacity, request_size);
}

nf_ipfw_request_result nf_ipfw_build_delete_request_ps5(
    uint16_t rule_number,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (rule_number == 0 || rule_number >= IPFW_DEFAULT_RULE)
        return NF_IPFW_REQUEST_BAD_INPUT;

    ipfw_range_header *request = NULL;
    nf_ipfw_request_result result = init_range_request(
        IP_FW_XDEL, buffer, capacity, request_size, &request);
    if (result != NF_IPFW_REQUEST_OK)
        return result;

    request->range.flags = IPFW_RCFLAG_RANGE;
    request->range.start_rule = rule_number;
    request->range.end_rule = rule_number;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_delete_owned_rule_request_ps5(uint8_t set,uint16_t number,uint8_t *buffer,size_t capacity,size_t *request_size) {
    if(!valid_set(set)||number<NF_IPFW_DYNAMIC_BASE||number>NF_IPFW_DYNAMIC_END)return NF_IPFW_REQUEST_BAD_INPUT;
    ipfw_range_header *request=NULL;
    nf_ipfw_request_result rc=init_range_request(IP_FW_XDEL,buffer,capacity,request_size,&request);
    if(rc!=NF_IPFW_REQUEST_OK)return rc;
    request->range.flags=IPFW_RCFLAG_RANGE|IPFW_RCFLAG_SET;
    request->range.set=set;
    request->range.start_rule=number;
    request->range.end_rule=number;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_delete_set_request_ps5(
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (!valid_set(ipfw_set))
        return NF_IPFW_REQUEST_BAD_INPUT;

    ipfw_range_header *request = NULL;
    nf_ipfw_request_result result = init_range_request(
        IP_FW_XDEL, buffer, capacity, request_size, &request);
    if (result != NF_IPFW_REQUEST_OK)
        return result;

    request->range.flags = IPFW_RCFLAG_SET;
    request->range.set = ipfw_set;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_set_enable_request_ps5(
    uint32_t disable_mask,
    uint32_t enable_mask,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if ((disable_mask & enable_mask) != 0 ||
        ((disable_mask | enable_mask) & (1u << RESVD_SET)) != 0)
        return NF_IPFW_REQUEST_BAD_INPUT;

    ipfw_range_header *request = NULL;
    nf_ipfw_request_result result = init_range_request(
        IP_FW_SET_ENABLE, buffer, capacity, request_size, &request);
    if (result != NF_IPFW_REQUEST_OK)
        return result;

    request->range.set = disable_mask;
    request->range.new_set = enable_mask;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_set_swap_request_ps5(
    uint8_t first_set,
    uint8_t second_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (!valid_set(first_set) || !valid_set(second_set) ||
        first_set == second_set)
        return NF_IPFW_REQUEST_BAD_INPUT;

    ipfw_range_header *request = NULL;
    nf_ipfw_request_result result = init_range_request(
        IP_FW_SET_SWAP, buffer, capacity, request_size, &request);
    if (result != NF_IPFW_REQUEST_OK)
        return result;

    request->range.set = first_set;
    request->range.new_set = second_set;
    return NF_IPFW_REQUEST_OK;
}

const char *nf_ipfw_request_result_name(
    nf_ipfw_request_result result) {
    switch (result) {
    case NF_IPFW_REQUEST_OK: return "OK";
    case NF_IPFW_REQUEST_BAD_INPUT: return "BAD_INPUT";
    case NF_IPFW_REQUEST_ENCODE_FAILED: return "ENCODE_FAILED";
    case NF_IPFW_REQUEST_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
    case NF_IPFW_REQUEST_OVERFLOW: return "OVERFLOW";
    default: return "UNKNOWN";
    }
}
