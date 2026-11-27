#include "ipfw_request_ps5.h"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <stddef.h>
#include <string.h>

static size_t align8(size_t value) {
    return (value + 7u) & ~(size_t)7u;
}

nf_ipfw_request_result nf_ipfw_build_add_request_ps5(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (request_size)
        *request_size=0;
    if (!plan_rule || !buffer || !request_size)
        return NF_IPFW_REQUEST_BAD_INPUT;

    const size_t prefix=sizeof(ip_fw3_opheader)+sizeof(ipfw_obj_ctlv);
    if (capacity<prefix || capacity>NF_IPFW_REQUEST_MAX_BYTES)
        return capacity<prefix ?
               NF_IPFW_REQUEST_BUFFER_TOO_SMALL :
               NF_IPFW_REQUEST_OVERFLOW;

    uint8_t encoded[NF_IPFW_ENCODE_MAX_BYTES];
    size_t encoded_size=0;
    nf_ipfw_encode_result er=nf_ipfw_encode_rule_ps5(
        plan_rule,encoded,sizeof(encoded),&encoded_size);
    if (er!=NF_IPFW_ENCODE_OK)
        return NF_IPFW_REQUEST_ENCODE_FAILED;

    size_t aligned=align8(encoded_size);
    if (aligned<encoded_size || prefix>capacity ||
        aligned>capacity-prefix)
        return NF_IPFW_REQUEST_BUFFER_TOO_SMALL;

    memset(buffer,0,prefix+aligned);
    ip_fw3_opheader *op=(ip_fw3_opheader *)buffer;
    op->opcode=IP_FW_XADD;
    op->version=0;

    ipfw_obj_ctlv *rules=(ipfw_obj_ctlv *)(op+1);
    rules->head.type=IPFW_TLV_RULE_LIST;
    rules->head.length=(uint32_t)(sizeof(*rules)+aligned);
    rules->count=1;
    rules->objsize=0;
    rules->version=0;
    rules->flags=0;

    memcpy(rules+1,encoded,encoded_size);
    memset(encoded,0,sizeof(encoded));
    *request_size=prefix+aligned;
    return NF_IPFW_REQUEST_OK;
}

nf_ipfw_request_result nf_ipfw_build_delete_request_ps5(
    uint16_t rule_number,
    uint8_t *buffer,
    size_t capacity,
    size_t *request_size) {
    if (request_size)
        *request_size=0;
    if (!buffer || !request_size ||
        rule_number==0 || rule_number>=IPFW_DEFAULT_RULE)
        return NF_IPFW_REQUEST_BAD_INPUT;
    if (capacity<sizeof(ipfw_range_header))
        return NF_IPFW_REQUEST_BUFFER_TOO_SMALL;

    memset(buffer,0,sizeof(ipfw_range_header));
    ipfw_range_header *request=(ipfw_range_header *)buffer;
    request->opheader.opcode=IP_FW_XDEL;
    request->opheader.version=0;
    request->range.head.type=IPFW_TLV_RANGE;
    request->range.head.length=sizeof(request->range);
    request->range.flags=IPFW_RCFLAG_RANGE;
    request->range.start_rule=rule_number;
    request->range.end_rule=rule_number;

    *request_size=sizeof(*request);
    return NF_IPFW_REQUEST_OK;
}

const char *nf_ipfw_request_result_name(nf_ipfw_request_result result) {
    switch(result) {
    case NF_IPFW_REQUEST_OK:return "OK";
    case NF_IPFW_REQUEST_BAD_INPUT:return "BAD_INPUT";
    case NF_IPFW_REQUEST_ENCODE_FAILED:return "ENCODE_FAILED";
    case NF_IPFW_REQUEST_BUFFER_TOO_SMALL:return "BUFFER_TOO_SMALL";
    case NF_IPFW_REQUEST_OVERFLOW:return "OVERFLOW";
    default:return "UNKNOWN";
    }
}
