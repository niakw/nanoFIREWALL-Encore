#include "ipfw_encode_ps5.h"

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <stddef.h>
#include <string.h>

_Static_assert(sizeof(ipfw_insn)==4,"FreeBSD ipfw instruction ABI");
_Static_assert(offsetof(struct ip_fw_rule,cmd)%4==0,
               "ip_fw_rule command alignment");
_Static_assert(F_INSN_SIZE(ipfw_insn_u32)==2,
               "IPv4 exact instruction ABI");
_Static_assert(F_INSN_SIZE(ipfw_insn_ip)==3,
               "IPv4 masked instruction ABI");
_Static_assert(F_INSN_SIZE(struct in6_addr)==4,
               "IPv6 address ABI");
_Static_assert(F_INSN_SIZE(ipfw_insn_ip6)==9,
               "IPv6 masked instruction ABI");

typedef struct {
    uint8_t *base;
    size_t capacity_words;
    size_t words;
} writer;

static void prefix_mask(uint8_t *out,size_t bytes,uint8_t prefix) {
    memset(out,0,bytes);
    unsigned bits=prefix;
    for(size_t i=0;i<bytes;++i) {
        unsigned used=bits>=8u?8u:bits;
        out[i]=used?(uint8_t)(0xffu<<(8u-used)):0;
        bits=bits>used?bits-used:0u;
    }
}

static void *reserve_words(writer *w,size_t words) {
    if(!w||words>w->capacity_words-w->words)
        return NULL;
    void *p=w->base+w->words*4u;
    memset(p,0,words*4u);
    w->words+=words;
    return p;
}

static nf_ipfw_encode_result emit_simple(writer *w,
                                         uint8_t opcode,
                                         uint8_t flags,
                                         uint16_t arg1) {
    ipfw_insn *insn=reserve_words(w,1);
    if(!insn)return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
    insn->opcode=opcode;
    insn->len=(uint8_t)(1u|flags);
    insn->arg1=arg1;
    return NF_IPFW_ENCODE_OK;
}

static nf_ipfw_encode_result emit_cidr(writer *w,
                                       const nf_cidr *cidr,
                                       int source) {
    if(!cidr||cidr->any)return NF_IPFW_ENCODE_BAD_OPERATION;
    if(cidr->family==NF_RULE_AF_IPV4) {
        if(cidr->prefix_length==32u) {
            ipfw_insn_u32 *insn=reserve_words(w,F_INSN_SIZE(ipfw_insn_u32));
            if(!insn)return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
            insn->o.opcode=(uint8_t)(source?O_IP_SRC:O_IP_DST);
            insn->o.len=F_INSN_SIZE(ipfw_insn_u32);
            memcpy(&insn->d[0],cidr->address,4);
            return NF_IPFW_ENCODE_OK;
        }
        ipfw_insn_ip *insn=reserve_words(w,F_INSN_SIZE(ipfw_insn_ip));
        if(!insn)return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
        insn->o.opcode=(uint8_t)(source?O_IP_SRC_MASK:O_IP_DST_MASK);
        insn->o.len=F_INSN_SIZE(ipfw_insn_ip);
        memcpy(&insn->addr,cidr->address,4);
        uint8_t mask[4];prefix_mask(mask,4,cidr->prefix_length);
        memcpy(&insn->mask,mask,4);
        return NF_IPFW_ENCODE_OK;
    }
    if(cidr->family==NF_RULE_AF_IPV6) {
        size_t words=cidr->prefix_length==128u?
                     1u+F_INSN_SIZE(struct in6_addr):
                     F_INSN_SIZE(ipfw_insn_ip6);
        ipfw_insn_ip6 *insn=reserve_words(w,words);
        if(!insn)return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
        insn->o.opcode=(uint8_t)(
            source?
              (cidr->prefix_length==128u?O_IP6_SRC:O_IP6_SRC_MASK):
              (cidr->prefix_length==128u?O_IP6_DST:O_IP6_DST_MASK));
        insn->o.len=(uint8_t)words;
        memcpy(&insn->addr6,cidr->address,16);
        if(cidr->prefix_length!=128u) {
            uint8_t mask[16];prefix_mask(mask,16,cidr->prefix_length);
            memcpy(&insn->mask6,mask,16);
        }
        return NF_IPFW_ENCODE_OK;
    }
    return NF_IPFW_ENCODE_BAD_OPERATION;
}

static nf_ipfw_encode_result emit_ports(writer *w,
                                        const nf_port_range *ports,
                                        int source) {
    if(!ports||ports->any)return NF_IPFW_ENCODE_BAD_OPERATION;
    ipfw_insn_u16 *insn=reserve_words(w,F_INSN_SIZE(ipfw_insn_u16));
    if(!insn)return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
    insn->o.opcode=(uint8_t)(source?O_IP_SRCPORT:O_IP_DSTPORT);
    insn->o.len=F_INSN_SIZE(ipfw_insn_u16);
    insn->ports[0]=ports->first;
    insn->ports[1]=ports->last;
    return NF_IPFW_ENCODE_OK;
}

nf_ipfw_encode_result nf_ipfw_encode_rule_ps5_set(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t ipfw_set,
    uint8_t *buffer,
    size_t capacity,
    size_t *encoded_size) {
    if(encoded_size)*encoded_size=0;
    if(!plan_rule||!buffer||!encoded_size)
        return NF_IPFW_ENCODE_BAD_INPUT;

    const size_t header=offsetof(struct ip_fw_rule,cmd);
    if(capacity<header+4u)
        return NF_IPFW_ENCODE_BUFFER_TOO_SMALL;
    if(capacity>NF_IPFW_ENCODE_MAX_BYTES)
        capacity=NF_IPFW_ENCODE_MAX_BYTES;

    memset(buffer,0,capacity);
    if (ipfw_set >= RESVD_SET)
        return NF_IPFW_ENCODE_BAD_INPUT;

    struct ip_fw_rule *rule=(struct ip_fw_rule *)buffer;
    rule->rulenum=plan_rule->rule_number;
    rule->set=ipfw_set;

    writer w={
        .base=(uint8_t *)rule->cmd,
        .capacity_words=(capacity-header)/4u,
        .words=0
    };

    size_t action_word=SIZE_MAX;
    for(size_t i=0;i<plan_rule->op_count;++i) {
        const nf_ipfw_plan_op *op=&plan_rule->ops[i];
        nf_ipfw_encode_result result=NF_IPFW_ENCODE_OK;
        switch(op->opcode) {
        case NF_IPFW_OP_DIRECTION:
            result=emit_simple(&w,O_IN,
                op->value.direction==NF_DIR_OUT?F_NOT:0,0);
            break;
        case NF_IPFW_OP_FAMILY:
            if(op->value.family==NF_RULE_AF_IPV4)
                result=emit_simple(&w,O_IP4,0,0);
            else if(op->value.family==NF_RULE_AF_IPV6)
                result=emit_simple(&w,O_IP6,0,0);
            else result=NF_IPFW_ENCODE_BAD_OPERATION;
            break;
        case NF_IPFW_OP_PROTOCOL:
            result=emit_simple(&w,O_PROTO,0,(uint16_t)op->value.protocol);
            break;
        case NF_IPFW_OP_SOURCE:
            result=emit_cidr(&w,&op->value.cidr,1);
            break;
        case NF_IPFW_OP_SOURCE_PORT:
            result=emit_ports(&w,&op->value.ports,1);
            break;
        case NF_IPFW_OP_DESTINATION:
            result=emit_cidr(&w,&op->value.cidr,0);
            break;
        case NF_IPFW_OP_DESTINATION_PORT:
            result=emit_ports(&w,&op->value.ports,0);
            break;
        case NF_IPFW_OP_INTERFACE:
            return NF_IPFW_ENCODE_UNSUPPORTED_INTERFACE;
        case NF_IPFW_OP_ACTION:
            action_word=w.words;
            result=emit_simple(&w,
                op->value.action==NF_ACTION_ALLOW?O_ACCEPT:O_DENY,0,0);
            break;
        default:
            result=NF_IPFW_ENCODE_BAD_OPERATION;
            break;
        }
        if(result!=NF_IPFW_ENCODE_OK)
            return result;
    }

    if(action_word==SIZE_MAX||action_word>UINT16_MAX||w.words>UINT16_MAX)
        return NF_IPFW_ENCODE_BAD_OPERATION;
    rule->act_ofs=(uint16_t)action_word;
    rule->cmd_len=(uint16_t)w.words;

    size_t total=header+w.words*4u;
    if(total>capacity||total>NF_IPFW_ENCODE_MAX_BYTES)
        return NF_IPFW_ENCODE_OVERFLOW;
    *encoded_size=total;
    return NF_IPFW_ENCODE_OK;
}

nf_ipfw_encode_result nf_ipfw_encode_rule_ps5(
    const nf_ipfw_plan_rule *plan_rule,
    uint8_t *buffer,
    size_t capacity,
    size_t *encoded_size) {
    return nf_ipfw_encode_rule_ps5_set(
        plan_rule, 0, buffer, capacity, encoded_size);
}

const char *nf_ipfw_encode_result_name(nf_ipfw_encode_result result) {
    switch(result) {
    case NF_IPFW_ENCODE_OK:return "OK";
    case NF_IPFW_ENCODE_BAD_INPUT:return "BAD_INPUT";
    case NF_IPFW_ENCODE_BUFFER_TOO_SMALL:return "BUFFER_TOO_SMALL";
    case NF_IPFW_ENCODE_UNSUPPORTED_INTERFACE:return "UNSUPPORTED_INTERFACE";
    case NF_IPFW_ENCODE_BAD_OPERATION:return "BAD_OPERATION";
    case NF_IPFW_ENCODE_OVERFLOW:return "OVERFLOW";
    default:return "UNKNOWN";
    }
}
