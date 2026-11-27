#include "ipfw_plan.h"

#include <stdlib.h>
#include <string.h>

void nf_ipfw_plan_init(nf_ipfw_plan *plan) {
    if (plan)
        memset(plan,0,sizeof(*plan));
}

void nf_ipfw_plan_free(nf_ipfw_plan *plan) {
    if (!plan)
        return;
    free(plan->rules);
    memset(plan,0,sizeof(*plan));
}

static nf_ipfw_plan_result reserve(nf_ipfw_plan *plan,size_t count) {
    if (count > NF_RULE_MAX_ENTRIES + 2u)
        return NF_IPFW_PLAN_TOO_MANY_RULES;
    if (count <= plan->capacity)
        return NF_IPFW_PLAN_OK;
    nf_ipfw_plan_rule *next=calloc(count,sizeof(*next));
    if (!next)
        return NF_IPFW_PLAN_OOM;
    free(plan->rules);
    plan->rules=next;
    plan->capacity=count;
    return NF_IPFW_PLAN_OK;
}

static nf_ipfw_plan_result push(nf_ipfw_plan_rule *rule,
                                const nf_ipfw_plan_op *op) {
    if (rule->op_count >= NF_IPFW_OPS_PER_RULE_MAX)
        return NF_IPFW_PLAN_TOO_MANY_OPS;
    rule->ops[rule->op_count++]=*op;
    return NF_IPFW_PLAN_OK;
}

static nf_ipfw_plan_result compile_filter(const nf_filter_rule *src,
                                          uint16_t number,
                                          nf_ipfw_plan_rule *dst) {
    if (!src || !dst)
        return NF_IPFW_PLAN_BAD_INPUT;
    memset(dst,0,sizeof(*dst));
    dst->rule_number=number;

    nf_ipfw_plan_op op={0};
    op.opcode=NF_IPFW_OP_DIRECTION;op.value.direction=src->direction;
    if (push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;

    if (src->family!=NF_RULE_AF_ANY) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_FAMILY;
        op.value.family=src->family;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (src->protocol!=NF_PROTO_ANY) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_PROTOCOL;
        op.value.protocol=src->protocol;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (!src->source.any) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_SOURCE;
        op.value.cidr=src->source;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (!src->source_ports.any) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_SOURCE_PORT;
        op.value.ports=src->source_ports;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (!src->destination.any) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_DESTINATION;
        op.value.cidr=src->destination;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (!src->destination_ports.any) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_DESTINATION_PORT;
        op.value.ports=src->destination_ports;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }
    if (!src->any_interface) {
        op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_INTERFACE;
        op.value.interface_id=src->interface_id;
        if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    }

    op=(nf_ipfw_plan_op){0};op.opcode=NF_IPFW_OP_ACTION;
    op.value.action=src->action;
    if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    return NF_IPFW_PLAN_OK;
}

static nf_ipfw_plan_result compile_default(nf_direction direction,
                                           nf_action action,
                                           uint16_t number,
                                           nf_ipfw_plan_rule *dst) {
    memset(dst,0,sizeof(*dst));
    dst->rule_number=number;
    dst->is_default=1;
    nf_ipfw_plan_op op={.opcode=NF_IPFW_OP_DIRECTION};
    op.value.direction=direction;
    if(push(dst,&op)!=NF_IPFW_PLAN_OK)return NF_IPFW_PLAN_TOO_MANY_OPS;
    op=(nf_ipfw_plan_op){.opcode=NF_IPFW_OP_ACTION};
    op.value.action=action;
    return push(dst,&op);
}

nf_ipfw_plan_result nf_ipfw_plan_build(const nf_rule_set *policy,
                                       nf_ipfw_plan *plan) {
    if (!policy||!plan)
        return NF_IPFW_PLAN_BAD_INPUT;
    if (policy->rule_count>NF_RULE_MAX_ENTRIES)
        return NF_IPFW_PLAN_TOO_MANY_RULES;

    size_t count=policy->rule_count+2u;
    uint32_t last=NF_IPFW_RULE_BASE+
                  (uint32_t)(count-1u)*NF_IPFW_RULE_STEP;
    if (last>NF_IPFW_RULE_MAX)
        return NF_IPFW_PLAN_TOO_MANY_RULES;

    nf_ipfw_plan candidate;
    nf_ipfw_plan_init(&candidate);
    nf_ipfw_plan_result rr=reserve(&candidate,count);
    if(rr!=NF_IPFW_PLAN_OK)return rr;

    for(size_t i=0;i<policy->rule_count;++i) {
        uint16_t number=(uint16_t)(NF_IPFW_RULE_BASE+
                         (uint32_t)i*NF_IPFW_RULE_STEP);
        rr=compile_filter(&policy->rules[i],number,&candidate.rules[i]);
        if(rr!=NF_IPFW_PLAN_OK){nf_ipfw_plan_free(&candidate);return rr;}
    }
    size_t in_index=policy->rule_count;
    size_t out_index=in_index+1u;
    rr=compile_default(NF_DIR_IN,policy->default_in,
        (uint16_t)(NF_IPFW_RULE_BASE+(uint32_t)in_index*NF_IPFW_RULE_STEP),
        &candidate.rules[in_index]);
    if(rr==NF_IPFW_PLAN_OK)
        rr=compile_default(NF_DIR_OUT,policy->default_out,
            (uint16_t)(NF_IPFW_RULE_BASE+(uint32_t)out_index*NF_IPFW_RULE_STEP),
            &candidate.rules[out_index]);
    if(rr!=NF_IPFW_PLAN_OK){nf_ipfw_plan_free(&candidate);return rr;}

    candidate.count=count;
    nf_ipfw_plan_free(plan);
    *plan=candidate;
    return NF_IPFW_PLAN_OK;
}


static int op_equal(const nf_ipfw_plan_op *a,
                    const nf_ipfw_plan_op *b) {
    if (a->opcode != b->opcode)
        return 0;
    switch (a->opcode) {
    case NF_IPFW_OP_DIRECTION:
        return a->value.direction == b->value.direction;
    case NF_IPFW_OP_FAMILY:
        return a->value.family == b->value.family;
    case NF_IPFW_OP_PROTOCOL:
        return a->value.protocol == b->value.protocol;
    case NF_IPFW_OP_SOURCE:
    case NF_IPFW_OP_DESTINATION:
        return memcmp(&a->value.cidr, &b->value.cidr,
                      sizeof(a->value.cidr)) == 0;
    case NF_IPFW_OP_SOURCE_PORT:
    case NF_IPFW_OP_DESTINATION_PORT:
        return memcmp(&a->value.ports, &b->value.ports,
                      sizeof(a->value.ports)) == 0;
    case NF_IPFW_OP_INTERFACE:
        return a->value.interface_id == b->value.interface_id;
    case NF_IPFW_OP_ACTION:
        return a->value.action == b->value.action;
    default:
        return 0;
    }
}

int nf_ipfw_plan_equal(const nf_ipfw_plan *a,
                       const nf_ipfw_plan *b) {
    if (!a || !b || a->count != b->count)
        return 0;
    for (size_t i = 0; i < a->count; ++i) {
        const nf_ipfw_plan_rule *ra = &a->rules[i];
        const nf_ipfw_plan_rule *rb = &b->rules[i];
        if (ra->rule_number != rb->rule_number ||
            ra->op_count != rb->op_count ||
            ra->is_default != rb->is_default)
            return 0;
        for (size_t j = 0; j < ra->op_count; ++j)
            if (!op_equal(&ra->ops[j], &rb->ops[j]))
                return 0;
    }
    return 1;
}

const char *nf_ipfw_plan_result_name(nf_ipfw_plan_result result) {
    switch(result) {
    case NF_IPFW_PLAN_OK:return "OK";
    case NF_IPFW_PLAN_BAD_INPUT:return "BAD_INPUT";
    case NF_IPFW_PLAN_TOO_MANY_RULES:return "TOO_MANY_RULES";
    case NF_IPFW_PLAN_TOO_MANY_OPS:return "TOO_MANY_OPS";
    case NF_IPFW_PLAN_BAD_RULE:return "BAD_RULE";
    case NF_IPFW_PLAN_OOM:return "OOM";
    default:return "UNKNOWN";
    }
}
