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
    free(plan->table_entries);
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

static int table_cidr_valid(const nf_cidr *c) {
    if(!c||c->any)return 0;
    unsigned bits=c->family==NF_RULE_AF_IPV4?32u:c->family==NF_RULE_AF_IPV6?128u:0u;
    if(!bits||!c->prefix_length||c->prefix_length>bits)return 0;
    for(unsigned i=c->prefix_length;i<128u;++i)
        if(c->address[i/8u]&(1u<<(7u-i%8u)))return 0;
    return 1;
}
static int table_cidr_order(const void *a,const void *b) {
    const nf_cidr *x=a,*y=b;
    if(x->family!=y->family)return x->family<y->family?-1:1;
    int r=memcmp(x->address,y->address,16);
    if(r)return r;
    return (x->prefix_length>y->prefix_length)-(x->prefix_length<y->prefix_length);
}
static int table_args_valid(const nf_ipfw_plan *plan,const nf_cidr *entries,size_t count,
                            uint16_t lookup_number,nf_action action) {
    return plan&&(!count||entries)&&count<=NF_CIDR_TABLE_MAX_ENTRIES&&
           lookup_number>=NF_IPFW_DYNAMIC_BASE&&lookup_number<=NF_IPFW_DYNAMIC_END&&
           (action==NF_ACTION_DENY||action==NF_ACTION_ALLOW);
}
static void table_install(nf_ipfw_plan *plan,nf_cidr *copy,size_t count,
                          uint16_t lookup_number,nf_action action) {
    free(plan->table_entries);plan->table_entries=copy;
    plan->table_count=count;plan->table_capacity=count;
    plan->table_lookup_number=lookup_number;plan->table_action=action;
}
int nf_ipfw_plan_table_canonical(const nf_cidr *entries,size_t count) {
    if(count>NF_CIDR_TABLE_MAX_ENTRIES||(count&&!entries))return 0;
    for(size_t i=0;i<count;++i)
        if(!table_cidr_valid(&entries[i])||
           (i&&table_cidr_order(&entries[i-1u],&entries[i])>=0))
            return 0;
    return 1;
}
int nf_ipfw_plan_set_table_canonical(nf_ipfw_plan *plan,const nf_cidr *entries,size_t count,
                                     uint16_t lookup_number,nf_action action) {
    if(!table_args_valid(plan,entries,count,lookup_number,action)||
       !nf_ipfw_plan_table_canonical(entries,count))return -1;
    nf_cidr *copy=count?calloc(count,sizeof(*copy)):NULL;
    if(count&&!copy)return -1;
    if(count)memcpy(copy,entries,count*sizeof(*copy));
    table_install(plan,copy,count,lookup_number,action);return 0;
}
int nf_ipfw_plan_take_table_canonical(nf_ipfw_plan *plan,nf_cidr **entries,size_t count,
                                      uint16_t lookup_number,nf_action action) {
    if(!entries||!table_args_valid(plan,*entries,count,lookup_number,action)||
       !nf_ipfw_plan_table_canonical(*entries,count))return -1;
    nf_cidr *owned=*entries;*entries=NULL;
    table_install(plan,owned,count,lookup_number,action);return 0;
}
int nf_ipfw_plan_set_table(nf_ipfw_plan *plan,const nf_cidr *entries,size_t count,
                           uint16_t lookup_number,nf_action action) {
    if(!table_args_valid(plan,entries,count,lookup_number,action))return -1;
    nf_cidr *copy=count?calloc(count,sizeof(*copy)):NULL;
    if(count&&!copy)return -1;
    for(size_t i=0;i<count;++i){
        if(!table_cidr_valid(&entries[i])){free(copy);return -1;}
        copy[i]=entries[i];
    }
    if(count)qsort(copy,count,sizeof(*copy),table_cidr_order);
    size_t unique=0;
    for(size_t i=0;i<count;++i)
        if(!unique||table_cidr_order(&copy[unique-1u],&copy[i]))
            copy[unique++]=copy[i];
    table_install(plan,copy,unique,lookup_number,action);return 0;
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
    if (!a || !b || a->count != b->count ||
        a->table_count!=b->table_count ||
        a->table_lookup_number!=b->table_lookup_number ||
        a->table_action!=b->table_action)
        return 0;
    for(size_t i=0;i<a->table_count;++i)
        if(memcmp(&a->table_entries[i],&b->table_entries[i],sizeof(nf_cidr)))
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

static int same_body(const nf_ipfw_plan_rule *a,const nf_ipfw_plan_rule *b) {
    if(a->op_count!=b->op_count||a->is_default!=b->is_default)return 0;
    for(size_t i=0;i<a->op_count;++i)if(!op_equal(&a->ops[i],&b->ops[i]))return 0;
    return 1;
}
int nf_ipfw_plan_rule_equal(const nf_ipfw_plan_rule *a,const nf_ipfw_plan_rule *b) {
    return a&&b&&a->rule_number==b->rule_number&&same_body(a,b);
}
const nf_ipfw_plan_rule *nf_ipfw_plan_find_number(const nf_ipfw_plan *p,uint16_t number) {
    size_t lo=0,hi=p->count;
    while(lo<hi){size_t mid=lo+(hi-lo)/2;if(p->rules[mid].rule_number<number)lo=mid+1;else hi=mid;}
    return lo<p->count&&p->rules[lo].rule_number==number?&p->rules[lo]:NULL;
}
static int number_compare(const void *a,const void *b) {
    const nf_ipfw_plan_rule *x=a,*y=b;
    return (x->rule_number>y->rule_number)-(x->rule_number<y->rule_number);
}
static int dynamic_number(uint16_t n){return n>=NF_IPFW_DYNAMIC_BASE&&n<=NF_IPFW_DYNAMIC_END;}
/* Hash exactly the fields used by same_body. A collision is always resolved
 * by same_body; this preserves first occurrence and stable startup numbering. */
static uint32_t hash_bytes(uint32_t h,const void *data,size_t len) {
    const unsigned char *p=data;
    for(size_t i=0;i<len;++i)h=(h^p[i])*UINT32_C(16777619);
    return h;
}
static uint32_t body_hash(const nf_ipfw_plan_rule *r) {
    uint32_t h=UINT32_C(2166136261);
    h=hash_bytes(h,&r->op_count,sizeof(r->op_count));
    h=hash_bytes(h,&r->is_default,sizeof(r->is_default));
    for(size_t i=0;i<r->op_count;++i){
        const nf_ipfw_plan_op *o=&r->ops[i];
        h=hash_bytes(h,&o->opcode,sizeof(o->opcode));
        switch(o->opcode){
        case NF_IPFW_OP_DIRECTION:h=hash_bytes(h,&o->value.direction,sizeof(o->value.direction));break;
        case NF_IPFW_OP_FAMILY:h=hash_bytes(h,&o->value.family,sizeof(o->value.family));break;
        case NF_IPFW_OP_PROTOCOL:h=hash_bytes(h,&o->value.protocol,sizeof(o->value.protocol));break;
        case NF_IPFW_OP_SOURCE:
        case NF_IPFW_OP_DESTINATION:h=hash_bytes(h,&o->value.cidr,sizeof(o->value.cidr));break;
        case NF_IPFW_OP_SOURCE_PORT:
        case NF_IPFW_OP_DESTINATION_PORT:h=hash_bytes(h,&o->value.ports,sizeof(o->value.ports));break;
        case NF_IPFW_OP_INTERFACE:h=hash_bytes(h,&o->value.interface_id,sizeof(o->value.interface_id));break;
        case NF_IPFW_OP_ACTION:h=hash_bytes(h,&o->value.action,sizeof(o->value.action));break;
        default:break;
        }
    }
    return h;
}
static int pin_startup(nf_ipfw_plan *p,size_t n,nf_ipfw_plan_rule in,nf_ipfw_plan_rule out) {
    size_t count=p->count-2u-n;
    if(count>NF_IPFW_DYNAMIC_END-NF_IPFW_DYNAMIC_BASE+1u)return -1;
    if(n&&p->rules[n-1].rule_number>=NF_IPFW_DYNAMIC_BASE)return -1;
    for(size_t i=n;i<p->count-2u;++i)
        if(!p->rules[i].op_count||p->rules[i].op_count>NF_IPFW_OPS_PER_RULE_MAX)return -1;
    if(!count){p->rules[n]=in;p->rules[n+1u]=out;return 0;}
    size_t slots=1;
    while(slots<count*2u)slots*=2u;
    size_t *index=calloc(slots,sizeof(*index));
    if(!index)return -1;
    size_t end=n;
    for(size_t i=n;i<p->count-2u;++i){
        nf_ipfw_plan_rule r=p->rules[i];
        size_t slot=(size_t)body_hash(&r)&(slots-1u);
        while(index[slot]&&!same_body(&r,&p->rules[index[slot]-1u]))
            slot=(slot+1u)&(slots-1u);
        if(index[slot])continue;
        r.rule_number=(uint16_t)(NF_IPFW_DYNAMIC_BASE+end-n);
        p->rules[end]=r;index[slot]=++end;
    }
    free(index);
    p->rules[end++]=in;p->rules[end++]=out;p->count=end;
    /* The static prefix is already ordered by nf_ipfw_plan_build; the
     * generated suffix was assigned consecutive increasing IDs above. */
    return 0;
}
int nf_ipfw_plan_pin_dynamic(nf_ipfw_plan *p,size_t n,const nf_ipfw_plan *old) {
    if(!p||!p->rules||p->table_count||(old&&old->table_count)||
       p->count<2||p->count>NF_RULE_MAX_ENTRIES+2u||n>p->count-2)return -1;
    nf_ipfw_plan_rule in=p->rules[p->count-2],out=p->rules[p->count-1];
    in.rule_number=NF_IPFW_RULE_MAX-1;out.rule_number=NF_IPFW_RULE_MAX;
    if(!old)return pin_startup(p,n,in,out);
    if(old) {
        size_t old_static=0;
        while(old_static<old->count&&!dynamic_number(old->rules[old_static].rule_number)&&!old->rules[old_static].is_default)++old_static;
        if(old_static!=n||old->count<2||
           !nf_ipfw_plan_rule_equal(&in,&old->rules[old->count-2])||
           !nf_ipfw_plan_rule_equal(&out,&old->rules[old->count-1]))return -1;
        for(size_t i=0;i<n;++i)if(!nf_ipfw_plan_rule_equal(&p->rules[i],&old->rules[i]))return -1;
    }
    uint16_t free_id=NF_IPFW_DYNAMIC_BASE;
    size_t end=n;
    for(size_t i=n;i<p->count-2;++i) {
        nf_ipfw_plan_rule r=p->rules[i];
        int duplicate=0;
        for(size_t j=n;j<end;++j)if(same_body(&r,&p->rules[j])){duplicate=1;break;}
        if(duplicate)continue;
        r.rule_number=0;
        if(old)for(size_t j=n;j<old->count-2;++j)if(same_body(&r,&old->rules[j])){r.rule_number=old->rules[j].rule_number;break;}
        if(!r.rule_number){
            while(free_id<=NF_IPFW_DYNAMIC_END&&old&&nf_ipfw_plan_find_number(old,free_id))++free_id;
            if(free_id>NF_IPFW_DYNAMIC_END)return -1;
            r.rule_number=free_id++;
        }
        p->rules[end++]=r;
    }
    p->rules[end++]=in;p->rules[end++]=out;p->count=end;
    qsort(p->rules,p->count,sizeof(*p->rules),number_compare);
    return 0;
}
/* Limit one reconciliation batch, keep the rest pending. For DENY add first;
 * for ALLOW revoke first. Never reuse a live number within a batch. */
int nf_ipfw_plan_delta_batch(const nf_ipfw_plan *old,const nf_ipfw_plan *desired,nf_action action,nf_ipfw_plan *next) {
    if(!old||!desired||!next||old->table_count||desired->table_count||
       old->count<2||desired->count<2)return -1;
    nf_ipfw_plan p={0};
    if(reserve(&p,NF_RULE_MAX_ENTRIES+2u)!=NF_IPFW_PLAN_OK)return -1;
    size_t budget=NF_IPFW_DELTA_MAX,adds=0,removes=0;
    for(size_t i=0;i<old->count;++i) {
        const nf_ipfw_plan_rule *r=&old->rules[i],*d=nf_ipfw_plan_find_number(desired,r->rule_number);
        if(d&&!nf_ipfw_plan_rule_equal(r,d))goto fail;
        if(!d&&!dynamic_number(r->rule_number))goto fail;
    }
    for(size_t i=0;i<desired->count;++i) {
        const nf_ipfw_plan_rule *r=&desired->rules[i];
        if(!nf_ipfw_plan_find_number(old,r->rule_number)){
            if(!dynamic_number(r->rule_number))goto fail;
            ++adds;
        }
    }
    for(size_t i=0;i<old->count;++i)if(!nf_ipfw_plan_find_number(desired,old->rules[i].rule_number))++removes;
    size_t room=NF_RULE_MAX_ENTRIES+2u-old->count;
    size_t add_budget=0,remove_budget=0;
    if(action==NF_ACTION_DENY) {
        add_budget=adds<budget?adds:budget;
        if(add_budget>room)add_budget=room;
        budget-=add_budget;
        remove_budget=removes<budget?removes:budget;
    } else if(action==NF_ACTION_ALLOW) {
        remove_budget=removes<budget?removes:budget;
        budget-=remove_budget;
        add_budget=adds<budget?adds:budget;
        if(add_budget>room+remove_budget)add_budget=room+remove_budget;
    } else goto fail;
    for(size_t i=0;i<old->count;++i) {
        const nf_ipfw_plan_rule *r=&old->rules[i];
        if(remove_budget&&!nf_ipfw_plan_find_number(desired,r->rule_number)){--remove_budget;continue;}
        p.rules[p.count++]=*r;
    }
    for(size_t i=0;i<desired->count&&add_budget;++i) {
        const nf_ipfw_plan_rule *r=&desired->rules[i];
        if(!nf_ipfw_plan_find_number(old,r->rule_number)){p.rules[p.count++]=*r;--add_budget;}
    }
    qsort(p.rules,p.count,sizeof(*p.rules),number_compare);
    nf_ipfw_plan_free(next);*next=p;return 0;
fail:
    nf_ipfw_plan_free(&p);return -1;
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
