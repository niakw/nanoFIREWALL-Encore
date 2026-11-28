#include "ipfw_table_plan.h"
#include <stdlib.h>
#include <string.h>

void nf_ipfw_table_plan_free(nf_ipfw_table_plan *p) {
    if(!p)return;
    nf_ipfw_plan_free(&p->fixed);free(p->entries);memset(p,0,sizeof(*p));
}
int nf_ipfw_table_cidr_valid(const nf_cidr *c) {
    if(!c||c->any)return 0;
    unsigned bits=c->family==NF_RULE_AF_IPV4?32u:c->family==NF_RULE_AF_IPV6?128u:0u;
    if(!bits||!c->prefix_length||c->prefix_length>bits)return 0;
    for(unsigned i=c->prefix_length;i<128u;++i)
        if(c->address[i/8u]&(1u<<(7u-i%8u)))return 0;
    return 1;
}
static int cmp(const void *a,const void *b) {
    const nf_cidr *x=a,*y=b;
    if(x->family!=y->family)return x->family<y->family?-1:1;
    int r=memcmp(x->address,y->address,16);
    if(r)return r;
    return (x->prefix_length>y->prefix_length)-(x->prefix_length<y->prefix_length);
}
int nf_ipfw_table_plan_build(const nf_ipfw_plan *src,nf_action action,nf_ipfw_table_plan *out) {
    if(!src||!out||!src->rules||src->count<2||src->count>NF_RULE_MAX_ENTRIES+2u||
       (action!=NF_ACTION_DENY&&action!=NF_ACTION_ALLOW))return -1;
    nf_ipfw_table_plan p={0};

    if(src->table_count){
        if(!src->table_entries||src->table_count>NF_CIDR_TABLE_MAX_ENTRIES||
           src->table_lookup_number<NF_IPFW_DYNAMIC_BASE||
           src->table_lookup_number>=NF_IPFW_DYNAMIC_END||
           src->table_action!=action)return -1;
        p.action=src->table_action;p.lookup_number=src->table_lookup_number;
        p.fixed.rules=calloc(src->count,sizeof(*p.fixed.rules));
        p.entries=calloc(src->table_count,sizeof(*p.entries));
        if(!p.fixed.rules||!p.entries)goto fail;
        p.fixed.capacity=src->count;
        for(size_t i=0;i<src->count;++i){
            const nf_ipfw_plan_rule *r=&src->rules[i];
            if(!r->rule_number||(i&&src->rules[i-1].rule_number>=r->rule_number)||
               !r->op_count||r->op_count>NF_IPFW_OPS_PER_RULE_MAX||
               r->is_default!=(i>=src->count-2u)||
               (!r->is_default&&r->rule_number>=src->table_lookup_number)||
               (r->is_default&&r->rule_number<=src->table_lookup_number+1u))goto fail;
            p.fixed.rules[p.fixed.count++]=*r;
        }
        for(size_t i=0;i<src->table_count;++i){
            if(!nf_ipfw_table_cidr_valid(&src->table_entries[i])||
               (i&&cmp(&src->table_entries[i-1u],&src->table_entries[i])>=0))goto fail;
            p.entries[p.count++]=src->table_entries[i];
        }
    }else{
        p.action=action;
        p.fixed.rules=calloc(src->count,sizeof(*p.fixed.rules));
        p.entries=calloc(src->count,sizeof(*p.entries));
        if(!p.fixed.rules||!p.entries)goto fail;
        p.fixed.capacity=src->count;
        for(size_t i=0;i<src->count;++i) {
            const nf_ipfw_plan_rule *r=&src->rules[i];
            if(!r->rule_number||(i&&src->rules[i-1].rule_number>=r->rule_number)||
               !r->op_count||r->op_count>NF_IPFW_OPS_PER_RULE_MAX)goto fail;
            if(r->is_default!=(i>=src->count-2u))goto fail;
            if(r->rule_number>=NF_IPFW_DYNAMIC_BASE&&r->rule_number<=NF_IPFW_DYNAMIC_END) {
                if(r->is_default||r->op_count!=4||
                   r->ops[0].opcode!=NF_IPFW_OP_DIRECTION||
                   (r->ops[0].value.direction!=NF_DIR_OUT&&r->ops[0].value.direction!=NF_DIR_IN)||
                   r->ops[1].opcode!=NF_IPFW_OP_FAMILY||
                   r->ops[2].opcode!=(r->ops[0].value.direction==NF_DIR_OUT?NF_IPFW_OP_DESTINATION:NF_IPFW_OP_SOURCE)||
                   r->ops[3].opcode!=NF_IPFW_OP_ACTION||r->ops[3].value.action!=action)goto fail;
                const nf_cidr *entry=&r->ops[2].value.cidr;
                if(!nf_ipfw_table_cidr_valid(entry)||entry->family!=r->ops[1].value.family)goto fail;
                if(!p.count){
                    if(r->rule_number>=NF_IPFW_DYNAMIC_END)goto fail;
                    p.lookup_number=r->rule_number;
                }
                p.entries[p.count++]=*entry;
            } else {
                if(p.count&&!r->is_default)goto fail;
                p.fixed.rules[p.fixed.count++]=*r;
            }
        }
    }
    if(p.count&&!src->table_count){
        qsort(p.entries,p.count,sizeof(*p.entries),cmp);
        size_t n=0;
        for(size_t i=0;i<p.count;++i)
            if(!n||cmp(&p.entries[n-1],&p.entries[i]))p.entries[n++]=p.entries[i];
        p.count=n;
    }
    nf_ipfw_table_plan_free(out);*out=p;return 0;
fail:
    nf_ipfw_table_plan_free(&p);return -1;
}
