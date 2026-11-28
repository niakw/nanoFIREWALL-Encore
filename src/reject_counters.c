#include "reject_counters.h"
#include <stdlib.h>
#include <string.h>
static int deny(const nf_ipfw_plan_rule *r) {
    return r->op_count&&r->op_count<=NF_IPFW_OPS_PER_RULE_MAX&&
        r->ops[r->op_count-1].opcode==NF_IPFW_OP_ACTION&&
        r->ops[r->op_count-1].value.action==NF_ACTION_DENY;
}
static uint64_t fingerprint(const nf_ipfw_plan_rule *r) {
    uint64_t h=UINT64_C(14695981039346656037);
    const unsigned char *p=(const unsigned char *)r->ops;
    for(size_t i=0;i<r->op_count*sizeof(r->ops[0]);++i){h^=p[i];h*=UINT64_C(1099511628211);}
    return h^r->is_default;
}
static const nf_reject_sample *previous(const nf_reject_tracker *t,uint16_t number) {
    size_t lo=0,hi=t->count;
    while(lo<hi){size_t mid=lo+(hi-lo)/2;if(t->samples[mid].number<number)lo=mid+1;else hi=mid;}
    return lo<t->count&&t->samples[lo].number==number?&t->samples[lo]:NULL;
}
int nf_reject_collect(nf_reject_tracker *t,uint64_t generation,const nf_ipfw_plan *plan,
    const nf_ipfw_dump *dump,uint8_t set,nf_reject_emit emit,void *ctx,nf_reject_summary *out) {
    if(!t||!generation||!plan||!plan->rules||!dump||!out||!plan->count||
       plan->count>sizeof(t->samples)/sizeof(t->samples[0])||
       nf_ipfw_dump_count_set(dump,set)!=plan->count)return -1;
    memset(out,0,sizeof(*out));
    int reset=!t->valid||generation<t->generation;
    nf_reject_sample *next=calloc(plan->count,sizeof(*next));
    if(!next)return -1;
    for(size_t i=0;i<plan->count;++i){
        const nf_ipfw_plan_rule *rule=&plan->rules[i];
        const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(dump,set,rule->rule_number);
        if(!r||!r->has_counters||!rule->op_count||rule->op_count>NF_IPFW_OPS_PER_RULE_MAX||
           (i&&plan->rules[i-1].rule_number>=rule->rule_number))goto fail;
        next[i]=(nf_reject_sample){.id=r->rule_id,.number=rule->rule_number,.fingerprint=fingerprint(rule),.packets=r->packets,.bytes=r->bytes};
        /* Raw totals are kernel evidence even on the first/rebased sample. */
        uint64_t *total_packets=deny(rule)?&out->blocked_packets_total:&out->accepted_packets_total;
        uint64_t *total_bytes=deny(rule)?&out->blocked_bytes_total:&out->accepted_bytes_total;
        if(UINT64_MAX-*total_packets<r->packets||UINT64_MAX-*total_bytes<r->bytes)goto fail;
        *total_packets+=r->packets;*total_bytes+=r->bytes;
        const nf_reject_sample *prior=reset?NULL:previous(t,rule->rule_number);
        if(!prior||prior->id!=next[i].id||prior->fingerprint!=next[i].fingerprint||
           prior->packets>r->packets||prior->bytes>r->bytes){++out->rebased_rules;continue;}
        uint64_t packets=r->packets-prior->packets,bytes=r->bytes-prior->bytes;
        if(!packets&&!bytes)continue;
        if(deny(rule)) {
            if(UINT64_MAX-out->packets<packets||UINT64_MAX-out->bytes<bytes)goto fail;
            out->packets+=packets;out->bytes+=bytes;++out->matched;
        } else {
            if(UINT64_MAX-out->accepted_packets<packets||UINT64_MAX-out->accepted_bytes<bytes)goto fail;
            out->accepted_packets+=packets;out->accepted_bytes+=bytes;
            if(rule->is_default) {
                if(UINT64_MAX-out->default_allow_packets<packets||UINT64_MAX-out->default_allow_bytes<bytes)goto fail;
                out->default_allow_packets+=packets;out->default_allow_bytes+=bytes;
            }
        }
    }
    if(!reset&&emit)for(size_t i=0;i<plan->count;++i) {
        const nf_reject_sample *n=&next[i],*prior=previous(t,n->number);
        if(!prior||prior->id!=n->id||prior->fingerprint!=n->fingerprint||
           prior->packets>n->packets||prior->bytes>n->bytes||!deny(&plan->rules[i]))continue;
        uint64_t p=n->packets-prior->packets,b=n->bytes-prior->bytes;
        if(p||b)emit(ctx,&plan->rules[i],p,b);
    }
    memcpy(t->samples,next,plan->count*sizeof(*next));free(next);
    t->valid=1;t->count=plan->count;t->generation=generation;out->baseline_reset=reset;
    return 0;
fail:
    free(next);return -1;
}
