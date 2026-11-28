#include "reject_counters.h"
#include <string.h>
static int deny(const nf_ipfw_plan_rule *r) {
    return r->op_count&&r->op_count<=NF_IPFW_OPS_PER_RULE_MAX&&
        r->ops[r->op_count-1].opcode==NF_IPFW_OP_ACTION&&
        r->ops[r->op_count-1].value.action==NF_ACTION_DENY;
}
int nf_reject_collect(nf_reject_tracker *t,uint64_t generation,const nf_ipfw_plan *plan,
    const nf_ipfw_dump *dump,uint8_t set,nf_reject_emit emit,void *ctx,nf_reject_summary *out) {
    if(!t||!generation||!plan||!plan->rules||!dump||!out||!plan->count||
       plan->count>sizeof(t->samples)/sizeof(t->samples[0])||
       nf_ipfw_dump_count_set(dump,set)!=plan->count)return -1;
    memset(out,0,sizeof(*out));
    int reset=!t->valid||t->generation!=generation||t->count!=plan->count;
    /* Validate entire sample before changing baseline or emitting. */
    for(size_t i=0;i<plan->count;++i){
        const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(dump,set,plan->rules[i].rule_number);
        if(!r||!r->has_counters)return -1;
        if(!reset&&(t->samples[i].id!=r->rule_id||t->samples[i].packets>r->packets||t->samples[i].bytes>r->bytes))reset=1;
    }
    if(!reset)for(size_t i=0;i<plan->count;++i){
        const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(dump,set,plan->rules[i].rule_number);
        uint64_t packets=r->packets-t->samples[i].packets,bytes=r->bytes-t->samples[i].bytes;
        if(!packets&&!bytes)continue;
        if(deny(&plan->rules[i])) {
            if(UINT64_MAX-out->packets<packets||UINT64_MAX-out->bytes<bytes)return -1;
            out->packets+=packets;out->bytes+=bytes;++out->matched;
        } else {
            if(UINT64_MAX-out->accepted_packets<packets||UINT64_MAX-out->accepted_bytes<bytes)return -1;
            out->accepted_packets+=packets;out->accepted_bytes+=bytes;
            if(plan->rules[i].is_default) {
                if(UINT64_MAX-out->default_allow_packets<packets||UINT64_MAX-out->default_allow_bytes<bytes)return -1;
                out->default_allow_packets+=packets;out->default_allow_bytes+=bytes;
            }
        }
    }
    for(size_t i=0;i<plan->count;++i){
        const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(dump,set,plan->rules[i].rule_number);
        if(!reset&&deny(&plan->rules[i])&&emit){
            uint64_t p=r->packets-t->samples[i].packets,b=r->bytes-t->samples[i].bytes;
            if(p||b)emit(ctx,&plan->rules[i],p,b);
        }
        t->samples[i]=(nf_reject_sample){r->rule_id,r->packets,r->bytes};
    }
    t->valid=1;t->count=plan->count;t->generation=generation;out->baseline_reset=reset;
    return 0;
}
