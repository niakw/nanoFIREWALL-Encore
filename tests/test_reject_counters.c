#include "../src/reject_counters.h"
#include <assert.h>
static int events;
static void emit(void *ctx,const nf_ipfw_plan_rule *r,uint64_t p,uint64_t b){
    (void)ctx;assert(r->rule_number==10000&&p==3&&b==120);++events;
}
int main(void){
    nf_ipfw_plan_rule r[2]={0};
    for(int i=0;i<2;++i){r[i].rule_number=10000+i*10;r[i].op_count=1;r[i].ops[0].opcode=NF_IPFW_OP_ACTION;r[i].ops[0].value.action=i?NF_ACTION_ALLOW:NF_ACTION_DENY;}
    r[1].is_default=1;
    nf_ipfw_plan plan={.rules=r,.count=2,.capacity=2};
    nf_ipfw_dump_rule_view v[2]={{.set=30,.rule_number=10000,.rule_id=1,.has_counters=1,.packets=5,.bytes=200},{.set=30,.rule_number=10010,.rule_id=2,.has_counters=1}};
    nf_ipfw_dump dump={.rules=v,.rule_count=2};static nf_reject_tracker t;nf_reject_summary s;
    assert(nf_reject_collect(&t,1,&plan,&dump,30,emit,0,&s)==0&&s.baseline_reset&&!events);
    assert(s.blocked_packets_total==5&&s.blocked_bytes_total==200&&s.packets==0);
    v[0].packets+=3;v[0].bytes+=120;v[1].packets=9;v[1].bytes=500;
    assert(nf_reject_collect(&t,1,&plan,&dump,30,emit,0,&s)==0&&s.packets==3&&s.bytes==120&&s.matched==1&&events==1);
    assert(s.accepted_packets==9&&s.accepted_bytes==500&&s.default_allow_packets==9&&s.default_allow_bytes==500);
    assert(s.blocked_packets_total==8&&s.blocked_bytes_total==320&&s.accepted_packets_total==9&&s.accepted_bytes_total==500);
    assert(nf_reject_collect(&t,2,&plan,&dump,30,emit,0,&s)==0&&!s.baseline_reset&&!s.rebased_rules&&events==1);
    assert(!s.accepted_packets&&!s.default_allow_packets);
    v[0].packets=0;v[1].packets+=2;v[1].bytes+=100;
    assert(nf_reject_collect(&t,2,&plan,&dump,30,emit,0,&s)==0&&!s.baseline_reset&&s.rebased_rules==1&&s.accepted_packets==2&&events==1);
    v[0].has_counters=0;
    assert(nf_reject_collect(&t,2,&plan,&dump,30,emit,0,&s)!=0&&events==1);
    return 0;
}
