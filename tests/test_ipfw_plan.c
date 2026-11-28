#include "../src/ipfw_plan.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static nf_rule_set policy(void) {
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    assert(nf_parse_rule_line(
        "allow,out,ipv6,udp,*,*,2001:db8::/32,53,7",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    return set;
}

static void preserves_order_and_appends_defaults(void) {
    nf_rule_set set=policy();
    nf_ipfw_plan plan;nf_ipfw_plan_init(&plan);
    assert(nf_ipfw_plan_build(&set,&plan)==NF_IPFW_PLAN_OK);
    assert(plan.count==4);
    assert(plan.rules[0].rule_number==NF_IPFW_RULE_BASE);
    assert(plan.rules[1].rule_number==NF_IPFW_RULE_BASE+NF_IPFW_RULE_STEP);
    assert(!plan.rules[0].is_default&&!plan.rules[1].is_default);
    assert(plan.rules[2].is_default&&plan.rules[3].is_default);

    nf_ipfw_plan_rule *first=&plan.rules[0];
    assert(first->ops[0].opcode==NF_IPFW_OP_DIRECTION);
    assert(first->ops[0].value.direction==NF_DIR_OUT);
    assert(first->ops[first->op_count-1].opcode==NF_IPFW_OP_ACTION);
    assert(first->ops[first->op_count-1].value.action==NF_ACTION_DENY);

    assert(plan.rules[2].ops[0].value.direction==NF_DIR_IN);
    assert(plan.rules[2].ops[1].value.action==NF_ACTION_DENY);
    assert(plan.rules[3].ops[0].value.direction==NF_DIR_OUT);
    assert(plan.rules[3].ops[1].value.action==NF_ACTION_ALLOW);

    nf_ipfw_plan_free(&plan);nf_rule_set_free(&set);
}

static void maximum_policy_stays_below_reserved_default_rule(void) {
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_DENY);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,any,*,*,203.0.113.1/32,*,*",&r)==NF_RULE_OK);
    for(size_t i=0;i<NF_RULE_MAX_ENTRIES;++i)
        assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);

    nf_ipfw_plan plan;nf_ipfw_plan_init(&plan);
    assert(nf_ipfw_plan_build(&set,&plan)==NF_IPFW_PLAN_OK);
    assert(plan.count==NF_RULE_MAX_ENTRIES+2u);
    assert(plan.rules[plan.count-1].rule_number<NF_IPFW_RULE_MAX);
    assert(plan.rules[plan.count-1].rule_number<65535u);
    nf_ipfw_plan_free(&plan);nf_rule_set_free(&set);
}

static void startup_dedup_preserves_first_occurrence(void) {
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line("allow,out,ipv4,tcp,*,*,203.0.113.0/24,443,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    assert(nf_parse_rule_line("deny,out,ipv4,any,*,*,8.0.0.1/32,*,*",&r)==NF_RULE_OK);
    for(size_t i=0;i<NF_RULE_MAX_ENTRIES-1u;++i){
        size_t key=i%2048u;
        r.destination.address[2]=(uint8_t)(key>>8);
        r.destination.address[3]=(uint8_t)key;
        assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    }
    nf_ipfw_plan p={0};
    assert(nf_ipfw_plan_build(&set,&p)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&p,1,NULL)==0);
    assert(p.count==2051u);
    assert(p.rules[0].rule_number==NF_IPFW_RULE_BASE);
    for(size_t i=0;i<2048u;++i){
        const nf_ipfw_plan_rule *q=&p.rules[i+1u];
        assert(q->rule_number==NF_IPFW_DYNAMIC_BASE+i);
        assert(q->ops[2].value.cidr.address[2]==(uint8_t)(i>>8));
        assert(q->ops[2].value.cidr.address[3]==(uint8_t)i);
    }
    assert(p.rules[p.count-2u].rule_number==NF_IPFW_RULE_MAX-1u);
    assert(p.rules[p.count-1u].rule_number==NF_IPFW_RULE_MAX);
    nf_ipfw_plan_free(&p);nf_rule_set_free(&set);
}
static void startup_dedup_distinguishes_action_and_prefix(void) {
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_ALLOW);
    const char *rules[]={"deny,out,ipv4,any,*,*,8.0.0.0/24,*,*","allow,out,ipv4,any,*,*,8.0.0.0/24,*,*","deny,out,ipv4,any,*,*,8.0.0.0/32,*,*","deny,out,ipv4,any,*,*,8.0.0.0/24,*,*"};
    for(size_t i=0;i<4;++i){
        nf_filter_rule r;assert(nf_parse_rule_line(rules[i],&r)==NF_RULE_OK);
        assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    }
    nf_ipfw_plan p={0};
    assert(nf_ipfw_plan_build(&set,&p)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&p,0,NULL)==0);
    assert(p.count==5);
    assert(p.rules[0].ops[3].value.action==NF_ACTION_DENY);
    assert(p.rules[1].ops[3].value.action==NF_ACTION_ALLOW);
    assert(p.rules[2].ops[2].value.cidr.prefix_length==32);
    nf_ipfw_plan_free(&p);nf_rule_set_free(&set);
}
static void compact_table_sidecar_is_canonical_and_compared(void) {
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_ipfw_plan a={0},b={0};
    assert(nf_ipfw_plan_build(&set,&a)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_build(&set,&b)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&a,0,NULL)==0);
    assert(nf_ipfw_plan_pin_dynamic(&b,0,NULL)==0);
    nf_cidr entries[3];
    assert(nf_parse_cidr("2606:4700::/32",&entries[0])==NF_RULE_OK);
    assert(nf_parse_cidr("8.8.8.0/24",&entries[1])==NF_RULE_OK);
    entries[2]=entries[1];
    assert(nf_ipfw_plan_set_table(&a,entries,3,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)==0);
    assert(a.table_count==2&&a.table_entries[0].family==NF_RULE_AF_IPV4);
    nf_cidr *owned=calloc(a.table_count,sizeof(*owned));assert(owned);
    memcpy(owned,a.table_entries,a.table_count*sizeof(*owned));
    assert(nf_ipfw_plan_take_table_canonical(&b,&owned,a.table_count,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)==0);
    assert(!owned&&nf_ipfw_plan_equal(&a,&b));
    nf_cidr reversed[2]={a.table_entries[1],a.table_entries[0]};
    assert(nf_ipfw_plan_set_table_canonical(&b,reversed,2,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)!=0);
    b.table_action=NF_ACTION_ALLOW;assert(!nf_ipfw_plan_equal(&a,&b));
    nf_ipfw_plan_free(&a);nf_ipfw_plan_free(&b);nf_rule_set_free(&set);
}
static void compact_table_can_exceed_rule_ceiling(void) {
    const size_t n=NF_RULE_MAX_ENTRIES+257u;
    nf_cidr *entries=calloc(n,sizeof(*entries));assert(entries);
    for(size_t i=0;i<n;++i){
        entries[i].family=NF_RULE_AF_IPV4;entries[i].prefix_length=32;
        entries[i].address[0]=11;
        entries[i].address[1]=(uint8_t)(i>>16);
        entries[i].address[2]=(uint8_t)(i>>8);
        entries[i].address[3]=(uint8_t)i;
    }
    nf_rule_set set;nf_rule_set_init(&set,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_ipfw_plan p={0};assert(nf_ipfw_plan_build(&set,&p)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&p,0,NULL)==0);
    assert(nf_ipfw_plan_set_table(&p,entries,n,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)==0);
    assert(p.table_count==n&&p.count==2);
    nf_ipfw_plan_free(&p);nf_rule_set_free(&set);free(entries);
}
int main(void) {
    compact_table_can_exceed_rule_ceiling();
    compact_table_sidecar_is_canonical_and_compared();
    startup_dedup_preserves_first_occurrence();
    startup_dedup_distinguishes_action_and_prefix();
    preserves_order_and_appends_defaults();
    maximum_policy_stays_below_reserved_default_rule();
    puts("ipfw semantic plan tests: PASS");
    return 0;
}
