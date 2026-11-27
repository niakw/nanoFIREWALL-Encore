#include "../src/ipfw_plan.h"
#include <assert.h>
#include <stdio.h>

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

int main(void) {
    preserves_order_and_appends_defaults();
    maximum_policy_stays_below_reserved_default_rule();
    puts("ipfw semantic plan tests: PASS");
    return 0;
}
