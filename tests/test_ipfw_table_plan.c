#include "../src/ipfw_table_plan.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static nf_ipfw_plan_rule ip(uint16_t n,nf_action a,nf_rule_family family,const char *cidr){
    nf_ipfw_plan_rule r={0};r.rule_number=n;r.op_count=4;
    r.ops[0].opcode=NF_IPFW_OP_DIRECTION;r.ops[0].value.direction=NF_DIR_OUT;
    r.ops[1].opcode=NF_IPFW_OP_FAMILY;r.ops[1].value.family=family;
    r.ops[2].opcode=NF_IPFW_OP_DESTINATION;
    assert(nf_parse_cidr(cidr,&r.ops[2].value.cidr)==NF_RULE_OK);
    r.ops[3].opcode=NF_IPFW_OP_ACTION;r.ops[3].value.action=a;return r;
}
static nf_ipfw_plan_rule def(uint16_t n,nf_direction d,nf_action a){
    nf_ipfw_plan_rule r={0};r.rule_number=n;r.is_default=1;r.op_count=2;
    r.ops[0].opcode=NF_IPFW_OP_DIRECTION;r.ops[0].value.direction=d;
    r.ops[1].opcode=NF_IPFW_OP_ACTION;r.ops[1].value.action=a;return r;
}
int main(void){
    nf_ipfw_table_plan out={0};
    const size_t direct_n=NF_RULE_MAX_ENTRIES+257u;
    nf_cidr *direct_entries=calloc(direct_n,sizeof(*direct_entries));assert(direct_entries);
    for(size_t j=0;j<direct_n;++j){
        direct_entries[j].family=NF_RULE_AF_IPV4;direct_entries[j].prefix_length=32;
        direct_entries[j].address[0]=11;
        direct_entries[j].address[1]=(uint8_t)(j>>16);
        direct_entries[j].address[2]=(uint8_t)(j>>8);
        direct_entries[j].address[3]=(uint8_t)j;
    }
    nf_rule_set direct_fixed;nf_rule_set_init(&direct_fixed,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_ipfw_plan direct={0};
    assert(nf_ipfw_plan_build(&direct_fixed,&direct)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&direct,0,NULL)==0);
    assert(nf_ipfw_plan_set_table(&direct,direct_entries,direct_n,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)==0);
    assert(nf_ipfw_table_plan_build(&direct,NF_ACTION_DENY,&out)==0);
    assert(out.count==direct_n&&out.fixed.count==2);
    nf_ipfw_table_plan_free(&out);nf_ipfw_plan_free(&direct);
    nf_rule_set_free(&direct_fixed);free(direct_entries);

    nf_ipfw_plan compact={0};
    nf_rule_set fixed_rules;nf_rule_set_init(&fixed_rules,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_filter_rule local;
    assert(nf_parse_rule_line("allow,out,ipv4,any,*,*,192.168.0.0/16,*,*",&local)==NF_RULE_OK);
    assert(nf_rule_set_add(&fixed_rules,&local)==NF_RULE_OK);
    assert(nf_ipfw_plan_build(&fixed_rules,&compact)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&compact,1,NULL)==0);
    nf_cidr compact_entries[3];
    assert(nf_parse_cidr("2606:4700::/32",&compact_entries[0])==NF_RULE_OK);
    assert(nf_parse_cidr("8.8.8.0/24",&compact_entries[1])==NF_RULE_OK);
    compact_entries[2]=compact_entries[1];
    assert(nf_ipfw_plan_set_table(&compact,compact_entries,3,NF_IPFW_DYNAMIC_BASE,NF_ACTION_DENY)==0);
    assert(nf_ipfw_table_plan_build(&compact,NF_ACTION_DENY,&out)==0);
    assert(out.count==2&&out.fixed.count==3&&out.lookup_number==NF_IPFW_DYNAMIC_BASE);
    assert(out.fixed.rules[0].rule_number==NF_IPFW_RULE_BASE);
    assert(out.fixed.rules[1].rule_number==NF_IPFW_RULE_MAX-1u);
    nf_ipfw_table_plan_free(&out);nf_ipfw_plan_free(&compact);nf_rule_set_free(&fixed_rules);

    nf_ipfw_plan_rule rules[]={
        ip(10000,NF_ACTION_ALLOW,NF_RULE_AF_IPV4,"192.168.0.0/16"),
        ip(51000,NF_ACTION_DENY,NF_RULE_AF_IPV4,"8.8.8.0/24"),
        ip(51001,NF_ACTION_DENY,NF_RULE_AF_IPV6,"2606:4700::/32"),
        ip(51002,NF_ACTION_DENY,NF_RULE_AF_IPV4,"8.8.8.0/24"),
        def(64999,NF_DIR_IN,NF_ACTION_ALLOW),def(65000,NF_DIR_OUT,NF_ACTION_ALLOW)
    };
    nf_ipfw_plan src={.rules=rules,.count=6,.capacity=6};
    assert(nf_ipfw_table_plan_build(&src,NF_ACTION_DENY,&out)==0);
    assert(out.count==2&&out.fixed.count==3&&out.lookup_number==51000);
    assert(out.fixed.rules[0].rule_number==10000&&out.fixed.rules[1].rule_number==64999);
    assert(out.entries[0].family==NF_RULE_AF_IPV4&&out.entries[1].family==NF_RULE_AF_IPV6);
    rules[2].ops[3].value.action=NF_ACTION_ALLOW;
    assert(nf_ipfw_table_plan_build(&src,NF_ACTION_DENY,&out)!=0&&out.count==2);
    rules[2].ops[3].value.action=NF_ACTION_DENY;
    rules[2].ops[0].value.direction=NF_DIR_IN;
    assert(nf_ipfw_table_plan_build(&src,NF_ACTION_DENY,&out)!=0&&out.count==2);
    rules[2].ops[2].opcode=NF_IPFW_OP_SOURCE;
    assert(nf_ipfw_table_plan_build(&src,NF_ACTION_DENY,&out)==0&&out.count==2);
    nf_ipfw_table_plan_free(&out);
    const size_t n=4000;
    nf_ipfw_plan_rule *large=calloc(n+2,sizeof(*large));assert(large);
    for(size_t j=0;j<n;++j){
        large[j]=ip((uint16_t)(51000+j),NF_ACTION_DENY,NF_RULE_AF_IPV4,"8.0.0.0/32");
        large[j].ops[2].value.cidr.address[2]=(uint8_t)(j>>8);
        large[j].ops[2].value.cidr.address[3]=(uint8_t)j;
    }
    large[n]=def(64999,NF_DIR_IN,NF_ACTION_ALLOW);
    large[n+1]=def(65000,NF_DIR_OUT,NF_ACTION_ALLOW);
    src=(nf_ipfw_plan){.rules=large,.count=n+2,.capacity=n+2};
    assert(nf_ipfw_table_plan_build(&src,NF_ACTION_DENY,&out)==0);
    assert(out.count==n&&out.fixed.count==2&&out.lookup_number==51000);
    nf_ipfw_table_plan_free(&out);free(large);
    return 0;
}
