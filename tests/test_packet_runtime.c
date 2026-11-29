#include "../src/packet_runtime.h"
#include "../src/domain_ip_database.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

typedef struct {
    nf_route routes[2];
    nf_route_network_detail details[2];
    int collect_fail;
    int companion;
    int companion_calls;
    uint32_t enabled_mask;
    size_t active_count;
    size_t staging_count;
    int add_calls;
    int swaps;
    int verify_calls;
} fake;

static void fixture(fake *f) {
    memset(f,0,sizeof(*f));
    f->enabled_mask=0xffffffffu;
    f->routes[0]=(nf_route){NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1};
    f->routes[1]=(nf_route){NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0};
    f->details[0].valid=1;f->details[0].prefix_length=24;
    uint8_t net[4]={192,168,1,0};memcpy(f->details[0].network,net,4);
}
static int collect(void *opaque,nf_packet_snapshot *s) {
    fake *f=opaque;if(f->collect_fail)return -1;
    s->routes=f->routes;s->details=f->details;s->route_count=2;return 0;
}
static int companion(void *opaque){fake *f=opaque;++f->companion_calls;return f->companion;}
static int snap(void *opaque,nf_ipfw_tx_snapshot *s){
    fake*f=opaque;s->enabled_mask=f->enabled_mask;
    s->active_rule_count=f->active_count;s->staging_rule_count=f->staging_count;return 0;
}
static int state(void *opaque,uint32_t dis,uint32_t en){
    fake*f=opaque;f->enabled_mask&=~dis;f->enabled_mask|=en;return 0;
}
static int add(void *opaque,uint8_t set,const nf_ipfw_plan *plan){
    fake*f=opaque;assert(set==NF_IPFW_STAGING_SET);
    ++f->add_calls;f->staging_count=plan->count;return 0;
}
static int swap(void *opaque,uint8_t a,uint8_t b){
    fake*f=opaque;assert(a==NF_IPFW_STAGING_SET&&b==NF_IPFW_ACTIVE_SET);
    size_t n=f->active_count;f->active_count=f->staging_count;f->staging_count=n;
    ++f->swaps;return 0;
}
static int del(void *opaque,uint8_t set){
    fake *f=opaque;
    if(set==NF_IPFW_ACTIVE_SET)
        f->active_count=0;
    else
        f->staging_count=0;
    return 0;
}
static int verify(void *opaque,uint8_t set,const nf_ipfw_plan *plan){
    fake*f=opaque;++f->verify_calls;
    return (set==NF_IPFW_ACTIVE_SET?f->active_count:f->staging_count)==plan->count;
}
static nf_ipfw_tx_backend tx(fake*f){
    return(nf_ipfw_tx_backend){snap,state,add,swap,del,verify,f};
}
static nf_filter_backend_caps caps(void){
    return(nf_filter_backend_caps){
      NF_FILTER_CAP_INBOUND|NF_FILTER_CAP_OUTBOUND|
      NF_FILTER_CAP_IPV4|NF_FILTER_CAP_IPV6|
      NF_FILTER_CAP_PROTOCOL|NF_FILTER_CAP_PORTS|
      NF_FILTER_CAP_PREFIX|NF_FILTER_CAP_ORDERED_RULES|
      NF_FILTER_CAP_DEFAULT_ALLOW|NF_FILTER_CAP_DEFAULT_DENY|
      NF_FILTER_CAP_DYNAMIC_DNS_SET|NF_FILTER_CAP_DNS_OBSERVATION};
}
static nf_firewall_policy parse(const char*s){
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(s,strlen(s),&p)==NF_POLICY_FILE_OK);return p;
}
static nf_packet_runtime runtime(fake*f,nf_firewall_policy*p,int qualified){
    nf_packet_runtime r;nf_ipfw_tx_backend b=tx(f);
    nf_packet_runtime_ops o={collect,companion,f};
    assert(nf_packet_runtime_init(&r,p,caps(),qualified,&b,&o)==0);return r;
}
static int resolve(void*ctx,const char*name,nf_dns_resolution*out){
    (void)ctx;assert(strcmp(name,"www.example.com")==0);
    memset(out,0,sizeof(*out));out->count=1;out->ttl_seconds=60;
    out->families[0]=NF_RULE_AF_IPV4;
    out->addresses[0][0]=203;out->addresses[0][1]=0;
    out->addresses[0][2]=113;out->addresses[0][3]=9;return 0;
}

static void unqualified_never_touches_backend(void){
    fake f;fixture(&f);
    nf_firewall_policy p=parse("[firewall]\nmode=no_internet\ntrusted_interface=eth0\n");
    nf_packet_runtime r=runtime(&f,&p,0);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_UNQUALIFIED);
    assert(f.add_calls==0&&f.swaps==0);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}
static void unchanged_policy_verifies_without_swap(void){
    fake f;fixture(&f);
    nf_firewall_policy p=parse("[firewall]\nmode=no_internet\ntrusted_interface=eth0\n");
    nf_packet_runtime r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_OK);
    assert(r.active_plan.count>=2);
    const nf_ipfw_plan_rule *def_in=&r.active_plan.rules[r.active_plan.count-2];
    const nf_ipfw_plan_rule *def_out=&r.active_plan.rules[r.active_plan.count-1];
    assert(def_in->is_default&&def_out->is_default);
    assert(def_in->op_count==2&&def_out->op_count==2);
    assert(def_in->ops[0].opcode==NF_IPFW_OP_DIRECTION&&def_in->ops[0].value.direction==NF_DIR_IN);
    assert(def_out->ops[0].opcode==NF_IPFW_OP_DIRECTION&&def_out->ops[0].value.direction==NF_DIR_OUT);
    assert(def_in->ops[1].opcode==NF_IPFW_OP_ACTION&&def_in->ops[1].value.action==NF_ACTION_DENY);
    assert(def_out->ops[1].opcode==NF_IPFW_OP_ACTION&&def_out->ops[1].value.action==NF_ACTION_DENY);
    int swaps=f.swaps,adds=f.add_calls;
    assert(nf_packet_runtime_tick(&r,100)==NF_PACKET_RUNTIME_OK);
    assert(f.swaps==swaps&&f.add_calls==adds&&f.verify_calls>0);
    assert(nf_packet_runtime_restore(&r)==NF_PACKET_RUNTIME_RESTORED);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}
static void dns_observation_prepares_default_deny_next_start(void){
    fake f;fixture(&f);f.companion=1;
    nf_firewall_policy p=parse(
      "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"
      "[allowlist]\ndomain=*.example.com\n");
    nf_packet_runtime r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_OK);
    int swaps=f.swaps;
    size_t initial_count=r.active_plan.count;
    assert(nf_packet_runtime_observe_dns(&r,"www.example.com",1000,resolve,NULL)==
           NF_DNS_OBSERVATION_OK);
    assert(nf_packet_runtime_tick(&r,1001)==NF_PACKET_RUNTIME_OK);
    assert(f.swaps==swaps&&f.add_calls==1&&r.tx_session.generation==1);
    assert(r.active_plan.count==initial_count&&r.dynamic_ips.count==1);
    /* A restart installs previously learned IPs; a running session does not. */
    nf_dynamic_ipset pending=r.dynamic_ips;nf_dynamic_ipset_init(&r.dynamic_ips);
    assert(nf_packet_runtime_restore(&r)==NF_PACKET_RUNTIME_RESTORED);
    nf_packet_runtime_fini(&r);r=runtime(&f,&p,1);r.dynamic_ips=pending;
    assert(nf_packet_runtime_start(&r,2000)==NF_PACKET_RUNTIME_OK);
    assert(r.active_plan.count==initial_count+2&&f.add_calls==2);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}

static void dns_observation_prepares_default_allow_next_start(void){
    fake f;fixture(&f);f.companion=1;
    nf_firewall_policy p=parse(
      "[firewall]\nmode=allow_internet_except\ncompanion_dns_profile=nanodns4096\n"
      "[denylist]\ndomain=*.example.com\n");
    nf_packet_runtime r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_OK);
    int swaps=f.swaps;
    size_t initial_count=r.active_plan.count;
    assert(nf_packet_runtime_observe_dns(&r,"www.example.com",1000,resolve,NULL)==
           NF_DNS_OBSERVATION_OK);
    assert(nf_packet_runtime_tick(&r,1001)==NF_PACKET_RUNTIME_OK);
    assert(f.swaps==swaps&&f.add_calls==1&&r.tx_session.generation==1);
    assert(r.active_plan.count==initial_count&&r.dynamic_ips.count==1);
    assert(r.active_plan.count>0);
    assert(nf_packet_runtime_tick(&r,62000)==NF_PACKET_RUNTIME_OK);
    assert(f.swaps==swaps&&f.add_calls==1&&r.tx_session.generation==1);
    assert(r.active_plan.count==initial_count);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}

static void mode3_requires_live_dns_companion(void){
    fake f;fixture(&f);
    nf_firewall_policy p=parse(
      "[firewall]\nmode=allow_internet_except\ncompanion_dns_profile=nanodns4096\n"
      "[denylist]\ndomain=*playstation*\n");
    nf_packet_runtime r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_REQUIREMENTS_FAILED);
    assert(f.add_calls==0);
    nf_packet_runtime_fini(&r);
    f.companion=1;
    r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_OK);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}
static void database_policy_installs_before_any_companion_probe(void) {
    fake f;fixture(&f);
    nf_firewall_policy p=parse("[firewall]\nmode=allow_internet_except\ncompanion_dns_profile=nanodns4096\n[denylist]\ndomain=example.com\ncidr=203.0.113.8/32\n");
    static const char db[]="# nanoFirewall domain-ip v1\ndns\texample.com\t8.8.8.8/32\n";
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0);
    p.domain_database_loaded=1;
    assert(p.base_rule_start==2&&p.base_cidr_count==1);
    nf_packet_runtime r=runtime(&f,&p,1);
    assert(nf_packet_runtime_start(&r,0)==NF_PACKET_RUNTIME_OK);
    assert(r.active_plan.table_count==1&&r.active_plan.count==4);
    assert(r.active_plan.table_entries[0].address[0]==8);
    assert(f.companion_calls==0 && f.add_calls>0);
    assert(nf_packet_runtime_tick(&r,100)==NF_PACKET_RUNTIME_OK);
    assert(f.companion_calls==0);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}
static void large_plan_batches_preserve_static_rules_and_ids(void) {
    nf_rule_set base;nf_rule_set_init(&base,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line("deny,out,ipv4,any,*,*,203.0.113.0/24,*,*",&r)==NF_RULE_OK);
    for(size_t i=0;i<1500;++i)assert(nf_rule_set_add(&base,&r)==NF_RULE_OK);
    nf_ipfw_plan old={0},desired={0},batch={0};
    assert(nf_ipfw_plan_build(&base,&old)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&old,1500,NULL)==0);
    for(unsigned i=0;i<100;++i){r.destination.prefix_length=32;r.destination.address[3]=(uint8_t)i;assert(nf_rule_set_add(&base,&r)==NF_RULE_OK);}
    assert(nf_ipfw_plan_build(&base,&desired)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&desired,1500,&old)==0);
    assert(nf_ipfw_plan_delta_batch(&old,&desired,NF_ACTION_DENY,&batch)==0);
    assert(batch.count==old.count+64);
    for(size_t i=0;i<1500;++i)assert(nf_ipfw_plan_rule_equal(&old.rules[i],&batch.rules[i]));
    assert(nf_ipfw_plan_rule_equal(&old.rules[1501],&batch.rules[batch.count-1]));
    nf_ipfw_plan next={0};
    assert(nf_ipfw_plan_delta_batch(&batch,&desired,NF_ACTION_DENY,&next)==0);
    assert(nf_ipfw_plan_equal(&next,&desired));
    base.rules[0].action=NF_ACTION_ALLOW;
    nf_ipfw_plan changed={0};assert(nf_ipfw_plan_build(&base,&changed)==NF_IPFW_PLAN_OK);
    assert(nf_ipfw_plan_pin_dynamic(&changed,1500,&next)!=0);
    nf_ipfw_plan_free(&changed);nf_ipfw_plan_free(&next);nf_ipfw_plan_free(&batch);nf_ipfw_plan_free(&desired);nf_ipfw_plan_free(&old);nf_rule_set_free(&base);
}
static void prepared_database_table_is_consumed_without_rebuilding_dynamic_ips(void) {
    fake f;fixture(&f);
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=official.example\ndomain=custom.example\n");
    static const char db[]="# nanoFirewall domain-ip v1\ndns\tofficial.example\t8.8.8.8/32\n";
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0);p.domain_database_loaded=1;
    nf_packet_runtime r=runtime(&f,&p,1);

    nf_rule_family family=NF_RULE_AF_IPV4;
    uint8_t observed[1][16]={{7,7,7,7}};
    assert(nf_dynamic_ipset_replace(&r.dynamic_ips,1,1000,60,&family,observed,1)==NF_DYNAMIC_IP_OK);

    nf_cidr *prepared=calloc(2,sizeof(*prepared));assert(prepared);
    assert(nf_parse_cidr("8.8.8.8/32",&prepared[0])==NF_RULE_OK);
    assert(nf_parse_cidr("9.9.9.9/32",&prepared[1])==NF_RULE_OK);
    assert(nf_packet_runtime_adopt_prepared_table(&r,&prepared,2,NF_ACTION_DENY)==0);
    assert(!prepared&&r.prepared_table_ready);
    assert(nf_packet_runtime_preflight(&r,&p,1500)==NF_PACKET_RUNTIME_OK);
    assert(r.prepared_table_ready&&r.prepared_table_count==2);
    assert(nf_packet_runtime_start(&r,1500)==NF_PACKET_RUNTIME_OK);
    assert(!r.prepared_table_ready&&r.active_plan.table_count==2);
    assert(r.active_plan.table_entries[0].address[0]==8);
    assert(r.active_plan.table_entries[1].address[0]==9);
    for(size_t i=0;i<r.active_plan.table_count;++i)
        assert(r.active_plan.table_entries[i].address[0]!=7);
    nf_packet_runtime_fini(&r);nf_firewall_policy_free(&p);
}
int main(void){
    prepared_database_table_is_consumed_without_rebuilding_dynamic_ips();
    large_plan_batches_preserve_static_rules_and_ids();
    database_policy_installs_before_any_companion_probe();
    unqualified_never_touches_backend();
    unchanged_policy_verifies_without_swap();
    dns_observation_prepares_default_deny_next_start();
    dns_observation_prepares_default_allow_next_start();
    mode3_requires_live_dns_companion();
    puts("packet runtime tests: PASS");return 0;
}
