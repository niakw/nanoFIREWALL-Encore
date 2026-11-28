#include "../src/policy_materialize.h"
#include "../src/domain_ip_database.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static nf_firewall_policy parse(const char *text) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_OK);
    return p;
}

static void trusted_lan_precedes_default_deny(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=no_internet\ntrusted_interface=eth0\n");
    nf_route routes[]={
        {NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1},
        {NF_AF_IPV4,NF_ROUTE_DEFAULT,7,0,1,0}
    };
    nf_route_network_detail details[2]={0};
    details[0].valid=1;details[0].prefix_length=24;
    uint8_t net[4]={192,168,1,0};memcpy(details[0].network,net,4);

    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,routes,details,2,NULL,0,&out)==
           NF_MATERIALIZE_OK);
    assert(out.default_out==NF_ACTION_DENY);
    assert(out.rule_count==2);
    assert(out.rules[0].action==NF_ACTION_ALLOW);
    assert(out.rules[0].direction==NF_DIR_OUT);
    assert(out.rules[1].direction==NF_DIR_IN);

    nf_flow f={0};
    f.family=NF_RULE_AF_IPV4;f.protocol=NF_PROTO_TCP;
    f.direction=NF_DIR_OUT;uint8_t lan[4]={192,168,1,50};
    memcpy(f.destination,lan,4);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_ALLOW);
    uint8_t wan[4]={8,8,8,8};memcpy(f.destination,wan,4);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);

    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}

static void dynamic_domain_ips_are_allowed_only_while_live(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"
        "[allowlist]\ndomain=example.com\n");
    nf_route routes[]={{NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1}};
    nf_route_network_detail detail={.prefix_length=24,.valid=1};
    uint8_t net[4]={10,0,0,0};memcpy(detail.network,net,4);

    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    nf_rule_family family=NF_RULE_AF_IPV4;
    uint8_t addresses[1][16]={{203,0,113,5}};
    assert(nf_dynamic_ipset_replace(&set,0,1000,60,&family,addresses,1)==
           NF_DYNAMIC_IP_OK);

    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,routes,&detail,1,&set,2000,&out)==
           NF_MATERIALIZE_OK);
    nf_flow f={0};f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;
    f.protocol=NF_PROTO_TCP;memcpy(f.destination,addresses[0],4);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_ALLOW);
    nf_rule_set_free(&out);

    assert(nf_materialize_policy(&p,routes,&detail,1,&set,62000,&out)==
           NF_MATERIALIZE_OK);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
    nf_rule_set_free(&out);
    nf_dynamic_ipset_free(&set);nf_firewall_policy_free(&p);
}


static void dynamic_domain_ips_are_denied_only_while_live(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=blocked.example\n");
    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    nf_rule_family family=NF_RULE_AF_IPV4;
    uint8_t addresses[1][16]={{203,0,113,9}};
    assert(nf_dynamic_ipset_replace(&set,0,1000,60,&family,addresses,1)==
           NF_DYNAMIC_IP_OK);

    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,NULL,NULL,0,&set,2000,&out)==
           NF_MATERIALIZE_OK);
    nf_flow f={0};f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;
    f.protocol=NF_PROTO_TCP;memcpy(f.destination,addresses[0],4);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
    f.direction=NF_DIR_IN;
    memcpy(f.source,addresses[0],4);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
    f.direction=NF_DIR_OUT;
    nf_rule_set_free(&out);

    assert(nf_materialize_policy(&p,NULL,NULL,0,&set,62000,&out)==
           NF_MATERIALIZE_OK);
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_ALLOW);
    nf_rule_set_free(&out);
    nf_dynamic_ipset_free(&set);nf_firewall_policy_free(&p);
}

static void domain_allowlist_has_no_implicit_public_dns_exception(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=block_internet_except\n"
        "companion_dns_profile=nanodns\ntrusted_interface=eth0\n"
        "[allowlist]\ndomain=example.com\n");
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1};
    nf_route_network_detail detail={.prefix_length=24,.valid=1};
    uint8_t net[4]={192,168,1,0};memcpy(detail.network,net,4);

    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,&route,&detail,1,NULL,0,&out)==
           NF_MATERIALIZE_OK);

    nf_flow f={0};
    f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;
    uint8_t control_d[4]={76,76,2,0};
    memcpy(f.destination,control_d,4);
    f.protocol=NF_PROTO_UDP;f.destination_port=53;
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);

    f.protocol=NF_PROTO_TCP;f.destination_port=443;
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);

    uint8_t arbitrary[4]={8,8,8,8};
    memcpy(f.destination,arbitrary,4);
    f.protocol=NF_PROTO_UDP;f.destination_port=53;
    assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);

    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}

static void advanced_rules_are_not_rewritten_by_implicit_lan(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=rules\ndefault_in=deny\ndefault_out=allow\n"
        "[rules]\nrule=deny,out,ipv4,any,*,*,192.168.0.0/16,*,*\n");
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1};
    nf_route_network_detail detail={.prefix_length=24,.valid=1};
    uint8_t net[4]={192,168,1,0};memcpy(detail.network,net,4);
    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,&route,&detail,1,NULL,0,&out)==
           NF_MATERIALIZE_OK);
    assert(out.rule_count==1);
    assert(out.rules[0].action==NF_ACTION_DENY);
    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}

static void unproven_local_prefix_fails_closed(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=no_internet\ntrusted_interface=eth0\n");
    nf_route route={NF_AF_IPV4,NF_ROUTE_CONNECTED,7,1,0,1};
    nf_route_network_detail detail={0};
    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,&route,&detail,1,NULL,0,&out)==
           NF_MATERIALIZE_UNPROVEN_LOCAL_ROUTE);
    nf_firewall_policy_free(&p);
}

static void custom_shared_addresses_keep_first_live_occurrence(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=one.example\ndomain=two.example\ndomain=three.example\n");
    nf_dynamic_ip items[]={
        {.domain_index=0,.family=NF_RULE_AF_IPV4,.address={8,8,8,8},.expires_at_ms=1000},
        {.domain_index=1,.family=NF_RULE_AF_IPV4,.address={9,9,9,9},.expires_at_ms=2000},
        {.domain_index=2,.family=NF_RULE_AF_IPV4,.address={8,8,8,8},.expires_at_ms=2000},
        {.domain_index=0,.family=NF_RULE_AF_IPV4,.address={9,9,9,9},.expires_at_ms=2000},
        {.domain_index=1,.family=NF_RULE_AF_IPV6,.address={0x20,1,0x48,0x60},.expires_at_ms=2000},
        {.domain_index=2,.family=NF_RULE_AF_IPV6,.address={0x20,1,0x48,0x60},.expires_at_ms=2000}
    };
    nf_dynamic_ipset ips={.items=items,.count=sizeof(items)/sizeof(*items),.capacity=sizeof(items)/sizeof(*items)};
    nf_rule_set out={0};size_t prefix=99;
    assert(nf_materialize_policy_split(&p,NULL,NULL,0,&ips,1500,&out,&prefix)==NF_MATERIALIZE_OK);
    assert(prefix==0&&out.rule_count==6);
    assert(out.rules[0].destination.address[0]==9&&out.rules[1].source.address[0]==9);
    assert(out.rules[2].destination.address[0]==8&&out.rules[3].source.address[0]==8);
    assert(out.rules[4].family==NF_RULE_AF_IPV6);
    assert(out.rules[4].destination.prefix_length==128&&out.rules[5].source.prefix_length==128);
    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}
static void database_table_materialization_keeps_ips_out_of_fixed_rules(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=official.example\ndomain=custom.example\n");
    static const char db[]=
        "# nanoFirewall domain-ip v1\n"
        "dns\tofficial.example\t8.8.8.8/32\n";
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0);
    p.domain_database_loaded=1;
    assert(p.base_rule_start==0&&p.base_cidr_count==1&&p.filters.rule_count==0);

    nf_dynamic_ipset ips;nf_dynamic_ipset_init(&ips);
    nf_rule_family family=NF_RULE_AF_IPV4;
    uint8_t address[1][16]={{9,9,9,9}};
    assert(nf_dynamic_ipset_replace(&ips,1,1000,60,&family,address,1)==NF_DYNAMIC_IP_OK);

    nf_rule_set fixed={0};nf_cidr *entries=NULL;size_t count=0;nf_action action=0;
    assert(nf_materialize_policy_table(&p,NULL,NULL,0,&ips,2000,&fixed,&entries,&count,&action)==NF_MATERIALIZE_OK);
    assert(fixed.rule_count==0&&count==2&&action==NF_ACTION_DENY);
    assert(entries[0].address[0]==8&&entries[1].address[0]==9);
    assert(memcmp(&entries[0],&entries[1],sizeof(nf_cidr))<0);
    free(entries);nf_rule_set_free(&fixed);nf_dynamic_ipset_free(&ips);nf_firewall_policy_free(&p);
}
static void database_legacy_materialization_rehydrates_compact_base_only_on_demand(void) {
    nf_firewall_policy p=parse(
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=official.example\n");
    static const char db[]=
        "# nanoFirewall domain-ip v1\n"
        "dns\tofficial.example\t8.8.8.8/32\n";
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0);
    p.domain_database_loaded=1;
    assert(p.filters.rule_count==0&&p.base_cidr_count==1);
    nf_rule_set out={0};size_t static_count=99;
    assert(nf_materialize_policy_split(&p,NULL,NULL,0,NULL,0,&out,&static_count)==NF_MATERIALIZE_OK);
    assert(static_count==0&&out.rule_count==2);
    assert(out.rules[0].action==NF_ACTION_DENY&&out.rules[0].destination.address[0]==8);
    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}
static void ip_deny_all_protocols_all_ports_both_directions(void) {
    nf_firewall_policy p=parse("[firewall]\nmode=allow_internet_except\n[denylist]\ncidr=203.0.113.8/32\ncidr=2001:db8::8/128\n");
    nf_rule_set out={0};
    assert(nf_materialize_policy(&p,NULL,NULL,0,NULL,0,&out)==NF_MATERIALIZE_OK);
    assert(out.rule_count==4);
    nf_cidr remote[2];
    assert(nf_parse_cidr("203.0.113.8/32",&remote[0])==NF_RULE_OK);
    assert(nf_parse_cidr("2001:db8::8/128",&remote[1])==NF_RULE_OK);
    for(size_t family=0;family<2;++family)for(unsigned dir=NF_DIR_IN;dir<=NF_DIR_OUT;++dir){
        nf_flow f={.family=remote[family].family,.direction=(nf_direction)dir};
        uint8_t *peer=dir==NF_DIR_IN?f.source:f.destination;
        memcpy(peer,remote[family].address,16);
        for(unsigned protocol=0;protocol<=255;++protocol){
            f.protocol=(nf_protocol)protocol;
            assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
        }
        for(unsigned port=0;port<=65535u;++port){
            f.source_port=(uint16_t)port;f.destination_port=(uint16_t)(65535u-port);
            f.protocol=NF_PROTO_TCP;assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
            f.protocol=NF_PROTO_UDP;assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_DENY);
        }
        peer[family?15:3]^=1u;
        assert(nf_rule_evaluate(&out,&f,NULL)==NF_ACTION_ALLOW);
    }
    nf_rule_set_free(&out);nf_firewall_policy_free(&p);
}
int main(void) {
    ip_deny_all_protocols_all_ports_both_directions();
    database_legacy_materialization_rehydrates_compact_base_only_on_demand();
    database_table_materialization_keeps_ips_out_of_fixed_rules();
    custom_shared_addresses_keep_first_live_occurrence();
    trusted_lan_precedes_default_deny();
    dynamic_domain_ips_are_allowed_only_while_live();
    dynamic_domain_ips_are_denied_only_while_live();
    domain_allowlist_has_no_implicit_public_dns_exception();
    advanced_rules_are_not_rewritten_by_implicit_lan();
    unproven_local_prefix_fails_closed();
    puts("policy materializer tests: PASS");
    return 0;
}
