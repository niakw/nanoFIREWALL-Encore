#include "../src/rule_engine.h"
#include <assert.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static void set4(uint8_t dst[16], const char *s) {
    assert(inet_pton(AF_INET, s, dst)==1);
}

static void first_match_wins_then_default(void) {
    nf_rule_set set;
    nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_ALLOW);

    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    assert(nf_parse_rule_line(
        "allow,out,ipv4,tcp,*,*,203.0.113.25/32,443,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);

    nf_flow f={0};
    f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;f.protocol=NF_PROTO_TCP;
    f.destination_port=443;set4(f.destination,"203.0.113.25");
    size_t match=SIZE_MAX;
    assert(nf_rule_evaluate(&set,&f,&match)==NF_ACTION_DENY);
    assert(match==0);

    set4(f.destination,"198.51.100.10");
    assert(nf_rule_evaluate(&set,&f,&match)==NF_ACTION_ALLOW);
    assert(match==SIZE_MAX);

    f.direction=NF_DIR_IN;
    assert(nf_rule_evaluate(&set,&f,&match)==NF_ACTION_DENY);
    nf_rule_set_free(&set);
}

static void protocol_ports_and_ranges(void) {
    nf_rule_set set;
    nf_rule_set_init(&set,NF_ACTION_DENY,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,udp,*,*,198.51.100.0/24,53-54,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);

    nf_flow f={0};
    f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;f.protocol=NF_PROTO_UDP;
    f.destination_port=53;set4(f.destination,"198.51.100.2");
    assert(nf_rule_evaluate(&set,&f,NULL)==NF_ACTION_DENY);
    f.destination_port=443;
    assert(nf_rule_evaluate(&set,&f,NULL)==NF_ACTION_ALLOW);
    f.protocol=NF_PROTO_TCP;f.destination_port=53;
    assert(nf_rule_evaluate(&set,&f,NULL)==NF_ACTION_ALLOW);
    nf_rule_set_free(&set);
}

static void cidr_parser_rejects_noncanonical_networks(void) {
    nf_cidr c;
    assert(nf_parse_cidr("192.168.1.0/24",&c)==NF_RULE_OK);
    assert(nf_parse_cidr("192.168.1.42/24",&c)==NF_RULE_BAD_CIDR);
    assert(nf_parse_cidr("2001:db8::/32",&c)==NF_RULE_OK);
    assert(nf_parse_cidr("2001:db8::1/32",&c)==NF_RULE_BAD_CIDR);
}

static void parser_rejects_family_mismatch_and_bad_ports(void) {
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,2001:db8::/32,443,*",&r)==NF_RULE_BAD_FAMILY);
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,70000,*",&r)==NF_RULE_BAD_PORT);
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,100-50,*",&r)==NF_RULE_BAD_PORT);
}

static void interface_match_is_explicit(void) {
    nf_rule_set set;
    nf_rule_set_init(&set,NF_ACTION_ALLOW,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,*,*,*,203.0.113.0/24,*,7",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);

    nf_flow f={0};f.direction=NF_DIR_OUT;f.family=NF_RULE_AF_IPV4;
    f.protocol=NF_PROTO_TCP;f.interface_id=7;set4(f.destination,"203.0.113.2");
    assert(nf_rule_evaluate(&set,&f,NULL)==NF_ACTION_DENY);
    f.interface_id=8;
    assert(nf_rule_evaluate(&set,&f,NULL)==NF_ACTION_ALLOW);
    nf_rule_set_free(&set);
}

int main(void) {
    first_match_wins_then_default();
    protocol_ports_and_ranges();
    cidr_parser_rejects_noncanonical_networks();
    parser_rejects_family_mismatch_and_bad_ports();
    interface_match_is_explicit();
    puts("rule engine tests: PASS");
    return 0;
}
