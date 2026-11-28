#include "../src/filter_caps.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static nf_rule_set one_rule(const char *line, nf_action in, nf_action out) {
    nf_rule_set set; nf_rule_set_init(&set,in,out);
    nf_filter_rule r;
    assert(nf_parse_rule_line(line,&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&set,&r)==NF_RULE_OK);
    return set;
}
static nf_filter_backend_caps full(void) {
    return (nf_filter_backend_caps){
        NF_FILTER_CAP_INBOUND|NF_FILTER_CAP_OUTBOUND|
        NF_FILTER_CAP_IPV4|NF_FILTER_CAP_IPV6|
        NF_FILTER_CAP_PROTOCOL|NF_FILTER_CAP_PORTS|
        NF_FILTER_CAP_PREFIX|NF_FILTER_CAP_INTERFACE|
        NF_FILTER_CAP_ORDERED_RULES|
        NF_FILTER_CAP_DEFAULT_ALLOW|NF_FILTER_CAP_DEFAULT_DENY
    };
}
int main(void) {
    nf_filter_backend_caps caps=full();
    nf_rule_set set=one_rule(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*",
        NF_ACTION_DENY,NF_ACTION_ALLOW);
    assert(nf_filter_policy_supported(&set,&caps)==NF_FILTER_COMPILE_OK);

    nf_filter_backend_caps no_ports=caps;
    no_ports.capabilities&=~NF_FILTER_CAP_PORTS;
    assert(nf_filter_policy_supported(&set,&no_ports)==
           NF_FILTER_COMPILE_PORT_UNSUPPORTED);

    nf_filter_backend_caps no_prefix=caps;
    no_prefix.capabilities&=~NF_FILTER_CAP_PREFIX;
    assert(nf_filter_policy_supported(&set,&no_prefix)==
           NF_FILTER_COMPILE_PREFIX_UNSUPPORTED);

    nf_filter_backend_caps route_only={
        NF_FILTER_CAP_OUTBOUND|NF_FILTER_CAP_IPV4|NF_FILTER_CAP_IPV6|
        NF_FILTER_CAP_DEFAULT_DENY
    };
    assert(nf_filter_policy_supported(&set,&route_only)!=NF_FILTER_COMPILE_OK);

    nf_rule_set_free(&set);

    set=one_rule("deny,out,ipv6,any,*,*,2001:db8::1/128,*,*",
                 NF_ACTION_DENY,NF_ACTION_ALLOW);
    nf_filter_backend_caps no6=caps;
    no6.capabilities&=~NF_FILTER_CAP_IPV6;
    assert(nf_filter_policy_supported(&set,&no6)==
           NF_FILTER_COMPILE_FAMILY_UNSUPPORTED);
    nf_rule_set_free(&set);

    nf_rule_set empty;
    nf_rule_set_init(&empty,NF_ACTION_DENY,NF_ACTION_DENY);
    nf_filter_backend_caps deny_only={NF_FILTER_CAP_DEFAULT_DENY};
    assert(nf_filter_policy_supported(&empty,&deny_only)==NF_FILTER_COMPILE_OK);
    empty.default_out=NF_ACTION_ALLOW;
    assert(nf_filter_policy_supported(&empty,&deny_only)==
           NF_FILTER_COMPILE_DEFAULT_UNSUPPORTED);
    nf_rule_set_free(&empty);

    nf_cidr table[2];
    assert(nf_parse_cidr("203.0.113.0/24",&table[0])==NF_RULE_OK);
    assert(nf_parse_cidr("2001:db8::/32",&table[1])==NF_RULE_OK);
    assert(nf_filter_table_supported(table,2,&caps)==NF_FILTER_COMPILE_OK);
    nf_filter_backend_caps missing=caps;
    missing.capabilities&=~NF_FILTER_CAP_INBOUND;
    assert(nf_filter_table_supported(table,2,&missing)==NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED);
    missing=caps;missing.capabilities&=~NF_FILTER_CAP_OUTBOUND;
    assert(nf_filter_table_supported(table,2,&missing)==NF_FILTER_COMPILE_DIRECTION_UNSUPPORTED);
    assert(nf_filter_table_supported(table,2,&no6)==NF_FILTER_COMPILE_FAMILY_UNSUPPORTED);

    puts("filter capability tests: PASS");
    return 0;
}
