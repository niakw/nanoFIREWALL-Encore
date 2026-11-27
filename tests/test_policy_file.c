#include "../src/policy_file.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void rules_mode_requires_explicit_defaults(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *bad="[firewall]\nmode=rules\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS);
    nf_firewall_policy_free(&p);

    nf_firewall_policy_init(&p);
    const char *good=
        "[firewall]\n"
        "mode=rules\n"
        "default_in=deny\n"
        "default_out=allow\n"
        "reconcile_ms=250\n"
        "[rules]\n"
        "rule=deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*\n"
        "rule=deny,out,ipv6,any,*,*,2001:db8::/32,*,*\n";
    assert(nf_firewall_policy_parse(good,strlen(good),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_RULES);
    assert(p.filters.default_in==NF_ACTION_DENY);
    assert(p.filters.default_out==NF_ACTION_ALLOW);
    assert(p.filters.rule_count==2);
    nf_firewall_policy_free(&p);
}

static void strict_remains_profile_and_requires_lan(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *bad="[firewall]\nmode=strict\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_STRICT_WITHOUT_LAN);
    nf_firewall_policy_free(&p);

    nf_firewall_policy_init(&p);
    const char *good="[firewall]\nmode=strict\ntrusted_interface=eth0\n";
    assert(nf_firewall_policy_parse(good,strlen(good),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_STRICT);
    assert(p.runtime.trusted_interface_count==1);
    nf_firewall_policy_free(&p);
}

static void repeated_rules_are_allowed_but_scalar_duplicates_are_not(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *rules=
        "[firewall]\nmode=rules\ndefault_in=deny\ndefault_out=allow\n"
        "[rules]\n"
        "rule=deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*\n"
        "rule=deny,out,ipv4,udp,*,*,203.0.113.0/24,53,*\n";
    assert(nf_firewall_policy_parse(rules,strlen(rules),&p)==NF_POLICY_FILE_OK);
    assert(p.filters.rule_count==2);
    nf_firewall_policy_free(&p);

    nf_firewall_policy_init(&p);
    const char *dup=
        "[firewall]\nmode=rules\ndefault_in=deny\ndefault_in=allow\n"
        "default_out=allow\n";
    assert(nf_firewall_policy_parse(dup,strlen(dup),&p)==
           NF_POLICY_FILE_DUPLICATE_KEY);
    nf_firewall_policy_free(&p);
}

static void malformed_rule_fails_entire_policy(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *bad=
        "[firewall]\nmode=rules\ndefault_in=deny\ndefault_out=allow\n"
        "[rules]\n"
        "rule=deny,out,ipv4,tcp,*,*,203.0.113.42/24,443,*\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_BAD_RULE);
    nf_firewall_policy_free(&p);
}

int main(void) {
    rules_mode_requires_explicit_defaults();
    strict_remains_profile_and_requires_lan();
    repeated_rules_are_allowed_but_scalar_duplicates_are_not();
    malformed_rule_fails_entire_policy();
    puts("policy file tests: PASS");
    return 0;
}
