#include "../src/policy_file.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void no_internet_is_total_wan_deny_profile(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *cfg=
        "[firewall]\n"
        "mode=no_internet\n"
        "# trusted_interface=eth0\n";
    assert(nf_firewall_policy_parse(cfg,strlen(cfg),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_NO_INTERNET);
    assert(p.filters.default_in==NF_ACTION_DENY);
    assert(p.filters.default_out==NF_ACTION_DENY);
    assert(p.filters.rule_count==0);
    nf_firewall_policy_free(&p);
}

static void block_except_is_default_deny_plus_allowlist(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *cfg=
        "[firewall]\n"
        "mode=block_internet_except\n"
        "trusted_interface=eth0\n"
        "[allowlist]\n"
        "domain=Google.com\n"
        "domain=*.wikipedia.org\n"
        "cidr=1.1.1.1/32\n"
        "cidr=2606:4700:4700::1111/128\n";
    assert(nf_firewall_policy_parse(cfg,strlen(cfg),&p)==NF_POLICY_FILE_OK);
    assert(p.filters.default_out==NF_ACTION_DENY);
    assert(p.allowlist_count==4);
    assert(p.allow_domains.count==2);
    assert(strcmp(p.allow_domains.items[0],"google.com")==0);
    assert(strcmp(p.allow_domains.items[1],"*.wikipedia.org")==0);
    assert(p.denylist_count==0);
    assert(p.filters.rule_count==4);
    assert(p.filters.rules[0].action==NF_ACTION_ALLOW);
    nf_firewall_policy_free(&p);
}

static void allow_except_is_default_allow_plus_denylist_and_dns_profile(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *cfg=
        "[firewall]\n"
        "mode=allow_internet_except\n"
        "companion_dns_profile=nanodns4096\n"
        "[denylist]\n"
        "domain=*playstation*\n"
        "domain=*.sony.com\n"
        "cidr=203.0.113.0/24\n"
        "cidr=2001:db8::/32\n";
    assert(nf_firewall_policy_parse(cfg,strlen(cfg),&p)==NF_POLICY_FILE_OK);
    assert(p.filters.default_out==NF_ACTION_ALLOW);
    assert(p.denylist_count==4);
    assert(p.deny_domains.count==2);
    assert(strcmp(p.deny_domains.items[0],"*playstation*")==0);
    assert(strcmp(p.companion_dns_profile,"nanodns4096")==0);
    assert(p.filters.rules[0].action==NF_ACTION_DENY);
    nf_firewall_policy_free(&p);
}

static void lists_cannot_silently_invert_profile_semantics(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *bad=
        "[firewall]\nmode=allow_internet_except\n"
        "[allowlist]\ncidr=1.1.1.1/32\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_MODE_LIST_MISMATCH);
    nf_firewall_policy_free(&p);

    nf_firewall_policy_init(&p);
    bad=
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"
        "[denylist]\ncidr=203.0.113.0/24\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_MODE_LIST_MISMATCH);
    nf_firewall_policy_free(&p);
}

static void advanced_rules_still_require_explicit_defaults(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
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
        "[rules]\n"
        "rule=deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*\n";
    assert(nf_firewall_policy_parse(good,strlen(good),&p)==NF_POLICY_FILE_OK);
    assert(p.filters.rule_count==1);
    nf_firewall_policy_free(&p);
}

static void bad_dns_profile_is_rejected(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *bad=
        "[firewall]\nmode=allow_internet_except\n"
        "companion_dns_profile=random-file\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_BAD_DNS_PROFILE);
    nf_firewall_policy_free(&p);
}

static void domains_are_bounded_normalized_and_fail_closed(void) {
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    const char *bad =
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=https://sony.com/path\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_BAD_DOMAIN);
    nf_firewall_policy_free(&p);

    nf_firewall_policy_init(&p);
    bad =
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\ndomain=Sony.com\ndomain=sony.com\n";
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==
           NF_POLICY_FILE_BAD_DOMAIN);
    nf_firewall_policy_free(&p);
}

static char *read_file(const char *path, size_t *length) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    assert(fseek(fp, 0, SEEK_END) == 0);
    long size = ftell(fp);
    assert(size > 0);
    assert(fseek(fp, 0, SEEK_SET) == 0);
    char *data = malloc((size_t)size);
    assert(data);
    assert(fread(data, 1, (size_t)size, fp) == (size_t)size);
    fclose(fp);
    *length = (size_t)size;
    return data;
}

static void generated_nanodns4096_profile_parses_all_domains(void) {
    size_t length = 0;
    char *data = read_file(
        "profiles/allow-internet-except-nanodns4096.ini", &length);
    assert(data);

    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(data, length, &p) == NF_POLICY_FILE_OK);
    assert(p.runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT);
    assert(p.deny_domains.count == 1719);
    assert(p.denylist_count == 1719);
    assert(p.filters.rule_count == 0);
    assert(strcmp(p.companion_dns_profile, "nanodns4096") == 0);
    assert(strcmp(p.deny_domains.items[0], "*playstation*") == 0);
    nf_firewall_policy_free(&p);
    free(data);
}

static void test_update_dns(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *text="[firewall]\nmode=allow_internet_except\n\n";
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.update_use_nanodns==0u);
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=nanodns\n";
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.update_use_nanodns==1u);
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=system\n";
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.update_use_nanodns==0u);
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=other\n";
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_BAD_UPDATE_DNS);
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=system\nupdate_dns=nanodns\n";
    assert(nf_firewall_policy_parse(text,strlen(text),&p)==NF_POLICY_FILE_DUPLICATE_KEY);
    nf_firewall_policy_free(&p);
}

static void test_block_wan(void) {
    nf_firewall_policy p;
    const char *legacy="[firewall]\nmode=allow_internet_except\n";
    const char *off="[firewall]\nmode=allow_internet_except\nblock_wan=false\n";
    const char *forced="[firewall]\nmode=no_internet\nblock_wan=false\n";
    const char *bad="[firewall]\nblock_wan=maybe\n";
    const char *duplicate="[firewall]\nblock_wan=true\nblock_wan=false\n";
    nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(legacy,strlen(legacy),&p)==NF_POLICY_FILE_OK && nf_config_wan_rewrite_enabled(&p.runtime));
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(off,strlen(off),&p)==NF_POLICY_FILE_OK && !nf_config_wan_rewrite_enabled(&p.runtime));
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(forced,strlen(forced),&p)==NF_POLICY_FILE_OK && !p.runtime.block_wan && nf_config_wan_rewrite_enabled(&p.runtime));
    nf_firewall_policy_free(&p);nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(bad,strlen(bad),&p)==NF_POLICY_FILE_BAD_BLOCK_WAN);
    assert(nf_firewall_policy_parse(duplicate,strlen(duplicate),&p)==NF_POLICY_FILE_DUPLICATE_KEY);
    nf_firewall_policy_free(&p);
}

static void malformed_advanced_rule_recovery_keeps_valid_rows(void) {
    const char *content="[firewall]\nmode=rules\ndefault_in=deny\n"
                        "default_out=allow\n[rules]\n"
                        "rule=not-a-rule\n"
                        "rule=deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*\n";
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(content,strlen(content),&p)==NF_POLICY_FILE_BAD_RULE);
    assert(nf_firewall_policy_parse_recovery(content,strlen(content),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_RULES);
    assert(p.filters.default_out==NF_ACTION_ALLOW);
    assert(p.filters.rule_count==1);
    assert(p.filters.rules[0].action==NF_ACTION_DENY);
    assert(p.skipped_sensitive_lines==1);
    nf_firewall_policy_free(&p);
}

int main(void) {
    malformed_advanced_rule_recovery_keeps_valid_rows();
    test_update_dns();
    test_block_wan();
    nf_firewall_policy debug_p;nf_firewall_policy_init(&debug_p);
    const char *debug_on="[firewall]\nmode=no_internet\ndebug=1\n";
    const char *debug_bad="[firewall]\ndebug=yes\n";
    assert(nf_firewall_policy_parse(debug_on,strlen(debug_on),&debug_p)==NF_POLICY_FILE_OK&&debug_p.runtime.debug==1);
    nf_firewall_policy_free(&debug_p);nf_firewall_policy_init(&debug_p);
    assert(nf_firewall_policy_parse(debug_bad,strlen(debug_bad),&debug_p)==NF_POLICY_FILE_BAD_DEBUG);
    nf_firewall_policy_free(&debug_p);
    no_internet_is_total_wan_deny_profile();
    block_except_is_default_deny_plus_allowlist();
    allow_except_is_default_allow_plus_denylist_and_dns_profile();
    lists_cannot_silently_invert_profile_semantics();
    advanced_rules_still_require_explicit_defaults();
    bad_dns_profile_is_rejected();
    domains_are_bounded_normalized_and_fail_closed();
    generated_nanodns4096_profile_parses_all_domains();
    puts("policy file tests: PASS");
    return 0;
}
