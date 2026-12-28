#include "../src/config.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void defaults_are_observe_only(void) {
    nf_config c;
    nf_config_defaults(&c);
    assert(c.mode==NF_MODE_OBSERVE);
    assert(c.trusted_interface_count==0);
    assert(c.reconcile_ms==NF_CONFIG_DEFAULT_RECONCILE_MS);
}

static void strict_accepts_automatic_or_explicit_lan(void) {
    const char *bad="[firewall]\nmode=strict\n";
    nf_config c;
    assert(nf_config_parse(bad,strlen(bad),&c)==NF_CONFIG_OK);
    assert(c.mode==NF_MODE_NO_INTERNET&&c.trusted_interface_count==0);

    const char *good=
        "[firewall]\n"
        "mode=strict\n"
        "trusted_interface=eth0\n"
        "reconcile_ms=100\n";
    assert(nf_config_parse(good,strlen(good),&c)==NF_CONFIG_OK);
    assert(c.mode==NF_MODE_STRICT);
    assert(c.trusted_interface_count==1);
    assert(strcmp(c.trusted_interfaces[0],"eth0")==0);
    assert(c.reconcile_ms==100);
}

static void unknown_policy_never_falls_back_silently(void) {
    const char *unknown="[firewall]\nmagic_allow_wan=yes\n";
    nf_config c;
    assert(nf_config_parse(unknown,strlen(unknown),&c)==NF_CONFIG_UNKNOWN_KEY);

    const char *section="[network]\nmode=observe\n";
    assert(nf_config_parse(section,strlen(section),&c)==NF_CONFIG_UNKNOWN_SECTION);

    const char *mode="[firewall]\nmode=permissive\n";
    assert(nf_config_parse(mode,strlen(mode),&c)==NF_CONFIG_BAD_MODE);
}

static void duplicate_sections_and_scalar_keys_are_rejected(void) {
    nf_config c;
    const char *sections=
        "[firewall]\nmode=observe\n"
        "[firewall]\nreconcile_ms=250\n";
    assert(nf_config_parse(sections,strlen(sections),&c)==NF_CONFIG_DUPLICATE_SECTION);

    const char *mode=
        "[firewall]\nmode=observe\nmode=strict\ntrusted_interface=eth0\n";
    assert(nf_config_parse(mode,strlen(mode),&c)==NF_CONFIG_DUPLICATE_KEY);

    const char *interval=
        "[firewall]\nreconcile_ms=250\nreconcile_ms=500\n";
    assert(nf_config_parse(interval,strlen(interval),&c)==NF_CONFIG_DUPLICATE_KEY);
}

static void crlf_is_accepted_but_embedded_cr_is_rejected(void) {
    nf_config c;
    const char *crlf="[firewall]\r\nmode=observe\r\n";
    assert(nf_config_parse(crlf,strlen(crlf),&c)==NF_CONFIG_OK);

    const char embedded[]="[firewall]\nmode=observe\rtrusted_interface=eth0\n";
    assert(nf_config_parse(embedded,sizeof(embedded)-1,&c)==NF_CONFIG_SYNTAX);
}

static void embedded_nul_is_rejected(void) {
    const char data[] = "[firewall]\nmode=observe\n\0mode=strict\n";
    nf_config c;
    assert(nf_config_parse(data,sizeof(data)-1,&c)==NF_CONFIG_SYNTAX);
}

static void interfaces_are_bounded_and_unique(void) {
    nf_config c;
    const char *dup=
        "[firewall]\nmode=strict\n"
        "trusted_interface=eth0\ntrusted_interface=eth0\n";
    assert(nf_config_parse(dup,strlen(dup),&c)==NF_CONFIG_DUPLICATE_INTERFACE);

    const char *bad="[firewall]\nmode=strict\ntrusted_interface=bad/interface\n";
    assert(nf_config_parse(bad,strlen(bad),&c)==NF_CONFIG_BAD_INTERFACE);

    const char *too_many=
        "[firewall]\nmode=strict\n"
        "trusted_interface=eth0\ntrusted_interface=wlan0\n"
        "trusted_interface=eth1\ntrusted_interface=wlan1\n"
        "trusted_interface=gbe0\n";
    assert(nf_config_parse(too_many,strlen(too_many),&c)==
           NF_CONFIG_TOO_MANY_INTERFACES);
}

static void reconciliation_interval_is_bounded(void) {
    nf_config c;
    const char *low="[firewall]\nreconcile_ms=49\n";
    const char *high="[firewall]\nreconcile_ms=5001\n";
    const char *junk="[firewall]\nreconcile_ms=100x\n";
    assert(nf_config_parse(low,strlen(low),&c)==NF_CONFIG_BAD_RECONCILE);
    assert(nf_config_parse(high,strlen(high),&c)==NF_CONFIG_BAD_RECONCILE);
    assert(nf_config_parse(junk,strlen(junk),&c)==NF_CONFIG_BAD_RECONCILE);
}

static void oversized_input_is_rejected_before_copy(void) {
    static char data[NF_CONFIG_MAX_BYTES+1];
    memset(data,'x',sizeof(data));
    nf_config c;
    assert(nf_config_parse(data,sizeof(data),&c)==NF_CONFIG_TOO_LARGE);
}

static void test_update_dns(void) {
    nf_config c;
    const char *text="[firewall]\nmode=allow_internet_except\n\n";
    assert(nf_config_parse(text,strlen(text),&c)==NF_CONFIG_OK);
    assert(c.update_use_nanodns==0u);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=nanodns\n";
    assert(nf_config_parse(text,strlen(text),&c)==NF_CONFIG_OK);
    assert(c.update_use_nanodns==1u);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=system\n";
    assert(nf_config_parse(text,strlen(text),&c)==NF_CONFIG_OK);
    assert(c.update_use_nanodns==0u);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=other\n";
    assert(nf_config_parse(text,strlen(text),&c)==NF_CONFIG_BAD_UPDATE_DNS);
    text="[firewall]\nmode=allow_internet_except\nupdate_dns=system\nupdate_dns=nanodns\n";
    assert(nf_config_parse(text,strlen(text),&c)==NF_CONFIG_DUPLICATE_KEY);
}

static void test_block_wan(void) {
    nf_config c;
    nf_config_defaults(&c);
    assert(c.block_wan == 1u);
    const char *legacy="[firewall]\nmode=allow_internet_except\n";
    const char *off="[firewall]\nmode=allow_internet_except\nblock_wan=false\n";
    const char *forced="[firewall]\nmode=no_internet\nblock_wan=false\n";
    const char *bad="[firewall]\nblock_wan=maybe\n";
    const char *duplicate="[firewall]\nblock_wan=true\nblock_wan=false\n";
    assert(nf_config_parse(legacy,strlen(legacy),&c)==NF_CONFIG_OK && nf_config_wan_rewrite_enabled(&c));
    assert(nf_config_parse(off,strlen(off),&c)==NF_CONFIG_OK && !nf_config_wan_rewrite_enabled(&c));
    assert(nf_config_parse(forced,strlen(forced),&c)==NF_CONFIG_OK && !c.block_wan && nf_config_wan_rewrite_enabled(&c));
    assert(nf_config_parse(bad,strlen(bad),&c)==NF_CONFIG_BAD_BLOCK_WAN);
    assert(nf_config_parse(duplicate,strlen(duplicate),&c)==NF_CONFIG_DUPLICATE_KEY);
}

static void valid_ini_encoding_and_comments(void) {
    const char *plain="[firewall]\nmode=observe\nreconcile_ms=250\n";
    const char *edited="\xef\xbb\xbf[firewall] ; header\r\n"
        "# ignored=invalid\r\n"
        " ; ignored=invalid\r\n"
        "mode=observe # inline\r\n"
        "reconcile_ms=250 ; inline";
    nf_config a,b;
    assert(nf_config_parse(plain,strlen(plain),&a)==NF_CONFIG_OK);
    assert(nf_config_parse(edited,strlen(edited),&b)==NF_CONFIG_OK);
    assert(a.mode==b.mode && a.reconcile_ms==b.reconcile_ms &&
           a.block_wan==b.block_wan && a.trusted_interface_count==b.trusted_interface_count);
}

int main(void) {
    valid_ini_encoding_and_comments();
    test_update_dns();
    test_block_wan();
    nf_config debug_cfg;
    const char *debug_on="[firewall]\ndebug=1\n";
    const char *debug_bad="[firewall]\ndebug=2\n";
    const char *debug_dup="[firewall]\ndebug=1\ndebug=0\n";
    assert(nf_config_parse(debug_on,strlen(debug_on),&debug_cfg)==NF_CONFIG_OK&&debug_cfg.debug==1);
    assert(nf_config_parse(debug_bad,strlen(debug_bad),&debug_cfg)==NF_CONFIG_BAD_DEBUG);
    assert(nf_config_parse(debug_dup,strlen(debug_dup),&debug_cfg)==NF_CONFIG_DUPLICATE_KEY);
    defaults_are_observe_only();
    strict_accepts_automatic_or_explicit_lan();
    unknown_policy_never_falls_back_silently();
    duplicate_sections_and_scalar_keys_are_rejected();
    crlf_is_accepted_but_embedded_cr_is_rejected();
    embedded_nul_is_rejected();
    interfaces_are_bounded_and_unique();
    reconciliation_interval_is_bounded();
    oversized_input_is_rejected_before_copy();
    puts("configuration tests: PASS");
    return 0;
}
