#include "../src/policy_split.h"
#include <assert.h>
#include <string.h>
static nf_policy_file_result parse(const char *g,const char *l,nf_firewall_policy *p) {
    return nf_policy_parse_split(g,strlen(g),l,l?strlen(l):0,p);
}
int main(void) {
    const char *g="[firewall]\nmode=allow_internet_except\nqualification_observe=1\ncompanion_dns_profile=nanodns4096\n";
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(parse(g,"[denylist]\ndomain=example.com\ncidr=203.0.113.9/32\n",&p)==NF_POLICY_FILE_OK);
    assert(p.qualification_observe && p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT && p.denylist_count==2);
    nf_firewall_policy_free(&p);
    assert(parse(g,NULL,&p)!=NF_POLICY_FILE_OK);
    assert(parse(g,"[allowlist]\ndomain=example.com\n",&p)!=NF_POLICY_FILE_OK);
    assert(parse(g,"[denylist]\n[firewall]\nmode=observe\n",&p)!=NF_POLICY_FILE_OK);
    assert(parse(g,"[denylist]\n",&p)!=NF_POLICY_FILE_OK);
    assert(parse("[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n","[allowlist]\ndomain=example.org\n",&p)==NF_POLICY_FILE_OK);
    assert(p.allowlist_count==1 && p.filters.default_out==NF_ACTION_DENY); nf_firewall_policy_free(&p);
    assert(parse("[firewall]\nmode=no_internet\ntrusted_interface=eth0\n",NULL,&p)==NF_POLICY_FILE_OK);
    nf_firewall_policy_free(&p);
    return 0;
}
