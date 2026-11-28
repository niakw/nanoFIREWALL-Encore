#include "../src/custom_ip_cache.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
static void official_names_are_never_custom(void) {
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    const char *g="[firewall]\nmode=allow_internet_except\n[denylist]\ndomain=playstation.com\ndomain=www.playstation.com\ndomain=microsoft.com\ndomain=gearboxsoftware.com\ndomain=wbplay.com\ndomain=user-extra.example\ndomain=*.user-extra.example\n";
    assert(nf_firewall_policy_parse(g,strlen(g),&p)==NF_POLICY_FILE_OK);
    assert(nf_policy_custom_count(&p)==1);
    for(size_t i=0;i<5;++i)assert(!nf_policy_custom_eligible(&p,i));
    assert(nf_policy_custom_eligible(&p,5));
    assert(!nf_policy_custom_eligible(&p,6));
    const char *data=NF_CUSTOM_IP_HEADER
        "playstation.com\t54.215.187.13/32\t1700000030\n"
        "microsoft.com\t150.171.109.216/32\t1700000030\n"
        "gearboxsoftware.com\t16.15.207.122/32\t1700000030\n"
        "wbplay.com\t16.15.238.239/32\t1700000030\n"
        "user-extra.example\t8.8.8.8/32\t1700000030\n";
    nf_dynamic_ipset s={0};
    assert(nf_custom_ip_load(&p,data,strlen(data),1700000000,1000,&s)==0);
    assert(s.count==1&&s.items[0].domain_index==5);
    char *out=NULL;size_t n=0;
    assert(nf_custom_ip_render(&p,&s,1700000000,1000,&out,&n)==0);
    assert(n==strlen(NF_CUSTOM_IP_HEADER "user-extra.example\t8.8.8.8/32\t1700000030\n"));
    free(out);
    assert(nf_domain_list_add(&p.base_dns_names,"user-extra.example")==NF_DOMAIN_OK);
    assert(nf_policy_custom_count(&p)==0);
    assert(nf_custom_ip_render(&p,&s,1700000000,1000,&out,&n)==0&&n==strlen(NF_CUSTOM_IP_HEADER));
    free(out);nf_dynamic_ipset_free(&s);nf_firewall_policy_free(&p);
    const char *allow="[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n[allowlist]\ndomain=github.com\ndomain=google.com\ndomain=user-extra.example\n";
    assert(nf_firewall_policy_parse(allow,strlen(allow),&p)==NF_POLICY_FILE_OK);
    assert(nf_policy_custom_count(&p)==1&&!nf_policy_custom_eligible(&p,0)&&!nf_policy_custom_eligible(&p,1));
    nf_firewall_policy_free(&p);
}
int main(void){
    official_names_are_never_custom();
    const char *g="[firewall]\nmode=allow_internet_except\n[denylist]\ndomain=example.com\n";
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(nf_firewall_policy_parse(g,strlen(g),&p)==NF_POLICY_FILE_OK);
    const char *data=NF_CUSTOM_IP_HEADER "example.com\t8.8.8.8/32\t1700000030\nremoved.example\t1.1.1.1/32\t1700000030\n";
    nf_dynamic_ipset s;nf_dynamic_ipset_init(&s);
    assert(nf_custom_ip_load(&p,data,strlen(data),1700000000,1000,&s)==0);
    assert(s.count==1&&s.items[0].expires_at_ms==31000);
    char *out=NULL;size_t n=0;
    assert(nf_custom_ip_render(&p,&s,1700000001,2000,&out,&n)==0);
    assert(!memcmp(out,NF_CUSTOM_IP_HEADER,sizeof(NF_CUSTOM_IP_HEADER)-1));
    assert(n>sizeof(NF_CUSTOM_IP_HEADER)-1);free(out);
    nf_dynamic_ipset_free(&s);
    assert(nf_custom_ip_load(&p,data,strlen(data),1700000040,1000,&s)==0&&s.count==0);
    const char *bad=NF_CUSTOM_IP_HEADER "example.com\t127.0.0.1/32\t1700000030\n";
    assert(nf_custom_ip_load(&p,bad,strlen(bad),1700000000,1000,&s)!=0&&s.count==0);
    nf_dynamic_ipset_free(&s);nf_firewall_policy_free(&p);return 0;
}
