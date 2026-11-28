#include "../src/custom_ip_cache.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
int main(void){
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
