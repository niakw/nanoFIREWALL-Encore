#include "../src/active_base.h"
#include "../src/domain_ip_database.h"
#include "../src/policy_split.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
static const char g[]="[firewall]\nmode=allow_internet_except\n";
static const char list[]="[denylist]\ndomain=a.example\ndomain=b.example\n";
static const char db[]="# nanoFirewall domain-ip v1\ndns\ta.example\t8.8.8.8/32\ndns\tb.example\t8.8.8.9/32\ndns\toutside.example\t9.9.9.9/32\n";
int main(void){
    nf_firewall_policy a,b;nf_firewall_policy_init(&a);nf_firewall_policy_init(&b);
    assert(nf_policy_parse_split(g,strlen(g),list,strlen(list),&a)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&a,db,strlen(db))==0&&a.filters.rule_count==1);
    char *bytes=NULL,*again=NULL;size_t n=0,m=0;
    assert(!nf_active_base_encode(&a,list,strlen(list),db,strlen(db),&bytes,&n));
    assert(!nf_active_base_encode(&a,list,strlen(list),db,strlen(db),&again,&m));
    assert(n==m&&!memcmp(bytes,again,n));free(again);
    assert(nf_active_base_matches(a.runtime.mode,list,strlen(list),db,strlen(db),bytes,n));
    assert(!nf_active_base_matches(NF_MODE_BLOCK_INTERNET_EXCEPT,list,strlen(list),db,strlen(db),bytes,n));
    const char removed[]="[denylist]\ndomain=a.example\n#domain=b.example\n";
    assert(!nf_active_base_matches(a.runtime.mode,removed,strlen(removed),db,strlen(db),bytes,n));
    assert(!nf_active_base_matches(a.runtime.mode,list,strlen(list),db,strlen(db)-1,bytes,n));
    assert(nf_policy_parse_split(g,strlen(g),list,strlen(list),&b)==NF_POLICY_FILE_OK);
    bytes[n-1]^=1;
    assert(nf_active_base_decode(&b,list,strlen(list),db,strlen(db),bytes,n)!=0&&b.filters.rule_count==0);
    bytes[n-1]^=1;
    assert(nf_active_base_decode(&b,list,strlen(list),db,strlen(db),bytes,n-1)!=0&&b.filters.rule_count==0);
    assert(!nf_active_base_decode(&b,list,strlen(list),db,strlen(db),bytes,n));
    assert(b.domain_database_loaded&&b.filters.rule_count==1&&b.base_dns_names.count==2);
    assert(!memcmp(a.filters.rules,b.filters.rules,sizeof(*a.filters.rules)));
    nf_firewall_policy_free(&a);nf_firewall_policy_free(&b);free(bytes);return 0;
}
