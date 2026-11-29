#include "../src/active_base.h"
#include "../src/domain_ip_database.h"
#include "../src/policy_split.h"
#include "../src/third_party/sha256/sha256.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
static const char g[]="[firewall]\nmode=allow_internet_except\n";
static const char list[]="[denylist]\ndomain=a.example\ndomain=b.example\n";
static const char db[]="# nanoFirewall domain-ip v1\ndns\ta.example\t8.8.8.8/32\ndns\tb.example\t8.8.8.9/32\ndns\toutside.example\t9.9.9.9/32\n";
static void sha_vectors(void){
    static const unsigned char expected[32]={
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    SHA256_CTX ctx;unsigned char digest[32];
    sha256_init(&ctx);sha256_update(&ctx,(const BYTE *)"a",1);
    sha256_update(&ctx,(const BYTE *)"bc",2);sha256_final(&ctx,digest);
    assert(!memcmp(expected,digest,32));
}
static void prepared_base_can_exceed_ini_ceiling(void){
    const size_t wanted=NF_DOMAIN_MAX_ENTRIES;
    const size_t cap=NF_DOMAIN_IP_DB_MAX_BYTES;
    char *large=malloc(cap);assert(large);
    size_t used=(size_t)snprintf(large,cap,"# nanoFirewall domain-ip v1\n");
    for(size_t i=0;i<wanted;++i){
        unsigned v=(unsigned)(i*2u);
        char name[128];
        int nn=snprintf(name,sizeof(name),
            "host%04zu-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijkl.example.net",i);
        assert(nn>0&&(size_t)nn<sizeof(name));
        int n=snprintf(large+used,cap-used,"dns\t%s\t11.%u.%u.%u/32\n",name,
                       (v>>16)&255u,(v>>8)&255u,v&255u);
        assert(n>0&&(size_t)n<cap-used);used+=(size_t)n;
    }
    const char gl[]="[firewall]\nmode=allow_internet_except\n";
    const char li[]="[denylist]\ndomain=*.example.net\n";
    nf_firewall_policy p,q;nf_firewall_policy_init(&p);nf_firewall_policy_init(&q);
    assert(nf_policy_parse_split(gl,strlen(gl),li,strlen(li),&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,large,used)==0);
    assert(p.base_dns_names.count==wanted);
    char *prepared=NULL;size_t prepared_n=0;
    assert(nf_active_base_encode(&p,li,strlen(li),large,used,&prepared,&prepared_n)==0);
    assert(prepared_n>NF_CONFIG_MAX_BYTES&&prepared_n<=NF_ACTIVE_BASE_MAX);
    assert(nf_policy_parse_split(gl,strlen(gl),li,strlen(li),&q)==NF_POLICY_FILE_OK);
    assert(nf_active_base_decode(&q,li,strlen(li),large,used,prepared,prepared_n)==0);
    assert(q.base_dns_names.count==wanted);
    free(prepared);free(large);nf_firewall_policy_free(&p);nf_firewall_policy_free(&q);
}

static void raw_staging_can_exceed_old_config_memory_ceiling(void){
    const size_t wanted=NF_CONFIG_MAX_BYTES/sizeof(nf_cidr)+257u;
    const size_t cap=NF_DOMAIN_IP_DB_MAX_BYTES;
    char *large=malloc(cap);assert(large);
    size_t used=(size_t)snprintf(large,cap,"# nanoFirewall domain-ip v1\n");
    for(size_t i=0;i<wanted;++i){
        int n=snprintf(large+used,cap-used,"dns\ta.example\t8.8.8.8/32\n");
        assert(n>0&&(size_t)n<cap-used);used+=(size_t)n;
    }
    assert(used>NF_CONFIG_MAX_BYTES&&used<NF_DOMAIN_IP_DB_MAX_BYTES);
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(nf_policy_parse_split(g,strlen(g),list,strlen(list),&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,large,used)==0);
    assert(p.base_cidr_count==1);
    free(large);nf_firewall_policy_free(&p);
}
static void compact_base_can_exceed_rule_ceiling(void){
    const size_t wanted=NF_RULE_MAX_ENTRIES+257u;
    size_t cap=NF_CONFIG_MAX_BYTES;char *large=malloc(cap);assert(large);
    size_t used=(size_t)snprintf(large,cap,"# nanoFirewall domain-ip v1\n");
    for(size_t i=0;i<wanted;++i){
        unsigned v=(unsigned)(i*2u);
        int n=snprintf(large+used,cap-used,"provider\t*.example.net\t11.%u.%u.%u/32\n",
                       (v>>16)&255u,(v>>8)&255u,v&255u);
        assert(n>0&&(size_t)n<cap-used);used+=(size_t)n;
    }
    const char gl[]="[firewall]\nmode=allow_internet_except\n";
    const char li[]="[denylist]\ndomain=*.example.net\n";
    nf_firewall_policy p,q;nf_firewall_policy_init(&p);nf_firewall_policy_init(&q);
    assert(nf_policy_parse_split(gl,strlen(gl),li,strlen(li),&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,large,used)==0&&p.filters.rule_count==0);
    assert(p.base_cidr_count==wanted&&p.base_cidr_count>NF_RULE_MAX_ENTRIES);
    char *prepared=NULL;size_t prepared_n=0;
    assert(nf_active_base_encode(&p,li,strlen(li),large,used,&prepared,&prepared_n)==0);
    assert(nf_policy_parse_split(gl,strlen(gl),li,strlen(li),&q)==NF_POLICY_FILE_OK);
    assert(nf_active_base_decode(&q,li,strlen(li),large,used,prepared,prepared_n)==0);
    assert(q.base_cidr_count==wanted&&!memcmp(p.base_cidrs,q.base_cidrs,wanted*sizeof(nf_cidr)));
    free(prepared);free(large);nf_firewall_policy_free(&p);nf_firewall_policy_free(&q);
}
int main(void){
    prepared_base_can_exceed_ini_ceiling();
    raw_staging_can_exceed_old_config_memory_ceiling();
    compact_base_can_exceed_rule_ceiling();
    sha_vectors();
    nf_firewall_policy a,b;nf_firewall_policy_init(&a);nf_firewall_policy_init(&b);
    assert(nf_policy_parse_split(g,strlen(g),list,strlen(list),&a)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&a,db,strlen(db))==0&&a.filters.rule_count==0);
    assert(a.base_rule_start==0&&a.base_cidr_count==1&&a.base_cidrs);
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
    assert(b.domain_database_loaded&&b.filters.rule_count==0&&b.base_dns_names.count==2);
    assert(b.base_rule_start==0&&b.base_cidr_count==1&&b.base_cidrs);
    assert(!memcmp(a.base_cidrs,b.base_cidrs,sizeof(nf_cidr)));
    nf_firewall_policy_free(&a);nf_firewall_policy_free(&b);free(bytes);return 0;
}
