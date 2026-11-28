#include "../src/policy_split.h"
#include "../src/domain_ip_database.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
static nf_policy_file_result parse(const char *g,const char *l,nf_firewall_policy *p) {
    return nf_policy_parse_split(g,strlen(g),l,l?strlen(l):0,p);
}
static char *read_file(const char *path,size_t *size) {
    FILE *f=fopen(path,"rb"); assert(f);
    assert(fseek(f,0,SEEK_END)==0); long n=ftell(f);
    assert(n>0 && n<=NF_CONFIG_MAX_BYTES); rewind(f);
    char *s=malloc((size_t)n); assert(s);
    assert(fread(s,1,(size_t)n,f)==(size_t)n); fclose(f);
    *size=(size_t)n; return s;
}
static void check_installed_lists(const char *global_path,const char *allow_path,const char *deny_path,const char *allow_db,const char *deny_db) {
    size_t gn,an,dn;
    char *g=read_file(global_path,&gn),*a=read_file(allow_path,&an),*d=read_file(deny_path,&dn);
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(nf_policy_parse_split(g,gn,d,dn,&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT && !p.qualification_observe);
    assert(p.filters.default_in==NF_ACTION_ALLOW && p.filters.default_out==NF_ACTION_ALLOW);
    assert(p.deny_domains.count>1000 && p.filters.rule_count==0);
    size_t dbn;char *db=read_file(deny_db,&dbn);
    assert(nf_domain_ip_apply(&p,db,dbn)==0);
    assert(p.filters.rule_count>100);
    assert(nf_policy_custom_count(&p)==0);
    free(db);
    printf("installed denylist: %zu domains, %zu IP rules\n",p.deny_domains.count,p.filters.rule_count);
    nf_firewall_policy_free(&p);
    const char *block="[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\ncompanion_dns_profile=nanodns4096\n";
    assert(nf_policy_parse_split(block,strlen(block),a,an,&p)==NF_POLICY_FILE_OK);
    assert(p.allow_domains.count>=14 && p.filters.rule_count==0);
    assert(nf_policy_custom_count(&p)==0);
    db=read_file(allow_db,&dbn);
    assert(nf_domain_ip_apply(&p,db,dbn)==0);
    free(db);
    printf("installed allowlist: %zu domains, %zu IP rules\n",p.allow_domains.count,p.filters.rule_count);
    nf_firewall_policy_free(&p); free(g);free(a);free(d);
}
int main(int argc,char **argv) {
    if (argc==6) check_installed_lists(argv[1],argv[2],argv[3],argv[4],argv[5]);
    else assert(argc==1);
    const char *g="[firewall]\nmode=allow_internet_except\nqualification_observe=1\ncompanion_dns_profile=nanodns4096\n";
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(parse(g,"[denylist]\ndomain=example.com\n",&p)==NF_POLICY_FILE_OK);
    assert(p.qualification_observe && p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT && p.denylist_count==1);
    assert(nf_domain_ip_apply(&p,"# nanoFirewall domain-ip v1\ndns\texample.com\t203.0.113.9/32\ndns\tother.example\t203.0.113.10/32\n",strlen("# nanoFirewall domain-ip v1\ndns\texample.com\t203.0.113.9/32\ndns\tother.example\t203.0.113.10/32\n"))==0);
    assert(p.filters.rule_count==1);
    nf_firewall_policy_free(&p);
    assert(parse(g,"[denylist]\ncidr=203.0.113.9/32\n",&p)!=NF_POLICY_FILE_OK);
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
