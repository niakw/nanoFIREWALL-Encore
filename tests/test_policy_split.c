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
    assert(n>0 && n<=NF_DOMAIN_IP_DB_MAX_BYTES); rewind(f);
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
    assert(p.filters.rule_count==0&&p.base_cidr_count>100);
    assert(nf_policy_custom_count(&p)==0);
    free(db);
    printf("installed denylist: %zu domains, %zu compact IP entries\n",p.deny_domains.count,p.base_cidr_count);
    nf_firewall_policy_free(&p);
    const char *block="[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\ncompanion_dns_profile=nanodns4096\n";
    assert(nf_policy_parse_split(block,strlen(block),a,an,&p)==NF_POLICY_FILE_OK);
    assert(p.allow_domains.count>=14 && p.filters.rule_count==8);
    assert(nf_policy_custom_count(&p)==0);
    db=read_file(allow_db,&dbn);
    assert(nf_domain_ip_apply(&p,db,dbn)==0);
    free(db);
    assert(p.filters.rule_count==8&&p.base_rule_start==8&&p.base_cidr_count>0);
    static const uint8_t servers[][4]={{76,76,2,0},{76,76,10,0},{94,140,14,140},{94,140,14,141}};
    for(size_t i=0;i<sizeof(servers)/sizeof(servers[0]);++i)for(unsigned dir=NF_DIR_IN;dir<=NF_DIR_OUT;++dir){
        nf_flow flow={.direction=(nf_direction)dir,.family=NF_RULE_AF_IPV4};
        memcpy(dir==NF_DIR_IN?flow.source:flow.destination,servers[i],4);
        for(unsigned protocol=0;protocol<256;++protocol){
            flow.protocol=(nf_protocol)protocol;
            assert(nf_rule_evaluate(&p.filters,&flow,NULL)==NF_ACTION_ALLOW);
        }
        for(unsigned port=0;port<=65535u;++port){
            flow.source_port=(uint16_t)port;flow.destination_port=(uint16_t)(65535u-port);
            flow.protocol=NF_PROTO_TCP;assert(nf_rule_evaluate(&p.filters,&flow,NULL)==NF_ACTION_ALLOW);
            flow.protocol=NF_PROTO_UDP;assert(nf_rule_evaluate(&p.filters,&flow,NULL)==NF_ACTION_ALLOW);
        }
    }
    nf_flow other={.direction=NF_DIR_OUT,.family=NF_RULE_AF_IPV4,.protocol=NF_PROTO_UDP,
                   .destination={8,8,8,8},.destination_port=53};
    assert(nf_rule_evaluate(&p.filters,&other,NULL)==NF_ACTION_DENY);
    printf("installed allowlist: %zu domains, %zu compact IP entries, 4 explicit dual-direction DNS IPs\n",p.allow_domains.count,p.base_cidr_count);
    nf_firewall_policy_free(&p); free(g);free(a);free(d);
}
static void removed_official_domain_stays_excluded(void) {
    const char *global="[firewall]\nmode=allow_internet_except\n";
    const char *local="[denylist]\ndomain=*playstation*\ndomain=www.playstation.com\n";
    const char *db="# nanoFirewall domain-ip v1\ndns\tplaystation.com\t54.215.187.13/32\ndns\twww.playstation.com\t2.20.236.100/32\n";
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(parse(global,local,&p)==NF_POLICY_FILE_OK);
    assert(!nf_policy_base_domain_selected(&p,"playstation.com"));
    assert(nf_policy_base_domain_selected(&p,"www.playstation.com"));
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0&&p.filters.rule_count==0&&p.base_cidr_count==1);
    assert(!nf_domain_list_match(&p.base_dns_names,"playstation.com",NULL));
    assert(nf_policy_custom_count(&p)==0);
    nf_firewall_policy_free(&p);

    /* A new exact name covered only by the wildcard is locally fillable. */
    local="[denylist]\ndomain=*playstation*\ndomain=new-edge.playstation.com\n";
    assert(parse("[firewall]\nmode=allow_internet_except\n",local,&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0);
    assert(nf_policy_custom_count(&p)==1);
    nf_firewall_policy_free(&p);

    global="[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n";
    local="[allowlist]\ndomain=*.github.com\n";
    db="# nanoFirewall domain-ip v1\ndns\tgithub.com\t140.82.112.3/32\ndns\tapi.github.com\t140.82.112.5/32\n";
    assert(parse(global,local,&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0&&p.filters.rule_count==0&&p.base_cidr_count==1);
    assert(nf_policy_custom_count(&p)==0);
    nf_firewall_policy_free(&p);
}
static void compact_only_selected_exact_union(void) {
    const char *g="[firewall]\nmode=allow_internet_except\n";
    const char *db="# nanoFirewall domain-ip v1\n"
        "dns\ta.example.com\t8.8.8.8/32\n"
        "dns\tb.example.com\t8.8.8.9/32\n"
        "dns\ta.example.com\t8.8.8.12/32\n"
        "dns\ta.example.com\t2606:4700::2/128\n"
        "dns\tb.example.com\t2606:4700::3/128\n"
        "provider\t*.example.net\t9.9.9.0/24\n"
        "dns\tc.example.net\t9.9.9.9/32\n";
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(parse(g,"[denylist]\ndomain=a.example.com\ndomain=b.example.com\ndomain=*.example.net\n",&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0&&p.filters.rule_count==0&&p.base_cidr_count==4);
    assert(p.base_cidrs[0].prefix_length==31);
    assert(p.base_cidrs[1].prefix_length==32);
    assert(p.base_cidrs[2].prefix_length==24);
    assert(p.base_cidrs[3].prefix_length==127);
    nf_firewall_policy_free(&p);
    assert(parse(g,"[denylist]\ndomain=a.example.com\n",&p)==NF_POLICY_FILE_OK);
    assert(nf_domain_ip_apply(&p,db,strlen(db))==0&&p.filters.rule_count==0&&p.base_cidr_count==3);
    assert(p.base_cidrs[0].prefix_length==32);
    assert(p.base_cidrs[2].prefix_length==128);
    nf_firewall_policy_free(&p);
}
static void commented_cidrs_match_deleted_cidrs(void) {
    const char *globals[]={
        "[firewall]\nmode=allow_internet_except\n",
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"};
    const char *active[]={
        "[denylist]\ndomain=example.com\ncidr=8.8.8.8/32\n",
        "[allowlist]\ndomain=example.com\ncidr=9.9.9.9/32\n"};
    const char *commented[]={
        "[denylist]\ndomain=example.com\n# cidr=8.8.8.8/32\n",
        "[allowlist]\ndomain=example.com\n;cidr=9.9.9.9/32\n"};
    for(size_t i=0;i<2;++i){
        nf_firewall_policy a,b;nf_firewall_policy_init(&a);nf_firewall_policy_init(&b);
        assert(parse(globals[i],active[i],&a)==NF_POLICY_FILE_OK);
        assert(parse(globals[i],commented[i],&b)==NF_POLICY_FILE_OK);
        assert(a.filters.rule_count==2);
        assert(b.filters.rule_count==0);
        assert(a.filters.rules[0].action==(i?NF_ACTION_ALLOW:NF_ACTION_DENY));
        nf_firewall_policy_free(&a);nf_firewall_policy_free(&b);
    }
}
static void commented_domains_match_deleted_domains(void) {
    const char *globals[]={
        "[firewall]\nmode=allow_internet_except\n",
        "[firewall]\nmode=block_internet_except\ntrusted_interface=eth0\n"};
    const char *removed[]={
        "[denylist]\ndomain=*playstation*\ndomain=www.playstation.com\n",
        "[allowlist]\ndomain=*.github.com\ndomain=api.github.com\n"};
    const char *commented[]={
        "[denylist]\ndomain=*playstation*\n # domain=playstation.com\ndomain=www.playstation.com\n",
        "[allowlist]\ndomain=*.github.com\n#domain=github.com\ndomain=api.github.com\n"};
    const char *dbs[]={
        "# nanoFirewall domain-ip v1\ndns\tplaystation.com\t54.215.187.13/32\ndns\twww.playstation.com\t2.20.236.100/32\n",
        "# nanoFirewall domain-ip v1\ndns\tgithub.com\t140.82.112.3/32\ndns\tapi.github.com\t140.82.112.5/32\n"};
    for(size_t i=0;i<2;++i){
        nf_firewall_policy a,b;nf_firewall_policy_init(&a);nf_firewall_policy_init(&b);
        assert(parse(globals[i],removed[i],&a)==NF_POLICY_FILE_OK);
        assert(parse(globals[i],commented[i],&b)==NF_POLICY_FILE_OK);
        assert(nf_domain_ip_apply(&a,dbs[i],strlen(dbs[i]))==0);
        assert(nf_domain_ip_apply(&b,dbs[i],strlen(dbs[i]))==0);
        assert(a.filters.rule_count==0&&b.filters.rule_count==0);
        assert(a.base_cidr_count==1&&b.base_cidr_count==1);
        assert(!memcmp(a.base_cidrs,b.base_cidrs,sizeof(*a.base_cidrs)));
        assert(nf_policy_custom_count(&a)==nf_policy_custom_count(&b));
        nf_firewall_policy_free(&a);nf_firewall_policy_free(&b);
    }
}
static void recovery_skips_isolated_rows_but_rejects_unsafe_controls(void) {
    nf_firewall_policy p;
    nf_firewall_policy_init(&p);
    const char *g="[firewall]\nmode=allow_internet_except\n"
                  "debug=maybe\n"
                  "reconcile_ms=250\n";
    const char *list="[denylist]\n"
                     "domain=one.example.test\n"
                     "cidr=not-a-cidr\n"
                     "stray line with no equals\n"
                     "domain=two.example.test\n"
                     "unknown=example.com\n";
    assert(nf_policy_parse_split(g,strlen(g),list,strlen(list),&p)!=NF_POLICY_FILE_OK);
    assert(nf_policy_parse_split_recovery(g,strlen(g),list,strlen(list),&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
    assert(p.runtime.reconcile_ms==250);
    assert(p.deny_domains.count==2);
    assert(!strcmp(p.deny_domains.items[0],"one.example.test"));
    assert(!strcmp(p.deny_domains.items[1],"two.example.test"));
    assert(p.filters.rule_count==0);
    assert(p.skipped_lines==4);
    assert(p.skipped_sensitive_lines==3);
    nf_firewall_policy_free(&p);

    const char with_nul[] =
        "[firewall]\nmode=allow_internet_except\n"
        "[denylist]\n"
        "domain=one.example.test\n"
        "domain=two.ex\0ample.test\n"
        "domain=three.example.test\n";
    assert(nf_firewall_policy_parse(
        with_nul,sizeof(with_nul)-1,&p)==NF_POLICY_FILE_SYNTAX);
    assert(nf_firewall_policy_parse_recovery(
        with_nul,sizeof(with_nul)-1,&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
    assert(p.deny_domains.count==2);
    assert(p.skipped_lines==1 && p.skipped_sensitive_lines==1);
    nf_firewall_policy_free(&p);
    const char *split_global="[firewall]\nmode=allow_internet_except\n";
    const char split_nul[]="[denylist]\n"
        "domain=one.example.test\n"
        "domain=broken\0.example.test\n"
        "domain=three.example.test\n";
    assert(nf_policy_parse_split_recovery(split_global,strlen(split_global),
                split_nul,sizeof(split_nul)-1,&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
    assert(p.deny_domains.count==2);
    assert(p.skipped_sensitive_lines>=1);
    nf_firewall_policy_free(&p);
    const char *no="[firewall]\nmode=no_internet\n"
                   "garbage no equals\nreconcile_ms=wrong\n"
                   "trusted_interface=eth0\n";
    assert(nf_policy_parse_split_recovery(no,strlen(no),NULL,0,&p)==NF_POLICY_FILE_OK);
    assert(p.runtime.mode==NF_MODE_NO_INTERNET);
    assert(p.skipped_lines==2 && !p.skipped_sensitive_lines);
    assert(p.runtime.trusted_interface_count==1);
    nf_firewall_policy_free(&p);

    const char *bad_mode="[firewall]\nmode=allow_interne_except\n"
                         "debug=1\n";
    assert(nf_policy_parse_split_recovery(bad_mode,strlen(bad_mode),NULL,0,&p)
           ==NF_POLICY_FILE_BAD_MODE);
    const char *missing_mode="[firewall]\nmoode=no_internet\n";
    assert(nf_policy_parse_split_recovery(missing_mode,strlen(missing_mode),NULL,0,&p)
           ==NF_POLICY_FILE_BAD_MODE);
    const char *duplicate="[firewall]\nmode=no_internet\nmode=observe\n";
    assert(nf_policy_parse_split_recovery(duplicate,strlen(duplicate),NULL,0,&p)
           ==NF_POLICY_FILE_DUPLICATE_KEY);
    nf_firewall_policy_free(&p);
}
static void valid_split_encoding_and_comments(void) {
    const char *global="[firewall]\nmode=allow_internet_except\n";
    const char *list="[denylist]\ndomain=alpha.example.test\ncidr=192.0.2.0/24\n";
    const char *edited_global="\xef\xbb\xbf[firewall] ; comment\r\n"
        " # ignored=invalid\r\nmode=allow_internet_except # inline";
    const char *edited_list="\xef\xbb\xbf[denylist] # comment\r\n"
        "; ignored malformed rule\r\n"
        "domain=alpha.example.test ; inline\r\n"
        "# ignored malformed rule\r\n"
        "cidr=192.0.2.0/24 # inline";
    nf_firewall_policy a,b;
    nf_firewall_policy_init(&a);nf_firewall_policy_init(&b);
    assert(parse(global,list,&a)==NF_POLICY_FILE_OK);
    assert(parse(edited_global,edited_list,&b)==NF_POLICY_FILE_OK);
    assert(a.runtime.mode==b.runtime.mode);
    assert(a.deny_domains.count==1 && b.deny_domains.count==1);
    assert(!strcmp(a.deny_domains.items[0],b.deny_domains.items[0]));
    assert(a.filters.rule_count==2 && b.filters.rule_count==2);
    assert(a.denylist_count==b.denylist_count);
    nf_firewall_policy_free(&a);nf_firewall_policy_free(&b);
}

static void rejected_candidates_leave_previous_policy_unchanged(void) {
    const char *g="[firewall]\nmode=allow_internet_except\n";
    const char *good="[denylist]\ndomain=alpha.example.test\n";
    const char *invalid[]={
        "[denylist]\ndomain=beta.example.test\ncidr=not-an-ip\n",
        "[denylist]\ndomain=beta.example.test\nbroken line\n",
        "[denylist]\ndomain=beta.example.test\n[firewall]\n",
        "[denylist]\ndomain=beta.example.test\nunknown=value\n"
    };
    nf_firewall_policy p;nf_firewall_policy_init(&p);
    assert(parse(g,good,&p)==NF_POLICY_FILE_OK);
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i){
        assert(parse(g,invalid[i],&p)!=NF_POLICY_FILE_OK);
        assert(p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT);
        assert(p.deny_domains.count==1);
        assert(!strcmp(p.deny_domains.items[0],"alpha.example.test"));
    }
    nf_firewall_policy_free(&p);
}

int main(int argc,char **argv) {
    recovery_skips_isolated_rows_but_rejects_unsafe_controls();
    valid_split_encoding_and_comments();
    rejected_candidates_leave_previous_policy_unchanged();
    commented_cidrs_match_deleted_cidrs();
    commented_domains_match_deleted_domains();
    compact_only_selected_exact_union();
    removed_official_domain_stays_excluded();
    if (argc==6) check_installed_lists(argv[1],argv[2],argv[3],argv[4],argv[5]);
    else assert(argc==1);
    const char *g="[firewall]\nmode=allow_internet_except\nqualification_observe=1\ncompanion_dns_profile=nanodns4096\n";
    nf_firewall_policy p; nf_firewall_policy_init(&p);
    assert(parse(g,"[denylist]\ndomain=example.com\n",&p)==NF_POLICY_FILE_OK);
    assert(p.qualification_observe && p.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT && p.denylist_count==1);
    assert(nf_domain_ip_apply(&p,"# nanoFirewall domain-ip v1\ndns\texample.com\t203.0.113.9/32\ndns\tother.example\t203.0.113.10/32\n",strlen("# nanoFirewall domain-ip v1\ndns\texample.com\t203.0.113.9/32\ndns\tother.example\t203.0.113.10/32\n"))==0);
    assert(p.filters.rule_count==0&&p.base_cidr_count==1);
    nf_firewall_policy_free(&p);
    assert(parse(g,"[denylist]\ncidr=203.0.113.9/32\n",&p)==NF_POLICY_FILE_OK);
    assert(p.filters.rule_count==2&&p.filters.rules[0].action==NF_ACTION_DENY&&p.filters.rules[1].action==NF_ACTION_DENY);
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
