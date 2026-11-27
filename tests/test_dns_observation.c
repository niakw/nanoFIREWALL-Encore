#include "../src/dns_observation.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct { int calls; int fail; const char *expected; } fake_ctx;

static int resolver(void *opaque,const char *hostname,nf_dns_resolution *out) {
    fake_ctx *ctx=opaque; ++ctx->calls;
    assert(strcmp(hostname,ctx->expected)==0);
    if(ctx->fail) return -1;
    memset(out,0,sizeof(*out));
    out->count=2; out->ttl_seconds=120;
    out->families[0]=NF_RULE_AF_IPV4;
    out->addresses[0][0]=203;out->addresses[0][1]=0;
    out->addresses[0][2]=113;out->addresses[0][3]=8;
    out->families[1]=NF_RULE_AF_IPV6;
    out->addresses[1][0]=0x20;out->addresses[1][1]=0x01;
    out->addresses[1][2]=0x0d;out->addresses[1][3]=0xb8;
    out->addresses[1][15]=8;
    return 0;
}

static void unapproved_name_never_resolves(void) {
    nf_domain_list list;nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"*.example.com")==NF_DOMAIN_OK);
    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    fake_ctx ctx={.expected="evil.test"};
    assert(nf_dns_observation_apply(&list,"evil.test",1000,resolver,&ctx,&set)==
           NF_DNS_OBSERVATION_NOT_ALLOWED);
    assert(ctx.calls==0 && set.count==0);
    nf_dynamic_ipset_free(&set);nf_domain_list_free(&list);
}

static void wildcard_observation_is_independently_resolved(void) {
    nf_domain_list list;nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"*.example.com")==NF_DOMAIN_OK);
    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    fake_ctx ctx={.expected="www.example.com"};
    assert(nf_dns_observation_apply(&list,"www.example.com",1000,
                                    resolver,&ctx,&set)==
           NF_DNS_OBSERVATION_OK);
    assert(ctx.calls==1 && set.count==2);
    assert(set.items[0].domain_index==0 && set.items[1].domain_index==0);
    nf_dynamic_ipset_free(&set);nf_domain_list_free(&list);
}

static void multiple_wildcard_hosts_merge_until_ttl(void) {
    nf_domain_list list;nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"*.example.com")==NF_DOMAIN_OK);
    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    fake_ctx a={.expected="a.example.com"};
    assert(nf_dns_observation_apply(&list,"a.example.com",1000,
                                    resolver,&a,&set)==NF_DNS_OBSERVATION_OK);
    /* Same resolver data should coalesce, not duplicate. */
    fake_ctx b={.expected="b.example.com"};
    assert(nf_dns_observation_apply(&list,"b.example.com",2000,
                                    resolver,&b,&set)==NF_DNS_OBSERVATION_OK);
    assert(set.count==2);
    assert(set.items[0].expires_at_ms==122000);
    nf_dynamic_ipset_free(&set);nf_domain_list_free(&list);
}

static void resolver_failure_does_not_modify_set(void) {
    nf_domain_list list;nf_domain_list_init(&list);
    assert(nf_domain_list_add(&list,"example.com")==NF_DOMAIN_OK);
    nf_dynamic_ipset set;nf_dynamic_ipset_init(&set);
    fake_ctx ctx={.expected="example.com",.fail=1};
    assert(nf_dns_observation_apply(&list,"example.com",1000,
                                    resolver,&ctx,&set)==
           NF_DNS_OBSERVATION_RESOLVE_FAILED);
    assert(set.count==0);
    nf_dynamic_ipset_free(&set);nf_domain_list_free(&list);
}

int main(void) {
    unapproved_name_never_resolves();
    wildcard_observation_is_independently_resolved();
    multiple_wildcard_hosts_merge_until_ttl();
    resolver_failure_does_not_modify_set();
    puts("dns observation tests: PASS");
    return 0;
}
