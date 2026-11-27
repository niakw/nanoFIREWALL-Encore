#include "../src/dynamic_ipset.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void addr4(uint8_t out[16], unsigned a, unsigned b,
                  unsigned c, unsigned d) {
    memset(out,0,16);out[0]=(uint8_t)a;out[1]=(uint8_t)b;
    out[2]=(uint8_t)c;out[3]=(uint8_t)d;
}

static void replace_is_atomic_and_ttl_bounded(void) {
    nf_dynamic_ipset set; nf_dynamic_ipset_init(&set);
    nf_rule_family families[2]={NF_RULE_AF_IPV4,NF_RULE_AF_IPV4};
    uint8_t addresses[2][16];
    addr4(addresses[0],1,1,1,1);addr4(addresses[1],1,0,0,1);

    assert(nf_dynamic_ipset_replace(&set,3,1000,7200,
        families,addresses,2)==NF_DYNAMIC_IP_OK);
    assert(set.count==2);
    assert(set.items[0].expires_at_ms==1000+
           (uint64_t)NF_DYNAMIC_TTL_MAX_SECONDS*1000u);
    assert(nf_dynamic_ipset_contains(&set,3,NF_RULE_AF_IPV4,
        addresses[0],2000));

    uint8_t next[1][16];addr4(next[0],8,8,8,8);
    nf_rule_family f=NF_RULE_AF_IPV4;
    assert(nf_dynamic_ipset_replace(&set,3,5000,60,&f,next,1)==
           NF_DYNAMIC_IP_OK);
    assert(set.count==1);
    assert(!nf_dynamic_ipset_contains(&set,3,NF_RULE_AF_IPV4,
        addresses[0],5001));
    assert(nf_dynamic_ipset_contains(&set,3,NF_RULE_AF_IPV4,
        next[0],5001));
    nf_dynamic_ipset_free(&set);
}

static void ttl_zero_removes_only_one_domain(void) {
    nf_dynamic_ipset set; nf_dynamic_ipset_init(&set);
    nf_rule_family f=NF_RULE_AF_IPV4;
    uint8_t a[1][16],b[1][16];addr4(a[0],1,1,1,1);addr4(b[0],8,8,8,8);
    assert(nf_dynamic_ipset_replace(&set,1,0,60,&f,a,1)==NF_DYNAMIC_IP_OK);
    assert(nf_dynamic_ipset_replace(&set,2,0,60,&f,b,1)==NF_DYNAMIC_IP_OK);
    assert(set.count==2);
    assert(nf_dynamic_ipset_replace(&set,1,100,0,NULL,NULL,0)==NF_DYNAMIC_IP_OK);
    assert(set.count==1&&set.items[0].domain_index==2);
    nf_dynamic_ipset_free(&set);
}

static void expiration_is_fail_closed(void) {
    nf_dynamic_ipset set; nf_dynamic_ipset_init(&set);
    nf_rule_family f=NF_RULE_AF_IPV4;
    uint8_t a[1][16];addr4(a[0],9,9,9,9);
    assert(nf_dynamic_ipset_replace(&set,1,1000,1,&f,a,1)==NF_DYNAMIC_IP_OK);
    assert(nf_dynamic_ipset_contains(&set,1,f,a[0],1999));
    assert(!nf_dynamic_ipset_contains(&set,1,f,a[0],2000));
    nf_dynamic_ipset_expire(&set,2000);
    assert(set.count==0);
    nf_dynamic_ipset_free(&set);
}

static void duplicates_do_not_consume_capacity(void) {
    nf_dynamic_ipset set; nf_dynamic_ipset_init(&set);
    nf_rule_family f[2]={NF_RULE_AF_IPV4,NF_RULE_AF_IPV4};
    uint8_t a[2][16];addr4(a[0],4,4,4,4);memcpy(a[1],a[0],16);
    assert(nf_dynamic_ipset_replace(&set,5,0,60,f,a,2)==NF_DYNAMIC_IP_OK);
    assert(set.count==1);
    nf_dynamic_ipset_free(&set);
}

int main(void) {
    replace_is_atomic_and_ttl_bounded();
    ttl_zero_removes_only_one_domain();
    expiration_is_fail_closed();
    duplicates_do_not_consume_capacity();
    puts("dynamic ipset tests: PASS");
    return 0;
}
