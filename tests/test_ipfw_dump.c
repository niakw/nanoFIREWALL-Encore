#include "../src/ipfw_dump.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

enum { CFG=32, CTLV=16, ENTRY=32 };

static void put16(uint8_t *p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static void put32(uint8_t *p,uint32_t v){
    p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);
    p[2]=(uint8_t)(v>>16);p[3]=(uint8_t)(v>>24);
}

static size_t build(uint8_t *b,size_t cap) {
    size_t total=CFG+CTLV+2*ENTRY;
    assert(cap>=total);memset(b,0,total);
    put32(b+8,0xa5a5a5a5u);
    put32(b+16,NF_IPFW_DUMP_CFG_STATIC);
    put32(b+20,(uint32_t)total);

    size_t list=CFG;
    put16(b+list,3);
    put32(b+list+4,(uint32_t)(CTLV+2*ENTRY));
    put32(b+list+8,2);

    for(unsigned i=0;i<2;++i){
        size_t e=CFG+CTLV+i*ENTRY;
        put16(b+e,7);put32(b+e+4,ENTRY);
        size_t r=e+8;
        put16(b+r+0,0);put16(b+r+2,1);
        b[r+6]=(uint8_t)(i?30:29);
        b[r+7]=0;
        put32(b+r+8,10000u+i*10u);
        put32(b+r+12,0xdead0000u+i); /* kernel id ignored */
        b[r+16]=(uint8_t)(10+i); /* one synthetic instruction word */
    }
    return total;
}

static void parses_counts_and_views(void) {
    uint8_t b[256];size_t n=build(b,sizeof(b));
    nf_ipfw_dump_rule_view views[4];nf_ipfw_dump dump;
    assert(nf_ipfw_dump_parse(b,n,views,4,&dump)==NF_IPFW_DUMP_OK);
    assert(dump.enabled_set_mask==0xa5a5a5a5u);
    assert(dump.rule_count==2);
    assert(nf_ipfw_dump_count_set(&dump,29)==1);
    assert(nf_ipfw_dump_count_set(&dump,30)==1);
    const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(&dump,30,10010);
    assert(r&&r->cmd_len==1&&r->command_bytes==4&&r->commands[0]==11);
}

static void corruption_fails_closed(void) {
    uint8_t b[256];size_t n=build(b,sizeof(b));
    nf_ipfw_dump_rule_view views[4];nf_ipfw_dump dump;

    uint8_t c[256];memcpy(c,b,n);put32(c+20,(uint32_t)(n+8));
    assert(nf_ipfw_dump_parse(c,n,views,4,&dump)==NF_IPFW_DUMP_BAD_HEADER);

    memcpy(c,b,n);put32(c+CFG+4,15);
    assert(nf_ipfw_dump_parse(c,n,views,4,&dump)==NF_IPFW_DUMP_BAD_TLV);

    memcpy(c,b,n);size_t first=CFG+CTLV;put16(c+first+8+2,0);
    assert(nf_ipfw_dump_parse(c,n,views,4,&dump)==NF_IPFW_DUMP_BAD_RULE);

    assert(nf_ipfw_dump_parse(b,n,views,1,&dump)==NF_IPFW_DUMP_CAPACITY);
}

static void counters_and_extra_sections_are_rejected(void) {
    uint8_t b[256];size_t n=build(b,sizeof(b));
    nf_ipfw_dump_rule_view views[4];nf_ipfw_dump dump;
    put32(b+16,NF_IPFW_DUMP_CFG_STATIC|4u);
    assert(nf_ipfw_dump_parse(b,n,views,4,&dump)==
           NF_IPFW_DUMP_UNSUPPORTED_FLAGS);
}

static void parses_real_counter_layout(void) {
    uint8_t b[256],c[256];size_t n=build(b,sizeof(b));
    memset(c,0,sizeof(c));memcpy(c,b,48);
    put32(c+16,5);put32(c+20,(uint32_t)(n+48));put32(c+36,16+112);
    for(unsigned i=0;i<2;++i){
        size_t e=48+i*56;memcpy(c+e,b+48+i*32,8);put32(c+e+4,56);
        put16(c+e+8,24);put32(c+e+12,123);put32(c+e+16,7+i);
        put32(c+e+20,1);put32(c+e+24,1024);
        memcpy(c+e+32,b+48+i*32+8,24);
    }
    nf_ipfw_dump_rule_view v[4];nf_ipfw_dump d;
    assert(nf_ipfw_dump_parse_counters(c,n+48,v,4,&d)==NF_IPFW_DUMP_OK);
    assert(v[0].has_counters&&v[0].packets==((1ull<<32)+7)&&v[0].bytes==1024&&v[0].last_match==123);
    assert(nf_ipfw_dump_parse(c,n+48,v,4,&d)==NF_IPFW_DUMP_UNSUPPORTED_FLAGS);
    put16(c+56,16);
    assert(nf_ipfw_dump_parse_counters(c,n+48,v,4,&d)==NF_IPFW_DUMP_BAD_RULE);
}
static void rejects_foreign_chain_and_enabled_staging(void) {
    nf_ipfw_dump_rule_view v[4]={{.set=30,.rule_number=10000},{.set=29,.rule_number=10000},{.set=31,.rule_number=65535}};
    nf_ipfw_dump d={.rules=v,.rule_count=3,.enabled_set_mask=(1u<<30)};
    assert(nf_ipfw_dump_owned_chain(&d,30,29,31,65535));
    d.enabled_set_mask|=1u<<29;
    assert(!nf_ipfw_dump_owned_chain(&d,30,29,31,65535));
    d.enabled_set_mask=1u<<30;
    v[1].set=0;
    assert(!nf_ipfw_dump_owned_chain(&d,30,29,31,65535));
    v[1].set=29;v[2].rule_number=65534;
    assert(!nf_ipfw_dump_owned_chain(&d,30,29,31,65535));
    v[2].rule_number=65535;d.rule_count=4;v[3]=v[2];
    assert(!nf_ipfw_dump_owned_chain(&d,30,29,31,65535));
}
int main(void){
    rejects_foreign_chain_and_enabled_staging();
    parses_real_counter_layout();
    parses_counts_and_views();
    corruption_fails_closed();
    counters_and_extra_sections_are_rejected();
    puts("ipfw dump parser tests: PASS");
    return 0;
}
