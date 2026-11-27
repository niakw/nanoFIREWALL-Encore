#include "../src/dns_packet.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put16(uint8_t *p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void put32(uint8_t *p,uint32_t v){
    p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);
    p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;
}
static size_t name(uint8_t *p,const char *s){
    size_t out=0;const char *cur=s;
    while(*cur){
        const char *dot=strchr(cur,'.');
        size_t n=dot?(size_t)(dot-cur):strlen(cur);
        p[out++]=(uint8_t)n;memcpy(p+out,cur,n);out+=n;
        if(!dot)
            break;
        cur=dot+1;
    }
    p[out++]=0;return out;
}
static size_t question(uint8_t *p,const char *host,uint16_t type){
    size_t n=name(p,host);put16(p+n,type);put16(p+n+2,1);return n+4;
}

static void query_builder_normalizes_name(void){
    uint8_t q[512];size_t n=0;
    assert(nf_dns_build_query("WWW.Example.COM.",1,0x1234,q,sizeof(q),&n)==
           NF_DNS_PACKET_OK);
    assert(n>12&&q[0]==0x12&&q[1]==0x34);
    assert(q[12]==3&&memcmp(q+13,"www",3)==0);
    assert(nf_dns_build_query("bad/name",1,1,q,sizeof(q),&n)==
           NF_DNS_PACKET_BAD_NAME);
}

static size_t response_cname(uint8_t *p){
    memset(p,0,1024);
    put16(p,0x4321);put16(p+2,0x8180);put16(p+4,1);put16(p+6,3);
    size_t o=12;o+=question(p+o,"www.example.com",1);

    /* www.example.com CNAME edge.example.net, owner compressed to question. */
    p[o++]=0xc0;p[o++]=0x0c;put16(p+o,5);put16(p+o+2,1);put32(p+o+4,30);
    size_t rdlen_pos=o+8;o+=10;size_t cn=name(p+o,"edge.example.net");
    put16(p+rdlen_pos,(uint16_t)cn);o+=cn;

    /* edge.example.net A 203.0.113.9 */
    o+=name(p+o,"edge.example.net");put16(p+o,1);put16(p+o+2,1);
    put32(p+o+4,60);put16(p+o+8,4);o+=10;
    p[o++]=203;p[o++]=0;p[o++]=113;p[o++]=9;

    /* unrelated A must never be admitted. */
    o+=name(p+o,"evil.example.org");put16(p+o,1);put16(p+o+2,1);
    put32(p+o+4,5);put16(p+o+8,4);o+=10;
    p[o++]=6;p[o++]=6;p[o++]=6;p[o++]=6;
    return o;
}

static void parser_follows_only_cname_chain_and_min_ttl(void){
    uint8_t packet[1024];size_t n=response_cname(packet);
    nf_dns_resolution r;
    assert(nf_dns_parse_resolution(packet,n,"WWW.Example.COM.",1,0x4321,&r)==
           NF_DNS_PACKET_OK);
    assert(r.count==1&&r.families[0]==NF_RULE_AF_IPV4);
    assert(r.addresses[0][0]==203&&r.addresses[0][3]==9);
    assert(r.ttl_seconds==30);
    assert(nf_dns_parse_resolution(packet,n,"other.example.com",1,0x4321,&r)==
           NF_DNS_PACKET_UNRELATED);
}

static void parser_rejects_rcode_and_compression_loop(void){
    uint8_t packet[1024];size_t n=response_cname(packet);
    packet[3]=(uint8_t)((packet[3]&0xf0u)|3u);
    nf_dns_resolution r;
    assert(nf_dns_parse_resolution(packet,n,"www.example.com",1,0x4321,&r)==
           NF_DNS_PACKET_RCODE);

    memset(packet,0,sizeof(packet));
    put16(packet,1);put16(packet+2,0x8180);put16(packet+4,1);
    packet[12]=0xc0;packet[13]=0x0c;
    put16(packet+14,1);put16(packet+16,1);
    assert(nf_dns_parse_resolution(packet,18,"x",1,1,&r)==
           NF_DNS_PACKET_MALFORMED);
}

static void parser_handles_ipv6(void){
    uint8_t p[512]={0};
    put16(p,7);put16(p+2,0x8180);put16(p+4,1);put16(p+6,1);
    size_t o=12;o+=question(p+o,"v6.example",28);
    p[o++]=0xc0;p[o++]=0x0c;put16(p+o,28);put16(p+o+2,1);
    put32(p+o+4,120);put16(p+o+8,16);o+=10;
    p[o]=0x20;p[o+1]=0x01;p[o+2]=0x0d;p[o+3]=0xb8;p[o+15]=1;o+=16;
    nf_dns_resolution r;
    assert(nf_dns_parse_resolution(p,o,"v6.example",28,7,&r)==NF_DNS_PACKET_OK);
    assert(r.count==1&&r.families[0]==NF_RULE_AF_IPV6&&r.ttl_seconds==120);
}

int main(void){
    query_builder_normalizes_name();
    parser_follows_only_cname_chain_and_min_ttl();
    parser_rejects_rcode_and_compression_loop();
    parser_handles_ipv6();
    puts("dns packet tests: PASS");
    return 0;
}
