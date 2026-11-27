#include "rule_engine.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int valid_action(nf_action a){return a==NF_ACTION_ALLOW||a==NF_ACTION_DENY;}
static size_t family_bytes(nf_rule_family f){return f==NF_RULE_AF_IPV4?4u:f==NF_RULE_AF_IPV6?16u:0u;}

void nf_rule_set_init(nf_rule_set *set,nf_action in,nf_action out){
    if(!set)return;
    memset(set,0,sizeof(*set));
    set->default_in=valid_action(in)?in:NF_ACTION_DENY;
    set->default_out=valid_action(out)?out:NF_ACTION_DENY;
}
void nf_rule_set_free(nf_rule_set *set){
    if(!set)return;
    free(set->rules);
    memset(set,0,sizeof(*set));
}
nf_rule_result nf_rule_set_add(nf_rule_set *set,const nf_filter_rule *rule){
    if(!set||!rule)return NF_RULE_BAD_INPUT;
    if(!valid_action(rule->action))return NF_RULE_BAD_ACTION;
    if(set->rule_count>=NF_RULE_MAX_ENTRIES)return NF_RULE_TOO_MANY;
    if(rule->direction!=NF_DIR_IN&&rule->direction!=NF_DIR_OUT)return NF_RULE_BAD_DIRECTION;
    if(rule->family!=NF_RULE_AF_ANY&&rule->family!=NF_RULE_AF_IPV4&&rule->family!=NF_RULE_AF_IPV6)return NF_RULE_BAD_FAMILY;
    if(rule->protocol!=NF_PROTO_ANY&&rule->protocol!=NF_PROTO_TCP&&rule->protocol!=NF_PROTO_UDP&&rule->protocol!=NF_PROTO_ICMP&&rule->protocol!=NF_PROTO_ICMPV6)return NF_RULE_BAD_PROTOCOL;
    if(set->rule_count==set->rule_capacity){
        size_t next=set->rule_capacity?set->rule_capacity*2u:16u;
        if(next<set->rule_capacity||next>SIZE_MAX/sizeof(*set->rules))return NF_RULE_OOM;
        void *p=realloc(set->rules,next*sizeof(*set->rules));
        if(!p)return NF_RULE_OOM;
        set->rules=p;set->rule_capacity=next;
    }
    set->rules[set->rule_count++]=*rule;
    return NF_RULE_OK;
}
static int cidr_match(const nf_cidr *c,nf_rule_family family,const uint8_t addr[16]){
    if(c->any)return 1;
    if(c->family!=family)return 0;
    size_t bytes=family_bytes(family);unsigned bits=c->prefix_length;
    for(size_t i=0;i<bytes;++i){
        unsigned used=bits>=8?8u:bits;
        uint8_t mask=used?(uint8_t)(0xffu<<(8u-used)):0;
        if((addr[i]&mask)!=(c->address[i]&mask))return 0;
        bits=bits>used?bits-used:0;
    }
    return 1;
}
static int port_match(const nf_port_range *r,uint16_t port){return r->any||(port>=r->first&&port<=r->last);}
static int rule_match(const nf_filter_rule *r,const nf_flow *f){
    if(r->direction!=f->direction)return 0;
    if(r->family!=NF_RULE_AF_ANY&&r->family!=f->family)return 0;
    if(r->protocol!=NF_PROTO_ANY&&r->protocol!=f->protocol)return 0;
    if(!r->any_interface&&r->interface_id!=f->interface_id)return 0;
    if(!cidr_match(&r->source,f->family,f->source)||!cidr_match(&r->destination,f->family,f->destination))return 0;
    if((f->protocol==NF_PROTO_TCP||f->protocol==NF_PROTO_UDP)&&
       (!port_match(&r->source_ports,f->source_port)||!port_match(&r->destination_ports,f->destination_port)))return 0;
    return 1;
}
nf_action nf_rule_evaluate(const nf_rule_set *set,const nf_flow *flow,size_t *matched){
    if(matched)*matched=SIZE_MAX;
    if(!set||!flow)return NF_ACTION_DENY;
    for(size_t i=0;i<set->rule_count;++i)if(rule_match(&set->rules[i],flow)){
        if(matched)*matched=i;return set->rules[i].action;
    }
    return flow->direction==NF_DIR_IN?set->default_in:set->default_out;
}
nf_rule_result nf_parse_cidr(const char *text,nf_cidr *cidr){
    if(!text||!cidr)return NF_RULE_BAD_INPUT;
    memset(cidr,0,sizeof(*cidr));
    if(strcmp(text,"*")==0){cidr->any=1;cidr->family=NF_RULE_AF_ANY;return NF_RULE_OK;}
    char tmp[80];size_t n=strlen(text);if(n==0||n>=sizeof(tmp))return NF_RULE_BAD_CIDR;
    memcpy(tmp,text,n+1);char *slash=strchr(tmp,'/');if(!slash)return NF_RULE_BAD_CIDR;*slash++='\0';
    errno=0;char *end=NULL;unsigned long prefix=strtoul(slash,&end,10);
    if(errno||!end||*end!='\0')return NF_RULE_BAD_CIDR;
    if(inet_pton(AF_INET,tmp,cidr->address)==1){if(prefix>32)return NF_RULE_BAD_CIDR;cidr->family=NF_RULE_AF_IPV4;cidr->prefix_length=(uint8_t)prefix;}
    else if(inet_pton(AF_INET6,tmp,cidr->address)==1){if(prefix>128)return NF_RULE_BAD_CIDR;cidr->family=NF_RULE_AF_IPV6;cidr->prefix_length=(uint8_t)prefix;}
    else return NF_RULE_BAD_CIDR;
    size_t bytes=family_bytes(cidr->family);unsigned bits=cidr->prefix_length;
    for(size_t i=0;i<bytes;++i){unsigned used=bits>=8?8u:bits;uint8_t mask=used?(uint8_t)(0xffu<<(8u-used)):0;
        if((cidr->address[i]&~mask)!=0)return NF_RULE_BAD_CIDR;bits=bits>used?bits-used:0;}
    return NF_RULE_OK;
}
nf_rule_result nf_parse_port_range(const char *text,nf_port_range *range){
    if(!text||!range)return NF_RULE_BAD_INPUT;
    memset(range,0,sizeof(*range));if(strcmp(text,"*")==0){range->any=1;return NF_RULE_OK;}
    char tmp[32];size_t n=strlen(text);if(!n||n>=sizeof(tmp))return NF_RULE_BAD_PORT;memcpy(tmp,text,n+1);
    char *dash=strchr(tmp,'-');char *end=NULL;errno=0;unsigned long first=strtoul(tmp,&end,10);
    if(errno||first>65535)return NF_RULE_BAD_PORT;
    unsigned long last=first;
    if(dash){if(end!=dash)return NF_RULE_BAD_PORT;errno=0;last=strtoul(dash+1,&end,10);if(errno||last>65535||last<first)return NF_RULE_BAD_PORT;}
    if(!end||*end!='\0')return NF_RULE_BAD_PORT;
    range->first=(uint16_t)first;range->last=(uint16_t)last;return NF_RULE_OK;
}
static char *trim(char *s){while(*s&&isspace((unsigned char)*s))++s;char *e=s+strlen(s);while(e>s&&isspace((unsigned char)e[-1]))*--e='\0';return s;}
nf_rule_result nf_parse_rule_line(const char *text,nf_filter_rule *r){
    if(!text||!r)return NF_RULE_BAD_INPUT;
    char buf[512];size_t n=strlen(text);if(!n||n>=sizeof(buf))return NF_RULE_BAD_INPUT;memcpy(buf,text,n+1);
    char *parts[9];size_t count=0;char *p=buf;
    while(count<9){parts[count++]=trim(p);char *comma=strchr(p,',');if(!comma)break;*comma='\0';p=comma+1;}
    if(count!=9||strchr(parts[8],','))return NF_RULE_BAD_INPUT;
    memset(r,0,sizeof(*r));
    if(strcmp(parts[0],"allow")==0)r->action=NF_ACTION_ALLOW;else if(strcmp(parts[0],"deny")==0)r->action=NF_ACTION_DENY;else return NF_RULE_BAD_ACTION;
    if(strcmp(parts[1],"in")==0)r->direction=NF_DIR_IN;else if(strcmp(parts[1],"out")==0)r->direction=NF_DIR_OUT;else return NF_RULE_BAD_DIRECTION;
    if(strcmp(parts[2],"*")==0)r->family=NF_RULE_AF_ANY;else if(strcmp(parts[2],"ipv4")==0)r->family=NF_RULE_AF_IPV4;else if(strcmp(parts[2],"ipv6")==0)r->family=NF_RULE_AF_IPV6;else return NF_RULE_BAD_FAMILY;
    if(strcmp(parts[3],"*")==0||strcmp(parts[3],"any")==0)r->protocol=NF_PROTO_ANY;else if(strcmp(parts[3],"tcp")==0)r->protocol=NF_PROTO_TCP;else if(strcmp(parts[3],"udp")==0)r->protocol=NF_PROTO_UDP;else if(strcmp(parts[3],"icmp")==0)r->protocol=NF_PROTO_ICMP;else if(strcmp(parts[3],"icmp6")==0)r->protocol=NF_PROTO_ICMPV6;else return NF_RULE_BAD_PROTOCOL;
    nf_rule_result x=nf_parse_cidr(parts[4],&r->source);if(x)return x;
    x=nf_parse_port_range(parts[5],&r->source_ports);if(x)return x;
    x=nf_parse_cidr(parts[6],&r->destination);if(x)return x;
    x=nf_parse_port_range(parts[7],&r->destination_ports);if(x)return x;
    if(strcmp(parts[8],"*")==0)r->any_interface=1;
    else {errno=0;char *end=NULL;unsigned long v=strtoul(parts[8],&end,10);if(errno||!end||*end!='\0'||v==0||v>UINT32_MAX)return NF_RULE_BAD_INTERFACE;r->interface_id=(uint32_t)v;}
    if(r->family!=NF_RULE_AF_ANY){
        if(!r->source.any&&r->source.family!=r->family)return NF_RULE_BAD_FAMILY;
        if(!r->destination.any&&r->destination.family!=r->family)return NF_RULE_BAD_FAMILY;
    }
    return NF_RULE_OK;
}
const char *nf_rule_result_name(nf_rule_result x){
    switch(x){case NF_RULE_OK:return"OK";case NF_RULE_BAD_INPUT:return"BAD_INPUT";case NF_RULE_BAD_ACTION:return"BAD_ACTION";case NF_RULE_BAD_DIRECTION:return"BAD_DIRECTION";case NF_RULE_BAD_FAMILY:return"BAD_FAMILY";case NF_RULE_BAD_PROTOCOL:return"BAD_PROTOCOL";case NF_RULE_BAD_CIDR:return"BAD_CIDR";case NF_RULE_BAD_PORT:return"BAD_PORT";case NF_RULE_BAD_INTERFACE:return"BAD_INTERFACE";case NF_RULE_TOO_MANY:return"TOO_MANY";case NF_RULE_OOM:return"OOM";default:return"UNKNOWN";}
}
