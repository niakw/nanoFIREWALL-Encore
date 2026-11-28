#include "traffic_trace.h"
#include <string.h>
static uint16_t be16(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
int nf_traffic_decode(const uint8_t *p,size_t n,unsigned dlt,nf_direction dir,nf_traffic_packet *o){
    if(!p||!o||(dir!=NF_DIR_IN&&dir!=NF_DIR_OUT))return -1;
    memset(o,0,sizeof(*o));o->flow.direction=dir;
    if(dlt==1){
        if(n<14)return -1;
        unsigned type=be16(p+12);p+=14;n-=14;
        for(unsigned v=0;v<2&&(type==0x8100||type==0x88a8);++v){
            if(n<4)return -1;
            type=be16(p+2);p+=4;n-=4;
        }
        if(type!=0x0800&&type!=0x86dd)return -1;
    }else if(dlt==0){if(n<4)return -1;p+=4;n-=4;}
    else if(dlt!=12)return -1;
    if(!n)return -1;
    size_t off=0;unsigned proto=0;int fragment=0;
    if((p[0]>>4)==4){
        if(n<20)return -1;
        off=(p[0]&15u)*4u;size_t total=be16(p+2);
        if(off<20||off>n||total<off)return -1;
        if(n>total)n=total;
        o->flow.family=NF_RULE_AF_IPV4;memcpy(o->flow.source,p+12,4);memcpy(o->flow.destination,p+16,4);
        proto=p[9];fragment=(be16(p+6)&0x1fffu)!=0;
    }else if((p[0]>>4)==6){
        if(n<40)return -1;
        size_t total=40u+be16(p+4);if(n>total)n=total;
        o->flow.family=NF_RULE_AF_IPV6;memcpy(o->flow.source,p+8,16);memcpy(o->flow.destination,p+24,16);
        off=40;proto=p[6];
        for(unsigned k=0;k<8&&(proto==0||proto==43||proto==44||proto==60||proto==51);++k){
            if(n-off<8)return -1;
            size_t ext=proto==44?8u:proto==51?((size_t)p[off+1]+2u)*4u:((size_t)p[off+1]+1u)*8u;
            if(ext>n-off)return -1;
            if(proto==44&&(be16(p+off+2)&0xfff8u))fragment=1;
            proto=p[off];off+=ext;if(fragment)break;
        }
    }else return -1;
    o->flow.protocol=(nf_protocol)proto;
    if(!fragment&&(proto==6||proto==17)&&n-off>=4){
        o->ports_known=1;o->flow.source_port=be16(p+off);o->flow.destination_port=be16(p+off+2);
        if(proto==17&&n-off>=8&&(o->flow.source_port==53||o->flow.destination_port==53)){
            size_t udp=be16(p+off+4);if(udp>=8&&udp<=n-off){o->dns=p+off+8;o->dns_size=udp-8;}
        }
    }
    return 0;
}
int nf_traffic_dns_name(const uint8_t *p,size_t n,char *out,size_t cap,uint16_t *qtype){
    if(!p||!out||!qtype||n<17||cap<2||be16(p+4)!=1)return -1;
    size_t pos=12,used=0;
    while(pos<n){
        unsigned len=p[pos++];if(!len)break;
        if(len>63||len>n-pos||used+len+(used?1u:0u)>=cap)return -1;
        if(used)out[used++]='.';
        for(unsigned i=0;i<len;++i){unsigned c=p[pos++];if(c>='A'&&c<='Z')c+=32;
            if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'))return -1;
            out[used++]=(char)c;}
    }
    if(!used||pos>n||p[pos-1]!=0||n-pos<4||be16(p+pos+2)!=1)return -1;
    out[used]=0;*qtype=be16(p+pos);return 0;
}
static int cidr(const nf_cidr *c,nf_rule_family family,const uint8_t *ip){
    if(c->any)return 1;
    if(c->family!=family||c->prefix_length>(family==NF_RULE_AF_IPV4?32u:128u))return 0;
    size_t bytes=c->prefix_length/8;unsigned rem=c->prefix_length%8;
    return !memcmp(c->address,ip,bytes)&&(!rem||!((c->address[bytes]^ip[bytes])&(0xffu<<(8-rem))));
}
static int rule(const nf_ipfw_plan_rule *r,const nf_traffic_packet *p,nf_action *action){
    int uncertain=0;
    for(size_t j=0;j<r->op_count;++j){
        const nf_ipfw_plan_op *o=&r->ops[j];const nf_flow *f=&p->flow;
        switch(o->opcode){
        case NF_IPFW_OP_DIRECTION:if(o->value.direction!=f->direction)return 0;break;
        case NF_IPFW_OP_FAMILY:if(o->value.family!=NF_RULE_AF_ANY&&o->value.family!=f->family)return 0;break;
        case NF_IPFW_OP_PROTOCOL:if(o->value.protocol!=NF_PROTO_ANY&&o->value.protocol!=f->protocol)return 0;break;
        case NF_IPFW_OP_SOURCE:if(!cidr(&o->value.cidr,f->family,f->source))return 0;break;
        case NF_IPFW_OP_DESTINATION:if(!cidr(&o->value.cidr,f->family,f->destination))return 0;break;
        case NF_IPFW_OP_SOURCE_PORT:case NF_IPFW_OP_DESTINATION_PORT:{
            if(o->value.ports.any)break;
            if(!p->ports_known){uncertain=1;break;}
            unsigned v=o->opcode==NF_IPFW_OP_SOURCE_PORT?f->source_port:f->destination_port;
            if(v<o->value.ports.first||v>o->value.ports.last)return 0;
            break;}
        case NF_IPFW_OP_INTERFACE:if(!f->interface_id)uncertain=1;else if(f->interface_id!=o->value.interface_id)return 0;break;
        case NF_IPFW_OP_ACTION:*action=o->value.action;return uncertain?-1:1;
        default:return -1;
        }
    }
    return -1;
}
nf_action nf_traffic_expected(const nf_ipfw_table_plan *t,const nf_traffic_packet *p,uint16_t *number){
    if(!t||!p||!number)return 0;
    *number=0;int table_done=!t->count;
    for(size_t i=0;i<=t->fixed.count;++i){
        if(!table_done&&(i==t->fixed.count||t->fixed.rules[i].rule_number>t->lookup_number)){
            table_done=1;
            const uint8_t *ip=p->flow.direction==NF_DIR_OUT?p->flow.destination:p->flow.source;
            for(size_t j=0;j<t->count;++j)if(cidr(&t->entries[j],p->flow.family,ip)){
                *number=(uint16_t)(t->lookup_number+(p->flow.direction==NF_DIR_IN));return t->action;}
        }
        if(i==t->fixed.count)break;
        nf_action a=0;int match=rule(&t->fixed.rules[i],p,&a);
        if(match<0)return 0;
        if(match){*number=t->fixed.rules[i].rule_number;return a;}
    }
    return 0;
}
