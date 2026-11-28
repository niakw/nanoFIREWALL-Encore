#include "active_base.h"
#include "third_party/sha256/sha256.h"
#include <stdlib.h>
#include <string.h>

/* NFA1: magic[4], mode[1], reserved[3], CIDR count[4], name count[4],
 * SHA256(list)[32], SHA256(db)[32], SHA256(header[0..79]+body)[32].
 * Body: sorted canonical CIDRs (family,prefix,address[16]), then exact
 * selected DNS names (length byte, bytes). All integers little-endian. */
#define HEADER 112u
#define KEY 18u
static uint32_t get32(const unsigned char *p){
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void put32(unsigned char *p,uint32_t x){
    for(unsigned i=0;i<4;++i)p[i]=(unsigned char)(x>>(8*i));
}
static void hash(const void *p,size_t n,unsigned char out[32]){
    SHA256_CTX c;sha256_init(&c);sha256_update(&c,p,n);sha256_final(&c,out);
}
static void content_hash(const unsigned char *p,size_t n,unsigned char out[32]){
    SHA256_CTX c;sha256_init(&c);sha256_update(&c,p,80);
    sha256_update(&c,p+HEADER,n-HEADER);sha256_final(&c,out);
}
static int listmode(nf_mode m){return m==NF_MODE_ALLOW_INTERNET_EXCEPT||m==NF_MODE_BLOCK_INTERNET_EXCEPT;}
static int valid_key(const unsigned char *k){
    unsigned bits=k[0]==4?32u:k[0]==6?128u:0u;
    if(!bits||!k[1]||k[1]>bits)return 0;
    for(unsigned i=k[1];i<128;++i)if(k[2+i/8]&(1u<<(7-i%8)))return 0;
    return 1;
}
static int order(const unsigned char *a,const unsigned char *b){
    if(a[0]!=b[0])return a[0]<b[0]?-1:1;
    int c=memcmp(a+2,b+2,16);if(c)return c;
    return (a[1]>b[1])-(a[1]<b[1]);
}
int nf_active_base_matches(nf_mode mode,const char *list,size_t ln,const char *db,size_t dn,const void *data,size_t n){
    if(!listmode(mode)||!list||!ln||!db||!dn||!data||n<HEADER||n>NF_ACTIVE_BASE_MAX)return 0;
    const unsigned char *p=data;unsigned char digest[32];
    if(memcmp(p,"NFA1",4)||p[4]!=(unsigned char)mode||p[5]||p[6]||p[7]||
       get32(p+8)>NF_RULE_MAX_ENTRIES||get32(p+12)>NF_DOMAIN_MAX_ENTRIES||
       get32(p+8)>(n-HEADER)/KEY)return 0;
    hash(list,ln,digest);if(memcmp(digest,p+16,32))return 0;
    hash(db,dn,digest);if(memcmp(digest,p+48,32))return 0;
    content_hash(p,n,digest);return !memcmp(digest,p+80,32);
}
static int encode_rule(const nf_filter_rule *r,nf_action action,unsigned char *k){
    if(r->action!=action||r->direction!=NF_DIR_OUT||r->family!=r->destination.family||
       r->protocol!=NF_PROTO_ANY||!r->source.any||!r->source_ports.any||!r->destination_ports.any||
       !r->any_interface||r->destination.any)return 0;
    k[0]=(unsigned char)r->family;k[1]=r->destination.prefix_length;
    memcpy(k+2,r->destination.address,16);return valid_key(k);
}
int nf_active_base_encode(const nf_firewall_policy *p,const char *list,size_t ln,const char *db,size_t dn,char **out,size_t *size){
    if(!p||!out||!size||!listmode(p->runtime.mode)||!list||!ln||!db||!dn||
       p->base_rule_start>p->filters.rule_count||p->filters.rule_count>NF_RULE_MAX_ENTRIES||
       p->base_dns_names.count>NF_DOMAIN_MAX_ENTRIES)return -1;
    size_t count=p->filters.rule_count-p->base_rule_start;
    size_t n=HEADER+count*KEY;
    for(size_t i=0;i<p->base_dns_names.count;++i){
        size_t len=strlen(p->base_dns_names.items[i]);
        if(!len||len>NF_DOMAIN_PATTERN_MAX||strchr(p->base_dns_names.items[i],'*')||n+1+len>NF_ACTIVE_BASE_MAX)return -1;
        n+=1+len;
    }
    if(n>NF_ACTIVE_BASE_MAX)return -1;
    unsigned char *b=calloc(1,n);if(!b)return -1;
    memcpy(b,"NFA1",4);b[4]=(unsigned char)p->runtime.mode;
    put32(b+8,(uint32_t)count);put32(b+12,(uint32_t)p->base_dns_names.count);
    hash(list,ln,b+16);hash(db,dn,b+48);
    nf_action action=p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_ACTION_DENY:NF_ACTION_ALLOW;
    size_t pos=HEADER;
    for(size_t i=0;i<count;++i,pos+=KEY)
        if(!encode_rule(&p->filters.rules[p->base_rule_start+i],action,b+pos)||
           (i&&order(b+pos-KEY,b+pos)>=0)){free(b);return -1;}
    for(size_t i=0;i<p->base_dns_names.count;++i){
        size_t len=strlen(p->base_dns_names.items[i]);b[pos++]=(unsigned char)len;
        memcpy(b+pos,p->base_dns_names.items[i],len);pos+=len;
    }
    content_hash(b,n,b+80);*out=(char *)b;*size=n;return 0;
}
int nf_active_base_decode(nf_firewall_policy *p,const char *list,size_t ln,const char *db,size_t dn,const void *data,size_t n){
    if(!p||!nf_active_base_matches(p->runtime.mode,list,ln,db,dn,data,n))return -1;
    const unsigned char *b=data;size_t count=get32(b+8),names=get32(b+12),pos=HEADER;
    if(count>NF_RULE_MAX_ENTRIES-p->filters.rule_count)return -1;
    nf_rule_set candidate;nf_rule_set_init(&candidate,p->filters.default_in,p->filters.default_out);
    nf_domain_list seeded={0};
    nf_cidr *cidrs=count?calloc(count,sizeof(*cidrs)):NULL;
    if(count&&!cidrs)return -1;
    for(size_t i=0;i<p->filters.rule_count;++i)
        if(nf_rule_set_add(&candidate,&p->filters.rules[i])!=NF_RULE_OK)goto fail;
    for(size_t i=0;i<count;++i,pos+=KEY){
        const unsigned char *k=b+pos;
        if(!valid_key(k)||(i&&order(k-KEY,k)>=0))goto fail;
        nf_filter_rule r={0};
        r.action=p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_ACTION_DENY:NF_ACTION_ALLOW;
        r.direction=NF_DIR_OUT;r.family=(nf_rule_family)k[0];r.destination.family=r.family;
        r.destination.prefix_length=k[1];memcpy(r.destination.address,k+2,16);
        r.source.any=1;r.source_ports.any=1;r.destination_ports.any=1;r.any_interface=1;
        if(nf_rule_set_add(&candidate,&r)!=NF_RULE_OK)goto fail;
        cidrs[i]=r.destination;
    }
    for(size_t i=0;i<names;++i){
        if(pos==n)goto fail;
        size_t len=b[pos++];
        if(!len||len>NF_DOMAIN_PATTERN_MAX||len>n-pos||memchr(b+pos,0,len)||memchr(b+pos,'*',len))goto fail;
        char name[NF_DOMAIN_PATTERN_MAX+1u];memcpy(name,b+pos,len);name[len]=0;pos+=len;
        if(nf_domain_list_add(&seeded,name)!=NF_DOMAIN_OK||strcmp(seeded.items[seeded.count-1],name))goto fail;
    }
    if(pos!=n)goto fail;
    p->base_rule_start=p->filters.rule_count;
    nf_rule_set_free(&p->filters);p->filters=candidate;
    free(p->base_cidrs);p->base_cidrs=cidrs;
    p->base_cidr_count=count;p->base_cidr_capacity=count;
    nf_domain_list_free(&p->base_dns_names);p->base_dns_names=seeded;
    p->domain_database_loaded=1;return 0;
fail:
    free(cidrs);nf_rule_set_free(&candidate);nf_domain_list_free(&seeded);return -1;
}
