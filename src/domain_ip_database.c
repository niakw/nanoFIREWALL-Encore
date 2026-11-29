#include "domain_ip_database.h"
#include <stdlib.h>
#include <string.h>

static int exact_selector(const nf_domain_list *list,const char *name) {
    for(size_t i=0;i<list->count;++i)
        if(!strcmp(list->items[i],name))return 1;
    return 0;
}
static int compare_cidrs(const void *left,const void *right) {
    const nf_cidr *a=left,*b=right;
    if(a->family!=b->family)return a->family<b->family?-1:1;
    int order=memcmp(a->address,b->address,16);
    if(order)return order;
    return (a->prefix_length>b->prefix_length)-(a->prefix_length<b->prefix_length);
}
static int cidr_contains(const nf_cidr *a,const nf_cidr *b) {
    if(a->family!=b->family||a->prefix_length>b->prefix_length)return 0;
    size_t bytes=a->prefix_length/8u;
    unsigned rem=a->prefix_length%8u;
    if(memcmp(a->address,b->address,bytes))return 0;
    return !rem||!((a->address[bytes]^b->address[bytes])&(0xffu<<(8u-rem)));
}
static int merge_siblings(nf_cidr *a,const nf_cidr *b) {
    if(a->family!=b->family||a->prefix_length!=b->prefix_length||a->prefix_length<=1u)return 0;
    unsigned bit=a->prefix_length-1u;
    size_t byte=bit/8u;unsigned mask=1u<<(7u-bit%8u);
    if((a->address[byte]&mask)||!(b->address[byte]&mask))return 0;
    nf_cidr parent=*a;--parent.prefix_length;
    if(!cidr_contains(&parent,b))return 0;
    *a=parent;return 1;
}
static void compact_cidrs(nf_cidr *items,size_t *count) {
    if(!items||!*count)return;
    qsort(items,*count,sizeof(*items),compare_cidrs);
    size_t out=0;
    for(size_t i=0;i<*count;++i){
        nf_cidr item=items[i];
        if(out&&cidr_contains(&items[out-1u],&item))continue;
        items[out++]=item;
        while(out>1u&&merge_siblings(&items[out-2u],&items[out-1u]))--out;
    }
    *count=out;
}
static int append_cidr(nf_cidr **items,size_t *count,size_t *capacity,const nf_cidr *cidr) {
    if(*count==*capacity){
        size_t next=*capacity?*capacity*2u:64u;
        if(next<*capacity||next>NF_DOMAIN_IP_DB_MAX_BYTES/sizeof(nf_cidr))
            next=NF_DOMAIN_IP_DB_MAX_BYTES/sizeof(nf_cidr);
        if(next<=*capacity)return -1;
        nf_cidr *p=realloc(*items,next*sizeof(*p));
        if(!p)return -1;
        *items=p;*capacity=next;
    }
    (*items)[(*count)++]=*cidr;return 0;
}

int nf_domain_ip_apply(nf_firewall_policy *p,const char *data,size_t size) {
    static const char header[]="# nanoFirewall domain-ip v1\n";
    if(!p||!data||size<sizeof(header)-1u||size>NF_DOMAIN_IP_DB_MAX_BYTES||
       memchr(data,0,size)||memcmp(data,header,sizeof(header)-1u))return -1;
    int deny=p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT;
    if(!deny&&p->runtime.mode!=NF_MODE_BLOCK_INTERNET_EXCEPT)return -1;
    const nf_domain_list *names=deny?&p->deny_domains:&p->allow_domains;

    nf_domain_list seeded;nf_domain_list_init(&seeded);
    nf_cidr *cidrs=NULL;size_t count=0,capacity=0;
    for(size_t i=0;i<p->base_dns_names.count;++i)
        if(nf_domain_list_add(&seeded,p->base_dns_names.items[i])!=NF_DOMAIN_OK)goto fail;
    size_t pos=sizeof(header)-1u;
    while(pos<size){
        char row[512];size_t start=pos;
        while(pos<size&&data[pos]!='\n')++pos;
        size_t n=pos-start;
        if(pos==size||!n||n>=sizeof(row))goto fail;
        ++pos;memcpy(row,data+start,n);row[n]=0;
        char *name=strchr(row,'\t');if(!name)goto fail;*name++=0;
        char *cidr_text=strchr(name,'\t');if(!cidr_text)goto fail;*cidr_text++=0;
        if(!*name||strchr(cidr_text,'\t'))goto fail;
        int provider=!strcmp(row,"provider");
        if(!provider&&strcmp(row,"dns"))goto fail;
        if(provider&&!deny)goto fail;
        if(!provider&&strchr(name,'*'))goto fail;

        nf_domain_list checked;nf_domain_list_init(&checked);
        nf_domain_result valid=nf_domain_list_add(&checked,name);
        nf_domain_list_free(&checked);
        if(valid!=NF_DOMAIN_OK)goto fail;

        nf_cidr cidr={0};
        if(nf_parse_cidr(cidr_text,&cidr)!=NF_RULE_OK||cidr.any||!cidr.prefix_length)goto fail;
        if(!provider&&cidr.prefix_length!=(cidr.family==NF_RULE_AF_IPV4?32u:128u))goto fail;
        if(!(provider?exact_selector(names,name):nf_policy_base_domain_selected(p,name)))continue;
        if(!provider){
            nf_domain_result added=nf_domain_list_add(&seeded,name);
            if(added!=NF_DOMAIN_OK&&added!=NF_DOMAIN_DUPLICATE)goto fail;
        }
        if(append_cidr(&cidrs,&count,&capacity,&cidr)!=0)goto fail;
    }

    compact_cidrs(cidrs,&count);
    if(count>NF_CIDR_TABLE_MAX_ENTRIES)goto fail;
    if(count){
        nf_cidr *exact=realloc(cidrs,count*sizeof(*exact));
        if(exact)cidrs=exact;
    }else{free(cidrs);cidrs=NULL;}
    p->base_rule_start=p->filters.rule_count;
    free(p->base_cidrs);p->base_cidrs=cidrs;
    p->base_cidr_count=count;p->base_cidr_capacity=count;
    nf_domain_list_free(&p->base_dns_names);p->base_dns_names=seeded;
    return 0;
fail:
    free(cidrs);nf_domain_list_free(&seeded);return -1;
}
