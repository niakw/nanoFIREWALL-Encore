#include "domain_ip_database.h"
#include <stdlib.h>
#include <string.h>

static int exact_selector(const nf_domain_list *list,const char *name) {
    for (size_t i=0;i<list->count;++i)
        if (!strcmp(list->items[i],name)) return 1;
    return 0;
}

/* Compact only the generated suffix after local selector matching.
 * Every rule in this suffix has the same action and match dimensions
 * other than destination. The union of selected addresses is unchanged. */
static int compare_cidr_rules(const void *left,const void *right) {
    const nf_cidr *a=&((const nf_filter_rule *)left)->destination;
    const nf_cidr *b=&((const nf_filter_rule *)right)->destination;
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
    if(a->family!=b->family||a->prefix_length!=b->prefix_length||a->prefix_length<=1)return 0;
    unsigned bit=a->prefix_length-1u;
    size_t byte=bit/8u;unsigned mask=1u<<(7u-bit%8u);
    if((a->address[byte]&mask)||!(b->address[byte]&mask))return 0;
    nf_cidr parent=*a;
    --parent.prefix_length;
    if(!cidr_contains(&parent,b))return 0;
    *a=parent;
    return 1;
}
static void compact_base_suffix(nf_rule_set *set,size_t start) {
    if(set->rule_count<=start+1u)return;
    qsort(set->rules+start,set->rule_count-start,sizeof(*set->rules),compare_cidr_rules);
    size_t out=start;
    for(size_t i=start;i<set->rule_count;++i) {
        nf_filter_rule rule=set->rules[i];
        if(out>start&&cidr_contains(&set->rules[out-1].destination,&rule.destination))continue;
        set->rules[out++]=rule;
        while(out>start+1u&&merge_siblings(&set->rules[out-2].destination,&set->rules[out-1].destination))--out;
    }
    set->rule_count=out;
}

int nf_domain_ip_apply(nf_firewall_policy *p,const char *data,size_t size) {
    static const char header[]="# nanoFirewall domain-ip v1\n";
    if (!p || !data || size<sizeof(header)-1 || size>NF_CONFIG_MAX_BYTES ||
        memchr(data,0,size) || memcmp(data,header,sizeof(header)-1)) return -1;
    int deny=p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT;
    if (!deny && p->runtime.mode!=NF_MODE_BLOCK_INTERNET_EXCEPT) return -1;
    const nf_domain_list *names=deny?&p->deny_domains:&p->allow_domains;
    nf_domain_list seeded;
    nf_domain_list_init(&seeded);
    for (size_t i=0;i<p->base_dns_names.count;++i)
        if (nf_domain_list_add(&seeded,p->base_dns_names.items[i])!=NF_DOMAIN_OK) {
            nf_domain_list_free(&seeded);return -1;
        }
    nf_rule_set candidate;
    nf_rule_set_init(&candidate,p->filters.default_in,p->filters.default_out);
    for (size_t i=0;i<p->filters.rule_count;++i)
        if (nf_rule_set_add(&candidate,&p->filters.rules[i])!=NF_RULE_OK) goto fail;
    size_t pos=sizeof(header)-1;
    while (pos<size) {
        char row[512];
        size_t start=pos;
        while (pos<size && data[pos]!='\n') ++pos;
        size_t n=pos-start;
        if (pos==size || !n || n>=sizeof(row)) goto fail;
        ++pos;
        memcpy(row,data+start,n);row[n]=0;
        char *name=strchr(row,'\t');
        if (!name) goto fail;
        *name++=0;
        char *cidr=strchr(name,'\t');
        if (!cidr) goto fail;
        *cidr++=0;
        if (!*name || strchr(cidr,'\t')) goto fail;
        int provider=!strcmp(row,"provider");
        if (!provider && strcmp(row,"dns")) goto fail;
        /* Repository-owned provider prefixes are deny-only and selected by
         * an exact INI selector; ownership validation occurs in the collector. */
        if (provider && !deny) goto fail;
        if (!provider && strchr(name,'*')) goto fail;
        nf_domain_list checked;
        nf_domain_list_init(&checked);
        nf_domain_result valid=nf_domain_list_add(&checked,name);
        nf_domain_list_free(&checked);
        if (valid!=NF_DOMAIN_OK) goto fail;
        nf_filter_rule r={0};
        if (nf_parse_cidr(cidr,&r.destination)!=NF_RULE_OK || r.destination.any ||
            !r.destination.prefix_length) goto fail;
        if (!provider && r.destination.prefix_length!=(r.destination.family==NF_RULE_AF_IPV4?32:128)) goto fail;
        if (!(provider?exact_selector(names,name):nf_policy_base_domain_selected(p,name))) continue;
        if (!provider) {
            nf_domain_result added=nf_domain_list_add(&seeded,name);
            if (added!=NF_DOMAIN_OK && added!=NF_DOMAIN_DUPLICATE) goto fail;
        }
        r.action=deny?NF_ACTION_DENY:NF_ACTION_ALLOW;
        r.direction=NF_DIR_OUT;r.family=r.destination.family;r.protocol=NF_PROTO_ANY;
        r.source.any=1;r.source.family=NF_RULE_AF_ANY;
        r.source_ports.any=1;r.destination_ports.any=1;r.any_interface=1;
        int duplicate=0;
        for (size_t i=p->filters.rule_count;i<candidate.rule_count;++i) {
            const nf_filter_rule *q=&candidate.rules[i];
            if (q->action==r.action && q->direction==r.direction &&
                q->destination.family==r.destination.family &&
                q->destination.prefix_length==r.destination.prefix_length &&
                !memcmp(q->destination.address,r.destination.address,16)) { duplicate=1;break; }
        }
        if (!duplicate && nf_rule_set_add(&candidate,&r)!=NF_RULE_OK) goto fail;
    }
    compact_base_suffix(&candidate,p->filters.rule_count);
    size_t base_count=candidate.rule_count-p->filters.rule_count;
    nf_cidr *base_cidrs=base_count?calloc(base_count,sizeof(*base_cidrs)):NULL;
    if(base_count&&!base_cidrs)goto fail;
    for(size_t i=0;i<base_count;++i)
        base_cidrs[i]=candidate.rules[p->filters.rule_count+i].destination;
    p->base_rule_start=p->filters.rule_count;
    nf_rule_set_free(&p->filters);p->filters=candidate;
    free(p->base_cidrs);p->base_cidrs=base_cidrs;
    p->base_cidr_count=base_count;p->base_cidr_capacity=base_count;
    nf_domain_list_free(&p->base_dns_names);p->base_dns_names=seeded;return 0;
fail:
    nf_domain_list_free(&seeded);nf_rule_set_free(&candidate);return -1;
}
