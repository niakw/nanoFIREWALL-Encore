#include "custom_ip_cache.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int nf_public_ip(nf_rule_family f,const uint8_t a[16]) {
    if (!a) return 0;
    if (f==NF_RULE_AF_IPV4) {
        if (!a[0] || a[0]==10 || a[0]==127 || a[0]>=224 ||
            (a[0]==100 && (a[1]&192)==64) ||
            (a[0]==169 && a[1]==254) ||
            (a[0]==172 && (a[1]&240)==16) ||
            (a[0]==192 && (a[1]==168 || (a[1]==0 && (a[2]==0 || a[2]==2)) ||
                           (a[1]==88 && a[2]==99))) ||
            (a[0]==198 && (a[1]==18 || a[1]==19 || (a[1]==51 && a[2]==100))) ||
            (a[0]==203 && a[1]==0 && a[2]==113)) return 0;
        return 1;
    }
    if (f==NF_RULE_AF_IPV6) {
        if ((a[0]&0xe0)!=0x20 ||
            (a[0]==0x20 && a[1]==0x01 && (a[2]<2 || (a[2]==0x0d && a[3]==0xb8))) ||
            (a[0]==0x20 && a[1]==0x02) ||
            (a[0]==0x3f && a[1]==0xff)) return 0;
        return 1;
    }
    return 0;
}
const nf_domain_list *nf_custom_domains(const nf_firewall_policy *p) {
    if (!p) return NULL;
    if (p->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT) return &p->deny_domains;
    if (p->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT) return &p->allow_domains;
    return NULL;
}
static size_t exact_index(const nf_domain_list *names,const char *name) {
    for(size_t i=0;i<names->count;++i)
        if (!strchr(names->items[i],'*') && !strcmp(names->items[i],name)) return i;
    return SIZE_MAX;
}
int nf_custom_ip_load(const nf_firewall_policy *p,const char *data,size_t size,
                      uint64_t wall,uint64_t mono,nf_dynamic_ipset *out) {
    const nf_domain_list *names=nf_custom_domains(p);
    const size_t hdr=sizeof(NF_CUSTOM_IP_HEADER)-1;
    if (!names||!data||!out||out->count||size<hdr||size>NF_CUSTOM_IP_LIMIT||
        memchr(data,0,size)||memcmp(data,NF_CUSTOM_IP_HEADER,hdr)) return -1;
    nf_dynamic_ipset candidate;
    nf_dynamic_ipset_init(&candidate);
    size_t pos=hdr;
    while(pos<size) {
        char line[512];size_t start=pos;
        while(pos<size&&data[pos]!='\n')++pos;
        size_t n=pos-start;if(pos==size||!n||n>=sizeof(line))goto fail;
        ++pos;memcpy(line,data+start,n);line[n]=0;
        char *cidr=strchr(line,'\t');if(!cidr)goto fail;*cidr++=0;
        char *expiry=strchr(cidr,'\t');if(!expiry)goto fail;*expiry++=0;
        if (!*line||strchr(line,'*')||!*expiry||*expiry=='+'||*expiry=='-'||strchr(expiry,'\t'))goto fail;
        nf_domain_list tmp;nf_domain_list_init(&tmp);
        nf_domain_result valid=nf_domain_list_add(&tmp,line);nf_domain_list_free(&tmp);
        if(valid!=NF_DOMAIN_OK)goto fail;
        char *end=NULL;errno=0;unsigned long long until=strtoull(expiry,&end,10);
        if(errno||!end||*end)goto fail;
        nf_cidr ip;
        if(nf_parse_cidr(cidr,&ip)!=NF_RULE_OK||ip.any||
           ip.prefix_length!=(ip.family==NF_RULE_AF_IPV4?32:128)||
           !nf_public_ip(ip.family,ip.address))goto fail;
        size_t index=exact_index(names,line);
        if(index==SIZE_MAX||!nf_policy_custom_eligible(p,index)||wall<1577836800u||until<=wall||
           until-wall>NF_DYNAMIC_TTL_MAX_SECONDS)continue;
        uint8_t addresses[1][16];memcpy(addresses[0],ip.address,16);
        if(nf_dynamic_ipset_merge(&candidate,index,mono,(uint32_t)(until-wall),
                                   &ip.family,addresses,1)!=NF_DYNAMIC_IP_OK)goto fail;
    }
    nf_dynamic_ipset_free(out);*out=candidate;return 0;
fail:
    nf_dynamic_ipset_free(&candidate);return -1;
}
int nf_custom_ip_render(const nf_firewall_policy *p,const nf_dynamic_ipset *set,
                        uint64_t wall,uint64_t mono,char **out,size_t *size) {
    const nf_domain_list *names=nf_custom_domains(p);
    if(!names||!set||!out||!size||wall<1577836800u)return -1;
    char *buf=malloc(NF_CUSTOM_IP_LIMIT);if(!buf)return -1;
    size_t used=sizeof(NF_CUSTOM_IP_HEADER)-1;
    memcpy(buf,NF_CUSTOM_IP_HEADER,used);
    for(size_t i=0;i<set->count;++i) {
        const nf_dynamic_ip *e=&set->items[i];
        if(e->domain_index>=names->count||e->expires_at_ms<=mono)continue;
        const char *name=names->items[e->domain_index];
        if(!nf_policy_custom_eligible(p,e->domain_index)||
           !nf_public_ip(e->family,e->address))continue;
        uint64_t remain=(e->expires_at_ms-mono)/1000u;
        if(!remain||remain>NF_DYNAMIC_TTL_MAX_SECONDS)continue;
        char addr[INET6_ADDRSTRLEN];
        if(!inet_ntop(e->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6,e->address,addr,sizeof(addr)))goto fail;
        int n=snprintf(buf+used,NF_CUSTOM_IP_LIMIT-used,"%s\t%s/%u\t%llu\n",
                       name,addr,e->family==NF_RULE_AF_IPV4?32u:128u,
                       (unsigned long long)(wall+remain));
        if(n<0||(size_t)n>=NF_CUSTOM_IP_LIMIT-used)goto fail;
        used+=(size_t)n;
    }
    *out=buf;*size=used;return 0;
fail:
    free(buf);return -1;
}

/* Negative results are a separate, persistent exact-name inventory.
 * Never mistake a wildcard, malformed row, or partial file for a valid cache. */
int nf_custom_notfound_parse(const char *data,size_t size,nf_domain_list *out) {
    size_t pos=sizeof(NF_CUSTOM_NOTFOUND_HEADER)-1u;
    if(!data||!out||size<pos||size>NF_CUSTOM_IP_LIMIT||memchr(data,0,size)||
       memcmp(data,NF_CUSTOM_NOTFOUND_HEADER,pos))return -1;
    nf_domain_list candidate={0};
    while(pos<size){
        size_t start=pos;
        while(pos<size&&data[pos]!='\n')++pos;
        size_t n=pos-start;
        if(pos==size||!n||n>NF_DOMAIN_PATTERN_MAX)goto fail;
        char name[NF_DOMAIN_PATTERN_MAX+1u];
        memcpy(name,data+start,n);name[n]=0;++pos;
        if(strchr(name,'*')||nf_domain_list_add(&candidate,name)!=NF_DOMAIN_OK)goto fail;
    }
    nf_domain_list_free(out);*out=candidate;return 0;
fail:
    nf_domain_list_free(&candidate);return -1;
}
int nf_custom_notfound_render(const nf_domain_list *list,char **out,size_t *size) {
    if(!list||!out||!size)return -1;
    size_t n=sizeof(NF_CUSTOM_NOTFOUND_HEADER)-1u;
    for(size_t i=0;i<list->count;++i){
        size_t len=strlen(list->items[i]);
        if(!len||strchr(list->items[i],'*')||len+1u>NF_CUSTOM_IP_LIMIT-n)return -1;
        n+=len+1u;
    }
    char *buf=malloc(n);if(!buf)return -1;
    size_t pos=sizeof(NF_CUSTOM_NOTFOUND_HEADER)-1u;
    memcpy(buf,NF_CUSTOM_NOTFOUND_HEADER,pos);
    for(size_t i=0;i<list->count;++i){
        size_t len=strlen(list->items[i]);memcpy(buf+pos,list->items[i],len);
        pos+=len;buf[pos++]='\n';
    }
    *out=buf;*size=n;return 0;
}
