#include "local_dns_ps5.h"
#include "custom_ip_cache.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <string.h>

static int append(nf_dns_resolution *r,nf_rule_family family,const uint8_t addr[16]) {
    if(!nf_public_ip(family,addr))return 0;
    for(size_t i=0;i<r->count;++i)
        if(r->families[i]==family&&!memcmp(r->addresses[i],addr,16))return 0;
    if(r->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)return -1;
    r->families[r->count]=family;
    memcpy(r->addresses[r->count++],addr,16);
    return 1;
}
static int has_family(const nf_dns_resolution *r,nf_rule_family family) {
    for(size_t i=0;i<r->count;++i)if(r->families[i]==family)return 1;
    return 0;
}
/* System first. Query one fallback only for missing address families. */
int nf_ps5_local_dns_resolve_until(const char *host,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx) {
    if(!out)return -1;
    memset(out,0,sizeof(*out));
    if(!host||!*host||strchr(host,'*')||(stop&&stop(ctx)))return -1;
    struct addrinfo hints={0},*list=NULL;
    hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;
    nf_dns_resolution result={0};
    int overflow=0;
    if(getaddrinfo(host,NULL,&hints,&list)==0) {
        for(const struct addrinfo *ai=list;ai;ai=ai->ai_next) {
            uint8_t addr[16]={0};
            nf_rule_family family;
            if(!ai->ai_addr)continue;
            if(ai->ai_family==AF_INET&&ai->ai_addrlen>=sizeof(struct sockaddr_in)) {
                family=NF_RULE_AF_IPV4;
                const struct sockaddr_in *sa=(const struct sockaddr_in *)ai->ai_addr;
                memcpy(addr,&sa->sin_addr,4);
            } else if(ai->ai_family==AF_INET6&&ai->ai_addrlen>=sizeof(struct sockaddr_in6)) {
                family=NF_RULE_AF_IPV6;
                const struct sockaddr_in6 *sa=(const struct sockaddr_in6 *)ai->ai_addr;
                memcpy(addr,&sa->sin6_addr,16);
            } else continue;
            if(append(&result,family,addr)<0){overflow=1;break;}
        }
    }
    if(list)freeaddrinfo(list);
    if(overflow||(stop&&stop(ctx)))return -1;
    if(result.count)result.ttl_seconds=NF_LOCAL_RESOLUTION_CACHE_SECONDS;
    const nf_rule_family families[]={NF_RULE_AF_IPV4,NF_RULE_AF_IPV6};
    const uint16_t types[]={1,28};
    for(size_t i=0;i<2;++i) {
        if(stop&&stop(ctx))return -1;
        if(has_family(&result,families[i]))continue;
        nf_dns_resolution fallback={0};
        if(nf_ps5_local_dns_fallback(host,types[i],&fallback,stop,ctx)!=0||
           !fallback.ttl_seconds||fallback.count>NF_DYNAMIC_IP_PER_DOMAIN_MAX)continue;
        size_t before=result.count;
        for(size_t j=0;j<fallback.count;++j) {
            if(fallback.families[j]!=families[i])continue;
            if(append(&result,families[i],fallback.addresses[j])<0)return -1;
        }
        if(result.count>before&&(!result.ttl_seconds||fallback.ttl_seconds<result.ttl_seconds))
            result.ttl_seconds=fallback.ttl_seconds;
    }
    if(!result.count||!result.ttl_seconds||(stop&&stop(ctx)))return -1;
    *out=result;
    return 0;
}

int nf_ps5_local_dns_resolve(const char *host,nf_dns_resolution *out) {
    return nf_ps5_local_dns_resolve_until(host,out,NULL,NULL);
}
