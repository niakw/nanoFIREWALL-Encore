#include "local_dns_ps5.h"
#include "custom_ip_cache.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <string.h>

/* Use only the system resolver. The pinned PS5 SDK returns a single IPv4
 * address for hostnames and exposes no DNS TTL. Keep this cache short-lived;
 * never invent a DNS TTL or bypass the configured resolver. */
int nf_ps5_local_dns_resolve(const char *host,nf_dns_resolution *out) {
    if(!out)return -1;
    memset(out,0,sizeof(*out));
    if(!host||!*host||strchr(host,'*'))return -1;
    struct addrinfo hints={0},*list=NULL;
    hints.ai_family=AF_UNSPEC;
    hints.ai_socktype=SOCK_STREAM;
    if(getaddrinfo(host,NULL,&hints,&list)!=0)return -1;
    nf_dns_resolution result={0};
    int overflow=0;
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
        if(!nf_public_ip(family,addr))continue;
        size_t i=0;
        for(;i<result.count;++i)
            if(result.families[i]==family&&!memcmp(result.addresses[i],addr,16))break;
        if(i<result.count)continue;
        if(result.count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX){overflow=1;break;}
        result.families[result.count]=family;
        memcpy(result.addresses[result.count++],addr,16);
    }
    if(list)freeaddrinfo(list);
    if(overflow||!result.count)return -1;
    result.ttl_seconds=NF_LOCAL_RESOLUTION_CACHE_SECONDS;
    *out=result;
    return 0;
}
