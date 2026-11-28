#include "local_dns_ps5.h"
#include "custom_ip_cache.h"
#include "dns_packet.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int query(const char *server,const char *host,uint16_t type,nf_dns_resolution *out) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0)return -1;
    struct sockaddr_in peer;
    memset(&peer,0,sizeof(peer));peer.sin_family=AF_INET;peer.sin_port=htons(53);
    if(inet_pton(AF_INET,server,&peer.sin_addr)!=1||
       connect(fd,(struct sockaddr *)&peer,sizeof(peer))!=0){close(fd);return -1;}
    uint8_t request[512],reply[NF_DNS_PACKET_MAX];
    size_t n=0;uint16_t id=(uint16_t)arc4random();if(!id)id=1;
    if(nf_dns_build_query(host,type,id,request,sizeof(request),&n)!=NF_DNS_PACKET_OK||
       send(fd,request,n,0)!=(ssize_t)n){close(fd);return -1;}
    struct pollfd p={.fd=fd,.events=POLLIN};
    if(poll(&p,1,350)!=1||!(p.revents&POLLIN)){close(fd);return -1;}
    ssize_t got=recv(fd,reply,sizeof(reply),0);close(fd);
    if(got<=0)return -1;
    return nf_dns_parse_resolution(reply,(size_t)got,host,type,id,out)==NF_DNS_PACKET_OK?0:-1;
}
int nf_ps5_local_dns_resolve(const char *host,nf_dns_resolution *out) {
    if(!host||!out||strchr(host,'*'))return -1;
    memset(out,0,sizeof(*out));
    static const char *servers[]={"76.76.2.0","94.140.14.140"};
    static const uint16_t types[]={1,28};
    for(size_t t=0;t<2;++t) {
        nf_dns_resolution a,b;
        if(query(servers[0],host,types[t],&a)!=0||query(servers[1],host,types[t],&b)!=0)continue;
        for(size_t i=0;i<a.count;++i) {
            if(!nf_public_ip(a.families[i],a.addresses[i]))continue;
            for(size_t j=0;j<b.count;++j) {
                if(a.families[i]!=b.families[j]||memcmp(a.addresses[i],b.addresses[j],16))continue;
                if(out->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)return -1;
                out->families[out->count]=a.families[i];
                memcpy(out->addresses[out->count++],a.addresses[i],16);
                uint32_t ttl=a.ttl_seconds<b.ttl_seconds?a.ttl_seconds:b.ttl_seconds;
                if(!out->ttl_seconds||ttl<out->ttl_seconds)out->ttl_seconds=ttl;
                break;
            }
        }
    }
    return out->count&&out->ttl_seconds?0:-1;
}
