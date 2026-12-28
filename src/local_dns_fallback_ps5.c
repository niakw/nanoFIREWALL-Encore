#include "local_dns_ps5.h"
#include "dns_packet.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *const fallback_servers[NF_LOCAL_DNS_FALLBACK_COUNT]={
    NF_LOCAL_DNS_FALLBACK_PRIMARY,
    NF_LOCAL_DNS_FALLBACK_SECONDARY,
    NF_LOCAL_DNS_FALLBACK_TERTIARY,
    NF_LOCAL_DNS_FALLBACK_QUATERNARY
};

static int query_one(const char *server,const char *host,uint16_t type,
                     nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx){
    if(!server||!host||!out||(stop&&stop(ctx)))return -1;
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0)return -1;
    int flags=fcntl(fd,F_GETFL,0);
    if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0){close(fd);return -1;}
    struct sockaddr_in peer={0};
#ifdef __FreeBSD__
    peer.sin_len=sizeof(peer);
#endif
    peer.sin_family=AF_INET;peer.sin_port=htons(53);
    if(inet_pton(AF_INET,server,&peer.sin_addr)!=1||
       connect(fd,(struct sockaddr *)&peer,sizeof(peer))!=0){close(fd);return -1;}

    uint8_t request[512],reply[NF_DNS_PACKET_MAX];
    size_t n=0;uint16_t id=(uint16_t)arc4random();if(!id)id=1;
    if(nf_dns_build_query(host,type,id,request,sizeof(request),&n)!=NF_DNS_PACKET_OK||
       (stop&&stop(ctx))||send(fd,request,n,0)!=(ssize_t)n){close(fd);return -1;}

    struct pollfd p={.fd=fd,.events=POLLIN};
    for(unsigned elapsed=0;elapsed<NF_LOCAL_DNS_PER_SERVER_MS;elapsed+=100u){
        if(stop&&stop(ctx))break;
        p.revents=0;
        int ready=poll(&p,1,100);
        if(stop&&stop(ctx))break;
        if(ready<0&&errno==EINTR)continue;
        if(ready<0||(p.revents&(POLLERR|POLLHUP|POLLNVAL)))break;
        if(!(p.revents&POLLIN))continue;
        ssize_t got=recv(fd,reply,sizeof(reply),0);
        if(got<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))continue;
        close(fd);
        if(got<=0)return -1;
        return nf_dns_parse_resolution(reply,(size_t)got,host,type,id,out)==NF_DNS_PACKET_OK?0:-1;
    }
    close(fd);return -1;
}

int nf_update_dns(const char *host,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx) {
    return query_one("127.0.0.1",host,1u,out,stop,ctx);
}

static int merge_resolution(nf_dns_resolution *out,const nf_dns_resolution *in){
    for(size_t i=0;i<in->count;++i){
        nf_rule_family family=in->families[i];
        size_t bytes=family==NF_RULE_AF_IPV4?4u:family==NF_RULE_AF_IPV6?16u:0u;
        if(!bytes)continue;
        int duplicate=0;
        for(size_t j=0;j<out->count;++j)
            if(out->families[j]==family&&!memcmp(out->addresses[j],in->addresses[i],bytes)){duplicate=1;break;}
        if(duplicate)continue;
        if(out->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)return -1;
        out->families[out->count]=family;
        memcpy(out->addresses[out->count],in->addresses[i],bytes);
        ++out->count;
    }
    if(in->ttl_seconds&&(!out->ttl_seconds||in->ttl_seconds<out->ttl_seconds))
        out->ttl_seconds=in->ttl_seconds;
    return 0;
}

int nf_ps5_local_dns_fallback_all(const char *host,uint16_t type,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx){
    if(!host||!out||(type!=1u&&type!=28u)||(stop&&stop(ctx)))return -1;
    memset(out,0,sizeof(*out));
    unsigned success=0;
    for(size_t i=0;i<NF_LOCAL_DNS_FALLBACK_COUNT;++i){
        nf_dns_resolution candidate={0};
        if(query_one(fallback_servers[i],host,type,&candidate,stop,ctx)==0){
            if(merge_resolution(out,&candidate)!=0)return -1;
            ++success;
        }
        if(stop&&stop(ctx))return -1;
    }
    return success&&out->count?0:-1;
}

int nf_ps5_local_dns_fallback(const char *host,uint16_t type,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx){
    if(!host||!out||(type!=1u&&type!=28u)||(stop&&stop(ctx)))return -1;
    memset(out,0,sizeof(*out));
    for(size_t i=0;i<NF_LOCAL_DNS_FALLBACK_COUNT;++i){
        nf_dns_resolution candidate={0};
        if(query_one(fallback_servers[i],host,type,&candidate,stop,ctx)==0){
            *out=candidate;return 0;
        }
        if(stop&&stop(ctx))break;
    }
    return -1;
}
