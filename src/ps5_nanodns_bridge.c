#include "ps5_nanodns_bridge.h"

#include "dns_packet.h"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint16_t next_id(nf_ps5_nanodns_bridge *bridge) {
    struct timespec now;
    memset(&now,0,sizeof(now));
    (void)clock_gettime(CLOCK_MONOTONIC,&now);
    uint32_t value=++bridge->query_sequence;
    value^=(uint32_t)getpid();
    value^=(uint32_t)now.tv_sec;
    value^=(uint32_t)now.tv_nsec;
    uint16_t id=(uint16_t)(value^(value>>16));
    return id?id:1u;
}

static int safe_socket_path_remove(const char *path) {
    struct stat st;
    if (lstat(path,&st)!=0)
        return errno==ENOENT?0:-1;
    if (!S_ISSOCK(st.st_mode))
        return -1;
    return unlink(path);
}

int nf_ps5_nanodns_bridge_init(nf_ps5_nanodns_bridge *bridge,
                               const char *feed_path) {
    if (!bridge || !feed_path || !*feed_path ||
        strlen(feed_path)>=sizeof(bridge->feed_path))
        return -1;
    memset(bridge,0,sizeof(*bridge));
    bridge->feed_fd=-1;

    if (safe_socket_path_remove(feed_path)!=0)
        return -1;

    int fd=socket(AF_UNIX,SOCK_DGRAM,0);
    if(fd<0)
        return -1;

    struct sockaddr_un address;
    memset(&address,0,sizeof(address));
    address.sun_family=AF_UNIX;
    if(strlen(feed_path)>=sizeof(address.sun_path)) {
        close(fd);return -1;
    }
    strcpy(address.sun_path,feed_path);

    if(bind(fd,(struct sockaddr *)&address,sizeof(address))!=0) {
        close(fd);return -1;
    }
    if(chmod(feed_path,0600)!=0) {
        close(fd);unlink(feed_path);return -1;
    }

    int flags=fcntl(fd,F_GETFL,0);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0) {
        close(fd);unlink(feed_path);return -1;
    }

    bridge->feed_fd=fd;
    strcpy(bridge->feed_path,feed_path);
    return 0;
}

void nf_ps5_nanodns_bridge_fini(nf_ps5_nanodns_bridge *bridge) {
    if(!bridge)
        return;
    if(bridge->feed_fd>=0)
        close(bridge->feed_fd);
    if(bridge->feed_path[0])
        (void)safe_socket_path_remove(bridge->feed_path);
    memset(bridge,0,sizeof(*bridge));
    bridge->feed_fd=-1;
}

int nf_ps5_nanodns_feed_receive(nf_ps5_nanodns_bridge *bridge,
                                char hostname[NF_DOMAIN_PATTERN_MAX+1u]) {
    if(!bridge||bridge->feed_fd<0||!hostname)
        return -1;

    uint8_t wire[NF_DNS_FEED_WIRE_SIZE+1u];
    ssize_t n=recv(bridge->feed_fd,wire,sizeof(wire),0);
    if(n<0) {
        if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)
            return 0;
        return -1;
    }
    if((size_t)n!=NF_DNS_FEED_WIRE_SIZE) {
        memset(wire,0,sizeof(wire));
        return -1;
    }

    nf_dns_feed_record record;
    nf_dns_feed_result decoded=nf_dns_feed_decode(
        wire,(size_t)n,bridge->last_feed_sequence,&record);
    memset(wire,0,sizeof(wire));
    if(decoded!=NF_DNS_FEED_OK)
        return decoded==NF_DNS_FEED_REPLAY?0:-1;

    bridge->last_feed_sequence=record.sequence;
    strcpy(hostname,record.hostname);
    return 1;
}

static int query_one(nf_ps5_nanodns_bridge *bridge,
                     const char *hostname,uint16_t qtype,
                     nf_dns_resolution *resolution) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    if(fd<0)
        return -1;

    struct sockaddr_in local;
    memset(&local,0,sizeof(local));
    local.sin_family=AF_INET;
    local.sin_port=htons((uint16_t)NF_PS5_NANODNS_INTERNAL_SOURCE_PORT);
    local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(bind(fd,(struct sockaddr *)&local,sizeof(local))!=0) {
        close(fd);return -1;
    }

    struct sockaddr_in peer;
    memset(&peer,0,sizeof(peer));
    peer.sin_family=AF_INET;
    peer.sin_port=htons((uint16_t)NF_PS5_NANODNS_PORT);
    peer.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if(connect(fd,(struct sockaddr *)&peer,sizeof(peer))!=0) {
        close(fd);return -1;
    }

    uint8_t query[512];
    size_t query_size=0;
    uint16_t id=next_id(bridge);
    if(nf_dns_build_query(hostname,qtype,id,
                          query,sizeof(query),&query_size)!=
       NF_DNS_PACKET_OK) {
        close(fd);return -1;
    }

    if(send(fd,query,query_size,0)!=(ssize_t)query_size) {
        memset(query,0,sizeof(query));close(fd);return -1;
    }
    memset(query,0,sizeof(query));

    struct pollfd pfd={.fd=fd,.events=POLLIN};
    int polled;
    do {
        polled=poll(&pfd,1,(int)NF_PS5_NANODNS_TIMEOUT_MS);
    } while(polled<0&&errno==EINTR);
    if(polled!=1 || (pfd.revents&POLLIN)==0) {
        close(fd);return -1;
    }

    uint8_t response[NF_DNS_PACKET_MAX];
    ssize_t n=recv(fd,response,sizeof(response),0);
    close(fd);
    if(n<=0)
        return -1;

    nf_dns_packet_result parsed=nf_dns_parse_resolution(
        response,(size_t)n,hostname,qtype,id,resolution);
    memset(response,0,sizeof(response));
    return parsed==NF_DNS_PACKET_OK?0:-1;
}

static int merge_resolution(nf_dns_resolution *out,
                            const nf_dns_resolution *part) {
    if(!out||!part)
        return -1;
    if(part->count>NF_DYNAMIC_IP_PER_DOMAIN_MAX)
        return -1;
    if(part->ttl_seconds &&
       (!out->ttl_seconds||part->ttl_seconds<out->ttl_seconds))
        out->ttl_seconds=part->ttl_seconds;

    for(size_t i=0;i<part->count;++i) {
        size_t bytes=part->families[i]==NF_RULE_AF_IPV4?4u:
                     part->families[i]==NF_RULE_AF_IPV6?16u:0u;
        if(!bytes)
            return -1;
        int duplicate=0;
        for(size_t j=0;j<out->count;++j)
            if(out->families[j]==part->families[i] &&
               memcmp(out->addresses[j],part->addresses[i],bytes)==0) {
                duplicate=1;break;
            }
        if(duplicate)
            continue;
        if(out->count>=NF_DYNAMIC_IP_PER_DOMAIN_MAX)
            return -1;
        out->families[out->count]=part->families[i];
        memcpy(out->addresses[out->count],part->addresses[i],bytes);
        ++out->count;
    }
    return 0;
}

int nf_ps5_nanodns_resolve(void *ctx,
                           const char *hostname,
                           nf_dns_resolution *resolution) {
    nf_ps5_nanodns_bridge *bridge=ctx;
    if(!bridge||!hostname||!resolution)
        return -1;
    memset(resolution,0,sizeof(*resolution));

    nf_dns_resolution part;
    int successes=0;
    memset(&part,0,sizeof(part));
    if(query_one(bridge,hostname,1u,&part)==0) {
        if(merge_resolution(resolution,&part)!=0)
            return -1;
        ++successes;
    }
    memset(&part,0,sizeof(part));
    if(query_one(bridge,hostname,28u,&part)==0) {
        if(merge_resolution(resolution,&part)!=0)
            return -1;
        ++successes;
    }
    if(!successes||resolution->count==0)
        return -1;
    if(!resolution->ttl_seconds)
        resolution->ttl_seconds=1u;
    return 0;
}

int nf_ps5_nanodns_companion_available(void *ctx) {
    nf_ps5_nanodns_bridge *bridge=ctx;
    if(!bridge)
        return 0;
    nf_dns_resolution resolution;
    if(query_one(bridge,"ps5.np.playstation.net",1u,&resolution)!=0)
        return 0;
    if(resolution.count!=1 ||
       resolution.families[0]!=NF_RULE_AF_IPV4)
        return 0;
    static const uint8_t zero[4]={0,0,0,0};
    return memcmp(resolution.addresses[0],zero,4u)==0?1:0;
}
