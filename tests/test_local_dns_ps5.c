#include "../src/local_dns_ps5.h"
#include <assert.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <string.h>

static struct addrinfo nodes[70];
static struct sockaddr_in v4[70];
static struct sockaddr_in6 v6[70];
static size_t n;
static int calls, frees, fail, fallback4, fallback6, provide4, provide6;
int nf_ps5_local_dns_fallback(const char *host,uint16_t type,nf_dns_resolution *r,nf_dns_stop_fn stop,void *ctx) {
    if(stop&&stop(ctx))return -1;
    assert(!strcmp(host,"example.com"));
    memset(r,0,sizeof(*r));
    if(type==1){++fallback4;if(!provide4)return -1;r->families[0]=NF_RULE_AF_IPV4;assert(inet_pton(AF_INET,"1.1.1.1",r->addresses[0])==1);}
    else {assert(type==28);++fallback6;if(!provide6)return -1;r->families[0]=NF_RULE_AF_IPV6;assert(inet_pton(AF_INET6,"2606:4700::1001",r->addresses[0])==1);}
    r->count=1;r->ttl_seconds=30;return 0;
}

static void add4(const char *address) {
    assert(n<70);
    size_t i=n++;
    assert(inet_pton(AF_INET,address,&v4[i].sin_addr)==1);
    v4[i].sin_family=AF_INET;
    nodes[i].ai_family=AF_INET;
    nodes[i].ai_addr=(struct sockaddr *)&v4[i];
    nodes[i].ai_addrlen=sizeof(v4[i]);
    if(i)nodes[i-1].ai_next=&nodes[i];
}
static void add6(const char *address) {
    assert(n<70);
    size_t i=n++;
    assert(inet_pton(AF_INET6,address,&v6[i].sin6_addr)==1);
    v6[i].sin6_family=AF_INET6;
    nodes[i].ai_family=AF_INET6;
    nodes[i].ai_addr=(struct sockaddr *)&v6[i];
    nodes[i].ai_addrlen=sizeof(v6[i]);
    if(i)nodes[i-1].ai_next=&nodes[i];
}
int __wrap_getaddrinfo(const char *host,const char *service,const struct addrinfo *hints,struct addrinfo **out) {
    assert(!strcmp(host,"example.com")&&!service);
    assert(hints->ai_family==AF_UNSPEC&&hints->ai_socktype==SOCK_STREAM);
    ++calls;
    *out=NULL;
    if(fail)return EAI_AGAIN;
    if(n)*out=nodes;
    return 0;
}
void __wrap_freeaddrinfo(struct addrinfo *list) {
    assert(list==nodes);
    ++frees;
}
static void reset(void) {
    memset(nodes,0,sizeof(nodes));memset(v4,0,sizeof(v4));memset(v6,0,sizeof(v6));
    n=0;fail=0;calls=0;frees=0;fallback4=fallback6=provide4=provide6=0;
}
static int stop_now(void *ctx) {return *(int *)ctx;}
static int stop_after_system(void *ctx) {(void)ctx;return calls>0;}
int main(void) {
    nf_dns_resolution r;
    reset();
    int stop=1;
    assert(nf_ps5_local_dns_resolve_until("example.com",&r,stop_now,&stop)!=0&&!calls&&!fallback4&&!fallback6);
    add4("8.8.4.4");
    assert(nf_ps5_local_dns_resolve_until("example.com",&r,stop_after_system,NULL)!=0&&calls==1&&frees==1&&!fallback4&&!fallback6);
    reset();
    assert(nf_ps5_local_dns_resolve("*.example.com",&r)!=0&&r.count==0&&!calls);
    assert(nf_ps5_local_dns_resolve("",&r)!=0&&!calls);
    add4("0.0.0.0");add4("127.0.0.1");add4("192.168.1.1");add6("::");add6("fe80::1");
    assert(nf_ps5_local_dns_resolve("example.com",&r)!=0&&r.count==0&&calls==1&&frees==1);
    reset();
    add4("8.8.4.4");add4("8.8.4.4");add6("2606:4700::1111");
    assert(nf_ps5_local_dns_resolve("example.com",&r)==0);
    assert(r.count==2&&r.families[0]==NF_RULE_AF_IPV4&&r.families[1]==NF_RULE_AF_IPV6);
    assert(r.ttl_seconds==NF_LOCAL_RESOLUTION_CACHE_SECONDS&&calls==1&&frees==1);
    assert(!fallback4&&!fallback6);
    reset();add4("8.8.4.4");provide6=1;
    assert(nf_ps5_local_dns_resolve("example.com",&r)==0&&r.count==2&&r.ttl_seconds==30&&!fallback4&&fallback6==1);
    reset();add6("2606:4700::1111");provide4=1;
    assert(nf_ps5_local_dns_resolve("example.com",&r)==0&&r.count==2&&fallback4==1&&!fallback6);
    reset();fail=1;provide4=provide6=1;
    assert(nf_ps5_local_dns_resolve("example.com",&r)==0&&r.count==2&&fallback4==1&&fallback6==1);
    reset();fail=1;
    assert(nf_ps5_local_dns_resolve("example.com",&r)!=0&&r.count==0&&r.ttl_seconds==0&&frees==0);
    reset();
    for(size_t i=0;i<NF_DYNAMIC_IP_PER_DOMAIN_MAX+1u;++i) {
        add4("8.8.4.4");((uint8_t *)&v4[i].sin_addr)[3]=(uint8_t)(i+1);
    }
    assert(nf_ps5_local_dns_resolve("example.com",&r)!=0&&r.count==0&&frees==1);
    return 0;
}
