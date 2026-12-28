/* Offline transport tests. Replace resolver calls and the clock in this
 * translation unit so failures never send traffic or sleep in CI. */
#include "../src/local_dns_ps5.h"
#include <assert.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

static unsigned system_calls,local_calls,sockets,elapsed;
static int system_error,answer,closed_peer;

static int system_lookup(const char *host,const char *port,
                         const struct addrinfo *hints,struct addrinfo **out) {
    assert(!strcmp(host,"raw.githubusercontent.com")&&!strcmp(port,"443"));
    assert(hints->ai_family==AF_INET&&hints->ai_socktype==SOCK_STREAM);
    ++system_calls;
    *out=NULL;
    return system_error;
}
static int local_lookup(const char *host,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx) {
    (void)stop;(void)ctx;
    assert(!strcmp(host,"raw.githubusercontent.com"));
    ++local_calls;
    if(answer<0)return -1;
    out->count=1;
    out->families[0]=NF_RULE_AF_IPV4;
    out->addresses[0][0]=(uint8_t)answer;
    return 0;
}
static int fake_socket(int family,int type,int protocol) {
    (void)protocol;
    assert(family==AF_INET&&type==SOCK_STREAM);
    ++sockets;
    if(closed_peer) {
        int pair[2];
        assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);
        close(pair[1]);
        return pair[0];
    }
    errno=EMFILE;
    return -1;
}
static int fake_connect(int fd,const struct sockaddr *peer,socklen_t len) {
    (void)fd;(void)peer;(void)len;
    assert(closed_peer);
    return 0;
}
static int fake_clock(clockid_t id,struct timespec *now) {
    assert(id==CLOCK_MONOTONIC);
    now->tv_sec=1+elapsed/1000;
    now->tv_nsec=(elapsed%1000)*1000000L;
    return 0;
}
static int fake_sleep(const struct timespec *duration,struct timespec *remaining) {
    (void)remaining;
    assert(!duration->tv_sec&&duration->tv_nsec==50000000L);
    elapsed+=50;
    return 0;
}
#define getaddrinfo system_lookup
#define nf_update_dns local_lookup
#define socket fake_socket
#define connect fake_connect
#define clock_gettime fake_clock
#define nanosleep fake_sleep
#include "../src/native_https_ps5.c"

static int cancel(void *unused) { (void)unused;return elapsed>=100; }
static void check_failure(nf_https_context *c,unsigned attempts,unsigned wait_ms) {
    size_t n=1;
    char data[8];
    elapsed=system_calls=local_calls=sockets=0;
    assert(nf_https_fetch(c,"domain-ip-manifest.tsv",data,sizeof(data),&n)<0);
    assert(!n&&c->attempts==attempts&&elapsed==wait_ms);
    assert(system_calls==(c->use_nanodns?0:attempts));
    assert(local_calls==(c->use_nanodns?attempts:0));
}
int main(void) {
    nf_https_context c={0};
    system_error=EAI_AGAIN;
    check_failure(&c,3,8000);
    assert(c.dns_error==EAI_AGAIN&&!strcmp(c.first_failure,"system"));
    system_error=EAI_NONAME;
    check_failure(&c,1,0);
    c.use_nanodns=1;
    answer=-1;
    check_failure(&c,3,8000);
    assert(!c.dns_error&&!strcmp(c.first_failure,"nanoDNS"));
    c.stop=cancel;
    check_failure(&c,1,100);
    c.stop=NULL;
    answer=0;
    check_failure(&c,1,0);
    assert(!sockets);
    answer=127;
    check_failure(&c,1,0);
    assert(!sockets);
    answer=140;
    check_failure(&c,3,8000);
    assert(sockets==3&&c.sys_error==EMFILE);
    /* A peer closing during TLS must not trigger another DNS/TCP attempt. */
    closed_peer=1;
    check_failure(&c,1,0);
    assert(sockets==1&&!strcmp(c.stage,"tls"));
    closed_peer=0;
    transport t={.context=&c,.fd=-1,.deadline=1100};
    elapsed=local_calls=0;
    assert(connect_github(&t)<0&&local_calls==1&&elapsed==100);
    return 0;
}
