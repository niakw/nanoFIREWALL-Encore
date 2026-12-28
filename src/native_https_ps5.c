/* Portable TLS over BSD sockets; no SceNet/SSL/HTTP lifecycle calls.
 * BearSSL is pinned and linked statically by the build. */
#include "native_https_ps5.h"
#include <bearssl.h>
#include "github_trust.inc"
#include <sys/socket.h>
#include <netdb.h>
#include "local_dns_ps5.h"
#include <netinet/in.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define NF_GITHUB_HOST "raw.githubusercontent.com"
#define NF_GITHUB_HEADER_MAX 16384u
#define NF_GITHUB_TIMEOUT_MS 15000u

static uint64_t monotonic(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0||t.tv_sec<0)return 0;
    return (uint64_t)t.tv_sec*1000u+(uint64_t)t.tv_nsec/1000000u;
}
typedef struct {
    nf_https_context *context;
    int fd;
    uint64_t deadline;
} transport;
static int stopped(const transport *t) {
    uint64_t now=monotonic();
    return !now||now>=t->deadline||
        (t->context->stop&&t->context->stop(t->context->stop_ctx));
}
static int wait_socket(transport *t,short events) {
    while(!stopped(t)) {
        struct pollfd p={.fd=t->fd,.events=events};
        int rc=poll(&p,1,100);
        if(rc<0&&errno==EINTR)continue;
        if(rc<0||(p.revents&(POLLERR|POLLNVAL)))return -1;
        if(p.revents&events)return 0;
        if(p.revents&POLLHUP)return -1;
    }
    return -1;
}
static int read_socket(void *opaque,unsigned char *buf,size_t n) {
    transport *t=opaque;
    while(!stopped(t)&&wait_socket(t,POLLIN)==0) {
        ssize_t got=recv(t->fd,buf,n,0);
        if(got>0)return (int)got;
        if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        break;
    }
    return -1;
}
static int write_socket(void *opaque,const unsigned char *buf,size_t n) {
    transport *t=opaque;
    while(!stopped(t)&&wait_socket(t,POLLOUT)==0) {
#ifdef MSG_NOSIGNAL
        ssize_t got=send(t->fd,buf,n,MSG_NOSIGNAL);
#else
        ssize_t got=send(t->fd,buf,n,0);
#endif
        if(got>0)return (int)got;
        if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        break;
    }
    return -1;
}
static int connect_one(transport *t,const struct sockaddr *peer,socklen_t len) {
    t->context->stage="socket";
    t->context->sys_error=errno=0;
    t->fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(t->fd<0)return -1;
    int flags=fcntl(t->fd,F_GETFL,0);
    if(flags<0||fcntl(t->fd,F_SETFL,flags|O_NONBLOCK)!=0)goto fail;
#if defined(SO_NOSIGPIPE) && !defined(MSG_NOSIGNAL)
    int one=1;
    if(setsockopt(t->fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))!=0)goto fail;
#elif !defined(MSG_NOSIGNAL)
#error "A non-signalling socket write is required"
#endif
    t->context->stage="tcp";
    if(connect(t->fd,peer,len)!=0) {
        if(errno!=EINPROGRESS||wait_socket(t,POLLOUT)!=0)goto fail;
        int error=0;socklen_t length=sizeof(error);
        if(getsockopt(t->fd,SOL_SOCKET,SO_ERROR,&error,&length)!=0)goto fail;
        if(error){errno=error;goto fail;}
    }
    return 0;
fail:
    t->context->sys_error=errno;
    close(t->fd);t->fd=-1;
    return -1;
}

typedef enum { CONNECT_OK, CONNECT_RETRY, CONNECT_REJECT } connect_result;

static connect_result connect_system(transport *t) {
    /* The SDK resolver has no exposed deadline. Keep the resident's bounded
     * shutdown and check the remaining time before opening a socket. */
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM,.ai_protocol=IPPROTO_TCP},*addresses=NULL;
    t->context->stage="system";
    int rc=getaddrinfo(NF_GITHUB_HOST,"443",&hints,&addresses);
    if(rc!=0) {
        t->context->dns_error=rc;
        return rc==EAI_AGAIN?CONNECT_RETRY:CONNECT_REJECT;
    }
    connect_result result=CONNECT_RETRY;
    for(struct addrinfo *a=addresses;a&&!stopped(t);a=a->ai_next) {
        if(connect_one(t,a->ai_addr,a->ai_addrlen)==0){result=CONNECT_OK;break;}
    }
    freeaddrinfo(addresses);
    return result;
}

static connect_result connect_nanodns(transport *t) {
    nf_dns_resolution answers={0};
    t->context->stage="nanoDNS";
    if(nf_update_dns(NF_GITHUB_HOST,&answers,t->context->stop,t->context->stop_ctx)!=0)
        return CONNECT_RETRY;
    if(answers.count>NF_DYNAMIC_IP_PER_DOMAIN_MAX)return CONNECT_REJECT;
    connect_result result=CONNECT_REJECT; /* No usable address, e.g. a local block response. */
    for(size_t i=0;i<answers.count&&!stopped(t);++i) {
        const uint8_t *ip=answers.addresses[i];
        if(answers.families[i]!=NF_RULE_AF_IPV4||ip[0]==0||ip[0]==127||
           ip[0]>=224||ip[0]==10||(ip[0]==169&&ip[1]==254)||
           (ip[0]==192&&ip[1]==168)||(ip[0]==172&&ip[1]>=16&&ip[1]<=31))continue;
        struct sockaddr_in peer={0};
#if defined(__FreeBSD__) || defined(__APPLE__)
        peer.sin_len=sizeof(peer);
#endif
        peer.sin_family=AF_INET;
        peer.sin_port=htons(443);
        memcpy(&peer.sin_addr,ip,4);
        if(connect_one(t,(struct sockaddr *)&peer,sizeof(peer))==0)return CONNECT_OK;
        result=CONNECT_RETRY;
    }
    return result;
}

/* Retry connection setup only. DNS, backoff, TCP and TLS share the original
 * per-file deadline. Never switch resolvers or retry a failed TLS/HTTP check. */
static int connect_github(transport *t) {
    nf_https_context *c=t->context;
    for(unsigned attempt=1;attempt<=3&&!stopped(t);++attempt) {
        c->attempts=attempt;
        c->sys_error=c->dns_error=errno=0;
        connect_result rc=c->use_nanodns?connect_nanodns(t):connect_system(t);
        if(rc==CONNECT_OK){c->sys_error=0;return 0;}
        if(!c->sys_error)c->sys_error=errno;
        if(!c->first_failure)c->first_failure=c->stage;
        if(rc!=CONNECT_RETRY||attempt==3)break;
        /* Wait 2 s, then 6 s, with frequent shutdown checks. */
        for(unsigned tick=0;tick<(attempt==1?40u:120u);++tick) {
            if(stopped(t))return -1;
            const struct timespec delay={.tv_nsec=50000000L};
            if(nanosleep(&delay,NULL)!=0&&errno!=EINTR)return -1;
        }
    }
    return -1;
}

int nf_https_content_length(char *header,size_t capacity,size_t *length) {
    if(!header||!length||!capacity)return -1;
    char *e=strstr(header,"\r\n");
    if(!e)return -1;
    *e=0;
    if((strncmp(header,"HTTP/1.0 200",12)&&strncmp(header,"HTTP/1.1 200",12))||
       (header[12]&&header[12]!=' '))return -1;
    int found=0;size_t n=0;
    char *line=e+2;
    for(;;) {
        e=strstr(line,"\r\n");if(!e)return -1;
        *e=0;if(!*line)break;
        char *colon=strchr(line,':');if(!colon||colon==line)return -1;
        *colon++=0;
        for(const unsigned char *p=(unsigned char *)line;*p;++p)
            if(*p<=32||*p>=127)return -1;
        while(*colon==' '||*colon=='\t')++colon;
        if(!strcasecmp(line,"Content-Length")) {
            if(found++||!*colon)return -1;
            for(;*colon;++colon) {
                if(*colon<'0'||*colon>'9'||n>(SIZE_MAX-(unsigned)(*colon-'0'))/10u)return -1;
                n=n*10u+(unsigned)(*colon-'0');
                if(n>capacity)return -1;
            }
        } else if(!strcasecmp(line,"Transfer-Encoding")||
                 (!strcasecmp(line,"Content-Encoding")&&strcasecmp(colon,"identity")))return -1;
        line=e+2;
    }
    if(!found||!n)return -1;
    *length=n;return 0;
}

typedef struct {
    br_ssl_client_context ssl;
    br_x509_minimal_context x509;
    br_sslio_context io;
    unsigned char buffer[BR_SSL_BUFSIZE_BIDI];
    char header[NF_GITHUB_HEADER_MAX+1u];
} tls_session;

int nf_https_fetch(void *opaque,const char *name,char *out,size_t capacity,size_t *size) {
    if(!size)return -1;
    *size=0;
    nf_https_context *context=opaque;
    if(context) {
        context->stage="admission";
        context->sys_error=context->dns_error=context->tls_error=0;
        context->resource=name;
        context->attempts=0;
        context->first_failure=NULL;
        context->http_status=0;
    }
    if(!context||!name||!out||!capacity||
       (strcmp(name,"domain-ip-manifest.tsv")&&strcmp(name,"deny-ip.db")&&strcmp(name,"allow-ip.db")))return -1;
    if(context->stop&&context->stop(context->stop_ctx))return -1;
    context->stage="clock";
    uint64_t start=monotonic();
    time_t wall=time(NULL);
    if(!start||wall<1700000000)return -1;
    transport t={.context=context,.fd=-1,.deadline=start+NF_GITHUB_TIMEOUT_MS};
    context->stage="allocation";
    tls_session *s=calloc(1,sizeof(*s));
    if(!s){context->sys_error=errno;return -1;}
    int rc=-1;
    errno=0;
    context->stage="connect";
    if(connect_github(&t)!=0||stopped(&t))goto done;
    context->stage="tls";
    errno=0;
    br_ssl_client_init_full(&s->ssl,&s->x509,TAs,TAs_NUM);
    br_ssl_engine_set_versions(&s->ssl.eng,BR_TLS12,BR_TLS12);
    static const uint16_t suites[]={
        BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    };
    br_ssl_engine_set_suites(&s->ssl.eng,suites,sizeof(suites)/sizeof(suites[0]));
    br_x509_minimal_set_time(&s->x509,(uint32_t)((uint64_t)wall/86400u+719528u),(uint32_t)((uint64_t)wall%86400u));
    unsigned char entropy[32];arc4random_buf(entropy,sizeof(entropy));
    br_ssl_engine_inject_entropy(&s->ssl.eng,entropy,sizeof(entropy));
    memset(entropy,0,sizeof(entropy));
    br_ssl_engine_set_buffer(&s->ssl.eng,s->buffer,sizeof(s->buffer),1);
    if(!br_ssl_client_reset(&s->ssl,NF_GITHUB_HOST,0))goto done;
    br_sslio_init(&s->io,&s->ssl.eng,read_socket,&t,write_socket,&t);
    char request[512];
    int len=snprintf(request,sizeof(request),
        "GET /niakw/nanoFirewall-Encore/main/intel/generated/%s HTTP/1.0\r\n"
        "Host: " NF_GITHUB_HOST "\r\nUser-Agent: nanoFirewall-Encore/1\r\n"
        "Accept-Encoding: identity\r\nConnection: close\r\n\r\n",name);
    if(len<0||(size_t)len>=sizeof(request)||br_sslio_write_all(&s->io,request,(size_t)len)<0||br_sslio_flush(&s->io)<0)goto done;
    context->stage="headers";
    size_t n=0;
    while(n<NF_GITHUB_HEADER_MAX&&!stopped(&t)) {
        if(br_sslio_read(&s->io,s->header+n,1)!=1||!s->header[n])goto done;
        ++n;
        if(n>=4&&!memcmp(s->header+n-4,"\r\n\r\n",4))break;
    }
    if(n<4||memcmp(s->header+n-4,"\r\n\r\n",4))goto done;
    s->header[n]=0;size_t body=0;
    if(n>=12&&!memcmp(s->header,"HTTP/1.",7)&&s->header[8]==' ') {
        for(size_t i=9;i<12;++i) {
            char ch=s->header[i];
            if(ch<'0'||ch>'9'){context->http_status=0;break;}
            context->http_status=context->http_status*10u+(unsigned)(ch-'0');
        }
    }
    if(nf_https_content_length(s->header,capacity,&body)!=0||stopped(&t))goto done;
    context->stage="body";
    if(br_sslio_read_all(&s->io,out,body)<0||stopped(&t))goto done;
    context->stage="verify";
    *size=body;rc=0;
done:
    if(rc!=0){
        if(!context->first_failure)context->first_failure=context->stage;
        if(t.fd>=0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR)
            context->sys_error=errno;
        context->tls_error=br_ssl_engine_last_error(&s->ssl.eng);
    }
    if(t.fd>=0)close(t.fd);
    free(s);return rc;
}
