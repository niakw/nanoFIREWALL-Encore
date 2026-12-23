/* Portable TLS over BSD sockets; no SceNet/SSL/HTTP lifecycle calls.
 * BearSSL is pinned and linked statically by the build. */
#include "native_https_ps5.h"
#include <bearssl.h>
#include "github_trust.inc"
#include <sys/socket.h>
#include <netdb.h>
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

/* This file uses no firmware offsets or private layouts. The list only limits
 * where the update starts; 14.xx is admitted but not console-tested. */
int nf_https_ready(const nf_https_context *c) {
    if(!c)return 0;
    if(c->major==13)return c->minor==60;
    return c->major==14&&(c->minor==0||c->minor==10||c->minor==20||
                          c->minor==22||c->minor==23);
}
static uint64_t monotonic(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)!=0||t.tv_sec<0)return 0;
    return (uint64_t)t.tv_sec*1000u+(uint64_t)t.tv_nsec/1000000u;
}
typedef struct {
    const nf_https_context *context;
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
static int connect_github(transport *t) {
    /* The pinned PS5 SDK getaddrinfo supports IPv4 and numeric service.
     * It has no exposed deadline; the resident's bounded worker shutdown
     * covers that native DNS call. Do not bypass the configured resolver. */
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM,.ai_protocol=IPPROTO_TCP},*addresses=NULL;
    if(stopped(t)||getaddrinfo(NF_GITHUB_HOST,"443",&hints,&addresses)!=0)return -1;
    int result=-1;
    for(struct addrinfo *a=addresses;a&&!stopped(t);a=a->ai_next) {
        t->fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);
        if(t->fd<0)continue;
        int flags=fcntl(t->fd,F_GETFL,0);
        if(flags<0||fcntl(t->fd,F_SETFL,flags|O_NONBLOCK)!=0)goto next;
#ifdef SO_NOSIGPIPE
        int one=1;
        if(setsockopt(t->fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))!=0)goto next;
#elif !defined(MSG_NOSIGNAL)
#error "A non-signalling socket write is required"
#endif
        if(connect(t->fd,a->ai_addr,a->ai_addrlen)!=0) {
            if(errno!=EINPROGRESS||wait_socket(t,POLLOUT)!=0)goto next;
            int error=0;socklen_t length=sizeof(error);
            if(getsockopt(t->fd,SOL_SOCKET,SO_ERROR,&error,&length)!=0||error)goto next;
        }
        result=0;break;
next:
        close(t->fd);t->fd=-1;
    }
    freeaddrinfo(addresses);
    return result;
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
    const nf_https_context *context=opaque;
    if(!nf_https_ready(context)||!name||!out||!capacity||
       (strcmp(name,"domain-ip-manifest.tsv")&&strcmp(name,"deny-ip.db")&&strcmp(name,"allow-ip.db")))return -1;
    uint64_t start=monotonic();
    time_t wall=time(NULL);
    if(!start||wall<1700000000)return -1;
    transport t={.context=context,.fd=-1,.deadline=start+NF_GITHUB_TIMEOUT_MS};
    tls_session *s=calloc(1,sizeof(*s));if(!s)return -1;
    int rc=-1;
    if(connect_github(&t)!=0||stopped(&t))goto done;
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
    size_t n=0;
    while(n<NF_GITHUB_HEADER_MAX&&!stopped(&t)) {
        if(br_sslio_read(&s->io,s->header+n,1)!=1||!s->header[n])goto done;
        ++n;
        if(n>=4&&!memcmp(s->header+n-4,"\r\n\r\n",4))break;
    }
    if(n<4||memcmp(s->header+n-4,"\r\n\r\n",4))goto done;
    s->header[n]=0;size_t body=0;
    if(nf_https_content_length(s->header,capacity,&body)!=0||stopped(&t)||
       br_sslio_read_all(&s->io,out,body)<0||stopped(&t))goto done;
    *size=body;rc=0;
done:
    if(t.fd>=0)close(t.fd);
    if(rc!=0)fprintf(stderr,"[nanofirewall] github HTTPS failed tls=%d\n",br_ssl_engine_last_error(&s->ssl.eng));
    free(s);return rc;
}
