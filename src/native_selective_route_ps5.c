#include "native_selective_route_ps5.h"
#include "route_sockaddr_bytes.h"
#include "runtime_log.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/route.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NF_NATIVE_ROUTE_DUMP_MAX (8u*1024u*1024u)
#define NF_NATIVE_ID_SCAN_MAX 16u
#define NF_NATIVE_STATE_ABSENT 0u
#define NF_NATIVE_STATE_OWNED 1u
#define NF_NATIVE_STATE_FOREIGN 2u
#define NF_NATIVE_STATE_AMBIGUOUS 3u
#define NF_NATIVE_STATE_BYPASS 4u
#define NF_NATIVE_STATE_OWNED_BYPASS 5u

typedef int (*net_init_fn)(void);
typedef int (*net_term_fn)(void);
typedef int (*get4_fn)(uint32_t *);
typedef int (*get6_fn)(uint8_t *);
typedef int (*set4_fn)(const uint32_t *);
typedef int (*set6_fn)(int,const uint8_t *);
typedef int (*add4_fn)(const uint32_t *,const uint32_t *,const uint32_t *,int);
typedef int (*add4if_fn)(int,const uint32_t *,const uint32_t *,const uint32_t *,int);
typedef int (*del4_fn)(const uint32_t *,const uint32_t *,const uint32_t *);
typedef int (*add6_fn)(const uint8_t *,const uint8_t *,uint8_t);
typedef int (*del6_fn)(const uint8_t *,uint8_t);
typedef int (*name_to_index_fn)(uint32_t);

typedef struct {
    nf_cidr cidr;
    uint32_t flags;
    uint32_t ifindex;
    nf_rule_family gateway_family;
    uint8_t gateway[16];
    uint8_t is_default;
} observed_route;

typedef struct {
    void *module;
    net_init_fn net_init;
    net_term_fn net_term;
    get4_fn get4;
    get6_fn get6;
    set4_fn set4;
    set6_fn set6;
    add4_fn add4;
    add4if_fn add4if;
    del4_fn del4;
    add6_fn add6;
    del6_fn del6;
    name_to_index_fn name_to_index;
    uint8_t net_initialized;
    uint8_t qualified4;
    uint8_t qualified6;
    uint8_t v6_signature_flags;
    uint32_t route_ifindex4;
    uint32_t wan_ifindex4;
    uint32_t native_if4;
    uint32_t gateway4;
    uint32_t v6_ifindex;
    uint32_t carrier_gateway4;
    uint32_t carrier_ifindex4;
    uint8_t carrier_gateway6[16];
    uint32_t carrier_ifindex6;
    uint8_t carrier_use4;
    uint8_t carrier_use6;
    nf_cidr carriers[4];
    size_t carrier_count;
    nf_cidr *owned;
    size_t owned_count;
    size_t installed_count;
} native_state;

static size_t sa_span(size_t n){
    size_t a=sizeof(long);
    return n?(n+a-1u)&~(a-1u):a;
}
static int prefix_mask(uint8_t *out,size_t bytes,uint8_t prefix){
    if(!out||prefix>bytes*8u)return -1;
    memset(out,0,bytes);
    unsigned bits=prefix;
    for(size_t i=0;i<bytes;++i){
        unsigned use=bits>=8u?8u:bits;
        out[i]=use?(uint8_t)(0xffu<<(8u-use)):0u;
        bits=bits>use?bits-use:0u;
    }
    return 0;
}
static int mask_prefix(const uint8_t *mask,size_t bytes,uint8_t *prefix){
    unsigned count=0;int zero=0;
    for(size_t i=0;i<bytes;++i)for(unsigned b=0;b<8u;++b){
        int one=(mask[i]&(uint8_t)(0x80u>>b))!=0;
        if(one){if(zero)return -1;++count;}else zero=1;
    }
    *prefix=(uint8_t)count;return 0;
}
static int cidr_cmp(const void *ap,const void *bp){
    const nf_cidr *a=ap,*b=bp;
    if(a->family!=b->family)return a->family<b->family?-1:1;
    size_t n=a->family==NF_RULE_AF_IPV4?4u:16u;
    int r=memcmp(a->address,b->address,n);if(r)return r;
    return (a->prefix_length>b->prefix_length)-(a->prefix_length<b->prefix_length);
}
static int canonical(const nf_cidr *c){
    size_t bytes=c&&c->family==NF_RULE_AF_IPV4?4u:
                 c&&c->family==NF_RULE_AF_IPV6?16u:0u;
    if(!bytes||c->any||!c->prefix_length||c->prefix_length>bytes*8u)return 0;
    uint8_t mask[16]={0};if(prefix_mask(mask,bytes,c->prefix_length))return 0;
    for(size_t i=0;i<bytes;++i)if((c->address[i]&mask[i])!=c->address[i])return 0;
    return 1;
}
static int overlap(const nf_cidr *a,const nf_cidr *b){
    if(!a||!b||a->family!=b->family)return 0;
    uint8_t p=a->prefix_length<b->prefix_length?a->prefix_length:b->prefix_length;
    size_t full=p/8u;unsigned rem=p%8u;
    if(full&&memcmp(a->address,b->address,full))return 0;
    return !rem||!((a->address[full]^b->address[full])&(uint8_t)(0xffu<<(8u-rem)));
}
static int public_target(const nf_cidr *c){
    if(!canonical(c))return 0;
    if(c->family==NF_RULE_AF_IPV4){
        static const struct{uint8_t a[4],p;} bad[]={
            {{0,0,0,0},8},{{10,0,0,0},8},{{100,64,0,0},10},
            {{127,0,0,0},8},{{169,254,0,0},16},{{172,16,0,0},12},
            {{192,168,0,0},16},{{224,0,0,0},4},{{240,0,0,0},4}};
        for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);++i){
            nf_cidr x={.family=NF_RULE_AF_IPV4,.prefix_length=bad[i].p};
            memcpy(x.address,bad[i].a,4);
            if(overlap(c,&x))return 0;
        }
        return 1;
    }
    static const struct{uint8_t a[16],p;} bad6[]={
        {{0},128},{{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1},128},
        {{0xfc},7},{{0xfe,0x80},10},{{0xff},8}};
    for(size_t i=0;i<sizeof(bad6)/sizeof(bad6[0]);++i){
        nf_cidr x={.family=NF_RULE_AF_IPV6,.prefix_length=bad6[i].p};
        memcpy(x.address,bad6[i].a,16);
        if(overlap(c,&x))return 0;
    }
    return 1;
}
static int dump_size(int family,size_t *bytes){
    int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};
    size_t n=0;errno=0;
    if(sysctl(mib,7,NULL,&n,NULL,0)!=0||!n||n>NF_NATIVE_ROUTE_DUMP_MAX)return -1;
    *bytes=n;return 0;
}
static int dump_family(int family,uint8_t **out,size_t *bytes){
    if(!out||!bytes)return -1;*out=NULL;*bytes=0;
    for(unsigned attempt=0;attempt<4u;++attempt){
        size_t n=0;if(dump_size(family,&n))return -1;
        uint8_t *buf=malloc(n);if(!buf)return -1;
        int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};
        size_t actual=n;errno=0;
        if(sysctl(mib,7,buf,&actual,NULL,0)==0&&actual<=n){
            *out=buf;*bytes=actual;return 0;
        }
        int e=errno;free(buf);if(e!=ENOMEM)return -1;
    }
    return -1;
}
static int parse_route(const uint8_t *msg,size_t len,observed_route *out){
    if(!msg||len<sizeof(struct rt_msghdr)||!out)return -1;
    const struct rt_msghdr *rtm=(const struct rt_msghdr *)msg;
    if(rtm->rtm_version!=RTM_VERSION||rtm->rtm_msglen<sizeof(*rtm)||
       rtm->rtm_msglen>len||!(rtm->rtm_addrs&RTA_DST))return -1;
    const struct sockaddr *dst=NULL,*gw=NULL,*mask=NULL;
    size_t off=sizeof(*rtm);
    for(unsigned bit=0;bit<RTAX_MAX;++bit){
        uint32_t flag=(uint32_t)1u<<bit;
        if(!(rtm->rtm_addrs&flag))continue;
        if(off+2u>rtm->rtm_msglen)return -1;
        const struct sockaddr *sa=(const struct sockaddr *)(msg+off);
        size_t span=sa_span(sa->sa_len);
        if(span>rtm->rtm_msglen-off)return -1;
        if(flag==RTA_DST)dst=sa;else if(flag==RTA_GATEWAY)gw=sa;else if(flag==RTA_NETMASK)mask=sa;
        off+=span;
    }
    if(!dst)return -1;
    memset(out,0,sizeof(*out));
    out->flags=(uint32_t)rtm->rtm_flags;out->ifindex=(uint32_t)rtm->rtm_index;
    size_t bytes=0,addr_off=0,struct_bytes=0;
    if(dst->sa_family==AF_INET){
        out->cidr.family=NF_RULE_AF_IPV4;bytes=4u;
        addr_off=offsetof(struct sockaddr_in,sin_addr);struct_bytes=sizeof(struct sockaddr_in);
    }else if(dst->sa_family==AF_INET6){
        out->cidr.family=NF_RULE_AF_IPV6;bytes=16u;
        addr_off=offsetof(struct sockaddr_in6,sin6_addr);struct_bytes=sizeof(struct sockaddr_in6);
    }else return 1;
    int rc=out->cidr.family==NF_RULE_AF_IPV6?
        nf_route_sockaddr_copy_ipv6_destination((const uint8_t *)dst,dst->sa_len,addr_off,out->cidr.address,struct_bytes):
        nf_route_sockaddr_copy_address((const uint8_t *)dst,dst->sa_len,addr_off,out->cidr.address,bytes,struct_bytes);
    if(rc)return -1;
    int dst_zero=1;
    for(size_t i=0;i<bytes;++i)if(out->cidr.address[i]!=0u){dst_zero=0;break;}
    if(rtm->rtm_flags&RTF_HOST)out->cidr.prefix_length=(uint8_t)(bytes*8u);
    else if(!mask||mask->sa_len==0u){
        /*
         * PF_ROUTE contains maskless neighbour/link-layer entries on PS5.
         * They are not default routes.  Do not synthesize a zero netmask,
         * which would erase their destination and turn them into fake /0s.
         * A genuinely missing-mask default is still identified by an
         * all-zero destination, matching route_snapshot.c.
         */
        if(!dst_zero)return 1;
        out->cidr.prefix_length=0u;
    }else{
        uint8_t m[16]={0};
        if(nf_route_sockaddr_copy_address((const uint8_t *)mask,mask->sa_len,addr_off,m,bytes,struct_bytes)!=0)return -1;
        if(mask_prefix(m,bytes,&out->cidr.prefix_length))return -1;
        for(size_t i=0;i<bytes;++i)out->cidr.address[i]&=m[i];
    }
    out->cidr.any=0;
    if(out->cidr.prefix_length==0u&&dst_zero){out->is_default=1;}
    else if(out->cidr.prefix_length==0u)return 1;
    else if(!canonical(&out->cidr))return -1;
    if(gw&&gw->sa_family==AF_INET&&gw->sa_len>=offsetof(struct sockaddr_in,sin_addr)+4u){
        out->gateway_family=NF_RULE_AF_IPV4;
        memcpy(out->gateway,&((const struct sockaddr_in *)gw)->sin_addr,4);
    }else if(gw&&gw->sa_family==AF_INET6&&gw->sa_len>=offsetof(struct sockaddr_in6,sin6_addr)+16u){
        out->gateway_family=NF_RULE_AF_IPV6;
        memcpy(out->gateway,&((const struct sockaddr_in6 *)gw)->sin6_addr,16);
    }
    return 0;
}
static ssize_t cidr_find(const native_state *s,const nf_cidr *key){
    size_t lo=0,hi=s->owned_count;
    while(lo<hi){size_t mid=lo+(hi-lo)/2u;int cmp=cidr_cmp(&s->owned[mid],key);
        if(cmp<0)lo=mid+1u;else hi=mid;}
    return lo<s->owned_count&&cidr_cmp(&s->owned[lo],key)==0?(ssize_t)lo:-1;
}
static ssize_t parent_find(const native_state *s,const nf_cidr *route){
    if(!s||!route||route->prefix_length<=1u)return -1;
    nf_cidr candidate=*route;
    size_t bytes=route->family==NF_RULE_AF_IPV4?4u:16u;
    for(int p=(int)route->prefix_length-1;p>=1;--p){
        candidate.prefix_length=(uint8_t)p;
        uint8_t mask[16]={0};if(prefix_mask(mask,bytes,candidate.prefix_length))return -1;
        for(size_t i=0;i<bytes;++i)candidate.address[i]=route->address[i]&mask[i];
        ssize_t idx=cidr_find(s,&candidate);if(idx>=0)return idx;
    }
    return -1;
}
static uint32_t loopback4_gateway(void){return htonl(INADDR_LOOPBACK);}
static int gateway4_loopback(const observed_route *r){
    uint32_t loop=loopback4_gateway();
    return r&&r->gateway_family==NF_RULE_AF_IPV4&&memcmp(r->gateway,&loop,4)==0;
}
static int gateway6_loopback(const observed_route *r){
    return r&&r->gateway_family==NF_RULE_AF_IPV6&&
           memcmp(r->gateway,&in6addr_loopback,16)==0;
}
static int gateway4_value(const observed_route *r,uint32_t gateway){
    return r&&r->gateway_family==NF_RULE_AF_IPV4&&memcmp(r->gateway,&gateway,4)==0;
}
static int gateway6_value(const observed_route *r,const uint8_t gateway[16]){
    return r&&gateway&&r->gateway_family==NF_RULE_AF_IPV6&&memcmp(r->gateway,gateway,16)==0;
}
static int route_owned(const native_state *s,const observed_route *r){
    if(!s||!r||r->is_default)return 0;
    if(r->cidr.family==NF_RULE_AF_IPV4){
        uint32_t need=RTF_GATEWAY|RTF_STATIC;
        /*
         * Firmware 13.60 proved that sceNetConfigAddRoute can install an
         * exact /32 (PF_ROUTE netmask decodes to /32) without RTF_HOST.
         * Ownership is therefore established by the exact parsed CIDR,
         * gateway/static flags, loopback gateway and lo0 owner. RTF_HOST is
         * advisory only and must not veto an otherwise exact owned route.
         */
        return s->qualified4&&(r->flags&need)==need&&
               r->ifindex==s->route_ifindex4&&gateway4_loopback(r);
    }
    uint32_t need=RTF_GATEWAY|RTF_STATIC;
    return s->qualified6&&(r->flags&need)==need&&
           r->ifindex==s->v6_ifindex&&gateway6_loopback(r);
}
static void mark_bypass(const native_state *s,const observed_route *r,uint8_t *state){
    ssize_t idx=parent_find(s,&r->cidr);if(idx<0)return;
    if(state[idx]==NF_NATIVE_STATE_ABSENT)state[idx]=NF_NATIVE_STATE_BYPASS;
    else if(state[idx]==NF_NATIVE_STATE_OWNED)state[idx]=NF_NATIVE_STATE_OWNED_BYPASS;
    else if(state[idx]!=NF_NATIVE_STATE_BYPASS&&state[idx]!=NF_NATIVE_STATE_OWNED_BYPASS)
        state[idx]=NF_NATIVE_STATE_AMBIGUOUS;
}
static int scan_owned(const native_state *s,uint8_t *state){
    if(!s||(!state&&s->owned_count))return -1;
    memset(state,0,s->owned_count);
    const int families[]={AF_INET,AF_INET6};
    for(size_t f=0;f<2u;++f){
        uint8_t *buf=NULL;size_t bytes=0;if(dump_family(families[f],&buf,&bytes))return -1;
        size_t off=0;
        while(off<bytes){
            if(bytes-off<sizeof(struct rt_msghdr)){free(buf);return -1;}
            const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
            if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
            observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
            if(parsed==0&&!r.is_default){
                ssize_t idx=cidr_find(s,&r.cidr);
                if(idx>=0){
                    uint8_t found=route_owned(s,&r)?NF_NATIVE_STATE_OWNED:NF_NATIVE_STATE_FOREIGN;
                    state[idx]=state[idx]==NF_NATIVE_STATE_ABSENT?found:NF_NATIVE_STATE_AMBIGUOUS;
                }else mark_bypass(s,&r,state);
            }else if(parsed<0){
                nf_log_printf("[nanofirewall] native-selective scan=FAILED family=%d offset=%zu reason=UNDECODABLE_ROUTE\n",families[f],off);
                free(buf);return -1;
            }
            off+=rtm->rtm_msglen;
        }
        free(buf);
    }
    return 0;
}
static int inspect_exact(const nf_cidr *target,observed_route *found,int *matches){
    if(matches)*matches=0;if(found)memset(found,0,sizeof(*found));
    if(!target||!matches)return -1;
    int family=target->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
    uint8_t *buf=NULL;size_t bytes=0;if(dump_family(family,&buf,&bytes))return -1;
    size_t off=0;
    while(off<bytes){
        if(bytes-off<sizeof(struct rt_msghdr)){free(buf);return -1;}
        const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
        if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
        observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
        if(parsed==0&&!r.is_default&&cidr_cmp(&r.cidr,target)==0){
            ++*matches;if(*matches==1&&found)*found=r;
        }else if(parsed<0){free(buf);return -1;}
        off+=rtm->rtm_msglen;
    }
    free(buf);return 0;
}
static int default_ifindex4(uint32_t *ifindex){
    if(!ifindex)return -1;*ifindex=0;
    uint8_t *buf=NULL;size_t bytes=0;if(dump_family(AF_INET,&buf,&bytes))return -1;
    size_t off=0,count=0;uint32_t found=0;
    while(off<bytes){
        const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
        if(bytes-off<sizeof(*rtm)||rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
        observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
        if(parsed==0&&r.is_default&&(r.flags&RTF_GATEWAY)){++count;found=r.ifindex;}
        else if(parsed<0){free(buf);return -1;}
        off+=rtm->rtm_msglen;
    }
    free(buf);
    if(count==0)return 1;
    if(count!=1||!found)return -1;
    *ifindex=found;return 0;
}

static int default_count_family(int family,size_t *count){
    if(!count)return -1;*count=0;
    uint8_t *buf=NULL;size_t bytes=0;if(dump_family(family,&buf,&bytes))return -1;
    size_t off=0;
    while(off<bytes){
        if(bytes-off<sizeof(struct rt_msghdr)){free(buf);return -1;}
        const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
        if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
        observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
        if(parsed==0&&r.is_default)++*count;
        else if(parsed<0){free(buf);return -1;}
        off+=rtm->rtm_msglen;
    }
    free(buf);return 0;
}
static int unique_native_id(name_to_index_fn fn,uint32_t route_ifindex,uint32_t *native){
    if(!fn||!route_ifindex||!native)return -1;
    unsigned matches=0;uint32_t found=0;
    for(uint32_t id=0;id<NF_NATIVE_ID_SCAN_MAX;++id){
        int raw=fn(id);if(raw>0&&(uint32_t)raw==route_ifindex){found=id;++matches;}
    }
    if(matches!=1)return -1;*native=found;return 0;
}
static int current_v4_context(native_state *s,uint32_t *gateway,uint32_t *ifindex,uint32_t *native){
    if(!s||!s->get4||!s->name_to_index||!gateway||!ifindex||!native)return -1;
    uint32_t idx=0;int d=default_ifindex4(&idx);if(d!=0)return d;
    uint32_t value=0xa5a5a5a5u;int raw=s->get4(&value);
    if(value==0xa5a5a5a5u||unique_native_id(s->name_to_index,idx,native)!=0){
        nf_log_printf("[nanofirewall] native-selective context4=FAILED get-raw=0x%08x ifindex=%u\n",(unsigned)raw,(unsigned)idx);
        return -1;
    }
    *gateway=value;*ifindex=idx;
    char name[IFNAMSIZ]={0};if_indextoname(idx,name);
    nf_log_printf("[nanofirewall] native-selective context4=READY get-raw=0x%08x ifindex=%u interface=%s native-id=%u\n",
                  (unsigned)raw,(unsigned)idx,name[0]?name:"?",(unsigned)*native);
    return 0;
}
static int probe_send(const nf_cidr *target,int *saved_errno){
    if(saved_errno)*saved_errno=0;
    if(!target)return -1;
    int af=target->family==NF_RULE_AF_IPV4?AF_INET:target->family==NF_RULE_AF_IPV6?AF_INET6:0;
    unsigned bits=af==AF_INET?32u:af==AF_INET6?128u:0u;
    if(!af||target->prefix_length!=bits)return -1;
    int fd=socket(af,SOCK_DGRAM,IPPROTO_UDP);if(fd<0){if(saved_errno)*saved_errno=errno;return -1;}
    uint8_t byte=0x4eu;ssize_t sent=-1;errno=0;
    if(af==AF_INET){
        struct sockaddr_in dst={0};dst.sin_family=AF_INET;dst.sin_port=htons(443);memcpy(&dst.sin_addr,target->address,4);
        sent=sendto(fd,&byte,1,MSG_DONTWAIT,(const struct sockaddr *)&dst,sizeof(dst));
    }else{
        struct sockaddr_in6 dst={0};dst.sin6_family=AF_INET6;dst.sin6_port=htons(443);memcpy(&dst.sin6_addr,target->address,16);
        sent=sendto(fd,&byte,1,MSG_DONTWAIT,(const struct sockaddr *)&dst,sizeof(dst));
    }
    int e=errno;close(fd);if(saved_errno)*saved_errno=e;
    return sent==1?1:sent<0?0:-1;
}
static int reject_errno(int e){return e==EHOSTUNREACH||e==ENETUNREACH||e==EHOSTDOWN;}
static void cidr_v4_words(const nf_cidr *c,uint32_t *dst,uint32_t *mask){
    uint8_t m[4]={0};prefix_mask(m,4,c->prefix_length);memcpy(dst,c->address,4);memcpy(mask,m,4);
}
static int native_add4(native_state *s,const nf_cidr *c){
    uint32_t dst=0,mask=0,block_gateway=loopback4_gateway();
    int host=c->prefix_length==32u?1:0;
    cidr_v4_words(c,&dst,&mask);
    /*
     * Do not scope the deny route to wlan/eth. The firmware-13.60 run of
     * AddRouteWithInterface accepted the call but produced a non-blocking
     * route. Use Sony's global AddRoute control plane with 127.0.0.1 as
     * gateway instead; one reversible host qualification must prove packet
     * rejection before mass installation.
     */
    return s->add4(&dst,&block_gateway,&mask,host);
}
static int native_del4(native_state *s,const nf_cidr *c){
    uint32_t dst=0,mask=0,block_gateway=loopback4_gateway();
    cidr_v4_words(c,&dst,&mask);
    return s->del4(&dst,&block_gateway,&mask);
}
static int native_add6(native_state *s,const nf_cidr *c){
    uint8_t loop[16]={0};loop[15]=1;
    return s->add6(c->address,loop,c->prefix_length);
}
static int native_del6(native_state *s,const nf_cidr *c){return s->del6(c->address,c->prefix_length);}
static int native_add(native_state *s,const nf_cidr *c){
    return c->family==NF_RULE_AF_IPV4?native_add4(s,c):native_add6(s,c);
}
static int native_del(native_state *s,const nf_cidr *c){
    return c->family==NF_RULE_AF_IPV4?native_del4(s,c):native_del6(s,c);
}

static void carrier_plan(native_state *s,int use4,int use6){
    s->carrier_count=0;s->carrier_use4=(uint8_t)!!use4;s->carrier_use6=(uint8_t)!!use6;
    if(use4){
        nf_cidr a={.family=NF_RULE_AF_IPV4,.prefix_length=1};
        nf_cidr b=a;b.address[0]=0x80u;
        s->carriers[s->carrier_count++]=a;s->carriers[s->carrier_count++]=b;
    }
    if(use6){
        nf_cidr a={.family=NF_RULE_AF_IPV6,.prefix_length=1};
        nf_cidr b=a;b.address[0]=0x80u;
        s->carriers[s->carrier_count++]=a;s->carriers[s->carrier_count++]=b;
    }
}
static int carrier_add(native_state *s,const nf_cidr *c){
    if(c->family==NF_RULE_AF_IPV4){
        uint32_t dst=0,mask=0;cidr_v4_words(c,&dst,&mask);
        return s->add4(&dst,&s->carrier_gateway4,&mask,0);
    }
    return s->add6(c->address,s->carrier_gateway6,c->prefix_length);
}
static int carrier_del(native_state *s,const nf_cidr *c){
    if(c->family==NF_RULE_AF_IPV4){
        uint32_t dst=0,mask=0;cidr_v4_words(c,&dst,&mask);
        return s->del4(&dst,&s->carrier_gateway4,&mask);
    }
    return s->del6(c->address,c->prefix_length);
}
static int carrier_shape(const native_state *s,const observed_route *r){
    if(!s||!r||r->is_default||r->cidr.prefix_length!=1u)return 0;
    uint32_t need=RTF_GATEWAY|RTF_STATIC;
    if((r->flags&need)!=need||(r->flags&RTF_HOST))return 0;
    if(r->cidr.family==NF_RULE_AF_IPV4)
        return s->carrier_use4&&r->ifindex==s->carrier_ifindex4&&
               gateway4_value(r,s->carrier_gateway4);
    return s->carrier_use6&&r->ifindex==s->carrier_ifindex6&&
           gateway6_value(r,s->carrier_gateway6);
}
static int verify_carriers(native_state *s){
    if(!s||!s->carrier_count)return -1;
    for(size_t i=0;i<s->carrier_count;++i){
        observed_route r;int matches=0;
        if(inspect_exact(&s->carriers[i],&r,&matches)!=0||matches!=1||!carrier_shape(s,&r)){
            nf_log_printf("[nanofirewall] split-transport verify=FAILED index=%zu matches=%d\n",i,matches);
            return -1;
        }
    }
    size_t d4=0,d6=0;
    if((s->carrier_use4&&default_count_family(AF_INET,&d4)!=0)||
       (s->carrier_use6&&default_count_family(AF_INET6,&d6)!=0)||
       d4||d6){
        nf_log_printf("[nanofirewall] split-transport verify=FAILED reason=DEFAULT_ROUTE_PRESENT ipv4=%zu ipv6=%zu\n",d4,d6);
        return -1;
    }
    return 0;
}
static int remove_carriers(nf_native_selective_route_ps5 *ctx){
    if(!ctx||!ctx->opaque)return -1;
    native_state *s=ctx->opaque;
    if(!ctx->transport_active&&!s->carrier_count)return 0;
    int failed=0;size_t removed=0;
    for(size_t i=s->carrier_count;i>0;--i){
        size_t k=i-1u;int matches=0;
        if(inspect_exact(&s->carriers[k],NULL,&matches)!=0||matches>1){failed=1;break;}
        if(matches==1){(void)carrier_del(s,&s->carriers[k]);++removed;}
    }
    if(!failed){
        for(size_t i=0;i<s->carrier_count;++i){
            int matches=0;
            if(inspect_exact(&s->carriers[i],NULL,&matches)!=0||matches!=0){failed=1;break;}
        }
    }
    if(failed){
        ctx->compromised=1;
        nf_log_puts("[nanofirewall] split-transport restore=FAILED residual-or-ambiguous-route");
        return -1;
    }
    nf_log_printf("[nanofirewall] split-transport restore=COMPLETE removed-routes=%zu\n",removed);
    ctx->transport_active=0;s->carrier_count=0;s->carrier_use4=s->carrier_use6=0;
    memset(s->carrier_gateway6,0,sizeof(s->carrier_gateway6));
    s->carrier_gateway4=s->carrier_ifindex4=s->carrier_ifindex6=0;
    return 0;
}
static int install_carriers(nf_native_selective_route_ps5 *ctx,
    uint32_t gateway4,uint32_t ifindex4,const uint8_t gateway6[16],uint32_t ifindex6,
    int use4,int use6){
    if(!ctx||!ctx->opened||!ctx->opaque||ctx->compromised||ctx->transport_active||
       (!use4&&!use6))return -1;
    native_state *s=ctx->opaque;size_t d4=0,d6=0;
    if((use4&&(!gateway4||!ifindex4||default_count_family(AF_INET,&d4)!=0||d4!=0))||
       (use6&&(!gateway6||!ifindex6||default_count_family(AF_INET6,&d6)!=0||d6!=0))){
        nf_log_printf("[nanofirewall] split-transport install=REFUSED reason=DEFAULTLESS_BASELINE_NOT_PROVEN ipv4-defaults=%zu ipv6-defaults=%zu\n",d4,d6);
        return -1;
    }
    s->carrier_gateway4=gateway4;s->carrier_ifindex4=ifindex4;
    if(gateway6)memcpy(s->carrier_gateway6,gateway6,16);
    s->carrier_ifindex6=ifindex6;carrier_plan(s,use4,use6);
    for(size_t i=0;i<s->carrier_count;++i){
        int matches=0;
        if(inspect_exact(&s->carriers[i],NULL,&matches)!=0||matches!=0){
            nf_log_printf("[nanofirewall] split-transport install=REFUSED preexisting-index=%zu matches=%d\n",i,matches);
            s->carrier_count=0;return -1;
        }
    }
    size_t attempted=0;ctx->transport_active=1;
    for(size_t i=0;i<s->carrier_count;++i){
        (void)carrier_add(s,&s->carriers[i]);attempted=i+1u;
    }
    if(verify_carriers(s)!=0){
        nf_log_puts("[nanofirewall] split-transport install=FAILED stage=READBACK; rolling back");
        if(remove_carriers(ctx)!=0)return -1;
        return -1;
    }
    nf_log_printf("[nanofirewall] split-transport=ACTIVE ipv4-carriers=%u ipv6-carriers=%u default4=ABSENT default6=ABSENT attempted=%zu owner=nanoFirewall\n",
                  (unsigned)(use4?2:0),(unsigned)(use6?2:0),attempted);
    return 0;
}
static int qualify_one4(native_state *s,const nf_cidr *target){
    int matches=0,e0=0,e1=0,e2=0;observed_route r;
    if(inspect_exact(target,NULL,&matches)!=0||matches!=0||probe_send(target,&e0)!=1)return -1;
    int raw_add=native_add4(s,target);
    if(inspect_exact(target,&r,&matches)!=0||matches!=1){
        (void)native_del4(s,target);return -1;
    }
    uint32_t need=RTF_GATEWAY|RTF_STATIC;
    int blocked=probe_send(target,&e1)==0&&reject_errno(e1);
    int host_flag=(r.flags&RTF_HOST)!=0;
    /*
     * The exact route was located through inspect_exact(), which compares
     * the parsed destination+netmask CIDR to target. Firmware 13.60 may omit
     * RTF_HOST even for that exact /32. Do not confuse an advisory flag with
     * packet-effect authority.
     */
    int shape=(r.flags&need)==need&&
              r.ifindex==s->route_ifindex4&&gateway4_loopback(&r);
    int raw_del=native_del4(s,target);
    int absent=inspect_exact(target,NULL,&matches)==0&&matches==0;
    int restored=probe_send(target,&e2)==1;
    nf_log_printf("[nanofirewall] NATIVE_ROUTE_QUALIFY family=IPv4 strategy=GLOBAL_LOOPBACK add-raw=0x%08x del-raw=0x%08x shape=%s gateway=LOOPBACK prefix=%u host-flag=%u host-flag-authority=ADVISORY flags=0x%08x route-ifindex=%u expected-lo0-ifindex=%u wan-ifindex=%u blocked=%u errno=%d cleanup=%s restored-send=%u\n",
                  (unsigned)raw_add,(unsigned)raw_del,shape?"MATCH":"MISMATCH",
                  (unsigned)r.cidr.prefix_length,(unsigned)host_flag,(unsigned)r.flags,
                  (unsigned)r.ifindex,(unsigned)s->route_ifindex4,
                  (unsigned)s->wan_ifindex4,(unsigned)blocked,e1,
                  absent?"CLEAN":"RESIDUAL",(unsigned)restored);
    return shape&&blocked&&absent&&restored?0:-1;
}
static int qualify_one6(native_state *s,const nf_cidr *target){
    int matches=0,e0=0,e1=0,e2=0;observed_route r;
    if(inspect_exact(target,NULL,&matches)!=0||matches!=0||probe_send(target,&e0)!=1)return -1;
    int raw_add=native_add6(s,target);
    if(inspect_exact(target,&r,&matches)!=0||matches!=1){
        (void)native_del6(s,target);return -1;
    }
    int blocked=probe_send(target,&e1)==0&&reject_errno(e1);
    int shape=gateway6_loopback(&r)&&(r.flags&RTF_GATEWAY)&&(r.flags&RTF_STATIC);
    int raw_del=native_del6(s,target);
    int absent=inspect_exact(target,NULL,&matches)==0&&matches==0;
    int restored=probe_send(target,&e2)==1;
    nf_log_printf("[nanofirewall] NATIVE_ROUTE_QUALIFY family=IPv6 add-raw=0x%08x del-raw=0x%08x shape=%s ifindex=%u blocked=%u errno=%d cleanup=%s restored-send=%u\n",
                  (unsigned)raw_add,(unsigned)raw_del,shape?"MATCH":"MISMATCH",
                  (unsigned)r.ifindex,(unsigned)blocked,e1,absent?"CLEAN":"RESIDUAL",(unsigned)restored);
    if(shape){s->v6_ifindex=r.ifindex;s->v6_signature_flags=(uint8_t)(r.flags&(RTF_GATEWAY|RTF_STATIC|RTF_REJECT));}
    if(!absent||!restored)return -1;
    return shape&&blocked?0:1;
}

static ssize_t cidr_array_find(const nf_cidr *array,size_t count,const nf_cidr *key){
    size_t lo=0,hi=count;
    while(lo<hi){
        size_t mid=lo+(hi-lo)/2u;
        int cmp=cidr_cmp(&array[mid],key);
        if(cmp<0)lo=mid+1u;else hi=mid;
    }
    return lo<count&&cidr_cmp(&array[lo],key)==0?(ssize_t)lo:-1;
}

static int previous_deny_shape(const observed_route *r,unsigned lo0){
    if(!r||r->is_default||!lo0||r->ifindex!=(uint32_t)lo0)return 0;
    if(!public_target(&r->cidr))return 0;
    uint32_t need=RTF_GATEWAY|RTF_STATIC;
    if((r->flags&need)!=need)return 0;
    return r->cidr.family==NF_RULE_AF_IPV4?gateway4_loopback(r):
           r->cidr.family==NF_RULE_AF_IPV6?gateway6_loopback(r):0;
}

static int collect_previous_denies(const nf_cidr *wanted,size_t wanted_count,
                                   nf_cidr *plan,size_t capacity,size_t *out_count){
    if(!wanted||!wanted_count||!plan||!out_count)return -1;
    *out_count=0;
    unsigned lo0=if_nametoindex("lo0");if(!lo0)return -1;
    const int families[]={AF_INET,AF_INET6};
    for(size_t f=0;f<2u;++f){
        uint8_t *buf=NULL;size_t bytes=0;
        if(dump_family(families[f],&buf,&bytes)!=0)return -1;
        size_t off=0;
        while(off<bytes){
            if(bytes-off<sizeof(struct rt_msghdr)){free(buf);return -1;}
            const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
            if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
            observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
            if(parsed==0&&!r.is_default){
                ssize_t wanted_index=cidr_array_find(wanted,wanted_count,&r.cidr);
                int inherited_owned=previous_deny_shape(&r,lo0);
                /*
                 * Current-policy exact routes remain fail-closed: if one is
                 * present but does not carry our strict native deny shape,
                 * it is foreign and must never be deleted.
                 *
                 * Conversely, a prior generation can contain routes no
                 * longer present in today's refreshed table. Once the route
                 * independently proves the nanoFirewall deny signature
                 * (public canonical CIDR, lo0 owner, static/gateway flags,
                 * loopback gateway), recover it too. Otherwise two stale
                 * prefixes are enough to leave GATEWAY_SPECIFIC_ESCAPE and
                 * prevent the resident from restarting.
                 */
                if(wanted_index>=0&&!inherited_owned){
                    nf_log_printf("[nanofirewall] previous-generation-recovery=REFUSED reason=FOREIGN_EXACT_ROUTE family=%u prefix=%u ifindex=%u flags=0x%08x\n",
                                  (unsigned)r.cidr.family,(unsigned)r.cidr.prefix_length,
                                  (unsigned)r.ifindex,(unsigned)r.flags);
                    free(buf);return -1;
                }
                if(inherited_owned){
                    if(*out_count>=capacity){free(buf);return -1;}
                    plan[(*out_count)++]=r.cidr;
                }
            }else if(parsed<0){
                free(buf);return -1;
            }
            off+=rtm->rtm_msglen;
        }
        free(buf);
    }
    qsort(plan,*out_count,sizeof(*plan),cidr_cmp);
    for(size_t i=1;i<*out_count;++i)
        if(cidr_cmp(&plan[i-1u],&plan[i])==0)return -1;
    return 0;
}

static int default_ifindex6(uint32_t *ifindex){
    if(!ifindex)return -1;*ifindex=0;
    uint8_t *buf=NULL;size_t bytes=0;if(dump_family(AF_INET6,&buf,&bytes))return -1;
    size_t off=0,count=0;uint32_t found=0;
    while(off<bytes){
        if(bytes-off<sizeof(struct rt_msghdr)){free(buf);return -1;}
        const struct rt_msghdr *rtm=(const struct rt_msghdr *)(buf+off);
        if(rtm->rtm_msglen<sizeof(*rtm)||rtm->rtm_msglen>bytes-off){free(buf);return -1;}
        observed_route r;int parsed=parse_route(buf+off,rtm->rtm_msglen,&r);
        if(parsed==0&&r.is_default&&(r.flags&RTF_GATEWAY)){++count;found=r.ifindex;}
        else if(parsed<0){free(buf);return -1;}
        off+=rtm->rtm_msglen;
    }
    free(buf);
    if(count==0)return 1;
    if(count!=1||!found)return -1;
    *ifindex=found;return 0;
}

static int inherited_carrier_pair(native_state *s,int family,
                                  nf_cidr pair[2],observed_route routes[2]){
    (void)s;
    memset(pair,0,2u*sizeof(*pair));memset(routes,0,2u*sizeof(*routes));
    pair[0].family=family==AF_INET?NF_RULE_AF_IPV4:NF_RULE_AF_IPV6;
    pair[0].prefix_length=1u;pair[1]=pair[0];pair[1].address[0]=0x80u;
    int m0=0,m1=0;
    if(inspect_exact(&pair[0],&routes[0],&m0)!=0||
       inspect_exact(&pair[1],&routes[1],&m1)!=0)return -1;
    if(m0==0&&m1==0)return 0;
    if(m0!=1||m1!=1)return -1;
    uint32_t need=RTF_GATEWAY|RTF_STATIC;
    if((routes[0].flags&need)!=need||(routes[1].flags&need)!=need||
       (routes[0].flags&RTF_HOST)||(routes[1].flags&RTF_HOST)||
       !routes[0].ifindex||routes[0].ifindex!=routes[1].ifindex)return -1;
    unsigned lo0=if_nametoindex("lo0");
    if(!lo0||routes[0].ifindex==(uint32_t)lo0)return -1;
    if(family==AF_INET){
        if(routes[0].gateway_family!=NF_RULE_AF_IPV4||
           routes[1].gateway_family!=NF_RULE_AF_IPV4||
           memcmp(routes[0].gateway,routes[1].gateway,4)!=0)return -1;
        if(gateway4_loopback(&routes[0]))return -1;
    }else{
        if(routes[0].gateway_family!=NF_RULE_AF_IPV6||
           routes[1].gateway_family!=NF_RULE_AF_IPV6||
           memcmp(routes[0].gateway,routes[1].gateway,16)!=0)return -1;
        if(gateway6_loopback(&routes[0]))return -1;
    }
    return 1;
}

static int recover_previous_generation_opened(native_state *s,
                                              const nf_cidr *entries,size_t count,
                                              int *disabled4,int *disabled6){
    if(disabled4)*disabled4=0;if(disabled6)*disabled6=0;
    if(!s||!entries||!count||count>NF_CIDR_TABLE_MAX_ENTRIES)return -1;
    nf_cidr *wanted=calloc(count,sizeof(*wanted));
    nf_cidr *plan=calloc(NF_CIDR_TABLE_MAX_ENTRIES,sizeof(*plan));
    if(!wanted||!plan){free(wanted);free(plan);return -1;}
    memcpy(wanted,entries,count*sizeof(*wanted));
    qsort(wanted,count,sizeof(*wanted),cidr_cmp);
    size_t unique=0;
    for(size_t i=0;i<count;++i){
        if(unique&&cidr_cmp(&wanted[unique-1u],&wanted[i])==0)continue;
        wanted[unique++]=wanted[i];
    }

    nf_cidr pair4[2],pair6[2];observed_route routes4[2],routes6[2];
    int carrier4=inherited_carrier_pair(s,AF_INET,pair4,routes4);
    int carrier6=inherited_carrier_pair(s,AF_INET6,pair6,routes6);
    if(carrier4<0||carrier6<0){free(wanted);free(plan);return -1;}

    size_t stale=0;
    if(collect_previous_denies(wanted,unique,plan,NF_CIDR_TABLE_MAX_ENTRIES,&stale)!=0){
        free(wanted);free(plan);return -1;
    }
    if(!stale){
        free(wanted);free(plan);
        return 0;
    }

    size_t d4=0,d6=0;
    if(default_count_family(AF_INET,&d4)!=0||default_count_family(AF_INET6,&d6)!=0||
       d4>1u||d6>1u){
        free(wanted);free(plan);return -1;
    }

    nf_log_printf("[nanofirewall] previous-generation-recovery=BEGIN inherited-denies=%zu carrier4=%u carrier6=%u defaults4=%zu defaults6=%zu\n",
                  stale,(unsigned)(carrier4==1),(unsigned)(carrier6==1),d4,d6);

    size_t removed=0;
    for(size_t i=0;i<stale;++i){
        (void)native_del(s,&plan[i]);++removed;
        if((removed&255u)==0u)
            nf_log_printf("[nanofirewall] previous-generation-recovery deny-progress=%zu/%zu\n",removed,stale);
    }
    size_t residual=0;
    if(collect_previous_denies(wanted,unique,plan,NF_CIDR_TABLE_MAX_ENTRIES,&residual)!=0||residual!=0){
        nf_log_printf("[nanofirewall] previous-generation-recovery=FAILED stage=DENY_READBACK residual=%zu\n",residual);
        free(wanted);free(plan);return -1;
    }

    if(carrier4==1){
        uint32_t gateway4=0;memcpy(&gateway4,routes4[0].gateway,4);
        for(size_t i=0;i<2u;++i){
            uint32_t dst=0,mask=0;cidr_v4_words(&pair4[i],&dst,&mask);
            (void)s->del4(&dst,&gateway4,&mask);
        }
        int m0=0,m1=0;
        if(inspect_exact(&pair4[0],NULL,&m0)!=0||inspect_exact(&pair4[1],NULL,&m1)!=0||m0||m1){
            free(wanted);free(plan);return -1;
        }
        if(d4==0){
            int raw=s->set4(&gateway4);
            uint32_t idx=0;
            if(default_ifindex4(&idx)!=0||idx!=routes4[0].ifindex){
                nf_log_printf("[nanofirewall] previous-generation-recovery=FAILED stage=RESTORE_DEFAULT4 raw=0x%08x expected-ifindex=%u observed-ifindex=%u\n",
                              (unsigned)raw,(unsigned)routes4[0].ifindex,(unsigned)idx);
                free(wanted);free(plan);return -1;
            }
        }
    }else if(d4==0){
        nf_log_puts("[nanofirewall] previous-generation-recovery=REFUSED reason=IPV4_DEFAULTLESS_WITHOUT_OWNED_CARRIER");
        free(wanted);free(plan);return -1;
    }

    if(carrier6==1){
        for(size_t i=0;i<2u;++i)(void)s->del6(pair6[i].address,pair6[i].prefix_length);
        int m0=0,m1=0;
        if(inspect_exact(&pair6[0],NULL,&m0)!=0||inspect_exact(&pair6[1],NULL,&m1)!=0||m0||m1){
            free(wanted);free(plan);return -1;
        }
        if(d6==0){
            uint32_t native6=0;
            if(unique_native_id(s->name_to_index,routes6[0].ifindex,&native6)!=0){
                free(wanted);free(plan);return -1;
            }
            int raw=s->set6((int)native6,routes6[0].gateway);
            uint32_t idx=0;
            if(default_ifindex6(&idx)!=0||idx!=routes6[0].ifindex){
                nf_log_printf("[nanofirewall] previous-generation-recovery=FAILED stage=RESTORE_DEFAULT6 raw=0x%08x expected-ifindex=%u observed-ifindex=%u\n",
                              (unsigned)raw,(unsigned)routes6[0].ifindex,(unsigned)idx);
                free(wanted);free(plan);return -1;
            }
        }
    }else if(d6==0){
        if(disabled6)*disabled6=1;
        nf_log_puts("[nanofirewall] previous-generation-recovery family=IPv6 inherited=FAIL_CLOSED_WAN_DISABLED no-carrier=1");
    }

    nf_log_printf("[nanofirewall] previous-generation-recovery=COMPLETE removed-denies=%zu restored-default4=%u restored-default6=%u disabled4=%u disabled6=%u\n",
                  removed,(unsigned)(carrier4==1&&d4==0),(unsigned)(carrier6==1&&d6==0),
                  disabled4?(unsigned)*disabled4:0u,disabled6?(unsigned)*disabled6:0u);
    free(wanted);free(plan);return 0;
}

int nf_native_selective_route_ps5_recover_previous_generation(
    const nf_cidr *entries,size_t count,int *disabled4,int *disabled6){
    nf_native_selective_route_ps5 ctx;
    if(nf_native_selective_route_ps5_open(&ctx)!=0)return -1;
    native_state *s=ctx.opaque;
    int rc=recover_previous_generation_opened(s,entries,count,disabled4,disabled6);
    if(rc!=0){ctx.compromised=1;}
    if(rc==0&&nf_native_selective_route_ps5_close(&ctx)!=0)return -1;
    if(rc!=0){
        if(s&&s->net_initialized&&s->net_term)(void)s->net_term();
        if(s&&s->module)dlclose(s->module);
        free(s);memset(&ctx,0,sizeof(ctx));
    }
    return rc;
}

int nf_native_selective_route_ps5_open(nf_native_selective_route_ps5 *ctx){
    if(!ctx)return -1;memset(ctx,0,sizeof(*ctx));
    native_state *s=calloc(1,sizeof(*s));if(!s)return -1;
    s->module=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!s->module){free(s);return -1;}
#define RESOLVE(field,type,name) s->field=(type)dlsym(s->module,name)
    RESOLVE(net_init,net_init_fn,"sceNetInit");RESOLVE(net_term,net_term_fn,"sceNetTerm");
    RESOLVE(get4,get4_fn,"sceNetConfigGetDefaultRoute");
    RESOLVE(get6,get6_fn,"sceNetConfigGetDefaultRoute6");
    RESOLVE(set4,set4_fn,"sceNetConfigSetDefaultRoute");
    RESOLVE(set6,set6_fn,"sceNetConfigSetDefaultRoute6");
    RESOLVE(add4,add4_fn,"sceNetConfigAddRoute");
    RESOLVE(add4if,add4if_fn,"sceNetConfigAddRouteWithInterface");
    RESOLVE(del4,del4_fn,"sceNetConfigDelRoute");
    RESOLVE(add6,add6_fn,"sceNetConfigAddRoute6");RESOLVE(del6,del6_fn,"sceNetConfigDelRoute6");
    RESOLVE(name_to_index,name_to_index_fn,"sceNetGetNameToIndex");
#undef RESOLVE
    if(!s->net_init||!s->net_term||!s->get4||!s->get6||!s->set4||!s->set6||
       !s->add4||!s->add4if||!s->del4||!s->add6||!s->del6||!s->name_to_index){
        nf_log_puts("[nanofirewall] native-selective open=FAILED stage=SYMBOLS");
        dlclose(s->module);free(s);return -1;
    }
    int raw=s->net_init();
    if(raw<0){
        nf_log_printf("[nanofirewall] native-selective open=FAILED stage=sceNetInit raw=0x%08x\n",(unsigned)raw);
        dlclose(s->module);free(s);return -1;
    }
    s->net_initialized=1;ctx->opaque=s;ctx->opened=1;
    nf_log_printf("[nanofirewall] native-selective open=READY transport=libSceNet PF_ROUTE=READBACK_ONLY init-raw=0x%08x\n",(unsigned)raw);
    return 0;
}
int nf_native_selective_route_ps5_qualify(nf_native_selective_route_ps5 *ctx,
    const nf_cidr *targets,size_t count,int need4,int need6){
    if(!ctx||!ctx->opened||!ctx->opaque||!targets||!count||ctx->active)return -1;
    native_state *s=ctx->opaque;
    const nf_cidr *v4=NULL,*v6=NULL;
    for(size_t i=0;i<count;++i){
        if(!v4&&targets[i].family==NF_RULE_AF_IPV4&&targets[i].prefix_length==32u)v4=&targets[i];
        if(!v6&&targets[i].family==NF_RULE_AF_IPV6&&targets[i].prefix_length==128u)v6=&targets[i];
    }
    if((need4&&!v4)||(need6&&!v6))return -1;
    if(need4){
        uint32_t gw=0,idx=0,native=0;int current=current_v4_context(s,&gw,&idx,&native);
        if(current!=0)return -1;
        unsigned lo0=if_nametoindex("lo0");
        if(!lo0)return -1;
        s->gateway4=gw;s->wan_ifindex4=idx;s->native_if4=native;
        s->route_ifindex4=(uint32_t)lo0;
        int q4=qualify_one4(s,v4);
        if(q4!=0)return -1;
        s->qualified4=1;
    }
    if(need6){
        int q6=qualify_one6(s,v6);
        if(q6<0)return -1;
        if(q6==0)s->qualified6=1;
        else nf_log_puts("[nanofirewall] native-selective family=IPv6 deny=UNQUALIFIED policy=FAIL_CLOSED_WAN_DISABLED transport-carriers=0");
    }
    int any_qualified=(need4&&s->qualified4)||(need6&&s->qualified6);
    if((need4||need6)&&!any_qualified)return -1;
    nf_log_printf("[nanofirewall] native-selective qualification=PASS ipv4=%s ipv6=%s mutation-samples=RESTORED\n",
                  need4?(s->qualified4?"PASS":"WAN_DISABLED"):"NOT_REQUIRED",
                  need6?(s->qualified6?"PASS":"WAN_DISABLED"):"NOT_REQUIRED");
    return 0;
}
static int all_states_owned(const native_state *s,const uint8_t *state){
    for(size_t i=0;i<s->owned_count;++i)if(state[i]!=NF_NATIVE_STATE_OWNED)return 0;
    return 1;
}
static int verify_owned(native_state *s){
    uint8_t *state=calloc(s->owned_count,1u);if(!state)return -1;
    int rc=scan_owned(s,state);
    if(rc==0&&!all_states_owned(s,state)){
        for(size_t i=0;i<s->owned_count;++i)if(state[i]!=NF_NATIVE_STATE_OWNED){
            nf_log_printf("[nanofirewall] native-selective verify=FAILED index=%zu state=%u\n",i,(unsigned)state[i]);break;
        }
        rc=-1;
    }
    free(state);return rc;
}
int nf_native_selective_route_ps5_sync_split_transport(
    nf_native_selective_route_ps5 *ctx,
    uint32_t gateway4,uint32_t ifindex4,
    const uint8_t gateway6[16],uint32_t ifindex6,
    int use4,int use6){
    if(!ctx||!ctx->opened||!ctx->opaque||ctx->compromised)return -1;
    native_state *s=ctx->opaque;
    size_t d4=0,d6=0;
    if((use4&&default_count_family(AF_INET,&d4)!=0)||
       (use6&&default_count_family(AF_INET6,&d6)!=0)||
       d4||d6){
        nf_log_printf("[nanofirewall] split-transport sync=REFUSED reason=DEFAULT_ROUTE_PRESENT requested4=%u requested6=%u defaults4=%zu defaults6=%zu\n",
                      (unsigned)!!use4,(unsigned)!!use6,d4,d6);
        return -1;
    }
    int effective4=use4&&s->qualified4;
    int effective6=use6&&s->qualified6;
    if(!effective4&&!effective6)return -1;
    /* This also runs on every steady-state reconciliation tick. Only log
     * the unqualified-family policy when carriers are installed/rebuilt. */
    int initial=!ctx->transport_active;
    int changed=s->carrier_use4!=(uint8_t)!!effective4||
                s->carrier_use6!=(uint8_t)!!effective6||
                (effective4&&(s->carrier_gateway4!=gateway4||s->carrier_ifindex4!=ifindex4))||
                (effective6&&(s->carrier_ifindex6!=ifindex6||
                        memcmp(s->carrier_gateway6,gateway6,16)!=0));
    if(!initial&&!changed)return 0;
    if(use4&&!effective4)
        nf_log_puts("[nanofirewall] split-transport family=IPv4 carriers=DISABLED reason=DENY_UNQUALIFIED fail-closed=1");
    if(use6&&!effective6)
        nf_log_puts("[nanofirewall] split-transport family=IPv6 carriers=DISABLED reason=DENY_UNQUALIFIED fail-closed=1");
    if(initial)
        return install_carriers(ctx,gateway4,ifindex4,gateway6,ifindex6,effective4,effective6);
    nf_log_puts("[nanofirewall] split-transport topology=CHANGED action=REBUILD_DEFAULTLESS_CARRIERS");
    if(remove_carriers(ctx)!=0)return -1;
    if(install_carriers(ctx,gateway4,ifindex4,gateway6,ifindex6,effective4,effective6)!=0){
        ctx->compromised=1;return -1;
    }
    return 0;
}
int nf_native_selective_route_ps5_enforce(nf_native_selective_route_ps5 *ctx,
    const nf_cidr *entries,size_t count){
    if(!ctx||!ctx->opened||ctx->active||!ctx->transport_active||
       ctx->compromised||!ctx->opaque||
       !entries||!count||count>NF_CIDR_TABLE_MAX_ENTRIES)return -1;
    native_state *s=ctx->opaque;
    s->owned=calloc(count,sizeof(*s->owned));if(!s->owned)return -1;
    size_t selected=0,skipped4=0,skipped6=0;
    for(size_t i=0;i<count;++i){
        if(!public_target(&entries[i]))goto fail;
        if(entries[i].family==NF_RULE_AF_IPV4&&!s->qualified4){++skipped4;continue;}
        if(entries[i].family==NF_RULE_AF_IPV6&&!s->qualified6){++skipped6;continue;}
        s->owned[selected++]=entries[i];
    }
    if(!selected)goto fail;
    qsort(s->owned,selected,sizeof(*s->owned),cidr_cmp);
    size_t unique=0;
    for(size_t i=0;i<selected;++i){if(unique&&cidr_cmp(&s->owned[unique-1u],&s->owned[i])==0)continue;s->owned[unique++]=s->owned[i];}
    s->owned_count=unique;
    nf_log_printf("[nanofirewall] native-selective family-filter selected=%zu skipped-ipv4=%zu skipped-ipv6=%zu ipv4-qualified=%u ipv6-qualified=%u\n",
                  unique,skipped4,skipped6,(unsigned)s->qualified4,(unsigned)s->qualified6);
    uint8_t *pre=calloc(unique,1u);if(!pre)goto fail;
    if(scan_owned(s,pre)!=0){free(pre);goto fail;}
    for(size_t i=0;i<unique;++i)if(pre[i]!=NF_NATIVE_STATE_ABSENT){
        nf_log_printf("[nanofirewall] native-selective enforce=REFUSED preexisting-index=%zu state=%u\n",i,(unsigned)pre[i]);
        free(pre);goto fail;
    }
    free(pre);
    s->installed_count=0;
    size_t raw_negative=0;
    for(size_t i=0;i<unique;++i){
        int raw=native_add(s,&s->owned[i]);if(raw<0)++raw_negative;
        s->installed_count=i+1u;
        if((i&255u)==0u)nf_log_printf("[nanofirewall] native-selective add progress=%zu/%zu raw-negative=%zu\n",i+1u,unique,raw_negative);
    }
    if(verify_owned(s)!=0){
        nf_log_puts("[nanofirewall] native-selective enforce=FAILED stage=READBACK; rolling back");
        ctx->active=1;
        if(nf_native_selective_route_ps5_restore(ctx)!=0)ctx->compromised=1;
        return -1;
    }
    ctx->active=1;
    nf_log_printf("[nanofirewall] native-selective=INSTALLED_READBACK_OK routes=%zu raw-negative=%zu authority=libSceNet ipv4-scope=GLOBAL ipv4-owner=lo0 ipv4-block-gateway=LOOPBACK default-route=ABSENT split-transport=ACTIVE\n",unique,raw_negative);
    return 0;
fail:
    free(s->owned);s->owned=NULL;s->owned_count=s->installed_count=0;return -1;
}
int nf_native_selective_route_ps5_reconcile(nf_native_selective_route_ps5 *ctx){
    if(!ctx||!ctx->active||ctx->compromised||!ctx->opaque)return -1;
    native_state *s=ctx->opaque;
    int has4=0;for(size_t i=0;i<s->owned_count;++i)if(s->owned[i].family==NF_RULE_AF_IPV4){has4=1;break;}
    if(ctx->transport_active){
        if(verify_carriers(s)!=0){ctx->compromised=1;return -1;}
        if(has4){
            unsigned lo0=if_nametoindex("lo0");
            if(!lo0||(uint32_t)lo0!=s->route_ifindex4){
                nf_log_puts("[nanofirewall] native-selective reconcile=FAILED reason=LOOPBACK_IDENTITY_CHANGED");
                ctx->compromised=1;return -1;
            }
        }
    }else if(has4){
        nf_log_puts("[nanofirewall] native-selective reconcile=FAILED reason=SPLIT_TRANSPORT_MISSING");
        ctx->compromised=1;return -1;
    }
    uint8_t *state=calloc(s->owned_count,1u);if(!state)return -1;
    if(scan_owned(s,state)!=0){free(state);ctx->compromised=1;return -1;}
    size_t restored=0;
    for(size_t i=0;i<s->owned_count;++i){
        if(state[i]==NF_NATIVE_STATE_OWNED)continue;
        if(state[i]==NF_NATIVE_STATE_FOREIGN||state[i]==NF_NATIVE_STATE_AMBIGUOUS||
           state[i]==NF_NATIVE_STATE_BYPASS||state[i]==NF_NATIVE_STATE_OWNED_BYPASS){
            nf_log_printf("[nanofirewall] native-selective reconcile=REFUSED index=%zu state=%u\n",i,(unsigned)state[i]);
            free(state);ctx->compromised=1;return -1;
        }
        (void)native_add(s,&s->owned[i]);++restored;
    }
    free(state);
    if(verify_owned(s)!=0){ctx->compromised=1;return -1;}
    if(restored)nf_log_printf("[nanofirewall] native-selective reconcile=RESTORED missing-routes=%zu\n",restored);
    return 0;
}
int nf_native_selective_route_ps5_restore(nf_native_selective_route_ps5 *ctx){
    if(!ctx||!ctx->opened||!ctx->opaque)return -1;
    native_state *s=ctx->opaque;
    if(ctx->transport_active&&remove_carriers(ctx)!=0)return -1;
    if(!s->owned_count){ctx->active=0;return 0;}
    uint8_t *state=calloc(s->owned_count,1u);if(!state)return -1;
    if(scan_owned(s,state)!=0){free(state);ctx->compromised=1;return -1;}
    size_t removed=0;
    for(size_t i=s->owned_count;i>0;--i){
        size_t k=i-1u;
        if(state[k]==NF_NATIVE_STATE_ABSENT||state[k]==NF_NATIVE_STATE_BYPASS)continue;
        if(state[k]!=NF_NATIVE_STATE_OWNED&&state[k]!=NF_NATIVE_STATE_OWNED_BYPASS){
            nf_log_printf("[nanofirewall] native-selective restore=REFUSED index=%zu state=%u\n",k,(unsigned)state[k]);
            free(state);ctx->compromised=1;return -1;
        }
        (void)native_del(s,&s->owned[k]);++removed;
    }
    free(state);
    state=calloc(s->owned_count,1u);if(!state){ctx->compromised=1;return -1;}
    if(scan_owned(s,state)!=0){free(state);ctx->compromised=1;return -1;}
    int failed=0;
    for(size_t i=0;i<s->owned_count;++i)
        if(state[i]==NF_NATIVE_STATE_OWNED||state[i]==NF_NATIVE_STATE_OWNED_BYPASS||
           state[i]==NF_NATIVE_STATE_FOREIGN||state[i]==NF_NATIVE_STATE_AMBIGUOUS)failed=1;
    free(state);
    if(failed){ctx->compromised=1;nf_log_puts("[nanofirewall] native-selective restore=FAILED residual-route");return -1;}
    nf_log_printf("[nanofirewall] native-selective restore=COMPLETE removed-routes=%zu\n",removed);
    free(s->owned);s->owned=NULL;s->owned_count=s->installed_count=0;ctx->active=0;return 0;
}
int nf_native_selective_route_ps5_close(nf_native_selective_route_ps5 *ctx){
    if(!ctx)return -1;
    native_state *s=ctx->opaque;
    if(!s){memset(ctx,0,sizeof(*ctx));return 0;}
    if(ctx->active||ctx->transport_active||ctx->compromised||s->owned_count){
        nf_log_printf("[nanofirewall] native-selective close=REFUSED active=%u transport=%u compromised=%u owned=%zu\n",
                      (unsigned)ctx->active,(unsigned)ctx->transport_active,
                      (unsigned)ctx->compromised,s->owned_count);
        return -1;
    }
    int raw=0;if(s->net_initialized&&s->net_term)raw=s->net_term();
    if(s->module)dlclose(s->module);free(s);
    nf_log_printf("[nanofirewall] native-selective close=COMPLETE term-raw=0x%08x\n",(unsigned)raw);
    memset(ctx,0,sizeof(*ctx));return 0;
}
