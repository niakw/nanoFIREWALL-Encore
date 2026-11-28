#include "traffic_trace_ps5.h"
#include "traffic_trace.h"
#include "dns_packet.h"
#include "runtime_log.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/bpf.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define MAX_TAPS 16
#define MAX_HINTS 128
#define MAX_EVENTS 64
typedef struct {int fd;unsigned dlt,index;nf_direction dir;size_t len;uint8_t *buf;char name[IFNAMSIZ];} tap;
static tap taps[MAX_TAPS];static size_t count;
typedef struct {nf_rule_family family;uint8_t ip[16];char name[254];uint64_t until;} hint;
static hint hints[MAX_HINTS];static size_t hint_next;
typedef struct {nf_flow flow;uint64_t until;} recent;
static recent seen[128];static size_t seen_next;
static int open_bpf(void){
    int fd=open("/dev/bpf",O_RDONLY|O_NONBLOCK|O_CLOEXEC);
    if(fd>=0)return fd;
    for(unsigned i=0;i<32;++i){char path[32];snprintf(path,sizeof(path),"/dev/bpf%u",i);
        fd=open(path,O_RDONLY|O_NONBLOCK|O_CLOEXEC);if(fd>=0)return fd;
        if(errno!=EBUSY&&errno!=ENOENT&&errno!=ENXIO)break;}
    return -1;
}
static void attach(const char *name,unsigned index,nf_direction dir){
    if(count>=MAX_TAPS)return;
    int fd=open_bpf();if(fd<0){
        nf_reject_log_printf("TRACE_UNAVAILABLE interface=%s direction=%s stage=open-bpf errno=%d",name,dir==NF_DIR_OUT?"OUT":"IN",errno);return;}
    struct ifreq req;memset(&req,0,sizeof(req));snprintf(req.ifr_name,sizeof(req.ifr_name),"%s",name);
    unsigned one=1,dl=0,len=0,direction=dir==NF_DIR_OUT?BPF_D_OUT:BPF_D_IN;
    /* Read-only, non-promiscuous tap. No interface creation, no injection. */
    struct bpf_insn insn=BPF_STMT(BPF_RET|BPF_K,2048);
    struct bpf_program filter={.bf_len=1,.bf_insns=&insn};
    if(ioctl(fd,BIOCSETIF,&req)<0||ioctl(fd,BIOCSDIRECTION,&direction)<0||
       ioctl(fd,BIOCIMMEDIATE,&one)<0||ioctl(fd,BIOCGDLT,&dl)<0||
       ioctl(fd,BIOCGBLEN,&len)<0||ioctl(fd,BIOCSETF,&filter)<0||
       (dl!=0&&dl!=1&&dl!=12)||!len||len>1024u*1024u){
        nf_reject_log_printf("TRACE_UNAVAILABLE interface=%s direction=%s stage=configure-bpf errno=%d dlt=%u",name,dir==NF_DIR_OUT?"OUT":"IN",errno,dl);
        close(fd);return;
    }
    uint8_t *buf=malloc(len);if(!buf){close(fd);return;}
    tap *t=&taps[count++];*t=(tap){.fd=fd,.dlt=dl,.index=index,.dir=dir,.len=len,.buf=buf};
    snprintf(t->name,sizeof(t->name),"%s",name);
    nf_reject_log_printf("TRACE_READY interface=%s direction=%s linktype=%u; interface observation, not kernel verdict",name,dir==NF_DIR_OUT?"OUT":"IN",dl);
}
void nf_traffic_trace_start(void){
    struct ifaddrs *all=NULL;
    if(getifaddrs(&all)!=0){nf_reject_log_printf("TRACE_UNAVAILABLE stage=getifaddrs errno=%d",errno);return;}
    unsigned indices[MAX_TAPS/2];size_t n=0;
    for(struct ifaddrs *a=all;a&&n<MAX_TAPS/2;a=a->ifa_next){
        if(!a->ifa_name||!a->ifa_addr||!(a->ifa_flags&IFF_UP)||(a->ifa_flags&IFF_LOOPBACK)||
           (a->ifa_addr->sa_family!=AF_INET&&a->ifa_addr->sa_family!=AF_INET6))continue;
        unsigned idx=if_nametoindex(a->ifa_name);if(!idx)continue;
        int duplicate=0;for(size_t i=0;i<n;++i)if(indices[i]==idx)duplicate=1;
        if(duplicate)continue;
        indices[n++]=idx;attach(a->ifa_name,idx,NF_DIR_OUT);attach(a->ifa_name,idx,NF_DIR_IN);
    }
    freeifaddrs(all);
    if(!count)nf_reject_log_printf("TRACE_UNAVAILABLE no native interface taps; packet addresses and actual verdicts not observable");
}
static const char *host_hint(const nf_traffic_packet *p,uint64_t now){
    const uint8_t *ip=p->flow.direction==NF_DIR_OUT?p->flow.destination:p->flow.source;
    const char *name=NULL;
    for(size_t i=0;i<MAX_HINTS;++i)if(hints[i].until>now&&hints[i].family==p->flow.family&&!memcmp(hints[i].ip,ip,16)){
        if(name&&strcmp(name,hints[i].name))return "ambiguous-dns";
        name=hints[i].name;}
    return name?name:"unknown";
}
static void event(const tap *t,const nf_ipfw_table_plan *table,const nf_firewall_policy *policy,nf_traffic_packet *p,uint64_t now){
    p->flow.interface_id=t->index;
    char dns[254];uint16_t qtype=0;int named=p->dns&&nf_traffic_dns_name(p->dns,p->dns_size,dns,sizeof(dns),&qtype)==0;
    const char *selector="NONE";
    if(named&&policy){
        if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&nf_domain_list_match(&policy->deny_domains,dns,NULL))selector="DENYLIST";
        else if(policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT&&nf_domain_list_match(&policy->allow_domains,dns,NULL))selector="ALLOWLIST";
    }
    if(named)nf_reject_log_printf("DNS_%s host=%s type=%u selector=%s",p->dns[2]&0x80?"RESPONSE":"QUERY",dns,qtype,selector);
    if(named&&(p->dns[2]&0x80)&&p->flow.source_port==53&&(qtype==1||qtype==28)){
        nf_dns_resolution r={0};uint16_t id=(uint16_t)((p->dns[0]<<8)|p->dns[1]);
        if(nf_dns_parse_resolution(p->dns,p->dns_size,dns,qtype,id,&r)==NF_DNS_PACKET_OK){
            uint64_t ttl=r.ttl_seconds>3600u?3600u:r.ttl_seconds;
            for(size_t i=0;i<r.count;++i){hint *x=&hints[hint_next++%MAX_HINTS];
                x->family=r.families[i];memcpy(x->ip,r.addresses[i],16);snprintf(x->name,sizeof(x->name),"%s",dns);x->until=now+ttl*1000u;
                /* Compare each observed address against the installed table;
                 * this is coverage evidence, not a kernel verdict. */
                int member=0;
                for(size_t j=0;j<table->count;++j){
                    const nf_cidr *c=&table->entries[j];
                    if(c->family!=x->family)continue;
                    size_t full=c->prefix_length/8u;unsigned rem=c->prefix_length%8u;
                    if(!memcmp(c->address,x->ip,full)&&(!rem||!((c->address[full]^x->ip[full])&(0xffu<<(8u-rem))))){member=1;break;}
                }
                char address[INET6_ADDRSTRLEN];
                if(inet_ntop(x->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6,x->ip,address,sizeof(address)))
                    nf_reject_log_printf("DNS_ADDRESS host=%s ip=%s ttl=%llu selector=%s active_table=%s%s",dns,address,(unsigned long long)ttl,selector,member?"MATCH":"MISS",
                        !member&&!strcmp(selector,"DENYLIST")?" WARNING=DENYLIST_ADDRESS_NOT_IN_ACTIVE_TABLE":"");
            }
        }
    }
    if(!named){
        for(size_t i=0;i<128;++i)if(seen[i].until>now&&!memcmp(&seen[i].flow,&p->flow,sizeof(p->flow)))return;
        recent *x=&seen[seen_next++%128];x->flow=p->flow;x->until=now+2000u;
    }
    char src[INET6_ADDRSTRLEN],dst[INET6_ADDRSTRLEN],sp[8]="?",dp[8]="?";
    int af=p->flow.family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
    if(!inet_ntop(af,p->flow.source,src,sizeof(src))||!inet_ntop(af,p->flow.destination,dst,sizeof(dst)))return;
    if(p->ports_known){snprintf(sp,sizeof(sp),"%u",p->flow.source_port);snprintf(dp,sizeof(dp),"%u",p->flow.destination_port);}
    uint16_t rule=0;nf_action expected=nf_traffic_expected(table,p,&rule);
    const char *proto=p->flow.protocol==6?"TCP":p->flow.protocol==17?"UDP":p->flow.protocol==1?"ICMP":p->flow.protocol==58?"ICMPv6":"OTHER";
    nf_reject_log_printf("TRAFFIC %s %s [%s]:%s -> [%s]:%s host=%s host_source=%s expected=%s rule=%u actual=UNKNOWN interface=%s%s",
        t->dir==NF_DIR_OUT?"OUT":"IN",proto,src,sp,dst,dp,named?dns:host_hint(p,now),
        named?"DNS_QUESTION":"DNS_HINT_OR_UNKNOWN",expected==NF_ACTION_DENY?"BLOCK":expected==NF_ACTION_ALLOW?"ALLOW":"UNKNOWN",
        rule,t->name,t->dir==NF_DIR_OUT&&expected==NF_ACTION_DENY?" WARNING=DENY_POLICY_PACKET_OBSERVED_OUT":"");
}
void nf_traffic_trace_poll(const nf_ipfw_table_plan *table,const nf_firewall_policy *policy,uint64_t now){
    unsigned events=0;
    for(size_t i=0;i<count;++i){
        tap *t=&taps[i];if(t->fd<0)continue;
        ssize_t n=read(t->fd,t->buf,t->len);
        if(n<0){if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){nf_reject_log_printf("TRACE_UNAVAILABLE interface=%s stage=read errno=%d",t->name,errno);close(t->fd);t->fd=-1;}continue;}
        size_t pos=0;
        while((size_t)n-pos>=offsetof(struct bpf_hdr,bh_hdrlen)+sizeof(((struct bpf_hdr *)0)->bh_hdrlen)){
            struct bpf_hdr hdr={0};size_t available=(size_t)n-pos;size_t copy=available<sizeof(hdr)?available:sizeof(hdr);memcpy(&hdr,t->buf+pos,copy);
            if(hdr.bh_hdrlen<offsetof(struct bpf_hdr,bh_hdrlen)+sizeof(hdr.bh_hdrlen)||hdr.bh_hdrlen>available||hdr.bh_caplen>available-hdr.bh_hdrlen)break;
            size_t step=BPF_WORDALIGN((size_t)hdr.bh_hdrlen+hdr.bh_caplen);
            nf_traffic_packet p;
            if(events<MAX_EVENTS&&nf_traffic_decode(t->buf+pos+hdr.bh_hdrlen,hdr.bh_caplen,t->dlt,t->dir,&p)==0){event(t,table,policy,&p,now);++events;}
            if(!step||step>available)break;
            pos+=step;
        }
    }
    if(events>=MAX_EVENTS)nf_reject_log_printf("TRACE_LIMIT batch observation capped; not a complete packet capture");
}
void nf_traffic_trace_stop(void){
    for(size_t i=0;i<count;++i){if(taps[i].fd>=0)close(taps[i].fd);free(taps[i].buf);}
    count=0;memset(hints,0,sizeof(hints));memset(seen,0,sizeof(seen));hint_next=seen_next=0;
}
