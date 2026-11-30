#include "sce_net_dump_ps5.h"
#include "traffic_trace.h"
#include "runtime_log.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <net/bpf.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define NF_SCE_DUMP_BUFFER_SIZE (64u * 1024u)
#define NF_SCE_DUMP_MAX_LOCAL 32u
#define NF_SCE_DUMP_MAX_REMOTE 128u
#define NF_SCE_DUMP_MAX_READS_PER_POLL 4u
#define NF_SCE_DUMP_DONTWAIT 0x20u

typedef int (*nf_sce_net_init_fn)(void);
typedef int (*nf_sce_net_term_fn)(void);
typedef int (*nf_sce_net_dump_create_fn)(const char *, int, uint32_t);
typedef int (*nf_sce_net_dump_read_fn)(int, void *, int, uint32_t *);
typedef int (*nf_sce_net_dump_destroy_fn)(int);

typedef struct {
    nf_rule_family family;
    uint8_t address[16];
} nf_sce_local_address;

typedef struct {
    nf_rule_family family;
    nf_protocol protocol;
    uint16_t port;
    uint8_t direction;
    uint8_t address[16];
} nf_sce_remote_event;

typedef struct {
    void *module;
    nf_sce_net_init_fn net_init;
    nf_sce_net_term_fn net_term;
    nf_sce_net_dump_create_fn dump_create;
    nf_sce_net_dump_read_fn dump_read;
    nf_sce_net_dump_destroy_fn dump_destroy;
    int dump_id;
    uint8_t net_initialized;
    uint8_t active;
    uint8_t read_error_logged;
    uint8_t *buffer;
    nf_sce_local_address local[NF_SCE_DUMP_MAX_LOCAL];
    size_t local_count;
    nf_sce_remote_event remote[NF_SCE_DUMP_MAX_REMOTE];
    size_t remote_count;
    uint64_t reads;
    uint64_t bytes;
    uint64_t decoded;
    uint64_t web_flows;
    uint64_t table_matches;
    uint64_t table_misses;
} nf_sce_dump_state;

static nf_sce_dump_state g_dump={.dump_id=-1};

static size_t family_bytes(nf_rule_family family) {
    return family==NF_RULE_AF_IPV4?4u:family==NF_RULE_AF_IPV6?16u:0u;
}

static int address_equal(nf_rule_family family,const uint8_t *a,const uint8_t *b) {
    size_t n=family_bytes(family);
    return n&&memcmp(a,b,n)==0;
}

static int local_address(nf_rule_family family,const uint8_t *address) {
    for(size_t i=0;i<g_dump.local_count;++i)
        if(g_dump.local[i].family==family&&address_equal(family,g_dump.local[i].address,address))
            return 1;
    return 0;
}

static void collect_local_addresses(void) {
    g_dump.local_count=0;
    struct ifaddrs *all=NULL;
    if(getifaddrs(&all)!=0)return;
    for(struct ifaddrs *a=all;a&&g_dump.local_count<NF_SCE_DUMP_MAX_LOCAL;a=a->ifa_next) {
        if(!a->ifa_addr)continue;
        nf_rule_family family=NF_RULE_AF_ANY;
        const void *address=NULL;
        if(a->ifa_addr->sa_family==AF_INET) {
            family=NF_RULE_AF_IPV4;
            address=&((const struct sockaddr_in *)a->ifa_addr)->sin_addr;
        } else if(a->ifa_addr->sa_family==AF_INET6) {
            family=NF_RULE_AF_IPV6;
            address=&((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
        } else continue;
        size_t bytes=family_bytes(family);
        int duplicate=0;
        for(size_t i=0;i<g_dump.local_count;++i)
            if(g_dump.local[i].family==family&&memcmp(g_dump.local[i].address,address,bytes)==0)
                duplicate=1;
        if(duplicate)continue;
        nf_sce_local_address *out=&g_dump.local[g_dump.local_count++];
        memset(out,0,sizeof(*out));
        out->family=family;
        memcpy(out->address,address,bytes);
    }
    freeifaddrs(all);
}

static int cidr_contains(const nf_cidr *cidr,nf_rule_family family,const uint8_t *address) {
    if(!cidr||!address||cidr->any||cidr->family!=family)return 0;
    unsigned bits=family==NF_RULE_AF_IPV4?32u:family==NF_RULE_AF_IPV6?128u:0u;
    if(!bits||cidr->prefix_length>bits)return 0;
    size_t full=cidr->prefix_length/8u;
    unsigned rem=cidr->prefix_length%8u;
    if(full&&memcmp(cidr->address,address,full)!=0)return 0;
    if(rem) {
        uint8_t mask=(uint8_t)(0xffu<<(8u-rem));
        if((cidr->address[full]&mask)!=(address[full]&mask))return 0;
    }
    return 1;
}

static int table_contains(const nf_ipfw_table_plan *table,nf_rule_family family,const uint8_t *address) {
    if(!table||!address)return -1;
    for(size_t i=0;i<table->count;++i)
        if(cidr_contains(&table->entries[i],family,address))return 1;
    return 0;
}

static int already_logged(nf_rule_family family,nf_protocol protocol,uint16_t port,
                          uint8_t direction,const uint8_t *address) {
    for(size_t i=0;i<g_dump.remote_count;++i) {
        const nf_sce_remote_event *e=&g_dump.remote[i];
        if(e->family==family&&e->protocol==protocol&&e->port==port&&
           e->direction==direction&&address_equal(family,e->address,address))
            return 1;
    }
    return 0;
}

static void remember(nf_rule_family family,nf_protocol protocol,uint16_t port,
                     uint8_t direction,const uint8_t *address) {
    if(g_dump.remote_count>=NF_SCE_DUMP_MAX_REMOTE)return;
    nf_sce_remote_event *e=&g_dump.remote[g_dump.remote_count++];
    memset(e,0,sizeof(*e));
    e->family=family;e->protocol=protocol;e->port=port;e->direction=direction;
    memcpy(e->address,address,family_bytes(family));
}

static int emit_packet(const nf_ipfw_table_plan *table,nf_traffic_packet *packet) {
    if(!packet||!packet->ports_known)return 0;
    const nf_flow *flow=&packet->flow;
    int src_local=local_address(flow->family,flow->source);
    int dst_local=local_address(flow->family,flow->destination);
    uint8_t direction=0; /* 1=OUT, 2=IN, 0=unknown */
    const uint8_t *remote=NULL;
    uint16_t remote_port=0;

    if(src_local&&!dst_local) {
        direction=1;remote=flow->destination;remote_port=flow->destination_port;
    } else if(dst_local&&!src_local) {
        direction=2;remote=flow->source;remote_port=flow->source_port;
    } else if((flow->destination_port==80u||flow->destination_port==443u)&&!dst_local) {
        remote=flow->destination;remote_port=flow->destination_port;
    } else if((flow->source_port==80u||flow->source_port==443u)&&!src_local) {
        remote=flow->source;remote_port=flow->source_port;
    } else {
        return 0;
    }

    if(remote_port!=80u&&remote_port!=443u)return 0;
    if(flow->protocol!=NF_PROTO_TCP&&flow->protocol!=NF_PROTO_UDP)return 0;
    if(already_logged(flow->family,flow->protocol,remote_port,direction,remote))return 1;
    remember(flow->family,flow->protocol,remote_port,direction,remote);
    ++g_dump.web_flows;

    int member=table_contains(table,flow->family,remote);
    if(member==1)++g_dump.table_matches;
    else if(member==0)++g_dump.table_misses;

    char ip[INET6_ADDRSTRLEN]={0};
    int af=flow->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
    if(!inet_ntop(af,remote,ip,sizeof(ip)))snprintf(ip,sizeof(ip),"?");
    const char *dir=direction==1?"OUT":direction==2?"IN":"UNKNOWN";
    const char *proto=flow->protocol==NF_PROTO_TCP?"TCP":"UDP";
    nf_log_printf("[nanofirewall] SCE_NET_DUMP_TRAFFIC direction=%s protocol=%s remote=%s port=%u active-deny-table=%s%s\n",
                  dir,proto,ip,(unsigned)remote_port,
                  member==1?"MATCH":member==0?"MISS":"UNKNOWN",
                  direction==1&&member==1?" evidence=DENY_DESTINATION_VISIBLE_TO_SONY_DUMP":"");
    return 1;
}

static int decode_frame(const nf_ipfw_table_plan *table,const uint8_t *data,size_t length) {
    if(!data||!length)return -1;
    const unsigned dlts[]={12u,1u,0u};
    unsigned order[3]={0,1,2};
    if(length>=14u) {
        uint16_t ether=(uint16_t)(((unsigned)data[12]<<8)|data[13]);
        if(ether==0x0800u||ether==0x86ddu) {
            order[0]=1;order[1]=0;order[2]=2;
        }
    }
    if((data[0]>>4)!=4u&&(data[0]>>4)!=6u&&length>=5u&&
       ((data[4]>>4)==4u||(data[4]>>4)==6u)) {
        order[0]=2;order[1]=1;order[2]=0;
    }
    for(size_t i=0;i<3u;++i) {
        nf_traffic_packet packet;
        if(nf_traffic_decode(data,length,dlts[order[i]],NF_DIR_OUT,&packet)==0) {
            ++g_dump.decoded;
            (void)emit_packet(table,&packet);
            return 0;
        }
    }
    return -1;
}

static int decode_bpf_records(const nf_ipfw_table_plan *table,const uint8_t *data,size_t length) {
    size_t pos=0;unsigned records=0;
    const size_t minimum=offsetof(struct bpf_hdr,bh_hdrlen)+sizeof(((struct bpf_hdr *)0)->bh_hdrlen);
    while(length-pos>=minimum) {
        struct bpf_hdr hdr;
        memset(&hdr,0,sizeof(hdr));
        size_t available=length-pos;
        size_t copy=available<sizeof(hdr)?available:sizeof(hdr);
        memcpy(&hdr,data+pos,copy);
        if(hdr.bh_hdrlen<minimum||hdr.bh_hdrlen>available||
           hdr.bh_caplen>available-hdr.bh_hdrlen)return records?0:-1;
        size_t step=BPF_WORDALIGN((size_t)hdr.bh_hdrlen+(size_t)hdr.bh_caplen);
        if(!step||step>available)return records?0:-1;
        if(hdr.bh_caplen&&decode_frame(table,data+pos+hdr.bh_hdrlen,hdr.bh_caplen)==0)
            ++records;
        pos+=step;
    }
    return records?0:-1;
}

static void consume(const nf_ipfw_table_plan *table,const uint8_t *data,size_t length) {
    if(decode_bpf_records(table,data,length)==0)return;
    (void)decode_frame(table,data,length);
}

static void reset_state(void) {
    memset(&g_dump,0,sizeof(g_dump));
    g_dump.dump_id=-1;
}

int nf_sce_net_dump_start(void) {
    if(g_dump.active)return 0;
    reset_state();
    g_dump.module=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!g_dump.module) {
        nf_log_puts("[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=dlopen");
        reset_state();return -1;
    }
#define RESOLVE(field,type,name) g_dump.field=(type)dlsym(g_dump.module,name)
    RESOLVE(net_init,nf_sce_net_init_fn,"sceNetInit");
    RESOLVE(net_term,nf_sce_net_term_fn,"sceNetTerm");
    RESOLVE(dump_create,nf_sce_net_dump_create_fn,"sceNetDumpCreate");
    RESOLVE(dump_read,nf_sce_net_dump_read_fn,"sceNetDumpRead");
    RESOLVE(dump_destroy,nf_sce_net_dump_destroy_fn,"sceNetDumpDestroy");
#undef RESOLVE
    if(!g_dump.net_init||!g_dump.net_term||!g_dump.dump_create||
       !g_dump.dump_read||!g_dump.dump_destroy) {
        nf_log_puts("[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=exports");
        dlclose(g_dump.module);reset_state();return -1;
    }
    int init_raw=g_dump.net_init();
    if(init_raw<0) {
        nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=sceNetInit raw=0x%08x\n",
                      (unsigned)init_raw);
        dlclose(g_dump.module);reset_state();return -1;
    }
    g_dump.net_initialized=1;
    int id=g_dump.dump_create("nanofirewall",NF_SCE_DUMP_BUFFER_SIZE,0);
    if(id<0) {
        nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE status=UNAVAILABLE stage=sceNetDumpCreate raw=0x%08x direct-bpf=KNOWN_UNAVAILABLE\n",
                      (unsigned)id);
        (void)g_dump.net_term();dlclose(g_dump.module);reset_state();return -1;
    }
    g_dump.dump_id=id;
    g_dump.buffer=malloc(NF_SCE_DUMP_BUFFER_SIZE);
    if(!g_dump.buffer) {
        (void)g_dump.dump_destroy(g_dump.dump_id);
        (void)g_dump.net_term();dlclose(g_dump.module);reset_state();return -1;
    }
    collect_local_addresses();
    g_dump.active=1;
    nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE status=READY id=%d local-addresses=%zu mode=READ_ONLY bounded-web-endpoints=%u payload-persistence=NONE system-coverage=UNPROVEN\n",
                  g_dump.dump_id,g_dump.local_count,(unsigned)NF_SCE_DUMP_MAX_REMOTE);
    return 0;
}

void nf_sce_net_dump_poll(const nf_ipfw_table_plan *table) {
    if(!g_dump.active||!table)return;
    for(unsigned attempt=0;attempt<NF_SCE_DUMP_MAX_READS_PER_POLL;++attempt) {
        uint32_t flags=NF_SCE_DUMP_DONTWAIT;
        int n=g_dump.dump_read(g_dump.dump_id,g_dump.buffer,NF_SCE_DUMP_BUFFER_SIZE,&flags);
        if(n<=0) {
            if(n<0&&!g_dump.read_error_logged) {
                g_dump.read_error_logged=1;
                nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE read=NO_DATA_OR_ERROR raw=0x%08x flags=0x%x; observer retained\n",
                              (unsigned)n,(unsigned)flags);
            }
            break;
        }
        if((unsigned)n>NF_SCE_DUMP_BUFFER_SIZE) {
            nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE read=REFUSED reason=OVERSIZE bytes=%d\n",n);
            break;
        }
        ++g_dump.reads;g_dump.bytes+=(uint64_t)(unsigned)n;
        consume(table,g_dump.buffer,(size_t)n);
    }
}

void nf_sce_net_dump_stop(void) {
    if(!g_dump.module){reset_state();return;}
    if(g_dump.active)
        nf_log_printf("[nanofirewall] SCE_NET_DUMP_SUMMARY reads=%llu bytes=%llu decoded=%llu unique-web-endpoints=%llu deny-table-matches=%llu deny-table-misses=%llu system-coverage=UNPROVEN\n",
                      (unsigned long long)g_dump.reads,
                      (unsigned long long)g_dump.bytes,
                      (unsigned long long)g_dump.decoded,
                      (unsigned long long)g_dump.web_flows,
                      (unsigned long long)g_dump.table_matches,
                      (unsigned long long)g_dump.table_misses);
    if(g_dump.dump_id>=0&&g_dump.dump_destroy) {
        int raw=g_dump.dump_destroy(g_dump.dump_id);
        nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE shutdown=sceNetDumpDestroy raw=0x%08x\n",(unsigned)raw);
    }
    free(g_dump.buffer);g_dump.buffer=NULL;
    if(g_dump.net_initialized&&g_dump.net_term) {
        int raw=g_dump.net_term();
        nf_log_printf("[nanofirewall] SCE_NET_DUMP_PROBE shutdown=sceNetTerm raw=0x%08x\n",(unsigned)raw);
    }
    if(g_dump.module)dlclose(g_dump.module);
    reset_state();
}
