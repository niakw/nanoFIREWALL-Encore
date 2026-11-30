#include "ps5_snapshot_source.h"

#include "snapshot_prepare.h"
#include "verify_snapshot.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <errno.h>
#include "runtime_log.h"

/* Suppress identical failures until a new collection stage or recovery. */
static const char *last_error_stage;
static int last_error_code;
static int snapshot_error(const char *stage, int code) {
    if (last_error_stage != stage || last_error_code != code)
        nf_log_printf("[nanofirewall] snapshot-stage=%s code=%d\n", stage, code);
    last_error_stage = stage;
    last_error_code = code;
    return -1;
}

static nf_route_wire_layout native_layout(void) {
    nf_route_wire_layout layout = {
        .header_size = sizeof(struct rt_msghdr),
        .off_msglen = offsetof(struct rt_msghdr, rtm_msglen),
        .off_version = offsetof(struct rt_msghdr, rtm_version),
        .off_type = offsetof(struct rt_msghdr, rtm_type),
        .off_index = offsetof(struct rt_msghdr, rtm_index),
        .off_flags = offsetof(struct rt_msghdr, rtm_flags),
        .off_addrs = offsetof(struct rt_msghdr, rtm_addrs),
        .sockaddr_align = sizeof(long),
        .version = RTM_VERSION,
        .type_get = RTM_GET,
        .af_ipv4 = AF_INET,
        .af_ipv6 = AF_INET6,
        .rta_dst = RTA_DST,
        .rta_gateway = RTA_GATEWAY,
        .rta_netmask = RTA_NETMASK,
        .rta_known_mask = RTA_DST | RTA_GATEWAY | RTA_NETMASK |
                          RTA_GENMASK | RTA_IFP | RTA_IFA |
                          RTA_AUTHOR | RTA_BRD,
        .rtf_gateway = RTF_GATEWAY,
        .ipv4_addr_offset = offsetof(struct sockaddr_in, sin_addr),
        .ipv6_addr_offset = offsetof(struct sockaddr_in6, sin6_addr),
        .rtf_host = RTF_HOST,
        .rtf_lldata = RTF_LLDATA,
        .af_link = AF_LINK,
    };
    return layout;
}

static int routing_domain_count(uint32_t *count) {
    int fibs = 0;
    size_t size = sizeof(fibs);
    if (!count ||
        sysctlbyname("net.fibs", &fibs, &size, NULL, 0) != 0 ||
        size != sizeof(fibs) || fibs < 1)
        return -1;
    *count = (uint32_t)fibs;
    return 0;
}

static int collect_family(nf_ps5_snapshot_source *source,
                          int family,
                          uint32_t fib,
                          size_t *total, int explicit_fib, int diagnostic) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0, (int)fib};
    size_t bytes = 0;
    errno=0;
    int rc=sysctl(mib, explicit_fib ? 7u : 6u,NULL,&bytes,NULL,0);
    if(diagnostic)nf_log_printf("[nanofirewall] route-probe family=%d mib=%d size-rc=%d errno=%d bytes=%zu\n",family,explicit_fib?7:6,rc,errno,bytes);
    if(rc!=0)return -1;
    if (bytes == 0)
        return 0;
    if (bytes > NF_PS5_MAX_ROUTE_DUMP_BYTES ||
        *total >= NF_PS5_MAX_ROUTES)
        return -1;

    uint8_t *buffer = malloc(bytes);
    if (!buffer)
        return -1;

    size_t actual = bytes;
    errno=0;
    rc=sysctl(mib,explicit_fib?7u:6u,buffer,&actual,NULL,0);
    if(diagnostic)nf_log_printf("[nanofirewall] route-probe family=%d mib=%d read-rc=%d errno=%d bytes=%zu\n",family,explicit_fib?7:6,rc,errno,actual);
    if(rc!=0||actual>bytes) {
        free(buffer);
        return -1;
    }

    nf_route_wire_layout layout = native_layout();
    size_t produced = 0;
    size_t capacity = NF_PS5_MAX_ROUTES - *total;
    nf_route_parse_result parsed = nf_parse_route_snapshot_detailed(
        buffer, actual, &layout,
        source->routes + *total,
        source->details + *total,
        capacity, &produced);
    if(diagnostic && parsed!=NF_ROUTE_PARSE_OK) {
        size_t offset=0;
        while(offset<actual && actual-offset>=layout.header_size) {
            uint16_t msglen=0;memcpy(&msglen,buffer+offset+layout.off_msglen,sizeof(msglen));
            if(msglen<layout.header_size||msglen>actual-offset)break;
            nf_route r;nf_route_network_detail d;size_t n=0;
            nf_route_parse_result pr=nf_parse_route_snapshot_detailed(buffer+offset,msglen,&layout,&r,&d,1,&n);
            if(pr!=NF_ROUTE_PARSE_OK){
                uint32_t flags=0,addrs=0;memcpy(&flags,buffer+offset+layout.off_flags,sizeof(flags));memcpy(&addrs,buffer+offset+layout.off_addrs,sizeof(addrs));
                nf_log_printf("[nanofirewall] route-entry offset=%zu length=%u flags=0x%x addrs=0x%x result=%s\n",offset,(unsigned)msglen,flags,addrs,nf_route_parse_result_name(pr));
                size_t cur=offset+layout.header_size,end=offset+msglen;
                for(unsigned bit=0;bit<32;++bit){if(!(addrs&((uint32_t)1u<<bit)))continue;if(end-cur<2)break;unsigned len=buffer[cur],af=buffer[cur+1];size_t span=len?(len+layout.sockaddr_align-1)&~(layout.sockaddr_align-1):layout.sockaddr_align;
                    nf_log_printf("[nanofirewall] route-entry sockaddr bit=%u length=%u family=%u\n",bit,len,af);
                    if(span>end-cur)break;cur+=span;}
            }
            offset+=msglen;
        }
    }
    free(buffer);

    if(diagnostic){
        size_t other=0;
        if(parsed==NF_ROUTE_PARSE_OK)for(size_t i=0;i<produced;++i)
            if(source->routes[*total+i].kind==NF_ROUTE_OTHER)++other;
        nf_log_printf("[nanofirewall] route-probe family=%d mib=%d parse=%d routes=%zu untrusted_other=%zu\n",family,explicit_fib?7:6,(int)parsed,produced,other);
    }
    if (parsed != NF_ROUTE_PARSE_OK)
        return -1;
    *total += produced;
    return 0;
}

static int collect_interface_meta(nf_ps5_snapshot_source *source) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0)
        return -1;

    size_t count = 0;
    for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !*ifa->ifa_name)
            continue;
        unsigned int index = if_nametoindex(ifa->ifa_name);
        if (index == 0) {
            freeifaddrs(list);
            return -1;
        }

        size_t existing = count;
        for (size_t i = 0; i < count; ++i) {
            if (source->interfaces[i].interface_id == index) {
                existing = i;
                break;
            }
        }

        if (existing == count) {
            if (count >= NF_PS5_MAX_INTERFACES) {
                freeifaddrs(list);
                return -1;
            }
            source->interfaces[count] = (nf_interface_meta){
                .interface_id = index,
                .present = 1,
                .up = (ifa->ifa_flags & IFF_UP) != 0,
                .loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0,
                .point_to_point = (ifa->ifa_flags & IFF_POINTOPOINT) != 0,
            };
            ++count;
        } else {
            nf_interface_meta *meta = &source->interfaces[existing];
            meta->up = meta->up || ((ifa->ifa_flags & IFF_UP) != 0);
            meta->loopback =
                meta->loopback || ((ifa->ifa_flags & IFF_LOOPBACK) != 0);
            meta->point_to_point =
                meta->point_to_point ||
                ((ifa->ifa_flags & IFF_POINTOPOINT) != 0);
        }
    }

    freeifaddrs(list);
    source->interface_count = count;
    return count > 0 ? 0 : -1;
}

static int resolve_trusted_interfaces(nf_ps5_snapshot_source *source) {
    source->trusted_count = 0;
    for (size_t i = 0; i < source->config.trusted_interface_count; ++i) {
        unsigned int index =
            if_nametoindex(source->config.trusted_interfaces[i]);
        if (index == 0)
            return -1;
        for (size_t j = 0; j < source->trusted_count; ++j)
            if (source->trusted_route_ifindices[j] == index)
                return -1;
        source->trusted_route_ifindices[source->trusted_count++] = index;
    }
    return 0;
}

void nf_ps5_snapshot_source_init(nf_ps5_snapshot_source *source,
                                 const nf_config *config) {
    if (!source)
        return;
    memset(source, 0, sizeof(*source));
    if (config)
        source->config = *config;
}

/* This inventory never certifies a complete routing-domain snapshot. */
void nf_ps5_probe_snapshot_readonly(nf_ps5_snapshot_source *source) {
    if(!source)return;
    static const char *names[]={"net.fibs","net.my_fibnum","net.route.fibs","net.route.net.fibs","kern.fib_count"};
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);++i){
        int value=0;size_t len=sizeof(value);errno=0;
        int rc=sysctlbyname(names[i],&value,&len,NULL,0);
        nf_log_printf("[nanofirewall] fib-probe name=%s rc=%d errno=%d size=%zu value=%d\n",names[i],rc,errno,len,rc==0&&len==sizeof(value)?value:-1);
    }
    const int families[]={AF_INET,AF_INET6};
    for(size_t i=0;i<2;++i)for(int explicit_fib=0;explicit_fib<=1;++explicit_fib){
        size_t total=0;
        int rc=collect_family(source,families[i],0,&total,explicit_fib,1);
        nf_log_printf("[nanofirewall] route-probe family=%d mib=%d result=%d routes=%zu\n",families[i],explicit_fib?7:6,rc,total);
    }
    struct ifaddrs *list=NULL;errno=0;
    int rc=getifaddrs(&list);
    nf_log_printf("[nanofirewall] ifaddrs-probe rc=%d errno=%d\n",rc,errno);
    if(rc==0){
        for(const struct ifaddrs *a=list;a;a=a->ifa_next){
            if(!a->ifa_name||!*a->ifa_name)continue;
            unsigned idx=if_nametoindex(a->ifa_name);
            nf_log_printf("[nanofirewall] interface name=%.32s index=%u flags=0x%x family=%d\n",a->ifa_name,idx,(unsigned)a->ifa_flags,a->ifa_addr?a->ifa_addr->sa_family:-1);
        }
        freeifaddrs(list);
    }
    source->address_count=0;
    int ar=nf_collect_interface_address_records(source->addresses,NF_PS5_MAX_ADDRESSES,&source->address_count);
    nf_log_printf("[nanofirewall] address-inventory result=%d count=%zu\n",ar,source->address_count);
    uint32_t fibs=0;
    if(routing_domain_count(&fibs)!=0)
        nf_log_puts("[nanofirewall] fib-count=UNKNOWN; strict route isolation unavailable; packet filtering separately qualified");
}
static int collect_snapshot_impl(void *opaque,nf_runtime_snapshot *snapshot,int packet_scope) {
    nf_ps5_snapshot_source *source = opaque;
    if (!source || !snapshot)
        return -1;

    uint32_t fibs = 0;
    if (!packet_scope && routing_domain_count(&fibs) != 0)
        return snapshot_error("net.fibs", errno);

    memset(source->routes, 0, sizeof(source->routes));
    memset(source->details, 0, sizeof(source->details));
    memset(source->interfaces, 0, sizeof(source->interfaces));
    memset(source->addresses, 0, sizeof(source->addresses));
    source->route_count = 0;
    source->interface_count = 0;
    source->address_count = 0;
    source->trusted_count = 0;

    if (packet_scope || fibs == 1) {
        if (collect_family(source, AF_INET, 0, &source->route_count, !packet_scope, 0) != 0)
            return snapshot_error("PF_ROUTE IPv4", errno);
        if (collect_family(source, AF_INET6, 0, &source->route_count, !packet_scope, 0) != 0)
            return snapshot_error("PF_ROUTE IPv6", errno);
    }

    if (collect_interface_meta(source) != 0)
        return snapshot_error("interface-metadata", errno);
    if (resolve_trusted_interfaces(source) != 0)
        return snapshot_error("trusted-interface", errno);

    int addr_result = nf_collect_interface_address_records(
            source->addresses, NF_PS5_MAX_ADDRESSES, &source->address_count);
    if (addr_result != NF_ADDR_OK)
        return snapshot_error("interface-addresses", (int)addr_result);

    memset(&source->environment,0,sizeof(source->environment));
    int prepared;
    if(packet_scope) {
        /* Current routing context supplies local scope evidence only. No
         * single-FIB assumption or route-isolation certification. */
        prepared=nf_prepare_packet_local_scope(source->routes,source->details,source->route_count,
            source->interfaces,source->interface_count,source->trusted_route_ifindices,
            source->trusted_count,source->addresses,source->address_count);
    } else prepared = nf_prepare_snapshot(
            source->routes,
            source->details,
            source->route_count,
            source->interfaces,
            source->interface_count,
            source->trusted_route_ifindices,
            source->trusted_count,
            source->addresses,
            source->address_count,
            fibs,
            &source->environment);
    if (prepared != NF_PREPARE_OK)
        return snapshot_error("snapshot-prepare", prepared);
    if(packet_scope){
        size_t local4=0,local6=0;
        for(size_t i=0;i<source->route_count;++i){
            const nf_route *r=&source->routes[i];
            if(r->kind==NF_ROUTE_CONNECTED&&r->trusted_lan&&r->local_scope_verified){
                if(r->family==NF_AF_IPV4)++local4;
                else if(r->family==NF_AF_IPV6)++local6;
            }
        }
        nf_log_printf("[nanofirewall] LAN scope=%s verified-ipv4-prefixes=%zu verified-ipv6-prefixes=%zu; no default route trusted\n",
                      source->trusted_count?"explicit":"automatic",local4,local6);
    }
    last_error_stage = NULL;

    snapshot->env = source->environment;
    snapshot->routes = source->routes;
    snapshot->route_count = source->route_count;
    return 0;
}

int nf_ps5_collect_snapshot(void *opaque,nf_runtime_snapshot *snapshot) {
    return collect_snapshot_impl(opaque,snapshot,0);
}
int nf_ps5_collect_packet_scope(void *opaque,nf_runtime_snapshot *snapshot) {
    return collect_snapshot_impl(opaque,snapshot,1);
}


/* Stable only within this native runtime: a topology change hint, not a
 * security signature or a guarantee that packets traverse IPFW. Private
 * address bytes are hashed in memory and never printed. The PF_ROUTE
 * parser does not expose default-gateway bytes; no_internet therefore
 * retains its independent, per-tick gateway verification. */
static uint64_t inventory_hash_bytes(uint64_t h,const void *bytes,size_t n){
    const uint8_t *p=bytes;
    for(size_t i=0;i<n;++i){
        h^=p[i];
        h*=UINT64_C(1099511628211);
    }
    return h;
}

uint64_t nf_ps5_network_interface_signature(const nf_ps5_snapshot_source *source){
    if(!source || !source->interface_count)return 0;
    uint64_t h=UINT64_C(14695981039346656037);
#define MIX_INTERFACE(field) (h=inventory_hash_bytes(h,&(field),sizeof(field)))
    MIX_INTERFACE(source->interface_count);
    MIX_INTERFACE(source->address_count);
    for(size_t i=0;i<source->interface_count;++i){
        const nf_interface_meta *m=&source->interfaces[i];
        MIX_INTERFACE(m->interface_id);MIX_INTERFACE(m->present);
        MIX_INTERFACE(m->up);MIX_INTERFACE(m->loopback);
        MIX_INTERFACE(m->point_to_point);
    }
    for(size_t i=0;i<source->address_count;++i){
        const nf_interface_address_record *a=&source->addresses[i];
        MIX_INTERFACE(a->route_ifindex);MIX_INTERFACE(a->family);
        MIX_INTERFACE(a->prefix_length);MIX_INTERFACE(a->present);
        h=inventory_hash_bytes(h,a->address,sizeof(a->address));
    }
#undef MIX_INTERFACE
    return h;
}

static uint64_t network_inventory_signature(const nf_ps5_snapshot_source *source){
    uint64_t h=UINT64_C(14695981039346656037);
#define MIX_FIELD(field) (h=inventory_hash_bytes(h,&(field),sizeof(field)))
    MIX_FIELD(source->interface_count);
    MIX_FIELD(source->address_count);
    MIX_FIELD(source->route_count);
    for(size_t i=0;i<source->interface_count;++i){
        const nf_interface_meta *m=&source->interfaces[i];
        MIX_FIELD(m->interface_id);MIX_FIELD(m->present);
        MIX_FIELD(m->up);MIX_FIELD(m->loopback);MIX_FIELD(m->point_to_point);
    }
    for(size_t i=0;i<source->address_count;++i){
        const nf_interface_address_record *a=&source->addresses[i];
        MIX_FIELD(a->route_ifindex);MIX_FIELD(a->family);
        MIX_FIELD(a->prefix_length);MIX_FIELD(a->present);
        h=inventory_hash_bytes(h,a->address,sizeof(a->address));
    }
    for(size_t i=0;i<source->route_count;++i){
        const nf_route *r=&source->routes[i];
        MIX_FIELD(r->interface_id);MIX_FIELD(r->family);MIX_FIELD(r->kind);
        MIX_FIELD(r->trusted_lan);MIX_FIELD(r->local_scope_verified);
        if(source->details[i].valid){
            MIX_FIELD(source->details[i].prefix_length);
            h=inventory_hash_bytes(h,source->details[i].network,
                                   sizeof(source->details[i].network));
        }
    }
#undef MIX_FIELD
    return h;
}

static void network_inventory_log(const nf_ps5_snapshot_source *source,const char *phase){
    nf_log_printf("[nanofirewall] network-inventory phase=%s interfaces=%zu addresses=%zu routes=%zu source=PF_ROUTE+getifaddrs mutation=NONE packet-effect=NOT_PROVEN\n",
                  phase,source->interface_count,source->address_count,source->route_count);
    size_t unassociated=0;
    for(size_t k=0;k<source->route_count;++k){
        int mapped=0;
        for(size_t i=0;i<source->interface_count;++i){
            if(source->routes[k].interface_id==source->interfaces[i].interface_id){
                mapped=1;break;
            }
        }
        if(!mapped)++unassociated;
    }
    for(size_t i=0;i<source->interface_count;++i){
        const nf_interface_meta *m=&source->interfaces[i];
        char name[IFNAMSIZ]={0};
        const char *label=if_indextoname(m->interface_id,name)?name:"UNKNOWN";
        size_t addresses4=0,addresses6=0;
        size_t defaults4=0,defaults6=0,gateway4=0,gateway6=0;
        size_t connected4=0,connected6=0,other4=0,other6=0;
        size_t local4=0,local6=0;
        for(size_t j=0;j<source->address_count;++j){
            const nf_interface_address_record *a=&source->addresses[j];
            if(!a->present||a->route_ifindex!=m->interface_id)continue;
            if(a->family==NF_AF_IPV4)++addresses4;
            else if(a->family==NF_AF_IPV6)++addresses6;
        }
        for(size_t j=0;j<source->route_count;++j){
            const nf_route *r=&source->routes[j];
            if(r->interface_id!=m->interface_id)continue;
            if(r->family==NF_AF_IPV4){
                if(r->kind==NF_ROUTE_DEFAULT)++defaults4;
                else if(r->kind==NF_ROUTE_GATEWAY_SPECIFIC)++gateway4;
                else if(r->kind==NF_ROUTE_CONNECTED)++connected4;
                else ++other4;
                if(r->trusted_lan&&r->local_scope_verified)++local4;
            }else if(r->family==NF_AF_IPV6){
                if(r->kind==NF_ROUTE_DEFAULT)++defaults6;
                else if(r->kind==NF_ROUTE_GATEWAY_SPECIFIC)++gateway6;
                else if(r->kind==NF_ROUTE_CONNECTED)++connected6;
                else ++other6;
                if(r->trusted_lan&&r->local_scope_verified)++local6;
            }
        }
        nf_log_printf("[nanofirewall] network-interface phase=%s name=%s ifindex=%u up=%u loopback=%u p2p=%u addr4=%zu addr6=%zu default4=%zu default6=%zu gateway4=%zu gateway6=%zu connected4=%zu connected6=%zu other4=%zu other6=%zu trusted-lan4=%zu trusted-lan6=%zu policy-interface-filter=NONE\n",
                      phase,label,(unsigned)m->interface_id,
                      (unsigned)m->up,(unsigned)m->loopback,(unsigned)m->point_to_point,
                      addresses4,addresses6,defaults4,defaults6,gateway4,gateway6,
                      connected4,connected6,other4,other6,local4,local6);
    }
    if(unassociated)
        nf_log_printf("[nanofirewall] network-inventory phase=%s routes-without-known-interface=%zu action=NOT_MUTATED\n",
                      phase,unassociated);
    nf_log_printf("[nanofirewall] network-inventory phase=%s status=READY topology-only=1 selective-ipfw-packet-coverage=UNQUALIFIED\n",phase);
}

int nf_ps5_network_interfaces_poll(nf_ps5_snapshot_source *source,
                                   uint64_t *signature){
    if(!source||!signature)return -1;
    memset(source->interfaces,0,sizeof(source->interfaces));
    memset(source->addresses,0,sizeof(source->addresses));
    source->interface_count=0;source->address_count=0;
    if(collect_interface_meta(source)!=0||
       resolve_trusted_interfaces(source)!=0||
       nf_collect_interface_address_records(
           source->addresses,NF_PS5_MAX_ADDRESSES,&source->address_count)!=NF_ADDR_OK){
        nf_log_puts("[nanofirewall] interface-refresh=REFUSED reason=INCOMPLETE_GETIFADDRS; no interface mutation");
        return -1;
    }
    const uint64_t current=nf_ps5_network_interface_signature(source);
    if(!current)return -1;
    const int changed=*signature!=0&&current!=*signature;
    *signature=current;
    if(changed){
        nf_log_printf("[nanofirewall] interface-refresh=CHANGED interfaces=%zu addresses=%zu routing-packet-coverage=UNQUALIFIED; verifying owned routes next\n",
                      source->interface_count,source->address_count);
        for(size_t i=0;i<source->interface_count;++i){
            const nf_interface_meta *m=&source->interfaces[i];
            char name[IFNAMSIZ]={0};
            const char *label=if_indextoname(m->interface_id,name)?name:"UNKNOWN";
            nf_log_printf("[nanofirewall] interface-refresh name=%s ifindex=%u up=%u loopback=%u mutation=NONE\n",
                          label,(unsigned)m->interface_id,(unsigned)m->up,
                          (unsigned)m->loopback);
        }
    }
    return changed?1:0;
}

int nf_ps5_network_inventory_startup(nf_ps5_snapshot_source *source,
                                     uint64_t *signature){
    if(!source||!signature)return -1;
    nf_runtime_snapshot snapshot={0};
    if(nf_ps5_collect_packet_scope(source,&snapshot)!=0){
        nf_log_puts("[nanofirewall] network-inventory phase=startup status=FAILED; no native mutation authorized");
        return -1;
    }
    network_inventory_log(source,"startup");
    *signature=network_inventory_signature(source);
    return 0;
}

int nf_ps5_network_inventory_poll(nf_ps5_snapshot_source *source,
                                  uint64_t *signature){
    if(!source||!signature)return -1;
    nf_runtime_snapshot snapshot={0};
    if(nf_ps5_collect_packet_scope(source,&snapshot)!=0){
        nf_log_puts("[nanofirewall] network-inventory phase=poll status=FAILED; topology not qualified");
        return -1;
    }
    uint64_t next=network_inventory_signature(source);
    if(next==*signature)return 0;
    *signature=next;
    network_inventory_log(source,"topology-change");
    nf_log_puts("[nanofirewall] network-inventory topology=CHANGED active-ipfw-rules=FROZEN; no reactivation or route mutation from inventory");
    return 1;
}

int nf_ps5_verify_route_isolation(void *opaque) {
    nf_ps5_snapshot_source *source = opaque;
    nf_runtime_snapshot snapshot;
    if (nf_ps5_collect_snapshot(source, &snapshot) != 0)
        return -1;
    return nf_verify_route_isolated_snapshot(
               &snapshot.env,
               snapshot.routes,
               snapshot.route_count) == NF_VERIFY_OK ? 1 : 0;
}
