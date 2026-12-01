#include "route_containment_ps5.h"
#include "route_snapshot.h"
#include "route_preflight.h"
#include "runtime_log.h"
#include "secure_zero.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <net/route.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

/* Selective deny mode can legitimately add several thousand routes.
 * Keep the readback guard bounded, but large enough to validate the full
 * post-activation PF_ROUTE snapshot instead of treating expected growth as
 * corruption. */
#define NF_ROUTE_MAX_DUMP_BYTES (8u*1024u*1024u)
#define NF_ROUTE_MAX_ROUTES 65536u
#define NF_ROUTE_NATIVE_ID_SCAN_MAX 16u

typedef struct {
    size_t defaults;
    uint32_t route_ifindex;
    size_t gateway_specific;
    size_t connected;
    size_t other;
} nf_route_default_state;

static nf_route_wire_layout native_layout(void){
    return (nf_route_wire_layout){
        .header_size=sizeof(struct rt_msghdr),
        .off_msglen=offsetof(struct rt_msghdr,rtm_msglen),
        .off_version=offsetof(struct rt_msghdr,rtm_version),
        .off_type=offsetof(struct rt_msghdr,rtm_type),
        .off_index=offsetof(struct rt_msghdr,rtm_index),
        .off_flags=offsetof(struct rt_msghdr,rtm_flags),
        .off_addrs=offsetof(struct rt_msghdr,rtm_addrs),
        .sockaddr_align=sizeof(long),
        .version=RTM_VERSION,.type_get=RTM_GET,
        .af_ipv4=AF_INET,.af_ipv6=AF_INET6,
        .rta_dst=RTA_DST,.rta_gateway=RTA_GATEWAY,
        .rta_netmask=RTA_NETMASK,
        .rta_known_mask=RTA_DST|RTA_GATEWAY|RTA_NETMASK|
                        RTA_GENMASK|RTA_IFP|RTA_IFA|RTA_AUTHOR|RTA_BRD,
        .rtf_gateway=RTF_GATEWAY,
        .rtf_lldata=RTF_LLDATA,
        .af_link=AF_LINK,
    };
}

/* A missing net.fibs name is common on the observed PS5 firmware. This
 * fallback only accepts proof that the explicit PF_ROUTE FIB selector is
 * actually enforced AND FIB 1 is invalid for both IP families.
 * An ignored selector or permissions error is never treated as one FIB.
 * All operations here are size-only, read-only sysctl queries. */
static int route_dump_size(int family,int fib,size_t *bytes,int *error){
    int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,fib};
    size_t n=0;
    errno=0;
    int rc=sysctl(mib,7u,NULL,&n,NULL,0);
    int saved_errno=errno;
    if(bytes)*bytes=n;
    if(error)*error=rc==0?0:saved_errno;
    return rc;
}

static int fib_is_exactly_one(int diagnostic){
    int fibs=-1;size_t n=sizeof(fibs);
    errno=0;
    int count_rc=sysctlbyname("net.fibs",&fibs,&n,NULL,0);
    int count_errno=errno;
    if(count_rc==0){
        int ok=n==sizeof(fibs)&&fibs==1;
        if(diagnostic)nf_log_printf("[nanofirewall] fib-scope source=net.fibs rc=0 value=%d valid=%u\n",fibs,(unsigned)ok);
        return ok;
    }
    if(count_errno!=ENOENT){
        if(diagnostic)nf_log_printf("[nanofirewall] fib-scope=REFUSED source=net.fibs errno=%d reason=unexpected-sysctl-failure\n",count_errno);
        return 0;
    }
    const int families[]={AF_INET,AF_INET6};
    int accepted=1;
    for(size_t i=0;i<sizeof(families)/sizeof(families[0]);++i){
        size_t bytes0=0,bytes1=0,bytes_invalid=0;
        int err0=0,err1=0,err_invalid=0;
        int rc0=route_dump_size(families[i],0,&bytes0,&err0);
        int rc1=route_dump_size(families[i],1,&bytes1,&err1);
        int rc_invalid=route_dump_size(families[i],32767,&bytes_invalid,&err_invalid);
        int family_ok=rc0==0&&rc1==-1&&err1==EINVAL&&
                      rc_invalid==-1&&err_invalid==EINVAL;
        if(diagnostic)nf_log_printf(
            "[nanofirewall] fib-scope family=%d explicit-fib0=rc%d/errno%d/bytes%zu fib1=rc%d/errno%d/bytes%zu fib32767=rc%d/errno%d/bytes%zu qualification=%s\n",
            families[i],rc0,err0,bytes0,rc1,err1,bytes1,
            rc_invalid,err_invalid,bytes_invalid,family_ok?"FIB0_ONLY":"UNPROVEN");
        if(!family_ok)accepted=0;
    }
    if(diagnostic)nf_log_printf(
        "[nanofirewall] fib-scope source=PF_ROUTE-selector result=%s; no sysctl or kernel flags changed\n",
        accepted?"ONE_VISIBLE_FIB":"REFUSED");
    return accepted;
}

static int read_default_state_ex(int family,nf_route_default_state *state,int inventory){
    if(!state)return -1;
    if(!fib_is_exactly_one(0)){
        nf_log_printf("[nanofirewall] route-snapshot=FAILED family=%d stage=fib-not-proven\n",family);
        return -1;
    }
    int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};
    size_t bytes=0;
    errno=0;
    int size_rc=sysctl(mib,sizeof(mib)/sizeof(mib[0]),NULL,&bytes,NULL,0);
    if(size_rc!=0||bytes>NF_ROUTE_MAX_DUMP_BYTES){
        nf_log_printf("[nanofirewall] route-snapshot=FAILED family=%d stage=dump-size rc=%d errno=%d bytes=%zu\n",family,size_rc,errno,bytes);
        return -1;
    }
    if(!bytes){*state=(nf_route_default_state){0};return 0;}
    uint8_t *buf=malloc(bytes);
    if(!buf)return -1;
    size_t actual=bytes;
    errno=0;
    int dump_rc=sysctl(mib,sizeof(mib)/sizeof(mib[0]),buf,&actual,NULL,0);
    if(dump_rc!=0||actual>bytes){
        nf_log_printf("[nanofirewall] route-snapshot=FAILED family=%d stage=dump-read rc=%d errno=%d actual=%zu expected-max=%zu\n",family,dump_rc,errno,actual,bytes);
        free(buf);return -1;
    }
    size_t cap=actual/sizeof(struct rt_msghdr)+1u;
    if(cap>NF_ROUTE_MAX_ROUTES){free(buf);return -1;}
    nf_route *routes=calloc(cap?cap:1u,sizeof(*routes));
    if(!routes){free(buf);return -1;}
    size_t count=0;nf_route_wire_layout layout=native_layout();
    nf_route_parse_result parsed=nf_parse_route_snapshot(
        buf,actual,&layout,routes,cap,&count);
    free(buf);
    if(parsed!=NF_ROUTE_PARSE_OK){
        nf_log_printf("[nanofirewall] route-snapshot=FAILED family=%d stage=parse reason=%s\n",family,nf_route_parse_result_name(parsed));
        free(routes);return -1;
    }
    nf_route_default_state found={0};
    nf_family wanted=family==AF_INET?NF_AF_IPV4:NF_AF_IPV6;
    for(size_t i=0;i<count;++i){
        if(routes[i].family!=wanted)continue;
        if(inventory){
            char ifname[IFNAMSIZ]={0};
            const char *device=routes[i].interface_id&&
                if_indextoname(routes[i].interface_id,ifname)?ifname:"UNKNOWN";
            const char *kind=routes[i].kind==NF_ROUTE_DEFAULT?"DEFAULT":
                routes[i].kind==NF_ROUTE_GATEWAY_SPECIFIC?"GATEWAY_SPECIFIC":
                routes[i].kind==NF_ROUTE_CONNECTED?"CONNECTED":"OTHER";
            nf_log_printf("[nanofirewall] route-interface family=%s ifindex=%u interface=%s type=%s action=INVENTORY_ONLY\n",
                          family==AF_INET?"IPv4":"IPv6",
                          (unsigned)routes[i].interface_id,device,kind);
        }
        switch(routes[i].kind){
        case NF_ROUTE_DEFAULT:
            ++found.defaults;found.route_ifindex=routes[i].interface_id;
            break;
        case NF_ROUTE_GATEWAY_SPECIFIC:++found.gateway_specific;break;
        case NF_ROUTE_CONNECTED:++found.connected;break;
        case NF_ROUTE_OTHER:++found.other;break;
        default:++found.other;break;
        }
    }
    free(routes);*state=found;return 0;
}

static int read_default_state(int family,nf_route_default_state *state){
    return read_default_state_ex(family,state,0);
}

static const char *route_interface_name(uint32_t ifindex,char buffer[IFNAMSIZ]){
    if(ifindex&&!if_indextoname(ifindex,buffer))return "UNKNOWN";
    return ifindex?buffer:"NONE";
}

/*
 * Interface index reuse after a physical network transition must not let an
 * old recovery token target an unrelated interface. The name is an extra
 * stability check only; route ownership still comes from PF_ROUTE.
 */
static int capture_route_ifname(uint32_t ifindex,char stored[32]){
    char live[IFNAMSIZ]={0};
    if(!ifindex||!if_indextoname(ifindex,live))return -1;
    size_t n=strlen(live);
    if(!n||n>=32u)return -1;
    memset(stored,0,32u);
    memcpy(stored,live,n+1u);
    return 0;
}
static int route_ifname_still_matches(uint32_t ifindex,const char stored[32]){
    char live[IFNAMSIZ]={0};
    return ifindex!=0&&stored&&stored[0]!=0&&
           if_indextoname(ifindex,live)!=NULL&&
           strcmp(live,stored)==0;
}

static int unique_native_id(nf_route_name_to_index_fn fn,uint32_t route_ifindex,uint32_t *native){
    if(!fn||!native||!route_ifindex)return -1;
    unsigned matches=0;uint32_t found=0;
    for(uint32_t id=0;id<NF_ROUTE_NATIVE_ID_SCAN_MAX;++id){
        int raw=fn(id);
        if(raw>0&&(uint32_t)raw==route_ifindex){found=id;++matches;}
    }
    if(matches!=1)return -1;
    *native=found;return 0;
}

/*
 * Refresh a restoration token only after a fresh, independent route readback
 * proves exactly one default on the expected interface. This is also used
 * when DHCP, Wi-Fi, or Ethernet recreates the default via a new interface.
 * We never infer a default from an interface's name or mere existence.
 */
static int capture4(nf_route_containment_ps5 *c,uint32_t expected_ifindex){
    if(!c||!c->get4||!expected_ifindex)return -1;
    uint32_t value=0xa5a5a5a5u;
    int raw=c->get4(&value);
    nf_route_default_state st={0};
    int ok=value!=0xa5a5a5a5u&&read_default_state(AF_INET,&st)==0&&
           st.defaults==1&&st.route_ifindex==expected_ifindex;
    if(ok&&capture_route_ifname(expected_ifindex,c->route_ifname4)!=0)ok=0;
    if(ok){
        if(!c->initial4||c->route_ifindex4!=expected_ifindex||c->gateway4!=value)
            nf_log_printf("[nanofirewall] route-containment gateway-refresh family=IPv4 previous-ifindex=%u new-ifindex=%u interface-change=%u gateway-change=%u restore-token=REPLACED\n",
                          (unsigned)c->route_ifindex4,(unsigned)expected_ifindex,
                          (unsigned)(c->initial4&&c->route_ifindex4!=expected_ifindex),
                          (unsigned)(c->initial4&&c->gateway4!=value));
        c->gateway4=value;c->route_ifindex4=expected_ifindex;c->initial4=1;
    }
    char ifname[IFNAMSIZ]={0};
    nf_log_printf("[nanofirewall] route-containment preflight family=IPv4 raw=0x%08x ifindex=%u interface=%s result=%s\n",
                  (unsigned)raw,(unsigned)expected_ifindex,
                  route_interface_name(expected_ifindex,ifname),ok?"READY":"FAILED");
    return ok?0:-1;
}

static int capture6(nf_route_containment_ps5 *c,uint32_t route_ifindex){
    if(!c||!c->get6||!c->name_to_index||!route_ifindex)return -1;
    uint8_t value[16],sentinel[16];
    memset(value,0xa5,sizeof(value));memset(sentinel,0xa5,sizeof(sentinel));
    int raw=c->get6(value);
    nf_route_default_state st={0};
    uint32_t new_native=0;
    int ok=memcmp(value,sentinel,16)!=0&&read_default_state(AF_INET6,&st)==0&&
           st.defaults==1&&st.route_ifindex==route_ifindex&&
           unique_native_id(c->name_to_index,route_ifindex,&new_native)==0;
    if(ok&&capture_route_ifname(route_ifindex,c->route_ifname6)!=0)ok=0;
    if(ok){
        if(!c->initial6||c->route_ifindex6!=route_ifindex||
           memcmp(c->gateway6,value,sizeof(value))||c->native6!=new_native)
            nf_log_printf("[nanofirewall] route-containment gateway-refresh family=IPv6 previous-ifindex=%u new-ifindex=%u interface-change=%u gateway-change=%u restore-token=REPLACED\n",
                          (unsigned)c->route_ifindex6,(unsigned)route_ifindex,
                          (unsigned)(c->initial6&&c->route_ifindex6!=route_ifindex),
                          (unsigned)(c->initial6&&memcmp(c->gateway6,value,sizeof(value))!=0));
        memcpy(c->gateway6,value,sizeof(value));c->native6=new_native;
        c->route_ifindex6=route_ifindex;c->initial6=1;
    }
    nf_secure_zero(value,sizeof(value));nf_secure_zero(sentinel,sizeof(sentinel));
    char ifname[IFNAMSIZ]={0};
    nf_log_printf("[nanofirewall] route-containment preflight family=IPv6 raw=0x%08x ifindex=%u interface=%s result=%s\n",
                  (unsigned)raw,(unsigned)route_ifindex,
                  route_interface_name(route_ifindex,ifname),ok?"READY":"FAILED");
    return ok?0:-1;
}

static int verify4_restored(nf_route_containment_ps5 *c){
    nf_route_default_state st;uint32_t value=0xa5a5a5a5u;
    if(!c||!c->get4)return 0;
    int raw=c->get4(&value);
    int ok=route_ifname_still_matches(c->route_ifindex4,c->route_ifname4)&&
           value==c->gateway4&&read_default_state(AF_INET,&st)==0&&st.defaults==1&&
           st.route_ifindex==c->route_ifindex4;
    nf_log_printf("[nanofirewall] route-containment restore-check family=IPv4 raw=0x%08x ifindex=%u interface=%s result=%s\n",
                  (unsigned)raw,(unsigned)c->route_ifindex4,c->route_ifname4,ok?"OK":"FAILED");
    return ok;
}

static int verify6_restored(nf_route_containment_ps5 *c){
    nf_route_default_state st;uint8_t value[16];memset(value,0xa5,sizeof(value));
    if(!c||!c->get6)return 0;
    int raw=c->get6(value);
    uint32_t current_native=0;
    int ok=route_ifname_still_matches(c->route_ifindex6,c->route_ifname6)&&
           unique_native_id(c->name_to_index,c->route_ifindex6,&current_native)==0&&
           current_native==c->native6&&
           !memcmp(value,c->gateway6,16)&&read_default_state(AF_INET6,&st)==0&&st.defaults==1&&
           st.route_ifindex==c->route_ifindex6;
    nf_secure_zero(value,sizeof(value));
    nf_log_printf("[nanofirewall] route-containment restore-check family=IPv6 raw=0x%08x ifindex=%u interface=%s result=%s\n",
                  (unsigned)raw,(unsigned)c->route_ifindex6,c->route_ifname6,ok?"OK":"FAILED");
    return ok;
}

int nf_route_containment_ps5_open(nf_route_containment_ps5 *c){
    if(!c)return -1;
    memset(c,0,sizeof(*c));
    if(!fib_is_exactly_one(1)){
        nf_log_puts("[nanofirewall] route-containment open=FAILED stage=fib-scope-unproven; refusing route mutations");
        return -1;
    }
    c->module=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!c->module){
        nf_log_printf("[nanofirewall] route-containment open=FAILED stage=module-load errno=%d\n",errno);
        return -1;
    }
#define RESOLVE(field,type,name) c->field=(type)dlsym(c->module,name)
    RESOLVE(net_init,nf_route_net_init_fn,"sceNetInit");
    RESOLVE(net_term,nf_route_net_term_fn,"sceNetTerm");
    RESOLVE(get4,nf_route_get_v4_fn,"sceNetConfigGetDefaultRoute");
    RESOLVE(del4,nf_route_del_v4_fn,"sceNetConfigDelDefaultRoute");
    RESOLVE(set4,nf_route_set_v4_fn,"sceNetConfigSetDefaultRoute");
    RESOLVE(get6,nf_route_get_v6_fn,"sceNetConfigGetDefaultRoute6");
    RESOLVE(del6,nf_route_del_v6_fn,"sceNetConfigDelDefaultRoute6");
    RESOLVE(set6,nf_route_set_v6_fn,"sceNetConfigSetDefaultRoute6");
    RESOLVE(name_to_index,nf_route_name_to_index_fn,"sceNetGetNameToIndex");
#undef RESOLVE
    if(!c->net_init||!c->net_term||!c->get4||!c->del4||!c->set4||
       !c->get6||!c->del6||!c->set6||!c->name_to_index){
        nf_log_printf("[nanofirewall] route-containment open=FAILED stage=symbols net-init=%u net-term=%u get4=%u del4=%u set4=%u get6=%u del6=%u set6=%u map=%u\n",
                      !!c->net_init,!!c->net_term,!!c->get4,!!c->del4,!!c->set4,
                      !!c->get6,!!c->del6,!!c->set6,!!c->name_to_index);
        dlclose(c->module);memset(c,0,sizeof(*c));return -1;
    }
    int init_raw=c->net_init();
    if(init_raw<0){
        nf_log_printf("[nanofirewall] route-containment open=FAILED stage=sceNetInit raw=0x%08x; refusing getters or route mutations\n",
                      (unsigned)init_raw);
        dlclose(c->module);memset(c,0,sizeof(*c));return -1;
    }
    c->net_initialized=1;
    nf_route_default_state v4={0},v6={0};
    int observed4=read_default_state_ex(AF_INET,&v4,1);
    int observed6=read_default_state_ex(AF_INET6,&v6,1);
    nf_route_preflight_decision admission4=nf_route_preflight_check(
        v4.defaults,v4.gateway_specific,v4.route_ifindex);
    nf_route_preflight_decision admission6=nf_route_preflight_check(
        v6.defaults,v6.gateway_specific,v6.route_ifindex);
    if(observed4!=0||observed6!=0||
       (admission4!=NF_ROUTE_PREFLIGHT_ABSENT&&admission4!=NF_ROUTE_PREFLIGHT_REMOVE)||
       (admission6!=NF_ROUTE_PREFLIGHT_ABSENT&&admission6!=NF_ROUTE_PREFLIGHT_REMOVE)){
        nf_log_printf("[nanofirewall] route-containment open init-raw=0x%08x result=ROUTE_STATE_UNSAFE ipv4=%s ipv6=%s no-route-mutations\n",
                      (unsigned)init_raw,nf_route_preflight_name(admission4),
                      nf_route_preflight_name(admission6));
        (void)nf_route_containment_ps5_close(c);return -1;
    }
    nf_log_printf("[nanofirewall] route-inventory phase=before family=IPv4 defaults=%zu gateway-specific=%zu connected=%zu other=%zu scope=READ_ONLY\n",
                  v4.defaults,v4.gateway_specific,v4.connected,v4.other);
    nf_log_printf("[nanofirewall] route-inventory phase=before family=IPv6 defaults=%zu gateway-specific=%zu connected=%zu other=%zu scope=READ_ONLY\n",
                  v6.defaults,v6.gateway_specific,v6.connected,v6.other);
    if(v4.gateway_specific||v6.gateway_specific)
        nf_log_puts("[nanofirewall] route-inventory WARNING gateway-specific routes exist; default-route removal does not prove full WAN isolation");
    if(v4.defaults==1){
        if(capture4(c,v4.route_ifindex)!=0){
            nf_log_puts("[nanofirewall] route-containment open=FAILED stage=ipv4-gateway-capture");
            (void)nf_route_containment_ps5_close(c);return -1;
        }
    }
    if(v6.defaults==1){
        if(capture6(c,v6.route_ifindex)!=0){
            nf_log_puts("[nanofirewall] route-containment open=FAILED stage=ipv6-gateway-capture-or-map");
            (void)nf_route_containment_ps5_close(c);return -1;
        }
    }
    c->opened=1;
    nf_log_printf("[nanofirewall] route-containment open init-raw=0x%08x fibs=1 ipv4-defaults=%zu ipv6-defaults=%zu result=READY\n",
                  (unsigned)init_raw,v4.defaults,v6.defaults);
    return 0;
}

static int remove4(nf_route_containment_ps5 *c,int allow_gateway_specific){
    nf_route_default_state before={0},after={0};
    if(read_default_state(AF_INET,&before)!=0)return -1;
    nf_route_preflight_decision admission;
    if(allow_gateway_specific){
        if(before.defaults>1u)
            admission=NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS;
        else if(before.defaults==1u&&!before.route_ifindex)
            admission=NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE;
        else
            admission=before.defaults==1u?NF_ROUTE_PREFLIGHT_REMOVE:NF_ROUTE_PREFLIGHT_ABSENT;
    }else{
        admission=nf_route_preflight_check(
            before.defaults,before.gateway_specific,before.route_ifindex);
    }
    if(admission!=NF_ROUTE_PREFLIGHT_REMOVE&&admission!=NF_ROUTE_PREFLIGHT_ABSENT){
        nf_log_printf("[nanofirewall] route-containment delete=REFUSED family=IPv4 defaults=%zu gateway-specific=%zu reason=%s multiple-defaults-no-per-interface-API=%u\n",
                      before.defaults,before.gateway_specific,nf_route_preflight_name(admission),
                      (unsigned)(admission==NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS));
        c->compromised=1;
        return -1;
    }
    if(allow_gateway_specific&&before.gateway_specific&&
       admission==NF_ROUTE_PREFLIGHT_REMOVE)
        nf_log_printf("[nanofirewall] route-containment selective family=IPv4 owned-gateway-routes=%zu action=PRESERVE_WHILE_REMOVING_DEFAULT\n",
                      before.gateway_specific);
    if(admission==NF_ROUTE_PREFLIGHT_ABSENT)return 0;
    /*
     * A newly created default may belong to another interface than the one
     * active at startup. Recapture it before deleting, including when no
     * default existed at startup. If identity changes during preflight,
     * refuse the mutation rather than deleting an unknown route.
     */
    if(capture4(c,before.route_ifindex)!=0){
        nf_log_puts("[nanofirewall] route-containment delete family=IPv4 refused=route-identity-changed");
        return -1;
    }
    /* Mark recovery obligation BEFORE an effectful mutator: even if readback
       fails, exact restoration must still be attempted. */
    c->removed4=1;
    int raw=c->del4();
    if(read_default_state(AF_INET,&after)!=0||after.defaults!=0){
        nf_log_printf("[nanofirewall] route-containment delete family=IPv4 raw=0x%08x effect=NOT_PROVEN recovery=REQUIRED\n",(unsigned)raw);
        return -1;
    }
    nf_log_printf("[nanofirewall] route-containment delete family=IPv4 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)raw);
    return 0;
}

static int remove6(nf_route_containment_ps5 *c,int allow_gateway_specific){
    nf_route_default_state before={0},after={0};
    if(read_default_state(AF_INET6,&before)!=0)return -1;
    nf_route_preflight_decision admission;
    if(allow_gateway_specific){
        if(before.defaults>1u)
            admission=NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS;
        else if(before.defaults==1u&&!before.route_ifindex)
            admission=NF_ROUTE_PREFLIGHT_UNKNOWN_INTERFACE;
        else
            admission=before.defaults==1u?NF_ROUTE_PREFLIGHT_REMOVE:NF_ROUTE_PREFLIGHT_ABSENT;
    }else{
        admission=nf_route_preflight_check(
            before.defaults,before.gateway_specific,before.route_ifindex);
    }
    if(admission!=NF_ROUTE_PREFLIGHT_REMOVE&&admission!=NF_ROUTE_PREFLIGHT_ABSENT){
        nf_log_printf("[nanofirewall] route-containment delete=REFUSED family=IPv6 defaults=%zu gateway-specific=%zu reason=%s multiple-defaults-no-per-interface-API=%u\n",
                      before.defaults,before.gateway_specific,nf_route_preflight_name(admission),
                      (unsigned)(admission==NF_ROUTE_PREFLIGHT_MULTIPLE_DEFAULTS));
        c->compromised=1;
        return -1;
    }
    if(allow_gateway_specific&&before.gateway_specific&&
       admission==NF_ROUTE_PREFLIGHT_REMOVE)
        nf_log_printf("[nanofirewall] route-containment selective family=IPv6 owned-gateway-routes=%zu action=PRESERVE_WHILE_REMOVING_DEFAULT\n",
                      before.gateway_specific);
    if(admission==NF_ROUTE_PREFLIGHT_ABSENT)return 0;
    if(capture6(c,before.route_ifindex)!=0){
        nf_log_puts("[nanofirewall] route-containment delete family=IPv6 refused=route-identity-changed");
        return -1;
    }
    c->removed6=1;
    int raw=c->del6();
    if(read_default_state(AF_INET6,&after)!=0||after.defaults!=0){
        nf_log_printf("[nanofirewall] route-containment delete family=IPv6 raw=0x%08x effect=NOT_PROVEN recovery=REQUIRED\n",(unsigned)raw);
        return -1;
    }
    nf_log_printf("[nanofirewall] route-containment delete family=IPv6 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)raw);
    return 0;
}

int nf_route_containment_ps5_enforce(nf_route_containment_ps5 *c){
    if(!c||!c->opened||c->compromised)return -1;
    if(remove4(c,0)!=0||remove6(c,0)!=0){
        /* Unsafe topology must not trigger an automatic route restore.
         * The enclosing runtime keeps IPFW on an unverified recovery. */
        if(c->compromised)return -1;
        if(nf_route_containment_ps5_restore(c)!=0)c->compromised=1;
        return -1;
    }
    nf_route_default_state v4={0},v6={0};
    if(read_default_state_ex(AF_INET,&v4,1)!=0||
       read_default_state_ex(AF_INET6,&v6,1)!=0){
        if(nf_route_containment_ps5_restore(c)!=0)c->compromised=1;
        return -1;
    }
    if(v4.gateway_specific||v6.gateway_specific){
        nf_log_puts("[nanofirewall] route-containment enforcement=UNPROVEN reason=GATEWAY_SPECIFIC_ESCAPE; retaining IPFW and route tokens");
        c->compromised=1;
        return -1;
    }
    if(v4.defaults||v6.defaults){
        if(nf_route_containment_ps5_restore(c)!=0)c->compromised=1;
        return -1;
    }
    nf_log_printf("[nanofirewall] route-inventory phase=after family=IPv4 defaults=%zu gateway-specific=%zu connected=%zu other=%zu scope=READ_ONLY\n",
                  v4.defaults,v4.gateway_specific,v4.connected,v4.other);
    nf_log_printf("[nanofirewall] route-inventory phase=after family=IPv6 defaults=%zu gateway-specific=%zu connected=%zu other=%zu scope=READ_ONLY\n",
                  v6.defaults,v6.gateway_specific,v6.connected,v6.other);
    if(v4.gateway_specific||v6.gateway_specific)
        nf_log_puts("[nanofirewall] route-inventory WARNING NONDEFAULT_GATEWAY_ROUTE_PERSISTS; WAN_ISOLATION_NOT_PROVEN");
    if(v4.other||v6.other)
        nf_log_puts("[nanofirewall] route-inventory NOTE OTHER_ROUTE_ENTRIES_EXIST; scope not fully characterized");
    nf_log_puts("[nanofirewall] route-containment=ACTIVE ipv4-defaults=0 ipv6-defaults=0 LAN-connected-routes=preserved; no claim of all-egress isolation");
    return 0;
}

int nf_route_containment_ps5_reconcile(nf_route_containment_ps5 *c){
    if(!c||!c->opened||c->compromised)return -1;
    if(remove4(c,0)!=0||remove6(c,0)!=0){c->compromised=1;return -1;}
    nf_route_default_state v4={0},v6={0};
    int observed4=read_default_state(AF_INET,&v4);
    int observed6=read_default_state(AF_INET6,&v6);
    int ok=observed4==0&&observed6==0&&
           v4.defaults==0&&v6.defaults==0&&
           v4.gateway_specific==0&&v6.gateway_specific==0;
    if(observed4==0&&observed6==0&&(v4.gateway_specific||v6.gateway_specific))
        nf_log_puts("[nanofirewall] route-containment reconcile=UNPROVEN reason=GATEWAY_SPECIFIC_ESCAPE; no automatic restoration");
    if(!ok)c->compromised=1;
    return ok?0:-1;
}

int nf_route_containment_ps5_reconcile_defaults_only(nf_route_containment_ps5 *c){
    if(!c||!c->opened||c->compromised)return -1;
    if(remove4(c,1)!=0||remove6(c,1)!=0){c->compromised=1;return -1;}
    nf_route_default_state v4={0},v6={0};
    int observed4=read_default_state(AF_INET,&v4);
    int observed6=read_default_state(AF_INET6,&v6);
    int ok=observed4==0&&observed6==0&&v4.defaults==0&&v6.defaults==0;
    if(ok&&(!c->selective_log_valid||
           c->selective_last_gateway4!=v4.gateway_specific||
           c->selective_last_gateway6!=v6.gateway_specific)){
        if(v4.gateway_specific||v6.gateway_specific||c->selective_log_valid)
            nf_log_printf("[nanofirewall] route-containment selective-defaultless=OK ipv4-defaults=0 ipv6-defaults=0 gateway-routes4=%zu gateway-routes6=%zu authority=NATIVE_SELECTIVE_READBACK state=CHANGED\n",
                          v4.gateway_specific,v6.gateway_specific);
        c->selective_last_gateway4=v4.gateway_specific;
        c->selective_last_gateway6=v6.gateway_specific;
        c->selective_log_valid=1;
    }
    if(!ok)c->compromised=1;
    return ok?0:-1;
}

int nf_route_containment_ps5_restore(nf_route_containment_ps5 *c){
    if(!c||!c->opened)return -1;
    int failed=0;
    if(c->removed6){
        nf_route_default_state st={0};
        if(read_default_state(AF_INET6,&st)!=0)failed=1;
        else if(st.defaults==0){
            uint32_t current_native=0;
            if(!route_ifname_still_matches(c->route_ifindex6,c->route_ifname6)||
               unique_native_id(c->name_to_index,c->route_ifindex6,&current_native)!=0||
               current_native!=c->native6){
                nf_log_puts("[nanofirewall] route-containment restore family=IPv6 refused=INTERFACE_IDENTITY_CHANGED; no unsafe setter");
                failed=1;
            }else{
                int raw=c->set6((int)c->native6,c->gateway6);
                nf_log_printf("[nanofirewall] route-containment restore family=IPv6 raw=0x%08x\n",(unsigned)raw);
                if(!verify6_restored(c))failed=1;
            }
        }else if(st.defaults!=1||!verify6_restored(c))failed=1;
        if(!failed)c->removed6=0;
    }
    if(c->removed4){
        nf_route_default_state st={0};
        int family_failed=0;
        if(read_default_state(AF_INET,&st)!=0)family_failed=1;
        else if(st.defaults==0){
            if(!route_ifname_still_matches(c->route_ifindex4,c->route_ifname4)){
                nf_log_puts("[nanofirewall] route-containment restore family=IPv4 refused=INTERFACE_IDENTITY_CHANGED; no unsafe setter");
                family_failed=1;
            }else{
                int raw=c->set4(&c->gateway4);
                nf_log_printf("[nanofirewall] route-containment restore family=IPv4 raw=0x%08x\n",(unsigned)raw);
                if(!verify4_restored(c))family_failed=1;
            }
        }else if(st.defaults!=1||!verify4_restored(c))family_failed=1;
        if(family_failed)failed=1;else c->removed4=0;
    }
    if(failed){c->compromised=1;nf_log_puts("[nanofirewall] route-containment restore=FAILED reboot-or-network-reset-required");return -1;}
    nf_log_puts("[nanofirewall] route-containment restore=COMPLETE");
    return 0;
}

int nf_route_containment_ps5_close(nf_route_containment_ps5 *c){
    if(!c)return -1;
    int residual=c->removed4||c->removed6||c->compromised;
    if(residual){
        /*
         * Do not call sceNetTerm/dlclose or destroy the only in-process
         * recovery evidence after an unverified native route mutation.
         * The caller must retain IPFW, report a compromised shutdown and
         * require an external network reset or console reboot. This does
         * not claim that retained IPFW hooks survive process termination.
         */
        nf_log_printf("[nanofirewall] route-containment close=REFUSED removed4=%u removed6=%u compromised=%u native-term=SKIPPED recovery=REBOOT_OR_NETWORK_RESET\n",
                      (unsigned)c->removed4,(unsigned)c->removed6,(unsigned)c->compromised);
        return -1;
    }
    int term_raw=0;
    if(c->net_initialized&&c->net_term)term_raw=c->net_term();
    if(c->module)dlclose(c->module);
    nf_secure_zero(c->gateway6,sizeof(c->gateway6));
    nf_secure_zero(&c->gateway4,sizeof(c->gateway4));
    nf_log_printf("[nanofirewall] route-containment close term-raw=0x%08x residual=0\n",(unsigned)term_raw);
    memset(c,0,sizeof(*c));
    return 0;
}
