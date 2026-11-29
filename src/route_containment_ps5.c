#include "route_containment_ps5.h"
#include "route_snapshot.h"
#include "runtime_log.h"
#include "secure_zero.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#define NF_ROUTE_MAX_DUMP_BYTES (1024u*1024u)
#define NF_ROUTE_MAX_ROUTES 4096u
#define NF_ROUTE_NATIVE_ID_SCAN_MAX 16u

typedef struct {
    size_t defaults;
    uint32_t route_ifindex;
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
    };
}

static int fib_is_exactly_one(void){
    int fibs=0;size_t n=sizeof(fibs);
    return sysctlbyname("net.fibs",&fibs,&n,NULL,0)==0&&
           n==sizeof(fibs)&&fibs==1;
}

static int read_default_state(int family,nf_route_default_state *state){
    if(!state||!fib_is_exactly_one())return -1;
    int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};
    size_t bytes=0;
    if(sysctl(mib,sizeof(mib)/sizeof(mib[0]),NULL,&bytes,NULL,0)!=0||
       bytes>NF_ROUTE_MAX_DUMP_BYTES)return -1;
    if(!bytes){*state=(nf_route_default_state){0};return 0;}
    uint8_t *buf=malloc(bytes);
    if(!buf)return -1;
    size_t actual=bytes;
    if(sysctl(mib,sizeof(mib)/sizeof(mib[0]),buf,&actual,NULL,0)!=0||
       actual>bytes){free(buf);return -1;}
    size_t cap=actual/sizeof(struct rt_msghdr)+1u;
    if(cap>NF_ROUTE_MAX_ROUTES){free(buf);return -1;}
    nf_route *routes=calloc(cap?cap:1u,sizeof(*routes));
    if(!routes){free(buf);return -1;}
    size_t count=0;nf_route_wire_layout layout=native_layout();
    nf_route_parse_result parsed=nf_parse_route_snapshot(
        buf,actual,&layout,routes,cap,&count);
    free(buf);
    if(parsed!=NF_ROUTE_PARSE_OK){free(routes);return -1;}
    nf_route_default_state found={0};
    nf_family wanted=family==AF_INET?NF_AF_IPV4:NF_AF_IPV6;
    for(size_t i=0;i<count;++i)
        if(routes[i].family==wanted&&routes[i].kind==NF_ROUTE_DEFAULT){
            ++found.defaults;found.route_ifindex=routes[i].interface_id;
        }
    free(routes);*state=found;return 0;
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

static int capture4(nf_route_containment_ps5 *c){
    if(!c||!c->get4)return -1;
    uint32_t value=0xa5a5a5a5u;
    int raw=c->get4(&value);
    nf_route_default_state st;
    if(value==0xa5a5a5a5u||read_default_state(AF_INET,&st)!=0||st.defaults!=1){
        nf_log_printf("[nanofirewall] route-containment preflight family=IPv4 raw=0x%08x result=FAILED\n",(unsigned)raw);
        return -1;
    }
    c->gateway4=value;
    nf_log_printf("[nanofirewall] route-containment preflight family=IPv4 raw=0x%08x result=READY\n",(unsigned)raw);
    return 0;
}

static int capture6(nf_route_containment_ps5 *c,uint32_t route_ifindex){
    if(!c||!c->get6||!c->name_to_index)return -1;
    uint8_t value[16],sentinel[16];
    memset(value,0xa5,sizeof(value));memset(sentinel,0xa5,sizeof(sentinel));
    int raw=c->get6(value);
    nf_route_default_state st;
    int ok=memcmp(value,sentinel,16)!=0&&read_default_state(AF_INET6,&st)==0&&st.defaults==1&&
           st.route_ifindex==route_ifindex&&unique_native_id(c->name_to_index,route_ifindex,&c->native6)==0;
    if(ok)memcpy(c->gateway6,value,16);
    nf_secure_zero(value,sizeof(value));nf_secure_zero(sentinel,sizeof(sentinel));
    nf_log_printf("[nanofirewall] route-containment preflight family=IPv6 raw=0x%08x result=%s\n",
                  (unsigned)raw,ok?"READY":"FAILED");
    return ok?0:-1;
}

static int verify4_restored(nf_route_containment_ps5 *c){
    nf_route_default_state st;uint32_t value=0xa5a5a5a5u;
    if(!c||!c->get4)return 0;
    int raw=c->get4(&value);
    int ok=value==c->gateway4&&read_default_state(AF_INET,&st)==0&&st.defaults==1;
    nf_log_printf("[nanofirewall] route-containment restore-check family=IPv4 raw=0x%08x result=%s\n",
                  (unsigned)raw,ok?"OK":"FAILED");
    return ok;
}

static int verify6_restored(nf_route_containment_ps5 *c){
    nf_route_default_state st;uint8_t value[16];memset(value,0xa5,sizeof(value));
    if(!c||!c->get6)return 0;
    int raw=c->get6(value);
    int ok=!memcmp(value,c->gateway6,16)&&read_default_state(AF_INET6,&st)==0&&st.defaults==1;
    nf_secure_zero(value,sizeof(value));
    nf_log_printf("[nanofirewall] route-containment restore-check family=IPv6 raw=0x%08x result=%s\n",
                  (unsigned)raw,ok?"OK":"FAILED");
    return ok;
}

int nf_route_containment_ps5_open(nf_route_containment_ps5 *c){
    if(!c||!fib_is_exactly_one())return -1;
    memset(c,0,sizeof(*c));
    c->module=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!c->module)return -1;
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
        dlclose(c->module);memset(c,0,sizeof(*c));return -1;
    }
    int init_raw=c->net_init();c->net_initialized=1;
    nf_route_default_state v4={0},v6={0};
    if(read_default_state(AF_INET,&v4)!=0||read_default_state(AF_INET6,&v6)!=0||
       v4.defaults>1||v6.defaults>1){
        nf_log_printf("[nanofirewall] route-containment open init-raw=0x%08x result=ROUTE_STATE_UNSAFE\n",(unsigned)init_raw);
        (void)nf_route_containment_ps5_close(c);return -1;
    }
    if(v4.defaults==1&&capture4(c)!=0){(void)nf_route_containment_ps5_close(c);return -1;}
    if(v6.defaults==1&&capture6(c,v6.route_ifindex)!=0){(void)nf_route_containment_ps5_close(c);return -1;}
    c->opened=1;
    nf_log_printf("[nanofirewall] route-containment open init-raw=0x%08x fibs=1 ipv4-defaults=%zu ipv6-defaults=%zu result=READY\n",
                  (unsigned)init_raw,v4.defaults,v6.defaults);
    return 0;
}

static int remove4(nf_route_containment_ps5 *c){
    nf_route_default_state before={0},after={0};
    if(read_default_state(AF_INET,&before)!=0||before.defaults>1)return -1;
    if(!before.defaults)return 0;
    if(capture4(c)!=0)return -1;
    int raw=c->del4();
    if(read_default_state(AF_INET,&after)!=0||after.defaults!=0){
        nf_log_printf("[nanofirewall] route-containment delete family=IPv4 raw=0x%08x effect=NOT_PROVEN\n",(unsigned)raw);
        return -1;
    }
    c->removed4=1;
    nf_log_printf("[nanofirewall] route-containment delete family=IPv4 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)raw);
    return 0;
}

static int remove6(nf_route_containment_ps5 *c){
    nf_route_default_state before={0},after={0};
    if(read_default_state(AF_INET6,&before)!=0||before.defaults>1)return -1;
    if(!before.defaults)return 0;
    if(capture6(c,before.route_ifindex)!=0)return -1;
    int raw=c->del6();
    if(read_default_state(AF_INET6,&after)!=0||after.defaults!=0){
        nf_log_printf("[nanofirewall] route-containment delete family=IPv6 raw=0x%08x effect=NOT_PROVEN\n",(unsigned)raw);
        return -1;
    }
    c->removed6=1;
    nf_log_printf("[nanofirewall] route-containment delete family=IPv6 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)raw);
    return 0;
}

int nf_route_containment_ps5_enforce(nf_route_containment_ps5 *c){
    if(!c||!c->opened||c->compromised)return -1;
    if(remove4(c)!=0||remove6(c)!=0){
        if(nf_route_containment_ps5_restore(c)!=0)c->compromised=1;
        return -1;
    }
    nf_route_default_state v4={0},v6={0};
    if(read_default_state(AF_INET,&v4)!=0||read_default_state(AF_INET6,&v6)!=0||
       v4.defaults||v6.defaults){
        if(nf_route_containment_ps5_restore(c)!=0)c->compromised=1;
        return -1;
    }
    nf_log_puts("[nanofirewall] route-containment=ACTIVE ipv4-defaults=0 ipv6-defaults=0 LAN-connected-routes=preserved");
    return 0;
}

int nf_route_containment_ps5_reconcile(nf_route_containment_ps5 *c){
    if(!c||!c->opened||c->compromised)return -1;
    if(remove4(c)!=0||remove6(c)!=0){c->compromised=1;return -1;}
    nf_route_default_state v4={0},v6={0};
    int ok=read_default_state(AF_INET,&v4)==0&&read_default_state(AF_INET6,&v6)==0&&
           v4.defaults==0&&v6.defaults==0;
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
            int raw=c->set6((int)c->native6,c->gateway6);
            nf_log_printf("[nanofirewall] route-containment restore family=IPv6 raw=0x%08x\n",(unsigned)raw);
            if(!verify6_restored(c))failed=1;
        }else if(st.defaults!=1||!verify6_restored(c))failed=1;
        if(!failed)c->removed6=0;
    }
    if(c->removed4){
        nf_route_default_state st={0};
        int family_failed=0;
        if(read_default_state(AF_INET,&st)!=0)family_failed=1;
        else if(st.defaults==0){
            int raw=c->set4(&c->gateway4);
            nf_log_printf("[nanofirewall] route-containment restore family=IPv4 raw=0x%08x\n",(unsigned)raw);
            if(!verify4_restored(c))family_failed=1;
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
    int term_raw=0;
    if(c->net_initialized&&c->net_term)term_raw=c->net_term();
    if(c->module)dlclose(c->module);
    nf_secure_zero(c->gateway6,sizeof(c->gateway6));
    nf_secure_zero(&c->gateway4,sizeof(c->gateway4));
    nf_log_printf("[nanofirewall] route-containment close term-raw=0x%08x residual=%d\n",(unsigned)term_raw,residual);
    memset(c,0,sizeof(*c));
    return residual?-1:0;
}
