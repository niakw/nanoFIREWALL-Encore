/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * MANUAL HARDWARE QUALIFICATION ONLY.
 * Requires an externally enforced WAN deny, a reviewed read-only profile,
 * exact firmware 13.60, and a one-shot arming file.
 * Never autoload or ship as the normal firewall runtime.
 */
#include "firmware.h"
#include "mutation_probe_profile.h"
#include "route_snapshot.h"
#include "secure_zero.h"

#include <ps5/kernel.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define ARM_PATH "/data/nanofirewall/ALLOW_MUTATION_PROBE_1360"
#define ARM_TEXT "I_UNDERSTAND_EXTERNAL_WAN_DENY_REQUIRED_1360\n"
#define MAX_DUMP_BYTES (1024u * 1024u)
#define MAX_ROUTES 4096u
#define NATIVE_ID_SCAN_MAX 16u

typedef int (*net_init_fn)(void);
typedef int (*net_term_fn)(void);
typedef int (*get4_fn)(uint32_t *);
typedef int (*del4_fn)(void);
typedef int (*set4_fn)(const uint32_t *);
typedef int (*get6_fn)(uint8_t *);
typedef int (*del6_fn)(void);
typedef int (*set6_fn)(int, const uint8_t *);
typedef int (*name_to_index_fn)(uint32_t);

typedef struct {
    size_t defaults;
    uint32_t route_ifindex;
} default_state;

static nf_route_wire_layout native_layout(void) {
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

static int fib_is_exactly_one(void) {
    int fibs=0; size_t size=sizeof(fibs);
    return sysctlbyname("net.fibs",&fibs,&size,NULL,0)==0 &&
           size==sizeof(fibs) && fibs==1;
}

static int read_default_state(int family, default_state *state) {
    if(!state || !fib_is_exactly_one()) return -1;
    int mib[]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};
    size_t bytes=0;
    if(sysctl(mib,sizeof(mib)/sizeof(mib[0]),NULL,&bytes,NULL,0)!=0 ||
       bytes>MAX_DUMP_BYTES) return -1;
    if(bytes==0) { *state=(default_state){0}; return 0; }

    uint8_t *buffer=malloc(bytes);
    if(!buffer) return -1;
    size_t actual=bytes;
    if(sysctl(mib,sizeof(mib)/sizeof(mib[0]),buffer,&actual,NULL,0)!=0 ||
       actual>bytes) { free(buffer); return -1; }

    size_t capacity=actual/sizeof(struct rt_msghdr)+1u;
    if(capacity>MAX_ROUTES) { free(buffer); return -1; }
    nf_route *routes=calloc(capacity?capacity:1u,sizeof(*routes));
    if(!routes) { free(buffer); return -1; }
    size_t count=0; nf_route_wire_layout layout=native_layout();
    nf_route_parse_result parsed=nf_parse_route_snapshot(
        buffer,actual,&layout,routes,capacity,&count);
    free(buffer);
    if(parsed!=NF_ROUTE_PARSE_OK) { free(routes); return -1; }

    default_state found={0};
    nf_family wanted=family==AF_INET?NF_AF_IPV4:NF_AF_IPV6;
    for(size_t i=0;i<count;++i) {
        if(routes[i].family==wanted && routes[i].kind==NF_ROUTE_DEFAULT) {
            ++found.defaults;
            found.route_ifindex=routes[i].interface_id;
        }
    }
    free(routes);
    *state=found;
    return 0;
}

static int arm_file_valid_and_consume(void) {
    int fd=open(ARM_PATH,O_RDONLY|O_NOFOLLOW);
    if(fd<0) return -1;
    struct stat st;
    if(fstat(fd,&st)!=0 || !S_ISREG(st.st_mode) ||
       (size_t)st.st_size!=strlen(ARM_TEXT)) {
        close(fd); return -1;
    }
    char data[sizeof(ARM_TEXT)]={0};
    size_t need=strlen(ARM_TEXT), off=0;
    while(off<need) {
        ssize_t n=read(fd,data+off,need-off);
        if(n<=0) { close(fd); return -1; }
        off+=(size_t)n;
    }
    close(fd);
    if(memcmp(data,ARM_TEXT,need)!=0) return -1;
    /* one-shot: no mutation unless the arming token can be consumed */
    return unlink(ARM_PATH)==0 ? 0 : -1;
}

static int unique_native_id(name_to_index_fn fn,
                            uint32_t route_ifindex,
                            uint32_t *native_id) {
    if(!fn || !native_id || route_ifindex==0) return -1;
    unsigned matches=0; uint32_t found=0;
    for(uint32_t id=0;id<NATIVE_ID_SCAN_MAX;++id) {
        int raw=fn(id);
        if(raw>0 && (uint32_t)raw==route_ifindex) {
            found=id; ++matches;
        }
    }
    if(matches!=1) return -1;
    *native_id=found; return 0;
}

static int verify_v4_restored(get4_fn get4,
                              int expected_get_rc,
                              uint32_t original) {
    default_state state;
    uint32_t after=0xa5a5a5a5u;
    int raw=get4(&after);
    return raw==expected_get_rc && after==original &&
           read_default_state(AF_INET,&state)==0 && state.defaults==1;
}

static int verify_v6_restored(get6_fn get6,
                              int expected_get_rc,
                              const uint8_t original[16]) {
    default_state state;
    uint8_t after[16]; memset(after,0xa5,sizeof(after));
    int raw=get6(after);
    int same=memcmp(after,original,16)==0;
    nf_secure_zero(after,sizeof(after));
    return raw==expected_get_rc && same &&
           read_default_state(AF_INET6,&state)==0 && state.defaults==1;
}

int main(void) {
    puts("nanoFirewall-Encore MUTATION PROBE — MANUAL ONLY");
    puts("External WAN deny is mandatory. This payload must never be autoloaded.");

    uint32_t raw_fw=kernel_get_fw_version();
    nf_firmware_version fw;
    if(nf_firmware_decode(raw_fw,&fw)!=0) return 2;

    const nf_mutation_probe_profile *profile=
        nf_mutation_probe_profile_current();
    if(!nf_mutation_probe_profile_ready(profile,fw.major,fw.minor)) {
        puts("probe=LOCKED reason=read-only-profile-not-reviewed");
        return 3;
    }
    if(fw.major!=13 || fw.minor!=60) {
        puts("probe=LOCKED reason=wrong-firmware");
        return 4;
    }
    if(!fib_is_exactly_one()) {
        puts("probe=LOCKED reason=route-domain-count-not-one");
        return 5;
    }

    void *module=dlopen("libSceNet.sprx",RTLD_LAZY|RTLD_LOCAL);
    if(!module) return 6;
#define RESOLVE(type,name) type name=(type)dlsym(module,#name)
    RESOLVE(net_init_fn,sceNetInit);
    RESOLVE(net_term_fn,sceNetTerm);
    RESOLVE(get4_fn,sceNetConfigGetDefaultRoute);
    RESOLVE(del4_fn,sceNetConfigDelDefaultRoute);
    RESOLVE(set4_fn,sceNetConfigSetDefaultRoute);
    RESOLVE(get6_fn,sceNetConfigGetDefaultRoute6);
    RESOLVE(del6_fn,sceNetConfigDelDefaultRoute6);
    RESOLVE(set6_fn,sceNetConfigSetDefaultRoute6);
    RESOLVE(name_to_index_fn,sceNetGetNameToIndex);
#undef RESOLVE
    if(!sceNetInit||!sceNetTerm||!sceNetConfigGetDefaultRoute||
       !sceNetConfigDelDefaultRoute||!sceNetConfigSetDefaultRoute||
       !sceNetConfigGetDefaultRoute6||!sceNetConfigDelDefaultRoute6||
       !sceNetConfigSetDefaultRoute6||!sceNetGetNameToIndex) {
        dlclose(module); return 7;
    }

    int init_raw=sceNetInit();
    if(init_raw!=profile->init_success_raw) {
        printf("probe=LOCKED reason=init-mismatch raw=0x%08x\n",
               (unsigned)init_raw);
        dlclose(module); return 8;
    }

    uint32_t gateway4=0xa5a5a5a5u;
    uint8_t gateway6[16];
    uint8_t sentinel6[16];
    memset(gateway6,0xa5,sizeof(gateway6));
    memset(sentinel6,0xa5,sizeof(sentinel6));
    int get4_raw=sceNetConfigGetDefaultRoute(&gateway4);
    int get6_raw=sceNetConfigGetDefaultRoute6(gateway6);
    default_state before4,before6;
    if(get4_raw!=profile->get4_success_raw ||
       get6_raw!=profile->get6_success_raw ||
       gateway4==0xa5a5a5a5u ||
       memcmp(gateway6,sentinel6,16)==0 ||
       read_default_state(AF_INET,&before4)!=0 || before4.defaults!=1 ||
       read_default_state(AF_INET6,&before6)!=0 || before6.defaults!=1) {
        puts("probe=LOCKED reason=read-only-preflight-mismatch");
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        nf_secure_zero(sentinel6,sizeof(sentinel6));
        dlclose(module); return 9;
    }

    uint32_t native6=0;
    if(unique_native_id(sceNetGetNameToIndex,before6.route_ifindex,
                        &native6)!=0) {
        puts("probe=LOCKED reason=ipv6-interface-mapping-ambiguous");
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 10;
    }

    if(arm_file_valid_and_consume()!=0) {
        puts("probe=LOCKED reason=arming-file-missing-invalid-or-not-consumable");
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 11;
    }
    puts("probe=ARMED token=consumed");

    int del4_raw=sceNetConfigDelDefaultRoute();
    default_state after_del4;
    if(read_default_state(AF_INET,&after_del4)!=0 ||
       after_del4.defaults!=0) {
        printf("del4 raw=0x%08x effect=NOT_PROVEN abort=1\n",
               (unsigned)del4_raw);
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 12;
    }
    printf("del4 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)del4_raw);

    int set4_raw=sceNetConfigSetDefaultRoute(&gateway4);
    if(!verify_v4_restored(sceNetConfigGetDefaultRoute,
                           profile->get4_success_raw,gateway4)) {
        printf("set4 raw=0x%08x restore=NOT_PROVEN emergency=reboot-or-network-reset\n",
               (unsigned)set4_raw);
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 13;
    }
    printf("set4 raw=0x%08x restore=PROVEN\n",(unsigned)set4_raw);

    int del6_raw=sceNetConfigDelDefaultRoute6();
    default_state after_del6;
    if(read_default_state(AF_INET6,&after_del6)!=0 ||
       after_del6.defaults!=0) {
        printf("del6 raw=0x%08x effect=NOT_PROVEN abort=1\n",
               (unsigned)del6_raw);
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 14;
    }
    printf("del6 raw=0x%08x effect=DEFAULT_REMOVED\n",(unsigned)del6_raw);

    int set6_raw=sceNetConfigSetDefaultRoute6((int)native6,gateway6);
    if(!verify_v6_restored(sceNetConfigGetDefaultRoute6,
                           profile->get6_success_raw,gateway6)) {
        printf("set6 raw=0x%08x restore=NOT_PROVEN emergency=reboot-or-network-reset\n",
               (unsigned)set6_raw);
        (void)sceNetTerm(); nf_secure_zero(gateway6,sizeof(gateway6));
        dlclose(module); return 15;
    }
    printf("set6 raw=0x%08x restore=PROVEN\n",(unsigned)set6_raw);

    int term_raw=sceNetTerm();
    printf("net_init raw=0x%08x expected=1\n",(unsigned)init_raw);
    printf("get4 raw=0x%08x expected=1\n",(unsigned)get4_raw);
    printf("get6 raw=0x%08x expected=1\n",(unsigned)get6_raw);
    printf("net_term raw=0x%08x expectation_known=%u match_if_known=%u\n",
           (unsigned)term_raw,
           (unsigned)profile->term_known,
           (unsigned)(!profile->term_known ||
                      term_raw==profile->term_success_raw));
    printf("qualification del4=0x%08x set4=0x%08x del6=0x%08x set6=0x%08x\n",
           (unsigned)del4_raw,(unsigned)set4_raw,
           (unsigned)del6_raw,(unsigned)set6_raw);

    nf_secure_zero(&gateway4,sizeof(gateway4));
    nf_secure_zero(gateway6,sizeof(gateway6));
    nf_secure_zero(sentinel6,sizeof(sentinel6));
    dlclose(module);
    if (profile->term_known &&
        term_raw != profile->term_success_raw)
        return 16;
    return 0;
}
