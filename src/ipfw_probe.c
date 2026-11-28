/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Manual read-only capability probe. It does not add, delete, flush, enable
 * or disable firewall rules and never sends a packet.
 */
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include "ipfw_dump.h"

#ifdef NF_IPFW_PROBE_EMBEDDED
#include "runtime_log.h"
#define printf nf_log_printf
#define puts nf_log_puts
#endif

static void probe_sysctl(const char *name) {
    int value = 0;
    size_t size = sizeof(value);
    errno = 0;
    int rc = sysctlbyname(name, &value, &size, NULL, 0);
    printf("ipfw_sysctl=%s rc=%d errno=%d size=%zu present=%d\n",
           name, rc, errno, size,
           rc == 0 && size == sizeof(value));
    if(rc==0 && size==sizeof(value))printf("ipfw_sysctl_value=%s value=%d\n",name,value);
}


static void probe_ipfw3_soptcodes(int fd) {
    ipfw_obj_lheader header;
    memset(&header, 0, sizeof(header));
    header.opheader.opcode = IP_FW_DUMP_SOPTCODES;
    header.size = sizeof(header);

    socklen_t length = (socklen_t)sizeof(header);
    errno = 0;
    int first_rc = getsockopt(fd, IPPROTO_IP, IP_FW3, &header, &length);
    int first_errno = errno;
    printf("ipfw3_soptcodes_probe rc=%d errno=%d required=%u count=%u object_size=%u\n",
           first_rc, first_errno, header.size, header.count, header.objsize);

    if (first_rc == 0 && header.size == sizeof(header)) {
        puts("ipfw3_soptcodes_present=1 handlers=0");
        return;
    }

    if (header.size < sizeof(header) || header.size > 4096u) {
        printf("ipfw3_soptcodes_present=0 bounded_size_ok=0\n");
        return;
    }

    uint8_t buffer[4096];
    memset(buffer, 0, sizeof(buffer));
    ipfw_obj_lheader *request = (ipfw_obj_lheader *)buffer;
    request->opheader.opcode = IP_FW_DUMP_SOPTCODES;
    request->size = header.size;

    length = (socklen_t)header.size;
    errno = 0;
    int rc = getsockopt(fd, IPPROTO_IP, IP_FW3, buffer, &length);
    int saved_errno = errno;
    if (rc != 0 || length < sizeof(*request) ||
        length > sizeof(buffer) || request->size < sizeof(*request) ||
        request->size > length ||
        request->objsize != sizeof(ipfw_sopt_info) ||
        request->count >
            (request->size - sizeof(*request)) / sizeof(ipfw_sopt_info)) {
        printf("ipfw3_soptcodes_present=0 rc=%d errno=%d bytes=%u\n",
               rc, saved_errno, (unsigned)length);
        memset(buffer, 0, sizeof(buffer));
        return;
    }

    int has_xget = 0;
    int has_xadd = 0;
    int has_xdel = 0;
    int has_set_swap = 0;
    int has_set_enable = 0;
    const ipfw_sopt_info *items =
        (const ipfw_sopt_info *)(request + 1);
    for (uint32_t i = 0; i < request->count; ++i) {
        if(items[i].opcode==IP_FW_XGET||items[i].opcode==IP_FW_XADD||items[i].opcode==IP_FW_XDEL||items[i].opcode==IP_FW_SET_SWAP||items[i].opcode==IP_FW_SET_ENABLE)
            printf("ipfw_handler opcode=%u version=%u dir=%u\n",(unsigned)items[i].opcode,(unsigned)items[i].version,(unsigned)items[i].dir);
        switch (items[i].opcode) {
        case IP_FW_XGET: has_xget = 1; break;
        case IP_FW_XADD: has_xadd = 1; break;
        case IP_FW_XDEL: has_xdel = 1; break;
        case IP_FW_SET_SWAP: has_set_swap = 1; break;
        case IP_FW_SET_ENABLE: has_set_enable = 1; break;
        default: break;
        }
    }

    printf("ipfw3_soptcodes_present=1 handlers=%u xget=%d xadd=%d xdel=%d set_swap=%d set_enable=%d\n",
           request->count, has_xget, has_xadd, has_xdel,
           has_set_swap, has_set_enable);
    memset(buffer, 0, sizeof(buffer));
}

static void probe_xget(int fd,int counters) {
    size_t cap=4096u;
    for(unsigned attempt=0;attempt<8;++attempt){
        if(cap>4u*1024u*1024u)return;
        uint8_t *buf=calloc(1,cap);if(!buf)return;
        ipfw_cfg_lheader *h=(ipfw_cfg_lheader *)buf;
        h->opheader.opcode=IP_FW_XGET;h->opheader.version=0;
        h->flags=IPFW_CFG_GET_STATIC|(counters?IPFW_CFG_GET_COUNTERS:0u);
        socklen_t n=(socklen_t)cap;errno=0;
        int rc=getsockopt(fd,IPPROTO_IP,IP_FW3,buf,&n),e=errno;
        size_t required=h->size;
        printf("ipfw_xget counters=%d rc=%d errno=%d bytes=%u required=%zu flags=0x%x\n",counters,rc,e,(unsigned)n,required,(unsigned)h->flags);
        if(rc==0){
            if(n>=sizeof(*h)&&n<=cap&&required>=sizeof(*h)&&required<=n){
                nf_ipfw_dump_rule_view *views=calloc(NF_IPFW_DUMP_RULE_MAX,sizeof(*views));
                if(views){
                    nf_ipfw_dump dump;
                    nf_ipfw_dump_result r=counters?nf_ipfw_dump_parse_counters(buf,required,views,NF_IPFW_DUMP_RULE_MAX,&dump):nf_ipfw_dump_parse(buf,required,views,NF_IPFW_DUMP_RULE_MAX,&dump);
                    printf("ipfw_xget_parse counters=%d result=%s\n",counters,nf_ipfw_dump_result_name(r));
                    if(r==NF_IPFW_DUMP_OK)printf("ipfw_static_rules=%zu enabled_mask=0x%08x set29=%zu set30=%zu\n",dump.rule_count,dump.enabled_set_mask,nf_ipfw_dump_count_set(&dump,29),nf_ipfw_dump_count_set(&dump,30));
                    free(views);
                }
            }else puts("ipfw_xget_header=INVALID");
            free(buf);return;
        }
        free(buf);
        if(e!=ENOMEM||required<=cap||required>4u*1024u*1024u)return;
        cap=required;
    }
}
void nf_ipfw_probe_readonly(void) {
    puts("nanoFirewall-Encore IPFW probe: READ ONLY / MANUAL ONLY");
    puts("No firewall mutation calls are made.");

    probe_sysctl("net.inet.ip.fw.enable");
    probe_sysctl("net.inet6.ip6.fw.enable");
    probe_sysctl("net.link.ether.ipfw");
    probe_sysctl("net.inet.ip.fw.one_pass");
    probe_sysctl("net.inet.ip.fw.verbose");

    struct stat st;
    errno = 0;
    int pf_rc = stat("/dev/pf", &st);
    printf("pf_device_present=%d errno=%d\n",
           pf_rc == 0 && S_ISCHR(st.st_mode), errno);

    errno = 0;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        printf("ipfw_control_socket=unavailable errno=%d\n", errno);
        return;
    }

    /*
     * Legacy IP_FW_GET is a read operation. A fixed bounded buffer is enough
     * to distinguish an implemented/permission-checked control plane from
     * ENOPROTOOPT-style absence without logging any rule contents.
     */
    uint8_t buffer[4096];
    memset(buffer, 0, sizeof(buffer));
    socklen_t length = (socklen_t)sizeof(buffer);
    errno = 0;
    int rc = getsockopt(fd, IPPROTO_IP, IP_FW_GET, buffer, &length);
    printf("ipfw_get rc=%d errno=%d bytes=%u\n",
           rc, errno, (unsigned)length);

    probe_ipfw3_soptcodes(fd);
    probe_xget(fd,0);
    probe_xget(fd,1);

    memset(buffer, 0, sizeof(buffer));
    (void)close(fd);
    puts("IPFW probe finished; no rules changed.");
}

#ifndef NF_IPFW_PROBE_EMBEDDED
int main(void) {
    nf_ipfw_probe_readonly();
    return 0;
}
#endif
