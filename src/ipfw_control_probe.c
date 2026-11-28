/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Manual FW 13.60 IPFW control-plane qualification only. Never autoload. */
#include "firmware.h"
#include "ipfw_control_probe_profile.h"
#include "ipfw_dump.h"
#include "ipfw_plan.h"
#include "ipfw_request_ps5.h"
#include "ipfw_transaction.h"
#include "ipfw_verify_ps5.h"
#include "runtime_log.h"
#include "secure_zero.h"
#include <ps5/kernel.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <net/if.h>
#include <netinet/ip_fw.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define printf nf_log_printf
#define puts nf_log_puts
#define ARM_PATH "/data/nanofirewall/ALLOW_IPFW_CONTROL_PROBE_1360"
#define ARM_TEXT "I_UNDERSTAND_IPFW_CONTROL_PROBE_REQUIRES_EXTERNAL_WAN_DENY_1360\n"
#define LOCK_PATH "/data/nanofirewall/nanofirewall.lock"
#define DUMP_MAX_BYTES (4u*1024u*1024u)
#define SOPTCODE_MAX_BYTES 4096u

typedef struct {
    uint8_t *bytes;
    size_t allocation;
    nf_ipfw_dump_rule_view *views;
    nf_ipfw_dump dump;
} probe_dump;

static uint32_t managed_mask(void){
    return ((uint32_t)1u<<NF_IPFW_STAGING_SET)|
           ((uint32_t)1u<<NF_IPFW_ACTIVE_SET);
}
static int acquire_lock(int *out){
    int fd=open(LOCK_PATH,O_RDWR|O_CREAT|O_NOFOLLOW,0600);
    if(fd<0||!out)return -1;
    struct stat st;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)){close(fd);return -1;}
    struct flock l;memset(&l,0,sizeof(l));l.l_type=F_WRLCK;l.l_whence=SEEK_SET;
    if(fcntl(fd,F_SETLK,&l)!=0){close(fd);return -1;}
    *out=fd;return 0;
}
static void release_lock(int *fd){
    if(!fd||*fd<0)return;
    struct flock l;memset(&l,0,sizeof(l));l.l_type=F_UNLCK;l.l_whence=SEEK_SET;
    (void)fcntl(*fd,F_SETLK,&l);close(*fd);*fd=-1;
}
static int arm_file_valid_and_consume(void){
    int fd=open(ARM_PATH,O_RDONLY|O_NOFOLLOW);if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||
       (size_t)st.st_size!=strlen(ARM_TEXT)){close(fd);return -1;}
    char data[sizeof(ARM_TEXT)]={0};size_t need=strlen(ARM_TEXT),off=0;
    while(off<need){ssize_t n=read(fd,data+off,need-off);
        if(n<=0){close(fd);return -1;}off+=(size_t)n;}
    close(fd);
    int ok=memcmp(data,ARM_TEXT,need)==0;nf_secure_zero(data,sizeof(data));
    return ok&&unlink(ARM_PATH)==0?0:-1;
}
static int ctl3_get(int fd,void *buffer,size_t *length){
    if(fd<0||!buffer||!length||*length>UINT32_MAX)return -1;
    socklen_t n=(socklen_t)*length;
    int rc=getsockopt(fd,IPPROTO_IP,IP_FW3,buffer,&n);
    *length=(size_t)n;return rc;
}
static void free_dump(probe_dump *o){
    if(!o)return;
    if(o->bytes){nf_secure_zero(o->bytes,o->allocation);free(o->bytes);}
    free(o->views);memset(o,0,sizeof(*o));
}
static int read_dump(int fd,probe_dump *o){
    if(fd<0||!o)return -1;memset(o,0,sizeof(*o));
    size_t cap=4096u;
    for(unsigned attempt=0;attempt<8;++attempt){
        if(cap>DUMP_MAX_BYTES)return -1;
        uint8_t *buf=calloc(1,cap);if(!buf)return -1;
        ipfw_cfg_lheader *cfg=(ipfw_cfg_lheader*)buf;
        cfg->opheader.opcode=IP_FW_XGET;cfg->opheader.version=0;
        cfg->flags=IPFW_CFG_GET_STATIC;
        size_t actual=cap;errno=0;int rc=ctl3_get(fd,buf,&actual);
        int saved=errno;size_t required=cfg->size;
        if(rc==0){
            if(actual<sizeof(*cfg)||required<sizeof(*cfg)||
               required>actual||required>cap){nf_secure_zero(buf,cap);free(buf);return -1;}
            nf_ipfw_dump_rule_view *views=calloc(NF_IPFW_DUMP_RULE_MAX,sizeof(*views));
            if(!views){nf_secure_zero(buf,cap);free(buf);return -1;}
            nf_ipfw_dump parsed;
            if(nf_ipfw_dump_parse(buf,required,views,NF_IPFW_DUMP_RULE_MAX,&parsed)!=NF_IPFW_DUMP_OK){
                nf_secure_zero(buf,cap);free(buf);free(views);return -1;}
            o->bytes=buf;o->allocation=cap;o->views=views;o->dump=parsed;return 0;
        }
        if(saved!=ENOMEM||required<=cap||required>DUMP_MAX_BYTES){
            nf_secure_zero(buf,cap);free(buf);return -1;}
        nf_secure_zero(buf,cap);free(buf);cap=required;
    }
    return -1;
}
static int global_disabled(void){
    int enabled=-1;size_t n=sizeof(enabled);
    return sysctlbyname("net.inet.ip.fw.enable",&enabled,&n,NULL,0)==0&&n==sizeof(enabled)&&enabled==0;
}
static int required_handlers_present(int fd){
    uint8_t buffer[SOPTCODE_MAX_BYTES];memset(buffer,0,sizeof(buffer));
    ipfw_obj_lheader *h=(ipfw_obj_lheader*)buffer;
    h->opheader.opcode=IP_FW_DUMP_SOPTCODES;h->size=sizeof(buffer);
    size_t n=sizeof(buffer);
    if(ctl3_get(fd,buffer,&n)!=0||n<sizeof(*h)||h->size<sizeof(*h)||h->size>n||
       h->objsize!=sizeof(ipfw_sopt_info)||
       h->count>(h->size-sizeof(*h))/sizeof(ipfw_sopt_info))return 0;
    int xget=0,xadd=0,xdel=0,swap=0,enable=0;
    const ipfw_sopt_info *items=(const ipfw_sopt_info*)(h+1);
    for(uint32_t i=0;i<h->count;++i){if(items[i].version!=0)continue;switch(items[i].opcode){
        case IP_FW_XGET:xget=1;break;case IP_FW_XADD:xadd=1;break;
        case IP_FW_XDEL:xdel=1;break;case IP_FW_SET_SWAP:swap=1;break;
        case IP_FW_SET_ENABLE:enable=1;break;default:break;}}
    nf_secure_zero(buffer,sizeof(buffer));return xget&&xadd&&xdel&&swap&&enable;
}
static nf_ipfw_plan synthetic_plan(void){
    static nf_ipfw_plan_rule rules[2];memset(rules,0,sizeof(rules));
    for(size_t i=0;i<2;++i){
        nf_ipfw_plan_rule *r=&rules[i];
        r->rule_number=(uint16_t)(64970u+i*10u);
        nf_ipfw_plan_op *op;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_DIRECTION;
        op->value.direction=NF_DIR_OUT;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_FAMILY;
        op->value.family=i?NF_RULE_AF_IPV6:NF_RULE_AF_IPV4;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_PROTOCOL;
        op->value.protocol=NF_PROTO_TCP;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_SOURCE;
        op->value.cidr.family=i?NF_RULE_AF_IPV6:NF_RULE_AF_IPV4;
        op->value.cidr.prefix_length=i?128u:32u;op->value.cidr.any=0;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_SOURCE_PORT;
        op->value.ports=(nf_port_range){1,1,0};

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_DESTINATION;
        op->value.cidr.family=i?NF_RULE_AF_IPV6:NF_RULE_AF_IPV4;
        op->value.cidr.prefix_length=i?128u:32u;op->value.cidr.any=0;

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_DESTINATION_PORT;
        op->value.ports=(nf_port_range){1,1,0};

        op=&r->ops[r->op_count++];op->opcode=NF_IPFW_OP_ACTION;
        op->value.action=NF_ACTION_DENY;
    }
    return (nf_ipfw_plan){.rules=rules,.count=2,.capacity=2};
}
static int exec_req(int fd,uint8_t *b,size_t size){
    const ip_fw3_opheader *op=(const ip_fw3_opheader *)b;
    unsigned code=op->opcode;size_t n=size;errno=0;
    int rc=ctl3_get(fd,b,&n);
    printf("ipfw-control opcode=%u rc=%d errno=%d bytes=%zu\n",code,rc,errno,n);
    return rc;
}
static int set_state(int fd,uint32_t disable,uint32_t enable){
    uint8_t b[sizeof(ipfw_range_header)];size_t n=0;
    if(nf_ipfw_build_set_enable_request_ps5(disable,enable,b,sizeof(b),&n)!=NF_IPFW_REQUEST_OK)return -1;
    int rc=exec_req(fd,b,n);nf_secure_zero(b,sizeof(b));return rc;
}
static int swap_sets(int fd){
    uint8_t b[sizeof(ipfw_range_header)];size_t n=0;
    if(nf_ipfw_build_set_swap_request_ps5(NF_IPFW_STAGING_SET,NF_IPFW_ACTIVE_SET,b,sizeof(b),&n)!=NF_IPFW_REQUEST_OK)return -1;
    int rc=exec_req(fd,b,n);nf_secure_zero(b,sizeof(b));return rc;
}
static int add_plan(int fd,const nf_ipfw_plan *plan){
    size_t cap=sizeof(ip_fw3_opheader)+sizeof(ipfw_obj_ctlv)+plan->count*NF_IPFW_ENCODE_MAX_BYTES;
    uint8_t *b=calloc(1,cap);if(!b)return -1;size_t n=0;int rc=-1;
    if(nf_ipfw_build_add_plan_request_ps5(plan,NF_IPFW_STAGING_SET,b,cap,&n)==NF_IPFW_REQUEST_OK)rc=exec_req(fd,b,n);
    nf_secure_zero(b,cap);free(b);return rc;
}
static int delete_owned_set(int fd,uint8_t set){
    uint8_t b[sizeof(ipfw_range_header)];size_t n=0;
    if(nf_ipfw_build_delete_set_request_ps5(set,b,sizeof(b),&n)!=NF_IPFW_REQUEST_OK)return -1;
    int rc=exec_req(fd,b,n);nf_secure_zero(b,sizeof(b));return rc;
}
static int verify_plan_in_set(int fd,uint8_t set,const nf_ipfw_plan *plan){
    probe_dump o;if(read_dump(fd,&o)!=0)return 0;
    uint8_t other=set==NF_IPFW_STAGING_SET?NF_IPFW_ACTIVE_SET:NF_IPFW_STAGING_SET;
    int ok=nf_ipfw_dump_count_set(&o.dump,other)==0&&
           nf_ipfw_verify_plan_dump_ps5(&o.dump,set,plan)==NF_IPFW_VERIFY_OK;
    free_dump(&o);return ok;
}
static int verify_empty_and_mask(int fd,uint32_t expected){
    probe_dump o;if(read_dump(fd,&o)!=0)return 0;
    int ok=nf_ipfw_dump_count_set(&o.dump,NF_IPFW_STAGING_SET)==0&&
           nf_ipfw_dump_count_set(&o.dump,NF_IPFW_ACTIVE_SET)==0&&
           (o.dump.enabled_set_mask&managed_mask())==expected;
    free_dump(&o);return ok;
}
static int restore_original_mask(int fd,uint32_t original){
    uint32_t m=managed_mask(),enable=original&m,disable=(~original)&m;
    if(set_state(fd,disable,enable)!=0)return -1;
    return verify_empty_and_mask(fd,enable)?0:-1;
}
static int best_effort_cleanup(int fd,uint32_t original,const nf_ipfw_plan *plan){
    (void)plan;
    (void)delete_owned_set(fd,NF_IPFW_STAGING_SET);
    (void)delete_owned_set(fd,NF_IPFW_ACTIVE_SET);
    return restore_original_mask(fd,original);
}
int main(void){
    puts("nanoFirewall-Encore IPFW CONTROL PROBE — MANUAL ONLY");
    puts("External WAN deny is mandatory; never autoload this ELF.");
    nf_firmware_version fw;
    if(nf_firmware_decode(kernel_get_fw_version(),&fw)!=0)return 2;
    const nf_ipfw_control_probe_profile *profile=nf_ipfw_control_probe_profile_current();
    if(!nf_ipfw_control_probe_profile_ready(profile,fw.major,fw.minor)){
        puts("probe=LOCKED reason=read-only-ipfw-evidence-not-reviewed");return 3;}
    int lock_fd=-1;if(acquire_lock(&lock_fd)!=0){
        puts("probe=LOCKED reason=runtime-lock-busy-or-unavailable");return 4;}
    if(nf_log_open("/data/nanofirewall/ipfw-control-probe.log","/data/nanofirewall/ipfw-control-probe.prev.log")!=0){
        release_lock(&lock_fd);return 22;
    }
    if(atexit(nf_log_close)!=0){nf_log_close();release_lock(&lock_fd);return 23;}
    puts("nanoFirewall-Encore manual disabled-set control probe; no global activation");
    int fd=socket(AF_INET,SOCK_RAW,IPPROTO_RAW);
    if(fd<0){release_lock(&lock_fd);return 5;}
    if(!required_handlers_present(fd)){puts("probe=LOCKED reason=required-ipfw3-handlers-not-present");
        close(fd);release_lock(&lock_fd);return 6;}
    if(!global_disabled()){puts("probe=LOCKED reason=global-ipfw-not-disabled-or-unreadable");close(fd);release_lock(&lock_fd);return 19;}
    probe_dump before;if(read_dump(fd,&before)!=0){close(fd);release_lock(&lock_fd);return 7;}
    if(nf_ipfw_dump_count_set(&before.dump,NF_IPFW_STAGING_SET)!=0||
       nf_ipfw_dump_count_set(&before.dump,NF_IPFW_ACTIVE_SET)!=0){
        puts("probe=LOCKED reason=reserved-sets-not-empty");free_dump(&before);
        close(fd);release_lock(&lock_fd);return 8;}
    /* This first manual probe accepts only the observed baseline: one
     * reserved default rule, with no other policy to interfere with. */
    if(before.dump.rule_count!=1||before.dump.rules[0].set!=RESVD_SET||
       before.dump.rules[0].rule_number!=IPFW_DEFAULT_RULE){
        puts("probe=LOCKED reason=unexpected-baseline-rules");free_dump(&before);
        close(fd);release_lock(&lock_fd);return 20;
    }
    uint32_t original=before.dump.enabled_set_mask;free_dump(&before);
    nf_ipfw_plan plan=synthetic_plan();
    if(arm_file_valid_and_consume()!=0){puts("probe=LOCKED reason=arming-file-missing-invalid-or-not-consumable");
        close(fd);release_lock(&lock_fd);return 9;}
    puts("probe=ARMED token=consumed reserved_sets=29,30");
    uint32_t managed=managed_mask();int failure=0;
    if(set_state(fd,managed,0)!=0||!verify_empty_and_mask(fd,0)){failure=10;goto cleanup;}
    puts("set_enable phase=disable-empty-sets result=PASS");
    if(add_plan(fd,&plan)!=0||!verify_plan_in_set(fd,NF_IPFW_STAGING_SET,&plan)){failure=11;goto cleanup;}
    puts("xadd_batch rules=2 disabled_set=29 dump_verify=PASS");
    if(swap_sets(fd)!=0||!verify_plan_in_set(fd,NF_IPFW_ACTIVE_SET,&plan)){failure=12;goto cleanup;}
    puts("set_swap phase=forward result=PASS");
    if(swap_sets(fd)!=0||!verify_plan_in_set(fd,NF_IPFW_STAGING_SET,&plan)){failure=13;goto cleanup;}
    puts("set_swap phase=reverse result=PASS");
    if(delete_owned_set(fd,NF_IPFW_STAGING_SET)!=0){failure=14;goto cleanup;}
    if(!verify_empty_and_mask(fd,0)){failure=15;goto cleanup;}
    puts("xdel_set rules=2 result=PASS");
    if(set_state(fd,0,managed)!=0||!verify_empty_and_mask(fd,managed)){failure=16;goto cleanup;}
    puts("set_enable phase=enable-empty-sets result=PASS");
    if(set_state(fd,managed,0)!=0||!verify_empty_and_mask(fd,0)){failure=17;goto cleanup;}
    puts("set_enable phase=redisable-empty-sets result=PASS");
cleanup:
    if(best_effort_cleanup(fd,original,&plan)!=0){
        puts("cleanup=NOT_PROVEN emergency=restore-ipfw-or-reboot-under-external-containment");
        if(!failure)failure=18;
    }else puts("cleanup=PROVEN reserved_sets_empty=1 enable_mask_restored=1");
    close(fd);release_lock(&lock_fd);
    if(!global_disabled()){puts("global-enable=unexpected-state");return 21;}
    puts("global-enable=0 unchanged");
    if(failure)return failure;
    puts("qualification control_plane=XADD,XDEL,SET_SWAP,SET_ENABLE,DUMP_VERIFY PASS");
    puts("packet_effects=NOT_TESTED external_capture_required=1");
    return 0;
}
