#include "ipfw_backend_ps5.h"

#include "ipfw_dump.h"
#include "ipfw_request_ps5.h"
#include "ipfw_verify_ps5.h"
#include "ipfw_table_wire_ps5.h"
#include "runtime_log.h"

#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netinet/ip_fw.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NF_IPFW_DUMP_MAX_BYTES NF_IPFW_REQUEST_MAX_BYTES

typedef struct {
    uint8_t *bytes;
    size_t length;
    nf_ipfw_dump_rule_view *views;
    nf_ipfw_dump dump;
} dump_owner;

static void dump_owner_free(dump_owner *owner) {
    if (!owner)
        return;
    if (owner->bytes) {
        memset(owner->bytes, 0, owner->length);
        free(owner->bytes);
    }
    free(owner->views);
    memset(owner, 0, sizeof(*owner));
}

static int ctl3_get(int fd, void *buffer, size_t *length) {
    if (fd < 0 || !buffer || !length || *length > UINT32_MAX)
        return -1;
    socklen_t size = (socklen_t)*length;
    int rc = getsockopt(fd, IPPROTO_IP, IP_FW3, buffer, &size);
    *length = size;
    return rc;
}

static int get_dump(nf_ipfw_backend_ps5 *backend,
                           dump_owner *owner,int counters) {
    if (!backend || backend->fd < 0 || !owner)
        return -1;
    memset(owner, 0, sizeof(*owner));

    size_t capacity = 4096u;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        if (capacity > NF_IPFW_DUMP_MAX_BYTES)
            return -1;

        uint8_t *buffer = calloc(1, capacity);
        if (!buffer)
            return -1;

        ipfw_cfg_lheader *cfg = (ipfw_cfg_lheader *)buffer;
        cfg->opheader.opcode = IP_FW_XGET;
        cfg->opheader.version = 0;
        cfg->flags = IPFW_CFG_GET_STATIC|(counters?IPFW_CFG_GET_COUNTERS:0u);
        cfg->start_rule = 0;
        cfg->end_rule = 0;

        size_t actual = capacity;
        errno = 0;
        int rc = ctl3_get(backend->fd, buffer, &actual);
        int saved_errno = errno;
        size_t required = cfg->size;

        if (rc == 0) {
            if (actual > capacity || actual < sizeof(*cfg) || required < sizeof(*cfg) ||
                required > actual || required > capacity) {
                memset(buffer, 0, capacity);
                free(buffer);
                return -1;
            }

            nf_ipfw_dump_rule_view *views =
                calloc(NF_IPFW_DUMP_RULE_MAX, sizeof(*views));
            if (!views) {
                memset(buffer, 0, capacity);
                free(buffer);
                return -1;
            }

            nf_ipfw_dump parsed;
            nf_ipfw_dump_result pr = counters?nf_ipfw_dump_parse_counters(buffer,required,views,NF_IPFW_DUMP_RULE_MAX,&parsed):nf_ipfw_dump_parse(buffer,required,views,NF_IPFW_DUMP_RULE_MAX,&parsed);
            if (pr != NF_IPFW_DUMP_OK) {
                memset(buffer, 0, capacity);
                free(buffer);
                free(views);
                return -1;
            }

            owner->bytes = buffer;
            owner->length = capacity;
            owner->views = views;
            owner->dump = parsed;
            return 0;
        }

        if (saved_errno != ENOMEM || required <= capacity ||
            required > NF_IPFW_DUMP_MAX_BYTES) {
            memset(buffer, 0, capacity);
            free(buffer);
            return -1;
        }

        memset(buffer, 0, capacity);
        free(buffer);
        capacity = required;
    }

    return -1;
}

static const char *const enable_names[]={
    "net.inet.ip.fw.enable",
    "net.inet6.ip6.fw.enable",
    "net.link.ether.ipfw"
};
static int read_enable(unsigned i,int *value){
    size_t n=sizeof(*value);errno=0;
    int rc=sysctlbyname(enable_names[i],value,&n,NULL,0);
    if(rc!=0)return -1;
    if(n!=sizeof(*value)||(*value!=0&&*value!=1)){errno=EPROTO;return -1;}
    return 0;
}
static int write_enable(unsigned i,int value){
    int rc=sysctlbyname(enable_names[i],NULL,NULL,&value,sizeof(value)),e=errno,actual=-1;
    int rd=read_enable(i,&actual);
    nf_log_printf("[nanofirewall] ipfw-global name=%s requested=%d rc=%d errno=%d actual=%d\n",enable_names[i],value,rc,e,actual);
    return rc==0&&rd==0&&actual==value?0:-1;
}
static int hook_required(const nf_ipfw_backend_ps5 *b,unsigned i){
    return i<2u||(i==2u&&b->link_hook_requested);
}
static int global_enabled(const nf_ipfw_backend_ps5 *b){
    for(unsigned i=0;i<3;++i)if(hook_required(b,i)&&b->enable_present[i]){
        int v=-1;if(read_enable(i,&v)!=0||v!=1)return 0;
    }
    return b->enable_present[0];
}
int nf_ipfw_backend_ps5_deactivate(nf_ipfw_backend_ps5 *b){
    int rc=0;
    for(unsigned i=0;i<3;++i)if(b->enable_touched[i]){
        int v=-1;
        if(read_enable(i,&v)!=0||v!=b->original_enable[i]){
            if(write_enable(i,b->original_enable[i])!=0){rc=-1;continue;}
        }
        b->enable_touched[i]=0;
    }
    if(rc==0)b->live=0;
    return rc;
}
int nf_ipfw_backend_ps5_activate(nf_ipfw_backend_ps5 *b){
    if(!b||b->live)return -1;
    for(unsigned i=0;i<3;++i)if(hook_required(b,i)&&b->enable_present[i]){
        int v=-1;
        if(read_enable(i,&v)!=0||v!=b->original_enable[i])goto fail;
        if(v==0){b->enable_touched[i]=1;if(write_enable(i,1)!=0)goto fail;}
    }
    b->live=1;
    if(global_enabled(b)){
        nf_log_printf("[nanofirewall] HOOK_CONTROL_READBACK ipv4=ENABLED ipv6=%s link=%s packet-interception=NOT_VERIFIED\n",
                      b->enable_present[1]?"ENABLED":"UNKNOWN_NO_SEPARATE_CONTROL",
                      !b->link_hook_requested?"NOT_REQUESTED":
                      b->enable_present[2]?"ENABLED":"ABSENT");
        return 0;
    }
fail:
    (void)nf_ipfw_backend_ps5_deactivate(b);return -1;
}
static int tx_snapshot(void *opaque, nf_ipfw_tx_snapshot *snapshot) {
    nf_ipfw_backend_ps5 *backend = opaque;
    /* Keep read-only snapshots available for restoration even if the
     * global enable changes unexpectedly. Active verification checks it. */
    if (!backend || !snapshot)
        return -1;

    dump_owner owner;
    if (get_dump(backend, &owner,0) != 0)
        return -1;

    snapshot->enabled_mask = owner.dump.enabled_set_mask;
    snapshot->active_rule_count =
        nf_ipfw_dump_count_set(&owner.dump, NF_IPFW_ACTIVE_SET);
    snapshot->staging_rule_count =
        nf_ipfw_dump_count_set(&owner.dump, NF_IPFW_STAGING_SET);

    dump_owner_free(&owner);
    return 0;
}

static int execute_range_request(nf_ipfw_backend_ps5 *backend,
                                 uint8_t *request,
                                 size_t request_size) {
    if (!backend || backend->live || backend->fd < 0 || !request || !request_size)
        return -1;
    size_t length = request_size;
    unsigned opcode=((ip_fw3_opheader *)request)->opcode;
    nf_log_printf("[nanofirewall] ipfw-control begin opcode=%u\n",opcode);
    errno=0;int rc=ctl3_get(backend->fd,request,&length);
    nf_log_printf("[nanofirewall] ipfw-control opcode=%u rc=%d errno=%d\n",opcode,rc,errno);
    return rc;
}

static int tx_set_state(void *opaque,
                        uint32_t disable_mask,
                        uint32_t enable_mask) {
    nf_ipfw_backend_ps5 *backend = opaque;
    const uint32_t managed=((uint32_t)1u<<NF_IPFW_STAGING_SET)|
                           ((uint32_t)1u<<NF_IPFW_ACTIVE_SET);
    if(!backend||((disable_mask|enable_mask)&~managed)||
       (disable_mask&enable_mask))
        return -1;
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size = 0;
    if (nf_ipfw_build_set_enable_request_ps5(
            disable_mask, enable_mask,
            request, sizeof(request), &request_size) !=
        NF_IPFW_REQUEST_OK)
        return -1;
    int rc = execute_range_request(backend, request, request_size);
    memset(request, 0, sizeof(request));
    if(rc!=0)return rc;
    nf_ipfw_tx_snapshot snapshot;
    if(tx_snapshot(backend,&snapshot)!=0||(snapshot.enabled_mask&disable_mask)!=0||
       (snapshot.enabled_mask&enable_mask)!=enable_mask){
        nf_log_puts("[nanofirewall] set-enable-readback=FAILED");return -1;
    }
    return 0;
}

/* Prefer the explicit global-table namespace signal when the kernel exposes
 * it. Some console kernels keep IPFW table support but omit this sysctl from
 * the user-visible tree. In that case do not guess a value or mutate it:
 * permit only the normal disabled-staging transaction and require native
 * create/XADD/XLIST/named-lookup readback to prove compatibility before swap. */
static int table_namespace_ok(nf_ipfw_backend_ps5 *b){
    if(!b)return 0;
    if(b->table_namespace_checked)return b->table_namespace_allowed;
    b->table_namespace_checked=1;
    unsigned int value=~0u;size_t n=sizeof(value);
    errno=0;int rc=sysctlbyname("net.inet.ip.fw.tables_sets",&value,&n,NULL,0);
    int e=errno;
    if(rc==0&&n==sizeof(value)&&value==0){
        b->table_namespace_allowed=1;b->table_namespace_observed=1;
        nf_log_puts("[nanofirewall] table-namespace=global tables_sets=0");
        return 1;
    }
    if(rc!=0&&e==ENOENT){
        b->table_namespace_allowed=1;b->table_namespace_observed=2;
        nf_log_puts("[nanofirewall] table-namespace=sysctl-absent; using disabled-staging native readback qualification");
        return 1;
    }
    nf_log_printf("[nanofirewall] table-namespace=REFUSED rc=%d errno=%d bytes=%zu value=%u\n",rc,e,n,value);
    return 0;
}
static int table_set(nf_ipfw_backend_ps5 *b,void *buf,size_t n){
    if(!b||b->live||b->fd<0||!table_namespace_ok(b)||n>UINT32_MAX)return -1;
    unsigned op=((ip_fw3_opheader *)buf)->opcode;
    nf_log_printf("[nanofirewall] table-set begin opcode=%u bytes=%zu\n",op,n);
    errno=0;int rc=setsockopt(b->fd,IPPROTO_IP,IP_FW3,buf,(socklen_t)n);
    nf_log_printf("[nanofirewall] table-set end opcode=%u rc=%d errno=%d\n",op,rc,errno);
    return rc;
}
static int table_readback(nf_ipfw_backend_ps5 *b){
    if(!b->table_owned||!table_namespace_ok(b))return -1;
    size_t cap=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)+b->table.count*sizeof(ipfw_obj_tentry);
    uint8_t *buf=calloc(1,cap);
    if(!buf)return -1;
    size_t n=0;int rc=-1;
    if(!nf_ipfw_table_list_wire(0,buf,cap,&n)){
        nf_log_printf("[nanofirewall] table-list begin entries=%zu bytes=%zu\n",b->table.count,n);
        int got=ctl3_get(b->fd,buf,&n);
        nf_log_printf("[nanofirewall] table-list end rc=%d bytes=%zu\n",got,n);
        uint32_t idx=0;
        if(got==0&&nf_ipfw_table_list_reply_ok(0,b->table.entries,b->table.count,buf,n,&idx)&&idx<=UINT16_MAX&&
           (!b->table_verified||idx==b->table_index)){
            b->table_index=idx;b->table_verified=1;rc=0;
        }
    }
    free(buf);return rc;
}

/* XFIND exercises the actual addr:radix lookup callback, whereas XLIST only
 * proves that stored keys can be exported. The explicit target is queried only
 * if that /32 already exists in the prepared table; it never adds policy. */
static int table_find_one(nf_ipfw_backend_ps5 *b,const nf_cidr *entry,const char *label) {
    _Alignas(8) uint8_t buf[sizeof(ipfw_obj_header)+sizeof(ipfw_obj_tentry)];
    size_t n=0;
    if(!b||!entry||nf_ipfw_table_find_wire(0,entry,buf,sizeof(buf),&n))return -1;
    nf_log_printf("[nanofirewall] table-xfind begin sample=%s family=%u prefix=%u\n",
                  label,(unsigned)entry->family,(unsigned)entry->prefix_length);
    errno=0;int rc=ctl3_get(b->fd,buf,&n);int e=errno;
    int ok=rc==0&&nf_ipfw_table_find_reply_ok(0,entry,buf,n);
    int unsupported=rc!=0&&(e==ENOTSUP||e==EOPNOTSUPP);
    int absent=rc!=0&&e==ENOENT;
    nf_log_printf("[nanofirewall] table-xfind end sample=%s rc=%d errno=%d bytes=%zu verify=%s\n",
                  label,rc,e,n,ok?"OK":absent?"MISS":unsupported?"UNSUPPORTED":"FAILED");
    memset(buf,0,sizeof(buf));
    return ok?0:unsupported?1:absent?2:-1;
}
static int table_lookup_selftest(nf_ipfw_backend_ps5 *b) {
    if(!b||!b->table_owned||!b->table.count)return -1;
    const nf_cidr *v4=NULL,*v6=NULL,*target=NULL;
    static const uint8_t target4[4]={54,215,187,13};
    for(size_t i=0;i<b->table.count;++i){
        const nf_cidr *e=&b->table.entries[i];
        if(!v4&&e->family==NF_RULE_AF_IPV4)v4=e;
        if(!v6&&e->family==NF_RULE_AF_IPV6)v6=e;
        if(e->family==NF_RULE_AF_IPV4&&e->prefix_length==32&&!memcmp(e->address,target4,4))target=e;
    }
    unsigned tested=0;
    const nf_cidr *samples[3]={v4,v6,target&&target!=v4?target:NULL};
    const char *labels[3]={"ipv4","ipv6","target-54.215.187.13"};
    for(unsigned i=0;i<3u;++i){
        if(!samples[i])continue;
        int rc=table_find_one(b,samples[i],labels[i]);
        if(rc<0||rc==2)return -1;
        if(rc==1){
            nf_log_puts("[nanofirewall] table-xfind-selftest=UNSUPPORTED; XLIST proves stored entries only; lookup effect unverified");
            return 0;
        }
        ++tested;
    }
    nf_log_printf("[nanofirewall] table-xfind-selftest=OK samples=%u target-present=%u\n",
                  tested,target?1u:0u);
    return tested?0:-1;
}
static int table_load(nf_ipfw_backend_ps5 *b){
    if(!b){nf_log_puts("[nanofirewall] table-load=FAILED reason=null-backend");return -1;}
    if(b->live||b->table_owned||!b->table.count){
        nf_log_printf("[nanofirewall] table-load=FAILED reason=precondition live=%u owned=%u entries=%zu\n",
                      b->live,b->table_owned,b->table.count);
        return -1;
    }
    if(!table_namespace_ok(b)){
        nf_log_puts("[nanofirewall] table-load=FAILED reason=namespace");
        return -1;
    }
    /* Reject unsupported hook state before the first table mutation. */
    for(unsigned j=0;j<2;++j)if(b->enable_present[j]){
        int value=-1;
        if(read_enable(j,&value)||value!=0){
            nf_log_printf("[nanofirewall] table-load=FAILED reason=hook-enabled index=%u value=%d errno=%d\n",j,value,errno);
            return -1;
        }
    }
    _Alignas(8) uint8_t control[sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)];
    size_t n=0;
    if(nf_ipfw_table_create_wire(0,control,sizeof(control),&n)){
        nf_log_puts("[nanofirewall] table-load=FAILED reason=create-encode");
        return -1;
    }
    if(table_set(b,control,n)){
        nf_log_puts("[nanofirewall] table-load=FAILED reason=create-native");
        return -1;
    }
    b->table_owned=1;b->table_rule_set=NF_IPFW_STAGING_SET;
    size_t cap=sizeof(ipfw_obj_header)+sizeof(ipfw_obj_ctlv)+NF_IPFW_TABLE_BATCH_MAX*sizeof(ipfw_obj_tentry);
    uint8_t *buf=calloc(1,cap);
    if(!buf){nf_log_puts("[nanofirewall] table-load=FAILED reason=alloc");return -1;}
    int rc=0;
    for(size_t i=0;i<b->table.count;i+=NF_IPFW_TABLE_BATCH_MAX){
        size_t count=b->table.count-i;if(count>NF_IPFW_TABLE_BATCH_MAX)count=NF_IPFW_TABLE_BATCH_MAX;
        if(nf_ipfw_table_add_wire(0,b->table.entries+i,count,buf,cap,&n)){
            nf_log_printf("[nanofirewall] table-load=FAILED reason=xadd-encode index=%zu count=%zu\n",i,count);
            rc=-1;break;
        }
        nf_log_printf("[nanofirewall] table-xadd begin index=%zu count=%zu bytes=%zu\n",i,count,n);
        if(!table_namespace_ok(b)){rc=-1;break;}
        errno=0;int got=ctl3_get(b->fd,buf,&n);
        int e=errno;
        nf_log_printf("[nanofirewall] table-xadd end index=%zu rc=%d errno=%d bytes=%zu\n",i,got,e,n);
        if(got){
            nf_log_printf("[nanofirewall] table-load=FAILED reason=xadd-native index=%zu errno=%d\n",i,e);
            rc=-1;break;
        }
        if(!nf_ipfw_table_add_reply_ok(0,b->table.entries+i,count,buf,n)){
            nf_log_printf("[nanofirewall] table-load=FAILED reason=xadd-readback index=%zu bytes=%zu\n",i,n);
            rc=-1;break;
        }
    }
    free(buf);
    if(rc)return -1;
    if(table_readback(b)){
        nf_log_puts("[nanofirewall] table-load=FAILED reason=full-readback");
        return -1;
    }
    if(table_lookup_selftest(b)){
        nf_log_puts("[nanofirewall] table-load=FAILED reason=native-xfind");
        return -1;
    }
    nf_log_printf("[nanofirewall] table-load=OK entries=%zu kernel-index=%u namespace=%s\n",
                  b->table.count,b->table_index,
                  b->table_namespace_observed==1?"global-explicit":"global-transactional");
    return 0;
}
static int table_destroy(nf_ipfw_backend_ps5 *b){
    if(!b->table_owned)return 0;
    _Alignas(8) uint8_t buf[sizeof(ipfw_obj_header)];size_t n=0;
    if(nf_ipfw_table_destroy_wire(0,buf,sizeof(buf),&n)||table_set(b,buf,n))return -1;
    b->table_owned=0;b->table_verified=0;b->table_rule_set=0;
    return 0;
}
/* Insert a bounded log action into the already encoded single-rule XADD.
 * The terminal action and match instructions are otherwise unchanged. */
static int add_log_action(uint8_t *request,size_t cap,size_t *n,uint32_t quota){
    if(!quota)return 0;
    size_t prefix=sizeof(ip_fw3_opheader)+sizeof(ipfw_obj_ctlv);
    if(*n<prefix+offsetof(struct ip_fw_rule,cmd)+4u)return -1;
    ipfw_obj_ctlv *ctl=(void *)(request+sizeof(ip_fw3_opheader));
    struct ip_fw_rule *r=(void *)(request+prefix);
    if(ctl->count!=1||r->act_ofs+1u!=r->cmd_len)return -1;
    size_t raw=offsetof(struct ip_fw_rule,cmd)+(size_t)r->cmd_len*4u;
    if(prefix+((raw+7u)&~(size_t)7u)!=*n)return -1;
    size_t next=prefix+((raw+sizeof(ipfw_insn_log)+7u)&~(size_t)7u);
    if(next>cap)return -1;
    ipfw_insn terminal=r->cmd[r->act_ofs];
    if(terminal.opcode!=O_DENY&&terminal.opcode!=O_ACCEPT)return -1;
    ipfw_insn_log log={0};log.o.opcode=O_LOG;log.o.len=F_INSN_SIZE(ipfw_insn_log);
    log.max_log=quota;log.log_left=quota;
    memcpy(r->cmd+r->act_ofs,&log,sizeof(log));
    r->cmd[r->act_ofs+F_INSN_SIZE(ipfw_insn_log)]=terminal;
    r->cmd_len+=F_INSN_SIZE(ipfw_insn_log);
    memset(request+prefix+raw+sizeof(log),0,next-prefix-raw-sizeof(log));
    ctl->head.length=(uint32_t)(next-sizeof(ip_fw3_opheader));*n=next;return 0;
}
static int cidr_contains_exact(const nf_cidr *network,const nf_cidr *host){
    if(!network||!host||network->family!=host->family||network->any||host->any)return 0;
    unsigned bits=host->family==NF_RULE_AF_IPV4?32u:host->family==NF_RULE_AF_IPV6?128u:0u;
    if(!bits||host->prefix_length!=bits||network->prefix_length>bits)return 0;
    size_t full=network->prefix_length/8u;unsigned rem=network->prefix_length%8u;
    if(full&&memcmp(network->address,host->address,full))return 0;
    return !rem||!((network->address[full]^host->address[full])&(0xffu<<(8u-rem)));
}
static int prepare_qualification_shadows(nf_ipfw_backend_ps5 *backend){
    if(!backend||!backend->qualification_shadows_requested||!backend->qualification_shadow_count)return 0;
    if(backend->qualification.evidence_id!=0||!backend->table.count||
       backend->table.action!=NF_ACTION_DENY||
       backend->qualification_shadow_count>NF_IPFW_QUAL_SHADOW_MAX||
       backend->qualification_shadow_count>=backend->table.lookup_number)return -1;
    nf_ipfw_plan *fixed=&backend->table.fixed;
    uint16_t first=(uint16_t)(backend->table.lookup_number-backend->qualification_shadow_count);
    for(size_t t=0;t<backend->qualification_shadow_count;++t){
        const nf_cidr *target=&backend->qualification_shadow_targets[t];
        unsigned bits=target->family==NF_RULE_AF_IPV4?32u:target->family==NF_RULE_AF_IPV6?128u:0u;
        if(!bits||target->prefix_length!=bits||target->any)return -1;
        int covered=0;
        for(size_t i=0;i<backend->table.count&&!covered;++i)
            covered=cidr_contains_exact(&backend->table.entries[i],target);
        if(!covered)return -1;
        uint16_t number=(uint16_t)(first+t);
        size_t pos=0;
        while(pos<fixed->count&&fixed->rules[pos].rule_number<number)++pos;
        if(pos<fixed->count&&fixed->rules[pos].rule_number==number)return -1;
        nf_ipfw_plan_rule *next=realloc(fixed->rules,(fixed->count+1u)*sizeof(*next));
        if(!next)return -1;
        fixed->rules=next;fixed->capacity=fixed->count+1u;
        memmove(next+pos+1u,next+pos,(fixed->count-pos)*sizeof(*next));
        nf_ipfw_plan_rule *r=&next[pos];memset(r,0,sizeof(*r));r->rule_number=number;
        r->ops[r->op_count++]=(nf_ipfw_plan_op){.opcode=NF_IPFW_OP_FAMILY,.value.family=target->family};
        r->ops[r->op_count++]=(nf_ipfw_plan_op){.opcode=NF_IPFW_OP_DESTINATION,.value.cidr=*target};
        r->ops[r->op_count++]=(nf_ipfw_plan_op){.opcode=NF_IPFW_OP_ACTION,.value.action=NF_ACTION_DENY};
        fixed->count++;
        backend->qualification_shadow_rules[t]=number;
        char text[INET6_ADDRSTRLEN]={0};
        int af=target->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
        if(!inet_ntop(af,target->address,text,sizeof(text)))strcpy(text,"?");
        nf_log_printf("[nanofirewall] qualification-shadow rule=%u target=%s/%u action=DENY source=already-covered-table-entry\n",
                      (unsigned)number,text,(unsigned)target->prefix_length);
    }
    backend->qualification_shadows_installed=1;
    nf_log_printf("[nanofirewall] qualification-shadows installed=%zu first-rule=%u last-rule=%u\n",
                  backend->qualification_shadow_count,(unsigned)first,
                  (unsigned)(backend->table.lookup_number-1u));
    return 0;
}
static int tx_add_plan(void *opaque,
                       uint8_t set,
                       const nf_ipfw_plan *plan) {
    nf_ipfw_backend_ps5 *backend = opaque;
    if (!backend || !plan || plan->count == 0)
        return -1;
    /* Native writes are permitted only before hook activation. */
    if(backend->live||set!=NF_IPFW_STAGING_SET)return -1;
    /* The generated suffix must be represented by a table; no per-IP fallback. */
    nf_action action=plan->table_count?plan->table_action:NF_ACTION_DENY;
    if(!plan->table_count)for(size_t i=0;i<plan->count;++i)
        if(plan->rules[i].rule_number>=NF_IPFW_DYNAMIC_BASE&&plan->rules[i].rule_number<=NF_IPFW_DYNAMIC_END){
            const nf_ipfw_plan_rule *r=&plan->rules[i];
            if(!r->op_count||r->op_count>NF_IPFW_OPS_PER_RULE_MAX)return -1;
            action=r->ops[r->op_count-1].value.action;break;
        }
    if(nf_ipfw_table_plan_build(plan,action,&backend->table))return -1;
    if(backend->table.count){
        if(table_load(backend))return -1;
        if(prepare_qualification_shadows(backend))return -1;
    }
    plan=&backend->table.fixed;
    if(backend->trace_enabled){
        size_t count=plan->count+(backend->table.count?2u:0u);
        backend->log_quota=count&&count<=1024u?(uint32_t)(1024u/count):0u;
        if(backend->log_quota>128u)backend->log_quota=128u;
        nf_log_printf("[nanofirewall] native-log quota-per-rule=%u total-ceiling=%zu\n",backend->log_quota,count*backend->log_quota);
    }
    nf_log_printf("[nanofirewall] xadd begin set=%u fixed-rules=%zu table-entries=%zu\n",set,plan->count,backend->table.count);

    /* FreeBSD 11.4 XADD accepts one rule per request. The entire set
     * remains disabled until full verification and atomic swap. */
    uint8_t request[sizeof(ip_fw3_opheader)+sizeof(ipfw_obj_ctlv)+NF_IPFW_ENCODE_MAX_BYTES];
    for(size_t i=0;i<plan->count;++i){
        nf_ipfw_plan one={.rules=plan->rules+i,.count=1,.capacity=1};size_t n=0;
        nf_ipfw_request_result built=nf_ipfw_build_add_plan_request_ps5(&one,set,request,sizeof(request),&n);
        if(built!=NF_IPFW_REQUEST_OK){
            nf_log_printf("[nanofirewall] xadd-encode rule=%u result=%s\n",plan->rules[i].rule_number,nf_ipfw_request_result_name(built));return -1;
        }
        if(add_log_action(request,sizeof(request),&n,backend->log_quota))return -1;
        if(i%64u==0)nf_log_printf("[nanofirewall] xadd progress set=%u index=%zu number=%u\n",set,i,plan->rules[i].rule_number);
        errno=0;int rc=ctl3_get(backend->fd,request,&n);
        if(rc!=0){nf_log_printf("[nanofirewall] xadd rule=%u index=%zu rc=%d errno=%d\n",plan->rules[i].rule_number,i,rc,errno);return -1;}
    }
    if(backend->table.count){
        _Alignas(8) uint8_t lookup[512];size_t n=0;
        for(unsigned i=0;i<2;++i){
            nf_direction direction=i?NF_DIR_IN:NF_DIR_OUT;
            uint16_t number=(uint16_t)(backend->table.lookup_number+i);
            if(nf_ipfw_table_lookup_direction_wire_log(set,number,backend->table.action,direction,backend->log_quota,lookup,sizeof(lookup),&n))return -1;
            errno=0;
            int rc=ctl3_get(backend->fd,lookup,&n);
            nf_log_printf("[nanofirewall] table-lookup-rule=%u direction=%s action=%s protocol=ANY ports=ANY rc=%d errno=%d\n",
                          number,i?"IN/source":"OUT/destination",
                          backend->table.action==NF_ACTION_DENY?"DENY":"ALLOW",rc,errno);
            if(rc)return -1;
        }
    }
    nf_log_printf("[nanofirewall] xadd set=%u fixed-rules=%zu table-entries=%zu result=OK\n",set,plan->count,backend->table.count);
    return 0;
}

static int tx_swap_sets(void *opaque,
                        uint8_t first_set,
                        uint8_t second_set) {
    nf_ipfw_backend_ps5 *backend = opaque;
    if(!backend||
       first_set!=NF_IPFW_STAGING_SET||
       second_set!=NF_IPFW_ACTIVE_SET)
        return -1;
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size = 0;
    if (nf_ipfw_build_set_swap_request_ps5(
            first_set, second_set,
            request, sizeof(request), &request_size) !=
        NF_IPFW_REQUEST_OK)
        return -1;
    int rc = execute_range_request(backend, request, request_size);
    memset(request, 0, sizeof(request));
    if(rc==0&&backend->table_owned){
        if(backend->table_rule_set==first_set)backend->table_rule_set=second_set;
        else if(backend->table_rule_set==second_set)backend->table_rule_set=first_set;
    }
    return rc;
}

static int tx_delete_set(void *opaque, uint8_t set) {
    nf_ipfw_backend_ps5 *backend = opaque;
    if(!backend||(set!=NF_IPFW_ACTIVE_SET&&set!=NF_IPFW_STAGING_SET))
        return -1;
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size = 0;
    if (nf_ipfw_build_delete_set_request_ps5(
            set, request, sizeof(request), &request_size) !=
        NF_IPFW_REQUEST_OK)
        return -1;
    int rc = execute_range_request(backend, request, request_size);
    memset(request, 0, sizeof(request));
    if(rc==0&&backend->table_owned&&backend->table_rule_set==set){
        nf_ipfw_tx_snapshot snapshot;
        if(tx_snapshot(backend,&snapshot)!=0||
           (set==NF_IPFW_ACTIVE_SET?snapshot.active_rule_count:snapshot.staging_rule_count)!=0)return -1;
        return table_destroy(backend);
    }
    return rc;
}

/* XGET exports object kernel indices and named TLVs. Verify the name
 * binding and direct lookup instruction, never raw user idx 1. */
static int table_lookup_ok(const nf_ipfw_dump *d,uint8_t set,const nf_ipfw_backend_ps5 *b){
    if(!b->table_verified||!b->table_owned||b->table_rule_set!=set)return 0;
    for(unsigned i=0;i<2;++i){
        const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(d,set,(uint16_t)(b->table.lookup_number+i));
        size_t words=2u+(b->log_quota?F_INSN_SIZE(ipfw_insn_log):0u);
        if(!r||r->flags||r->act_ofs!=1||r->cmd_len!=words||r->command_bytes!=words*sizeof(ipfw_insn))return 0;
        ipfw_insn cmd;memcpy(&cmd,r->commands,sizeof(cmd));
        ipfw_insn terminal;memcpy(&terminal,r->commands+(words-1)*sizeof(ipfw_insn),sizeof(terminal));
        if(b->log_quota){
            ipfw_insn_log log;memcpy(&log,r->commands+sizeof(ipfw_insn),sizeof(log));
            if(log.o.opcode!=O_LOG||log.o.len!=F_INSN_SIZE(ipfw_insn_log)||log.o.arg1||log.max_log!=b->log_quota||log.log_left>b->log_quota)return 0;
        }
        if(cmd.opcode!=(i?O_IP_SRC_LOOKUP:O_IP_DST_LOOKUP)||cmd.len!=1||cmd.arg1!=b->table_index||
           terminal.opcode!=(b->table.action==NF_ACTION_DENY?O_DENY:O_ACCEPT)||terminal.len!=1||terminal.arg1)return 0;
    }
    size_t off=sizeof(ipfw_cfg_lheader);
    if(d->buffer_size<off+sizeof(ipfw_obj_ctlv)+sizeof(ipfw_obj_ntlv))return 0;
    ipfw_obj_ctlv c;memcpy(&c,d->buffer+off,sizeof(c));
    if(c.head.type!=IPFW_TLV_TBLNAME_LIST||c.count!=1||c.objsize!=sizeof(ipfw_obj_ntlv)||
       c.head.length!=sizeof(c)+sizeof(ipfw_obj_ntlv))return 0;
    ipfw_obj_ntlv n;memcpy(&n,d->buffer+off+sizeof(c),sizeof(n));
    return n.head.type==IPFW_TLV_TBL_NAME&&n.head.length==sizeof(n)&&n.idx==b->table_index&&
           !memcmp(n.name,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME));
}
static int verify_projected(nf_ipfw_backend_ps5 *b,nf_ipfw_dump *d,uint8_t set,const nf_ipfw_plan *original){
    if(!b->table.count)return nf_ipfw_verify_plan_dump_ps5_log(d,set,original,b->log_quota)==NF_IPFW_VERIFY_OK;
    if(!table_lookup_ok(d,set,b)||nf_ipfw_dump_count_set(d,set)!=b->table.fixed.count+2)return 0;
    nf_ipfw_dump_rule_view *views=calloc(d->rule_count,sizeof(*views));if(!views)return 0;
    nf_ipfw_dump filtered=*d;filtered.rules=views;filtered.rule_count=0;
    for(size_t i=0;i<d->rule_count;++i)
        if(d->rules[i].set!=set||(d->rules[i].rule_number!=b->table.lookup_number&&
                                  d->rules[i].rule_number!=b->table.lookup_number+1u))
            views[filtered.rule_count++]=d->rules[i];
    int ok=nf_ipfw_verify_plan_dump_ps5_log(&filtered,set,&b->table.fixed,b->log_quota)==NF_IPFW_VERIFY_OK;
    free(views);return ok;
}
static int tx_verify_plan(void *opaque,
                          uint8_t set,
                          const nf_ipfw_plan *plan) {
    nf_ipfw_backend_ps5 *backend = opaque;
    dump_owner owner;
    if (!backend || !plan || get_dump(backend, &owner,0) != 0)
        return -1;

    int table_ok=!backend->table.count||backend->live||
                 (table_readback(backend)==0&&table_lookup_selftest(backend)==0);
    int verified=table_ok&&verify_projected(backend,&owner.dump,set,plan);
    int enabled=(owner.dump.enabled_set_mask&((uint32_t)1u<<set))!=0;
    int owned=nf_ipfw_dump_owned_chain(&owner.dump,NF_IPFW_ACTIVE_SET,NF_IPFW_STAGING_SET,RESVD_SET,IPFW_DEFAULT_RULE);
    dump_owner_free(&owner);
    int ok=owned&&verified&&enabled==(set==NF_IPFW_ACTIVE_SET)&&(!backend->live||global_enabled(backend));
    if(!ok)nf_log_printf("[nanofirewall] ipfw-verify set=%u result=%s enabled=%d live=%d owned_chain=%d\n",set,verified?"OK":"FAILED",enabled,backend->live,owned);
    return ok?1:0;
}

int nf_ipfw_backend_ps5_table_contains(nf_ipfw_backend_ps5 *b,const nf_cidr *entry){
    if(!b||!entry||!b->table_owned||!b->table_verified||b->fd<0)return -1;
    int rc=table_find_one(b,entry,"diagnostic-target");
    return rc==0?1:rc==2?0:-1;
}
int nf_ipfw_backend_ps5_rule_counter(nf_ipfw_backend_ps5 *b,uint16_t number,uint64_t *packets,uint64_t *bytes){
    if(!b||!packets||!bytes||!b->live||!global_enabled(b))return -1;
    dump_owner o;
    if(get_dump(b,&o,1)!=0)return -1;
    const nf_ipfw_dump_rule_view *r=nf_ipfw_dump_find(&o.dump,NF_IPFW_ACTIVE_SET,number);
    int ok=nf_ipfw_dump_owned_chain(&o.dump,NF_IPFW_ACTIVE_SET,NF_IPFW_STAGING_SET,RESVD_SET,IPFW_DEFAULT_RULE)&&
           r&&r->has_counters;
    if(ok){*packets=r->packets;*bytes=r->bytes;}
    dump_owner_free(&o);
    return ok?0:-1;
}

int nf_ipfw_backend_ps5_reject_sample(nf_ipfw_backend_ps5 *b,const nf_ipfw_plan *plan,
    uint64_t generation,nf_reject_tracker *tracker,nf_reject_emit emit,void *ctx,nf_reject_summary *summary) {
    dump_owner o;
    if(!b->live||!global_enabled(b)||get_dump(b,&o,1)!=0)return -1;
    int rc=-1;
    if(nf_ipfw_dump_owned_chain(&o.dump,NF_IPFW_ACTIVE_SET,NF_IPFW_STAGING_SET,RESVD_SET,IPFW_DEFAULT_RULE)&&
       verify_projected(b,&o.dump,NF_IPFW_ACTIVE_SET,plan)){
        if(!b->table.count)rc=nf_reject_collect(tracker,generation,plan,&o.dump,NF_IPFW_ACTIVE_SET,emit,ctx,summary);
        else {
            /* A lookup rule has aggregate counters, never per-address ones.
             * Construct a synthetic semantic record only for accounting. */
            nf_ipfw_plan accounting={0};
            accounting.count=b->table.fixed.count+2;accounting.capacity=accounting.count;
            accounting.rules=calloc(accounting.count,sizeof(*accounting.rules));
            if(accounting.rules){
                size_t out=0;
                for(size_t i=0;i<b->table.fixed.count;++i){
                    const nf_ipfw_plan_rule *r=&b->table.fixed.rules[i];
                    if(out==i&&r->rule_number>b->table.lookup_number){
                        for(unsigned j=0;j<2;++j){
                            nf_ipfw_plan_rule *a=&accounting.rules[out++];
                            a->rule_number=(uint16_t)(b->table.lookup_number+j);a->op_count=2;
                            a->ops[0].opcode=NF_IPFW_OP_DIRECTION;a->ops[0].value.direction=j?NF_DIR_IN:NF_DIR_OUT;
                            a->ops[1].opcode=NF_IPFW_OP_ACTION;a->ops[1].value.action=b->table.action;
                        }
                    }
                    accounting.rules[out++]=*r;
                }
                if(out==accounting.count)
                    rc=nf_reject_collect(tracker,generation,&accounting,&o.dump,NF_IPFW_ACTIVE_SET,emit,ctx,summary);
                nf_ipfw_plan_free(&accounting);
            }
        }
    }
    dump_owner_free(&o);return rc;
}

static int residual_rule_opcode_allowed(uint8_t opcode) {
    switch(opcode) {
    case O_IN:
    case O_IP4:
    case O_IP6:
    case O_PROTO:
    case O_IP_SRC:
    case O_IP_SRC_MASK:
    case O_IP6_SRC:
    case O_IP6_SRC_MASK:
    case O_IP_DST:
    case O_IP_DST_MASK:
    case O_IP6_DST:
    case O_IP6_DST_MASK:
    case O_IP_SRCPORT:
    case O_IP_DSTPORT:
    case O_IP_SRC_LOOKUP:
    case O_IP_DST_LOOKUP:
    case O_LOG:
    case O_ACCEPT:
    case O_DENY:
        return 1;
    default:
        return 0;
    }
}

static int residual_rule_looks_owned(const nf_ipfw_dump_rule_view *r,
                                     int *uses_table) {
    if(!r || !uses_table ||
       (r->set!=NF_IPFW_ACTIVE_SET && r->set!=NF_IPFW_STAGING_SET) ||
       r->flags || r->rule_number<NF_IPFW_RULE_BASE ||
       r->rule_number>NF_IPFW_RULE_MAX ||
       !r->commands || !r->command_bytes ||
       r->command_bytes!=(size_t)r->cmd_len*4u ||
       r->act_ofs>=r->cmd_len)
        return 0;

    size_t word=0;
    int terminal=0;
    while(word<r->cmd_len) {
        ipfw_insn insn;
        memcpy(&insn,r->commands+word*4u,sizeof(insn));
        size_t words=(size_t)(insn.len & F_LEN_MASK);
        uint8_t flags=(uint8_t)(insn.len & (F_OR|F_NOT));
        if(!words || word+words>r->cmd_len ||
           !residual_rule_opcode_allowed(insn.opcode))
            return 0;
        if(flags && !(insn.opcode==O_IN && flags==F_NOT))
            return 0;

        if(word<r->act_ofs) {
            if(insn.opcode==O_LOG||insn.opcode==O_ACCEPT||insn.opcode==O_DENY)
                return 0;
        } else {
            if(insn.opcode!=O_LOG&&insn.opcode!=O_ACCEPT&&insn.opcode!=O_DENY)
                return 0;
        }

        if(insn.opcode==O_IP_SRC_LOOKUP||insn.opcode==O_IP_DST_LOOKUP)
            *uses_table=1;
        if(insn.opcode==O_ACCEPT||insn.opcode==O_DENY) {
            if(word+words!=r->cmd_len || terminal)
                return 0;
            terminal=1;
        }
        word+=words;
    }
    return terminal;
}

static int residual_dump_looks_owned(const nf_ipfw_dump *d,
                                     size_t *active_count,
                                     size_t *staging_count,
                                     int *uses_table) {
    if(active_count)*active_count=0;
    if(staging_count)*staging_count=0;
    if(uses_table)*uses_table=0;
    if(!d||!d->rules||!active_count||!staging_count||!uses_table)
        return 0;

    size_t defaults=0,residual=0;
    for(size_t i=0;i<d->rule_count;++i) {
        const nf_ipfw_dump_rule_view *r=&d->rules[i];
        if(r->set==RESVD_SET&&r->rule_number==IPFW_DEFAULT_RULE) {
            ++defaults;
            continue;
        }
        ++residual;
        if(!residual_rule_looks_owned(r,uses_table)) {
            nf_log_printf("[nanofirewall] residual-ipfw=FOREIGN set=%u rule=%u flags=0x%x act=%u words=%u\n",
                          (unsigned)r->set,(unsigned)r->rule_number,
                          (unsigned)r->flags,(unsigned)r->act_ofs,
                          (unsigned)r->cmd_len);
            return 0;
        }
        if(r->set==NF_IPFW_ACTIVE_SET)++*active_count;
        else ++*staging_count;
    }
    return defaults==1 && residual>0;
}

static int residual_table_probe(nf_ipfw_backend_ps5 *b,int *exists) {
    if(exists)*exists=0;
    if(!b||b->fd<0||!exists)return -1;
    size_t cap=sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)+
               NF_CIDR_TABLE_MAX_ENTRIES*sizeof(ipfw_obj_tentry);
    uint8_t *buf=calloc(1,cap);
    if(!buf)return -1;
    size_t n=0;
    if(nf_ipfw_table_list_wire(0,buf,cap,&n)) {
        free(buf);
        return -1;
    }
    errno=0;
    int rc=ctl3_get(b->fd,buf,&n);
    int e=errno;
    if(rc!=0) {
        free(buf);
        if(e==ENOENT||e==ESRCH) {
            nf_log_printf("[nanofirewall] residual-table=ABSENT errno=%d\n",e);
            return 0;
        }
        nf_log_printf("[nanofirewall] residual-table probe=FAILED errno=%d\n",e);
        return -1;
    }
    if(n<sizeof(ipfw_obj_header)+sizeof(ipfw_xtable_info)) {
        free(buf);
        return -1;
    }
    const ipfw_obj_header *h=(const void *)buf;
    const ipfw_xtable_info *i=(const void *)(h+1);
    int ok=h->opheader.opcode==IP_FW_TABLE_XLIST &&
           h->opheader.version==1 &&
           i->type==IPFW_TABLE_ADDR &&
           i->set==0 &&
           i->vmask==IPFW_VTYPE_LEGACY &&
           i->size==n &&
           i->count<=NF_CIDR_TABLE_MAX_ENTRIES &&
           !memcmp(i->tablename,NF_IPFW_TABLE_NAME,sizeof(NF_IPFW_TABLE_NAME)) &&
           !memcmp(i->algoname,"addr:radix",sizeof("addr:radix"));
    if(!ok) {
        nf_log_puts("[nanofirewall] residual-table=FOREIGN_OR_UNEXPECTED; refusing cleanup");
        free(buf);
        return -1;
    }
    *exists=1;
    nf_log_printf("[nanofirewall] residual-table=OWNED_SIGNATURE entries=%u kernel-index=%u\n",
                  (unsigned)i->count,(unsigned)i->kidx);
    free(buf);
    return 0;
}

static int residual_delete_set(nf_ipfw_backend_ps5 *b,uint8_t set) {
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size=0;
    if(nf_ipfw_build_delete_set_request_ps5(
            set,request,sizeof(request),&request_size)!=NF_IPFW_REQUEST_OK)
        return -1;
    int rc=execute_range_request(b,request,request_size);
    memset(request,0,sizeof(request));
    return rc;
}

static int residual_destroy_table(nf_ipfw_backend_ps5 *b) {
    _Alignas(8) uint8_t buf[sizeof(ipfw_obj_header)];
    size_t n=0;
    if(nf_ipfw_table_destroy_wire(0,buf,sizeof(buf),&n))
        return -1;
    return table_set(b,buf,n);
}

static int residual_recover_if_owned(nf_ipfw_backend_ps5 *b,
                                     const nf_ipfw_dump *initial) {
    size_t active=0,staging=0;
    int uses_table=0,table_exists=0;
    int has_rules=residual_dump_looks_owned(
        initial,&active,&staging,&uses_table);

    if(residual_table_probe(b,&table_exists)!=0)
        return -1;

    if(!has_rules && !table_exists)
        return 0;
    if(!has_rules && initial->rule_count!=1) {
        nf_log_puts("[nanofirewall] residual-ipfw=FOREIGN_OR_UNPROVEN; refusing cleanup");
        return -1;
    }
    if(uses_table && !table_exists) {
        nf_log_puts("[nanofirewall] residual-ipfw=INCOMPLETE missing-owned-table; refusing cleanup");
        return -1;
    }

    /*
     * A previous selective run may have terminated after enabling the L3
     * hooks. Recover those hooks only when the residual rules are positively
     * identified as nanoFirewall AND they reference our positively identified
     * named table. A bare enabled hook, fixed-rule-only chain, or orphan table
     * is not enough evidence to take ownership of pre-existing firewall state.
     */
    int l3_enabled=0;
    for(unsigned i=0;i<2u;++i)
        if(b->enable_present[i]&&b->original_enable[i]==1)
            l3_enabled=1;
    if(l3_enabled) {
        if(!has_rules||!uses_table||!table_exists) {
            nf_log_puts("[nanofirewall] residual-hooks=AMBIGUOUS enabled-l3-without-table-backed-owned-chain; refusing cleanup");
            return -1;
        }
        for(unsigned i=0;i<2u;++i) {
            if(!b->enable_present[i]||b->original_enable[i]!=1)
                continue;
            if(write_enable(i,0)!=0) {
                nf_log_printf("[nanofirewall] residual-hooks=RECOVERY_FAILED index=%u\n",i);
                return -1;
            }
            b->original_enable[i]=0;
            b->enable_touched[i]=0;
        }
        nf_log_puts("[nanofirewall] residual-hooks=RECOVERED l3=DISABLED ownership=TABLE_BACKED_CHAIN");
    }

    nf_log_printf("[nanofirewall] residual-ipfw=RECOVERY_CANDIDATE active=%zu staging=%zu table=%d\n",
                  active,staging,table_exists);
    if(active&&residual_delete_set(b,NF_IPFW_ACTIVE_SET)!=0)
        return -1;
    if(staging&&residual_delete_set(b,NF_IPFW_STAGING_SET)!=0)
        return -1;
    if(table_exists&&residual_destroy_table(b)!=0)
        return -1;

    dump_owner verify;
    if(get_dump(b,&verify,0)!=0)
        return -1;
    int baseline=verify.dump.rule_count==1 &&
                 verify.dump.rules[0].set==RESVD_SET &&
                 verify.dump.rules[0].rule_number==IPFW_DEFAULT_RULE;
    dump_owner_free(&verify);
    int remaining_table=0;
    if(!baseline||residual_table_probe(b,&remaining_table)!=0||remaining_table) {
        nf_log_puts("[nanofirewall] residual-ipfw=RECOVERY_VERIFY_FAILED");
        return -1;
    }
    nf_log_puts("[nanofirewall] residual-ipfw=RECOVERED baseline=default-rule-only");
    return 1;
}

nf_ipfw_backend_result nf_ipfw_backend_ps5_open(
    nf_ipfw_backend_ps5 *backend,
    const nf_ipfw_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    if (!backend || !qualification ||
        (!nf_ipfw_qualification_allows_runtime(
            qualification, firmware_major, firmware_minor)&&
         !nf_ipfw_allows_manual_resident()))
        return NF_IPFW_BACKEND_UNQUALIFIED;

    memset(backend, 0, sizeof(*backend));
    backend->fd = -1;
    backend->qualification = *qualification;

    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        memset(backend, 0, sizeof(*backend));
        backend->fd = -1;
        return NF_IPFW_BACKEND_SOCKET_FAILED;
    }

    backend->fd = fd;
    /*
     * Snapshot hook state read-only first. An enabled L3 hook is not adopted
     * merely because it exists; stale recovery below may reset it only after
     * a complete table-backed nanoFirewall residual signature is proven.
     */
    for(unsigned i=0;i<3;++i){
        int v=-1;
        if(read_enable(i,&v)!=0){
            int saved=errno;
            if((i==1||i==2)&&saved==ENOENT){
                nf_log_printf("[nanofirewall] WARNING stage=hook-baseline sysctl=%s errno=%d reason=ABSENT\n",enable_names[i],saved);
                continue;
            }
            nf_log_printf("[nanofirewall] ERROR stage=hook-baseline sysctl=%s errno=%d (%s); activation refused\n",enable_names[i],saved,strerror(saved));
            goto refuse;
        }
        backend->enable_present[i]=1;backend->original_enable[i]=v;
        nf_log_printf("[nanofirewall] INFO stage=hook-baseline sysctl=%s value=%d\n",enable_names[i],v);
    }

    dump_owner initial;
    if(get_dump(backend,&initial,0)!=0){
        nf_log_puts("[nanofirewall] baseline-dump=FAILED");
        goto refuse;
    }
    int baseline=initial.dump.rule_count==1 &&
                 initial.dump.rules[0].set==RESVD_SET &&
                 initial.dump.rules[0].rule_number==IPFW_DEFAULT_RULE;
    if(!baseline) {
        int recovery=residual_recover_if_owned(backend,&initial.dump);
        dump_owner_free(&initial);
        if(recovery<=0) {
            nf_log_puts("[nanofirewall] baseline=foreign-or-unrecoverable-rules; refusing");
            goto refuse;
        }
    } else {
        int table_exists=0;
        if(residual_table_probe(backend,&table_exists)!=0) {
            dump_owner_free(&initial);
            goto refuse;
        }
        dump_owner_free(&initial);
        for(unsigned i=0;i<2u;++i) {
            if(backend->enable_present[i]&&backend->original_enable[i]!=0) {
                nf_log_puts("[nanofirewall] baseline=already-enabled-without-owned-chain; refusing existing firewall mutation");
                goto refuse;
            }
        }
        if(table_exists) {
            nf_log_puts("[nanofirewall] residual-table=ORPHAN recovery=attempt");
            if(residual_destroy_table(backend)!=0)goto refuse;
            if(residual_table_probe(backend,&table_exists)!=0||table_exists)goto refuse;
            nf_log_puts("[nanofirewall] residual-table=RECOVERED");
        }
    }
    for(unsigned i=0;i<2u;++i) {
        int actual=-1;
        if(backend->enable_present[i]&&
           (read_enable(i,&actual)!=0||actual!=0)) {
            nf_log_printf("[nanofirewall] baseline=hook-verify-failed index=%u actual=%d; refusing\n",i,actual);
            goto refuse;
        }
        if(backend->enable_present[i])
            backend->original_enable[i]=0;
    }
    nf_log_puts("[nanofirewall] baseline=OK default-rule-only, global-disabled");
    return NF_IPFW_BACKEND_OK;
refuse:
    nf_ipfw_backend_ps5_close(backend);return NF_IPFW_BACKEND_UNQUALIFIED;
}

void nf_ipfw_backend_ps5_close(nf_ipfw_backend_ps5 *backend) {
    if (!backend)
        return;
    if(backend->verbose_touched){
        int original=backend->verbose_original;
        if(sysctlbyname("net.inet.ip.fw.verbose",NULL,NULL,&original,sizeof(original))!=0)
            nf_log_puts("[nanofirewall] WARNING native-log verbose restore failed");
    }
    if (backend->fd >= 0)
        (void)close(backend->fd);
    nf_ipfw_table_plan_free(&backend->table);
    memset(backend, 0, sizeof(*backend));
    backend->fd = -1;
}

int nf_ipfw_backend_ps5_set_qualification_shadows(nf_ipfw_backend_ps5 *b,const nf_cidr *targets,size_t count){
    if(!b||!targets||!count||count>NF_IPFW_QUAL_SHADOW_MAX||b->live||b->fd<0||
       b->qualification.evidence_id!=0)return -1;
    for(size_t i=0;i<count;++i){
        unsigned bits=targets[i].family==NF_RULE_AF_IPV4?32u:targets[i].family==NF_RULE_AF_IPV6?128u:0u;
        if(!bits||targets[i].prefix_length!=bits||targets[i].any)return -1;
        for(size_t j=0;j<i;++j)
            if(targets[i].family==targets[j].family&&
               !memcmp(targets[i].address,targets[j].address,targets[i].family==NF_RULE_AF_IPV4?4u:16u))
                return -1;
    }
    memcpy(b->qualification_shadow_targets,targets,count*sizeof(*targets));
    memset(b->qualification_shadow_rules,0,sizeof(b->qualification_shadow_rules));
    b->qualification_shadow_count=count;
    b->qualification_shadows_requested=1;
    b->qualification_shadows_installed=0;
    return 0;
}

int nf_ipfw_backend_ps5_request_link_hook(nf_ipfw_backend_ps5 *b,int enable){
    if(!b||b->live||b->fd<0)return -1;
    b->link_hook_requested=enable?1u:0u;
    nf_log_printf("[nanofirewall] link-hook-requested=%u present=%u original=%d\n",
                  (unsigned)b->link_hook_requested,(unsigned)b->enable_present[2],
                  b->enable_present[2]?b->original_enable[2]:-1);
    return 0;
}

int nf_ipfw_backend_ps5_enable_trace(nf_ipfw_backend_ps5 *b){
    if(!b||b->live||b->fd<0)return -1;
    int original=-1;size_t len=sizeof(original);
    if(sysctlbyname("net.inet.ip.fw.verbose",&original,&len,NULL,0)!=0||len!=sizeof(original)||(original!=0&&original!=1))return -1;
    b->verbose_original=original;
    if(!original){
        int one=1;b->verbose_touched=1;
        if(sysctlbyname("net.inet.ip.fw.verbose",NULL,NULL,&one,sizeof(one))!=0)return -1;
    }
    int actual=-1;len=sizeof(actual);
    if(sysctlbyname("net.inet.ip.fw.verbose",&actual,&len,NULL,0)!=0||len!=sizeof(actual)||actual!=1)return -1;
    b->trace_enabled=1;return 0;
}
nf_ipfw_tx_backend nf_ipfw_backend_ps5_transaction_ops(
    nf_ipfw_backend_ps5 *backend) {
    return (nf_ipfw_tx_backend){
        .snapshot = tx_snapshot,
        .set_state = tx_set_state,
        .add_plan = tx_add_plan,
        .swap_sets = tx_swap_sets,
        .delete_set = tx_delete_set,
        .verify_plan = tx_verify_plan,
        .ctx = backend,
    };
}

const char *nf_ipfw_backend_result_name(
    nf_ipfw_backend_result result) {
    switch (result) {
    case NF_IPFW_BACKEND_OK: return "OK";
    case NF_IPFW_BACKEND_UNQUALIFIED: return "UNQUALIFIED";
    case NF_IPFW_BACKEND_SOCKET_FAILED: return "SOCKET_FAILED";
    default: return "UNKNOWN";
    }
}
