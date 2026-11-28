#include "ipfw_backend_ps5.h"

#include "ipfw_dump.h"
#include "ipfw_request_ps5.h"
#include "ipfw_verify_ps5.h"
#include "runtime_log.h"

#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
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

static const char *const enable_names[]={"net.inet.ip.fw.enable","net.inet6.ip6.fw.enable"};
static int read_enable(unsigned i,int *value){
    size_t n=sizeof(*value);errno=0;
    return sysctlbyname(enable_names[i],value,&n,NULL,0)==0&&n==sizeof(*value)&&(*value==0||*value==1)?0:-1;
}
static int write_enable(unsigned i,int value){
    int rc=sysctlbyname(enable_names[i],NULL,NULL,&value,sizeof(value)),e=errno,actual=-1;
    int rd=read_enable(i,&actual);
    nf_log_printf("[nanofirewall] ipfw-global name=%s requested=%d rc=%d errno=%d actual=%d\n",enable_names[i],value,rc,e,actual);
    return rc==0&&rd==0&&actual==value?0:-1;
}
static int global_enabled(const nf_ipfw_backend_ps5 *b){
    for(unsigned i=0;i<2;++i)if(b->enable_present[i]){
        int v=-1;if(read_enable(i,&v)!=0||v!=1)return 0;
    }
    return b->enable_present[0];
}
int nf_ipfw_backend_ps5_deactivate(nf_ipfw_backend_ps5 *b){
    int rc=0;
    for(unsigned i=0;i<2;++i)if(b->enable_touched[i]){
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
    for(unsigned i=0;i<2;++i)if(b->enable_present[i]){
        int v=-1;
        if(read_enable(i,&v)!=0||v!=b->original_enable[i])goto fail;
        if(v==0){b->enable_touched[i]=1;if(write_enable(i,1)!=0)goto fail;}
    }
    b->live=1;
    if(global_enabled(b))return 0;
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
    if (!backend || backend->fd < 0 || !request || !request_size)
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

static int tx_add_plan(void *opaque,
                       uint8_t set,
                       const nf_ipfw_plan *plan) {
    nf_ipfw_backend_ps5 *backend = opaque;
    if (!backend || !plan || plan->count == 0)
        return -1;
    /* Never reinstall a complete chain while the global hooks are live. */
    if(backend->live&&(set!=NF_IPFW_ACTIVE_SET||plan->count>NF_IPFW_DELTA_MAX))return -1;
    nf_log_printf("[nanofirewall] xadd begin set=%u rules=%zu\n",set,plan->count);

    /* FreeBSD 11.4 XADD accepts one rule per request. The entire set
     * remains disabled until full verification and atomic swap. */
    uint8_t request[sizeof(ip_fw3_opheader)+sizeof(ipfw_obj_ctlv)+NF_IPFW_ENCODE_MAX_BYTES];
    for(size_t i=0;i<plan->count;++i){
        nf_ipfw_plan one={plan->rules+i,1,1};size_t n=0;
        nf_ipfw_request_result built=nf_ipfw_build_add_plan_request_ps5(&one,set,request,sizeof(request),&n);
        if(built!=NF_IPFW_REQUEST_OK){
            nf_log_printf("[nanofirewall] xadd-encode rule=%u result=%s\n",plan->rules[i].rule_number,nf_ipfw_request_result_name(built));return -1;
        }
        if(backend->live||i%64u==0)nf_log_printf("[nanofirewall] xadd progress set=%u index=%zu number=%u\n",set,i,plan->rules[i].rule_number);
        errno=0;int rc=ctl3_get(backend->fd,request,&n);
        if(rc!=0){nf_log_printf("[nanofirewall] xadd rule=%u index=%zu rc=%d errno=%d\n",plan->rules[i].rule_number,i,rc,errno);return -1;}
    }
    nf_log_printf("[nanofirewall] xadd set=%u rules=%zu result=OK\n",set,plan->count);
    return 0;
}

static int tx_swap_sets(void *opaque,
                        uint8_t first_set,
                        uint8_t second_set) {
    nf_ipfw_backend_ps5 *backend = opaque;
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size = 0;
    if (nf_ipfw_build_set_swap_request_ps5(
            first_set, second_set,
            request, sizeof(request), &request_size) !=
        NF_IPFW_REQUEST_OK)
        return -1;
    int rc = execute_range_request(backend, request, request_size);
    memset(request, 0, sizeof(request));
    return rc;
}

static int tx_delete_set(void *opaque, uint8_t set) {
    nf_ipfw_backend_ps5 *backend = opaque;
    uint8_t request[sizeof(ipfw_range_header)];
    size_t request_size = 0;
    if (nf_ipfw_build_delete_set_request_ps5(
            set, request, sizeof(request), &request_size) !=
        NF_IPFW_REQUEST_OK)
        return -1;
    int rc = execute_range_request(backend, request, request_size);
    memset(request, 0, sizeof(request));
    return rc;
}

static int tx_verify_plan(void *opaque,
                          uint8_t set,
                          const nf_ipfw_plan *plan) {
    nf_ipfw_backend_ps5 *backend = opaque;
    dump_owner owner;
    if (!backend || !plan || get_dump(backend, &owner,0) != 0)
        return -1;

    nf_ipfw_verify_result verified =
        nf_ipfw_verify_plan_dump_ps5(&owner.dump, set, plan);
    int enabled=(owner.dump.enabled_set_mask&((uint32_t)1u<<set))!=0;
    int owned=nf_ipfw_dump_owned_chain(&owner.dump,NF_IPFW_ACTIVE_SET,NF_IPFW_STAGING_SET,RESVD_SET,IPFW_DEFAULT_RULE);
    dump_owner_free(&owner);
    int ok=owned&&verified==NF_IPFW_VERIFY_OK&&enabled==(set==NF_IPFW_ACTIVE_SET)&&(!backend->live||global_enabled(backend));
    if(!ok)nf_log_printf("[nanofirewall] ipfw-verify set=%u result=%s enabled=%d live=%d owned_chain=%d\n",set,nf_ipfw_verify_result_name(verified),enabled,backend->live,owned);
    return ok?1:0;
}

static int delete_owned_dynamic(nf_ipfw_backend_ps5 *backend,uint16_t number) {
    uint8_t request[sizeof(ipfw_range_header)];size_t n=0;
    if(nf_ipfw_build_delete_owned_rule_request_ps5(NF_IPFW_ACTIVE_SET,number,request,sizeof(request),&n)!=NF_IPFW_REQUEST_OK)return -1;
    nf_log_printf("[nanofirewall] delta-delete begin number=%u\n",number);
    return execute_range_request(backend,request,n);
}
static int dynamic_action_matches(const nf_ipfw_plan_rule *r,nf_action action) {
    return r&&r->rule_number>=NF_IPFW_DYNAMIC_BASE&&r->rule_number<=NF_IPFW_DYNAMIC_END&&
        !r->is_default&&r->op_count&&r->ops[r->op_count-1].opcode==NF_IPFW_OP_ACTION&&r->ops[r->op_count-1].value.action==action;
}
int nf_ipfw_backend_ps5_apply_delta(void *opaque,const nf_ipfw_plan *old,const nf_ipfw_plan *next,nf_action action) {
    nf_ipfw_backend_ps5 *backend=opaque;
    if(!backend||!backend->live||!old||!next||
       (action!=NF_ACTION_DENY&&action!=NF_ACTION_ALLOW))return -1;
    nf_ipfw_plan_rule additions[NF_IPFW_DELTA_MAX];
    uint16_t removals[NF_IPFW_DELTA_MAX];
    size_t add_count=0,remove_count=0;
    for(size_t i=0;i<old->count;++i) {
        const nf_ipfw_plan_rule *r=&old->rules[i],*n=nf_ipfw_plan_find_number(next,r->rule_number);
        if(n){if(!nf_ipfw_plan_rule_equal(r,n))return -1;continue;}
        if(!dynamic_action_matches(r,action)||remove_count==NF_IPFW_DELTA_MAX)return -1;
        removals[remove_count++]=r->rule_number;
    }
    for(size_t i=0;i<next->count;++i) {
        const nf_ipfw_plan_rule *r=&next->rules[i];
        if(nf_ipfw_plan_find_number(old,r->rule_number))continue;
        if(!dynamic_action_matches(r,action)||add_count==NF_IPFW_DELTA_MAX)return -1;
        additions[add_count++]=*r;
    }
    if(add_count+remove_count>NF_IPFW_DELTA_MAX||tx_verify_plan(backend,NF_IPFW_ACTIVE_SET,old)!=1)return -1;
    nf_ipfw_tx_snapshot snapshot;
    if(tx_snapshot(backend,&snapshot)!=0||snapshot.staging_rule_count)return -1;
    nf_log_printf("[nanofirewall] delta begin adds=%zu removes=%zu stable=%zu\n",add_count,remove_count,old->count-remove_count);
    nf_ipfw_plan add={additions,add_count,add_count};
    /* No full-set swap, no static removal, no retry after ambiguous failure.
     * Deny adds precede removals; allow removals precede adds. */
    if(action==NF_ACTION_DENY&&add_count&&tx_add_plan(backend,NF_IPFW_ACTIVE_SET,&add)!=0)return -1;
    for(size_t i=0;i<remove_count;++i)if(delete_owned_dynamic(backend,removals[i])!=0)return -1;
    if(action==NF_ACTION_ALLOW&&add_count&&tx_add_plan(backend,NF_IPFW_ACTIVE_SET,&add)!=0)return -1;
    if(tx_verify_plan(backend,NF_IPFW_ACTIVE_SET,next)!=1)return -1;
    nf_log_printf("[nanofirewall] delta complete adds=%zu removes=%zu\n",add_count,remove_count);
    return 0;
}

int nf_ipfw_backend_ps5_reject_sample(nf_ipfw_backend_ps5 *b,const nf_ipfw_plan *plan,
    uint64_t generation,nf_reject_tracker *tracker,nf_reject_emit emit,void *ctx,nf_reject_summary *summary) {
    dump_owner o;
    if(!b->live||!global_enabled(b)||get_dump(b,&o,1)!=0)return -1;
    int rc=-1;
    if(nf_ipfw_dump_owned_chain(&o.dump,NF_IPFW_ACTIVE_SET,NF_IPFW_STAGING_SET,RESVD_SET,IPFW_DEFAULT_RULE)&&
       nf_ipfw_verify_plan_dump_ps5(&o.dump,NF_IPFW_ACTIVE_SET,plan)==NF_IPFW_VERIFY_OK)
        rc=nf_reject_collect(tracker,generation,plan,&o.dump,NF_IPFW_ACTIVE_SET,emit,ctx,summary);
    dump_owner_free(&o);return rc;
}
nf_ipfw_backend_result nf_ipfw_backend_ps5_open(
    nf_ipfw_backend_ps5 *backend,
    const nf_ipfw_qualification_profile *qualification,
    uint16_t firmware_major,
    uint16_t firmware_minor) {
    if (!backend || !qualification ||
        (!nf_ipfw_qualification_allows_runtime(
            qualification, firmware_major, firmware_minor)&&
         !nf_ipfw_allows_manual_resident(firmware_major,firmware_minor)))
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
    dump_owner initial;
    if(get_dump(backend,&initial,0)!=0){nf_log_puts("[nanofirewall] baseline-dump=FAILED");goto refuse;}
    int baseline=initial.dump.rule_count==1&&initial.dump.rules[0].set==RESVD_SET&&initial.dump.rules[0].rule_number==IPFW_DEFAULT_RULE;
    dump_owner_free(&initial);
    if(!baseline){nf_log_puts("[nanofirewall] baseline=foreign-rules-or-residual-rules; refusing");goto refuse;}
    for(unsigned i=0;i<2;++i){
        int v=-1;
        if(read_enable(i,&v)!=0){
            if(i==1&&errno==ENOENT){nf_log_puts("[nanofirewall] IPv6 separate enable sysctl absent; hook coverage unproven");continue;}
            goto refuse;
        }
        backend->enable_present[i]=1;backend->original_enable[i]=v;
        if(v!=0){nf_log_puts("[nanofirewall] baseline=already-enabled; refusing to modify existing firewall");goto refuse;}
    }
    nf_log_puts("[nanofirewall] baseline=OK default-rule-only, global-disabled");
    return NF_IPFW_BACKEND_OK;
refuse:
    nf_ipfw_backend_ps5_close(backend);return NF_IPFW_BACKEND_UNQUALIFIED;
}

void nf_ipfw_backend_ps5_close(nf_ipfw_backend_ps5 *backend) {
    if (!backend)
        return;
    if (backend->fd >= 0)
        (void)close(backend->fd);
    memset(backend, 0, sizeof(*backend));
    backend->fd = -1;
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
