/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Resident candidate. Current checked-in route and IPFW qualifications are
 * intentionally mutation-locked; do not autoload until hardware gates pass.
 */
#include "default_route_backend.h"
#include "firmware.h"
#include "ipfw_backend_ps5.h"
#include "ipfw_qualification.h"
#include "packet_runtime.h"
#include "ps5_runtime_io.h"
#ifdef NF_STANDALONE_BOOTSTRAP
#include "install_resources.h"
#endif
#include "ps5_snapshot_source.h"
#include "qualification_gate.h"
#include "runtime_core.h"
#include "sony_adapter.h"
#include "route_containment_ps5.h"
#include "selective_route_ps5.h"
#include "native_selective_route_ps5.h"
#include "selective_probe_errno.h"
#include "ps5_power_state.h"

#include <ps5/kernel.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "runtime_log.h"
#include "kernel_trace_ps5.h"
#include "sce_net_dump_ps5.h"
#include "custom_startup_resolver_ps5.h"
#include "custom_ip_cache.h"
#include "local_dns_ps5.h"
#include "priority_domain_names.inc"
#ifndef NF_BUILD_SHA
#define NF_BUILD_SHA "unknown"
#endif
#define NF_APP_VERSION "0.1.4"
#include "database_update.h"
#include "native_https_ps5.h"
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define printf nf_log_printf
#define puts nf_log_puts
/* Same native notification ABI and request layout as nanoDNS-Encore. */
int sceKernelSendNotificationRequest(int, void *, size_t, int);
typedef struct {
    char unused[45];
    char message[3075];
} nf_notification_request;
void nf_ipfw_probe_readonly(void);

typedef struct {
    nf_ps5_snapshot_source snapshot;
    uint64_t inventory_signature;
    uint64_t interface_signature;
    nf_ps5_status_context status;
    int last_snapshot_result;
    unsigned snapshot_reported;
    unsigned last_reason;
    unsigned last_state;
} app_context;

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_stop_signal = 0;
static atomic_int worker_stop = ATOMIC_VAR_INIT(0);
#define NF_STOP_WORKER_WAIT_MS 500u
#define NF_EXIT_WORKER_STALLED 18
static int check_power_stop(void);
static int network_worker_stopping(void *ctx) {
    (void)ctx;
    if(!g_running) return 1;
    if(check_power_stop()) return 1;
    return atomic_load_explicit(&worker_stop,memory_order_acquire)!=0;
}

/* UI feedback is optional. Never use it to qualify enforcement or block launch. */
static void nf_notify_launch(const char *mode, const char *status) {
    nf_notification_request request = {0};
    const char *safe_mode = mode ? mode : "unknown";
    const char *safe_status = status ? status : "UNKNOWN";
    int n = snprintf(request.message, sizeof(request.message),
                     "nanoFirewall-Encore v%s By niakw\nMode: %s | Status: %s",
                     NF_APP_VERSION, safe_mode, safe_status);
    if (n < 0 || (size_t)n >= sizeof(request.message)) {
        nf_log_puts("[nanofirewall] startup-notification=FORMAT_FAILED");
        return;
    }
    int rc = sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
    if (rc != 0)
        nf_log_printf("[nanofirewall] startup-notification=SEND_FAILED rc=%d\n", rc);
    else
        nf_log_printf("[nanofirewall] startup-notification=SENT mode=%s status=%s\n",
                      safe_mode, safe_status);
}

static void on_signal(int signal_number) {
    g_stop_signal = signal_number;
    g_running = 0;
}

static ps5_power_monitor g_power_monitor;
static pthread_mutex_t g_power_monitor_lock = PTHREAD_MUTEX_INITIALIZER;

/* Best-effort observation of firmware power requests. If both event flags
 * are unavailable the existing SIGINT/SIGTERM path remains the only stop
 * source. The stop is one-way and never claims a completed power transition.
 * The mutex keeps worker stop callbacks and the main loops consistent. */
static int check_power_stop(void) {
    unsigned state = 0;
    uint64_t status = 0;
    int detected = 0;
    pthread_mutex_lock(&g_power_monitor_lock);
    if(ps5_power_monitor_poll(&g_power_monitor, &state, &status)) {
        detected = 1;
        nf_log_printf("[nanofirewall] lifecycle power-request=SHUTDOWN state=%u status=0x%llx; "
                      "graceful-stop=REQUESTED\n",
                      state, (unsigned long long)status);
        g_running = 0;
    }
    pthread_mutex_unlock(&g_power_monitor_lock);
    return detected || !g_running;
}

static uint64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0)
        return 0;
    return (uint64_t)now.tv_sec * 1000u +
           (uint64_t)now.tv_nsec / 1000000u;
}

static void log_network_context(void) {
    int jailed=-1;size_t n=sizeof(jailed);
    errno=0;
    int rc=sysctlbyname("security.jail.jailed",&jailed,&n,NULL,0);
    nf_log_printf("[nanofirewall] network-context security.jail.jailed rc=%d errno=%d value=%d bytes=%zu\n",
                  rc,errno,jailed,n);
    const char *fib_names[]={"net.my_fibnum","net.fibnum"};
    for(size_t i=0;i<sizeof(fib_names)/sizeof(fib_names[0]);++i){
        int fib=-1;n=sizeof(fib);errno=0;
        rc=sysctlbyname(fib_names[i],&fib,&n,NULL,0);
        nf_log_printf("[nanofirewall] network-context fib-sysctl=%s rc=%d errno=%d value=%d bytes=%zu\n",
                      fib_names[i],rc,errno,fib,n);
    }
}

static int qualification_selfprobe_one(nf_ipfw_backend_ps5 *backend,size_t index) {
    if(!backend||!backend->live||!backend->qualification_shadows_installed||
       index>=backend->qualification_shadow_count)return -1;
    const nf_cidr *target=&backend->qualification_shadow_targets[index];
    if((target->family!=NF_RULE_AF_IPV4&&target->family!=NF_RULE_AF_IPV6)||
       target->prefix_length!=(target->family==NF_RULE_AF_IPV4?32u:128u))return -1;
    uint16_t rule=backend->qualification_shadow_rules[index];
    uint64_t before=0,before_bytes=0,after=0,after_bytes=0;
    uint64_t table_before=0,table_before_bytes=0,table_after=0,table_after_bytes=0;
    uint64_t allow_before=0,allow_before_bytes=0,allow_after=0,allow_after_bytes=0;
    if(nf_ipfw_backend_ps5_rule_counter(backend,rule,&before,&before_bytes)!=0||
       nf_ipfw_backend_ps5_rule_counter(backend,backend->table.lookup_number,&table_before,&table_before_bytes)!=0||
       nf_ipfw_backend_ps5_rule_counter(backend,NF_IPFW_RULE_MAX,&allow_before,&allow_before_bytes)!=0)return -1;

    int af=target->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
    int fd=socket(af,SOCK_DGRAM,IPPROTO_UDP);
    if(fd<0)return -1;
    char ip[INET6_ADDRSTRLEN]={0};ssize_t sent=-1;int send_errno=0;
    unsigned char payload=0x4eu;
    if(af==AF_INET){
        struct sockaddr_in dst={0};dst.sin_family=AF_INET;dst.sin_port=htons(443);
        memcpy(&dst.sin_addr,target->address,4);
        (void)inet_ntop(AF_INET,&dst.sin_addr,ip,sizeof(ip));
        errno=0;sent=sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT,
                            (const struct sockaddr *)&dst,sizeof(dst));send_errno=errno;
    }else{
        struct sockaddr_in6 dst={0};dst.sin6_family=AF_INET6;dst.sin6_port=htons(443);
        memcpy(&dst.sin6_addr,target->address,16);
        (void)inet_ntop(AF_INET6,&dst.sin6_addr,ip,sizeof(ip));
        errno=0;sent=sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT,
                            (const struct sockaddr *)&dst,sizeof(dst));send_errno=errno;
    }
    close(fd);
    usleep(50000);
    if(nf_ipfw_backend_ps5_rule_counter(backend,rule,&after,&after_bytes)!=0||
       nf_ipfw_backend_ps5_rule_counter(backend,backend->table.lookup_number,&table_after,&table_after_bytes)!=0||
       nf_ipfw_backend_ps5_rule_counter(backend,NF_IPFW_RULE_MAX,&allow_after,&allow_after_bytes)!=0)return -1;
    const char *path=sent<0?"SEND_REJECTED":
                     after>before?"SHADOW_DENY":
                     table_after>table_before?"TABLE_DENY":
                     allow_after>allow_before?"DEFAULT_ALLOW":
                     "NO_OWNED_RULE";
    nf_log_printf("[nanofirewall] QUALIFICATION_SELFPROBE family=%s target=%s rule=%u send-rc=%lld send-errno=%d shadow=%llu->%llu table-out=%llu->%llu allow-out=%llu->%llu path=%s verdict=%s\n",
                  af==AF_INET?"IPv4":"IPv6",ip,(unsigned)rule,(long long)sent,send_errno,
                  (unsigned long long)before,(unsigned long long)after,
                  (unsigned long long)table_before,(unsigned long long)table_after,
                  (unsigned long long)allow_before,(unsigned long long)allow_after,path,
                  sent<0?"SEND_REJECTED_BEFORE_IPFW":
                  (after>before||table_after>table_before)?"DENY_EFFECT_OBSERVED":
                  allow_after>allow_before?"ADDRESS_DENY_MISSED":
                  "PACKET_BYPASSED_OWNED_CHAIN");
    if(sent<0)return 3;
    if(after>before||table_after>table_before)return 0;
    return allow_after>allow_before?2:1;
}

typedef struct {
    int tried4,tried6;
    int result4,result6;
} nf_qualification_probe;


typedef struct {
    int tried4,tried6;
    int sent4,sent6;
    int errno4,errno6;
} nf_selective_send_probe;

static int selective_send_one(const nf_cidr *target,int *saved_errno) {
    if(saved_errno)*saved_errno=0;
    if(!target)return -1;
    int af=target->family==NF_RULE_AF_IPV4?AF_INET:
           target->family==NF_RULE_AF_IPV6?AF_INET6:0;
    if(!af||target->prefix_length!=(af==AF_INET?32u:128u))return -1;
    int fd=socket(af,SOCK_DGRAM,IPPROTO_UDP);
    if(fd<0){if(saved_errno)*saved_errno=errno;return -1;}
    unsigned char payload=0x52u;
    ssize_t sent=-1;errno=0;
    if(af==AF_INET){
        struct sockaddr_in dst={0};dst.sin_family=AF_INET;dst.sin_port=htons(443);
        memcpy(&dst.sin_addr,target->address,4);
        sent=sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT,
                    (const struct sockaddr *)&dst,sizeof(dst));
    }else{
        struct sockaddr_in6 dst={0};dst.sin6_family=AF_INET6;dst.sin6_port=htons(443);
        memcpy(&dst.sin6_addr,target->address,16);
        sent=sendto(fd,&payload,sizeof(payload),MSG_DONTWAIT,
                    (const struct sockaddr *)&dst,sizeof(dst));
    }
    int e=errno;close(fd);
    if(saved_errno)*saved_errno=e;
    return sent==(ssize_t)sizeof(payload)?1:sent<0?0:-1;
}

static size_t selective_probe_targets_from_table(
        const nf_cidr *entries,size_t count,nf_cidr out[2],
        int *need4,int *need6) {
    if(need4)*need4=0;if(need6)*need6=0;
    if(!entries||!out)return 0;
    size_t used=0;
    for(size_t i=0;i<count&&used<2u;++i){
        const nf_cidr *src=&entries[i];
        unsigned bits=src->family==NF_RULE_AF_IPV4?32u:
                      src->family==NF_RULE_AF_IPV6?128u:0u;
        if(!bits||!src->prefix_length||src->prefix_length>bits)continue;
        int *needed=src->family==NF_RULE_AF_IPV4?need4:need6;
        if(!needed||*needed)continue;
        nf_cidr host=*src;
        host.prefix_length=(uint8_t)bits;
        if(src->prefix_length<bits) {
            size_t bytes=bits/8u;
            host.address[bytes-1u]|=1u;
        }
        out[used++]=host;
        *needed=1;
    }
    return used;
}

static int selective_send_probe_targets(const nf_cidr *targets,size_t count,
                                        int need4,int need6,
                                        nf_selective_send_probe *out,
                                        const char *phase) {
    if(!out)return -1;
    *out=(nf_selective_send_probe){0};
    for(size_t i=0;i<count&&((!need4||!out->tried4)||(!need6||!out->tried6));++i){
        const nf_cidr *c=&targets[i];
        if(need4&&!out->tried4&&c->family==NF_RULE_AF_IPV4&&c->prefix_length==32u){
            out->tried4=1;out->sent4=selective_send_one(c,&out->errno4);
        }else if(need6&&!out->tried6&&c->family==NF_RULE_AF_IPV6&&c->prefix_length==128u){
            out->tried6=1;out->sent6=selective_send_one(c,&out->errno6);
        }
    }
    nf_log_printf("[nanofirewall] SELECTIVE_ROUTE_PROBE phase=%s ipv4=%s rc4=%d errno4=%d ipv6=%s rc6=%d errno6=%d\n",
                  phase?phase:"unknown",
                  need4?(out->tried4?"TRIED":"NO_TARGET"):"NOT_REQUIRED",
                  out->sent4,out->errno4,
                  need6?(out->tried6?"TRIED":"NO_TARGET"):"NOT_REQUIRED",
                  out->sent6,out->errno6);
    if((need4&&!out->tried4)||(need6&&!out->tried6))return -1;
    return 0;
}

static int selective_probe_transition_ok(const nf_selective_send_probe *before,
                                         const nf_selective_send_probe *after,
                                         int need4,int need6) {
    if(!before||!after)return 0;
    int v4=!need4||(before->tried4&&after->tried4&&before->sent4==1&&
                    after->sent4==0&&nf_selective_probe_reject_errno(after->errno4));
    int v6=!need6||(before->tried6&&after->tried6&&before->sent6==1&&
                    after->sent6==0&&nf_selective_probe_reject_errno(after->errno6));
    return v4&&v6;
}

static int qualification_selfprobe(nf_ipfw_backend_ps5 *backend,
                                   nf_qualification_probe *detail) {
    if(detail)*detail=(nf_qualification_probe){0,0,-1,-1};
    if(!backend||!backend->qualification_shadows_installed)return -1;
    int tried4=0,tried6=0,ok4=-1,ok6=-1;
    for(size_t i=0;i<backend->qualification_shadow_count&&(!tried4||!tried6);++i){
        nf_rule_family f=backend->qualification_shadow_targets[i].family;
        if(f==NF_RULE_AF_IPV4&&!tried4){tried4=1;ok4=qualification_selfprobe_one(backend,i);}
        else if(f==NF_RULE_AF_IPV6&&!tried6){tried6=1;ok6=qualification_selfprobe_one(backend,i);}
    }
    if(detail){
        detail->tried4=tried4;detail->tried6=tried6;
        detail->result4=ok4;detail->result6=ok6;
    }
    nf_log_printf("[nanofirewall] QUALIFICATION_SELFPROBE_SUMMARY ipv4=%s ipv6=%s interpretation=%s\n",
                  !tried4?"NO_TARGET":ok4==3?"SEND_REJECTED":ok4==0?"BLOCKED_BY_OWNED_DENY":ok4==2?"FELL_THROUGH_TO_ALLOW":ok4>0?"BYPASSED_OWNED_CHAIN":"ERROR",
                  !tried6?"NO_TARGET":ok6==3?"SEND_REJECTED":ok6==0?"BLOCKED_BY_OWNED_DENY":ok6==2?"FELL_THROUGH_TO_ALLOW":ok6>0?"BYPASSED_OWNED_CHAIN":"ERROR",
                  ((tried4?ok4==3:1)&&(tried6?ok6==3:1)&&(tried4||tried6))?"OUTBOUND_SEND_REJECT_OBSERVED":
                  (ok4==0||ok6==0)?"IPFW_DENY_EFFECT_OBSERVED":
                  (ok4==2||ok6==2)?"IPFW_CHAIN_SEEN_BUT_ADDRESS_DENY_MISSED":
                  "IPFW_OWNED_CHAIN_NOT_OBSERVED");
    if((tried4?ok4==3:1)&&(tried6?ok6==3:1)&&(tried4||tried6))return 3;
    if(ok4==0||ok6==0)return 0;
    if(ok4==2||ok6==2)return 2;
    return (tried4||tried6)?1:-1;
}

static int collect_route_wrapper(void *opaque,
                                 nf_runtime_snapshot *snapshot) {
    app_context *app = opaque;
    int rc = nf_ps5_collect_snapshot(&app->snapshot, snapshot);
    if (!app->snapshot_reported || rc != app->last_snapshot_result) {
        if (rc == 0)
            printf("[nanofirewall] snapshot=OK routes=%zu interfaces=%zu addresses=%zu ipv4=%u ipv6=%u multiple_fibs=%u\n",
                   snapshot->route_count, app->snapshot.interface_count,
                   app->snapshot.address_count, (unsigned)snapshot->env.ipv4_active,
                   (unsigned)snapshot->env.ipv6_active,
                   (unsigned)snapshot->env.multiple_routing_domains);
        else
            printf("[nanofirewall] snapshot=FAILED errno=%d\n", errno);
        app->snapshot_reported = 1;
        app->last_snapshot_result = rc;
    }
    return rc;
}

static int collect_packet_wrapper(void *opaque,
                                  nf_packet_snapshot *snapshot) {
    app_context *app = opaque;
    nf_runtime_snapshot route_snapshot;
    memset(&route_snapshot, 0, sizeof(route_snapshot));
    if (nf_ps5_collect_packet_scope(&app->snapshot, &route_snapshot) != 0) {
        /*
         * allow_internet_except materialization never consumes LAN/local
         * routes: default policy is ALLOW and only explicit deny CIDRs are
         * added. Do not disable the firewall because an unrelated PF_ROUTE
         * entry is not decodable. Other modes keep strict topology handling.
         */
        if (app->snapshot.config.mode == NF_MODE_ALLOW_INTERNET_EXCEPT) {
            static int reported;
            if (!reported) {
                nf_log_puts("[nanofirewall] WARNING packet-scope=UNAVAILABLE mode=allow_internet_except action=CONTINUE_WITHOUT_LOCAL_ROUTE_RULES");
                reported = 1;
            }
            snapshot->routes = app->snapshot.routes;
            snapshot->details = app->snapshot.details;
            snapshot->route_count = 0;
            return 0;
        }
        return -1;
    }
    snapshot->routes = route_snapshot.routes;
    snapshot->details = app->snapshot.details;
    snapshot->route_count = route_snapshot.route_count;
    return 0;
}


static int publish_route_wrapper(void *opaque,
                                 nf_controller_state state,
                                 nf_runtime_result reason,
                                 uint64_t sequence) {
    app_context *app = opaque;
    int rc = nf_ps5_publish_status(
        &app->status, state, reason, sequence);
    if (rc != 0) {
        nf_ps5_status_remove(&app->status);
        if (sequence == 1 || sequence % 40 == 0)
            puts("[nanofirewall] status=publish-failed");
        return rc;
    }
    if (sequence == 1 || sequence % 40 == 0 || app->last_reason != (unsigned)reason || app->last_state != (unsigned)state)
        printf("[nanofirewall] backend=route state=%s runtime=%s sequence=%llu\n",
           nf_controller_state_name(state),
           nf_runtime_result_name(reason),
           (unsigned long long)sequence);
    app->last_reason = (unsigned)reason;
    app->last_state = (unsigned)state;
    return 0;
}

static const char *status_policy_name(nf_status_policy_kind kind){
    switch(kind){
    case NF_STATUS_POLICY_ROUTE_ISOLATION_V1:return "ROUTE_ISOLATION_V1";
    case NF_STATUS_POLICY_PACKET_FILTER_V1:return "PACKET_FILTER_V1";
    case NF_STATUS_POLICY_NATIVE_SELECTIVE_V1:return "NATIVE_SELECTIVE_V1";
    default:return "NONE";
    }
}

static int publish_packet_status(app_context *app,
                                 nf_packet_runtime_result result,
                                 const nf_packet_runtime *runtime,
                                 uint64_t sequence,
                                 nf_status_policy_kind assurance) {
    nf_controller_state state = NF_STATE_DEGRADED;
    nf_status_policy_kind published = NF_STATUS_POLICY_NONE;
    if (result == NF_PACKET_RUNTIME_RESTORED) {
        state = NF_STATE_RESTORED;
    } else if (result == NF_PACKET_RUNTIME_OK &&
               runtime->tx_session.state == NF_IPFW_TX_VERIFIED) {
        int assurance_verified =
            assurance == NF_STATUS_POLICY_ROUTE_ISOLATION_V1 ||
            assurance == NF_STATUS_POLICY_NATIVE_SELECTIVE_V1 ||
            (assurance == NF_STATUS_POLICY_PACKET_FILTER_V1 &&
             nf_ipfw_qualification_allows_runtime(
                 nf_ipfw_qualification_current(),13,60));
        if(assurance_verified){
            state = NF_STATE_VERIFIED;
            published = assurance;
        }
    }

    int rc = nf_ps5_publish_status_kind(
        &app->status, state, published, sequence);
    if (rc != 0) {
        nf_ps5_status_remove(&app->status);
        return -1;
    }

    if(sequence==1||sequence%40==0||result!=NF_PACKET_RUNTIME_OK)
        printf("[nanofirewall] backend=ipfw state=%s assurance=%s runtime=%s generation=%llu sequence=%llu\n",
           nf_controller_state_name(state),status_policy_name(published),
           nf_packet_runtime_result_name(result),
           (unsigned long long)runtime->tx_session.generation,
           (unsigned long long)sequence);
    return 0;
}

static int stub_remove(void *ctx,
                       const nf_route *route,
                       nf_restore_token *token) {
    (void)ctx;
    (void)route;
    if (token)
        memset(token, 0, sizeof(*token));
    return NF_REMOVE_FAILED_NO_CHANGE;
}

static int stub_restore(void *ctx,
                        const nf_restore_token *token) {
    (void)ctx;
    (void)token;
    return -1;
}

static int stub_verify(void *ctx) {
    (void)ctx;
    return -1;
}

static void sleep_ms(uint32_t milliseconds) {
    while(g_running && milliseconds) {
        (void)check_power_stop();
        if(!g_running) break;
        uint32_t step=milliseconds>100u?100u:milliseconds;
        struct timespec requested={.tv_sec=0,.tv_nsec=(long)step*1000000L};
        while(g_running && nanosleep(&requested,&requested)!=0) {
            if(errno!=EINTR)return;
        }
        (void)check_power_stop();
        milliseconds-=step;
    }
}
/* Worker waits never depend on the signal flag or on a working clock.
 * The worker publishes done only after its network and file operations. */
static int wait_worker_done(const atomic_int *done) {
    for(unsigned elapsed=0;elapsed<NF_STOP_WORKER_WAIT_MS;elapsed+=25u) {
        if(atomic_load_explicit(done,memory_order_acquire))return 1;
        struct timespec delay={.tv_sec=0,.tv_nsec=25000000L};
        (void)nanosleep(&delay,NULL);
    }
    return atomic_load_explicit(done,memory_order_acquire);
}

typedef struct {
    pthread_t thread;
    int running,result;
    atomic_int done;
    nf_mode mode;
    nf_https_context https;
    char *bytes;
    size_t size;
} update_job;
static void *update_worker(void *opaque) {
    update_job *job=opaque;
    char *local=NULL,*fresh=NULL;size_t len=0,bytes=0;
    int rc=-1;
    job->https.stage="local-read";
    if(nf_ps5_read_base(job->mode,&local,&len)==0)
        rc=nf_db_fetch_update(job->mode,local,len,nf_https_fetch,&job->https,&fresh,&bytes);
    else job->https.sys_error=errno;
    free(local);
    job->bytes=fresh;job->size=bytes;job->result=rc;
    atomic_store_explicit(&job->done,1,memory_order_release);
    return NULL;
}
static void emit_rejected_rule(void *ctx,const nf_ipfw_plan_rule *r,uint64_t packets,uint64_t bytes) {
    char destination[INET6_ADDRSTRLEN+8]="any",source[INET6_ADDRSTRLEN+8]="any",port[32]="any";
    unsigned direction=0,protocol=0;
    for(size_t i=0;i<r->op_count;++i){
        const nf_ipfw_plan_op *op=&r->ops[i];
        if(op->opcode==NF_IPFW_OP_DIRECTION)direction=op->value.direction;
        if(op->opcode==NF_IPFW_OP_PROTOCOL)protocol=op->value.protocol;
        if(op->opcode==NF_IPFW_OP_DESTINATION_PORT&&!op->value.ports.any)
            snprintf(port,sizeof(port),"%u-%u",(unsigned)op->value.ports.first,(unsigned)op->value.ports.last);
        if(op->opcode==NF_IPFW_OP_DESTINATION||op->opcode==NF_IPFW_OP_SOURCE){
            const nf_cidr *ip=&op->value.cidr;
            char a[INET6_ADDRSTRLEN];
            if(!ip->any&&inet_ntop(ip->family==NF_RULE_AF_IPV4?AF_INET:AF_INET6,ip->address,a,sizeof(a)))
                snprintf(op->opcode==NF_IPFW_OP_DESTINATION?destination:source,sizeof(destination),"%s/%u",a,(unsigned)ip->prefix_length);
        }
    }
    const nf_ipfw_backend_ps5 *backend=ctx;
    int table_match=backend&&backend->table.count&&
        (r->rule_number==backend->table.lookup_number||r->rule_number==backend->table.lookup_number+1u);
    if(table_match){
        if(direction==NF_DIR_IN)snprintf(source,sizeof(source),"IP_TABLE");
        else snprintf(destination,sizeof(destination),"IP_TABLE");
    }
    nf_reject_log_printf("DENY_COUNTER rule=%u direction=%s protocol_rule=%u src_rule=%s dst_rule=%s dst_port_rule=%s match=%s packets_delta=%llu bytes_delta=%llu",
        (unsigned)r->rule_number,direction==NF_DIR_OUT?"OUT":direction==NF_DIR_IN?"IN":"ANY",protocol,source,destination,port,
        table_match?"IP_TABLE_AGGREGATE":r->is_default?"DEFAULT_POLICY":"EXPLICIT_RULE",
        (unsigned long long)packets,(unsigned long long)bytes);
}

static void record_packet_evidence(unsigned bits,unsigned *state,const char *source){
    if(!state)return;
    unsigned before=*state;
    unsigned fresh=bits&~before;
    if(fresh&NF_KERNEL_EVIDENCE_ALLOW)
        nf_log_printf("[nanofirewall] HARDWARE_TRAVERSAL_VERIFIED source=%s; owned IPFW rule counter/log observed\n",source);
    if(fresh&NF_KERNEL_EVIDENCE_BLOCK)
        nf_log_printf("[nanofirewall] HARDWARE_BLOCK_PATH_VERIFIED source=%s; owned DENY rule counter/log observed\n",source);
    unsigned after=before|bits;
    if((after&(NF_KERNEL_EVIDENCE_ALLOW|NF_KERNEL_EVIDENCE_BLOCK))==
             (NF_KERNEL_EVIDENCE_ALLOW|NF_KERNEL_EVIDENCE_BLOCK) &&
       (before&(NF_KERNEL_EVIDENCE_ALLOW|NF_KERNEL_EVIDENCE_BLOCK))!=
             (NF_KERNEL_EVIDENCE_ALLOW|NF_KERNEL_EVIDENCE_BLOCK)){
        nf_log_puts("[nanofirewall] HARDWARE_SAMPLE_ALLOW_AND_BLOCK_VERIFIED; owned IPFW ALLOW and DENY paths both observed; global hook coverage still NOT_PROVEN");
        nf_reject_log_printf("HARDWARE_SAMPLE_ALLOW_AND_BLOCK_VERIFIED source=%s global_hook_coverage=NOT_PROVEN",source);
    }
    *state=after;
}
static int sample_reject_counters(nf_ipfw_backend_ps5 *backend,
                                  const nf_packet_runtime *runtime,
                                  nf_reject_tracker *tracker,
                                  unsigned *packet_evidence) {
    nf_reject_summary stats;
    int rc=nf_ipfw_backend_ps5_reject_sample(
        backend,&runtime->active_plan,runtime->tx_session.generation,
        tracker,emit_rejected_rule,backend,&stats);
    if(rc==0) {
        if(stats.baseline_reset)
            nf_reject_log_printf("COUNTER_BASELINE generation=%llu; interval coverage begins now",
                (unsigned long long)runtime->tx_session.generation);
        unsigned evidence=(stats.accepted_packets_total?NF_KERNEL_EVIDENCE_ALLOW:0u)|
                          (stats.blocked_packets_total?NF_KERNEL_EVIDENCE_BLOCK:0u);
        if(evidence)record_packet_evidence(evidence,packet_evidence,"IPFW_COUNTERS");
        if(stats.baseline_reset||stats.rebased_rules||stats.packets||stats.bytes||stats.accepted_packets||stats.accepted_bytes)
        nf_reject_log_printf("STATS generation=%llu blocked_packets_delta=%llu blocked_bytes_delta=%llu matched_rules=%zu active_rules=%zu baseline_reset=%d accepted_packets_delta=%llu accepted_bytes_delta=%llu default_allow_packets_delta=%llu default_allow_bytes_delta=%llu rebased_rules=%zu blocked_packets_total=%llu blocked_bytes_total=%llu accepted_packets_total=%llu accepted_bytes_total=%llu",
            (unsigned long long)runtime->tx_session.generation,
            (unsigned long long)stats.packets,
            (unsigned long long)stats.bytes,
            stats.matched,
            backend->table.fixed.count+(backend->table.count?2u:0u),
            stats.baseline_reset,
            (unsigned long long)stats.accepted_packets,
            (unsigned long long)stats.accepted_bytes,
            (unsigned long long)stats.default_allow_packets,
            (unsigned long long)stats.default_allow_bytes,
            stats.rebased_rules,
            (unsigned long long)stats.blocked_packets_total,
            (unsigned long long)stats.blocked_bytes_total,
            (unsigned long long)stats.accepted_packets_total,
            (unsigned long long)stats.accepted_bytes_total);
        if(stats.rebased_rules&&stats.blocked_packets_total)
            nf_reject_log_printf("DENY_TOTAL packets=%llu bytes=%llu; cumulative kernel evidence, not new rejection events",
                (unsigned long long)stats.blocked_packets_total,
                (unsigned long long)stats.blocked_bytes_total);
    }
    return rc;
}
typedef struct {
    nf_rule_family family;
    uint8_t address[16];
    char text[INET6_ADDRSTRLEN];
} nf_target_probe_ip;

static int diagnostic_target_coverage(nf_ipfw_backend_ps5 *backend,nf_target_probe_ip *chosen){
    static const char *const hosts[]={"playstation.com","www.playstation.com"};
    int matches=0,misses=0,resolved=0;
    if(chosen)memset(chosen,0,sizeof(*chosen));
    for(size_t h=0;h<sizeof(hosts)/sizeof(hosts[0]);++h){
        const uint16_t types[]={1u,28u};
        for(size_t t=0;t<2u;++t){
            nf_dns_resolution r={0};
            if(nf_ps5_local_dns_fallback_all(hosts[h],types[t],&r,network_worker_stopping,NULL)!=0){
                nf_log_printf("[nanofirewall] TARGET_COVERAGE host=%s qtype=%s resolver=bounded-fallback result=NO_ADDRESS\n",
                              hosts[h],types[t]==1u?"A":"AAAA");
                continue;
            }
            ++resolved;
            for(size_t i=0;i<r.count;++i){
                nf_cidr c={0};
                c.family=r.families[i];
                c.prefix_length=c.family==NF_RULE_AF_IPV4?32u:c.family==NF_RULE_AF_IPV6?128u:0u;
                if(!c.prefix_length)continue;
                memcpy(c.address,r.addresses[i],c.family==NF_RULE_AF_IPV4?4u:16u);
                int present=nf_ipfw_backend_ps5_table_contains(backend,&c);
                char text[INET6_ADDRSTRLEN]={0};
                int af=c.family==NF_RULE_AF_IPV4?AF_INET:AF_INET6;
                const void *src=c.address;
                if(!inet_ntop(af,src,text,sizeof(text)))strcpy(text,"?");
                nf_log_printf("[nanofirewall] TARGET_COVERAGE host=%s ip=%s family=%u table=%s\n",
                              hosts[h],text,(unsigned)c.family,present==1?"MATCH":present==0?"MISS":"ERROR");
                if(present==1){
                    ++matches;
                    if(chosen&&chosen->family==NF_RULE_AF_ANY&&c.family==NF_RULE_AF_IPV4){
                        chosen->family=c.family;memcpy(chosen->address,c.address,4);strncpy(chosen->text,text,sizeof(chosen->text)-1);
                    }
                }else if(present==0)++misses;
            }
        }
    }
    nf_log_printf("[nanofirewall] TARGET_COVERAGE_SUMMARY resolved_queries=%d matches=%d misses=%d verdict=%s\n",
                  resolved,matches,misses,misses?"INCOMPLETE":matches?"COVERED_SAMPLE":"NO_EVIDENCE");
    return matches>0&&!misses?1:misses?0:-1;
}

typedef struct {
    uint64_t shadow_packets;
    uint64_t lookup_packets;
    uint64_t default_packets;
    int valid;
} nf_qualification_counter_state;

static int qualification_counter_sample(nf_ipfw_backend_ps5 *backend,nf_qualification_counter_state *state){
    if(!backend||!state||!backend->live||!backend->table.count)return -1;
    uint64_t shadow=0,lookup=0,def=0,bytes=0;
    if(backend->qualification_shadows_installed){
        for(size_t i=0;i<backend->qualification_shadow_count;++i){
            uint64_t p=0,b=0;
            if(nf_ipfw_backend_ps5_rule_counter(backend,backend->qualification_shadow_rules[i],&p,&b)!=0)return -1;
            shadow+=p;
        }
    }
    if(nf_ipfw_backend_ps5_rule_counter(backend,backend->table.lookup_number,&lookup,&bytes)!=0||
       nf_ipfw_backend_ps5_rule_counter(backend,NF_IPFW_RULE_MAX,&def,&bytes)!=0)return -1;
    if(!state->valid){
        state->shadow_packets=shadow;state->lookup_packets=lookup;state->default_packets=def;state->valid=1;
        nf_log_printf("[nanofirewall] QUALIFICATION_TRAFFIC_BASELINE shadows=%zu shadow-packets=%llu lookup-packets=%llu default-packets=%llu\n",
                      backend->qualification_shadows_installed?backend->qualification_shadow_count:0u,
                      (unsigned long long)shadow,(unsigned long long)lookup,(unsigned long long)def);
        return 0;
    }
    uint64_t sd=shadow>=state->shadow_packets?shadow-state->shadow_packets:0;
    uint64_t ld=lookup>=state->lookup_packets?lookup-state->lookup_packets:0;
    uint64_t dd=def>=state->default_packets?def-state->default_packets:0;
    /*
     * Report negative observations as well: with an allow-by-default
     * policy, a silent counter journal could mask that NO packet has
     * reached any owned IPFW rule. Counter silence alone does not prove
     * the destination was requested or that the platform bypassed IPFW.
     */
    const char *verdict=sd?"DIRECT_DENY_OBSERVED":ld?"TABLE_DENY_OBSERVED":
                        dd?"DEFAULT_ALLOW_OBSERVED":"NO_RULE_TRAFFIC_OBSERVED";
    nf_log_printf("[nanofirewall] QUALIFICATION_TRAFFIC shadow-delta=%llu lookup-delta=%llu default-delta=%llu shadow-total=%llu lookup-total=%llu default-total=%llu verdict=%s page-request=NOT_OBSERVED global-hook-coverage=NOT_PROVEN\n",
                  (unsigned long long)sd,(unsigned long long)ld,(unsigned long long)dd,
                  (unsigned long long)shadow,(unsigned long long)lookup,(unsigned long long)def,verdict);
    nf_reject_log_printf("QUALIFICATION_TRAFFIC shadow_delta=%llu lookup_delta=%llu default_delta=%llu verdict=%s page_request=NOT_OBSERVED global_hook_coverage=NOT_PROVEN",
                         (unsigned long long)sd,(unsigned long long)ld,(unsigned long long)dd,verdict);
    state->shadow_packets=shadow;state->lookup_packets=lookup;state->default_packets=def;
    return 0;
}

static int priority_cidr_order(const void *left,const void *right){
    const nf_cidr *a=left,*b=right;
    if(a->family!=b->family)return a->family<b->family?-1:1;
    int r=memcmp(a->address,b->address,16);
    if(r)return r;
    return (a->prefix_length>b->prefix_length)-(a->prefix_length<b->prefix_length);
}
static int priority_cidr_contains(const nf_cidr *a,const nf_cidr *b){
    if(a->family!=b->family||a->prefix_length>b->prefix_length)return 0;
    size_t bytes=a->prefix_length/8u;unsigned rem=a->prefix_length%8u;
    if(memcmp(a->address,b->address,bytes))return 0;
    return !rem||!((a->address[bytes]^b->address[bytes])&(0xffu<<(8u-rem)));
}
static int refresh_priority_denies(nf_cidr **entries,size_t *count,nf_cidr *probe_targets,size_t *probe_count){
    if(!entries||!count||(*count&&!*entries)||(probe_targets&&!probe_count)||(!probe_targets&&probe_count))return -1;
    if(probe_count)*probe_count=0;
    nf_cidr fresh[sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0])*
                  NF_DYNAMIC_IP_PER_DOMAIN_MAX*2u];
    size_t fresh_count=0,resolved_names=0;
    for(size_t h=0;h<sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]);++h){
        int name_resolved=0;
        const uint16_t types[2]={1u,28u};
        for(size_t t=0;t<2u;++t){
            nf_dns_resolution r={0};
            if(nf_ps5_local_dns_fallback_all(nf_priority_deny_names[h],types[t],&r,
                                             network_worker_stopping,NULL)!=0)continue;
            for(size_t i=0;i<r.count;++i){
                nf_rule_family family=r.families[i];
                if(!nf_public_ip(family,r.addresses[i]))continue;
                nf_cidr c={0};c.family=family;
                c.prefix_length=family==NF_RULE_AF_IPV4?32u:family==NF_RULE_AF_IPV6?128u:0u;
                if(!c.prefix_length)continue;
                memcpy(c.address,r.addresses[i],family==NF_RULE_AF_IPV4?4u:16u);
                if(probe_targets&&probe_count){
                    int duplicate=0;
                    size_t bytes=family==NF_RULE_AF_IPV4?4u:16u;
                    for(size_t j=0;j<*probe_count&&!duplicate;++j)
                        duplicate=probe_targets[j].family==c.family&&
                                  probe_targets[j].prefix_length==c.prefix_length&&
                                  !memcmp(probe_targets[j].address,c.address,bytes);
                    /* Diagnostic shadow capacity never aborts deny-table refresh. */
                    if(!duplicate&&*probe_count<NF_IPFW_QUAL_SHADOW_MAX)
                        probe_targets[(*probe_count)++]=c;
                }
                int covered=0;
                for(size_t j=0;j<*count&&!covered;++j)covered=priority_cidr_contains(&(*entries)[j],&c);
                for(size_t j=0;j<fresh_count&&!covered;++j)covered=priority_cidr_contains(&fresh[j],&c);
                if(!covered){
                    if(fresh_count>=sizeof(fresh)/sizeof(fresh[0]))return -1;
                    fresh[fresh_count++]=c;
                }
                name_resolved=1;
            }
        }
        if(name_resolved)++resolved_names;
    }
    if(!fresh_count){
        nf_log_printf("[nanofirewall] priority-startup-refresh=NO_NEW_IP resolved-names=%zu names=%zu shadow-targets=%zu\n",
                      resolved_names,sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]),
                      probe_count?*probe_count:0u);
        return 0;
    }
    if(*count>NF_CIDR_TABLE_MAX_ENTRIES-fresh_count){
        nf_log_printf("[nanofirewall] priority-startup-refresh=CAPACITY current=%zu fresh=%zu ceiling=%u\n",
                      *count,fresh_count,(unsigned)NF_CIDR_TABLE_MAX_ENTRIES);
        return -1;
    }
    nf_cidr *merged=realloc(*entries,(*count+fresh_count)*sizeof(**entries));
    if(!merged)return -1;
    memcpy(merged+*count,fresh,fresh_count*sizeof(*fresh));
    size_t total=*count+fresh_count;
    qsort(merged,total,sizeof(*merged),priority_cidr_order);
    size_t out=0;
    for(size_t i=0;i<total;++i){
        if(out&&priority_cidr_order(&merged[out-1u],&merged[i])==0)continue;
        merged[out++]=merged[i];
    }
    *entries=merged;*count=out;
    nf_log_printf("[nanofirewall] priority-startup-refresh=OK names=%zu resolved-names=%zu added=%zu table-entries=%zu shadow-targets=%zu\n",
                  sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]),
                  resolved_names,fresh_count,*count,probe_count?*probe_count:0u);
    return 0;
}

static const char *runtime_mode_name(nf_mode mode) {
    switch(mode) {
    case NF_MODE_OBSERVE: return "observe";
    case NF_MODE_NO_INTERNET: return "no_internet";
    case NF_MODE_BLOCK_INTERNET_EXCEPT: return "block_internet_except";
    case NF_MODE_ALLOW_INTERNET_EXCEPT: return "allow_internet_except";
    case NF_MODE_RULES: return "rules";
    default: return "unknown";
    }
}
static int run_packet_runtime(
    app_context *app,
    nf_firewall_policy *policy,
    const nf_firmware_version *firmware, int safeguard_mode) {
    const nf_ipfw_qualification_profile *qualification =
        nf_ipfw_qualification_current();
    if(check_power_stop() || !g_running) return 0;

    int qualified=nf_ipfw_qualification_allows_runtime(qualification,firmware->major,firmware->minor);
    nf_status_policy_kind status_assurance =
        qualified ? NF_STATUS_POLICY_PACKET_FILTER_V1 : NF_STATUS_POLICY_NONE;
    if (!qualified && !nf_ipfw_allows_manual_resident()) {
        printf("[nanofirewall] ERROR stage=backend-admission backend=ipfw mode=%s firmware=%u.%02u qualified=%d manual-mode-supported=%d; filter not activated; exit=11\n",
               runtime_mode_name(policy->runtime.mode),(unsigned)firmware->major,
               (unsigned)firmware->minor,qualified,
               nf_ipfw_allows_manual_resident());
        puts("[nanofirewall] INFO manual IPFW admission is firmware-agnostic; runtime capability/readback gates still apply");
        return 11;
    }


    printf("[nanofirewall] INFO stage=backend-admission backend=ipfw mode=%s profile=%s packet-effects=%s\n",
           runtime_mode_name(policy->runtime.mode),qualified?"qualified":"manual-unqualified",
           qualified?"qualified-profile":"NOT_VERIFIED");
    log_network_context();
    /*
     * Default and IP-table rules do not name a network interface. If the
     * platform routes IPv4/IPv6 over Wi-Fi, Ethernet, or switches between
     * them, the generated IP policy is unchanged. This describes our
     * rule predicates, NOT a guarantee that PS5 packets traverse IPFW.
     */
    if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT||
       policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT)
        nf_log_printf("[nanofirewall] ipfw-interface-policy mode=%s generated-default-and-table=ANY_INTERFACE ipv4=IN_SCOPE ipv6=IN_SCOPE interface-name-assumptions=NONE actual-packet-interception=NOT_PROVEN\n",
                      runtime_mode_name(policy->runtime.mode));
    if(check_power_stop()||!g_running)return 0;

    /* Re-evaluate the interfaces after DNS table preparation has not yet
     * begun; this is strictly an identity census, not an ifconfig reset. */
    if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT||
       policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT){
        int check=nf_ps5_network_interfaces_poll(&app->snapshot,&app->interface_signature);
        if(check<0){
            nf_log_puts("[nanofirewall] interface-preflight=REFUSED reason=LIVE_INTERFACE_CENSUS_FAILED; no IPFW mutation");
            return 19;
        }
        nf_log_printf("[nanofirewall] interface-preflight=READY mode=%s refreshed=%u live-interface-map=CAPTURED packet-hooks=UNQUALIFIED\n",
                      runtime_mode_name(policy->runtime.mode),(unsigned)(check>0));
    }

    nf_filter_backend_caps effective_caps =
        qualified?qualification->filter_caps:nf_ipfw_manual_caps();
    /* Numeric interface constraints are not encoded by this native backend.
     * Reject them explicitly before opening or mutating the backend. */
    effective_caps.capabilities &= ~NF_FILTER_CAP_INTERFACE;
    nf_filter_compile_result supported=nf_filter_policy_supported(&policy->filters,&effective_caps);
    if(supported!=NF_FILTER_COMPILE_OK){
        printf("[nanofirewall] ERROR stage=policy-preflight mode=%s reason=%s; filter NOT_ACTIVE exit=14\n",
               runtime_mode_name(policy->runtime.mode),nf_filter_compile_result_name(supported));
        return 14;
    }

    nf_ipfw_backend_ps5 backend;
    memset(&backend, 0, sizeof(backend));
    backend.fd = -1;
    nf_route_containment_ps5 route_guard;
    memset(&route_guard,0,sizeof(route_guard));
    int route_guard_open=0,route_guard_active=0;
    nf_selective_route_ps5 selective_routes;
    memset(&selective_routes,0,sizeof(selective_routes));
    selective_routes.fd=-1;
    int selective_preflight_open=0;
    nf_native_selective_route_ps5 native_selective;
    memset(&native_selective,0,sizeof(native_selective));
    int selective_route_open=0,selective_route_active=0;
    nf_ipfw_backend_result opened =
        nf_ipfw_backend_ps5_open(
            &backend, qualification,
            firmware->major, firmware->minor);
    if (opened != NF_IPFW_BACKEND_OK) {
        printf("[nanofirewall] ipfw-backend=%s\n",
               nf_ipfw_backend_result_name(opened));
        return 13;
    }

    if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT){
        if(nf_ipfw_backend_ps5_request_link_hook(&backend,1)!=0)
            puts("[nanofirewall] link-hook=request-failed; continuing with L3 hooks only");
    }
    if(policy->runtime.debug){
        if(nf_kernel_trace_start()==0&&nf_ipfw_backend_ps5_enable_trace(&backend)==0)
            puts("[nanofirewall] native-log=READY source=IPFW_O_LOG/kern.msgbuf");
        else {nf_kernel_trace_stop();puts("[nanofirewall] native-log=UNAVAILABLE; counters only");}
    }

    nf_ipfw_tx_backend tx =
        nf_ipfw_backend_ps5_transaction_ops(&backend);
    nf_packet_runtime_ops ops = {
        .collect = collect_packet_wrapper,
        .dns_companion_available = NULL,
        .ctx = app,
    };

    nf_packet_runtime runtime;
    if (nf_packet_runtime_init(
            &runtime, policy, effective_caps, 1,
            &tx, &ops) != 0) {
        puts("[nanofirewall] packet-runtime=init-failed");
        nf_kernel_trace_stop();
        nf_ipfw_backend_ps5_close(&backend);
        return 14;
    }

    uint64_t startup_wall=(uint64_t)time(NULL),startup_mono=monotonic_ms();
    nf_cidr qualification_shadow_targets[NF_IPFW_QUAL_SHADOW_MAX]={{0}};
    size_t qualification_shadow_count=0;
    size_t custom_count=!safeguard_mode&&policy->domain_database_loaded?nf_policy_custom_count(policy):0;
    int custom_saved=1;
    if(custom_count){
        if(nf_ps5_load_custom(policy,startup_wall,startup_mono,&runtime.dynamic_ips)!=0){
            nf_dynamic_ipset_free(&runtime.dynamic_ips);
            nf_dynamic_ipset_init(&runtime.dynamic_ips);
            puts("[nanofirewall] custom-cache=invalid-or-unavailable; rebuilding eligible exact domains");
        }
        nf_custom_startup_report report={0};
        int resolved=nf_custom_startup_resolve(policy,&runtime.dynamic_ips,startup_mono,
                                              network_worker_stopping,NULL,&report);
        printf("[nanofirewall] custom-startup=%s eligible=%zu cached=%zu attempted=%zu resolved=%zu failed=%zu addresses=%zu\n",
               resolved==0?"OK":"PARTIAL_OR_FAILED",report.eligible,report.cached,
               report.attempted,report.resolved,report.failed,report.addresses);
        if(nf_ps5_save_custom(policy,startup_wall,monotonic_ms(),&runtime.dynamic_ips)!=0){
            custom_saved=0;
            puts("[nanofirewall] custom-cache=save-failed; using in-memory custom entries for this launch");
        }
    }
    if(policy->domain_database_loaded){
        puts(custom_count?
             "[nanofirewall] domain-runtime=OFFICIAL_IP_PLUS_STARTUP_CUSTOM_EXACT; no per-packet DNS":
             "[nanofirewall] domain-runtime=OFFICIAL_IP_ONLY; no per-packet DNS");
        nf_cidr *prepared=NULL;size_t prepared_count=0;nf_action prepared_action=NF_ACTION_DENY;
        if(!safeguard_mode&&custom_saved&&nf_ps5_load_or_prepare_active_table(
                policy,startup_wall,startup_mono,
                &prepared,&prepared_count,&prepared_action)==0){
            if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&prepared_action==NF_ACTION_DENY){
                if(refresh_priority_denies(&prepared,&prepared_count,
                                           qualification_shadow_targets,&qualification_shadow_count)!=0){
                    qualification_shadow_count=0;
                    puts("[nanofirewall] priority-startup-refresh=FAILED; static verified deny table retained");
                }
            }
            if(nf_packet_runtime_adopt_prepared_table(
                    &runtime,&prepared,prepared_count,prepared_action)!=0){
                free(prepared);
                puts("[nanofirewall] active-table=adopt-failed; compact in-memory fallback");
            }
        }else{
            puts(safeguard_mode ?
                "[nanofirewall] safeguard=PACKAGED_VERIFIED_CIDRS; materializing in memory; no disk table or optional DNS" :
                "[nanofirewall] active-table=unavailable-or-custom-unsaved; compact in-memory fallback");
        }
    }
    if(policy->runtime.debug&&qualification_shadow_count){
        int shadow_rc=nf_ipfw_backend_ps5_set_qualification_shadows(
            &backend,qualification_shadow_targets,qualification_shadow_count);
        nf_log_printf("[nanofirewall] qualification-shadow-request targets=%zu result=%s\n",
                      qualification_shadow_count,shadow_rc==0?"READY":"REFUSED");
        if(shadow_rc!=0)qualification_shadow_count=0;
    }
    uint64_t next_official_prepare=monotonic_ms()+30000u;
    uint64_t next_topology_poll=monotonic_ms()+5000u;
    uint64_t next_status=0;
    app->status.heartbeat_ms=2000u;
    static update_job update;
    atomic_init(&update.done,0);
    update.mode=policy->runtime.mode;
    update.https=(nf_https_context){.stop=network_worker_stopping,
        .use_nanodns=policy->runtime.update_use_nanodns};
    static nf_reject_tracker tracker;
    memset(&tracker,0,sizeof(tracker));
    nf_qualification_counter_state qualification_counters={0};
    uint64_t next_sample=0;
    const uint64_t counter_interval_ms=qualified?60000u:5000u;
    int counters_available=-1;
    unsigned packet_evidence=0;
    uint64_t sequence = 1;
    (void)check_power_stop();
    if(!g_running) {
        nf_packet_runtime_fini(&runtime);
        nf_kernel_trace_stop();
        nf_ipfw_backend_ps5_close(&backend);
        return 0;
    }
    /* DNS/startup preparation can overlap a Wi-Fi/Ethernet handover.
     * Refresh the identity map again immediately BEFORE any rule swap. */
    if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT||
       policy->runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT){
        int check=nf_ps5_network_interfaces_poll(&app->snapshot,&app->interface_signature);
        if(check<0){
            nf_log_puts("[nanofirewall] interface-preactivation=REFUSED reason=INCOMPLETE_INTERFACE_CENSUS; no IPFW mutation");
            nf_packet_runtime_fini(&runtime);
            nf_kernel_trace_stop();
            nf_ipfw_backend_ps5_close(&backend);
            return 19;
        }
        nf_log_printf("[nanofirewall] interface-preactivation=READY mode=%s refreshed=%u interface-names=DISCOVERED deny-routes=NOT_YET_INSTALLED\n",
                      runtime_mode_name(policy->runtime.mode),(unsigned)(check>0));
    }
    nf_packet_runtime_result result =
        nf_packet_runtime_start(&runtime, monotonic_ms());
    (void)check_power_stop();
    if(result==NF_PACKET_RUNTIME_OK && g_running){
        if(nf_ipfw_backend_ps5_activate(&backend)!=0)
            result=NF_PACKET_RUNTIME_APPLY_FAILED;
        else {
            result=nf_packet_runtime_tick(&runtime,monotonic_ms());
            if(result==NF_PACKET_RUNTIME_OK){
                printf("[nanofirewall] ipfw=ACTIVE_READBACK_OK native-rules=%zu table-entries=%zu; policy was staged before hook activation\n",backend.table.fixed.count+(backend.table.count?2u:0u),backend.table.count);
                printf("[nanofirewall] PACKET_EFFECT_NOT_VERIFIED ipv4-control=%s ipv6-control=%s link-control=%s; readback is not packet capture\n",
                       backend.enable_present[0]?"present":"absent",
                       backend.enable_present[1]?"present":"absent",
                       backend.link_hook_requested?
                           (backend.enable_present[2]?"present-enabled":"absent"):
                           "not-requested");
                puts("[nanofirewall] policy=STARTUP_ONLY; active rules frozen after activation");
                if(policy->runtime.mode==NF_MODE_NO_INTERNET){
                    if(nf_route_containment_ps5_open(&route_guard)!=0){
                        puts("[nanofirewall] ERROR route-containment=open-failed; no_internet requires IPFW+route containment");
                        puts("[nanofirewall] no_internet=NOT_ACTIVE reason=NO_VERIFIED_ROUTE_GUARD; default routes may still provide WAN access");
                        puts("[nanofirewall] route-containment diagnostic=READ_ONLY startup admission failure details follow");
                        nf_ps5_probe_snapshot_readonly(&app->snapshot);
                        int hook_restore=nf_ipfw_backend_ps5_deactivate(&backend);
                        nf_packet_runtime_result tx_restore=nf_packet_runtime_restore(&runtime);
                        nf_kernel_trace_stop();
                        nf_packet_runtime_fini(&runtime);
                        nf_ipfw_backend_ps5_close(&backend);
                        return hook_restore==0&&tx_restore==NF_PACKET_RUNTIME_RESTORED?15:16;
                    }
                    route_guard_open=1;
                    if(nf_route_containment_ps5_enforce(&route_guard)!=0){
                        puts("[nanofirewall] ERROR route-containment=enforce-failed; checking recovery before any IPFW teardown");
                        puts("[nanofirewall] no_internet=NOT_ACTIVE reason=NO_VERIFIED_ROUTE_CONTAINMENT; WAN BLOCKING NOT GUARANTEED");
                        /*
                         * Enforce already attempted an exact route rollback.
                         * A failed or ambiguous restoration must NEVER disable
                         * the IPFW hooks or discard the only recovery evidence.
                         */
                        if(route_guard.removed4||route_guard.removed6||route_guard.compromised){
                            puts("[nanofirewall] route-containment recovery=NOT_VERIFIED; IPFW retained; reboot/network reset required");
                            nf_kernel_trace_stop();
                            nf_packet_runtime_fini(&runtime);
                            nf_ipfw_backend_ps5_close(&backend);
                            return 16;
                        }
                        if(nf_route_containment_ps5_close(&route_guard)!=0){
                            puts("[nanofirewall] route-containment close=FAILED; IPFW retained");
                            nf_packet_runtime_fini(&runtime);
                            nf_ipfw_backend_ps5_close(&backend);
                            return 16;
                        }
                        route_guard_open=0;
                        int hook_restore=nf_ipfw_backend_ps5_deactivate(&backend);
                        nf_packet_runtime_result tx_restore=nf_packet_runtime_restore(&runtime);
                        nf_kernel_trace_stop();
                        nf_packet_runtime_fini(&runtime);
                        nf_ipfw_backend_ps5_close(&backend);
                        return hook_restore==0&&tx_restore==NF_PACKET_RUNTIME_RESTORED?15:16;
                    }
                    route_guard_active=1;
                    status_assurance=NF_STATUS_POLICY_ROUTE_ISOLATION_V1;
                    puts("[nanofirewall] no_internet=DUAL_CONTAINMENT IPFW=ACTIVE ROUTE_DEFAULTS=REMOVED status-assurance=ROUTE_ISOLATION_V1");
                }
                /*
                 * Firmware 13.60 is not packet-effect-qualified for global
                 * IPFW egress. In allow_internet_except the validated
                 * enforcement authority is therefore the libSceNet native
                 * selective route path, with PF_ROUTE used only for
                 * independent readback and packet-transition proof.
                 */
                if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&
                   !nf_config_wan_rewrite_enabled(&policy->runtime)){
                    nf_log_puts("[nanofirewall] WAN routing=PRESERVED by configuration; packet-effect qualification unchanged");
                }
                if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&
                   nf_config_wan_rewrite_enabled(&policy->runtime)&&
                   backend.table.action==NF_ACTION_DENY&&!qualified){
                    int table_has4=0,table_has6=0;
                    nf_cidr route_probe_targets[2]={{0}};
                    size_t route_probe_target_count=selective_probe_targets_from_table(
                        backend.table.entries,backend.table.count,
                        route_probe_targets,&table_has4,&table_has6);
                    nf_selective_send_probe before_route={0},after_route={0};
                    if(!route_probe_target_count){
                        nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PROBE_TARGET_SELECTION");
                        result=NF_PACKET_RUNTIME_APPLY_FAILED;
                    }
                    int inherited_disabled4=0,inherited_disabled6=0;
                    int effective_has4=table_has4,effective_has6=table_has6;
                    if(result==NF_PACKET_RUNTIME_OK&&
                       nf_native_selective_route_ps5_recover_previous_generation(
                           backend.table.entries,backend.table.count,
                           &inherited_disabled4,&inherited_disabled6)!=0){
                        nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PREVIOUS_NATIVE_GENERATION_RECOVERY");
                        result=NF_PACKET_RUNTIME_APPLY_FAILED;
                    }
                    effective_has4=table_has4&&!inherited_disabled4;
                    effective_has6=table_has6&&!inherited_disabled6;
                    if(nf_selective_route_ps5_open(&selective_routes)!=0){
                        nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PF_ROUTE_PREFLIGHT_OPEN");
                        result=NF_PACKET_RUNTIME_APPLY_FAILED;
                    }else{
                        selective_preflight_open=1;
                        if(result!=NF_PACKET_RUNTIME_OK){
                            /* No deterministic table probe target: do not mutate routes. */
                        }else if(nf_selective_route_ps5_recover_current_orphans(
                                &selective_routes,
                                backend.table.entries,
                                backend.table.count)!=0){
                            nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PRE_BASELINE_ORPHAN_RECOVERY");
                            result=selective_routes.compromised?
                                   NF_PACKET_RUNTIME_COMPROMISED:
                                   NF_PACKET_RUNTIME_APPLY_FAILED;
                        }else if(nf_selective_route_ps5_close(&selective_routes)!=0){
                            nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PF_ROUTE_PREFLIGHT_CLOSE");
                            result=NF_PACKET_RUNTIME_APPLY_FAILED;
                        }else{
                            selective_preflight_open=0;
                            int pre_probe=selective_send_probe_targets(
                                route_probe_targets,route_probe_target_count,
                                effective_has4,effective_has6,&before_route,"BEFORE_NATIVE_REJECT_ROUTES");
                            /*
                             * IPv6 is optional on the current selective path.
                             * If it is already unroutable before our mutation
                             * (for example no IPv6 /0 exists), preserve that
                             * fail-closed state instead of aborting the whole
                             * resident. IPv4 must still prove a clean pre-send.
                             */
                            if(pre_probe==0&&effective_has6&&
                               before_route.tried6&&before_route.sent6!=1){
                                nf_log_printf("[nanofirewall] selective-prebaseline family=IPv6 state=ALREADY_FAIL_CLOSED send-rc=%d errno=%d action=DISABLE_IPV6_CARRIER_CONTINUE_IPV4\n",
                                              before_route.sent6,before_route.errno6);
                                effective_has6=0;
                            }
                            if(pre_probe!=0||
                               (effective_has4&&before_route.sent4!=1)||
                               (effective_has6&&before_route.sent6!=1)){
                                nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=PRE_NATIVE_BASELINE reason=SEND_NOT_PROVEN");
                                result=NF_PACKET_RUNTIME_APPLY_FAILED;
                            }else if(nf_native_selective_route_ps5_open(&native_selective)!=0){
                                nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=NATIVE_OPEN");
                                result=NF_PACKET_RUNTIME_APPLY_FAILED;
                            }else{
                                selective_route_open=1;
                                if(nf_native_selective_route_ps5_qualify(
                                        &native_selective,route_probe_targets,
                                        route_probe_target_count,effective_has4,effective_has6)!=0){
                                    nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=NATIVE_REVERSIBLE_QUALIFICATION");
                                    result=native_selective.compromised?
                                           NF_PACKET_RUNTIME_COMPROMISED:
                                           NF_PACKET_RUNTIME_APPLY_FAILED;
                                }else if(nf_route_containment_ps5_open(&route_guard)!=0){
                                    nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=DEFAULT_ROUTE_GUARD_OPEN");
                                    result=NF_PACKET_RUNTIME_APPLY_FAILED;
                                }else{
                                    route_guard_open=1;
                                    if(nf_route_containment_ps5_enforce(&route_guard)!=0){
                                        nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=DEFAULT_ROUTE_REMOVAL");
                                        result=route_guard.compromised?
                                               NF_PACKET_RUNTIME_COMPROMISED:
                                               NF_PACKET_RUNTIME_APPLY_FAILED;
                                    }else{
                                        route_guard_active=1;
                                        nf_log_puts("[nanofirewall] selective-network-baseline=DEFAULTLESS ipv4=/0-REMOVED ipv6=/0-REMOVED LAN=CONNECTED_ROUTES_PRESERVED");
                                        if(nf_native_selective_route_ps5_sync_split_transport(
                                                &native_selective,
                                                route_guard.gateway4,route_guard.route_ifindex4,
                                                route_guard.gateway6,route_guard.route_ifindex6,
                                                route_guard.initial4,route_guard.initial6)!=0){
                                            nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=SPLIT_TRANSPORT_INSTALL");
                                            result=native_selective.compromised?
                                                   NF_PACKET_RUNTIME_COMPROMISED:
                                                   NF_PACKET_RUNTIME_APPLY_FAILED;
                                        }else if(nf_native_selective_route_ps5_enforce(
                                                &native_selective,
                                                backend.table.entries,
                                                backend.table.count)!=0){
                                            nf_log_puts("[nanofirewall] selective-route-fallback=FAILED stage=NATIVE_ENFORCE");
                                            result=native_selective.compromised?
                                                   NF_PACKET_RUNTIME_COMPROMISED:
                                                   NF_PACKET_RUNTIME_APPLY_FAILED;
                                        }else if(selective_send_probe_targets(
                                                    route_probe_targets,route_probe_target_count,
                                                    effective_has4,effective_has6,&after_route,
                                                    "AFTER_NATIVE_REJECT_ROUTES")!=0||
                                                !selective_probe_transition_ok(
                                                    &before_route,&after_route,effective_has4,effective_has6)){
                                            nf_log_printf("[nanofirewall] selective-route-fallback=FAILED stage=NATIVE_PACKET_EFFECT_TRANSITION before4=%d/%d before6=%d/%d after4=%d/%d after6=%d/%d; rolling back\n",
                                                          before_route.sent4,before_route.errno4,
                                                          before_route.sent6,before_route.errno6,
                                                          after_route.sent4,after_route.errno4,
                                                          after_route.sent6,after_route.errno6);
                                            if(nf_native_selective_route_ps5_restore(&native_selective)!=0){
                                                native_selective.compromised=1;
                                                result=NF_PACKET_RUNTIME_COMPROMISED;
                                            }else result=NF_PACKET_RUNTIME_APPLY_FAILED;
                                        }else{
                                            selective_route_active=1;
                                            status_assurance=NF_STATUS_POLICY_NATIVE_SELECTIVE_V1;
                                            nf_log_puts("[nanofirewall] selective-route-fallback=ACTIVE authority=libSceNet default-route=ABSENT split-transport=/1+/1 deny=MORE_SPECIFIC_LOOPBACK PF_ROUTE=READBACK_ONLY packet-effect=TRANSITION_SEND_OK_TO_REJECTED debug-independent=1 status-assurance=NATIVE_SELECTIVE_V1");
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                /* Seed counter identities immediately after verified activation. */
            if(result==NF_PACKET_RUNTIME_OK&&policy->runtime.debug){
            int initial_counter_rc=sample_reject_counters(&backend,&runtime,&tracker,&packet_evidence);
            counters_available=initial_counter_rc==0;
            if(initial_counter_rc!=0) {
                tracker.valid=0;
                puts("[nanofirewall] reject-counters=initial-baseline-unavailable; retrying");
                nf_reject_log_printf("COUNTER_UNAVAILABLE phase=initial; no rejection count inferred");
            }
            printf("[nanofirewall] reject-counter-interval-ms=%llu profile=%s\n",
                   (unsigned long long)counter_interval_ms,
                   qualified?"qualified":"manual-qualification");
            if(backend.trace_enabled&&!backend.log_quota)puts("[nanofirewall] native-log=quota-unavailable; counters only");
            if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&backend.table.action==NF_ACTION_DENY){
                (void)diagnostic_target_coverage(&backend,NULL);
                if(qualification_counter_sample(&backend,&qualification_counters)!=0)
                    nf_log_puts("[nanofirewall] QUALIFICATION_TRAFFIC_BASELINE result=COUNTER_UNAVAILABLE");
                if(backend.qualification_shadows_installed)
                    (void)qualification_selfprobe(&backend,NULL);
                /* Debug-only IPFW evidence never controls PF_ROUTE authority. */
                (void)qualification_counter_sample(&backend,&qualification_counters);
            }
            next_sample=monotonic_ms()+counter_interval_ms;
                }
            }
        }
    }
    if(selective_preflight_open){
        if(!selective_routes.compromised)(void)nf_selective_route_ps5_close(&selective_routes);
        selective_preflight_open=0;
    }
    if(result!=NF_PACKET_RUNTIME_OK&&selective_route_open){
        if((native_selective.active||native_selective.transport_active)&&
           !native_selective.compromised){
            if(nf_native_selective_route_ps5_restore(&native_selective)==0)
                selective_route_active=0;
            else
                native_selective.compromised=1;
        }
        if(!native_selective.active&&!native_selective.compromised){
            (void)nf_native_selective_route_ps5_close(&native_selective);
            selective_route_open=0;
        }
    }
    if(result!=NF_PACKET_RUNTIME_OK&&
       policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&route_guard_open){
        if(route_guard.compromised){
            nf_log_puts("[nanofirewall] selective-startup-failure=ROUTE_GUARD_COMPROMISED; IPFW retained; reboot/network reset required");
            nf_kernel_trace_stop();nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);return 16;
        }
        if(route_guard_active){
            if(nf_route_containment_ps5_restore(&route_guard)!=0){
                nf_log_puts("[nanofirewall] selective-startup-failure=DEFAULT_ROUTE_RESTORE_FAILED; IPFW retained");
                nf_kernel_trace_stop();nf_packet_runtime_fini(&runtime);
                nf_ipfw_backend_ps5_close(&backend);return 16;
            }
            route_guard_active=0;
        }
        if(nf_route_containment_ps5_close(&route_guard)!=0){
            nf_log_puts("[nanofirewall] selective-startup-failure=ROUTE_GUARD_CLOSE_FAILED; IPFW retained");
            nf_kernel_trace_stop();nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);return 16;
        }
        route_guard_open=0;
    }

    /*
     * Selective native route admission happens after the IPFW generation is
     * committed. If that admission fails without any ambiguous route/IPFW
     * mutation, restore the committed IPFW generation immediately rather
     * than falling into the generic fault-retention path.
     */
    if(result!=NF_PACKET_RUNTIME_OK&&
       policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&
       !selective_route_active&&!native_selective.compromised&&
       !runtime.tx_session.recovery_compromised){
        int hook_restore=nf_ipfw_backend_ps5_deactivate(&backend);
        nf_packet_runtime_result tx_restore=NF_PACKET_RUNTIME_APPLY_FAILED;
        if(hook_restore==0)
            tx_restore=nf_packet_runtime_restore(&runtime);
        nf_kernel_trace_stop();
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        if(hook_restore==0&&tx_restore==NF_PACKET_RUNTIME_RESTORED){
            nf_log_puts("[nanofirewall] selective-startup-failure=ROLLED_BACK; native-route/IPFW startup state restored");
            return 15;
        }
        nf_log_puts("[nanofirewall] selective-startup-failure=ROLLBACK_FAILED; reboot/network reset required");
        return 16;
    }

    (void)publish_packet_status(app, result, &runtime, sequence++,status_assurance);
    next_status=monotonic_ms()+app->status.heartbeat_ms;
    /* Only show a post-admission status after the packet runtime and all
     * required route/packet-effect checks. NEVER equate process start
     * or an IPFW readback with verified global packet interception. */
    if (g_running && result == NF_PACKET_RUNTIME_OK) {
        const char *state =
            status_assurance == NF_STATUS_POLICY_ROUTE_ISOLATION_V1 ?
                "ROUTE ISOLATION VERIFIED" :
            status_assurance == NF_STATUS_POLICY_NATIVE_SELECTIVE_V1 ?
                "SELECTIVE ROUTES VERIFIED" :
            status_assurance == NF_STATUS_POLICY_PACKET_FILTER_V1 ?
                "IPFW ACTIVE - qualified profile" :
                "RUNNING - filtering unverified";
        nf_notify_launch(runtime_mode_name(policy->runtime.mode), state);
    }

    if (result != NF_PACKET_RUNTIME_OK) {
        printf("[nanofirewall] packet-runtime-start=%s\n",
               nf_packet_runtime_result_name(result));
        /*
         * If startup fails before a committed generation and the transaction
         * is not ambiguous, restore any hook state and owned sets immediately.
         * A compromised or post-swap failure still retains state for safety.
         */
        if(runtime.tx_session.generation==0 &&
           !runtime.tx_session.recovery_compromised) {
            int hook_restore=nf_ipfw_backend_ps5_deactivate(&backend);
            nf_packet_runtime_result tx_restore=nf_packet_runtime_restore(&runtime);
            nf_kernel_trace_stop();
            nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);
            if(hook_restore==0&&tx_restore==NF_PACKET_RUNTIME_RESTORED) {
                puts("[nanofirewall] startup-failure=ROLLED_BACK; IPFW state restored");
                return 15;
            }
            puts("[nanofirewall] startup-failure=ROLLBACK_FAILED; reboot required");
            return 16;
        }
        g_running=0;
    }

    /*
     * One read-only Sony networking observer for the selective denylist.
     * Direct /dev/bpf is known unavailable on the tested console; libSceNet
     * may still expose its own dump service. Failure never changes policy.
     */
    int sce_dump_active=0;
    if(g_running&&result==NF_PACKET_RUNTIME_OK&&
       policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&!selective_route_active)
        sce_dump_active=nf_sce_net_dump_start()==0;

    /* Exactly one startup job, only after the local plan is active and verified. */
    if(!safeguard_mode&&g_running&&result==NF_PACKET_RUNTIME_OK&&policy->domain_database_loaded&&nf_db_mode_supported(policy->runtime.mode)) {
        if(pthread_create(&update.thread,NULL,update_worker,&update)==0) {
            update.running=1;
            puts("[nanofirewall] github-update=startup-check-once");
        } else puts("[nanofirewall] github-update=unavailable-local-retained");
    }
    while (g_running) {
        sleep_ms(policy->runtime.reconcile_ms);
        if (!g_running)
            break;

        if (result==NF_PACKET_RUNTIME_OK) {
            /* No DNS-derived runtime policy. ACTIVE IP/rule state remains frozen. */
            if(route_guard_active){
                int route_rc=policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?
                    nf_route_containment_ps5_reconcile_defaults_only(&route_guard):
                    nf_route_containment_ps5_reconcile(&route_guard);
                if(route_rc!=0){
                    puts("[nanofirewall] route-containment=LOST; retaining fail-closed state; reboot/network reset may be required");
                    result=NF_PACKET_RUNTIME_COMPROMISED;
                }else if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&
                         selective_route_open&&native_selective.transport_active){
                    if(nf_native_selective_route_ps5_sync_split_transport(
                            &native_selective,
                            route_guard.gateway4,route_guard.route_ifindex4,
                            route_guard.gateway6,route_guard.route_ifindex6,
                            route_guard.initial4,route_guard.initial6)!=0){
                        nf_log_puts("[nanofirewall] split-transport=LOST_OR_AMBIGUOUS; default route remains removed");
                        result=NF_PACKET_RUNTIME_COMPROMISED;
                    }
                }
            }
        }
        /* Do not begin optional maintenance after a requested stop. */
        if (!g_running) break;
        /*
         * Every active mode continues to observe the current interfaces,
         * IPv4/IPv6 addresses and routes. Rules are not rewritten here:
         * the native packet policy is global, while active route
         * guard alone performs separately verified default deletions.
         */
        if(result==NF_PACKET_RUNTIME_OK&&monotonic_ms()>=next_topology_poll){
            /* Owned reject prefixes are FIB-global and intentionally expand
             * the route table beyond the normal topology census ceiling. */
            if(selective_route_active){
                /* The native backend re-reads the current default owner and
                 * re-verifies global IPv4 loopback denies if Wi-Fi/Ethernet changes. */
                int interface_rc=nf_ps5_network_interfaces_poll(
                    &app->snapshot,&app->interface_signature);
                if(interface_rc<0)
                    nf_log_puts("[nanofirewall] WARNING interface-refresh=FAILED; native global selective route coverage needs requalification");
                if(interface_rc>0)
                    nf_log_puts("[nanofirewall] selective-interface-change=OBSERVED action=DEFAULT_ROUTE_RECAPTURE_AND_SPLIT_REVERIFY default-route-policy=DELETE_RECREATED_/0");
                if(nf_native_selective_route_ps5_reconcile(&native_selective)!=0){
                    nf_log_puts("[nanofirewall] native-selective-route=LOST_OR_AMBIGUOUS; retaining recovery state");
                    result=NF_PACKET_RUNTIME_COMPROMISED;
                }
            }else{
                int inventory_rc=nf_ps5_network_inventory_poll(
                    &app->snapshot,&app->inventory_signature);
                if(inventory_rc<0)
                    nf_log_puts("[nanofirewall] WARNING topology-rescan=FAILED active-rules=UNCHANGED");
            }
            next_topology_poll=monotonic_ms()+5000u;
        }
        if (!g_running) break;
        if(result!=NF_PACKET_RUNTIME_OK||monotonic_ms()>=next_status) {
            (void)publish_packet_status(app,result,&runtime,sequence++,status_assurance);
            next_status=monotonic_ms()+app->status.heartbeat_ms;
        }

        if(sce_dump_active&&result==NF_PACKET_RUNTIME_OK)
            nf_sce_net_dump_poll(&backend.table);

        if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK&&backend.log_quota){
            unsigned evidence=nf_kernel_trace_poll(&backend.table,monotonic_ms());
            if(evidence)record_packet_evidence(evidence,&packet_evidence,"IPFW_O_LOG");
        }
        if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK && monotonic_ms()>=next_sample) {
            int rc=sample_reject_counters(&backend,&runtime,&tracker,&packet_evidence);
            if(rc!=0) {
                tracker.valid=0;
                if(counters_available!=0){
                    puts("[nanofirewall] reject-counters=unavailable; no rejection events inferred");
                    nf_reject_log_printf("COUNTER_UNAVAILABLE phase=interval; no rejection count inferred");
                }
            }
            counters_available=rc==0;
            if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&backend.table.action==NF_ACTION_DENY&&
               qualification_counter_sample(&backend,&qualification_counters)!=0)
                nf_log_puts("[nanofirewall] QUALIFICATION_TRAFFIC result=COUNTER_UNAVAILABLE");
            next_sample=monotonic_ms()+counter_interval_ms;
        }
        if(result!=NF_PACKET_RUNTIME_OK)tracker.valid=0;
        if(!safeguard_mode && g_running && result==NF_PACKET_RUNTIME_OK && policy->domain_database_loaded) {
            if(update.running&&atomic_load_explicit(&update.done,memory_order_acquire)) {
                pthread_join(update.thread,NULL);update.running=0;
                const nf_https_context *h=&update.https;
                printf("[nanofirewall] github-check resolver=%s file=%s stage=%s attempts=%u first-error=%s gai=%d errno=%d tls=%d http=%u\n",
                       h->use_nanodns?"nanoDNS":"system",h->resource?h->resource:"local",
                       h->stage?h->stage:"none",h->attempts,h->first_failure?h->first_failure:"none",
                       h->dns_error,h->sys_error,h->tls_error,h->http_status);
                if(update.result==1) {
                    nf_packet_runtime_result validated=nf_db_validate_next(&runtime,policy,update.bytes,update.size,monotonic_ms());
                    if(validated==NF_PACKET_RUNTIME_OK) {
                        int saved=nf_ps5_save_base(&update.mode,update.bytes,update.size);
                        if(saved==0&&nf_ps5_prepare_official_if_changed(update.mode)<0)
                            puts("[nanofirewall] official-active=prepare-failed; stale snapshot cannot be used");
                        puts(saved==0?"[nanofirewall] github-update=verified-saved-next-start; active rules unchanged":
                            "[nanofirewall] github-update=save-failed; old disk base retained");
                    } else printf("[nanofirewall] github-update=rejected-local-retained reason=%s\n",nf_packet_runtime_result_name(validated));
                } else printf("[nanofirewall] github-update=%s\n",update.result==0?"unchanged":"failed-local-retained");
                free(update.bytes);update.bytes=NULL;
            }
            if(monotonic_ms()>=next_official_prepare){
                next_official_prepare=monotonic_ms()+30000u;
                if(nf_ps5_prepare_official_if_changed(policy->runtime.mode)<0)
                    puts("[nanofirewall] official-active=source-check-failed; running policy unchanged");
            }
        }
        if (result != NF_PACKET_RUNTIME_OK) {
            printf("[nanofirewall] packet-runtime=%s; retaining last kernel state; no full-chain retry; protection unverified\n",nf_packet_runtime_result_name(result));
            break;
        }
    }

    /* Notify the updater before final diagnostic I/O, not after it. */
    atomic_store_explicit(&worker_stop,1,memory_order_release);
    nf_log_printf("[nanofirewall] lifecycle phase=STOP_BEGIN path=packet signal=%d runtime=%s\n",
                  (int)g_stop_signal,nf_packet_runtime_result_name(result));
    if(sce_dump_active){
        nf_sce_net_dump_poll(&backend.table);
        nf_sce_net_dump_stop();
        sce_dump_active=0;
    }
    if(backend.log_quota){
        unsigned evidence=nf_kernel_trace_poll(&backend.table,UINT64_MAX-2000u);
        if(evidence)record_packet_evidence(evidence,&packet_evidence,"IPFW_O_LOG");
    }
    nf_kernel_trace_stop();
    nf_log_printf("[nanofirewall] HARDWARE_EVIDENCE_SUMMARY allow=%s deny=%s global-hook-coverage=NOT_PROVEN\n",
                  (packet_evidence&NF_KERNEL_EVIDENCE_ALLOW)?"OBSERVED":"NOT_OBSERVED",
                  (packet_evidence&NF_KERNEL_EVIDENCE_BLOCK)?"OBSERVED":"NOT_OBSERVED");
    if(policy->runtime.debug)
        nf_reject_log_printf("HARDWARE_EVIDENCE_SUMMARY allow=%s deny=%s global_hook_coverage=NOT_PROVEN",
                             (packet_evidence&NF_KERNEL_EVIDENCE_ALLOW)?"OBSERVED":"NOT_OBSERVED",
                             (packet_evidence&NF_KERNEL_EVIDENCE_BLOCK)?"OBSERVED":"NOT_OBSERVED");
    atomic_store_explicit(&worker_stop,1,memory_order_release);
    puts("[nanofirewall] shutdown: stopping update worker");
    /* Native getaddrinfo has no controllable deadline in the pinned SDK.
     * Never join an unfinished worker, cancel native code, or free its state.
     * The worker owns no firewall state, so a stalled-worker shutdown still
     * attempts independently safe PF_ROUTE/IPFW restoration before _exit(). */
    if(update.running&&!wait_worker_done(&update.done)) {
        puts("[nanofirewall] shutdown: worker deadline exceeded");
        /* The updater owns no route/IPFW state. Restore network enforcement
         * independently; never free or join the still-running worker. */
        int route_cleanup_ok=1;
        if(selective_route_active||native_selective.transport_active){
            if(nf_native_selective_route_ps5_restore(&native_selective)==0){
                selective_route_active=0;
                puts("[nanofirewall] shutdown: selective routes restored despite worker stall");
            }else{
                route_cleanup_ok=0;
                puts("[nanofirewall] shutdown: selective route restore FAILED during worker stall; reboot/network reset may be required");
            }
        }
        if(route_cleanup_ok&&selective_route_open&&!native_selective.compromised){
            if(nf_native_selective_route_ps5_close(&native_selective)==0)
                selective_route_open=0;
            else
                route_cleanup_ok=0;
        }
        /*
         * A stalled update worker must not drop IPFW hooks before the
         * native default-route guard state is safely restored. The worker
         * owns no firewall or route state; handle this independently.
         */
        if(route_guard_open){
            if(route_guard.compromised){
                route_cleanup_ok=0;
                puts("[nanofirewall] shutdown: route guard compromised during worker stall; IPFW retained");
            }else{
                if(route_guard_active){
                    if(nf_route_containment_ps5_restore(&route_guard)==0){
                        route_guard_active=0;
                        puts("[nanofirewall] shutdown: default routes restored despite worker stall");
                    }else{
                        route_cleanup_ok=0;
                        puts("[nanofirewall] shutdown: default route restore FAILED during worker stall; IPFW retained");
                    }
                }
                if(route_cleanup_ok){
                    if(nf_route_containment_ps5_close(&route_guard)==0)
                        route_guard_open=0;
                    else{
                        route_cleanup_ok=0;
                        puts("[nanofirewall] shutdown: route guard close FAILED during worker stall; IPFW retained");
                    }
                }
            }
        }
        int firewall_cleanup_ok=0;
        if(route_cleanup_ok&&!runtime.tx_session.recovery_compromised){
            int hook_restore=nf_ipfw_backend_ps5_deactivate(&backend);
            if(hook_restore==0){
                nf_packet_runtime_result tx_restore=nf_packet_runtime_restore(&runtime);
                firewall_cleanup_ok=tx_restore==NF_PACKET_RUNTIME_RESTORED;
            }else{
                nf_log_puts("[nanofirewall] shutdown: IPFW hook restore failed during worker stall; managed rules retained");
            }
        }
        if(firewall_cleanup_ok)
            puts("[nanofirewall] shutdown: firewall state restored despite worker stall; worker abandoned by process exit");
        else
            puts("[nanofirewall] shutdown: retaining unresolved firewall state; protection UNKNOWN; reboot/network reset may be required");
        nf_ps5_status_remove(&app->status);
        nf_ipfw_backend_ps5_close(&backend);
        nf_reject_log_close();
        nf_log_close();
        _exit(NF_EXIT_WORKER_STALLED);
    }
    if(update.running)pthread_join(update.thread,NULL);
    free(update.bytes);
    puts("[nanofirewall] shutdown: update worker drained");
    int exit_code = result==NF_PACKET_RUNTIME_OK?0:15;
    if(route_guard_open&&route_guard.compromised){
        puts("[nanofirewall] shutdown=COMPROMISED recovery=NOT_PROVEN; refusing native route restoration and IPFW disable; console reboot/network reset required");
        (void)nf_route_containment_ps5_close(&route_guard);
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        return 16;
    }
    /* Fault exit must not intentionally reopen the network. Preserve the
     * last kernel state; it is not necessarily protective. A clean requested
     * stop still restores the original state. */
    if(result!=NF_PACKET_RUNTIME_OK &&
       (backend.live || backend.enable_touched[0] || backend.enable_touched[1] ||
        runtime.tx_session.recovery_compromised)) {
        puts("[nanofirewall] fault-exit: retained kernel rules/hooks and route containment; protection UNKNOWN; reboot/network reset may be required");
        if(route_guard_open)(void)nf_route_containment_ps5_close(&route_guard);
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        return 16;
    }
    /* Restore owned selective transport + reject routes while IPFW is still active.
     * The native backend removes split carriers first, then deny routes, so
     * no general WAN transit exists while deny ownership is being released. */
    if(selective_route_active||native_selective.transport_active){
        if(nf_native_selective_route_ps5_restore(&native_selective)!=0){
            puts("[nanofirewall] selective-route restore failed; reboot/network reset may be required");
            nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);
            return 16;
        }
        selective_route_active=0;
    }
    if(selective_route_open){
        if(nf_native_selective_route_ps5_close(&native_selective)!=0){
            puts("[nanofirewall] selective-route close reported residual state; refusing further teardown");
            nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);
            return 16;
        }
        selective_route_open=0;
    }
    /* Restore WAN routes while IPFW is still active, then remove IPFW last. */
    if(route_guard_active){
        if(nf_route_containment_ps5_restore(&route_guard)!=0){
            puts("[nanofirewall] route-containment restore failed; retaining IPFW hooks/rules; reboot or network reset required");
            (void)nf_route_containment_ps5_close(&route_guard);
            nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);
            return 16;
        }
        route_guard_active=0;
    }
    if(route_guard_open){
        if(nf_route_containment_ps5_close(&route_guard)!=0){
            puts("[nanofirewall] route-containment close reported residual state; retaining IPFW");
            nf_packet_runtime_fini(&runtime);
            nf_ipfw_backend_ps5_close(&backend);
            return 16;
        }
        route_guard_open=0;
    }
    /* Last read-only sample before hooks are disabled and counters removed. */
    if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK&&backend.live){
        nf_reject_log_printf("COUNTER_FINAL before restoring original firewall state");
        if(sample_reject_counters(&backend,&runtime,&tracker,&packet_evidence)!=0)
            nf_reject_log_printf("COUNTER_UNAVAILABLE phase=shutdown; no rejection count inferred");
    }
    if(nf_ipfw_backend_ps5_deactivate(&backend)!=0){
        puts("[nanofirewall] ipfw-global-restore=FAILED; retaining managed rules to avoid exposing unknown default rule; reboot required");
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        return 16;
    }
    nf_packet_runtime_result restored =
        nf_packet_runtime_restore(&runtime);
    if (restored != NF_PACKET_RUNTIME_RESTORED) {
        puts("[nanofirewall] ipfw-restore=failed-or-compromised");
        exit_code = 16;
    } else {
        (void)publish_packet_status(
            app, restored, &runtime, sequence++,status_assurance);
        puts("[nanofirewall] ipfw-restore=complete");
    }

    nf_packet_runtime_fini(&runtime);
    nf_ipfw_backend_ps5_close(&backend);
    return exit_code;
}

static int run_observe_runtime(app_context *app,const nf_firewall_policy *policy) {
    uint64_t sequence=0;int last=-2;
    if(check_power_stop()) return 0;
    if (g_running)
        nf_notify_launch("observe", "OBSERVE ONLY - no filtering");
    while(g_running) {
        (void)check_power_stop();
        if(!g_running) break;
        nf_runtime_snapshot snapshot;
        int rc=nf_ps5_collect_packet_scope(&app->snapshot,&snapshot);
        ++sequence;
        if(rc!=last||sequence%40==0) {
            if(rc==0)printf("[nanofirewall] packet-scope=OK routes=%zu interfaces=%zu addresses=%zu; full-FIB inventory not certified\n",
                snapshot.route_count,app->snapshot.interface_count,app->snapshot.address_count);
            else printf("[nanofirewall] packet-scope=FAILED errno=%d\n",errno);
            printf("[nanofirewall] backend=ipfw-observe state=OBSERVE runtime=%s sequence=%llu\n",
                rc==0?"OBSERVE":"SNAPSHOT_FAILED",(unsigned long long)sequence);
        }
        last=rc;
        if(nf_ps5_publish_status_kind(&app->status,NF_STATE_OBSERVE,NF_STATUS_POLICY_NONE,sequence)!=0)
            nf_ps5_status_remove(&app->status);
        sleep_ms(policy->runtime.reconcile_ms);
    }
    return 0;
}
static int run_route_runtime(
    app_context *app,
    const nf_firewall_policy *policy,
    const nf_firmware_version *firmware) {
    const nf_qualification_profile *qualification =
        nf_qualification_current();
    if(check_power_stop() || !g_running) return 0;

    nf_backend backend = {
        .remove_route = stub_remove,
        .restore_route = stub_restore,
        .verify_route_isolation = stub_verify,
        .ctx = NULL,
    };

    nf_sony_adapter sony;
    memset(&sony, 0, sizeof(sony));
    nf_default_route_backend default_backend;
    memset(&default_backend, 0, sizeof(default_backend));
    int sony_open = 0;

    if (policy->runtime.mode == NF_MODE_NO_INTERNET) {
        if (!nf_qualification_allows_mutation(
                qualification, firmware->major, firmware->minor)) {
            printf("[nanofirewall] ERROR stage=backend-admission backend=route mode=%s firmware=%u.%02u reason=route-mutation-unqualified; no route changed; exit=8\n",
                   runtime_mode_name(policy->runtime.mode),(unsigned)firmware->major,
                   (unsigned)firmware->minor);
            return 8;
        }

        nf_sony_adapter_result opened =
            nf_sony_adapter_open(
                &sony, qualification,
                firmware->major, firmware->minor);
        if (opened != NF_SONY_ADAPTER_OK) {
            printf("[nanofirewall] sony-adapter=%s\n",
                   nf_sony_adapter_result_name(opened));
            return 6;
        }
        sony_open = 1;
        default_backend.ops = nf_sony_adapter_ops(&sony);
        default_backend.verify_route_isolation =
            nf_ps5_verify_route_isolation;
        default_backend.verify_ctx = &app->snapshot;
        backend = nf_default_backend_bind(&default_backend);
    }

    nf_runtime_ops runtime_ops = {
        .collect = collect_route_wrapper,
        .publish = publish_route_wrapper,
        .ctx = app,
    };
    nf_runtime runtime;
    if (nf_runtime_init(
            &runtime, &policy->runtime,
            qualification, firmware->major, firmware->minor,
            &backend, &runtime_ops) != 0) {
        puts("[nanofirewall] route-runtime=init-failed");
        if (sony_open)
            (void)nf_sony_adapter_close(&sony);
        return 7;
    }

    (void)check_power_stop();
    if(!g_running) {
        if (sony_open)
            (void)nf_sony_adapter_close(&sony);
        return 0;
    }
    nf_runtime_result result = nf_runtime_start(&runtime);
    if (result == NF_RUNTIME_UNQUALIFIED) {
        if (sony_open)
            (void)nf_sony_adapter_close(&sony);
        return 8;
    }
    if (g_running && result == NF_RUNTIME_OK &&
        runtime.session.state == NF_STATE_VERIFIED)
        nf_notify_launch(runtime_mode_name(policy->runtime.mode),
                         "ROUTE ISOLATION VERIFIED");
    else if (g_running)
        nf_notify_launch(runtime_mode_name(policy->runtime.mode),
                         "NOT VERIFIED - see logs");

    while (g_running) {
        sleep_ms(policy->runtime.reconcile_ms);
        if (!g_running)
            break;

        result = nf_runtime_tick(&runtime);
        if (policy->runtime.mode == NF_MODE_OBSERVE &&
            result != NF_RUNTIME_OBSERVE &&
            result != NF_RUNTIME_SNAPSHOT_FAILED &&
            result != NF_RUNTIME_STATUS_FAILED)
            break;
    }

    nf_log_printf("[nanofirewall] lifecycle phase=STOP_BEGIN path=route signal=%d\n",
                  (int)g_stop_signal);
    int exit_code = 0;
    if (policy->runtime.mode == NF_MODE_NO_INTERNET &&
        (runtime.session.has_ipv4_restore ||
         runtime.session.has_ipv6_restore ||
         runtime.session.state == NF_STATE_VERIFIED ||
         runtime.session.state == NF_STATE_DEGRADED)) {
        nf_runtime_result restored =
            nf_runtime_restore(&runtime);
        if (restored != NF_RUNTIME_STOPPED) {
            puts("[nanofirewall] route-restore=failed-or-compromised");
            exit_code = 9;
        } else {
            puts("[nanofirewall] route-restore=complete");
        }
    }

    if (sony_open && nf_sony_adapter_close(&sony) != 0) {
        puts("[nanofirewall] sceNetTerm=unexpected-result");
        if (exit_code == 0)
            exit_code = 10;
    }
    return exit_code;
}

int main(void) {
    struct sigaction action={0};
    action.sa_handler=on_signal;
    sigemptyset(&action.sa_mask);
    if(sigaction(SIGINT,&action,NULL)!=0||sigaction(SIGTERM,&action,NULL)!=0)
        return 17;
    ps5_power_monitor_open(&g_power_monitor);
    (void)check_power_stop();
#ifdef NF_STANDALONE_BOOTSTRAP
    int install_dir = nf_bootstrap_open_dir("/data", "nanofirewall");
    int bootstrap_dir_errno = install_dir < 0 ? errno : 0;
    const int compat_dir = install_dir < 0;
    if (compat_dir &&
        nf_bootstrap_prepare_dir_compat("/data", "nanofirewall") < 0) {
        puts("[nanofirewall] bootstrap=compat-directory-refused; no network changes");
        return 2;
    }
#endif
    int bootstrap_error = 0;
    int lock_fd = -1;
    if (nf_ps5_lock_acquire(NF_PS5_LOCK_PATH, &lock_fd) != 0) {
        puts("[nanofirewall] singleton=already-running-or-lock-failed");
#ifdef NF_STANDALONE_BOOTSTRAP
        close(install_dir);
#endif
        return 3;
    }
#ifdef NF_STANDALONE_BOOTSTRAP
    int install_result = g_running ?
        (compat_dir ? nf_standalone_install_resources_path(NF_PS5_RUNTIME_DIR) :
                      nf_standalone_install_resources(install_dir)) : -1;
    if (install_dir >= 0) close(install_dir);
    if (!g_running) {
        puts("[nanofirewall] bootstrap=stopped; no network changes");
        nf_ps5_lock_release(&lock_fd);
        return 2;
    }
    if (install_result < 0 && compat_dir) {
        /* Partial or unsafe first-install path: do not activate any network
         * policy or fall back to a possibly misleading missing-file mode.
         * The marker (if published) preserves the ability to resume safely. */
        puts("[nanofirewall] bootstrap=compat-install-refused; no network changes");
        nf_ps5_lock_release(&lock_fd);
        return 2;
    }
    if (install_result < 0) {
        bootstrap_error = 1;
        puts("[nanofirewall] bootstrap=refused-existing-or-partial-resources; trying verified embedded safeguard after logging");
    }
#endif
    if (nf_log_open(NF_PS5_RUNTIME_DIR "/nanofirewall.log",
                    NF_PS5_RUNTIME_DIR "/nanofirewall.prev.log") != 0) {
        puts("[nanofirewall] persistent-log=unavailable; refusing diagnostic launch");
        nf_ps5_lock_release(&lock_fd);
        return 17;
    }
#ifdef NF_STANDALONE_BOOTSTRAP
    if (compat_dir)
        nf_log_printf("[nanofirewall] bootstrap=compat-absolute-path errno=%d; *at directory access unavailable; install-result=%d\n",
                      bootstrap_dir_errno, install_result);
    puts(bootstrap_error ? "[nanofirewall] bootstrap=failed; checking normal disk policy before safeguard" :
         install_result > 0 ? "[nanofirewall] bootstrap=installed; continuing normal startup" :
         "[nanofirewall] bootstrap=unchanged; continuing normal startup");
#endif
    /* Same native thread-name mechanism used by PS5 payload-dev/ftpsrv.
     * Keep the label short enough for process viewers' thread-name fields.
     * No kernel-memory writes or dependency on a particular loader. */
    errno=0;
    long name_rc=syscall(SYS_thr_set_name,-1,"nanofirewall");
    int name_errno=errno;
    printf("[nanofirewall] process-label=nanofirewall thread-name-rc=%ld errno=%d pid=%ld\n",
           name_rc,name_errno,(long)getpid());
    puts("nanoFirewall-Encore resident");
    printf("[nanofirewall] version=%s build-commit=%s custom-policy=official-mask-and-negative-cache-v3\n",NF_APP_VERSION,NF_BUILD_SHA);
    puts("Resident runtime; active mode publishes its explicit assurance kind; package does not modify autoload.");
    printf("[nanofirewall] power-monitor=%s\n",
           ps5_power_monitor_available(&g_power_monitor)?"READY":"UNAVAILABLE");
    if(g_power_monitor.stop_requested)
        nf_log_printf("[nanofirewall] lifecycle power-request=SHUTDOWN state=%u status=0x%llx; "
                      "graceful-stop=REQUESTED\n",
                      g_power_monitor.stop_state,
                      (unsigned long long)g_power_monitor.stop_status);
    if(!g_running) {
        puts("[nanofirewall] shutdown: startup cancelled before policy load; no network changes");
        ps5_power_monitor_close(&g_power_monitor);
        nf_log_close();
        nf_ps5_lock_release(&lock_fd);
        return 0;
    }
    nf_notify_launch("startup", "LOADING - policy not yet active");

    nf_firewall_policy policy;
    nf_firewall_policy_init(&policy);
    int safeguard_mode = 0;
    /* A bootstrap filesystem fault must not mask a valid user policy.
     * Previously !bootstrap_error forced fallback even when the existing INI
     * and all required databases could be loaded. This could unexpectedly
     * change allow_internet_except into no_internet at startup. */
    int disk_ok = nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) == 0;
    if (disk_ok) {
        if (bootstrap_error)
            puts("[nanofirewall] bootstrap=unavailable but existing-policy=VALID; preserving configured mode");
        /* Persist the successfully parsed/selected mode independently from
         * editable INI bytes. Failed persistence is reported, not hidden. */
        if(nf_ps5_safeguard_save_last_mode(policy.runtime.mode)!=0)
            puts("[nanofirewall] WARNING safeguard-mode-receipt=UNAVAILABLE; a future damaged INI uses conservative no_internet");
    } else {
        /* A previous no_internet selection must never silently become
         * default-ALLOW when the next INI becomes damaged or unreadable.
         * Unknown/invalid preference also means conservative no_internet. */
        nf_mode last_mode=NF_MODE_NO_INTERNET;
        if(nf_ps5_safeguard_load_last_mode(&last_mode)!=0)
            last_mode=NF_MODE_NO_INTERNET;
        nf_firewall_policy_free(&policy);
        nf_firewall_policy_init(&policy);
        int allow_ready=0;
#ifdef NF_STANDALONE_BOOTSTRAP
        if(last_mode==NF_MODE_ALLOW_INTERNET_EXCEPT) {
            char *latest=NULL;size_t latest_size=0;
            if(nf_ps5_read_base(NF_MODE_ALLOW_INTERNET_EXCEPT,&latest,&latest_size)==0) {
                int receipt=nf_ps5_safeguard_is_base_verified(
                    NF_MODE_ALLOW_INTERNET_EXCEPT,latest,latest_size);
                allow_ready=nf_standalone_load_safeguard_latest(
                    &policy,latest,latest_size,receipt)==0;
            }
            free(latest);
        }
#endif
        if(allow_ready) {
            safeguard_mode=1;
            puts("[nanofirewall] config-safeguard=LOCAL_LATEST_VERIFIED_BASE mode=allow_internet_except; no new network lookup; native backend admission still required");
        }else{
            /* If the last mode was no_internet, or no usable base remains,
             * restore full-WAN-deny semantics. This is not an entitlement to
             * bypass firmware, interface or kernel-effect qualification. */
            static const char safe_no_internet[]=
                "[firewall]\nmode=no_internet\nblock_wan=true\nreconcile_ms=250\n";
            nf_firewall_policy_free(&policy);
            nf_firewall_policy_init(&policy);
            if(nf_firewall_policy_parse(safe_no_internet,
                   sizeof(safe_no_internet)-1u,&policy)!=NF_POLICY_FILE_OK) {
                puts("[nanofirewall] ERROR safeguard=no_internet-policy-build-failed filter=NOT_ACTIVE");
                nf_firewall_policy_free(&policy);
                nf_log_close();
                nf_ps5_lock_release(&lock_fd);
                return 2;
            }
            safeguard_mode=1;
            nf_log_printf("[nanofirewall] config-safeguard=NO_INTERNET reason=%s; WAN isolation must still pass native route/IPFW verification\n",
                          last_mode==NF_MODE_NO_INTERNET?"LAST_MODE_OR_UNKNOWN":"LATEST_DENY_BASE_UNAVAILABLE_OR_INVALID");
        }
    }

    printf("[nanofirewall] INFO stage=policy mode=%s mode-id=%d legacy-observe=%u default-in=%s default-out=%s domains-allow=%zu domains-deny=%zu static-rules=%zu lan-interfaces=%zu reconcile-ms=%u\n",
           runtime_mode_name(policy.runtime.mode),(int)policy.runtime.mode,
           (unsigned)policy.qualification_observe,
           policy.filters.default_in==NF_ACTION_DENY?"DENY":"ALLOW",
           policy.filters.default_out==NF_ACTION_DENY?"DENY":"ALLOW",
           policy.allow_domains.count,policy.deny_domains.count,policy.filters.rule_count,
           policy.runtime.trusted_interface_count,(unsigned)policy.runtime.reconcile_ms);
    nf_log_printf("[nanofirewall] block_wan configured=%s effective=%s; startup-only; full console restart required after change\n",
                  policy.runtime.block_wan?"true":"false",
                  policy.runtime.mode==NF_MODE_NO_INTERNET?"FORCED_NO_INTERNET":
                  policy.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?
                    (nf_config_wan_rewrite_enabled(&policy.runtime)?"REQUESTED":"PRESERVE_NATIVE"):
                    "NOT_APPLICABLE");
    nf_log_set_debug(policy.runtime.debug);
    printf("[nanofirewall] debug=%u traffic-journal=%s\n",(unsigned)policy.runtime.debug,policy.runtime.debug?"enabled":"disabled");
    /* Legacy observation override no longer gates configured policy. Explicit mode=observe remains diagnostic. */
    uint32_t raw_firmware = kernel_get_fw_version();
    nf_firmware_version firmware;
    if (nf_firmware_decode(raw_firmware, &firmware) != 0) {
        puts("[nanofirewall] ERROR stage=firmware reason=decode-failed backend=not-started filter=NOT_ACTIVE exit=4");
        nf_log_close();
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 4;
    }
    printf("[nanofirewall] firmware=%u.%02u raw=0x%08x mode=%d\n",
           (unsigned)firmware.major,
           (unsigned)firmware.minor,
           raw_firmware,
           (int)policy.runtime.mode);

    int ipfw_ready = nf_ipfw_qualification_allows_runtime(
        nf_ipfw_qualification_current(),
        firmware.major, firmware.minor);
    if (policy.runtime.mode == NF_MODE_OBSERVE) {
        puts("[nanofirewall] IPFW capability inventory: read-only");
        nf_ipfw_probe_readonly();
    }
    static app_context app;
    memset(&app, 0, sizeof(app));
    nf_ps5_snapshot_source_init(
        &app.snapshot, &policy.runtime);
    /* Common topology preflight runs before the first IPFW, routing or
     * other network mutation for all five modes. Read-only observation
     * keeps working even if its full census is unavailable. */
    (void)check_power_stop();
    int inventory_rc=nf_ps5_network_inventory_startup(
        &app.snapshot,&app.inventory_signature);
    if(inventory_rc==0)
        app.interface_signature=nf_ps5_network_interface_signature(&app.snapshot);
    if(inventory_rc!=0&&policy.runtime.mode!=NF_MODE_OBSERVE){
        if(policy.runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT){
            app.inventory_signature=0;
            puts("[nanofirewall] WARNING stage=network-inventory reason=incomplete-snapshot mode=allow_internet_except action=CONTINUE_FILTER_WITHOUT_LOCAL_ROUTE_RULES");
            /* Emit exact parser diagnostics once, but do not mutate anything. */
            nf_ps5_probe_snapshot_readonly(&app.snapshot);
        }else{
            puts("[nanofirewall] ERROR stage=network-inventory reason=incomplete-snapshot filter=NOT_ACTIVE no-route-mutation exit=19");
            nf_firewall_policy_free(&policy);
            nf_log_close();
            nf_ps5_lock_release(&lock_fd);
            return 19;
        }
    }
    if(policy.runtime.mode==NF_MODE_OBSERVE)nf_ps5_probe_snapshot_readonly(&app.snapshot);
    /* In allowlist/default-DENY mode, prepare the real interface map on
     * every startup BEFORE admission. Do not claim enforcement via an
     * IPFW hook that has never been packet-effect-qualified on firmware. */
    if(!ipfw_ready&&
       (policy.runtime.mode==NF_MODE_BLOCK_INTERNET_EXCEPT||
        policy.runtime.mode==NF_MODE_RULES)){
        printf("[nanofirewall] ERROR stage=backend-admission mode=%s interface-baseline=%s reason=IPFW_PACKET_EFFECT_UNQUALIFIED filter=NOT_ACTIVE no-network-mutation exit=13\n",
               runtime_mode_name(policy.runtime.mode),
               app.interface_signature?"CAPTURED":"UNAVAILABLE");
        nf_log_close();
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 13;
    }
    (void)check_power_stop();
    if (nf_ps5_status_init(
            &app.status, NF_PS5_STATUS_PATH,
            policy.runtime.reconcile_ms) != 0) {
        puts("[nanofirewall] ERROR stage=status reason=init-failed backend=not-started filter=NOT_ACTIVE exit=5");
        nf_log_close();
        nf_ps5_lock_release(&lock_fd);
        nf_firewall_policy_free(&policy);
        return 5;
    }

    if(nf_log_prune_traffic(NF_PS5_RUNTIME_DIR "/network-rejected.log",NF_PS5_RUNTIME_DIR "/network-rejected.prev.log")!=0)
        puts("[nanofirewall] traffic-log-prune=failed");
    if(policy.runtime.debug){
        if(nf_reject_log_open(NF_PS5_RUNTIME_DIR "/network-rejected.log",NF_PS5_RUNTIME_DIR "/network-rejected.prev.log")!=0)
            puts("[nanofirewall] traffic-log=unavailable");
        else nf_reject_log_printf("SESSION mode=%s; bounded native IPFW verdicts when supported; no BPF capture",
            policy.runtime.mode==NF_MODE_OBSERVE?"OBSERVE_NO_FILTER":"ACTIVE_CANDIDATE");
    }
    int exit_code;
    printf("[nanofirewall] INFO stage=backend-selection mode=%s ipfw-qualified=%d planned-backend=%s\n",
           runtime_mode_name(policy.runtime.mode),ipfw_ready,
           policy.runtime.mode==NF_MODE_OBSERVE?"observe":
           (policy.runtime.mode==NF_MODE_NO_INTERNET&&!ipfw_ready&&
            !nf_ipfw_allows_manual_resident())?"route":"ipfw");
    (void)check_power_stop();
    if (!g_running) {
        puts("[nanofirewall] shutdown: startup cancelled before runtime admission");
        exit_code = 0;
    } else if (policy.runtime.mode == NF_MODE_OBSERVE) {
        exit_code = run_observe_runtime(&app,&policy);
    } else if (policy.runtime.mode == NF_MODE_NO_INTERNET) {
        /*
         * Prefer the complete packet firewall when qualified. Route
         * isolation remains an allowed fallback only for this total-WAN-deny
         * profile.
         */
        if (ipfw_ready || nf_ipfw_allows_manual_resident())
            exit_code = run_packet_runtime(&app, &policy, &firmware, safeguard_mode);
        else
            exit_code = run_route_runtime(&app, &policy, &firmware);
    } else {
        /*
         * Selective modes need real packet-rule semantics. Never reinterpret
         * them as NO_INTERNET.
         */
        exit_code = run_packet_runtime(
            &app, &policy, &firmware, safeguard_mode);
    }

    nf_ps5_status_remove(&app.status);
    nf_reject_log_close();
    if (exit_code != 0 && g_stop_signal == 0)
        nf_notify_launch(runtime_mode_name(policy.runtime.mode),
                         "STOPPED / ERROR - see log");
    printf("[nanofirewall] INFO stage=exit mode=%s exit=%d; resident stopped; inspect cleanup result above\n",
           runtime_mode_name(policy.runtime.mode),exit_code);
    nf_log_printf("[nanofirewall] lifecycle phase=STOP_RETURN signal=%d exit=%d; power-transition=UNVERIFIED\n",
                  (int)g_stop_signal,exit_code);
    ps5_power_monitor_close(&g_power_monitor);
    nf_log_close();
    nf_ps5_lock_release(&lock_fd);
    nf_firewall_policy_free(&policy);
    return exit_code;
}
