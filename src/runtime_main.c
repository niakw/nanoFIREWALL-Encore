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
#include "ps5_snapshot_source.h"
#include "qualification_gate.h"
#include "runtime_core.h"
#include "sony_adapter.h"

#include <ps5/kernel.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "runtime_log.h"
#include "kernel_trace_ps5.h"
#include "custom_ip_cache.h"
#ifndef NF_BUILD_SHA
#define NF_BUILD_SHA "unknown"
#endif
#include "local_dns_ps5.h"
#include "priority_domain_names.inc"
#include "database_update.h"
#include "native_https_ps5.h"
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define printf nf_log_printf
#define puts nf_log_puts
void nf_ipfw_probe_readonly(void);

typedef struct {
    nf_ps5_snapshot_source snapshot;
    nf_ps5_status_context status;
    int last_snapshot_result;
    unsigned snapshot_reported;
    unsigned last_reason;
    unsigned last_state;
} app_context;

static volatile sig_atomic_t g_running = 1;
static atomic_int worker_stop = ATOMIC_VAR_INIT(0);
#define NF_STOP_WORKER_WAIT_MS 500u
#define NF_EXIT_WORKER_STALLED 18
#define NF_PRIORITY_REFRESH_MAX 256u
#define NF_PRIORITY_WORKERS 8u
static int discovery_stopping(void *ctx) {
    (void)ctx;
    return atomic_load_explicit(&worker_stop,memory_order_acquire)!=0 || !g_running;
}

static void on_signal(int signal_number) {
    (void)signal_number;
    g_running = 0;
}

static uint64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
        now.tv_sec < 0 || now.tv_nsec < 0)
        return 0;
    return (uint64_t)now.tv_sec * 1000u +
           (uint64_t)now.tv_nsec / 1000000u;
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
    if (nf_ps5_collect_packet_scope(&app->snapshot, &route_snapshot) != 0)
        return -1;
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

static int publish_packet_status(app_context *app,
                                 nf_packet_runtime_result result,
                                 const nf_packet_runtime *runtime,
                                 uint64_t sequence) {
    nf_controller_state state = NF_STATE_DEGRADED;
    if (result == NF_PACKET_RUNTIME_OK &&
        runtime->tx_session.state == NF_IPFW_TX_VERIFIED &&
        nf_ipfw_qualification_allows_runtime(nf_ipfw_qualification_current(),13,60))
        state = NF_STATE_VERIFIED;
    else if (result == NF_PACKET_RUNTIME_RESTORED)
        state = NF_STATE_RESTORED;

    int rc = nf_ps5_publish_status_kind(
        &app->status, state,
        state == NF_STATE_VERIFIED ?
            NF_STATUS_POLICY_PACKET_FILTER_V1 :
            NF_STATUS_POLICY_NONE,
        sequence);
    if (rc != 0) {
        nf_ps5_status_remove(&app->status);
        return -1;
    }

    if(sequence==1||sequence%40==0||result!=NF_PACKET_RUNTIME_OK)printf("[nanofirewall] backend=ipfw state=%s runtime=%s generation=%llu sequence=%llu\n",
           nf_controller_state_name(state),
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
        uint32_t step=milliseconds>100u?100u:milliseconds;
        struct timespec requested={.tv_sec=0,.tv_nsec=(long)step*1000000L};
        while(g_running && nanosleep(&requested,&requested)!=0) {
            if(errno!=EINTR)return;
        }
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
    pthread_t threads[NF_PRIORITY_WORKERS];
    size_t thread_count;
    atomic_size_t cursor;
    atomic_int remaining,done;
    pthread_mutex_t lock;
    int running,result;
    nf_cidr entries[NF_PRIORITY_REFRESH_MAX];
    size_t count,names_resolved;
} priority_refresh_job;

static int priority_append(priority_refresh_job *job,nf_rule_family family,const uint8_t address[16]) {
    if(!job||!address||!nf_public_ip(family,address))return 0;
    nf_cidr cidr={0};
    cidr.family=family;
    cidr.prefix_length=family==NF_RULE_AF_IPV4?32u:family==NF_RULE_AF_IPV6?128u:0u;
    if(!cidr.prefix_length)return 0;
    memcpy(cidr.address,address,family==NF_RULE_AF_IPV4?4u:16u);
    pthread_mutex_lock(&job->lock);
    for(size_t i=0;i<job->count;++i)
        if(job->entries[i].family==cidr.family &&
           job->entries[i].prefix_length==cidr.prefix_length &&
           !memcmp(job->entries[i].address,cidr.address,16)) {
            pthread_mutex_unlock(&job->lock);
            return 0;
        }
    if(job->count>=NF_PRIORITY_REFRESH_MAX) {
        job->result=-1;
        pthread_mutex_unlock(&job->lock);
        return -1;
    }
    job->entries[job->count++]=cidr;
    pthread_mutex_unlock(&job->lock);
    return 1;
}

static void *priority_refresh_worker(void *opaque) {
    priority_refresh_job *job=opaque;
    const size_t total=sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]);
    for(;;) {
        size_t index=atomic_fetch_add_explicit(&job->cursor,1,memory_order_relaxed);
        if(index>=total||discovery_stopping(NULL))break;
        int resolved=0;
        for(unsigned q=0;q<2u&&!discovery_stopping(NULL);++q) {
            nf_dns_resolution r={0};
            uint16_t type=q?28u:1u;
            if(nf_ps5_local_dns_fallback(nf_priority_deny_names[index],type,&r,discovery_stopping,NULL)!=0)
                continue;
            for(size_t i=0;i<r.count;++i) {
                if((type==1u&&r.families[i]!=NF_RULE_AF_IPV4) ||
                   (type==28u&&r.families[i]!=NF_RULE_AF_IPV6))
                    continue;
                int added=priority_append(job,r.families[i],r.addresses[i]);
                if(added<0)break;
                if(added>0)resolved=1;
            }
        }
        if(resolved) {
            pthread_mutex_lock(&job->lock);
            ++job->names_resolved;
            pthread_mutex_unlock(&job->lock);
        }
    }
    if(atomic_fetch_sub_explicit(&job->remaining,1,memory_order_acq_rel)==1)
        atomic_store_explicit(&job->done,1,memory_order_release);
    return NULL;
}

static int priority_refresh_start(priority_refresh_job *job) {
    if(!job)return -1;
    memset(job,0,sizeof(*job));
    if(pthread_mutex_init(&job->lock,NULL)!=0)return -1;
    atomic_init(&job->cursor,0);
    atomic_init(&job->done,0);
    const size_t total=sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]);
    size_t wanted=total<NF_PRIORITY_WORKERS?total:NF_PRIORITY_WORKERS;
    atomic_init(&job->remaining,(int)wanted);
    for(size_t i=0;i<wanted;++i) {
        if(pthread_create(&job->threads[job->thread_count],NULL,priority_refresh_worker,job)==0)
            ++job->thread_count;
        else
            atomic_fetch_sub_explicit(&job->remaining,1,memory_order_acq_rel);
    }
    if(!job->thread_count) {
        pthread_mutex_destroy(&job->lock);
        atomic_store(&job->done,1);
        return -1;
    }
    job->running=1;
    if(atomic_load(&job->remaining)==0)
        atomic_store(&job->done,1);
    return 0;
}

static void priority_refresh_join(priority_refresh_job *job) {
    if(!job||!job->running)return;
    for(size_t i=0;i<job->thread_count;++i)
        pthread_join(job->threads[i],NULL);
    job->running=0;
    pthread_mutex_destroy(&job->lock);
}

typedef struct {
    pthread_t thread;
    int running,result;
    atomic_int done;
    size_t index;
    char hostname[NF_DOMAIN_PATTERN_MAX+1u];
    nf_dns_resolution resolution;
} discovery_job;
static void *discover_worker(void *opaque) {
    discovery_job *job=opaque;
    nf_dns_resolution resolution;
    int rc=nf_ps5_local_dns_resolve_until(job->hostname,&resolution,discovery_stopping,NULL);
    if(rc==0)job->resolution=resolution;
    job->result=rc;
    atomic_store_explicit(&job->done,1,memory_order_release);
    return NULL;
}
static int discovery_collect(discovery_job *job,nf_packet_runtime *runtime,nf_domain_list *notfound) {
    if(!job->running)return 0;
    if(!atomic_load_explicit(&job->done,memory_order_acquire))return 0;
    pthread_join(job->thread,NULL);job->running=0;
    if(!g_running||!nf_policy_custom_eligible(runtime->policy,job->index))return 0;
    if(job->result!=0) {
        nf_domain_result added=nf_domain_list_add(notfound,job->hostname);
        if(added!=NF_DOMAIN_OK&&added!=NF_DOMAIN_DUPLICATE)return -1;
        if(nf_ps5_save_notfound(runtime->policy->runtime.mode,notfound)!=0)return -1;
        printf("[nanofirewall] local-discovery=notfound-persisted-no-retry hostname=%s\n",job->hostname);
        return 0;
    }
    nf_dns_resolution *r=&job->resolution;
    uint32_t retention=r->ttl_seconds;
    /* Deny retention is for the next launch cache, not a DNS TTL.
     * Never extend an allowlist observation. */
    if(runtime->policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT&&retention<120u)retention=120u;
    int ok=nf_dynamic_ipset_merge(&runtime->dynamic_ips,job->index,monotonic_ms(),
                                  retention,r->families,r->addresses,r->count)==NF_DYNAMIC_IP_OK;
    printf("[nanofirewall] local-discovery=%s hostname=%s addresses=%zu\n",
           ok?"resolved-next-start":"capacity-error",job->hostname,r->count);
    return ok;
}
static void discovery_start(discovery_job *job,const nf_packet_runtime *runtime,size_t *cursor,const nf_domain_list *notfound) {
    if(!g_running||job->running)return;
    const nf_domain_list *names=nf_custom_domains(runtime->policy);
    if(!names||!names->count)return;
    uint64_t now=monotonic_ms();
    /* Walk the selected INI exactly once per session, never wrap the cursor. */
    while(*cursor<names->count) {
        size_t index=(*cursor)++;
        if(!nf_policy_custom_eligible(runtime->policy,index))continue;
        if(nf_domain_list_match(notfound,names->items[index],NULL))continue;
        int cached=0;
        for(size_t i=0;i<runtime->dynamic_ips.count;++i)
            if(runtime->dynamic_ips.items[i].domain_index==index&&
               runtime->dynamic_ips.items[i].expires_at_ms>now){cached=1;break;}
        if(cached)continue;
        job->index=index;atomic_store(&job->done,0);strcpy(job->hostname,names->items[index]);
        if(pthread_create(&job->thread,NULL,discover_worker,job)==0)job->running=1;
        return;
    }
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
    if(nf_ps5_read_base(job->mode,&local,&len)==0)
        rc=nf_db_fetch_update(job->mode,local,len,nf_https_fetch,&job->https,&fresh,&bytes);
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

static int sample_reject_counters(nf_ipfw_backend_ps5 *backend,
                                  const nf_packet_runtime *runtime,
                                  nf_reject_tracker *tracker) {
    nf_reject_summary stats;
    int rc=nf_ipfw_backend_ps5_reject_sample(
        backend,&runtime->active_plan,runtime->tx_session.generation,
        tracker,emit_rejected_rule,backend,&stats);
    if(rc==0) {
        if(stats.baseline_reset)
            nf_reject_log_printf("COUNTER_BASELINE generation=%llu; interval coverage begins now",
                (unsigned long long)runtime->tx_session.generation);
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
    const nf_firmware_version *firmware) {
    const nf_ipfw_qualification_profile *qualification =
        nf_ipfw_qualification_current();

    int qualified=nf_ipfw_qualification_allows_runtime(qualification,firmware->major,firmware->minor);
    if (!qualified && !nf_ipfw_allows_manual_resident(firmware->major,firmware->minor)) {
        printf("[nanofirewall] ERROR stage=backend-admission backend=ipfw mode=%s firmware=%u.%02u qualified=%d manual-mode-supported=%d; filter not activated; exit=11\n",
               runtime_mode_name(policy->runtime.mode),(unsigned)firmware->major,
               (unsigned)firmware->minor,qualified,
               nf_ipfw_allows_manual_resident(firmware->major,firmware->minor));
        puts("[nanofirewall] INFO manual IPFW admission requires firmware 13.60; no automatic mode substitution");
        return 11;
    }


    printf("[nanofirewall] INFO stage=backend-admission backend=ipfw mode=%s profile=%s packet-effects=%s\n",
           runtime_mode_name(policy->runtime.mode),qualified?"qualified":"manual-unqualified",
           qualified?"qualified-profile":"NOT_VERIFIED");
    if(!g_running)return 0;
    nf_ipfw_backend_ps5 backend;
    memset(&backend, 0, sizeof(backend));
    backend.fd = -1;
    nf_ipfw_backend_result opened =
        nf_ipfw_backend_ps5_open(
            &backend, qualification,
            firmware->major, firmware->minor);
    if (opened != NF_IPFW_BACKEND_OK) {
        printf("[nanofirewall] ipfw-backend=%s\n",
               nf_ipfw_backend_result_name(opened));
        return 13;
    }

    nf_filter_backend_caps effective_caps =
        qualified?qualification->filter_caps:nf_ipfw_manual_caps();
    /* Numeric interface constraints are not encoded by this native backend.
     * Reject them explicitly before preparing or mutating any rule. */
    effective_caps.capabilities &= ~NF_FILTER_CAP_INTERFACE;
    nf_filter_compile_result supported=nf_filter_policy_supported(&policy->filters,&effective_caps);
    if(supported!=NF_FILTER_COMPILE_OK){
        printf("[nanofirewall] ERROR stage=policy-preflight mode=%s reason=%s; filter NOT_ACTIVE exit=14\n",
               runtime_mode_name(policy->runtime.mode),nf_filter_compile_result_name(supported));
        nf_ipfw_backend_ps5_close(&backend);
        return 14;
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
        nf_ipfw_backend_ps5_close(&backend);
        return 14;
    }

    size_t custom_count=policy->domain_database_loaded?nf_policy_custom_count(policy):0;
    uint64_t startup_wall=(uint64_t)time(NULL),startup_mono=monotonic_ms();
    int custom_ok=!custom_count||
        nf_ps5_load_custom(policy,startup_wall,startup_mono,&runtime.dynamic_ips)==0;
    if(policy->domain_database_loaded)
        printf("[nanofirewall] custom-cache=%s eligible-domains=%zu entries=%zu\n",
               custom_count?(custom_ok?"loaded":"unavailable"):"disabled-no-custom-domains",
               custom_count,runtime.dynamic_ips.count);
    if(policy->domain_database_loaded&&custom_ok){
        nf_cidr *prepared=NULL;size_t prepared_count=0;nf_action prepared_action=NF_ACTION_DENY;
        if(nf_ps5_load_or_prepare_active_table(
                policy,startup_wall,startup_mono,
                &prepared,&prepared_count,&prepared_action)==0){
            if(nf_packet_runtime_adopt_prepared_table(
                    &runtime,&prepared,prepared_count,prepared_action)!=0){
                free(prepared);
                puts("[nanofirewall] active-table=adopt-failed; compact in-memory fallback");
            }
        }else{
            puts("[nanofirewall] active-table=unavailable; compact in-memory fallback");
        }
    }
    static discovery_job job;
    atomic_init(&job.done,0);
    static priority_refresh_job priority;
    memset(&priority,0,sizeof(priority));
    int worker_ready=custom_count!=0;
    static nf_domain_list notfound;
    if(worker_ready&&nf_ps5_load_notfound(policy->runtime.mode,&notfound)!=0){
        worker_ready=0;
        puts("[nanofirewall] custom-notfound=unavailable; local discovery disabled");
    }
    size_t discovery_cursor=0;
    uint64_t next_discovery=0;
    int cache_dirty=0;
    uint64_t next_cache_save=0;
    uint64_t next_official_prepare=monotonic_ms()+30000u;
    uint64_t next_status=0;
    app->status.heartbeat_ms=2000u;
    static update_job update;
    atomic_init(&update.done,0);
    update.mode=policy->runtime.mode;
    update.https=(nf_https_context){.major=firmware->major,.minor=firmware->minor,.stop=discovery_stopping};
    static nf_reject_tracker tracker;
    memset(&tracker,0,sizeof(tracker));
    uint64_t next_sample=0;
    const uint64_t counter_interval_ms=qualified?60000u:5000u;
    int counters_available=-1;
    uint64_t sequence = 1;
    if(!g_running) {
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        return 0;
    }
    nf_packet_runtime_result result =
        nf_packet_runtime_start(&runtime, monotonic_ms());
    if(result==NF_PACKET_RUNTIME_OK && g_running){
        if(nf_ipfw_backend_ps5_activate(&backend)!=0)result=NF_PACKET_RUNTIME_APPLY_FAILED;
        else {
            result=nf_packet_runtime_tick(&runtime,monotonic_ms());
            if(result==NF_PACKET_RUNTIME_OK){
                printf("[nanofirewall] ipfw=ACTIVE_READBACK_OK native-rules=%zu table-entries=%zu; packet effects pending hardware test\n",backend.table.fixed.count+(backend.table.count?2u:0u),backend.table.count);
                printf("[nanofirewall] PACKET_EFFECT_NOT_VERIFIED ipv4-control=%s ipv6-control=%s; readback is not packet capture\n",
                       backend.enable_present[0]?"present":"absent",
                       backend.enable_present[1]?"present":"absent");
                puts("[nanofirewall] policy=STARTUP_ONLY; ordered rules frozen; exact live DENY refresh allowed");
                if(policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT &&
                   policy->domain_database_loaded && backend.table.action==NF_ACTION_DENY) {
                    const size_t priority_total=sizeof(nf_priority_deny_names)/sizeof(nf_priority_deny_names[0]);
                    if(priority_refresh_start(&priority)==0) {
                        printf("[nanofirewall] priority-refresh=start names=%zu workers=%zu resolver=%s\n",
                               priority_total,priority.thread_count,NF_LOCAL_DNS_FALLBACK);
                        for(unsigned waited=0;
                            waited<7000u && !atomic_load_explicit(&priority.done,memory_order_acquire) && g_running;
                            waited+=25u) {
                            struct timespec d={.tv_sec=0,.tv_nsec=25000000L};
                            (void)nanosleep(&d,NULL);
                        }
                        if(atomic_load_explicit(&priority.done,memory_order_acquire)) {
                            priority_refresh_join(&priority);
                            size_t added=0;
                            int refresh_rc=priority.result==0?
                                nf_ipfw_backend_ps5_add_live_denies(&backend,priority.entries,priority.count,&added):-1;
                            printf("[nanofirewall] priority-refresh=%s resolved-names=%zu discovered-ips=%zu added-denies=%zu\n",
                                   refresh_rc==0?"OK":"PARTIAL_OR_FAILED",
                                   priority.names_resolved,priority.count,added);
                        } else {
                            puts("[nanofirewall] priority-refresh=continuing-in-background");
                        }
                    } else {
                        puts("[nanofirewall] priority-refresh=unavailable; static deny table retained");
                    }
                }
                /* Seed counter identities immediately after verified activation.
                 * Manual 13.60 qualification samples every 5 seconds so short
                 * packet-path tests are observable; a qualified production
                 * profile may use the lower-overhead 60-second cadence. */
                if(policy->runtime.debug){
                int initial_counter_rc=sample_reject_counters(&backend,&runtime,&tracker);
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
                next_sample=monotonic_ms()+counter_interval_ms;
                }
            }
        }
    }
    (void)publish_packet_status(app, result, &runtime, sequence++);
    next_status=monotonic_ms()+app->status.heartbeat_ms;

    if (result != NF_PACKET_RUNTIME_OK) {
        printf("[nanofirewall] packet-runtime-start=%s\n",
               nf_packet_runtime_result_name(result));
        /* Stop on startup failure; disable hooks before removing rules. */
        g_running=0;
    }

    /* Exactly one startup attempt, only after the local plan is active and verified. */
    if(g_running&&result==NF_PACKET_RUNTIME_OK&&policy->domain_database_loaded&&nf_db_mode_supported(policy->runtime.mode)) {
        if(nf_https_ready(&update.https)&&pthread_create(&update.thread,NULL,update_worker,&update)==0) {
            update.running=1;
            puts("[nanofirewall] github-update=startup-check-once");
        } else puts("[nanofirewall] github-update=unavailable-local-retained");
    }
    while (g_running) {
        sleep_ms(policy->runtime.reconcile_ms);
        if (!g_running)
            break;

        if (result==NF_PACKET_RUNTIME_OK) {
            if(priority.running && atomic_load_explicit(&priority.done,memory_order_acquire)) {
                priority_refresh_join(&priority);
                size_t added=0;
                int refresh_rc=priority.result==0?
                    nf_ipfw_backend_ps5_add_live_denies(&backend,priority.entries,priority.count,&added):-1;
                printf("[nanofirewall] priority-refresh=%s resolved-names=%zu discovered-ips=%zu added-denies=%zu\n",
                       refresh_rc==0?"OK":"PARTIAL_OR_FAILED",
                       priority.names_resolved,priority.count,added);
            }
            /* Custom cache remains next-start only; priority refresh above can only add exact DENY hosts live. */
            nf_dynamic_ipset_expire(&runtime.dynamic_ips,monotonic_ms());
            if(worker_ready){
                int collected=discovery_collect(&job,&runtime,&notfound);
                if(collected>0)cache_dirty=1;
                if(collected<0){worker_ready=0;puts("[nanofirewall] custom-notfound=save-failed; local discovery disabled");}
            }
        }
        if(result!=NF_PACKET_RUNTIME_OK||monotonic_ms()>=next_status) {
            (void)publish_packet_status(app,result,&runtime,sequence++);
            next_status=monotonic_ms()+app->status.heartbeat_ms;
        }

        if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK&&backend.log_quota)nf_kernel_trace_poll(&backend.table,monotonic_ms());
        if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK && monotonic_ms()>=next_sample) {
            int rc=sample_reject_counters(&backend,&runtime,&tracker);
            if(rc!=0) {
                tracker.valid=0;
                if(counters_available!=0){
                    puts("[nanofirewall] reject-counters=unavailable; no rejection events inferred");
                    nf_reject_log_printf("COUNTER_UNAVAILABLE phase=interval; no rejection count inferred");
                }
            }
            counters_available=rc==0;
            next_sample=monotonic_ms()+counter_interval_ms;
        }
        if(result!=NF_PACKET_RUNTIME_OK)tracker.valid=0;
        if(g_running && result==NF_PACKET_RUNTIME_OK && policy->domain_database_loaded) {
            if(update.running&&atomic_load_explicit(&update.done,memory_order_acquire)) {
                pthread_join(update.thread,NULL);update.running=0;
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
            if(cache_dirty && custom_ok && monotonic_ms()>=next_cache_save) {
                next_cache_save=monotonic_ms()+30000u;
                if(nf_ps5_save_custom(policy,(uint64_t)time(NULL),monotonic_ms(),&runtime.dynamic_ips)==0)
                    cache_dirty=0;
            }
            if(result==NF_PACKET_RUNTIME_OK && !update.running && worker_ready && monotonic_ms()>=next_discovery) {
                discovery_start(&job,&runtime,&discovery_cursor,&notfound);
                const nf_domain_list *names=nf_custom_domains(policy);
                if(names&&discovery_cursor>=names->count&&!job.running)worker_ready=0;
                next_discovery=monotonic_ms()+30000u;
            }
        }
        if (result != NF_PACKET_RUNTIME_OK) {
            printf("[nanofirewall] packet-runtime=%s; retaining last kernel state; no full-chain retry; protection unverified\n",nf_packet_runtime_result_name(result));
            break;
        }
    }

    if(backend.log_quota)nf_kernel_trace_poll(&backend.table,UINT64_MAX-2000u);
    nf_kernel_trace_stop();
    atomic_store_explicit(&worker_stop,1,memory_order_release);
    puts("[nanofirewall] shutdown: stopping network workers");
    /* Native getaddrinfo has no controllable deadline in the pinned SDK.
     * Never join an unfinished worker, cancel native code, or free its state.
     * A stalled worker is an abnormal exit: retain the kernel state and let
     * process termination reclaim the worker and its resources. */
    if((job.running&&!wait_worker_done(&job.done)) ||
       (update.running&&!wait_worker_done(&update.done)) ||
       (priority.running&&!wait_worker_done(&priority.done))) {
        puts("[nanofirewall] shutdown: worker deadline exceeded; retaining kernel rules/hooks; protection UNKNOWN");
        nf_ps5_status_remove(&app->status);
        nf_ipfw_backend_ps5_close(&backend);
        nf_reject_log_close();
        nf_log_close();
        _exit(NF_EXIT_WORKER_STALLED);
    }
    if(priority.running)priority_refresh_join(&priority);
    if(update.running)pthread_join(update.thread,NULL);
    free(update.bytes);
    if(job.running)pthread_join(job.thread,NULL);
    /* Flush collected next-start evidence; shutdown only restores IPFW. */
    if(cache_dirty&&custom_ok&&result==NF_PACKET_RUNTIME_OK)
        (void)nf_ps5_save_custom(policy,(uint64_t)time(NULL),monotonic_ms(),&runtime.dynamic_ips);
    nf_domain_list_free(&notfound);
    puts("[nanofirewall] shutdown: network workers drained");
    int exit_code = result==NF_PACKET_RUNTIME_OK?0:15;
    /* Fault exit must not intentionally reopen the network. Preserve the
     * last kernel state; it is not necessarily protective. A clean requested
     * stop still restores the original state. */
    if(result!=NF_PACKET_RUNTIME_OK &&
       (backend.live || backend.enable_touched[0] || backend.enable_touched[1] ||
        runtime.tx_session.recovery_compromised)) {
        puts("[nanofirewall] fault-exit: retained kernel rules/hooks; protection UNKNOWN; isolate network externally");
        nf_packet_runtime_fini(&runtime);
        nf_ipfw_backend_ps5_close(&backend);
        return 16;
    }
    /* Last read-only sample before hooks are disabled and counters removed. */
    if(policy->runtime.debug&&result==NF_PACKET_RUNTIME_OK&&backend.live){
        nf_reject_log_printf("COUNTER_FINAL before restoring original firewall state");
        if(sample_reject_counters(&backend,&runtime,&tracker)!=0)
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
            app, restored, &runtime, sequence++);
        puts("[nanofirewall] ipfw-restore=complete");
    }

    nf_packet_runtime_fini(&runtime);
    nf_ipfw_backend_ps5_close(&backend);
    return exit_code;
}

static int run_observe_runtime(app_context *app,const nf_firewall_policy *policy) {
    uint64_t sequence=0;int last=-2;
    while(g_running) {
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

    nf_runtime_result result = nf_runtime_start(&runtime);
    if (result == NF_RUNTIME_UNQUALIFIED) {
        if (sony_open)
            (void)nf_sony_adapter_close(&sony);
        return 8;
    }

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
    int lock_fd = -1;
    if (nf_ps5_lock_acquire(NF_PS5_LOCK_PATH, &lock_fd) != 0) {
        puts("[nanofirewall] singleton=already-running-or-lock-failed");
        return 3;
    }
    if (nf_log_open(NF_PS5_RUNTIME_DIR "/nanofirewall.log",
                    NF_PS5_RUNTIME_DIR "/nanofirewall.prev.log") != 0) {
        puts("[nanofirewall] persistent-log=unavailable; refusing diagnostic launch");
        nf_ps5_lock_release(&lock_fd);
        return 17;
    }
    /* Same native thread-name mechanism used by PS5 payload-dev/ftpsrv.
     * Keep the label short enough for process viewers' thread-name fields.
     * No kernel-memory writes or dependency on a particular loader. */
    errno=0;
    long name_rc=syscall(SYS_thr_set_name,-1,"nanofirewall");
    int name_errno=errno;
    printf("[nanofirewall] process-label=nanofirewall thread-name-rc=%ld errno=%d pid=%ld\n",
           name_rc,name_errno,(long)getpid());
    puts("nanoFirewall-Encore resident candidate");
    printf("[nanofirewall] build-commit=%s custom-policy=official-mask-and-negative-cache-v3\n",NF_BUILD_SHA);
    puts("Manual active resident test; packet-effect qualification pending; no autoload.");

    nf_firewall_policy policy;
    nf_firewall_policy_init(&policy);
    if (nf_ps5_load_policy(NF_PS5_CONFIG_PATH, &policy) != 0) {
        puts("[nanofirewall] ERROR stage=startup result=CONFIGURATION_REJECTED backend=not-started filter=NOT_ACTIVE exit=2");
        nf_firewall_policy_free(&policy);
        nf_log_close();
        nf_ps5_lock_release(&lock_fd);
        return 2;
    }

    printf("[nanofirewall] INFO stage=policy mode=%s mode-id=%d legacy-observe=%u default-in=%s default-out=%s domains-allow=%zu domains-deny=%zu static-rules=%zu lan-interfaces=%zu reconcile-ms=%u\n",
           runtime_mode_name(policy.runtime.mode),(int)policy.runtime.mode,
           (unsigned)policy.qualification_observe,
           policy.filters.default_in==NF_ACTION_DENY?"DENY":"ALLOW",
           policy.filters.default_out==NF_ACTION_DENY?"DENY":"ALLOW",
           policy.allow_domains.count,policy.deny_domains.count,policy.filters.rule_count,
           policy.runtime.trusted_interface_count,(unsigned)policy.runtime.reconcile_ms);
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

    if (policy.runtime.mode == NF_MODE_OBSERVE) {
        puts("[nanofirewall] IPFW capability inventory: read-only");
        nf_ipfw_probe_readonly();
    }
    static app_context app;
    memset(&app, 0, sizeof(app));
    nf_ps5_snapshot_source_init(
        &app.snapshot, &policy.runtime);
    if(policy.runtime.mode==NF_MODE_OBSERVE)nf_ps5_probe_snapshot_readonly(&app.snapshot);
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
    int ipfw_ready = nf_ipfw_qualification_allows_runtime(
        nf_ipfw_qualification_current(),
        firmware.major, firmware.minor);

    printf("[nanofirewall] INFO stage=backend-selection mode=%s ipfw-qualified=%d planned-backend=%s\n",
           runtime_mode_name(policy.runtime.mode),ipfw_ready,
           policy.runtime.mode==NF_MODE_OBSERVE?"observe":
           (policy.runtime.mode==NF_MODE_NO_INTERNET&&!ipfw_ready&&
            !nf_ipfw_allows_manual_resident(firmware.major,firmware.minor))?"route":"ipfw");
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
        if (ipfw_ready || nf_ipfw_allows_manual_resident(firmware.major,firmware.minor))
            exit_code = run_packet_runtime(&app, &policy, &firmware);
        else
            exit_code = run_route_runtime(&app, &policy, &firmware);
    } else {
        /*
         * Selective modes need real packet-rule semantics. Never reinterpret
         * them as NO_INTERNET.
         */
        exit_code = run_packet_runtime(
            &app, &policy, &firmware);
    }

    nf_ps5_status_remove(&app.status);
    nf_reject_log_close();
    printf("[nanofirewall] INFO stage=exit mode=%s exit=%d; resident stopped; inspect cleanup result above\n",
           runtime_mode_name(policy.runtime.mode),exit_code);
    nf_log_close();
    nf_ps5_lock_release(&lock_fd);
    nf_firewall_policy_free(&policy);
    return exit_code;
}
