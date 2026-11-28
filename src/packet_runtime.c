#include "packet_runtime.h"

#include <string.h>

static int companion_available(const nf_packet_runtime *runtime) {
    if (!runtime->ops.dns_companion_available)
        return 0;
    return runtime->ops.dns_companion_available(runtime->ops.ctx) == 1;
}

static nf_packet_runtime_result build_effective(
    nf_packet_runtime *runtime,
    uint64_t now_ms,
    nf_ipfw_plan *plan) {
    nf_packet_snapshot snapshot;
    memset(&snapshot,0,sizeof(snapshot));
    if (!runtime->ops.collect ||
        runtime->ops.collect(runtime->ops.ctx,&snapshot) != 0 ||
        (!snapshot.routes && snapshot.route_count) ||
        (!snapshot.details && snapshot.route_count))
        return NF_PACKET_RUNTIME_SNAPSHOT_FAILED;

    nf_rule_set effective;
    nf_rule_set_init(&effective,
                     runtime->policy->filters.default_in,
                     runtime->policy->filters.default_out);

    size_t static_count=0;
    nf_materialize_result materialized =
        nf_materialize_policy_split(runtime->policy,
                              snapshot.routes,
                              snapshot.details,
                              snapshot.route_count,
                              &runtime->dynamic_ips,
                              now_ms,
                              &effective,&static_count);
    if (materialized != NF_MATERIALIZE_OK) {
        nf_rule_set_free(&effective);
        return NF_PACKET_RUNTIME_MATERIALIZE_FAILED;
    }

    nf_filter_compile_result supported =
        nf_filter_policy_supported(&effective,
                                   &runtime->effective_caps);
    if (supported != NF_FILTER_COMPILE_OK) {
        nf_rule_set_free(&effective);
        return NF_PACKET_RUNTIME_REQUIREMENTS_FAILED;
    }

    nf_ipfw_plan_result built =
        nf_ipfw_plan_build(&effective,plan);
    nf_rule_set_free(&effective);
    if (built != NF_IPFW_PLAN_OK)
        return NF_PACKET_RUNTIME_PLAN_FAILED;
    if(nf_ipfw_plan_pin_dynamic(plan,static_count,runtime->active_plan.count?&runtime->active_plan:NULL)!=0)
        return NF_PACKET_RUNTIME_PLAN_FAILED;

    return NF_PACKET_RUNTIME_OK;
}

nf_packet_runtime_result nf_packet_runtime_preflight(nf_packet_runtime *runtime,const nf_firewall_policy *policy,uint64_t now_ms) {
    if(!runtime||!policy)return NF_PACKET_RUNTIME_PLAN_FAILED;
    const nf_firewall_policy *previous=runtime->policy;
    runtime->policy=policy;
    nf_ipfw_plan plan={0};
    nf_packet_runtime_result rc=build_effective(runtime,now_ms,&plan);
    runtime->policy=previous;
    nf_ipfw_plan_free(&plan);
    return rc;
}

static nf_packet_runtime_result check_requirements(
    nf_packet_runtime *runtime) {
    if (!runtime->hardware_qualified)
        return NF_PACKET_RUNTIME_UNQUALIFIED;

    int companion = 0;
    if (!runtime->policy->domain_database_loaded &&
        (runtime->policy->dns_profile_explicit ||
         runtime->policy->deny_domains.count ||
         runtime->policy->allow_domains.count))
        companion = companion_available(runtime);

    nf_policy_requirement_result requirements =
        nf_policy_requirements_check(runtime->policy,
                                     &runtime->effective_caps,
                                     companion);
    if (requirements != NF_POLICY_REQ_OK)
        return NF_PACKET_RUNTIME_REQUIREMENTS_FAILED;
    return NF_PACKET_RUNTIME_OK;
}

int nf_packet_runtime_init(
    nf_packet_runtime *runtime,
    const nf_firewall_policy *policy,
    nf_filter_backend_caps effective_caps,
    int hardware_qualified,
    const nf_ipfw_tx_backend *tx_backend,
    const nf_packet_runtime_ops *ops) {
    if (!runtime || !policy || !tx_backend || !ops ||
        !ops->collect || !tx_backend->snapshot ||
        !tx_backend->set_state || !tx_backend->add_plan ||
        !tx_backend->swap_sets || !tx_backend->delete_set ||
        !tx_backend->verify_plan)
        return -1;

    memset(runtime,0,sizeof(*runtime));
    runtime->policy=policy;
    runtime->effective_caps=effective_caps;
    runtime->hardware_qualified=hardware_qualified?1u:0u;
    runtime->tx_backend=*tx_backend;
    runtime->ops=*ops;
    nf_ipfw_tx_session_init(&runtime->tx_session);
    nf_dynamic_ipset_init(&runtime->dynamic_ips);
    nf_ipfw_plan_init(&runtime->active_plan);
    return 0;
}

void nf_packet_runtime_fini(nf_packet_runtime *runtime) {
    if (!runtime)
        return;
    nf_dynamic_ipset_free(&runtime->dynamic_ips);
    nf_ipfw_plan_free(&runtime->active_plan);
    memset(runtime,0,sizeof(*runtime));
}

nf_packet_runtime_result nf_packet_runtime_start(
    nf_packet_runtime *runtime,
    uint64_t now_ms) {
    if (!runtime || runtime->started)
        return NF_PACKET_RUNTIME_APPLY_FAILED;
    runtime->started=1;

    nf_packet_runtime_result check=check_requirements(runtime);
    if (check!=NF_PACKET_RUNTIME_OK)
        return check;

    nf_dynamic_ipset_expire(&runtime->dynamic_ips,now_ms);
    nf_ipfw_plan candidate;
    nf_ipfw_plan_init(&candidate);
    nf_packet_runtime_result built=
        build_effective(runtime,now_ms,&candidate);
    if (built!=NF_PACKET_RUNTIME_OK) {
        nf_ipfw_plan_free(&candidate);
        return built;
    }

    nf_ipfw_tx_result applied=
        nf_ipfw_tx_apply(&runtime->tx_session,
                         &candidate,
                         &runtime->tx_backend);
    if (applied!=NF_IPFW_TX_OK) {
        nf_ipfw_plan_free(&candidate);
        return runtime->tx_session.recovery_compromised?
               NF_PACKET_RUNTIME_COMPROMISED:
               NF_PACKET_RUNTIME_APPLY_FAILED;
    }

    nf_ipfw_plan_free(&runtime->active_plan);
    runtime->active_plan=candidate;
    runtime->converged=1;
    ++runtime->cycles;
    return NF_PACKET_RUNTIME_OK;
}

nf_packet_runtime_result nf_packet_runtime_tick(
    nf_packet_runtime *runtime,
    uint64_t now_ms) {
    if (!runtime || !runtime->started)
        return NF_PACKET_RUNTIME_APPLY_FAILED;
    if (runtime->tx_session.recovery_compromised)
        return NF_PACKET_RUNTIME_COMPROMISED;

    if(runtime->reconcile_interval_ms&&now_ms<runtime->next_reconcile_ms)return NF_PACKET_RUNTIME_OK;
    runtime->next_reconcile_ms=now_ms+runtime->reconcile_interval_ms;
    runtime->converged=0;
    nf_packet_runtime_result check=check_requirements(runtime);
    if (check!=NF_PACKET_RUNTIME_OK)
        return check;

    nf_dynamic_ipset_expire(&runtime->dynamic_ips,now_ms);
    nf_ipfw_plan candidate;
    nf_ipfw_plan_init(&candidate);
    nf_packet_runtime_result built=
        build_effective(runtime,now_ms,&candidate);
    if (built!=NF_PACKET_RUNTIME_OK) {
        nf_ipfw_plan_free(&candidate);
        return built;
    }

    if (nf_ipfw_plan_equal(&runtime->active_plan,&candidate)) {
        int verified=runtime->tx_backend.verify_plan(
            runtime->tx_backend.ctx,
            NF_IPFW_ACTIVE_SET,
            &runtime->active_plan);
        nf_ipfw_plan_free(&candidate);
        ++runtime->cycles;
        if (verified==1) {
            runtime->converged=1;
            return NF_PACKET_RUNTIME_OK;
        }
        if (verified<0) {
            runtime->tx_session.recovery_compromised=1;
            runtime->tx_session.state=NF_IPFW_TX_DEGRADED;
            return NF_PACKET_RUNTIME_COMPROMISED;
        }
        runtime->tx_session.state=NF_IPFW_TX_DEGRADED;
        return NF_PACKET_RUNTIME_VERIFY_FAILED;
    }

    nf_ipfw_plan batch={0};
    nf_action action=runtime->policy->runtime.mode==NF_MODE_ALLOW_INTERNET_EXCEPT?NF_ACTION_DENY:NF_ACTION_ALLOW;
    if(!runtime->apply_delta||nf_ipfw_plan_delta_batch(&runtime->active_plan,&candidate,action,&batch)!=0){
        nf_ipfw_plan_free(&candidate);return NF_PACKET_RUNTIME_PLAN_FAILED;
    }
    int complete=nf_ipfw_plan_equal(&candidate,&batch);
    nf_ipfw_plan_free(&candidate);
    if(nf_ipfw_plan_equal(&runtime->active_plan,&batch)){
        nf_ipfw_plan_free(&batch);return NF_PACKET_RUNTIME_PLAN_FAILED;
    }
    if(runtime->apply_delta(runtime->tx_backend.ctx,&runtime->active_plan,&batch,action)!=0){
        nf_ipfw_plan_free(&batch);
        runtime->tx_session.recovery_compromised=1;
        runtime->tx_session.state=NF_IPFW_TX_DEGRADED;
        return NF_PACKET_RUNTIME_COMPROMISED;
    }
    nf_ipfw_plan_free(&runtime->active_plan);
    runtime->active_plan=batch;
    runtime->converged=complete?1u:0u;
    ++runtime->tx_session.generation;
    ++runtime->cycles;
    return NF_PACKET_RUNTIME_OK;
}

nf_dns_observation_result nf_packet_runtime_observe_dns(
    nf_packet_runtime *runtime,
    const char *hostname,
    uint64_t now_ms,
    nf_dns_resolve_fn resolver,
    void *resolver_ctx) {
    if (!runtime || !runtime->policy)
        return NF_DNS_OBSERVATION_NOT_ALLOWED;

    const nf_domain_list *domains = NULL;
    if (runtime->policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT)
        domains = &runtime->policy->allow_domains;
    else if (runtime->policy->runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT)
        domains = &runtime->policy->deny_domains;
    else
        return NF_DNS_OBSERVATION_NOT_ALLOWED;

    if(runtime->policy->domain_database_loaded) {
        /* Exact custom names only; never associate an observation with a
         * preceding overlapping wildcard from the official list. */
        size_t index=0;
        while(index<domains->count&&strcmp(domains->items[index],hostname?hostname:""))++index;
        if(!nf_policy_custom_eligible(runtime->policy,index))return NF_DNS_OBSERVATION_NOT_ALLOWED;
        nf_domain_list one={.items=&domains->items[index],.count=1,.capacity=1};
        nf_dynamic_ipset temporary={0};
        nf_dns_observation_result rc=nf_dns_observation_apply(&one,hostname,now_ms,resolver,resolver_ctx,&temporary);
        if(rc==NF_DNS_OBSERVATION_OK&&temporary.count) {
            nf_rule_family families[NF_DYNAMIC_IP_PER_DOMAIN_MAX];
            uint8_t addresses[NF_DYNAMIC_IP_PER_DOMAIN_MAX][16];
            for(size_t i=0;i<temporary.count;++i){
                families[i]=temporary.items[i].family;
                memcpy(addresses[i],temporary.items[i].address,16);
            }
            uint32_t ttl=(uint32_t)((temporary.items[0].expires_at_ms-now_ms)/1000u);
            if(nf_dynamic_ipset_merge(&runtime->dynamic_ips,index,now_ms,ttl,families,addresses,temporary.count)!=NF_DYNAMIC_IP_OK)
                rc=NF_DNS_OBSERVATION_IPSET_FAILED;
        }
        nf_dynamic_ipset_free(&temporary);return rc;
    }
    return nf_dns_observation_apply(
        domains,
        hostname,
        now_ms,
        resolver,
        resolver_ctx,
        &runtime->dynamic_ips);
}

nf_packet_runtime_result nf_packet_runtime_restore(
    nf_packet_runtime *runtime) {
    if (!runtime || !runtime->started)
        return NF_PACKET_RUNTIME_RESTORED;

    nf_ipfw_tx_result restored=
        nf_ipfw_tx_restore(&runtime->tx_session,
                           &runtime->tx_backend);
    if (restored!=NF_IPFW_TX_RESTORED_OK)
        return NF_PACKET_RUNTIME_COMPROMISED;
    nf_ipfw_plan_free(&runtime->active_plan);
    nf_ipfw_plan_init(&runtime->active_plan);
    return NF_PACKET_RUNTIME_RESTORED;
}

const char *nf_packet_runtime_result_name(
    nf_packet_runtime_result result) {
    switch(result) {
    case NF_PACKET_RUNTIME_OK:return "OK";
    case NF_PACKET_RUNTIME_UNQUALIFIED:return "UNQUALIFIED";
    case NF_PACKET_RUNTIME_REQUIREMENTS_FAILED:return "REQUIREMENTS_FAILED";
    case NF_PACKET_RUNTIME_SNAPSHOT_FAILED:return "SNAPSHOT_FAILED";
    case NF_PACKET_RUNTIME_MATERIALIZE_FAILED:return "MATERIALIZE_FAILED";
    case NF_PACKET_RUNTIME_PLAN_FAILED:return "PLAN_FAILED";
    case NF_PACKET_RUNTIME_APPLY_FAILED:return "APPLY_FAILED";
    case NF_PACKET_RUNTIME_VERIFY_FAILED:return "VERIFY_FAILED";
    case NF_PACKET_RUNTIME_COMPROMISED:return "COMPROMISED";
    case NF_PACKET_RUNTIME_RESTORED:return "RESTORED";
    default:return "UNKNOWN";
    }
}
