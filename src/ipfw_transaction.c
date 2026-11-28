#include "ipfw_transaction.h"

#include <string.h>

static int backend_valid(const nf_ipfw_tx_backend *b) {
    return b && b->snapshot && b->set_state && b->add_plan &&
           b->swap_sets && b->delete_set && b->verify_plan;
}

static uint32_t set_bit(unsigned set) {
    return (uint32_t)1u << set;
}

void nf_ipfw_tx_session_init(nf_ipfw_tx_session *session) {
    if (!session)
        return;
    memset(session,0,sizeof(*session));
    session->state=NF_IPFW_TX_IDLE;
}

static int restore_set_state(const nf_ipfw_tx_session *session,
                             const nf_ipfw_tx_backend *backend) {
    uint32_t managed=set_bit(NF_IPFW_STAGING_SET)|
                     set_bit(NF_IPFW_ACTIVE_SET);
    uint32_t originally_enabled=session->original_enabled_mask&managed;
    uint32_t originally_disabled=(~session->original_enabled_mask)&managed;
    return backend->set_state(backend->ctx,
                              originally_disabled,
                              originally_enabled);
}

static nf_ipfw_tx_result cleanup_before_swap(
    nf_ipfw_tx_session *session,
    const nf_ipfw_tx_backend *backend,
    nf_ipfw_tx_result reason) {
    int delete_rc=backend->delete_set(backend->ctx,NF_IPFW_STAGING_SET);
    int state_rc=0;
    if(session->generation==0)
        state_rc=restore_set_state(session,backend);
    if(delete_rc!=0||state_rc!=0) {
        session->recovery_compromised=1;
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_COMPROMISED;
    }
    session->state=session->generation?
                   NF_IPFW_TX_VERIFIED:NF_IPFW_TX_IDLE;
    return reason;
}

nf_ipfw_tx_result nf_ipfw_tx_apply(
    nf_ipfw_tx_session *session,
    const nf_ipfw_plan *plan,
    const nf_ipfw_tx_backend *backend) {
    if(!session||!plan||plan->count==0||!backend_valid(backend))
        return NF_IPFW_TX_BAD_INPUT;
    if(session->recovery_compromised)
        return NF_IPFW_TX_COMPROMISED;

    nf_ipfw_tx_snapshot snapshot;
    memset(&snapshot,0,sizeof(snapshot));
    if(backend->snapshot(backend->ctx,&snapshot)!=0) {
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_PREPARE_FAILED;
    }

    if(session->generation==0) {
        if(snapshot.active_rule_count!=0||
           snapshot.staging_rule_count!=0) {
            session->state=NF_IPFW_TX_DEGRADED;
            return NF_IPFW_TX_COLLISION;
        }
        session->original_enabled_mask=snapshot.enabled_mask;
        session->owns_sets=1;
    } else {
        if(snapshot.active_rule_count==0||
           snapshot.staging_rule_count!=0) {
            session->recovery_compromised=1;
            session->state=NF_IPFW_TX_DEGRADED;
            return NF_IPFW_TX_COMPROMISED;
        }
    }

    session->state=NF_IPFW_TX_PREPARING;
    uint32_t disable=set_bit(NF_IPFW_STAGING_SET);
    uint32_t enable=set_bit(NF_IPFW_ACTIVE_SET);
    if(backend->set_state(backend->ctx,disable,enable)!=0)
        return cleanup_before_swap(session,backend,
                                   NF_IPFW_TX_PREPARE_FAILED);

    if(backend->add_plan(backend->ctx,NF_IPFW_STAGING_SET,plan)!=0)
        return cleanup_before_swap(session,backend,
                                   NF_IPFW_TX_STAGE_FAILED);
    session->state=NF_IPFW_TX_STAGED;

    if(backend->verify_plan(backend->ctx,NF_IPFW_STAGING_SET,plan)!=1)
        return cleanup_before_swap(session,backend,
                                   NF_IPFW_TX_STAGE_VERIFY_FAILED);

    if(backend->swap_sets(backend->ctx,
                          NF_IPFW_STAGING_SET,
                          NF_IPFW_ACTIVE_SET)!=0) {
        /*
         * A failed swap can be ambiguous at the kernel boundary. Never
         * assume which policy is active.
         */
        session->recovery_compromised=1;
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_COMPROMISED;
    }
    session->state=NF_IPFW_TX_SWAPPED;

    if(backend->verify_plan(backend->ctx,NF_IPFW_ACTIVE_SET,plan)!=1) {
        session->recovery_compromised=1;
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_ACTIVE_VERIFY_FAILED;
    }

    if(backend->delete_set(backend->ctx,NF_IPFW_STAGING_SET)!=0) {
        /*
         * New policy is active but old disabled policy could remain. Treat
         * cleanup uncertainty as degraded instead of claiming VERIFIED.
         */
        session->recovery_compromised=1;
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_CLEANUP_FAILED;
    }

    ++session->generation;
    session->state=NF_IPFW_TX_VERIFIED;
    return NF_IPFW_TX_OK;
}

nf_ipfw_tx_result nf_ipfw_tx_restore(
    nf_ipfw_tx_session *session,
    const nf_ipfw_tx_backend *backend) {
    if(!session||!backend_valid(backend))
        return NF_IPFW_TX_BAD_INPUT;
    if(!session->owns_sets) {
        session->state=NF_IPFW_TX_RESTORED;
        return NF_IPFW_TX_RESTORED_OK;
    }

    int a=backend->delete_set(backend->ctx,NF_IPFW_ACTIVE_SET);
    int s=backend->delete_set(backend->ctx,NF_IPFW_STAGING_SET);
    int st=restore_set_state(session,backend);

    nf_ipfw_tx_snapshot snapshot;
    memset(&snapshot,0,sizeof(snapshot));
    int snap=backend->snapshot(backend->ctx,&snapshot);
    if(a!=0||s!=0||st!=0||snap!=0||
       snapshot.active_rule_count!=0||
       snapshot.staging_rule_count!=0||
       ((snapshot.enabled_mask^session->original_enabled_mask)&(set_bit(NF_IPFW_STAGING_SET)|set_bit(NF_IPFW_ACTIVE_SET)))!=0) {
        session->recovery_compromised=1;
        session->state=NF_IPFW_TX_DEGRADED;
        return NF_IPFW_TX_COMPROMISED;
    }

    session->owns_sets=0;
    session->recovery_compromised=0;
    session->state=NF_IPFW_TX_RESTORED;
    return NF_IPFW_TX_RESTORED_OK;
}

const char *nf_ipfw_tx_result_name(nf_ipfw_tx_result result) {
    switch(result) {
    case NF_IPFW_TX_OK:return "OK";
    case NF_IPFW_TX_BAD_INPUT:return "BAD_INPUT";
    case NF_IPFW_TX_COLLISION:return "COLLISION";
    case NF_IPFW_TX_PREPARE_FAILED:return "PREPARE_FAILED";
    case NF_IPFW_TX_STAGE_FAILED:return "STAGE_FAILED";
    case NF_IPFW_TX_STAGE_VERIFY_FAILED:return "STAGE_VERIFY_FAILED";
    case NF_IPFW_TX_SWAP_FAILED:return "SWAP_FAILED";
    case NF_IPFW_TX_ACTIVE_VERIFY_FAILED:return "ACTIVE_VERIFY_FAILED";
    case NF_IPFW_TX_CLEANUP_FAILED:return "CLEANUP_FAILED";
    case NF_IPFW_TX_COMPROMISED:return "COMPROMISED";
    case NF_IPFW_TX_RESTORED_OK:return "RESTORED";
    default:return "UNKNOWN";
    }
}
