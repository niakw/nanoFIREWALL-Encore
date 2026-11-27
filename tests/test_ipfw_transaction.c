#include "../src/ipfw_transaction.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint32_t enabled_mask;
    size_t active_count;
    size_t staging_count;
    int fail_snapshot;
    int fail_state;
    int fail_add;
    int fail_swap;
    int fail_delete_active;
    int fail_delete_staging;
    int fail_verify_active;
    int fail_verify_staging;
    int swaps;
} fake;

static int snapshot(void *opaque,nf_ipfw_tx_snapshot *s) {
    fake *f=opaque;if(f->fail_snapshot)return -1;
    s->enabled_mask=f->enabled_mask;
    s->active_rule_count=f->active_count;
    s->staging_rule_count=f->staging_count;
    return 0;
}
static int set_state(void *opaque,uint32_t disable,uint32_t enable) {
    fake *f=opaque;if(f->fail_state)return -1;
    f->enabled_mask&=~disable;f->enabled_mask|=enable;return 0;
}
static int add_plan(void *opaque,uint8_t set,const nf_ipfw_plan *plan) {
    fake *f=opaque;if(f->fail_add)return -1;
    assert(set==NF_IPFW_STAGING_SET);
    f->staging_count=plan->count;return 0;
}
static int swap_sets(void *opaque,uint8_t a,uint8_t b) {
    fake *f=opaque;if(f->fail_swap)return -1;
    assert(a==NF_IPFW_STAGING_SET&&b==NF_IPFW_ACTIVE_SET);
    size_t n=f->active_count;f->active_count=f->staging_count;
    f->staging_count=n;++f->swaps;return 0;
}
static int delete_set(void *opaque,uint8_t set) {
    fake *f=opaque;
    if(set==NF_IPFW_ACTIVE_SET) {
        if(f->fail_delete_active)return -1;
        f->active_count=0;return 0;
    }
    assert(set==NF_IPFW_STAGING_SET);
    if(f->fail_delete_staging)return -1;
    f->staging_count=0;return 0;
}
static int verify(void *opaque,uint8_t set,const nf_ipfw_plan *plan) {
    fake *f=opaque;
    if(set==NF_IPFW_ACTIVE_SET)
        return f->fail_verify_active?0:(f->active_count==plan->count);
    assert(set==NF_IPFW_STAGING_SET);
    return f->fail_verify_staging?0:(f->staging_count==plan->count);
}
static nf_ipfw_tx_backend backend(fake *f) {
    return (nf_ipfw_tx_backend){
        snapshot,set_state,add_plan,swap_sets,delete_set,verify,f
    };
}
static nf_ipfw_plan plan(void) {
    nf_rule_set rules;nf_rule_set_init(&rules,NF_ACTION_DENY,NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*",&r)==NF_RULE_OK);
    assert(nf_rule_set_add(&rules,&r)==NF_RULE_OK);
    nf_ipfw_plan p;nf_ipfw_plan_init(&p);
    assert(nf_ipfw_plan_build(&rules,&p)==NF_IPFW_PLAN_OK);
    nf_rule_set_free(&rules);return p;
}

static void first_apply_and_update_are_atomic(void) {
    fake f={.enabled_mask=0xffffffffu};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_OK);
    assert(s.state==NF_IPFW_TX_VERIFIED&&s.generation==1);
    assert(f.active_count==p.count&&f.staging_count==0&&f.swaps==1);

    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_OK);
    assert(s.generation==2&&f.active_count==p.count&&f.staging_count==0);
    assert(f.swaps==2);
    nf_ipfw_plan_free(&p);
}

static void preexisting_rules_are_never_taken_over(void) {
    fake f={.enabled_mask=0xffffffffu,.active_count=1};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_COLLISION);
    assert(!s.owns_sets&&f.swaps==0);
    nf_ipfw_plan_free(&p);
}

static void stage_failure_preserves_previous_active_policy(void) {
    fake f={.enabled_mask=0xffffffffu};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_OK);
    size_t old=f.active_count;
    f.fail_add=1;
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_STAGE_FAILED);
    assert(f.active_count==old&&f.staging_count==0);
    assert(s.state==NF_IPFW_TX_VERIFIED&&!s.recovery_compromised);
    nf_ipfw_plan_free(&p);
}

static void ambiguous_swap_never_claims_verified(void) {
    fake f={.enabled_mask=0xffffffffu};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();f.fail_swap=1;
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_COMPROMISED);
    assert(s.recovery_compromised&&s.state==NF_IPFW_TX_DEGRADED);
    nf_ipfw_plan_free(&p);
}

static void cleanup_failure_after_swap_is_degraded(void) {
    fake f={.enabled_mask=0xffffffffu,.fail_delete_staging=1};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_CLEANUP_FAILED);
    assert(s.recovery_compromised&&s.state==NF_IPFW_TX_DEGRADED);
    assert(f.active_count==p.count);
    nf_ipfw_plan_free(&p);
}

static void explicit_restore_clears_owned_sets_and_restores_mask(void) {
    uint32_t original=0xffffffffu & ~(1u<<NF_IPFW_STAGING_SET);
    fake f={.enabled_mask=original};
    nf_ipfw_tx_backend b=backend(&f);nf_ipfw_tx_session s;nf_ipfw_tx_session_init(&s);
    nf_ipfw_plan p=plan();
    assert(nf_ipfw_tx_apply(&s,&p,&b)==NF_IPFW_TX_OK);
    assert(nf_ipfw_tx_restore(&s,&b)==NF_IPFW_TX_RESTORED_OK);
    assert(f.active_count==0&&f.staging_count==0);
    assert((f.enabled_mask&(1u<<NF_IPFW_STAGING_SET))==0);
    assert((f.enabled_mask&(1u<<NF_IPFW_ACTIVE_SET))!=0);
    assert(!s.owns_sets&&s.state==NF_IPFW_TX_RESTORED);
    nf_ipfw_plan_free(&p);
}

int main(void) {
    first_apply_and_update_are_atomic();
    preexisting_rules_are_never_taken_over();
    stage_failure_preserves_previous_active_policy();
    ambiguous_swap_never_claims_verified();
    cleanup_failure_after_swap_is_degraded();
    explicit_restore_clears_owned_sets_and_restores_mask();
    puts("ipfw transaction tests: PASS");
    return 0;
}
