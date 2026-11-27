#include "../src/filter_runtime.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int apply_result;
    int verify_result;
    int restore_result;
    int apply_calls;
    int verify_calls;
    int restore_calls;
} fake;

static nf_filter_apply_result apply(void *opaque,
                                    const nf_rule_set *rules,
                                    nf_filter_restore_token *token) {
    fake *f = opaque;
    ++f->apply_calls;
    assert(rules);
    if (f->apply_result != NF_FILTER_APPLY_OK)
        return (nf_filter_apply_result)f->apply_result;
    token->bytes[0] = 0x5a;
    token->length = 1;
    return NF_FILTER_APPLY_OK;
}

static int verify(void *opaque, const nf_rule_set *rules) {
    fake *f = opaque;
    ++f->verify_calls;
    assert(rules);
    return f->verify_result;
}

static int restore(void *opaque,
                   const nf_filter_restore_token *token) {
    fake *f = opaque;
    ++f->restore_calls;
    assert(token && token->length == 1 && token->bytes[0] == 0x5a);
    return f->restore_result;
}

static nf_filter_backend backend(fake *f, int qualified) {
    nf_filter_backend b;
    memset(&b, 0, sizeof(b));
    b.caps.capabilities =
        NF_FILTER_CAP_INBOUND | NF_FILTER_CAP_OUTBOUND |
        NF_FILTER_CAP_IPV4 | NF_FILTER_CAP_IPV6 |
        NF_FILTER_CAP_PROTOCOL | NF_FILTER_CAP_PORTS |
        NF_FILTER_CAP_PREFIX | NF_FILTER_CAP_INTERFACE |
        NF_FILTER_CAP_ORDERED_RULES |
        NF_FILTER_CAP_DEFAULT_ALLOW | NF_FILTER_CAP_DEFAULT_DENY;
    b.apply = apply;
    b.verify = verify;
    b.restore = restore;
    b.ctx = f;
    b.hardware_qualified = (uint8_t)qualified;
    return b;
}

static nf_rule_set policy(void) {
    nf_rule_set set;
    nf_rule_set_init(&set, NF_ACTION_DENY, NF_ACTION_ALLOW);
    nf_filter_rule r;
    assert(nf_parse_rule_line(
        "deny,out,ipv4,tcp,*,*,203.0.113.0/24,443,*", &r) == NF_RULE_OK);
    assert(nf_rule_set_add(&set, &r) == NF_RULE_OK);
    return set;
}

static void unqualified_backend_never_applies(void) {
    fake f = {.verify_result=1};
    nf_filter_backend b = backend(&f, 0);
    nf_rule_set set = policy();
    nf_filter_session s; nf_filter_session_init(&s);
    assert(nf_filter_session_apply(&s, &set, &b) ==
           NF_FILTER_RUNTIME_UNQUALIFIED);
    assert(f.apply_calls == 0);
    nf_rule_set_free(&set);
}

static void apply_verify_restore_success(void) {
    fake f = {.apply_result=NF_FILTER_APPLY_OK,
              .verify_result=1,
              .restore_result=0};
    nf_filter_backend b = backend(&f, 1);
    nf_rule_set set = policy();
    nf_filter_session s; nf_filter_session_init(&s);
    assert(nf_filter_session_apply(&s, &set, &b) ==
           NF_FILTER_RUNTIME_OK);
    assert(s.state == NF_STATE_VERIFIED);
    assert(s.has_restore_token);
    assert(nf_filter_session_verify(&s, &set, &b) ==
           NF_FILTER_RUNTIME_OK);
    assert(nf_filter_session_restore(&s, &b) ==
           NF_FILTER_RUNTIME_RESTORED);
    assert(s.state == NF_STATE_RESTORED);
    assert(!s.has_restore_token);
    nf_rule_set_free(&set);
}

static void unknown_apply_is_permanently_compromised(void) {
    fake f = {.apply_result=NF_FILTER_APPLY_FAILED_UNKNOWN,
              .verify_result=1};
    nf_filter_backend b = backend(&f, 1);
    nf_rule_set set = policy();
    nf_filter_session s; nf_filter_session_init(&s);
    assert(nf_filter_session_apply(&s, &set, &b) ==
           NF_FILTER_RUNTIME_COMPROMISED);
    assert(s.recovery_compromised);
    f.apply_result = NF_FILTER_APPLY_OK;
    assert(nf_filter_session_apply(&s, &set, &b) ==
           NF_FILTER_RUNTIME_COMPROMISED);
    assert(f.apply_calls == 1);
    nf_rule_set_free(&set);
}

static void verification_failure_does_not_auto_restore(void) {
    fake f = {.apply_result=NF_FILTER_APPLY_OK,
              .verify_result=0,
              .restore_result=0};
    nf_filter_backend b = backend(&f, 1);
    nf_rule_set set = policy();
    nf_filter_session s; nf_filter_session_init(&s);
    assert(nf_filter_session_apply(&s, &set, &b) ==
           NF_FILTER_RUNTIME_VERIFY_FAILED);
    assert(s.state == NF_STATE_DEGRADED);
    assert(s.has_restore_token);
    assert(f.restore_calls == 0);
    nf_rule_set_free(&set);
}

int main(void) {
    unqualified_backend_never_applies();
    apply_verify_restore_success();
    unknown_apply_is_permanently_compromised();
    verification_failure_does_not_auto_restore();
    puts("filter runtime tests: PASS");
    return 0;
}
