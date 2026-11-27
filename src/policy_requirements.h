#ifndef NANOFIREWALL_POLICY_REQUIREMENTS_H
#define NANOFIREWALL_POLICY_REQUIREMENTS_H

#include "filter_caps.h"
#include "policy_file.h"

typedef enum {
    NF_POLICY_REQ_OK = 0,
    NF_POLICY_REQ_BAD_INPUT,
    NF_POLICY_REQ_FILTER_BACKEND_UNSUPPORTED,
    NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED,
    NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED,
    NF_POLICY_REQ_DNS_COMPANION_REQUIRED,
    NF_POLICY_REQ_INLINE_DENY_DOMAIN_UNSUPPORTED
} nf_policy_requirement_result;

nf_policy_requirement_result nf_policy_requirements_check(
    const nf_firewall_policy *policy,
    const nf_filter_backend_caps *backend,
    int dns_companion_available);

const char *nf_policy_requirement_result_name(
    nf_policy_requirement_result result);

#endif
