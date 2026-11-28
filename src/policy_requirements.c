#include "policy_requirements.h"

#include <string.h>

static int has_wildcard(const nf_domain_list *list) {
    if (!list)
        return 0;
    for (size_t i = 0; i < list->count; ++i)
        if (strchr(list->items[i], '*') != NULL)
            return 1;
    return 0;
}

nf_policy_requirement_result nf_policy_requirements_check(
    const nf_firewall_policy *policy,
    const nf_filter_backend_caps *backend,
    int dns_companion_available) {
    if (!policy || !backend)
        return NF_POLICY_REQ_BAD_INPUT;

    if (policy->runtime.mode == NF_MODE_OBSERVE ||
        policy->runtime.mode == NF_MODE_NO_INTERNET)
        return NF_POLICY_REQ_OK;

    if (nf_filter_policy_supported(&policy->filters, backend) !=
        NF_FILTER_COMPILE_OK)
        return NF_POLICY_REQ_FILTER_BACKEND_UNSUPPORTED;

    /* Bundled local database is an IP policy in its own right.
     * DNS discovery is optional and cannot gate initial enforcement. */
    if (policy->domain_database_loaded &&
        (policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT ||
         policy->runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT))
        return NF_POLICY_REQ_OK;

    if (policy->runtime.mode == NF_MODE_BLOCK_INTERNET_EXCEPT) {
        if (policy->allow_domains.count) {
            if (!dns_companion_available)
                return NF_POLICY_REQ_DNS_COMPANION_REQUIRED;
            if (has_wildcard(&policy->allow_domains)) {
                if ((backend->capabilities &
                     NF_FILTER_CAP_DNS_OBSERVATION) == 0)
                    return NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED;
            }
            if ((backend->capabilities &
                 NF_FILTER_CAP_DYNAMIC_DNS_SET) == 0)
                return NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED;
        }
        return NF_POLICY_REQ_OK;
    }

    if (policy->runtime.mode == NF_MODE_ALLOW_INTERNET_EXCEPT) {
        if (policy->deny_domains.count &&
            strcmp(policy->companion_dns_profile, "nanodns4096") != 0)
            return NF_POLICY_REQ_INLINE_DENY_DOMAIN_UNSUPPORTED;
        if (strcmp(policy->companion_dns_profile, "nanodns4096") == 0 &&
            !dns_companion_available)
            return NF_POLICY_REQ_DNS_COMPANION_REQUIRED;
        if (policy->deny_domains.count) {
            if ((backend->capabilities &
                 NF_FILTER_CAP_DYNAMIC_DNS_SET) == 0)
                return NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED;
            if (has_wildcard(&policy->deny_domains) &&
                (backend->capabilities &
                 NF_FILTER_CAP_DNS_OBSERVATION) == 0)
                return NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED;
        }
        return NF_POLICY_REQ_OK;
    }

    if (policy->runtime.mode == NF_MODE_RULES)
        return NF_POLICY_REQ_OK;

    return NF_POLICY_REQ_BAD_INPUT;
}

const char *nf_policy_requirement_result_name(
    nf_policy_requirement_result result) {
    switch (result) {
    case NF_POLICY_REQ_OK: return "OK";
    case NF_POLICY_REQ_BAD_INPUT: return "BAD_INPUT";
    case NF_POLICY_REQ_FILTER_BACKEND_UNSUPPORTED:
        return "FILTER_BACKEND_UNSUPPORTED";
    case NF_POLICY_REQ_DYNAMIC_DNS_SET_REQUIRED:
        return "DYNAMIC_DNS_SET_REQUIRED";
    case NF_POLICY_REQ_DNS_OBSERVATION_REQUIRED:
        return "DNS_OBSERVATION_REQUIRED";
    case NF_POLICY_REQ_DNS_COMPANION_REQUIRED:
        return "DNS_COMPANION_REQUIRED";
    case NF_POLICY_REQ_INLINE_DENY_DOMAIN_UNSUPPORTED:
        return "INLINE_DENY_DOMAIN_UNSUPPORTED";
    default: return "UNKNOWN";
    }
}
