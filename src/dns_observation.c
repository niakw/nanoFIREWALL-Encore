#include "dns_observation.h"

#include <string.h>

nf_dns_observation_result nf_dns_observation_apply(
    const nf_domain_list *allow_domains,
    const char *observed_hostname,
    uint64_t now_ms,
    nf_dns_resolve_fn resolver,
    void *resolver_ctx,
    nf_dynamic_ipset *ipset) {
    if (!allow_domains || !observed_hostname || !resolver || !ipset)
        return NF_DNS_OBSERVATION_BAD_NAME;

    size_t matched = SIZE_MAX;
    if (!nf_domain_list_match(allow_domains,
                              observed_hostname,
                              &matched))
        return NF_DNS_OBSERVATION_NOT_ALLOWED;

    nf_dns_resolution resolution;
    memset(&resolution, 0, sizeof(resolution));
    if (resolver(resolver_ctx,
                 observed_hostname,
                 &resolution) != 0)
        return NF_DNS_OBSERVATION_RESOLVE_FAILED;

    if (resolution.count == 0)
        return NF_DNS_OBSERVATION_EMPTY;
    if (resolution.count > NF_DYNAMIC_IP_PER_DOMAIN_MAX ||
        resolution.ttl_seconds == 0)
        return NF_DNS_OBSERVATION_BAD_RESULT;

    for (size_t i = 0; i < resolution.count; ++i)
        if (resolution.families[i] != NF_RULE_AF_IPV4 &&
            resolution.families[i] != NF_RULE_AF_IPV6)
            return NF_DNS_OBSERVATION_BAD_RESULT;

    nf_dynamic_ip_result merged =
        nf_dynamic_ipset_merge(ipset,
                               matched,
                               now_ms,
                               resolution.ttl_seconds,
                               resolution.families,
                               resolution.addresses,
                               resolution.count);
    if (merged != NF_DYNAMIC_IP_OK)
        return NF_DNS_OBSERVATION_IPSET_FAILED;
    return NF_DNS_OBSERVATION_OK;
}

const char *nf_dns_observation_result_name(
    nf_dns_observation_result result) {
    switch (result) {
    case NF_DNS_OBSERVATION_OK: return "OK";
    case NF_DNS_OBSERVATION_NOT_ALLOWED: return "NOT_ALLOWED";
    case NF_DNS_OBSERVATION_BAD_NAME: return "BAD_NAME";
    case NF_DNS_OBSERVATION_RESOLVE_FAILED: return "RESOLVE_FAILED";
    case NF_DNS_OBSERVATION_EMPTY: return "EMPTY";
    case NF_DNS_OBSERVATION_BAD_RESULT: return "BAD_RESULT";
    case NF_DNS_OBSERVATION_IPSET_FAILED: return "IPSET_FAILED";
    default: return "UNKNOWN";
    }
}
