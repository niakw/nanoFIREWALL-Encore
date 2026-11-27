#ifndef NANOFIREWALL_DNS_OBSERVATION_H
#define NANOFIREWALL_DNS_OBSERVATION_H

#include "domain_list.h"
#include "dynamic_ipset.h"
#include <stddef.h>
#include <stdint.h>

typedef struct {
    nf_rule_family families[NF_DYNAMIC_IP_PER_DOMAIN_MAX];
    uint8_t addresses[NF_DYNAMIC_IP_PER_DOMAIN_MAX][16];
    size_t count;
    uint32_t ttl_seconds;
} nf_dns_resolution;

/* Resolver must independently resolve the concrete observed hostname.
 * Observation messages do not carry trusted IP addresses. */
typedef int (*nf_dns_resolve_fn)(void *ctx,
                                 const char *hostname,
                                 nf_dns_resolution *resolution);

typedef enum {
    NF_DNS_OBSERVATION_OK = 0,
    NF_DNS_OBSERVATION_NOT_ALLOWED,
    NF_DNS_OBSERVATION_BAD_NAME,
    NF_DNS_OBSERVATION_RESOLVE_FAILED,
    NF_DNS_OBSERVATION_EMPTY,
    NF_DNS_OBSERVATION_BAD_RESULT,
    NF_DNS_OBSERVATION_IPSET_FAILED
} nf_dns_observation_result;

nf_dns_observation_result nf_dns_observation_apply(
    const nf_domain_list *allow_domains,
    const char *observed_hostname,
    uint64_t now_ms,
    nf_dns_resolve_fn resolver,
    void *resolver_ctx,
    nf_dynamic_ipset *ipset);

const char *nf_dns_observation_result_name(
    nf_dns_observation_result result);

#endif
