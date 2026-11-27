#ifndef NANOFIREWALL_DYNAMIC_IPSET_H
#define NANOFIREWALL_DYNAMIC_IPSET_H

#include "rule_engine.h"
#include <stddef.h>
#include <stdint.h>

#define NF_DYNAMIC_IP_MAX 8192u
#define NF_DYNAMIC_IP_PER_DOMAIN_MAX 64u
#define NF_DYNAMIC_TTL_MAX_SECONDS 3600u

typedef struct {
    size_t domain_index;
    nf_rule_family family;
    uint8_t address[16];
    uint64_t expires_at_ms;
} nf_dynamic_ip;

typedef struct {
    nf_dynamic_ip *items;
    size_t count;
    size_t capacity;
} nf_dynamic_ipset;

typedef enum {
    NF_DYNAMIC_IP_OK=0,
    NF_DYNAMIC_IP_BAD_INPUT,
    NF_DYNAMIC_IP_BAD_FAMILY,
    NF_DYNAMIC_IP_TOO_MANY,
    NF_DYNAMIC_IP_OOM
} nf_dynamic_ip_result;

void nf_dynamic_ipset_init(nf_dynamic_ipset *set);
void nf_dynamic_ipset_free(nf_dynamic_ipset *set);

/*
 * Atomically replaces all addresses for one exact-domain index.
 * ttl_seconds==0 removes the domain's current entries.
 * TTL is capped; it is never extended beyond caller evidence.
 */
nf_dynamic_ip_result nf_dynamic_ipset_replace(
    nf_dynamic_ipset *set,
    size_t domain_index,
    uint64_t now_ms,
    uint32_t ttl_seconds,
    const nf_rule_family *families,
    const uint8_t (*addresses)[16],
    size_t address_count);

/* Merge a fresh DNS observation without prematurely dropping other live
 * addresses matched by the same wildcard pattern. Existing identical entries
 * receive the later bounded expiry. */
nf_dynamic_ip_result nf_dynamic_ipset_merge(
    nf_dynamic_ipset *set,
    size_t domain_index,
    uint64_t now_ms,
    uint32_t ttl_seconds,
    const nf_rule_family *families,
    const uint8_t (*addresses)[16],
    size_t address_count);

void nf_dynamic_ipset_expire(nf_dynamic_ipset *set, uint64_t now_ms);

int nf_dynamic_ipset_contains(const nf_dynamic_ipset *set,
                              size_t domain_index,
                              nf_rule_family family,
                              const uint8_t address[16],
                              uint64_t now_ms);

#endif
