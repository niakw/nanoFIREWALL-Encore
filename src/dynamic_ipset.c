#include "dynamic_ipset.h"

#include <stdlib.h>
#include <string.h>

void nf_dynamic_ipset_init(nf_dynamic_ipset *set) {
    if (set)
        memset(set, 0, sizeof(*set));
}

void nf_dynamic_ipset_free(nf_dynamic_ipset *set) {
    if (!set)
        return;
    free(set->items);
    memset(set, 0, sizeof(*set));
}

static size_t address_bytes(nf_rule_family family) {
    if (family == NF_RULE_AF_IPV4)
        return 4u;
    if (family == NF_RULE_AF_IPV6)
        return 16u;
    return 0u;
}

static size_t count_other_domains(const nf_dynamic_ipset *set,
                                  size_t domain_index) {
    size_t count = 0;
    for (size_t i = 0; i < set->count; ++i)
        if (set->items[i].domain_index != domain_index)
            ++count;
    return count;
}

static int duplicate_in_input(const nf_rule_family *families,
                              const uint8_t (*addresses)[16],
                              size_t index) {
    size_t bytes = address_bytes(families[index]);
    for (size_t i = 0; i < index; ++i) {
        if (families[i] == families[index] &&
            memcmp(addresses[i], addresses[index], bytes) == 0)
            return 1;
    }
    return 0;
}

nf_dynamic_ip_result nf_dynamic_ipset_replace(
    nf_dynamic_ipset *set,
    size_t domain_index,
    uint64_t now_ms,
    uint32_t ttl_seconds,
    const nf_rule_family *families,
    const uint8_t (*addresses)[16],
    size_t address_count) {
    if (!set || (address_count && (!families || !addresses)))
        return NF_DYNAMIC_IP_BAD_INPUT;
    if (address_count > NF_DYNAMIC_IP_PER_DOMAIN_MAX)
        return NF_DYNAMIC_IP_TOO_MANY;

    size_t unique = 0;
    for (size_t i = 0; i < address_count; ++i) {
        if (address_bytes(families[i]) == 0)
            return NF_DYNAMIC_IP_BAD_FAMILY;
        if (!duplicate_in_input(families, addresses, i))
            ++unique;
    }

    size_t others = count_other_domains(set, domain_index);
    if (others > NF_DYNAMIC_IP_MAX ||
        unique > NF_DYNAMIC_IP_MAX - others)
        return NF_DYNAMIC_IP_TOO_MANY;

    size_t needed = others + (ttl_seconds ? unique : 0u);
    if (needed == 0) {
        free(set->items);
        set->items = NULL;
        set->count = 0;
        set->capacity = 0;
        return NF_DYNAMIC_IP_OK;
    }

    nf_dynamic_ip *replacement = calloc(needed, sizeof(*replacement));
    if (!replacement)
        return NF_DYNAMIC_IP_OOM;

    size_t out = 0;
    for (size_t i = 0; i < set->count; ++i) {
        if (set->items[i].domain_index != domain_index)
            replacement[out++] = set->items[i];
    }

    if (ttl_seconds) {
        uint32_t bounded_ttl = ttl_seconds > NF_DYNAMIC_TTL_MAX_SECONDS ?
                               NF_DYNAMIC_TTL_MAX_SECONDS : ttl_seconds;
        uint64_t delta = (uint64_t)bounded_ttl * 1000u;
        uint64_t expiry = UINT64_MAX - now_ms < delta ?
                          UINT64_MAX : now_ms + delta;

        for (size_t i = 0; i < address_count; ++i) {
            if (duplicate_in_input(families, addresses, i))
                continue;
            nf_dynamic_ip *item = &replacement[out++];
            item->domain_index = domain_index;
            item->family = families[i];
            memcpy(item->address, addresses[i],
                   address_bytes(families[i]));
            item->expires_at_ms = expiry;
        }
    }

    free(set->items);
    set->items = replacement;
    set->count = out;
    set->capacity = needed;
    return NF_DYNAMIC_IP_OK;
}


static size_t find_entry(const nf_dynamic_ipset *set,
                         size_t domain_index,
                         nf_rule_family family,
                         const uint8_t address[16]) {
    size_t bytes = address_bytes(family);
    if (!bytes)
        return SIZE_MAX;
    for (size_t i = 0; i < set->count; ++i)
        if (set->items[i].domain_index == domain_index &&
            set->items[i].family == family &&
            memcmp(set->items[i].address, address, bytes) == 0)
            return i;
    return SIZE_MAX;
}

nf_dynamic_ip_result nf_dynamic_ipset_merge(
    nf_dynamic_ipset *set,
    size_t domain_index,
    uint64_t now_ms,
    uint32_t ttl_seconds,
    const nf_rule_family *families,
    const uint8_t (*addresses)[16],
    size_t address_count) {
    if (!set || (address_count && (!families || !addresses)))
        return NF_DYNAMIC_IP_BAD_INPUT;
    if (address_count > NF_DYNAMIC_IP_PER_DOMAIN_MAX)
        return NF_DYNAMIC_IP_TOO_MANY;
    if (ttl_seconds == 0 || address_count == 0)
        return NF_DYNAMIC_IP_OK;

    uint32_t bounded_ttl =
        ttl_seconds > NF_DYNAMIC_TTL_MAX_SECONDS ?
        NF_DYNAMIC_TTL_MAX_SECONDS : ttl_seconds;
    uint64_t delta = (uint64_t)bounded_ttl * 1000u;
    uint64_t expiry = UINT64_MAX - now_ms < delta ?
                      UINT64_MAX : now_ms + delta;

    size_t new_unique = 0;
    for (size_t i = 0; i < address_count; ++i) {
        if (address_bytes(families[i]) == 0)
            return NF_DYNAMIC_IP_BAD_FAMILY;
        if (duplicate_in_input(families, addresses, i))
            continue;
        if (find_entry(set, domain_index, families[i], addresses[i]) ==
            SIZE_MAX)
            ++new_unique;
    }
    if (set->count > NF_DYNAMIC_IP_MAX ||
        new_unique > NF_DYNAMIC_IP_MAX - set->count)
        return NF_DYNAMIC_IP_TOO_MANY;

    size_t needed = set->count + new_unique;
    if (needed > set->capacity) {
        nf_dynamic_ip *next = realloc(set->items,
                                     needed * sizeof(*set->items));
        if (!next)
            return NF_DYNAMIC_IP_OOM;
        set->items = next;
        set->capacity = needed;
    }

    for (size_t i = 0; i < address_count; ++i) {
        if (duplicate_in_input(families, addresses, i))
            continue;
        size_t existing =
            find_entry(set, domain_index, families[i], addresses[i]);
        if (existing != SIZE_MAX) {
            if (set->items[existing].expires_at_ms < expiry)
                set->items[existing].expires_at_ms = expiry;
            continue;
        }
        nf_dynamic_ip *item = &set->items[set->count++];
        memset(item, 0, sizeof(*item));
        item->domain_index = domain_index;
        item->family = families[i];
        memcpy(item->address, addresses[i],
               address_bytes(families[i]));
        item->expires_at_ms = expiry;
    }
    return NF_DYNAMIC_IP_OK;
}

void nf_dynamic_ipset_expire(nf_dynamic_ipset *set, uint64_t now_ms) {
    if (!set)
        return;
    size_t out = 0;
    for (size_t i = 0; i < set->count; ++i) {
        if (set->items[i].expires_at_ms <= now_ms)
            continue;
        if (out != i)
            set->items[out] = set->items[i];
        ++out;
    }
    set->count = out;
}

int nf_dynamic_ipset_contains(const nf_dynamic_ipset *set,
                              size_t domain_index,
                              nf_rule_family family,
                              const uint8_t address[16],
                              uint64_t now_ms) {
    if (!set || !address)
        return 0;
    size_t bytes = address_bytes(family);
    if (!bytes)
        return 0;
    for (size_t i = 0; i < set->count; ++i) {
        const nf_dynamic_ip *item = &set->items[i];
        if (item->expires_at_ms <= now_ms)
            continue;
        if (item->domain_index == domain_index &&
            item->family == family &&
            memcmp(item->address, address, bytes) == 0)
            return 1;
    }
    return 0;
}
