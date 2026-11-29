#ifndef NF_ACTIVE_BASE_H
#define NF_ACTIVE_BASE_H
#include "policy_file.h"

/* Versioned, portable prepared official suffix. Does not contain native
 * structs, LAN context, custom cache or an instruction to mutate IPFW. */
/* NFA1 is generated binary state, not user configuration. Its bound covers
 * the full compact CIDR software ceiling plus the complete exact-name
 * inventory without coupling it to NF_CONFIG_MAX_BYTES. */
#define NF_ACTIVE_BASE_MAX (112u + (NF_CIDR_TABLE_MAX_ENTRIES * 18u) + \
                            (NF_DOMAIN_MAX_ENTRIES * (NF_DOMAIN_PATTERN_MAX + 1u)))
/* 1 match, 0 invalid/stale. Hashes bind exact list and repository DB bytes. */
int nf_active_base_matches(nf_mode,const char *,size_t,const char *,size_t,const void *,size_t);
int nf_active_base_encode(const nf_firewall_policy *,const char *,size_t,const char *,size_t,char **,size_t *);
int nf_active_base_decode(nf_firewall_policy *,const char *,size_t,const char *,size_t,const void *,size_t);
#endif
