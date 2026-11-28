#ifndef NF_ACTIVE_BASE_H
#define NF_ACTIVE_BASE_H
#include "policy_file.h"

/* Versioned, portable prepared official suffix. Does not contain native
 * structs, LAN context, custom cache or an instruction to mutate IPFW. */
#define NF_ACTIVE_BASE_MAX NF_CONFIG_MAX_BYTES
/* 1 match, 0 invalid/stale. Hashes bind exact list and repository DB bytes. */
int nf_active_base_matches(nf_mode,const char *,size_t,const char *,size_t,const void *,size_t);
int nf_active_base_encode(const nf_firewall_policy *,const char *,size_t,const char *,size_t,char **,size_t *);
int nf_active_base_decode(nf_firewall_policy *,const char *,size_t,const char *,size_t,const void *,size_t);
#endif
