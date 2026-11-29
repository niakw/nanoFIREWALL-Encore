#ifndef NF_DOMAIN_IP_DATABASE_H
#define NF_DOMAIN_IP_DATABASE_H
#include "policy_file.h"
#define NF_DOMAIN_IP_DB_MAX_BYTES (1024u * 1024u)
/* Transactional append: no change to the policy on malformed input. */
int nf_domain_ip_apply(nf_firewall_policy *policy,const char *data,size_t size);
#endif
