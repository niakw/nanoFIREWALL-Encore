#ifndef NF_CUSTOM_STARTUP_RESOLVER_PS5_H
#define NF_CUSTOM_STARTUP_RESOLVER_PS5_H
#include "policy_file.h"
#include "dynamic_ipset.h"
#include "local_dns_ps5.h"
typedef struct {
    size_t eligible,cached,attempted,resolved,failed,addresses;
} nf_custom_startup_report;
int nf_custom_startup_resolve(const nf_firewall_policy *,nf_dynamic_ipset *,uint64_t,
                              nf_dns_stop_fn,void *,nf_custom_startup_report *);
#endif
