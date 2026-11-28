#ifndef NF_LOCAL_DNS_PS5_H
#define NF_LOCAL_DNS_PS5_H
#include "dns_observation.h"
/* Local revalidation interval, not a DNS record TTL. */
#define NF_LOCAL_RESOLUTION_CACHE_SECONDS 60u
int nf_ps5_local_dns_resolve(const char *hostname,nf_dns_resolution *out);
#endif
