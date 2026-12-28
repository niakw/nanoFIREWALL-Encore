#ifndef NF_LOCAL_DNS_PS5_H
#define NF_LOCAL_DNS_PS5_H
#include "dns_observation.h"
/* Local revalidation interval, not a DNS record TTL. */
#define NF_LOCAL_RESOLUTION_CACHE_SECONDS 60u
#define NF_LOCAL_DNS_FALLBACK_PRIMARY "76.76.2.0"
#define NF_LOCAL_DNS_FALLBACK_SECONDARY "76.76.10.0"
#define NF_LOCAL_DNS_FALLBACK_TERTIARY "94.140.14.140"
#define NF_LOCAL_DNS_FALLBACK_QUATERNARY "94.140.14.141"
#define NF_LOCAL_DNS_FALLBACK_COUNT 4u
#define NF_LOCAL_DNS_PER_SERVER_MS 400u
typedef int (*nf_dns_stop_fn)(void *ctx);
/* Only the on-console nanoDNS listener. Never query external fallback servers here. */
int nf_update_dns(const char *,nf_dns_resolution *,nf_dns_stop_fn,void *);
int nf_ps5_local_dns_fallback(const char *hostname,uint16_t type,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx);
int nf_ps5_local_dns_fallback_all(const char *hostname,uint16_t type,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx);
int nf_ps5_local_dns_resolve_until(const char *hostname,nf_dns_resolution *out,nf_dns_stop_fn stop,void *ctx);
int nf_ps5_local_dns_resolve(const char *hostname,nf_dns_resolution *out);
#endif
