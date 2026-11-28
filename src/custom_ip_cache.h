#ifndef NF_CUSTOM_IP_CACHE_H
#define NF_CUSTOM_IP_CACHE_H
#include "policy_file.h"
#include "dynamic_ipset.h"
#define NF_CUSTOM_IP_HEADER "# nanoFirewall custom-ip v1\n"
#define NF_CUSTOM_NOTFOUND_HEADER "# nanoFirewall custom-notfound v1\n"
#define NF_CUSTOM_IP_LIMIT (256u*1024u)
int nf_public_ip(nf_rule_family family,const uint8_t address[16]);
/* Local personalized cache: explicit user-added exact names only,
 * absent from the official mode inventory and base DB,
 * wall-clock expiration translated into monotonic TTL. */
int nf_custom_ip_load(const nf_firewall_policy *p,const char *data,size_t size,
                      uint64_t wall_seconds,uint64_t mono_ms,nf_dynamic_ipset *out);
int nf_custom_ip_render(const nf_firewall_policy *p,const nf_dynamic_ipset *set,
                        uint64_t wall_seconds,uint64_t mono_ms,char **out,size_t *size);
const nf_domain_list *nf_custom_domains(const nf_firewall_policy *p);
int nf_custom_notfound_parse(const char *,size_t,nf_domain_list *);
int nf_custom_notfound_render(const nf_domain_list *,char **,size_t *);
#endif
