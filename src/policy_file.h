#ifndef NANOFIREWALL_POLICY_FILE_H
#define NANOFIREWALL_POLICY_FILE_H

#include "config.h"
#include "domain_list.h"
#include "rule_engine.h"
#include <stddef.h>

#define NF_POLICY_DNS_PROFILE_MAX 63u

typedef struct {
    nf_config runtime;
    nf_rule_set filters;
    nf_domain_list allow_domains;
    nf_domain_list deny_domains;
    nf_domain_list base_dns_names;
    char companion_dns_profile[NF_POLICY_DNS_PROFILE_MAX + 1u];
    size_t base_rule_start; /* INI rules precede the replaceable DB suffix. */
    /* Compact prepared official DB addresses. This is portable policy data,
     * not native IPFW state; official addresses are intentionally not copied
     * into the static rule array. */
    nf_cidr *base_cidrs;
    size_t base_cidr_count;
    size_t base_cidr_capacity;
    size_t allowlist_count;
    size_t denylist_count;
    unsigned default_in_explicit:1;
    unsigned default_out_explicit:1;
    unsigned dns_profile_explicit:1;
    unsigned qualification_observe:1;
    /* Set only by successful local domain database loading, not by INI. */
    unsigned domain_database_loaded:1;
    size_t skipped_lines; /* Non-fatal malformed individual INI lines. */
    size_t skipped_sensitive_lines; /* A missed deny/rule could open traffic. */
} nf_firewall_policy;

typedef enum {
    NF_POLICY_FILE_OK=0,
    NF_POLICY_FILE_TOO_LARGE,
    NF_POLICY_FILE_SYNTAX,
    NF_POLICY_FILE_UNKNOWN_SECTION,
    NF_POLICY_FILE_UNKNOWN_KEY,
    NF_POLICY_FILE_DUPLICATE_SECTION,
    NF_POLICY_FILE_DUPLICATE_KEY,
    NF_POLICY_FILE_BAD_MODE,
    NF_POLICY_FILE_BAD_DEFAULT,
    NF_POLICY_FILE_BAD_INTERFACE,
    NF_POLICY_FILE_DUPLICATE_INTERFACE,
    NF_POLICY_FILE_TOO_MANY_INTERFACES,
    NF_POLICY_FILE_BAD_RECONCILE,
    NF_POLICY_FILE_BAD_RULE,
    NF_POLICY_FILE_BAD_DOMAIN,
    NF_POLICY_FILE_BAD_DNS_PROFILE,
    NF_POLICY_FILE_RULES_REQUIRE_DEFAULTS,
    NF_POLICY_FILE_MODE_LIST_MISMATCH,
    NF_POLICY_FILE_STRICT_WITHOUT_LAN,
    NF_POLICY_FILE_OOM,
    NF_POLICY_FILE_BAD_DEBUG,
    NF_POLICY_FILE_BAD_BLOCK_WAN,
    NF_POLICY_FILE_BAD_UPDATE_DNS
} nf_policy_file_result;

/* Explicit user-added exact name, absent from official mode profile and DB. */
int nf_policy_base_domain_selected(const nf_firewall_policy *,const char *name);
int nf_policy_custom_eligible(const nf_firewall_policy *,size_t index);
size_t nf_policy_custom_count(const nf_firewall_policy *);
void nf_firewall_policy_init(nf_firewall_policy *policy);
void nf_firewall_policy_free(nf_firewall_policy *policy);
nf_policy_file_result nf_firewall_policy_parse(const char *text,
                                               size_t length,
                                               nf_firewall_policy *policy);
/* Recovery-only parser for startup: skip independent malformed entries while
 * retaining structural/mode validation and allocation-error rejection. */
nf_policy_file_result nf_firewall_policy_parse_recovery(const char *text,
                                                        size_t length,
                                                        nf_firewall_policy *policy);
const char *nf_policy_file_result_name(nf_policy_file_result result);

#endif
