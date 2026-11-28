#ifndef NANOFIREWALL_DOMAIN_LIST_H
#define NANOFIREWALL_DOMAIN_LIST_H

#include <stddef.h>

#define NF_DOMAIN_MAX_ENTRIES 4096u
#define NF_DOMAIN_PATTERN_MAX 253u

typedef struct {
    char **items;
    size_t count;
    size_t capacity;
} nf_domain_list;

typedef enum {
    NF_DOMAIN_OK = 0,
    NF_DOMAIN_BAD_INPUT,
    NF_DOMAIN_BAD_PATTERN,
    NF_DOMAIN_DUPLICATE,
    NF_DOMAIN_TOO_MANY,
    NF_DOMAIN_OOM
} nf_domain_result;

void nf_domain_list_init(nf_domain_list *list);
void nf_domain_list_free(nf_domain_list *list);

/*
 * Stores a normalized lowercase copy. v1 accepts the subset used by the
 * shipped nanoDNS4096 profile: letters, digits, dot, dash, underscore and '*'.
 * This intentionally does not pretend arbitrary URL syntax is a DNS pattern.
 */
nf_domain_result nf_domain_list_add(nf_domain_list *list,
                                    const char *pattern);

/* Match a normalized concrete DNS name against the ordered list.
 * The supported wildcard subset is '*' only, matching zero or more bytes.
 * Returns 1 and the first matching pattern index, 0 when no pattern matches. */
int nf_domain_list_match(const nf_domain_list *list,
                         const char *domain,
                         size_t *matched_index);

/* Match a single normalized pattern with the same semantics as list matching. */
int nf_domain_pattern_match(const char *pattern,const char *domain);

const char *nf_domain_result_name(nf_domain_result result);

#endif
