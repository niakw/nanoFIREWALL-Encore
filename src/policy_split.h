#ifndef NF_POLICY_SPLIT_H
#define NF_POLICY_SPLIT_H
#include "policy_file.h"
const char *nf_policy_list_filename(nf_mode mode);
nf_policy_file_result nf_policy_parse_split(const char *global, size_t global_size,
    const char *list, size_t list_size, nf_firewall_policy *out);
nf_policy_file_result nf_policy_parse_split_recovery(const char *global, size_t global_size,
    const char *list, size_t list_size, nf_firewall_policy *out);
#endif
